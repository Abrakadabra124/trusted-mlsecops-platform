import copy
import gzip
import io
import os
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected
from scripts import image_coredns_dependency as qualify
from scripts.image_package_observation_qualification import coredns_observation


def candidate_observation(config):
    candidate = coredns_observation()
    candidate["image_id"] = config
    for row in candidate["packages"]:
        if row["name"] in qualify.UPDATES:
            row["version"] = qualify.UPDATES[row["name"]][1]
    return candidate


def baseline_findings():
    return [
        dict(id=advisory, package=name, installed=v, severity=severity, type="go-module")
        for advisory, name, v, severity in qualify.BASELINE
    ]


class DependencyTests(unittest.TestCase):
    def test_compress_alias_is_specific_to_the_same_finding(self):
        rows = baseline_findings()
        row = next(r for r in rows if r["id"] == "GO-2026-6865")
        candidate = {"status": "pass", "findings": []}
        for alias in ("GHSA-fpmh-frq8-7rj8", "GO-2026-6865"):
            with patch.dict(row, id=alias):
                self.assertTrue(qualify.accepted(rows, candidate))
                for bad in (
                    dict(id="GHSA-other"),
                    dict(severity="Low"),
                    dict(package="other"),
                    dict(installed="v1.20.2"),
                    dict(type="other"),
                ):
                    with patch.dict(row, **bad):
                        self.assertFalse(qualify.accepted(rows, candidate))
        for alias in ("GHSA-fpmh-frq8-7rj8", "GO-2026-6865", "CVE-2026-116591"):
            self.assertFalse(
                qualify.accepted(rows, dict(candidate, findings=[dict(row, id=alias)]))
            )

    def test_previous_compiler_or_module_cannot_qualify(self):
        config = "sha256:" + "1" * 64
        candidate = candidate_observation(config)
        for name, old, target in (
            ("stdlib", "go1.27.4", "go1.27.5"),
            ("golang.org/x/net", "v0.62.0", "v0.64.0"),
            ("golang.org/x/crypto", "v0.59.0", "v0.60.0"),
        ):
            row = next(p for p in candidate["packages"] if p["name"] == name)
            with self.subTest(name=name):
                with patch.dict(row, version=old):
                    self.assertFalse(qualify.inventory_matches(candidate, config))
                self.assertEqual(row["version"], target)

    def test_only_approved_elf_and_passing_scan_can_export_outputs(self):
        config = "sha256:" + "1" * 64
        elf = "b" * 64
        layers = ["base"]
        source = {
            "Id": qualify.COREDNS_CONFIG,
            "RootFS": {"Layers": layers},
            "Config": {"User": "65532:65532", "Entrypoint": ["/coredns"]},
        }
        candidate = {**source, "Id": config, "RootFS": {"Layers": [*layers, "extra"]}}
        for pin, status in (
            (None, "pass"),
            ("c" * 64, "pass"),
            (elf, "inconclusive"),
            (elf, "fail"),
            (elf, "pass"),
        ):
            reports = [
                dict(database="same", findings=baseline_findings(), status="fail"),
                dict(database="same", findings=[], status=status, archive_sha256="a" * 64),
            ]
            with self.subTest(pin=pin, status=status), tempfile.TemporaryDirectory() as root:
                run = Path(root)
                (run / "candidate.id").write_text(config)
                (run / "receipt").mkdir()
                (run / "receipt/coredns.sha256").write_text(f"{elf}  /out/coredns\n")
                output = run / "outputs"
                with (
                    patch.dict(os.environ, GITHUB_OUTPUT=str(output)),
                    patch.object(qualify, "APPROVED_ELF", pin),
                    patch.object(qualify.audit, "command"),
                    patch.object(
                        qualify.audit, "inspect_image", side_effect=[None] * 3 + [source, candidate]
                    ),
                    patch.object(qualify.audit, "scanner", return_value=(0, None)),
                    patch.object(
                        qualify.audit, "snapshot", return_value={"6/vulnerability.db": "db"}
                    ),
                    patch.object(qualify, "scan_image", side_effect=reports),
                    patch.object(
                        qualify, "archive_readback", side_effect=[qualify.SOURCE_ELF, elf]
                    ),
                    redirect_stdout(io.StringIO()),
                ):
                    if status != "pass":
                        self.assertFalse(qualify.compare(run))
                        self.assertFalse(output.exists())
                    elif pin != elf:
                        with self.assertRaisesRegex(Rejected, "coredns_elf_not_approved"):
                            qualify.compare(run)
                        self.assertFalse(output.exists())
                    else:
                        self.assertTrue(qualify.compare(run))
                        self.assertEqual(
                            output.read_text().splitlines(),
                            ["config=" + config, "elf=" + elf, "archive_sha256=" + "a" * 64],
                        )

    def test_complete_candidate_observation(self):
        config = "sha256:" + "1" * 64
        original = candidate_observation(config)
        self.assertTrue(qualify.inventory_matches(original, config))
        for key, value in (("version", "UNKNOWN"), ("paths", ["/other"]), ("foundBy", "other")):
            edited = copy.deepcopy(original)
            edited["packages"][0][key] = value
            self.assertFalse(qualify.inventory_matches(edited, config))
        self.assertFalse(qualify.inventory_matches(original, qualify.COREDNS_CONFIG))
        original["packages"].pop()
        self.assertFalse(qualify.inventory_matches(original, config))

    def test_findings_and_unknown(self):
        findings = baseline_findings()
        candidate = {"status": "pass", "findings": []}
        self.assertTrue(qualify.accepted(findings, candidate))
        self.assertFalse(qualify.accepted(findings[:-1], candidate))
        for status in ("fail", "inconclusive"):
            self.assertFalse(qualify.accepted(findings, {**candidate, "status": status}))
        downgraded = {**findings[0], "severity": "Low"}
        self.assertFalse(qualify.accepted(findings, {**candidate, "findings": [downgraded]}))

    def test_final_layer_exact_bytes_and_metadata(self):
        elf = b"\x7fELF" + bytes(80)
        elf_hash = sha256(elf).hexdigest()
        for error in ("", "missing-cap", "extra-cap", "wrong-mode", "link", "duplicate", "extra"):
            with self.subTest(error=error):
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w") as layer:
                    member = tarfile.TarInfo("coredns")
                    member.size = len(elf)
                    member.mode = 0o755 if error != "wrong-mode" else 0o777
                    if error != "missing-cap":
                        attr = qualify.CAPABILITY if error != "extra-cap" else bytes(20)
                        member.pax_headers["SCHILY.xattr.security.capability"] = attr.decode()
                    if error == "link":
                        member.type = tarfile.SYMTYPE
                    layer.addfile(member, io.BytesIO(elf))
                    if error in ("duplicate", "extra"):
                        layer.addfile(tarfile.TarInfo("other" if error == "extra" else "coredns"))
                raw = buf.getvalue()
                diff_id = "sha256:" + sha256(raw).hexdigest()
                if error:
                    with self.assertRaises(Rejected):
                        qualify.read_layer(io.BytesIO(raw), diff_id, elf_hash)
                else:
                    for contents in (raw, gzip.compress(raw)):
                        self.assertEqual(
                            qualify.read_layer(io.BytesIO(contents), diff_id, elf_hash), elf_hash
                        )
                    for wrong_diff, wrong_elf in (
                        (diff_id, "0" * 64),
                        ("sha256:" + "0" * 64, elf_hash),
                    ):
                        with self.assertRaises(Rejected):
                            qualify.read_layer(io.BytesIO(raw), wrong_diff, wrong_elf)
