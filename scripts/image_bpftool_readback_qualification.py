"""Offline readback of bpftool scan evidence and its fixed-version control."""

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import scripts
from mlsecops.contracts import Rejected, canonical, digest, now
from scripts import image_bpftool_materials as materials
from scripts import image_bpftool_scan as scan
from scripts import image_cilium_agent_inventory as agent
from scripts.image_audit_contract import GRYPE_VERSION, SYFT_VERSION

THRESHOLD = b"[test] ERROR discovered vulnerabilities at or above the severity threshold\n"
FIXED = "2.39-0ubuntu8.4"


def file_hash(path):
    return digest(path.read_bytes())


class ReadbackTests(unittest.TestCase):
    def setUp(self):
        for target in (
            "subprocess.Popen",
            "urllib.request.urlopen",
            "socket.socket",
            "socket.getaddrinfo",
            "sqlite3.connect",
            "sqlite3.dbapi2.connect",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(target)))
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run, self.cache = self.tmp / "run", self.tmp / "cache"
        self.root = self.tmp / "input"
        (self.root / "etc").mkdir(parents=True)
        (self.root / "etc/os-release").write_bytes(b'ID=ubuntu\nVERSION_ID="24.04"\n')
        self.enterContext(patch.object(materials, "prepare", return_value=self.root))
        self.mapping = {"uncovered_native_applications": agent._native_gaps()}
        self.db = {"built": now(), "schema_version": "v6.1.10"}
        self.files = {"6/vulnerability.db": digest(b"database"), "6/import.json": digest(b"{}")}
        self.sbom, self.report = self.pair("materials", materials.PACKAGES, THRESHOLD)
        self.fixed, self.clean = self.pair(
            "reference", {"libc6-dev": ("glibc", FIXED)}, b"[test] INFO ok\n"
        )
        self.audit = SimpleNamespace(
            SYFT_IMAGE="test-syft",
            GRYPE_IMAGE="test-grype",
            LIMIT=65536,
            scanner=Mock(
                side_effect=[(0, self.sbom), (2, self.report), (0, self.fixed), (0, self.clean)]
            ),
            file_hash=file_hash,
            snapshot=Mock(return_value=self.files.copy()),
        )
        # Both entry points import this adapter lazily. Never load a real scanner runner.
        self.enterContext(patch.object(scripts, "image_audit", self.audit, create=True))

    def pair(self, role, packages, log):
        artifacts = [
            dict(
                id=f"pkg-{name}",
                name=name,
                version=version,
                type="deb",
                foundBy="dpkg-db-cataloger",
                metadata=dict(architecture="amd64", source=source, sourceVersion=version),
                locations=[{"path": "/var/lib/dpkg/status"}],
            )
            for name, (source, version) in packages.items()
        ]
        sbom = {
            "descriptor": {"name": "syft", "version": SYFT_VERSION},
            "source": {"type": "directory", "metadata": {"path": "/input"}},
            "distro": {"id": "ubuntu", "versionID": "24.04"},
            "artifacts": artifacts,
        }
        status = {
            "built": self.db["built"],
            "schemaVersion": self.db["schema_version"],
            "valid": True,
        }
        report = {
            "descriptor": {"name": "grype", "version": GRYPE_VERSION, "db": {"status": status}},
            "source": {"type": "directory", "target": "/input"},
            "distro": {"name": "ubuntu", "version": "24.04"},
            "matches": [],
        }
        if role == "materials":
            pkg = next(p for p in artifacts if p["name"] == "libc6-dev")
            report["matches"].append(
                {
                    "artifact": {k: pkg[k] for k in ("id", "name", "version", "type")},
                    "vulnerability": {
                        "namespace": scan.NAMESPACE,
                        "id": "CVE-2025-0395",
                        "severity": "High",
                        "fix": {"state": "fixed", "versions": [FIXED]},
                    },
                }
            )
        inventory = self.tmp / f"{role}-packages.json"
        result = self.tmp / f"{role}-ubuntu.json"
        inventory.write_bytes(canonical(sbom) + b"\n")
        result.write_bytes(canonical(report) + b"\n")
        result.with_suffix(".log").write_bytes(log)
        return inventory, result

    def collect(self):
        return scan.collect(self.run, self.cache, self.files, self.db)

    def test_failed_syft_stops_before_grype(self):
        self.audit.scanner.side_effect = [(1, self.sbom)]
        with self.assertRaisesRegex(Rejected, "^bpftool_syft_failed$"):
            self.collect()
        self.audit.scanner.assert_called_once()
        self.assertEqual(self.output.getvalue(), "")

    def test_sbom_changed_during_grype(self):
        original = file_hash(self.sbom)

        def replies():
            yield 0, self.sbom
            self.sbom.write_bytes(b"{}")
            yield 2, self.report

        self.audit.scanner.side_effect = replies()
        with self.assertRaisesRegex(Rejected, "^bpftool_sbom_changed$"):
            self.collect()
        self.assertEqual(json.loads(self.output.getvalue())["sbom_sha256"], original)

    def test_grype_failure_or_unexpected_diagnostic(self):
        for code, log, reason in (
            (1, b"", "noble_exit_mismatch"),
            (0, THRESHOLD, "grype_diagnostic"),
            (2, THRESHOLD + b"[test] WARN incomplete", "grype_diagnostic"),
            (2, THRESHOLD.rstrip() + b" extra", "grype_diagnostic"),
            (2, b"[test] FATAL stopped", "grype_diagnostic"),
            (2, b"[test] PANIC stopped", "grype_diagnostic"),
        ):
            with self.subTest(code=code, log=log):
                self.report.with_suffix(".log").write_bytes(log)
                self.audit.scanner.side_effect = [(0, self.sbom), (code, self.report)]
                with self.assertRaisesRegex(Rejected, f"^bpftool_{reason}$"):
                    scan.scan(
                        self.tmp, "materials", self.root, self.cache, materials.PACKAGES, self.db
                    )

    def test_missing_control_log(self):
        self.clean.with_suffix(".log").unlink()
        with self.assertRaisesRegex(Rejected, "^artifact_unavailable$"):
            self.collect()

    def test_malformed_grype_report(self):
        self.report.write_bytes(b'{"matches":')
        with self.assertRaisesRegex(Rejected, "^invalid_json$"):
            self.collect()

    def test_incomplete_package_set(self):
        sbom = json.loads(self.sbom.read_bytes())
        sbom["artifacts"].pop()
        self.sbom.write_bytes(canonical(sbom))
        with self.assertRaisesRegex(Rejected, "^bpftool_noble_package_set$"):
            self.collect()

    def test_partial_match_and_invalid_fix(self):
        sbom = json.loads(self.sbom.read_bytes())
        report = json.loads(self.report.read_bytes())
        match = report["matches"][0]
        vuln = match["vulnerability"]
        for target, change, reason in (
            (match["artifact"], {"version": FIXED}, "match"),
            (vuln, {"id": "CVE-2025-0395x"}, "match"),
            (vuln, {"severity": "high"}, "match"),
            (vuln["fix"], {"state": False}, "fix"),
            (vuln["fix"], {"versions": FIXED}, "fix"),
            (vuln["fix"], {"versions": [FIXED, None]}, "fix"),
            (vuln["fix"], {"versions": [FIXED, "bad version"]}, "fix"),
        ):
            with self.subTest(change=change), patch.dict(target, change):
                with self.assertRaisesRegex(Rejected, f"^bpftool_noble_{reason}_mismatch$"):
                    scan.assess(sbom, report, 2, materials.PACKAGES, self.db)

    def test_wrong_or_duplicate_observed_version(self):
        observed = {
            "id": scan.ADVISORY,
            "package": "libc6-dev",
            "installed": FIXED,
            "fix": {"state": "fixed", "versions": [FIXED]},
        }
        original = dict(observed, installed="2.39-0ubuntu8.3")
        for rows in ([observed], [original, original]):
            with (
                self.subTest(rows=rows),
                self.assertRaisesRegex(Rejected, "^bpftool_noble_version_control_failed$"),
            ):
                scan.control(rows, [])

    def test_advisory_still_present_on_fixed_version(self):
        reference = json.loads(self.clean.read_bytes())
        match = json.loads(self.report.read_bytes())["matches"][0]
        match["artifact"]["version"] = FIXED
        match["vulnerability"]["severity"] = "Medium"
        reference["matches"].append(match)
        self.clean.write_bytes(canonical(reference))
        with self.assertRaisesRegex(Rejected, "^bpftool_noble_version_control_failed$"):
            self.collect()

    def test_reference_used_another_database(self):
        report = json.loads(self.clean.read_bytes())
        report["descriptor"]["db"]["status"]["schemaVersion"] = "v6.1.11"
        self.clean.write_bytes(canonical(report))
        with self.assertRaisesRegex(Rejected, "^bpftool_noble_scan_binding$"):
            self.collect()

    def test_partial_snapshot_match_after_both_scans(self):
        self.audit.snapshot.return_value.pop("6/import.json")
        with self.assertRaisesRegex(Rejected, "^bpftool_db_changed$"):
            self.collect()
        self.assertEqual(self.audit.scanner.call_count, 4)
        self.audit.snapshot.assert_called_once_with(self.cache)

    def test_changed_database_with_unchanged_metadata(self):
        self.audit.snapshot.return_value["6/vulnerability.db"] = digest(b"replacement")
        with self.assertRaisesRegex(Rejected, "^bpftool_db_changed$"):
            self.collect()

    def test_fixed_control_cannot_reuse_old_package(self):
        self.fixed.write_bytes(self.sbom.read_bytes())
        with self.assertRaisesRegex(Rejected, "^bpftool_noble_package_mismatch$"):
            self.collect()

    def test_readback_rejects_inconsistent_receipt(self):
        receipt = self.collect()
        actual = receipt["materials"]
        fixed = receipt["fixed_metadata_control"]
        for target, change, reason in (
            (receipt, {"database": {}}, "static_subject_mismatch"),
            (fixed, {"log_sha256": "bad"}, "scan_evidence_mismatch"),
            (fixed, {"sbom_sha256": actual["sbom_sha256"]}, "control_input_reused"),
            (receipt["findings"][0], {"source_package": "other"}, "static_coordinate_mismatch"),
            (receipt["findings"][0], {"severity": "absent"}, "static_coordinate_mismatch"),
            (actual, {"exit_code": 0}, "static_exit_mismatch"),
            (receipt["version_control"], {"fixed_matches": 1}, "control_readback_mismatch"),
        ):
            with self.subTest(change=change), patch.dict(target, change):
                with self.assertRaisesRegex(Rejected, f"^bpftool_{reason}$"):
                    scan.verified_findings(receipt, self.mapping, self.db)

    def test_collect_binds_both_inputs_to_retained_bytes(self):
        receipt = self.collect()
        self.assertIs(receipt["release_ready"], False)
        self.assertEqual(receipt["db_sha256"], self.files["6/vulnerability.db"])
        self.assertEqual(receipt["packages"], {k: list(v) for k, v in materials.PACKAGES.items()})
        self.assertEqual(
            receipt["version_control"],
            {
                "advisory": "CVE-2025-0395",
                "package": "libc6-dev",
                "observed_version": "2.39-0ubuntu8.3",
                "observed_matches": 1,
                "fixed_version": FIXED,
                "fixed_matches": 0,
            },
        )
        rows = scan.verified_findings(receipt, self.mapping, self.db)
        self.assertEqual(
            [(row["id"], row["severity"]) for row in rows], [("CVE-2025-0395", "High")]
        )
        reference = self.run / "fixed-control"
        self.assertEqual(
            (reference / "etc/os-release").read_bytes(), (self.root / "etc/os-release").read_bytes()
        )
        status = (reference / "var/lib/dpkg/status").read_text(encoding="utf-8")
        self.assertEqual(
            status.splitlines(),
            [
                "Package: libc6-dev",
                "Status: install ok installed",
                "Architecture: amd64",
                "Source: glibc",
                f"Version: {FIXED}",
                "Description: controlled fixed-version metadata",
                "",
            ],
        )
        events = []
        calls = []
        for role, key, root, sbom, report, code in (
            ("materials", "materials", self.root, self.sbom, self.report, 2),
            ("reference", "fixed_metadata_control", reference, self.fixed, self.clean, 0),
        ):
            hashes = {"sbom_sha256": file_hash(sbom), "grype_sha256": file_hash(report)}
            events.append({"scope": "bpftool-scanner-input", "role": role, "exit": code, **hashes})
            self.assertEqual(
                receipt[key],
                {
                    **hashes,
                    "log_sha256": file_hash(report.with_suffix(".log")),
                    "exit_code": code,
                },
            )
            calls.extend(
                [
                    call(
                        self.run,
                        role + "-packages",
                        self.audit.SYFT_IMAGE,
                        [
                            "dir:/input",
                            "--override-default-catalogers",
                            "dpkg-db-cataloger",
                            "-o",
                            "syft-json",
                        ],
                        [(root, "/input", False)],
                    ),
                    call(
                        self.run,
                        role + "-ubuntu",
                        self.audit.GRYPE_IMAGE,
                        ["sbom:/input/sbom.json", "--fail-on", "high", "-o", "json", "-v"],
                        [(sbom, "/input/sbom.json", False), (self.cache, "/cache", False)],
                    ),
                ]
            )
        self.assertEqual([json.loads(line) for line in self.output.getvalue().splitlines()], events)
        self.assertEqual(self.audit.scanner.call_args_list, calls)
        self.audit.snapshot.assert_called_once_with(self.cache)
