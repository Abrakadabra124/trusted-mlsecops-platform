import copy
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops.contracts import Rejected, read_json, write_json
from scripts import image_audit, image_node_openssl, install_ci_tools
from scripts import image_node_candidate as candidate

BASE_CONFIG = "sha256:816692b104dfc1ccc2bf183a2c61bf5d40c8fbc232dd5c71210f4d71f622061d"


class NodeCandidateContracts(unittest.TestCase):
    def test_isolated_release_and_stock_kind_pins(self):
        pins = candidate.PINS
        self.assertEqual(pins["kubernetes"], "v1.36.8")
        self.assertEqual(pins["kubernetes_commit"], "1abd67dc4ffb0df7ceec088d2235ed34f0e2f398")
        self.assertEqual(
            pins["archive_url"],
            "https://dl.k8s.io/release/v1.36.8/kubernetes-server-linux-amd64.tar.gz",
        )
        self.assertEqual(
            pins["archive_sha256"],
            "c0cf933a34c31d39c30a5201730bb4841d74e8e577f7dcadf4178c797bbc845d",
        )
        self.assertEqual(candidate.IMAGES["candidate"], "trusted-mlsecops:node-v1.36.8-candidate")
        self.assertEqual(pins["kind"], "v0.33.0")
        self.assertEqual(
            install_ci_tools.TOOLS["kind"][:2],
            (
                f"https://github.com/kubernetes-sigs/kind/releases/download/{pins['kind']}/kind-linux-amd64",
                "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d",
            ),
        )
        self.assertEqual(
            pins["base"],
            "kindest/base:v20260820-69b56db7@sha256:8098fa3cae05bc15d9c4b93a566d19e1f8e65a25e26ebeb993b6cb41142cf791",
        )
        self.assertEqual(
            candidate.IMAGES["baseline"],
            "kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed",
        )
        self.assertIn("/v1.36.4/", install_ci_tools.TOOLS["kubectl"][0])
        candidate.materials(Path(__file__).resolve().parents[1])

    def test_candidate_scope_cannot_mix_with_runtime_or_other_candidates(self):
        for options in ({"runtime_state": Path("unused")}, {"include_candidates": True}):
            with (
                patch.object(image_audit.shutil, "disk_usage") as disk,
                self.assertRaises(Rejected),
            ):
                image_audit.audit(Path("unused"), include_node_candidate=True, **options)
            disk.assert_not_called()

    def test_hosted_build_binds_verified_archive_and_preserves_runtime_pin(self):
        before_build = {
            "dirty": "node_candidate_clean_checkout_required",
            "disk": "node_candidate_disk_headroom_required",
            "kind": "node_candidate_kind_version_mismatch",
            "kind-prefix": "node_candidate_kind_version_mismatch",
            "archive": "node_candidate_archive_digest_mismatch",
            "changed-before-build": "node_candidate_archive_digest_mismatch",
            "base": "node_candidate_base_config_mismatch",
        }
        scenarios = {
            "clean": None,
            **before_build,
            "source": "node_candidate_materials_changed",
            "bytes": "node_candidate_materials_changed",
            "build": "controlled_build_failure",
            "baseline": "node_candidate_config_mismatch",
            "same-node": "node_candidate_config_mismatch",
            "same-base": "node_candidate_config_mismatch",
        }
        for scenario, reason in scenarios.items():
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                calls = []
                payload = b"controlled verified archive"

                def command(arguments, **kwargs):
                    calls.append(arguments)
                    if "--porcelain" in arguments:
                        return " M file" if scenario == "dirty" else ""
                    if arguments == ["kind", "version"]:
                        if scenario == "kind-prefix":
                            return "kind v0.33.01"
                        return (
                            "kind v0.33.0 go1.26 linux/amd64"
                            if scenario != "kind"
                            else "kind v0.32.0"
                        )
                    if (
                        scenario == "changed-before-build"
                        and arguments[-1] == candidate.PINS["base"]
                    ):
                        (archive,) = root.glob(".runtime/node-candidate/*/*.tar.gz")
                        archive.write_bytes(b"changed")
                    if arguments[:3] == ["kind", "build", "node-image"]:
                        if scenario == "build":
                            raise Rejected("controlled_build_failure")
                        if scenario == "bytes":
                            Path(arguments[-1]).write_bytes(b"changed")
                    return "a" * 40

                def inspect(reference):
                    if reference == candidate.PINS["base"] and scenario != "base":
                        return {"Id": BASE_CONFIG}
                    if reference == candidate.IMAGES["baseline"] and scenario != "baseline":
                        return {"Id": image_node_openssl.CONFIG}
                    if reference == candidate.IMAGES["candidate"]:
                        if scenario == "same-node":
                            return {"Id": image_node_openssl.CONFIG}
                        if scenario == "same-base":
                            return {"Id": BASE_CONFIG}
                    return {"Id": "sha256:" + hashlib.sha256(reference.encode()).hexdigest()}

                with (
                    patch.object(candidate.platform, "system", return_value="Linux"),
                    patch.object(candidate.platform, "machine", return_value="x86_64"),
                    patch.dict(
                        candidate.os.environ,
                        {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
                    ),
                    patch.object(
                        candidate.shutil,
                        "disk_usage",
                        return_value=SimpleNamespace(
                            free=1 if scenario == "disk" else 20 * 1024**3
                        ),
                    ),
                    patch.object(
                        candidate,
                        "materials",
                        side_effect=[
                            "f" * 64,
                            "e" * 64 if scenario == "source" else "f" * 64,
                            "f" * 64,
                        ],
                    ),
                    patch.object(candidate, "command", side_effect=command),
                    patch.dict(candidate.PINS, archive_sha256=hashlib.sha256(payload).hexdigest()),
                    patch.object(candidate, "inspect_image", side_effect=inspect),
                    patch.object(
                        candidate.urllib.request,
                        "urlopen",
                        return_value=io.BytesIO(b"wrong" if scenario == "archive" else payload),
                    ) as fetch,
                ):
                    if scenario == "clean":
                        result = candidate.build(root)
                        self.assertEqual(result["status"], "pass")
                        self.assertFalse(result["release_ready"])
                        fetch.assert_called_once_with(candidate.PINS["archive_url"], timeout=90)
                    else:
                        with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                            candidate.build(root)
                        if (root / candidate.REPORT).exists():
                            self.assertEqual(
                                read_json(root / candidate.REPORT)["status"], "inconclusive"
                            )
                builds = [c for c in calls if c[:3] == ["kind", "build", "node-image"]]
                self.assertEqual(len(builds), 0 if scenario in before_build else 1)
                if scenario == "clean":
                    for flag, value in {
                        "--base-image": candidate.PINS["base"],
                        "--image": candidate.IMAGES["candidate"],
                        "--arch": "amd64",
                        "--type": "file",
                    }.items():
                        self.assertEqual(builds[0][builds[0].index(flag) + 1], value)
                    self.assertEqual(
                        Path(builds[0][-1]).name, "kubernetes-server-linux-amd64.tar.gz"
                    )
                self.assertFalse(any("create" in c or "delete" in c for c in calls))

    def test_materials_change_when_recipe_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in (
                "scripts/image_node_candidate.py",
                "scripts/install_ci_tools.py",
                "infra/kind.yaml",
            ):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"pinned material")
            config = root / "infra/kind.yaml"
            baseline = f"    image: {candidate.IMAGES['baseline']}\n"
            config.write_text(baseline)
            with patch.object(candidate, "source_fingerprint", return_value="f" * 64):
                before = candidate.materials(root)
                config.write_text(baseline + "# changed\n")
                self.assertNotEqual(before, candidate.materials(root))
                for invalid in (
                    "",
                    baseline * 2,
                    baseline.replace("1.36.4", "1.36.8"),
                    baseline[:-3] + "00",
                ):
                    config.write_text(invalid)
                    with self.subTest(config=invalid), self.assertRaisesRegex(Rejected, "baseline"):
                        candidate.materials(root)

    def test_download_checks_bytes_and_never_overwrites_existing_file(self):
        payload = b"verified archive bytes"
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "archive.tar.gz"
            with patch.object(
                candidate.urllib.request, "urlopen", return_value=io.BytesIO(payload)
            ):
                candidate.download(target, hashlib.sha256(payload).hexdigest())
            self.assertEqual(target.read_bytes(), payload)
            with self.assertRaises(FileExistsError):
                candidate.download(target, hashlib.sha256(payload).hexdigest())

    def test_mismatch_oversize_and_truncation_fail_before_build(self):
        for payload, expected, limit in (
            (b"wrong", "0" * 64, 100),
            (b"oversized", hashlib.sha256(b"oversized").hexdigest(), 3),
            (b"", hashlib.sha256(b"expected").hexdigest(), 100),
        ):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as temporary:
                with patch.object(
                    candidate.urllib.request, "urlopen", return_value=io.BytesIO(payload)
                ):
                    with self.assertRaises(Rejected):
                        candidate.download(Path(temporary) / "archive", expected, limit)

    def test_non_hosted_or_wrong_platform_never_calls_runtime(self):
        for system, machine, environment in (
            ("Windows", "AMD64", {}),
            ("Linux", "x86_64", {}),
            ("Linux", "aarch64", {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}),
            ("Linux", "x86_64", {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}),
        ):
            with (
                patch.object(candidate.platform, "system", return_value=system),
                patch.object(candidate.platform, "machine", return_value=machine),
                patch.dict(candidate.os.environ, environment, clear=True),
                patch.object(candidate, "command") as command,
                self.assertRaises(Rejected),
            ):
                candidate.build(Path("unused"))
            command.assert_not_called()

    def fixture(self, root):
        report = {
            "status": "pass",
            "scope": "node-candidate-build-only",
            "release_ready": False,
            "materials": candidate.PINS,
            "source_materials": "f" * 64,
            "source_revision": "a" * 40,
            "base_config_id": BASE_CONFIG,
            "images": {
                role: {
                    "reference": reference,
                    "config_id": image_node_openssl.CONFIG
                    if role == "baseline"
                    else "sha256:" + "2" * 64,
                }
                for role, reference in candidate.IMAGES.items()
            },
        }
        write_json(root / candidate.REPORT, report)
        return report

    def test_binding_accepts_only_exact_current_images_and_materials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = self.fixture(root)
            images = {
                item["reference"]: {"Id": item["config_id"]} for item in report["images"].values()
            }
            images[candidate.PINS["base"]] = {"Id": BASE_CONFIG}
            with (
                patch.object(candidate, "materials", return_value="f" * 64),
                patch.object(candidate, "command", return_value="a" * 40),
                patch.object(candidate, "inspect_image", side_effect=images.__getitem__),
            ):
                self.assertEqual(candidate.validate(root), report)
                with patch.dict(images, {candidate.PINS["base"]: {"Id": "sha256:" + "f" * 64}}):
                    with self.assertRaises(Rejected):
                        candidate.validate(root)
                for mutate in (
                    lambda r: r.update(status="inconclusive"),
                    lambda r: r.update(release_ready=True),
                    lambda r: r.update(scope="release"),
                    lambda r: r.update(source_materials="e" * 64),
                    lambda r: r.update(source_revision="b" * 40),
                    lambda r: r.pop("base_config_id"),
                    lambda r: r.update(base_config_id=image_node_openssl.CONFIG),
                    lambda r: r["materials"].update(kubernetes="v1.36.6"),
                    lambda r: r["materials"].update(kubernetes_commit="a" * 40),
                    lambda r: r["materials"].update(
                        archive_url=candidate.ARCHIVE_URL.replace("1.36.8", "1.36.6")
                    ),
                    lambda r: r["materials"].update(
                        archive_sha256="702d6529b5eb7bfb919dab3542cd420ccf316fca6aa7c506b69169bd12b26a7c"
                    ),
                    lambda r: r["materials"].update(archive_sha256="0" * 64),
                    lambda r: r["materials"].update(base="kindest/base:latest"),
                    lambda r: r["images"].pop("baseline"),
                    lambda r: r["images"]["baseline"].update(config_id=BASE_CONFIG),
                    lambda r: r["images"]["candidate"].update(
                        reference="trusted-mlsecops:node-v1.36.6-candidate"
                    ),
                    lambda r: r["images"]["candidate"].update(reference="other:latest"),
                    lambda r: r["images"]["candidate"].update(config_id="sha256:" + "f" * 64),
                    lambda r: r.pop("scope"),
                    lambda r: r.update(images=None),
                ):
                    forged = copy.deepcopy(report)
                    mutate(forged)
                    write_json(root / candidate.REPORT, forged)
                    with self.subTest(mutation=mutate), self.assertRaises(Rejected):
                        candidate.validate(root)


if __name__ == "__main__":
    unittest.main()
