import copy
import unittest
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

from mlsecops.contracts import Rejected
from scripts import image_bpftool_materials as materials
from scripts import image_bpftool_scan as scan
from scripts import image_cilium_agent_inventory as agent
from scripts.image_audit_contract import GRYPE_VERSION, SYFT_VERSION


class NobleScanTests(unittest.TestCase):
    def setUp(self):
        stamp = datetime.now(UTC).isoformat()
        self.expected = {"libc6-dev": ("glibc", "2.39-0ubuntu8.3")}
        self.database = {"built": stamp, "schema_version": "v6.1.10"}
        self.pkg = dict(
            id="abcdef",
            name="libc6-dev",
            version="2.39-0ubuntu8.3",
            type="deb",
            foundBy="dpkg-db-cataloger",
            metadata=dict(architecture="amd64", source="glibc", sourceVersion=""),
            locations=[{"path": "/var/lib/dpkg/status"}],
        )
        self.sbom = {
            "descriptor": {"name": "syft", "version": SYFT_VERSION},
            "artifacts": [self.pkg],
            "distro": {"id": "ubuntu", "versionID": "24.04"},
            "source": {"type": "directory", "metadata": {"path": "/input"}},
        }
        self.match = {
            "artifact": {k: self.pkg[k] for k in ("id", "name", "version", "type")},
            "vulnerability": {
                "id": "CVE-2025-0395",
                "namespace": "ubuntu:distro:ubuntu:24.04",
                "severity": "Medium",
                "fix": {"state": "fixed", "versions": ["2.39-0ubuntu8.4"]},
            },
        }
        self.report = {
            "descriptor": {
                "name": "grype",
                "version": GRYPE_VERSION,
                "db": {"status": {"schemaVersion": "v6.1.10", "built": stamp, "valid": True}},
            },
            "source": {"type": "directory", "target": "/input"},
            "distro": {"name": "ubuntu", "version": "24.04"},
            "matches": [self.match],
        }

    def result(self):
        return scan.assess(self.sbom, self.report, 0, self.expected, self.database)

    def assert_binding_rejected(self, mapping):
        receipt = MagicMock(spec=dict)
        with self.assertRaisesRegex(Rejected, "^bpftool_static_subject_mismatch$"):
            scan.verified_findings(receipt, mapping, self.database)
        self.assertEqual(receipt.mock_calls, [])

    def test_invalid_donor_rejected_before_reading_receipt(self):
        donor = next(
            g for g in agent._native_gaps() if g["binary_path"] == "/usr/local/bin/bpftool"
        )
        source = donor["source_manifest"]
        other = dict(donor, source_manifest=source.split("@")[0] + "@sha256:" + "0" * 64)
        with self.subTest(case="missing list"):
            self.assert_binding_rejected({})
        cases = {
            "invalid list": None,
            "invalid entry": [None, donor],
            "missing entry": [],
            "wrong path": [dict(donor, binary_path="/bpftool")],
            "wrong hash": [dict(donor, binary_sha256="0" * 64)],
            "wrong digest": [other],
            "wrong registry": [
                dict(donor, source_manifest=source.replace("quay.io", "example.invalid"))
            ],
            "duplicate": [donor, donor.copy()],
            "conflicting duplicate": [donor, other],
        }
        for key in ("binary_path", "binary_sha256", "source_manifest"):
            incomplete = donor.copy()
            del incomplete[key]
            cases["missing " + key] = [incomplete]
        for case, gaps in cases.items():
            with self.subTest(case=case):
                self.assert_binding_rejected({"uncovered_native_applications": gaps})

    def test_inventory_must_agree_with_donor_reader_pins(self):
        mapping = {"uncovered_native_applications": agent._native_gaps()}
        for key, value in (
            ("_REGISTRY", "https://example.invalid/v2/cilium/cilium-bpftool/"),
            ("_MANIFEST", "0" * 64),
            ("BINARY_SHA256", "0" * 64),
        ):
            with self.subTest(key=key), patch.object(materials, key, value):
                self.assert_binding_rejected(mapping)

    def test_receipt_requires_the_pinned_binary(self):
        mapping = {"uncovered_native_applications": agent._native_gaps()}
        for receipt in ({}, {"binary_sha256": "0" * 64}):
            with (
                self.subTest(receipt=receipt),
                self.assertRaisesRegex(Rejected, "subject_mismatch"),
            ):
                scan.verified_findings(receipt, mapping, self.database)

    def test_cilium_native_gaps_accept_bound_receipt_without_granting_coverage(self):
        mapping = {
            "uncovered_native_applications": agent._native_gaps(),
            "application_coverage_complete": False,
        }
        findings = self.result()
        evidence = {
            "exit_code": 0,
            "sbom_sha256": "b" * 64,
            "grype_sha256": "c" * 64,
            "log_sha256": "d" * 64,
        }
        receipt = {
            "scope": "static-build-inputs-ubuntu-noble",
            "binary_sha256": materials.BINARY_SHA256,
            "release_ready": False,
            "database": self.database,
            "db_sha256": "a" * 64,
            "packages": {k: list(v) for k, v in materials.PACKAGES.items()},
            "materials": evidence,
            "fixed_metadata_control": dict(evidence, sbom_sha256="e" * 64),
            "version_control": scan.control(findings, []),
            "findings": findings,
        }
        self.assertEqual(scan.verified_findings(receipt, mapping, self.database), findings)
        self.assertEqual(mapping["uncovered_native_applications"], agent._native_gaps())
        self.assertIs(mapping["application_coverage_complete"], False)
        self.assertIs(receipt["release_ready"], False)

    def test_findings_are_bound_to_source_package_and_exact_revision(self):
        findings = self.result()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_package"], "glibc")
        self.assertEqual(findings[0]["installed"], "2.39-0ubuntu8.3")
        proof = scan.control(findings, [])
        self.assertEqual(proof["observed_matches"], 1)
        self.assertEqual(proof["fixed_matches"], 0)

    def test_changed_evidence_rejected(self):
        for change in (
            lambda: self.sbom["artifacts"].append(self.pkg),
            lambda: self.pkg["metadata"].update(architecture="arm64"),
            lambda: self.pkg["metadata"].update(source="other"),
            lambda: self.pkg["metadata"].update(sourceVersion="9:2.39"),
            lambda: self.sbom["distro"].update(id="debian"),
            lambda: self.report["distro"].update(version="22.04"),
            lambda: self.match["artifact"].update(id="unknown"),
            lambda: self.match["vulnerability"].update(namespace="nvd:cpe"),
            lambda: self.report.update(ignoredMatches=[self.match]),
            lambda: self.match["vulnerability"].update(severity="High"),
            lambda: self.report["descriptor"]["db"]["status"].update(valid=False),
        ):
            self.setUp()
            change()
            with self.assertRaises(Rejected):
                self.result()

    def test_control_both_sides_required(self):
        findings = self.result()
        wrong_fix = copy.deepcopy(findings)
        wrong_fix[0]["fix"]["versions"] = ["2.39"]
        for old, new in (([], []), (wrong_fix, []), (findings, findings)):
            with self.assertRaises(Rejected):
                scan.control(old, new)
