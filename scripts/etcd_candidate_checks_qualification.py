"""Controlled Syft/Grype and two-build fixtures for the isolated etcd producer."""

import json
import os
import runpy
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, digest
from scripts import etcd_candidate_checks as checks

COMMANDS = ("etcd", "etcdctl", "etcdutl")


class BinaryPins(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.pins = {name: digest(name.encode()) for name in COMMANDS}
        for build in ("first", "second"):
            (self.work / build).mkdir()
            for name in COMMANDS:
                (self.work / build / name).write_bytes(name.encode())

    def test_incomplete_or_unexpected_pins_refuse(self):
        for pins in ({}, {"etcd": self.pins["etcd"]}, {**self.pins, "other": "a" * 64}):
            with (
                self.subTest(pins=pins),
                patch.object(checks, "REVIEWED_SHA256", pins),
                self.assertRaisesRegex(Rejected, "unreviewed_etcd_binaries"),
            ):
                checks.verify_binaries(self.work)

    def test_each_copy_must_match_reviewed_bytes(self):
        with patch.object(checks, "REVIEWED_SHA256", self.pins):
            for build in ("first", "second"):
                for name in COMMANDS:
                    path = self.work / build / name
                    path.write_bytes(b"changed")
                    with self.subTest(build=build, name=name), self.assertRaises(Rejected):
                        checks.verify_binaries(self.work)
                    path.write_bytes(name.encode())
            checks.verify_binaries(self.work)

    def test_missing_copy_refuses(self):
        (self.work / "second/etcdctl").unlink()
        with (
            patch.object(checks, "REVIEWED_SHA256", self.pins),
            self.assertRaisesRegex(Rejected, "missing_etcd_binary"),
        ):
            checks.verify_binaries(self.work)

    def test_two_identical_unreviewed_builds_refuse(self):
        for build in ("first", "second"):
            (self.work / build / "etcd").write_bytes(b"other")
        with patch.object(checks, "REVIEWED_SHA256", self.pins), self.assertRaises(Rejected):
            checks.verify_binaries(self.work)


class ScanGates(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.scans = Path(temp.name) / "etcd-qualification/scans"
        self.scans.mkdir(parents=True)
        self.db = {
            "valid": True,
            "schemaVersion": "v6",
            "built": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
        }
        self.reports = {}
        for item in ("baseline", "candidate", *COMMANDS):
            base = item == "baseline"
            image = item in ("baseline", "candidate")
            names = COMMANDS if image else (item,)
            config = "sha256:" + digest(item.encode())
            if image:
                (self.scans / f"{item}.id").write_text(config + "\n")
            packages = []
            for module, version in (
                ("stdlib", "go1.26.11" if base else "go1.26.12"),
                ("golang.org/x/net", "v0.62.0" if base else "v0.64.0"),
                ("golang.org/x/crypto", "v0.58.0" if base else "v0.60.0"),
            ):
                paths = [
                    {"path": "/usr/local/bin/" + name if image else name}
                    for name in names
                    if not (module == "golang.org/x/crypto" and name == "etcdctl")
                ]
                if paths:
                    packages.append(
                        {
                            "id": module,
                            "type": "go-module",
                            "name": module,
                            "version": version,
                            "locations": paths,
                        }
                    )
            self.reports[item, "sbom"] = {
                "artifacts": packages,
                "descriptor": {"version": "1.54.1"},
                "source": {"type": "image" if image else "file", "metadata": {"imageID": config}},
            }
            self.reports[item, "grype"] = {
                "descriptor": {"version": "0.120.1", "db": {"status": self.db.copy()}},
                "source": {"target": {"imageID": config}},
                "matches": [
                    {
                        "artifact": packages[-1].copy(),
                        "vulnerability": {"id": "GO-2026-5932", "severity": "Unknown"},
                    }
                ]
                if base
                else [],
            }

    def write_reports(self):
        for (item, kind), data in self.reports.items():
            (self.scans / f"{item}.{kind}.json").write_text(json.dumps(data))

    def verify(self):
        self.write_reports()
        checks.verify_scans(self.scans)

    def test_workflow_entrypoint_stops_on_blocking_scan(self):
        self.reports["candidate", "grype"]["alertsByPackage"] = ["incomplete"]
        self.write_reports()
        with (
            patch.object(os, "environ", {"RUNNER_TEMP": str(self.scans.parent.parent)}),
            self.assertRaisesRegex(SystemExit, "candidate: incomplete scan"),
        ):
            runpy.run_path(checks.__file__, run_name="__main__")

    def test_successful_scans_alone_cannot_authorize_execution(self):
        self.write_reports()
        with (
            patch.object(os, "environ", {"RUNNER_TEMP": str(self.scans.parent.parent)}),
            patch("builtins.print"),
            self.assertRaisesRegex(SystemExit, "^(unreviewed_etcd_binaries|missing_etcd_binary)$"),
        ):
            runpy.run_path(checks.__file__, run_name="__main__")

    def test_standalone_scan_requires_each_module(self):
        for item in COMMANDS:
            report = self.reports[item, "sbom"]
            packages = report["artifacts"]
            for index in range(len(packages)):
                with (
                    self.subTest(item=item, module=packages[index]["name"]),
                    patch.dict(report, artifacts=packages[:index] + packages[index + 1 :]),
                    self.assertRaises(Rejected),
                ):
                    self.verify()

    def test_old_versions_fail_in_image_and_individual_files(self):
        for item in ("candidate", *COMMANDS):
            for package, version in zip(
                self.reports[item, "sbom"]["artifacts"],
                ("go1.26.11", "v0.62.0", "v0.59.0"),
                strict=False,
            ):
                with (
                    self.subTest(item=item, version=version),
                    patch.dict(package, version=version),
                    self.assertRaises(Rejected),
                ):
                    self.verify()

    def test_missing_coverage_and_unexpected_linkage(self):
        for item in ("baseline", "candidate", *COMMANDS):
            for package in self.reports[item, "sbom"]["artifacts"]:
                with (
                    self.subTest(item=item, module=package["name"]),
                    patch.dict(package, locations=package["locations"][1:]),
                    self.assertRaises(Rejected),
                ):
                    self.verify()
        packages = self.reports["etcdctl", "sbom"]["artifacts"]
        packages.append(self.reports["etcd", "sbom"]["artifacts"][-1])
        with self.assertRaises(Rejected):
            self.verify()

    def test_control_and_scan_completeness_are_mandatory(self):
        report = self.reports["candidate", "grype"]
        db = report["descriptor"]["db"]["status"]
        for target, change in (
            (self.reports["baseline", "grype"], {"matches": []}),
            (self.reports["baseline", "grype"]["matches"][0]["artifact"], {"version": "other"}),
            (report, {"ignoredMatches": [{}]}),
            (report, {"alertsByPackage": ["incomplete"]}),
            (report["source"]["target"], {"imageID": "other"}),
            (db, {"valid": False}),
            (db, {"schemaVersion": "other"}),
            (db, {"built": (datetime.now(UTC) - timedelta(days=6)).isoformat()}),
        ):
            with (
                self.subTest(change=change),
                patch.dict(target, change),
                self.assertRaises(Rejected),
            ):
                self.verify()

    def test_severity_and_advisory_alias(self):
        for item in ("candidate", *COMMANDS):
            package = self.reports[item, "sbom"]["artifacts"][0]
            match = {
                "artifact": package.copy(),
                "vulnerability": {"id": "test", "severity": "Medium"},
            }
            with patch.dict(self.reports[item, "grype"], matches=[match]):
                self.verify()
                for severity in ("Unknown", "High", "Critical"):
                    with (
                        self.subTest(item=item, severity=severity),
                        patch.dict(match["vulnerability"], severity=severity),
                        self.assertRaises(Rejected),
                    ):
                        self.verify()
                match["relatedVulnerabilities"] = [{"id": "GO-2026-5932"}]
                with self.assertRaises(Rejected):
                    self.verify()
