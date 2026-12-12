"""Verify the comparison fails closed before touching any infrastructure."""

import os
import unittest
from unittest.mock import patch

from mlsecops.contracts import Rejected
from scripts import kubectl_pair as pair


class ClientComparison(unittest.TestCase):
    def test_refuse_local_start(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(SystemExit):
            pair.main()

    def test_go_sources_are_complete(self):
        files = {"same.go": "a", "pkg/other.go": "b"}
        for changed in (
            {},
            {"same.go": "a"},
            dict(files, extra="x"),
            dict(files, **{"same.go": "x"}),
        ):
            with self.subTest(changed=changed), self.assertRaises(Rejected):
                pair.compare_sources(files, changed)
        self.assertEqual(pair.compare_sources(files, files)["files"], 2)

    def test_missing_staged_module_or_wrong_version_cannot_pass(self):
        results = [
            {"module": name, "version": pair.STAGED, "status": "pass", "findings": []}
            for name in pair.inv.MODULES
        ]
        for invalid in (
            results[:-1],
            results[:-1] + results[:1],
            [dict(results[0], version="v0.36.4"), *results[1:]],
        ):
            with self.subTest(length=len(invalid)), self.assertRaises(Rejected):
                pair.decision({}, invalid)
        self.assertEqual(pair.decision({}, results), "diagnostic-clear")
        self.assertEqual(pair.decision({"Unknown": 1}, results), "inconclusive")
        self.assertEqual(pair.decision({"High": 1}, results), "fail")
        results[1].update(status="fail", findings=[{"severity": "Critical"}])
        self.assertEqual(pair.decision({}, results), "fail")

    def test_changed_binary_does_not_run(self):
        with (
            patch.object(pair.audit, "file_hash", return_value="1" * 64),
            self.assertRaises(Rejected),
        ):
            pair.candidate_info("path")

    def test_clock_and_control_database_are_checked(self):
        with (
            patch.object(pair.scan, "raw_report", return_value={}),
            patch.object(pair.scan, "scanner", return_value=(0, "file")),
            self.assertRaises(Rejected),
        ):
            pair.control_database(None, None)
