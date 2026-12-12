"""Offline contracts for the isolated kubectl rebuild."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected
from scripts import kubectl_rebuild as rebuild


class RebuildTests(unittest.TestCase):
    def test_refuse_local_before_download(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(SystemExit):
            rebuild.main()

    def test_reject_incomplete_or_reassigned_modules(self):
        rows = rebuild.lock()
        for bad in (
            rows[:-1],
            [rows[0], *rows[:-1]],
            [dict(rows[0], version="v0.63.0"), *rows[1:]],
            [dict(rows[0], name="../path"), *rows[1:]],
        ):
            with self.assertRaises(Rejected):
                rebuild.verify_lock(bad)

    def test_require_the_independent_build_before_scanning(self):
        for k in rebuild.REBUILD:
            with self.subTest(field=k), self.assertRaises(Rejected):
                rebuild.pinned({**rebuild.REBUILD, k: "0" * 64})
        rebuild.pinned(dict(rebuild.REBUILD))

    def test_scanner_gets_a_fresh_root_even_after_the_go_build(self):
        class ScannerReached(Exception):
            pass

        def built(path, report):
            (path / "cache").mkdir()
            report.update(rebuild.REBUILD)
            return path / "client", {}

        def scan(path, report):
            (path / "cache").mkdir()
            raise ScannerReached

        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(rebuild, "build", side_effect=built),
            patch.object(rebuild.pair, "qualify", side_effect=scan),
            self.assertRaises(ScannerReached),
        ):
            rebuild.qualify(Path(work), {})

    def test_target_identity(self):
        record = rebuild.lock()[0]
        v = {
            "Path": record["name"],
            "Version": record["version"],
            "Sum": record["h1"],
            "GoModSum": record["mod_h1"],
        }
        rebuild.check_download(record, v)
        for key in v:
            with self.subTest(key=key), self.assertRaises(Rejected):
                rebuild.check_download(record, {**v, key: "unknown"})

    def test_replacements_are_explicit(self):
        r = rebuild.lock()[0]
        v = r["name"] + " " + r["old"]
        self.assertEqual(
            rebuild.replace_line("# " + v + "\n", r, required=True),
            "# " + r["name"] + " " + r["version"] + "\n",
        )
        for bad in ("", v + "\n" + v, v + "1", "# golang.org/x/net v0.65.0"):
            with self.assertRaises(Rejected):
                rebuild.replace_line(bad, r, required=True)

    def test_missing_or_changed_build_will_not_run(self):
        for actual in ("", None, "1" * 64):
            with self.assertRaises(Rejected):
                rebuild.match_binary(actual, "0" * 64)

    def test_unknown_module_and_unreviewed_downgrade(self):
        rows = rebuild.lock()
        before = {
            "golang.org/x/net": "v0.62.0",
            "stdlib": "go1.26.11",
            "k8s.io/kubernetes": "v1.36.8",
        }
        result = rebuild.expected(before, rows)
        self.assertEqual(result["golang.org/x/net"], "v0.64.0")
        self.assertEqual(result["stdlib"], "go1.26.12")
        self.assertEqual(result["k8s.io/kubernetes"], "v1.36.8+dirty")
        with self.assertRaises(Rejected):
            rebuild.expected({**before, "golang.org/x/net": "v0.61.0"}, rows)
