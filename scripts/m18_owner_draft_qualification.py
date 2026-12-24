"""Offline routing only. An unsigned M22 must still prevent the real join."""

import io
import json
import runpy
import shutil
import sys
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import digest, write_json
from scripts import m18_all_reports_qualification as fixtures
from scripts import m18_owner_draft as tool


class PrivateJoin(unittest.TestCase):
    def setUp(self):
        fx = self.fx = fixtures.AllReports()
        self.addCleanup(fx.doCleanups)
        # Keep nested 64-character object names independent of checkout depth on Windows.
        with patch.object(fixtures, "ROOT", None):
            fx.setUp()
        self.join = fx.state / "evidence/M18-join.json"
        self.archives = fx.state / "m18-join-inputs"
        for role, folder in fx.archives.items():
            shutil.copytree(folder, self.archives / role)
        self.packet = dict(
            schema_version=1,
            **{k: v for k, v in fx.args.items() if not k.endswith("_archive")},
        )
        write_json(self.join, self.packet)
        self.env = dict(
            M18_JOIN_SHA256=digest(self.join.read_bytes()), M18_PLAN_SHA256=fx.args["plan_pin"]
        )
        self.enterContext(patch.object(tool.owner, "os", SimpleNamespace(environ=self.env)))
        # The fixture has synthetic source, approved inventory and signed-freeze readers.
        self.plan = self.enterContext(patch.object(tool.owner, "_plan", return_value=fx.plan))

    def call(self, expected, *args):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(tool.cli(list(args), root=self.fx.root), expected)
        result = json.loads(out.getvalue())
        self.assertEqual(result["scope"], "M18-draft-only")
        self.assertIs(result["release_ready"], False)
        self.assertIs(result["production_authorized"], False)
        self.assertEqual(result["status"], "fail" if expected == 1 else "inconclusive")
        self.assertNotIn(str(self.fx.root), out.getvalue())
        self.assertNotIn("PRIVATE", out.getvalue())
        self.assertFalse((self.fx.state / final.INDEX).exists())
        if expected:
            self.assertNotIn("draft_sha256", result)
            self.assertNotIn("reports", result)
        return result

    def test_no_implicit_plan_join_or_owner_approval(self):
        self.call(1, "PRIVATE")
        for key in list(self.env):
            with patch.dict(self.env, {key: ""}):
                self.call(2, "assemble")
            with patch.dict(self.env, {key: "PRIVATE"}):
                self.call(1, "assemble")
        self.plan.side_effect = ValueError("PRIVATE")
        self.call(1, "assemble")
        self.assertFalse(self.fx.output.exists())

    def test_real_m22_does_not_accept_unsigned_fixture(self):
        self.call(2, "assemble")
        self.assertFalse(self.fx.output.exists())

    def test_substitution_and_missing_archive_do_not_fall_back_to_original(self):
        with patch.dict(self.env, {"M18_JOIN_SHA256": "c" * 64}):
            self.call(1, "assemble")
        self.fx.stub(tool.combined.review, "replay", self.fx.group("review"))
        path = self.archives / "repeat" / tool.combined.transfer.CAS / self.fx.pins["M06"]
        path.write_bytes(b"PRIVATE")
        self.call(1, "assemble")
        path.unlink()
        self.call(2, "assemble")
        self.assertFalse(self.fx.output.exists())

    def test_changed_join_after_replay_never_returns_a_pin(self):
        self.fx.stub(tool.combined.review, "replay", self.fx.group("review"))
        original = tool.combined.assemble_draft

        def changed(*args, **kw):
            result = original(*args, **kw)
            self.join.write_bytes(b"PRIVATE")
            return result

        with patch.object(tool.combined, "assemble_draft", side_effect=changed):
            self.call(1, "assemble")

    def test_synthetic_routing_with_controlled_review_preserves_draft_only(self):
        self.fx.stub(tool.combined.review, "replay", self.fx.group("review"))
        first = self.call(0, "assemble")
        self.assertEqual(first, self.call(0, "assemble"))
        self.assertEqual(first["reports"], 22)
        raw = final.blob(self.fx.output, first["draft_sha256"])
        self.assertEqual(json.loads(raw)["reports"], self.fx.pins)
        self.assertNotIn("M18_INDEX_SHA256", self.env)
        self.assertNotIn("M18_DRAFT_SHA256", self.env)

    def test_entrypoint_rejects_unrecognized_action(self):
        with (
            redirect_stdout(io.StringIO()) as out,
            patch.object(sys, "argv", [tool.__file__, "PRIVATE"]),
            self.assertRaises(SystemExit) as end,
        ):
            runpy.run_path(tool.__file__, run_name="__main__")
        self.assertEqual(end.exception.code, 1)
        self.assertNotIn("PRIVATE", out.getvalue())
