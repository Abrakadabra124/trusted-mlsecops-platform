"""M18 owner index preparation is offline. No approval or measurement is produced."""

import io
import json
import os
import runpy
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, digest, write_json
from mlsecops.signing import encode64
from scripts import final_evidence_qualification as fixtures
from scripts import m18_owner_index as tool


class OwnerBoundary(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.path = self.state / final.INDEX
        self.env = {}
        self.enterContext(patch.object(tool, "os", SimpleNamespace(environ=self.env)))
        self.enterContext(patch.object(final, "os", SimpleNamespace(environ=self.env)))

    def call(self, *args, expect):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(tool.cli(list(args), root=self.root), expect)
        value = json.loads(output.getvalue())
        self.assertEqual(value["scope"], "M18-index-only")
        self.assertEqual(value["status"], ("pass", "fail", "inconclusive")[expect])
        self.assertIs(value["release_ready"], False)
        self.assertIs(value["production_authorized"], False)
        self.assertNotIn("PRIVATE", output.getvalue())
        self.assertNotIn(str(self.root), output.getvalue())
        self.assertEqual("index_sha256" in value, expect == 0)
        return value

    def test_entrypoint_refuses_unknown_action_before_reading_inputs(self):
        with (
            redirect_stdout(io.StringIO()) as captured,
            patch.object(sys, "argv", [tool.__file__, "PRIVATE"]),
            self.assertRaises(SystemExit) as stopped,
        ):
            runpy.run_path(tool.__file__, run_name="__main__")
        self.assertEqual(stopped.exception.code, 1)
        self.assertNotIn("PRIVATE", captured.getvalue())
        self.assertFalse(json.loads(captured.getvalue())["release_ready"])

    def test_invalid_or_missing_external_inputs_never_create_an_index(self):
        for args in ([], ["PRIVATE"], ["preview", "install"]):
            self.call(*args, expect=1)
        for mode in ("preview", "install", "verify"):
            self.call(mode, expect=2)
        self.env["M18_DRAFT_SHA256"] = "a" * 64
        self.call("preview", expect=2)
        self.env["M18_PLAN_SHA256"] = "b" * 64
        self.call("preview", expect=2)
        self.env["M18_DRAFT_SHA256"] = "PRIVATE"
        self.call("preview", expect=1)
        self.assertFalse(self.path.exists())

    def test_invalid_private_data_is_not_echoed(self):
        self.env["M18_DRAFT_SHA256"] = "0" * 64
        self.env["M18_PLAN_SHA256"] = "1" * 64
        write_json(self.state / "evidence/M18-plan.json", {"PRIVATE": "PRIVATE"})
        self.call("preview", expect=1)
        self.assertFalse(self.path.exists())

    def test_ambiguous_source_cannot_open_either_tree(self):
        with (
            patch("scripts.m18_owner_restore.checked_state") as verify,
            patch.object(tool, "compose") as compose,
        ):
            for restored, primary in ((True, True), (0, False), (False, "false")):
                with self.assertRaisesRegex(final.Invalid, "index-source"):
                    tool.check(self.root, "preview", restored=restored, primary=primary)
            verify.assert_not_called()
            compose.assert_not_called()

    def test_primary_refusal_never_composes_from_default_or_restored_inputs(self):
        self.env["M18_INDEX_SHA256"] = digest(b"index")
        with (
            patch(
                "scripts.m18_owner_restore.checked_state", side_effect=final.Missing("PRIVATE")
            ) as verify,
            patch.object(tool, "compose") as compose,
        ):
            for mode in ("preview", "install", "verify"):
                self.call(mode, "primary", "restored", expect=1)
                self.call(mode, "restored", "primary", expect=1)
                verify.assert_not_called()
                self.call(mode, "primary", expect=2)
                verify.assert_called_once_with(self.root, "verify", primary=True)
                verify.reset_mock()
            verify.side_effect = None
            verify.return_value = None
            self.call("install", "primary", expect=1)
            compose.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_primary_cli_uses_verified_tree_and_separate_index_pin(self):
        tree = self.state / "m18-restored" / digest(b"draft")
        raw = b"{}\n"
        pin = digest(raw)
        with (
            patch("scripts.m18_owner_restore.checked_state", return_value=tree) as verify,
            patch.object(tool, "compose", return_value=raw) as compose,
        ):
            self.call("install", "primary", expect=2)
            verify.assert_not_called()
            for mode in ("preview", "install", "verify"):
                row = self.call(mode, "primary", expect=0)
                self.assertEqual(row["index_sha256"], pin)
                verify.assert_called_once_with(self.root, "verify", primary=True)
                compose.assert_called_once_with(self.root, state=tree)
                verify.reset_mock()
                compose.reset_mock()
                if mode == "preview":
                    self.assertFalse(tree.exists())
                    self.env["M18_INDEX_SHA256"] = pin
        self.assertEqual((tree / final.INDEX).read_bytes(), raw)
        self.assertFalse(self.path.exists())

    def test_install_requires_external_approval_and_never_overwrites(self):
        raw = canonical({"PRIVATE": True}) + b"\n"
        pin = digest(raw)
        with patch.object(tool, "compose", return_value=raw):
            self.assertEqual(self.call("preview", expect=0)["index_sha256"], pin)
            self.assertFalse(self.path.exists())
            self.call("install", expect=2)
            self.env["M18_INDEX_SHA256"] = "0" * 64
            self.call("install", expect=1)
            self.env["M18_INDEX_SHA256"] = pin
            self.call("verify", expect=2)
            self.assertFalse(self.path.exists())
            self.call("install", expect=0)
            self.assertEqual(self.path.read_bytes(), raw)
            self.call("verify", expect=0)
            self.call("install", expect=0)
            self.path.write_bytes(b"PRIVATE")
            self.call("install", expect=1)
            self.call("verify", expect=1)
            self.assertEqual(self.path.read_bytes(), b"PRIVATE")

    def test_a_second_name_for_the_index_is_rejected(self):
        raw = b"{}\n"
        self.env["M18_INDEX_SHA256"] = digest(raw)
        with patch.object(tool, "compose", return_value=raw):
            self.call("install", expect=0)
            os.link(self.path, self.state / "second")
            self.call("verify", expect=1)

    def test_source_plan_compares_approved_scope_and_exact_cases(self):
        module = "mlsecops/final_evidence.py"
        source = self.root / module
        source.parent.mkdir()
        source.write_text("# Stub", encoding="utf-8")
        criteria = dict(
            schema_version=1,
            source_revision="a" * 40,
            source_fingerprint="b" * 64,
            cases=dict.fromkeys(final.CHILDREN, "1" * 64),
            artifacts=dict.fromkeys(final.CHILDREN, "2" * 64),
            rejections={"M02": {}, "M03": {}},
        )
        approved = dict(
            **criteria,
            modules=[module],
            reviewer_key=encode64(bytes(range(32))),
            image_packages={k: ["pkg"] for k in tool.owner.MANDATORY},
        )
        path = self.state / tool.owner.OUTPUT
        write_json(path, approved)
        pin = digest(path.read_bytes())
        with patch.object(tool.criteria, "build", return_value=criteria):
            self.assertEqual(tool._plan(self.root, self.state, pin), approved)
            for changed in ({"image_packages": {}}, {"cases": {}}, {"excess": 1}):
                write_json(path, approved | changed)
                with self.assertRaises(ValueError):
                    tool._plan(self.root, self.state, digest(path.read_bytes()))


class PrivateReplay(unittest.TestCase):
    """Use the existing signed synthetic fixture, never an owner or reviewer identity."""

    @classmethod
    def setUpClass(cls):
        fixtures.FinalEvidenceContracts.setUpClass()
        cls.addClassCleanup(fixtures.FinalEvidenceContracts.tearDownClass)

    def setUp(self):
        fx = self.fx = fixtures.FinalEvidenceContracts()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        fx.build()
        self.index = fx.state / final.INDEX
        self.expected = self.index.read_bytes()
        self.index.unlink()
        self.approved = fx.pins.pop("M18_INDEX_SHA256")
        self.enterContext(patch.object(tool, "os", SimpleNamespace(environ=fx.pins)))
        # The fixture uses controlled Debian scope and one-case inventories.
        self.enterContext(patch.object(tool, "_plan", return_value=fx.plan))
        self.store = fx.state / "m18-combined-drafts"
        self.governance = fx.state / "evidence/M18-governance.json"
        write_json(self.governance, fx.index["governance"])
        header = {
            k: fx.index[k]
            for k in (
                "schema_version",
                "source_revision",
                "source_fingerprint",
                "image_id",
                "freeze",
                "policy_reference",
            )
        }
        freeze_pin = final.retain(fx.state, canonical(header) + b"\n")
        self.draft = dict(
            **header,
            scope="M18-private-index-draft",
            status="inconclusive",
            release_ready=False,
            plan=fx.index["plan"],
            freeze_sha256=freeze_pin,
            proposal_reference=fx.values["proposal_reference"],
            reports=fx.index["reports"],
            retained=fx.index["retained"],
        )
        self.save_draft()

    def save_draft(self):
        self.fx.pins["M18_DRAFT_SHA256"] = final.retain(self.store, canonical(self.draft) + b"\n")

    def test_incomplete_m06_prevents_install_even_with_matching_owner_hash(self):
        self.fx.pins["M18_INDEX_SHA256"] = self.approved
        with self.assertRaisesRegex(final.Invalid, "incomplete-child-evidence"):
            tool.check(self.fx.root, "install")
        self.assertFalse(self.index.exists())

    def test_scoped_m06_stub_roundtrip_requires_separate_owner_pin(self):
        # The two-case M06 fixture cannot establish native reproducibility.
        self.enterContext(patch("mlsecops.reproducibility_offline.verify"))
        self.assertEqual(tool.check(self.fx.root, "preview"), self.approved)
        self.assertNotIn("M18_INDEX_SHA256", self.fx.pins)
        self.assertFalse(self.index.exists())
        self.fx.pins["M18_INDEX_SHA256"] = self.approved
        self.assertEqual(tool.check(self.fx.root, "install"), self.approved)
        self.assertEqual(self.index.read_bytes(), self.expected)
        self.assertEqual(tool.check(self.fx.root, "verify"), self.approved)
        report = self.fx.run_report()
        self.assertEqual(report["metrics"]["verified_gates"], 22)
        self.assertEqual(report["status"], "pass")
        self.assertFalse(report["release_ready"] or report["production_authorized"])

    def test_replaced_governance_or_foreign_proposal_cannot_produce_index(self):
        self.enterContext(patch("mlsecops.reproducibility_offline.verify"))
        self.fx.pins["M18_INDEX_SHA256"] = self.approved
        write_json(self.governance, self.fx.index["governance"] | {"review": self.fx.placeholder})
        with self.assertRaises(ValueError):
            tool.check(self.fx.root, "install")
        write_json(self.governance, self.fx.index["governance"])
        self.draft["proposal_reference"] = "f" * 64
        self.save_draft()
        with self.assertRaises(ValueError):
            tool.check(self.fx.root, "install")
        self.assertFalse(self.index.exists())
