"""Restore from controlled originals, without real people, services or release authority."""

import io
import json
import runpy
import sys
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import scripts
from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import digest, now, write_json
from scripts import m18_all_reports_qualification as groups
from scripts import m18_join_inputs_qualification as shapes
from scripts import m18_owner_index_qualification as fixture
from scripts import m18_owner_restore as tool


class OfflineBoundary(unittest.TestCase):
    def test_no_implicit_ownership_or_paths(self):
        with (
            TemporaryDirectory() as tmp,
            patch.object(tool.owner, "os", SimpleNamespace(environ={})),
        ):
            root = Path(tmp)
            for args, expected in (
                ([], 1),
                (["PRIVATE"], 1),
                (["restore", "../PRIVATE"], 1),
                (["restore", "primary", "restored"], 1),
                (["verify", "restored"], 1),
                (["restore", "primary"], 2),
                (["verify"], 2),
                (["restore"], 2),
            ):
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(tool.cli(args, root=root), expected)
                row = json.loads(output.getvalue())
                self.assertFalse(row["release_ready"] or row["production_authorized"])
                self.assertNotIn("reports", row)
                self.assertNotIn("PRIVATE", output.getvalue())
            self.assertFalse(list(root.iterdir()))
        with (
            redirect_stdout(io.StringIO()),
            patch.object(sys, "argv", [tool.__file__, "bad"]),
            self.assertRaises(SystemExit) as end,
        ):
            runpy.run_path(tool.__file__, run_name="__main__")
        self.assertEqual(end.exception.code, 1)

    def test_all_roles_are_exact_and_bounded(self):
        self.assertEqual(
            {k: set(v) for k, v in tool.GROUPS.items()},
            {k: set(v) for k, v in groups.GROUPS.items()},
        )
        with TemporaryDirectory() as tmp:
            writer = tool.Writer(Path(tmp))
            writer.put("evidence/M01.json", b"same")
            writer.put("evidence/M01.json", b"same")
            with self.assertRaises(ValueError):
                writer.put("evidence/M01.json", b"other")
            with patch.object(tool, "MAX_BYTES", 4), self.assertRaises(ValueError):
                writer.put("evidence/M02.json", b"another")
            self.assertFalse((Path(tmp) / "evidence/M02.json").exists())


class Replay(unittest.TestCase):
    """Reuse the signed synthetic fixture. Its plan and archive dispatch are controlled."""

    @classmethod
    def setUpClass(cls):
        fixture.fixtures.FinalEvidenceContracts.setUpClass()
        cls.addClassCleanup(fixture.fixtures.FinalEvidenceContracts.tearDownClass)

    def setUp(self):
        base = self.base = fixture.PrivateReplay()
        self.addCleanup(base.doCleanups)
        base.setUp()
        fx = self.fx = base.fx
        self.pin = fx.pins["M18_DRAFT_SHA256"]
        fx.pins["M18_JOIN_SHA256"] = digest(b"fixture join")
        self.destination = fx.state / "m18-restored" / self.pin
        # Reuse the test CAS as a controlled provider, with no production routing.
        for gate, pin in base.draft["reports"].items():
            raw = (fx.state / f"evidence/{gate}.json").read_bytes()
            self.assertEqual(final.retain(fx.state, raw), pin)
        self.options = {role + "_archive": fx.state for role in tool.GROUPS}
        expected = {k: fx.values[k] for k in tool.transfer.IDENTITY}
        owner = dict(freeze=fx.freeze, freeze_pin=base.draft["freeze_sha256"], expected=expected)
        template = shapes.document()
        for role in ("serving", "shared"):
            self.options[role + "_owner"] = template[role + "_owner"] | owner
        shared = self.options["shared_archive"] = fx.state / "shared"
        for raw in tool.freeze._files(fx.state, owner).values():
            final.retain(shared, raw)
        for gate in groups.GROUPS["shared"]:
            refs = list(fx.reports[gate]["artifact_hashes"].values())
            for ref in [base.draft["reports"][gate], *refs]:
                final.retain(shared, final.blob(fx.state, ref))
        self.read = self.enterContext(patch.object(tool.inputs, "read", return_value=self.options))
        self.assemble = self.enterContext(
            patch.object(
                tool.combined,
                "assemble_draft",
                return_value=dict(
                    index_sha256=self.pin, status="inconclusive", release_ready=False
                ),
            )
        )
        self.original = final.retain(fx.state, b"PRIVATE unreferenced input")

    def invoke(self, mode, code, *source):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(tool.cli([mode, *source], root=self.fx.root), code)
        result = json.loads(out.getvalue())
        self.assertNotIn("PRIVATE", out.getvalue())
        self.assertNotIn(str(self.fx.root), out.getvalue())
        self.assertFalse(result["release_ready"] or result["production_authorized"])
        self.assertEqual(result["status"], "fail" if code == 1 else "inconclusive")
        self.assertEqual(result.get("reports"), None if code else 22)

    def primary_source(self):
        opened = MagicMock()
        provider = SimpleNamespace(opened=opened)
        self.enterContext(patch.dict(sys.modules, {"scripts.m18_primary_archives": provider}))
        self.enterContext(patch.object(scripts, "m18_primary_archives", provider, create=True))
        self.pins = dict(
            plan_pin=self.fx.pins["M18_PLAN_SHA256"], join_pin=self.fx.pins["M18_JOIN_SHA256"]
        )
        options = shapes.document()
        del options["schema_version"]
        options.update(self.options)
        options.update(
            plan_pin=self.pins["plan_pin"],
            producer_join_pin=self.pins["join_pin"],
            producer_controller_pins=groups.tags(("isolation", "intake")),
            **groups.tags(
                (
                    "producer_security_pin",
                    "producer_statistical_pin",
                    "producer_decision_pin",
                    "producer_inventory_pin",
                )
            ),
        )
        opened.return_value.__enter__.return_value = options
        return opened, options

    def test_primary_entry_refusal_precedes_plan_and_git_without_fallback(self):
        opened, _ = self.primary_source()
        with patch.dict(self.fx.pins):
            del self.fx.pins["M18_JOIN_SHA256"]
            self.invoke("restore", 2, "primary")
        opened.assert_not_called()
        opened.return_value.__enter__.side_effect = final.Invalid("PRIVATE")
        with patch.object(final, "command") as command:
            self.invoke("restore", 1, "primary")
            command.assert_not_called()
        opened.assert_called_once_with(self.fx.root, **self.pins)
        tool.owner._plan.assert_not_called()
        self.read.assert_not_called()
        self.assemble.assert_not_called()
        self.assertFalse(self.destination.parent.exists())

    def test_primary_exit_refusal_prevents_any_install(self):
        opened, _ = self.primary_source()
        opened.return_value.__exit__.side_effect = final.Invalid("PRIVATE")
        with (
            patch("mlsecops.reproducibility_offline.verify"),
            patch.object(tool.files, "install") as install,
            patch.object(tool.plan, "_install") as publish,
        ):
            self.invoke("restore", 1, "primary")
            install.assert_not_called()
            publish.assert_not_called()
        opened.return_value.__exit__.assert_called_once_with(None, None, None)
        self.read.assert_not_called()
        self.assertEqual(self.assemble.call_args.kwargs["expected_draft_pin"], self.pin)
        self.assertFalse(self.destination.parent.exists())

    def test_primary_rejects_wrong_origin_or_draft_before_install(self):
        _, options = self.primary_source()
        for key in ("plan_pin", "producer_join_pin"):
            with self.subTest(key=key), patch.dict(options, {key: self.original}):
                self.invoke("restore", 1, "primary")
        with patch.dict(self.fx.pins):
            del self.fx.pins["M18_DRAFT_SHA256"]
            self.invoke("restore", 2, "primary")
        with patch.dict(options, expected_draft_pin=None):
            self.invoke("restore", 1, "primary")
        self.assemble.assert_not_called()
        self.assemble.return_value["index_sha256"] = self.original
        self.invoke("restore", 1, "primary")
        self.assemble.assert_called_once_with(self.fx.root, **options, expected_draft_pin=self.pin)
        self.read.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_primary_cannot_drop_m22_or_borrow_its_original(self):
        _, options = self.primary_source()
        with (
            patch("mlsecops.reproducibility_offline.verify"),
            patch.dict(options, review_archive=self.fx.state / "missing"),
        ):
            self.invoke("restore", 2, "primary")
        self.assemble.assert_called_once()
        del self.base.draft["reports"]["M22"]
        self.base.save_draft()
        self.invoke("restore", 2, "primary")
        self.assemble.assert_called_once()
        self.read.assert_not_called()
        self.assertFalse(self.destination.parent.exists())

    def test_changed_draft_cannot_use_the_other_archive_or_partial_results(self):
        self.assemble.return_value["index_sha256"] = self.original
        self.invoke("restore", 1)
        self.assertFalse(self.destination.exists())

    def test_missing_m06_report_is_not_borrowed_even_if_in_other_sources(self):
        self.options["repeat_archive"] = self.fx.state / "empty"
        self.invoke("restore", 2)
        self.assertFalse(self.destination.exists())

    def test_real_m06_verifier_denies_the_summary_before_installation(self):
        self.invoke("restore", 1)
        self.assertFalse(self.destination.exists())

    def test_primary_reopens_temporary_originals_for_restore_and_index(self):
        self.enterContext(patch("mlsecops.reproducibility_offline.verify"))
        opened, options = self.primary_source()
        dump = b"PRIVATE synthetic unreferenced backup"
        scratch = []

        @contextmanager
        def originals(root, **pins):
            self.assertEqual((root, pins), (self.fx.root, self.pins))
            with TemporaryDirectory() as tmp:
                scratch.append(Path(tmp))
                for role, gate in (("canary", "M16"), ("recovery", "M17")):
                    archive = Path(tmp) / role
                    options[role + "_archive"] = archive
                    refs = self.fx.reports[gate]["artifact_hashes"].values()
                    for ref in (self.base.draft["reports"][gate], *refs):
                        final.retain(archive, final.blob(self.fx.state, ref))
                (options["recovery_archive"] / "data.dump").write_bytes(dump)
                yield options

        opened.side_effect = originals
        self.invoke("restore", 0, "primary")
        self.assemble.assert_called_once_with(self.fx.root, **options, expected_draft_pin=self.pin)
        self.invoke("verify", 0, "primary")
        receipt = self.destination / tool.RECEIPT
        raw = receipt.read_bytes()
        row = json.loads(raw)
        self.assertEqual((row["schema_version"], row["origin"]), (2, "primary"))
        self.assertFalse(row["release_ready"] or row["production_authorized"])
        self.assertFalse(list(self.destination.rglob("data.dump")))
        self.assertFalse((self.destination / tool.transfer.CAS / digest(dump)).exists())
        for gate, pin in self.base.draft["reports"].items():
            self.assertEqual(
                final.published_report(self.destination, gate, pin), self.fx.reports[gate]
            )
        index = self.destination / final.INDEX
        with self.assertRaises(final.Missing):
            tool.owner.check(self.fx.root, "preview", primary=True)
        self.supply_governance()
        self.assertEqual(
            tool.owner.check(self.fx.root, "preview", primary=True), self.base.approved
        )
        self.assertFalse(index.exists())
        self.fx.pins["M18_INDEX_SHA256"] = self.base.approved
        for mode in ("install", "verify"):
            self.assertEqual(tool.owner.check(self.fx.root, mode, primary=True), self.base.approved)
        self.assertEqual(index.read_bytes(), self.base.expected)
        self.assertFalse(self.base.index.exists())
        self.assertEqual(len(scratch), 6)
        self.assertFalse(any(path.exists() for path in scratch))
        self.read.assert_not_called()
        self.invoke("restore", 1)
        with self.assertRaises(final.Invalid):
            tool.owner.check(self.fx.root, "verify", restored=True)
        self.assertEqual(receipt.read_bytes(), raw)

    def test_restored_view_replays_originals_without_index_or_governance(self):
        self.enterContext(patch("mlsecops.reproducibility_offline.verify"))
        self.invoke("verify", 2)
        self.assertFalse(self.destination.exists())
        self.invoke("restore", 0)
        self.invoke("restore", 0)
        self.invoke("verify", 0)
        self.assertEqual(self.assemble.call_args.kwargs["expected_draft_pin"], self.pin)
        self.assertEqual(self.read.call_count, 8)
        receipt = self.destination / tool.RECEIPT
        raw = receipt.read_bytes()
        row = json.loads(raw)
        self.assertEqual(row["schema_version"], 1)
        self.assertNotIn("origin", row)
        self.primary_source()
        self.invoke("verify", 1, "primary")
        self.assertEqual(receipt.read_bytes(), raw)
        self.assertEqual(self.read.call_count, 8)
        self.assertFalse((self.destination / final.INDEX).exists())
        self.assertFalse((self.destination / "evidence/M18-governance.json").exists())
        self.assertFalse((self.destination / tool.transfer.CAS / self.original).exists())
        for gate, pin in self.base.draft["reports"].items():
            self.assertEqual(
                final.published_report(self.destination, gate, pin), self.fx.reports[gate]
            )
        self.assertFalse(self.base.index.exists())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(tool.owner.cli(["preview", "restored"], root=self.fx.root), 2)
        self.supply_governance()
        self.fx.pins["M18_INDEX_SHA256"] = self.base.approved
        self.assertEqual(
            tool.owner.check(self.fx.root, "install", restored=True), self.base.approved
        )
        self.assertEqual((self.destination / final.INDEX).read_bytes(), self.base.expected)
        self.assertFalse(self.base.index.exists())
        result = acceptance.report("M18", "local-cpu", self.fx.root, self.destination)
        self.assertEqual((result["status"], result["metrics"]["verified_gates"]), ("pass", 22))
        self.assertFalse(result["release_ready"] or result["production_authorized"])
        original = self.destination / "evidence/M09.json"
        raw = original.read_bytes()
        original.unlink()
        self.invoke("restore", 2)
        self.assertFalse(original.exists())
        original.write_bytes(raw)
        receipt.write_bytes(b"PRIVATE")
        self.invoke("verify", 1)
        self.invoke("restore", 1)
        self.assertEqual(receipt.read_bytes(), b"PRIVATE")

    def supply_governance(self):
        # Supply separate, already signed fixture governance, never synthesized by recovery.
        governance = self.fx.index["governance"]
        self.assertNotIn("M18_INDEX_SHA256", self.fx.pins)

        def external(ref):
            raw = final.blob(self.fx.state, ref, tool.LIMIT)
            if not (self.destination / tool.transfer.CAS / ref).exists():
                final.retain(self.destination, raw)
            return raw

        fx = self.fx
        final.governance(
            fx.root,
            fx.index,
            fx.plan,
            fx.reports,
            external,
            fx.values,
            fx.keys,
            fx.release.policy,
            final.timestamp(now()),
        )
        write_json(self.destination / "evidence/M18-governance.json", governance)
