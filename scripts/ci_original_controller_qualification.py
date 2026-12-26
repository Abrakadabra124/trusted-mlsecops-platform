"""Offline boundary tests for the two original controller receipts."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_campaign_producer as producer
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation


def pin(name):
    return digest(name.encode())


class ControllerReceipts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.state = self.root / ".runtime"
        self.run = dict(run_id=91, run_attempt=1)
        self.source = dict(source_revision="c" * 40)
        self.freeze = {intake.DEMO: pin("demo"), isolation.PROPOSAL: pin("proposal")}
        self.owner = dict(
            run_owner=self.run, expected=self.source, freeze=self.freeze, freeze_pin=pin("freeze")
        )
        self.upstream = {g: pin(g) for g in producer.upstream.GATES}
        self.reports = {g: pin(g) for g in isolation.lab.GATES}
        self.raw = canonical({"gate": "M21"}) + b"\n"
        self.pins = dict(start=pin("start"), capture=pin("capture"), report=digest(self.raw))
        self.origin = dict(
            schema_version=1,
            run_owner=self.run,
            **self.source,
            demo=pin("demo"),
            controller_reports={g: self.reports[g] for g in intake.AUTHORITY_FIELDS},
            pins=self.pins,
            release_ready=False,
        )
        self.receipt = dict(
            schema_version=1,
            owner=self.owner,
            reports=self.reports,
            upstream=self.upstream,
            release_ready=False,
        )
        self.plan = {"cases": {}}
        self.bind()
        from scripts import ci_original_controller as controller

        self.controller = controller

    def bind(self):
        self.receipt["intake_pin"] = producer.put(self.state, intake.RECEIPT, self.origin)
        self.stamp()

    def stamp(self):
        self.ref = producer.put(self.state, isolation.RECEIPT, self.receipt)
        self.args = dict(
            run_owner=self.run, source=self.source, plan=self.plan, isolation_pin=self.ref
        )

    def read(self, **updates):
        options = dict(owner=self.owner, upstream=self.upstream, isolation_pin=self.ref)
        return self.controller.inputs(self.root, **(options | updates))

    def test_wrong_attempt_freeze_upstream_or_isolation_pin(self):
        for override in (
            dict(owner=self.owner | dict(run_owner={})),
            dict(owner=self.owner | dict(freeze_pin=pin("other"))),
            dict(upstream=self.upstream | dict(M02=pin("other"))),
            dict(isolation_pin=pin("other")),
        ):
            with self.subTest(field=tuple(override)), self.assertRaises(Rejected):
                self.read(**override)

    def test_rehashed_intake_cannot_substitute_authority_or_history(self):
        original = self.origin
        for update in (
            dict(demo=pin("other")),
            dict(source_revision="d" * 40),
            dict(run_owner={}),
            dict(controller_reports={"M04": pin("other"), "M20": pin("M20")}),
            dict(extra=1),
            dict(pins={"report": digest(self.raw)}),
            dict(pins=self.pins | dict(start="bad")),
            dict(release_ready=True),
        ):
            self.origin = original | update
            self.bind()
            with self.subTest(field=tuple(update)), self.assertRaises(Rejected):
                self.read()

    def test_malformed_receipts_and_unlinked_pair(self):
        other = pin("other")
        with self.assertRaises(Rejected):
            self.controller.check_receipts(self.state, dict(isolation=self.ref, intake=other))
        with self.assertRaises(Rejected):
            self.controller.check_receipts(
                self.state, dict(isolation=self.ref, intake=other, more=other)
            )
        raw = canonical(self.origin)
        (self.state / intake.RECEIPT).write_bytes(raw)
        self.receipt["intake_pin"] = digest(raw)
        self.stamp()
        with self.assertRaises(Rejected):
            self.read()
        self.receipt["reports"] = dict(M05=pin("M05"))
        self.bind()
        with self.assertRaises(Rejected):
            self.read()

    def controlled(self):
        self.enterContext(patch.object(producer, "hosted"))
        self.enterContext(patch.object(producer, "run_owner", return_value=self.run))
        self.fresh = self.enterContext(
            patch.object(self.controller.bridge, "_fresh", return_value=({"data": 1}, {}))
        )
        self.check = self.enterContext(
            patch.object(self.controller.ci_isolation_criteria, "verify")
        )
        self.compare = self.enterContext(patch.object(self.controller.criteria, "compare"))
        self.capture = self.enterContext(
            patch.object(intake.retention, "capture", side_effect=self.write)
        )
        self.replay = self.enterContext(
            patch.object(intake.retention, "replay", return_value={"M21": digest(self.raw)})
        )

    def write(self, root, state, **kwargs):
        return {"M21": final.retain(state / intake.retention.STORE, self.raw)}

    def test_before_write_and_after_replay(self):
        self.controlled()
        self.check.side_effect = Rejected("plan")
        with self.assertRaises(Rejected):
            self.controller.capture(self.root, self.state, **self.args)
        self.capture.assert_not_called()
        self.check.side_effect = None
        self.controller.capture(self.root, self.state, **self.args)
        self.controller.verify(self.root, self.state, **self.args)
        self.controller.verify(self.root, self.state, **self.args)
        self.assertEqual(self.replay.call_count, 3)
        self.assertEqual(self.fresh.call_count, 3 + 1)
        self.compare.assert_called_with("M21", {"gate": "M21"}, self.plan)
        self.capture.assert_called_once_with(
            self.root,
            self.state,
            pins=self.pins,
            values={"data": 1},
            freeze=self.freeze,
            run_owner=self.run,
        )
        with self.assertRaises(Rejected):
            self.controller.capture(self.root, self.state, **self.args)
        self.capture.assert_called_once()
        self.compare.side_effect = lambda *_: (self.state / intake.RECEIPT).write_bytes(b"{}")
        with self.assertRaises(Rejected):
            self.controller.verify(self.root, self.state, **self.args)

    def test_reject_unrelated_state_run_or_source(self):
        self.controlled()
        for state, override in (
            (self.root, {}),
            (self.state, dict(run_owner={})),
            (self.state, dict(source={"source_revision": "d" * 40})),
        ):
            with self.assertRaises(Rejected):
                self.controller.capture(self.root, state, **(self.args | override))
        self.fresh.assert_not_called()
        self.capture.assert_not_called()
