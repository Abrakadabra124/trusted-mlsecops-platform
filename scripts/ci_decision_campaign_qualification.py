"""Offline contract for the two original decisions and the retained producer."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops.contracts import Rejected, digest
from scripts import ci_decision_campaign as job


class Decisions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.run = dict(run_id=1, run_attempt=2, producer_job="consumer")
        self.source = dict(source_revision="a" * 40, source_fingerprint="b" * 64)
        self.owner = dict(
            run_owner=self.run,
            expected=self.source,
            freeze_pin="3" * 64,
            freeze={job.isolation.PROPOSAL: "4" * 64},
        )
        self.m05 = digest(b"isolation")
        self.m06 = job.producer.put(self.state, "evidence/M06.json", dict(gate="M06"))
        self.m10 = job.producer.put(self.state, "evidence/M10.json", dict(gate="M10"))
        self.m21 = digest(b"intake")
        self.receipt = dict(owner=self.owner, intake_pin=self.m21)
        self.pins = dict(M06=self.m06, M10=self.m10)
        self.stub(job.producer, "hosted", None)
        self.stub(job.producer, "run_owner", self.run)
        self.stub(job.producer, "source", self.source)
        self.stub(job.isolation, "_read", self.receipt)
        self.resume = self.stub(job.isolation, "resume", self.owner)
        self.repeat = self.stub(job.repeat, "capture", self.m06)
        self.promotion = self.stub(job.promotion, "capture", self.m10)
        self.reader = self.stub(job.decisions, "verify", dict(M06=1, M10=2))
        self.plan = dict(source_revision=self.source["source_revision"])
        self.expected = digest(b"criteria")

    def stub(self, module, name, value):
        return self.enterContext(patch.object(module, name, return_value=value))

    def capture(self):
        return job.capture(self.root, isolation_pin=self.m05, repeat_pin=self.m06)

    def finish(self, pin, **changes):
        args = dict(
            expected=self.expected,
            isolation_pin=self.m05,
            intake_pin=self.m21,
            repeat_pin=self.m06,
            receipt_pin=pin,
        )
        return job.finish(self.root, self.plan, **(args | changes))

    def test_different_capture_result_blocks_promotion(self):
        self.repeat.return_value = "9" * 64
        with self.assertRaisesRegex(Rejected, "decision-repeat"):
            self.capture()
        self.promotion.assert_not_called()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_missing_or_expired_owner_stops_before_any_new_measurement(self):
        self.resume.side_effect = Rejected("expired")
        with self.assertRaisesRegex(Rejected, "expired"):
            self.capture()
        self.repeat.assert_not_called()
        self.promotion.assert_not_called()

    def test_failed_promotion_does_not_write_success(self):
        self.promotion.side_effect = Rejected("denial-unverified")
        with self.assertRaisesRegex(Rejected, "denial-unverified"):
            self.capture()
        self.assertFalse((self.state / job.RECEIPT).exists())
        self.assertEqual(self.repeat.call_count, 1)

    def test_changed_pin_or_intake_is_rejected_before_archive_replay(self):
        pin = self.capture()
        for field in ("receipt_pin", "repeat_pin", "isolation_pin", "intake_pin"):
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.finish(pin, **{field: "9" * 64})
        self.reader.assert_not_called()

    def test_changed_original_and_other_attempt_are_rejected(self):
        pin = self.capture()
        for gate in ("M06", "M10"):
            path = self.state / "evidence" / (gate + ".json")
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b" ")
                with self.subTest(gate=gate), self.assertRaises(Rejected):
                    self.finish(pin)
            finally:
                path.write_bytes(raw)
        self.run["run_attempt"] += 1
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.reader.assert_not_called()

    def test_capture_once_replay_without_renewing_or_obtaining_another_decision(self):
        pin = self.capture()
        self.assertEqual(self.finish(pin), dict(M06=1, M10=2))
        self.assertEqual(self.finish(pin), dict(M06=1, M10=2))
        with self.assertRaisesRegex(Rejected, "decision-already-recorded"):
            self.capture()
        self.resume.assert_called_once_with(
            self.root, self.state, pin=self.m05, run_owner=self.run, source=self.source
        )
        self.repeat.assert_called_once_with(self.root, pin=self.m06, owner=self.owner)
        self.promotion.assert_called_once_with(self.root, owner=self.owner)
        self.reader.assert_called_with(
            self.root,
            self.state,
            owner=self.owner,
            pins=self.pins,
            plan=self.plan,
            expected=self.expected,
        )
