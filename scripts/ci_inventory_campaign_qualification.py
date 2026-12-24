"""Test the M19 handoff only with private, inert files and mocked operations."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops.contracts import Rejected, digest
from scripts import ci_inventory_campaign as job


class Handoff(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.m05 = digest(b"isolation")
        self.m21 = digest(b"intake")
        self.run = dict(run_id=1, run_attempt=2, producer_job="consumer")
        self.owner = dict(run_owner=self.run, freeze_pin=digest(b"freeze"))
        self.source = dict(source_revision="a" * 40)
        self.origin = dict(owner=self.owner, intake_pin=self.m21)
        self.measured = {
            key: digest(key.encode()) for key in ("primary", "fleet_inputs", "workspace", "sql")
        }
        self.pins = dict(self.measured, report=digest(b"report"))
        self.plan = {"cases": {"M19": []}}
        self.expected = digest(b"criteria")
        self.hosted = self.stub(job.producer, "hosted", None)
        self.stub(job.producer, "run_owner", self.run)
        self.stub(job.producer, "source", self.source)
        self.resume = self.stub(job.isolation, "resume", self.owner)
        self.stub(job.isolation, "_read", self.origin)
        self.measure = self.stub(job.measurement, "measure", self.measured)
        self.offline = self.stub(job.serving, "offline_check", None)
        self.capture = self.stub(job.retention, "capture", self.pins)
        self.reader = self.stub(job.retention, "verify", {"M19": 14})

    def stub(self, module, name, value):
        return self.enterContext(patch.object(module, name, return_value=value))

    def start(self):
        return job.start(self.root, isolation_pin=self.m05)

    def finish(self, receipt, **changes):
        args = dict(
            expected=self.expected, isolation_pin=self.m05, intake_pin=self.m21, receipt_pin=receipt
        )
        return job.finish(self.root, self.plan, **(args | changes))

    def test_refuse_expired_proposal_before_measurement(self):
        self.resume.side_effect = Rejected("expired")
        with self.assertRaises(Rejected):
            self.start()
        self.measure.assert_not_called()

    def test_bad_or_missing_observations_cannot_create_receipt(self):
        for pins in (dict(self.measured, sql=""), dict(self.measured, extra=self.m05), {}):
            self.measure.return_value = pins
            with self.assertRaises(Rejected):
                self.start()
            self.assertFalse((self.state / job.RECEIPT).exists())

    def test_duplicate_capture_refused_before_new_observations(self):
        self.start()
        with self.assertRaises(Rejected):
            self.start()
        self.measure.assert_called_once_with(self.root, owner=self.owner)

    def test_foreign_or_malformed_receipt_refused_before_offline_report(self):
        pin = self.start()
        for field in ("isolation_pin", "intake_pin", "receipt_pin"):
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.finish(pin, **{field: digest(b"foreign")})
        self.owner["freeze_pin"] = digest(b"replacement")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.owner["freeze_pin"] = digest(b"freeze")
        self.run["run_attempt"] += 1
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.capture.assert_not_called()

    def test_offline_evidence_required_before_capture(self):
        pin = self.start()
        self.offline.side_effect = Rejected("unconfirmed")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.capture.assert_not_called()

    def test_changed_primary_between_capture_and_replay_refused(self):
        pin = self.start()
        self.capture.return_value = dict(self.pins, primary=digest(b"replacement"))
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.reader.assert_not_called()

    def test_reader_failure_is_final(self):
        pin = self.start()
        self.reader.side_effect = Rejected("different graph")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.capture.assert_called_once_with(self.root, owner=self.owner, measured=self.measured)

    def test_same_attempt_replayed_after_stop_without_renewing_proposal(self):
        receipt = self.start()
        self.assertEqual(self.finish(receipt), {"M19": 14})
        self.offline.assert_called_once_with(self.state, self.source, self.run)
        self.resume.assert_called_once_with(
            self.root, self.state, pin=self.m05, run_owner=self.run, source=self.source
        )
        self.reader.assert_called_once_with(
            self.root, owner=self.owner, pins=self.pins, plan=self.plan, expected=self.expected
        )
        self.assertEqual(self.hosted.call_count, 2)
