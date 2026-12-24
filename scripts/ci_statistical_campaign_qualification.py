"""Inert M08 and M09 checks across pre-proposal measurement and post-cleanup retention."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops.contracts import Rejected, digest
from scripts import ci_statistical_campaign as job


class Paired(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.run = dict(run_id=1, run_attempt=2, producer_job="consumer")
        self.intake = digest(b"M21")
        self.isolation = digest(b"M05")
        self.owner = dict(run_owner=self.run, freeze_pin=digest(b"freeze"))
        self.origin = dict(owner=self.owner, intake_pin=self.intake)
        self.pins = {
            k: job.producer.put(self.state, f"evidence/{k}.json", dict(gate=k))
            for k in ("M08", "M09")
        }
        self.values = dict(source_revision="3" * 40)
        self.plan, self.expected = {"cases": {}}, digest(b"criteria")
        self.counts = {"M08": 69, "M09": 44}
        self.hosted = self.stub(job.producer, "hosted", None)
        self.stub(job.producer, "run_owner", self.run)
        self.measure = self.stub(job.measurement, "measure", self.pins)
        self.read = self.stub(job.isolation, "_read", self.origin)
        self.stub(job.combined.serving, "location", self.state / "ci-serving-native/retained")
        self.frozen = self.stub(job.combined, "_frozen_values", (self.values, {}))
        self.retain = self.stub(job.archive, "retain", {})
        self.verify = self.stub(job.checks, "verify", self.counts)

    def stub(self, module, name, value):
        return self.enterContext(patch.object(module, name, return_value=value))

    def start(self):
        return job.start(self.root, intake_pin=self.intake)

    def finish(self, pin):
        return job.finish(
            self.root,
            self.plan,
            expected=self.expected,
            intake_pin=self.intake,
            isolation_pin=self.isolation,
            receipt_pin=pin,
        )

    def test_incomplete_swapped_or_duplicate_results_do_not_publish_a_receipt(self):
        for pins in (
            {},
            {"M08": self.pins["M08"]},
            dict(self.pins, M08=self.pins["M09"]),
            {"M08": self.pins["M09"], "M09": self.pins["M08"]},
        ):
            self.measure.return_value = pins
            with self.assertRaises(Rejected):
                self.start()
            self.assertFalse((self.state / job.RECEIPT).exists())

    def test_second_start_never_calls_measurement_again(self):
        self.start()
        with self.assertRaises(Rejected):
            self.start()
        self.measure.assert_called_once_with(self.root, intake_pin=self.intake)

    def test_other_attempt_intake_or_receipt_denied_before_touching_archive(self):
        pin = self.start()
        with self.assertRaises(Rejected):
            self.finish(digest(b"other"))
        self.origin["intake_pin"] = digest(b"foreign")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.origin["intake_pin"] = self.intake
        self.run["run_attempt"] += 1
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.retain.assert_not_called()

    def test_changed_files_or_preexisting_archive_rejected(self):
        pin = self.start()
        path = self.state / "evidence/M09.json"
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        with self.assertRaises(Rejected):
            self.finish(pin)
        path.write_bytes(raw)
        (self.state / job.archive.STORE).mkdir()
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.retain.assert_not_called()

    def test_missing_signed_inputs_or_partial_retention_never_yields_counts(self):
        pin = self.start()
        self.frozen.side_effect = Rejected("missing")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.retain.assert_not_called()
        self.frozen.side_effect = None
        self.retain.side_effect = [{}, Rejected("second report")]
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.verify.assert_not_called()

    def test_both_originals_retained_then_replayed_using_independent_pins(self):
        pin = self.start()
        self.assertEqual(self.finish(pin), self.counts)
        self.read.assert_called_once_with(self.state, self.isolation, self.run)
        self.assertEqual(self.hosted.call_count, 2)
        self.assertEqual(self.retain.call_count, 2)
        for gate in ("M08", "M09"):
            self.retain.assert_any_call(
                self.root,
                self.state,
                self.values,
                gate,
                self.pins[gate],
                archive=self.state / job.archive.STORE,
            )
        self.verify.assert_called_once_with(
            self.root,
            self.state,
            owner=self.owner,
            pins=self.pins,
            plan=self.plan,
            expected=self.expected,
        )
