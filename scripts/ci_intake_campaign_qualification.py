"""Closed substitutes for live M21, without a local cluster or a reviewer."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, bounded_read, decode, digest, write_json
from scripts import ci_intake_campaign as job


class Intake(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.owner = {"run_id": 273, "run_attempt": 1}
        self.revision = "1" * 40
        self.enterContext(
            patch.dict(os.environ, {"GITHUB_SHA": self.revision, "M17_DEMO_SHA256": "old"})
        )
        self.start = job.producer.put(self.state, job.source.START, {"stage": 1})
        self.capture = job.producer.put(self.state, job.source.CAPTURE, {"stage": 2})
        self.demo = job.producer.put(self.state, job.DEMO, {"stage": 3})
        self.outputs = self.state / job.OUTPUTS
        self.initial = f"start={self.start}\nother=ignored\ncapture={self.capture}\n"
        self.outputs.write_text(self.initial, encoding="utf-8")
        job.producer.put(self.state, job.INPUTS, {"start": self.start, "workspace": "synthetic"})
        self.report = dict(
            gate="M21",
            status="pass",
            exit_code=0,
            source_revision=self.revision,
            source_dirty=False,
        )
        self.before = dict(os.environ)

        def mocked(target, attr, **kwargs):
            return self.enterContext(patch.object(target, attr, **kwargs))

        mocked(job.producer, "hosted")
        self.current = mocked(job.producer, "run_owner", return_value=self.owner)

        def live(*args, **kwargs):
            self.assertEqual(os.environ["M21_START_SHA256"], self.start)
            self.assertEqual(os.environ["M21_CAPTURE_SHA256"], self.capture)
            self.assertEqual(os.environ["M17_DEMO_SHA256"], self.demo)
            return self.report

        self.live = mocked(job.acceptance, "report", side_effect=live)

        def verify(state, **kw):
            self.assertEqual(kw["revision"], self.revision)
            self.assertEqual(kw["demo_pin"], self.demo)
            self.assertEqual(kw["start_pin"], self.start)
            self.assertEqual(kw["gate_pin"], digest(bounded_read(state / job.REPORT)))
            if kw["capture_pin"] != self.capture:
                raise Rejected("M21_pin_mismatch:M21-controller-capture.json")

        self.verify = mocked(job.consumer, "verify", side_effect=verify)
        self.criteria = mocked(job.criteria, "verify", return_value={"M07": 431})
        mocked(job.criteria, "compare", return_value=37)
        self.frozen = mocked(
            job.combined, "_frozen_values", return_value=({"source_revision": self.revision}, {})
        )
        self.six = dict(run_owner=self.owner, freeze={job.DEMO: self.demo})
        self.recovery = dict(serving_owner=self.six)
        self.store = mocked(
            job.retention, "capture", side_effect=lambda *a, **k: {"M21": k["pins"]["report"]}
        )
        self.read = mocked(
            job.retention, "replay", side_effect=lambda *a, **k: {"M21": k["pins"]["report"]}
        )
        mocked(job.final, "blob", side_effect=lambda *a: bounded_read(self.state / job.REPORT))

    def test_wrong_or_duplicate_producer_outputs_never_run(self):
        for value in (
            "",
            self.initial + "capture=" + self.capture + "\n",
            self.initial.replace(self.capture, self.start),
            self.initial.replace(self.start, self.demo),
            self.initial.replace(self.capture, "invalid"),
        ):
            self.outputs.write_text(value, encoding="utf-8")
            with self.subTest(value=value), self.assertRaises(Rejected):
                job.evaluate(self.root)
        self.live.assert_not_called()

    def test_proposal_forbids_another_evaluation(self):
        (self.state / job.producer.CLAIM).mkdir()
        with self.assertRaises(Rejected):
            job.evaluate(self.root)
        self.live.assert_not_called()

    def test_repeated_use_rejected(self):
        job.evaluate(self.root)
        with self.assertRaises(Rejected):
            job.evaluate(self.root)
        self.live.assert_called_once()

    def test_bad_result_not_published(self):
        self.report["status"] = "inconclusive"
        with self.assertRaises(Rejected):
            job.evaluate(self.root)
        self.assertEqual(dict(os.environ), self.before)
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_negative_check_has_to_refuse_the_specific_pin(self):
        for reason in (None, Rejected("unexpected")):
            self.verify.side_effect = [None, reason]
            with self.assertRaises(Rejected):
                job.evaluate(self.root)
            self.assertFalse((self.state / job.RECEIPT).exists())
            (self.state / job.REPORT).unlink()

    def finish(self, pin):
        write_json(self.state / job.recovery.RECEIPT, self.recovery)
        return job.finish(self.root, {}, expected="a" * 64, receipt_pin=pin)

    def test_owner_pin_source_and_archive_are_mandatory(self):
        pin = job.evaluate(self.root)
        with self.assertRaises(Rejected):
            self.finish("e" * 64)
        self.six["freeze"][job.DEMO] = "e" * 64
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.six["freeze"][job.DEMO] = self.demo
        self.current.return_value = {"run_id": 273, "run_attempt": 2}
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.current.return_value = self.owner
        self.store.assert_not_called()
        self.store.side_effect = [{}, {"M21": digest(bounded_read(self.state / job.REPORT))}]
        self.read.side_effect = [{}]
        for _ in range(2):
            with self.assertRaises(Rejected):
                self.finish(pin)
        self.read.assert_called_once()

    def test_original_checks_and_offline_join(self):
        pin = job.evaluate(self.root)
        self.assertEqual(dict(os.environ), self.before)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(self.finish(pin), {"M07": 431, "M21": 37})
        self.criteria.assert_called_once_with(self.state, {}, expected="a" * 64, owner=self.owner)
        self.frozen.assert_called_once_with(
            self.root, self.state / "ci-serving-native/retained", self.six
        )
        self.assertEqual(self.store.call_args.kwargs, self.read.call_args.kwargs)
        inputs = self.store.call_args.kwargs
        self.assertEqual(inputs["freeze"], self.six["freeze"])
        self.assertEqual(
            inputs["pins"],
            dict(
                start=self.start,
                capture=self.capture,
                report=digest(bounded_read(self.state / job.REPORT)),
            ),
        )
        self.assertEqual(inputs["run_owner"], self.owner)
        self.assertEqual(self.read.call_args.args, (self.root, self.state / job.retention.STORE))
        self.assertEqual(decode(bounded_read(self.state / job.RECEIPT))["release_ready"], False)
