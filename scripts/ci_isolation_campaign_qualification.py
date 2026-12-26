"""Offline wiring of original M05. Native probes are tested separately."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_isolation_campaign as job


class OriginalCampaign(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.run = dict(run_id=23, run_attempt=1)
        self.source = dict(source_revision="a" * 40, source_fingerprint="c" * 64, image_id="d" * 64)
        self.enterContext(patch.dict(os.environ, GITHUB_SHA=self.source["source_revision"]))
        os.environ.pop(job.ENV, None)
        self.mute(job.producer, "hosted")
        self.mute(job.producer, "run_owner", self.run)
        self.mute(job.producer, "source", self.source)
        self.proposal = "b" * 64
        self.demo = "d" * 64
        keys = self.write("trusted-keys.json", {"trust": "test"})
        self.owner = dict(
            expected=self.source,
            run_owner=self.run,
            freeze_pin="f" * 64,
            freeze={
                job.PROPOSAL: self.proposal,
                job.intake.DEMO: self.demo,
                "trusted-keys.json": keys,
            },
        )
        self.issue = self.mute(job.producer, "freeze_original", self.owner)
        self.fresh = self.mute(job.bridge, "_fresh", (self.source, 1000))
        self.scoped = {
            gate: self.write(f"evidence/{gate}.json", {"gate": gate})
            for gate in ("M01", "M02", "M03", "M04", "M07", "M20")
        }
        self.origin = self.write(
            job.intake.RECEIPT,
            dict(
                schema_version=1,
                run_owner=self.run,
                source_revision=self.source["source_revision"],
                release_ready=False,
                demo=self.demo,
                controller_reports={g: self.scoped[g] for g in ("M04", "M20")},
            ),
        )
        self.report = dict(
            gate="M05",
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=self.source["source_revision"],
            input_digests={"proposal_packet": self.proposal},
        )
        self.scoped["M05"] = digest(canonical(self.report) + b"\n")
        self.measure = self.mute(job.acceptance, "report")
        self.measure.side_effect = self.measured
        self.audit = self.mute(job.controller_delivery, "reconcile", self.scoped)
        self.retain = self.mute(job.lab, "capture")
        self.retain.side_effect = lambda *args, **kw: kw["pins"]

    def mute(self, module, name, result=None):
        return self.enterContext(patch.object(module, name, return_value=result))

    def write(self, path, obj):
        return job.producer.put(self.state, path, obj)

    def measured(self, gate, profile, root, state):
        self.assertEqual((gate, profile, root, state), ("M05", "local-cpu", self.root, self.state))
        self.assertEqual(os.environ[job.ENV], self.proposal)
        return self.report

    def test_intake_bytes_are_pinned_before_proposal_and_rechecked_after_shutdown(self):
        pin = job.start(self.root, intake_pin=self.origin)
        receipt = job._read(self.state, pin, self.run)
        self.assertEqual(receipt["upstream"], {g: self.scoped[g] for g in ("M02", "M03", "M07")})
        self.write("evidence/M02.json", dict(gate="M02", changed=True))
        with self.assertRaisesRegex(final.Invalid, "digest-mismatch"):
            self.resume(pin)
        del receipt["upstream"]["M02"]
        without = self.write(job.RECEIPT, receipt)
        with self.assertRaises(Rejected):
            self.resume(without)

    def test_intake_change_during_measurement_refuses_isolation_receipt(self):
        def changed(*args, **kwargs):
            self.write("evidence/M02.json", dict(gate="M02", changed=True))
            return self.measured(*args, **kwargs)

        self.measure.side_effect = changed
        with self.assertRaisesRegex(final.Invalid, "digest-mismatch"):
            job.start(self.root, intake_pin=self.origin)
        self.assertFalse((self.state / job.RECEIPT).exists())

    def resume(self, pin):
        return job.resume(self.root, self.state, pin=pin, run_owner=self.run, source=self.source)

    def finish(self, pin):
        return job.finish(
            self.root, {"plan": 1}, expected="1" * 64, pin=pin, intake_pin=self.origin
        )

    def joint(self, **updates):
        reports = {k: self.scoped.get(k, digest(k.encode())) for k in job.combined.campaign.GATES}
        owner = self.owner | dict(report_pins=reports) | updates
        index = digest(b"index")
        self.write(
            "ci-serving-native/retention-private.json",
            dict(authority=owner, index_pin=index, release_ready=False),
        )
        joint = dict(
            schema_version=1,
            status="inconclusive",
            release_ready=False,
            serving_owner=owner,
            serving_index_pin=index,
            canary_pins=dict(report="6" * 64),
            recovery_pins=dict(report="7" * 64),
            reports=dict(**reports, M16="6" * 64, M17="7" * 64),
        )
        self.write(job.recovery.RECEIPT, joint)
        return joint

    def test_inconsistent_joined_pins_fail_before_reopening_the_archive(self):
        pin = job.start(self.root, intake_pin=self.origin)
        for field in ("serving_owner", "canary_pins", "recovery_pins", "serving_index_pin"):
            joint = self.joint()
            changed = "0" * 64
            if field == "serving_owner":
                joint[field]["report_pins"]["M03"] = changed
            elif field == "serving_index_pin":
                joint[field] = changed
            else:
                joint[field]["report"] = changed
            self.write(job.recovery.RECEIPT, joint)
            reason = "isolation-export" if field == "serving_index_pin" else "isolation-reports"
            with self.subTest(field=field), self.assertRaisesRegex(final.Invalid, reason):
                self.finish(pin)

    def test_one_proposal_before_cleanup_and_same_archived_owner_afterwards(self):
        pin = job.start(self.root, intake_pin=self.origin)
        self.assertNotIn(job.ENV, os.environ)
        self.audit.assert_called_once_with(
            self.state,
            demo_pin=self.demo,
            proposal_pin=self.proposal,
            revision=self.source["source_revision"],
            keys_pin=digest(canonical({"trust": "test"})),
        )
        self.assertEqual(self.resume(pin), self.owner)
        self.assertEqual(self.fresh.call_count, 2)
        self.joint()
        (self.state / job.lab.STORE).mkdir()
        (self.state / "ci-serving-native/retained").mkdir(parents=True)
        counts = {"M01": 10, "M04": 764, "M05": 58, "M20": 725}
        with (
            patch.object(job.combined.serving, "replay") as retained,
            patch.object(job.combined, "_frozen_values", return_value=(self.source, {})),
            patch("scripts.ci_isolation_criteria.verify", return_value=counts) as replay,
        ):
            self.assertEqual(self.finish(pin), counts)
            self.assertEqual(retained.call_args.kwargs["index_pin"], digest(b"index"))
            self.assertEqual(replay.call_args.kwargs["pins"], {k: self.scoped[k] for k in counts})
            self.assertEqual(replay.call_args.kwargs["proposal"], self.proposal)
        with self.assertRaisesRegex(final.Invalid, "isolation-repeat"):
            job.start(self.root, intake_pin=self.origin)
        self.issue.assert_called_once()
        self.measure.assert_called_once()

    def test_attempt_and_frozen_owner_are_checked_before_replay(self):
        pin = job.start(self.root, intake_pin=self.origin)
        with self.assertRaisesRegex(final.Invalid, "isolation-attempt"):
            job.resume(
                self.root, self.state, pin=pin, run_owner=dict(run_attempt=2), source=self.source
            )
        self.joint(freeze_pin="0" * 64)
        with self.assertRaisesRegex(final.Invalid, "isolation-owner"):
            self.finish(pin)
        self.joint()
        self.write("evidence/M05.json", {"gate": "M05"})
        with self.assertRaises((Rejected, final.Invalid)):
            self.finish(pin)

    def test_different_controller_or_upstream_cannot_be_substituted(self):
        self.scoped["M04"] = "0" * 64
        with self.assertRaisesRegex(final.Invalid, "isolation-controller"):
            job.start(self.root, intake_pin=self.origin)
        self.retain.assert_not_called()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_replaced_evaluation_and_expired_window_stop_consumption(self):
        pin = job.start(self.root, intake_pin=self.origin)
        self.write("evidence/M07.json", {"changed": True})
        with self.assertRaises((Rejected, final.Invalid)):
            self.resume(pin)
        self.fresh.side_effect = Rejected("expired")
        with self.assertRaisesRegex(Rejected, "expired"):
            self.resume(pin)
        self.issue.assert_called_once()

    def test_bad_measurement_and_interruption_do_not_leave_an_inherited_pin(self):
        self.report["status"] = "inconclusive"
        with self.assertRaisesRegex(final.Invalid, "isolation-result"):
            job.start(self.root, intake_pin=self.origin)
        self.assertNotIn(job.ENV, os.environ)
        self.measure.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            job._measure(self.root, self.state, self.proposal)
        self.assertNotIn(job.ENV, os.environ)
        self.assertFalse((self.state / job.RECEIPT).exists())
        self.retain.assert_not_called()

    def test_workflow_requires_both_receipts_and_cleanup(self):
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/serving-consumer.yml"
        text = workflow.read_text(encoding="utf-8")
        names = (
            "id: intake_complete",
            "id: isolation",
            "isolation.start(",
            "id: stop_producer_cluster",
            "id: consumer_native",
            "with-recovery with-isolation",
            "id: stop_sql",
            "id: consumer_cleanup",
            "counts = job.finish(",
            "lab = isolation.finish(",
        )
        marks = [text.index(s) for s in names]
        self.assertEqual(marks, sorted(marks))
        self.assertIn("steps.isolation.outcome == 'success'", text)
        self.assertEqual(
            text.count("M05_ORIGINAL_RECEIPT: ${{ steps.isolation.outputs.receipt }}"), 5
        )
