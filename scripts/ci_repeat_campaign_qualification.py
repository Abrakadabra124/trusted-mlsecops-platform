"""Offline M21 and six-run fixtures. No proposal issuer, tracking service or training."""

import copy
import os
import shutil
import subprocess
import unittest
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import ci_transfer
from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, decode, digest, read_json
from scripts import ci_repeat_campaign as job
from scripts import m18_intake_retention_qualification as intake_fixtures
from scripts import reproducibility_offline_qualification as repeats


class RepeatCampaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class SixRuns(repeats.OfflineRepeat):
            pass

        cls.fx = SixRuns
        cls.addClassCleanup(SixRuns.doClassCleanups)
        # Preserve empty Git configuration values after Windows environment restoration.
        with patch.object(subprocess, "run", partial(subprocess.run, env=os.environ.copy())):
            SixRuns.setUpClass()

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        shutil.copyfile(repeats.ROOT / "data.lock", self.root / "data.lock")
        self.values = v = self.fx.values | dict(trust=digest(b"trust"), data_lock=digest(b"lock"))
        self.enterContext(
            patch.object(
                os,
                "environ",
                dict(
                    GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
                    GITHUB_RUN_ID="31",
                    GITHUB_RUN_ATTEMPT="2",
                    GITHUB_JOB="fixture",
                    GITHUB_SHA=v["source_revision"],
                ),
            )
        )
        self.enterContext(patch.object(job.producer, "hosted"))
        self.issue = self.enterContext(patch.object(job.producer, "freeze_original"))
        self.addCleanup(self.issue.assert_not_called)
        self.fresh = self.enterContext(patch.object(job.bridge, "_fresh", return_value=(v, 1000)))
        self.live = self.enterContext(
            patch.object(job.acceptance, "report", side_effect=self.run_gate)
        )
        self.run_owner = job.producer.run_owner()
        self.build_intake()
        # The offline fixture uses a placeholder DEMO. Bind its primary and outer report
        # to the controlled M21 record before handing any report pin to the reader.
        self.report = copy.deepcopy(self.fx.report)
        self.report["input_digests"]["frozen_demo"] = v["frozen_demo"]
        self.primary = read_json(self.fx.state / "evidence/reproducibility-qualification.json")
        self.primary["input_digests"]["frozen_demo"] = v["frozen_demo"]
        self.report["artifact_hashes"]["reproducibility_qualification"] = digest(
            canonical(self.primary) + b"\n"
        )

    def put(self, name, data):
        return job.producer.put(self.state, name, data)

    def build_intake(self):
        v = self.values
        metadata = decode(final.blob(self.fx.state, v["evaluation_artifacts"]["metadata"]))
        demo = dict(
            candidate=dict(candidate_reference=v["candidate_reference"], metadata=metadata),
            evaluation_reference=v["evaluation_reference"],
            evaluation=dict(
                candidate_reference=v["candidate_reference"], holdout_access=dict(slot=1)
            ),
            dataset=dict(dataset_reference=v["dataset_reference"]),
        )
        v["frozen_demo"] = self.put(job.intake.DEMO, demo)
        self.freeze = {
            job.intake.DEMO: v["frozen_demo"],
            "trusted-keys.json": self.put("trusted-keys.json", {"trust": "fixture"}),
        }
        intake = intake_fixtures.IntakeArchives()
        intake.root, intake.state = repeats.ROOT, self.state
        intake.fx = SimpleNamespace(freeze=self.freeze)
        intake.values, intake.demo = v, demo
        intake.owner = dict(run_owner=self.run_owner)
        intake.build()
        self.receipt = dict(
            schema_version=1,
            source_revision=v["source_revision"],
            run_owner=self.run_owner,
            demo=v["frozen_demo"],
            pins=intake.pins,
            controller_reports={g: digest(g.encode()) for g in ("M04", "M20")},
            release_ready=False,
        )
        self.intake_pin = self.put(job.intake.RECEIPT, self.receipt)

    def run_gate(self, gate, profile, root, *, state):
        self.assertEqual((gate, profile, root, state), ("M06", "local-cpu", self.root, self.state))
        self.assertEqual(os.environ[job.ENV], self.receipt["demo"])
        self.put("evidence/reproducibility-qualification.json", self.primary)
        return self.report

    def measure(self):
        return job.measure(self.root, intake_pin=self.intake_pin)

    def owner(self):
        v = self.values
        source = {k: v[k] for k in ("source_fingerprint", "source_revision", "image_id")}
        proposal = dict(
            status="pass",
            release_ready=False,
            source_dirty=False,
            source=source,
            subject_sha256=digest(b"subject"),
            proposal_reference=digest(b"proposal"),
            model_sha256=v["model"],
        )
        self.freeze[job.PROPOSAL] = self.put(job.PROPOSAL, proposal)
        return dict(
            run_owner=self.run_owner,
            freeze=self.freeze,
            expected=source,
            freeze_pin=digest(b"freeze"),
        )

    def test_wrong_receipt_owner_or_changed_original_blocks_measurement(self):
        with self.assertRaises(Rejected):
            job.measure(self.root, intake_pin="0" * 64)
        for fields in (
            dict(run_owner=self.run_owner | dict(run_attempt=3)),
            dict(source_revision="0" * 40),
            dict(release_ready=True),
            dict(pins=self.receipt["pins"] | dict(report="0" * 64)),
            dict(demo="0" * 64),
        ):
            with self.subTest(fields=tuple(fields)), self.assertRaises(Rejected):
                job.measure(
                    self.root, intake_pin=self.put(job.intake.RECEIPT, self.receipt | fields)
                )
        self.put(job.intake.RECEIPT, self.receipt)
        self.put(job.intake.DEMO, {"changed": True})
        with self.assertRaises(Rejected):
            self.measure()
        self.live.assert_not_called()
        self.assertNotIn(job.ENV, os.environ)

    def test_inherited_pin_and_previous_proposal_prevent_a_new_run(self):
        with patch.dict(os.environ, {job.ENV: "foreign"}):
            with self.assertRaises(Rejected):
                self.measure()
            self.assertEqual(os.environ[job.ENV], "foreign")
        (self.state / job.producer.CLAIM).mkdir()
        with self.assertRaises(Rejected):
            self.measure()
        self.live.assert_not_called()

    def test_no_report_or_environment_leak_on_failure_or_interruption(self):
        good = self.report
        for update in (
            dict(status="inconclusive", exit_code=2),
            dict(status="fail", exit_code=1),
            dict(source_dirty=True),
            dict(source_revision="1" * 40),
            dict(release_ready=True),
            *(
                dict(input_digests=good["input_digests"] | {field: "0" * 64})
                for field in (
                    "frozen_demo",
                    "candidate_reference",
                    "evaluation_reference",
                    "model_digest",
                    "dataset_reference",
                    "candidate_training_input",
                    "source_fingerprint",
                    "worker_image",
                )
            ),
        ):
            self.report = good | update
            with self.subTest(update=tuple(update)), self.assertRaises(Rejected):
                self.measure()
            self.assertNotIn(job.ENV, os.environ)
        self.live.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.measure()
        self.assertNotIn(job.ENV, os.environ)
        self.assertFalse((self.state / job.REPORT).exists())

    def test_measure_rechecks_demo_after_the_gate_returns(self):
        def changed(*args, **kwargs):
            self.put(job.intake.DEMO, dict(changed=True))
            return self.run_gate(*args, **kwargs)

        self.live.side_effect = changed
        with self.assertRaises(Rejected):
            self.measure()
        self.assertNotIn(job.ENV, os.environ)
        self.assertFalse((self.state / job.REPORT).exists())

    def test_capture_uses_current_owner_and_exact_published_bytes(self):
        pin = self.measure()
        self.assertEqual(pin, digest(canonical(self.report) + b"\n"))
        self.assertNotIn(job.ENV, os.environ)
        with self.assertRaises(Rejected):
            self.measure()
        self.live.assert_called_once()
        owner = self.owner()
        foreign = owner | dict(run_owner=self.run_owner | dict(run_attempt=4))
        with self.assertRaises(Rejected):
            job.capture(self.root, pin=pin, owner=foreign)
        self.fresh.assert_not_called()
        with patch.object(job.driver, "verify_reproducibility") as verifier:
            with self.assertRaises(Rejected):
                job.capture(self.root, pin="0" * 64, owner=owner)
            self.put(job.REPORT, self.report | dict(extra=True))
            with self.assertRaises(Rejected):
                job.capture(self.root, pin=pin, owner=owner)
            verifier.assert_not_called()
        self.assertFalse((self.state / job.STORE).exists())

    def test_expired_owner_or_changed_candidate_never_reaches_retention(self):
        pin, owner = self.measure(), self.owner()
        with patch.object(job.retention, "capture") as retain:
            self.fresh.side_effect = Rejected("expired")
            with self.assertRaisesRegex(Rejected, "expired"):
                job.capture(self.root, pin=pin, owner=owner)
            self.fresh.side_effect = None
            self.values["candidate_reference"] = "0" * 64
            with self.assertRaisesRegex(Rejected, "candidate-inputs"):
                job.capture(self.root, pin=pin, owner=owner)
            retain.assert_not_called()

    def test_owner_revision_demo_and_public_keys_must_match(self):
        pin, owner = self.measure(), self.owner()
        with patch.object(job.driver, "verify_reproducibility") as verify:
            for name, change, reason in (
                ("expected", "source_revision", "repeat-revision"),
                ("freeze", job.intake.DEMO, "repeat-demo"),
                ("freeze", "trusted-keys.json", "digest-mismatch"),
            ):
                changed = owner | {name: owner[name] | {change: "0" * 64}}
                with self.subTest(change=change), self.assertRaisesRegex(Rejected, reason):
                    job.capture(self.root, pin=pin, owner=changed)
            verify.assert_not_called()

    def test_missing_archived_report_cannot_confirm_capture(self):
        pin, owner = self.measure(), self.owner()
        with (
            patch.object(job.driver, "verify_reproducibility"),
            patch.object(job.retention, "capture", return_value=self.state / job.STORE),
            self.assertRaisesRegex(final.Missing, "material-missing"),
        ):
            job.capture(self.root, pin=pin, owner=owner)

    def test_six_native_records_are_reopened_from_the_private_archive(self):
        pin, owner = self.measure(), self.owner()
        v = self.values
        for ref in (v["policy"], v["model"], v["evaluation_artifacts"]["metadata"]):
            final.retain(self.state, final.blob(self.fx.state, ref))
        campaign = self.state / "reproducibility" / self.fx.campaign.name
        shutil.copytree(self.fx.campaign, campaign, ignore=shutil.ignore_patterns("keys"))
        vector = campaign / "candidate-replay.json"
        original = vector.read_bytes()
        vector.write_bytes(original + b" ")
        with self.assertRaisesRegex(Rejected, "repeat-material-digest"):
            job.capture(self.root, pin=pin, owner=owner)
        self.assertFalse((self.state / job.STORE).exists())
        vector.write_bytes(original)
        self.assertEqual(job.capture(self.root, pin=pin, owner=owner), pin)
        saved = shutil.copytree(self.state / job.STORE, self.root / "saved")
        shutil.rmtree(self.state)
        self.assertEqual(job.retention.replay(saved, "M06", pin, v, self.freeze, {}), pin)
        self.assertEqual(decode(final.blob(saved, pin)), self.report)
