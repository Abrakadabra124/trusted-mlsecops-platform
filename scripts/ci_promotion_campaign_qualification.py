"""Original M10 producer wiring with signed offline inputs and no native services."""

import copy
import os
import unittest
from unittest.mock import patch

from mlsecops import ci_transfer
from mlsecops import final_evidence as final
from mlsecops.contracts import (
    Rejected,
    atomic_write,
    bounded_read,
    canonical,
    decode,
    digest,
    write_json,
)
from scripts import ci_promotion_campaign as job
from scripts import frozen_candidate_transfer_qualification as fixtures
from scripts import promotion_gate_native as gate


class OriginalPromotionCampaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.TransferTests.setUpClass()
        cls.addClassCleanup(fixtures.TransferTests.doClassCleanups)

    def setUp(self):
        fixture = fixtures.TransferTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fx = fixture.fx
        self.root, self.state = fixture.root, fixture.state
        self.owner = fixture.owner
        run = self.owner["run_owner"]
        run["repository"] = ci_transfer.REPOSITORY
        self.enterContext(
            patch.dict(
                os.environ,
                GITHUB_REPOSITORY=run["repository"],
                GITHUB_RUN_ID=str(run["run_id"]),
                GITHUB_RUN_ATTEMPT=str(run["run_attempt"]),
                GITHUB_JOB=run["producer_job"],
                GITHUB_SHA=self.owner["expected"]["source_revision"],
            )
        )
        for name in job.PINS.values():
            os.environ.pop(name, None)
        self.enterContext(patch.object(job.producer, "hosted"))
        self.clock = self.enterContext(patch.object(job.bridge, "_now", return_value=fixture.clock))
        self.enterContext(
            patch.object(job.producer, "freeze_original", side_effect=AssertionError("reproposal"))
        )
        # Reuse the original signed fixture with the producer at the end of M05.
        # Only the temporary fixture's prebuilt M10 report is removed.
        (self.state / job.REPORT).unlink()
        for marker in ("workspace.json", "storage.json"):
            write_json(self.state / marker, {})
        self.proposal = self.owner["freeze"]["evidence/release-native.json"]
        m05 = copy.deepcopy(self.fx.reports["M05"])
        m05["input_digests"]["proposal_packet"] = self.proposal
        write_json(self.state / "evidence/M05.json", m05)
        self.report = self.fx.reports["M10"]
        self.packet = decode(
            final.blob(self.state, self.report["artifact_hashes"]["promotion_primary"])
        )
        self.native = self.enterContext(patch.object(gate, "qualify", side_effect=self.measure))

    def measure(self, root, state):
        # Exercise acceptance.report and the actual native owner-pin parser.
        self.assertEqual((root, state), (self.root, self.state))
        self.assertEqual(gate.pins_from_owner(), self.owner["freeze"])
        raw = canonical(self.packet) + b"\n"
        atomic_write(state / job.PRIMARY, raw)
        metrics = self.report["metrics"].copy()
        return dict(
            status="pass",
            started_at=self.report["started_at"],
            source_dirty=False,
            cases=self.report["cases"],
            checks=metrics.pop("checks"),
            metrics=metrics,
            input_digests=self.report["input_digests"],
            artifact_hashes=self.report["artifact_hashes"] | {"promotion_primary": digest(raw)},
            limitations=self.report["residual_risks"],
        )

    def capture(self):
        return job.capture(self.root, owner=self.owner)

    def assert_clean(self):
        self.assertTrue(set(job.PINS.values()).isdisjoint(os.environ))

    def test_wrong_attempt_revision_or_frozen_identity_cannot_start(self):
        for change in ({"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_SHA": "9" * 40}):
            with patch.dict(os.environ, change), self.assertRaises(Rejected):
                self.capture()
        with patch.dict(self.owner, freeze_pin="0" * 64), self.assertRaises(Rejected):
            self.capture()
        with patch.dict(self.owner["expected"], model_sha256="0" * 64), self.assertRaises(Rejected):
            self.capture()
        for path in self.owner["freeze"]:
            with self.subTest(path=path), patch.dict(self.owner["freeze"], {path: "0" * 64}):
                with self.assertRaises(Rejected):
                    self.capture()
        self.native.assert_not_called()
        self.assert_clean()

    def test_foreign_m05_packet_cannot_select_another_proposal(self):
        path = self.state / "evidence/M05.json"
        other = decode(bounded_read(path))
        other["input_digests"]["proposal_packet"] = digest(b"other")
        write_json(path, other)
        with self.assertRaises(Rejected):
            self.capture()
        self.native.assert_not_called()

    def test_no_reuse_of_report_primary_archive_or_inherited_pins(self):
        for name in job.PINS.values():
            with patch.dict(os.environ, {name: "foreign"}):
                with self.assertRaises(Rejected):
                    self.capture()
                self.assertEqual(os.environ[name], "foreign")
        for name in (job.REPORT, job.PRIMARY, job.STORE):
            path = self.state / name
            atomic_write(path, b"previous")
            with self.subTest(path=name), self.assertRaises(Rejected):
                self.capture()
            self.assertEqual(bounded_read(path), b"previous")
            path.unlink()
        self.native.assert_not_called()
        self.assert_clean()

    def test_window_is_checked_before_and_after_measurement(self):
        expires = self.fx.values["proposal_expires_at"]
        self.clock.return_value = expires - 599
        with self.assertRaises(Rejected):
            self.capture()
        self.native.assert_not_called()
        self.clock.side_effect = [expires - 600, expires - 599]
        with self.assertRaises(Rejected):
            self.capture()
        self.native.assert_called_once()
        self.assertFalse((self.state / job.STORE).exists())
        self.assert_clean()

    def test_changed_frozen_input_during_measurement_prevents_retention(self):
        def changed(root, state):
            result = self.measure(root, state)
            write_json(state / "storage-trust.json", {"changed": True})
            return result

        self.native.side_effect = changed
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            self.capture()
        self.native.assert_called_once()
        self.assert_clean()
        self.assertFalse((self.state / job.REPORT).exists())
        self.assertFalse((self.state / job.STORE).exists())

    def test_interrupted_native_gate_clears_every_scoped_variable(self):
        self.native.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.capture()
        self.assert_clean()
        self.assertFalse((self.state / job.REPORT).exists())

    def test_failure_inconclusive_or_authorization_never_returns_a_report_pin(self):
        for change in (
            {"status": "fail", "exit_code": 1},
            {"status": "inconclusive", "exit_code": 2},
            {"release_ready": True},
            {"source_dirty": True},
            {"scope": "unrelated"},
            {"artifact_hashes": {"actual_proposal_report": digest(b"foreign")}},
            {"metrics": self.report["metrics"] | {"actual_release_authorization": "pass"}},
        ):
            result = self.report | {"scope": gate.SCOPE} | change
            with (
                self.subTest(field=next(iter(change))),
                patch.object(job.acceptance, "report", return_value=result),
                self.assertRaises(Rejected),
            ):
                self.capture()
            self.assert_clean()
            self.assertFalse((self.state / job.REPORT).exists())

    def test_resealed_but_invalid_denials_cannot_enter_the_archive(self):
        self.packet["actual"]["audit"]["incidents"].pop()
        with self.assertRaises(Rejected):
            self.capture()
        self.native.assert_called_once()
        self.assert_clean()
        self.assertFalse((self.state / job.STORE).exists())

    def test_failed_retention_does_not_return_a_pin(self):
        with patch.object(job.retention, "capture", side_effect=Rejected("retention")):
            with self.assertRaisesRegex(Rejected, "retention"):
                self.capture()
        self.assert_clean()

    def test_one_original_signed_refusal_survives_independent_archive_replay(self):
        owner = copy.deepcopy(self.owner)
        pin = self.capture()
        self.assertEqual(owner, self.owner)
        self.native.assert_called_once()
        self.assert_clean()
        report = decode(final.pinned(self.state / job.REPORT, pin))
        self.assertEqual(report["metrics"]["checks"], 19)
        self.assertEqual(report["metrics"]["actual_release_authorization"], "inconclusive")
        self.assertEqual(report["metrics"]["actual_sequence"], 0)
        self.assertEqual(report["metrics"]["controlled_sequence"], 1)
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["artifact_hashes"]["actual_proposal_report"], self.proposal)
        cases = {case["id"]: case["actual"] for case in report["cases"]}
        self.assertEqual(cases["actual-candidate-denied"], "release_assurance_required")
        self.assertEqual(cases["actual-signed-denials-delivered"], 2)
        self.assertEqual(cases["actual-signed-proposal"], owner["expected"]["subject_sha256"])
        store = self.state / job.STORE
        self.assertEqual(
            job.retention.replay(store, "M10", pin, self.fx.values, owner["freeze"], self.fx.keys),
            pin,
        )
        self.assertEqual(final.blob(store, pin), bounded_read(self.state / job.REPORT))
        for ref in report["artifact_hashes"].values():
            self.assertEqual(digest(final.blob(store, ref)), ref)
