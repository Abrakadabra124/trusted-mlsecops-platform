"""Offline M10 checks against the signed producer fixture, without release authority."""

import copy
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, atomic_write, canonical, decode, digest
from scripts import final_evidence_qualification as producer
from scripts import m18_decision_retention as retention
from scripts import m18_delivery_freeze as delivery
from scripts import m18_promotion_replay as replay


class OriginalPromotion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        producer.FinalEvidenceContracts.setUpClass()
        cls.addClassCleanup(producer.FinalEvidenceContracts.tearDownClass)
        cls.fx = producer.FinalEvidenceContracts()
        cls.addClassCleanup(cls.fx.doCleanups)
        cls.fx.setUp()
        cls.fx.build()
        cls.primary = final.blob(
            cls.fx.state, cls.fx.reports["M10"]["artifact_hashes"]["promotion_primary"]
        )

    def setUp(self):
        self.packet = decode(self.primary)
        self.report = copy.deepcopy(self.fx.reports["M10"])
        self.actual = self.packet["actual"]
        self.control = self.packet["controlled"]

    def verify(self, latest=None):
        # Rehash the changed fixture to exercise semantic checks after the byte check.
        # The frozen proposal, candidate bindings and public keys remain independent.
        fx = self.fx
        self.report["artifact_hashes"]["promotion_primary"] = fx.put(self.packet)
        replay.verify_primary(
            self.report,
            lambda ref: final.blob(fx.state, ref),
            fx.values,
            fx.freeze,
            fx.keys,
            latest or fx.latest,
        )

    def test_only_the_pinned_original_is_counted_after_offline_replay(self):
        fx = self.fx
        freeze_pin = fx.pinfile(
            delivery.RECEIPT,
            dict(
                schema_version=1,
                **fx.source,
                freeze=fx.freeze,
                policy_reference=fx.values["policy_reference"],
            ),
        )
        args = (fx.root, fx.state, freeze_pin)
        self.assertNotIn("M10", delivery.replay(*args).get("verified_source_reports", {}))
        report_pin = fx.index["reports"]["M10"]
        path = fx.state / "evidence/M10-promotion-primary.json"
        atomic_write(path, self.primary + b"\n")
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            delivery.replay(*args, promotion_pin=report_pin)
        self.assertFalse((fx.state / "m18-M10-originals").exists())
        atomic_write(path, self.primary)
        result = delivery.replay(*args, promotion_pin=report_pin)
        self.assertEqual(result["verified_source_reports"], {"M10": report_pin})
        self.assertIs(result["release_ready"], False)
        self.assertEqual(self.report["metrics"]["actual_release_authorization"], "inconclusive")
        self.assertEqual(len(self.report["cases"]), 19)
        archive = fx.state / "m18-M10-originals"
        self.assertEqual(
            retention.replay(archive, "M10", report_pin, fx.values, fx.freeze, fx.keys), report_pin
        )

    def test_original_cannot_borrow_the_control_envelopes_or_authority(self):
        self.verify()
        for name, target, change in (
            ("proposal", self.packet, {"actual_proposal": self.control["proposal"]}),
            ("policy", self.packet, {"actual_policy": self.control["proof"]["policy_envelope"]}),
            (
                "approval",
                self.actual["request"],
                {"approval_reference": self.control["request"]["approval_reference"]},
            ),
            (
                "assurance",
                self.actual["request"],
                {"assurance_reference": self.control["request"]["assurance_reference"]},
            ),
        ):
            with self.subTest(field=name), patch.dict(target, change), self.assertRaises(Rejected):
                self.verify()

    def test_signed_deliveries_must_fit_their_own_windows(self):
        for number, incident in enumerate(self.actual["audit"]["incidents"]):
            # The producer signs each receipt one millisecond after ingestion.
            windows = copy.deepcopy(self.actual["windows"])
            windows[number][1] = incident["ingested_at_ms"] + 1
            with self.subTest(delivery=number), patch.dict(self.actual, windows=windows):
                self.verify()
                windows[number][1] -= 1
                with self.assertRaises(Rejected):
                    self.verify()

    def test_matching_retry_cannot_hide_a_predecessor_of_the_first_event(self):
        for snapshot in ("committed", "repeated"):
            self.control[snapshot]["events"][0]["previous_sha256"] = digest(b"foreign")
        with self.assertRaises(Rejected):
            self.verify()

    def test_control_event_at_expiry_is_invalid_even_when_retry_matches(self):
        expires = self.control["selection"]["expires_at"]
        latest = datetime.fromtimestamp(expires + 1, UTC)
        self.report["finished_at"] = latest.isoformat()
        events = [self.control[k]["events"][0] for k in ("committed", "repeated")]
        for event in events:
            event["epoch"] = f"{expires - 1}.999999"
        self.verify(latest)
        for event in events:
            event["epoch"] = f"{expires}.000000"
        with self.assertRaises(Rejected):
            self.verify(latest)

    def test_control_event_requires_a_finite_journal_timestamp(self):
        for epoch in (None, True, "-1", "NaN", "1e2", "0.1234567"):
            with self.subTest(epoch=epoch), self.assertRaises(Rejected):
                for snapshot in ("committed", "repeated"):
                    self.control[snapshot]["events"][0]["epoch"] = epoch
                self.verify()

    def test_capture_cannot_start_at_original_proposal_expiry(self):
        expired = datetime.fromtimestamp(self.fx.values["proposal_expires_at"], UTC)
        latest = expired + timedelta(seconds=1)
        # A historical replay after expiry remains valid for an earlier capture.
        self.verify(latest)
        self.report["finished_at"] = latest.isoformat()
        self.report["started_at"] = (expired - timedelta(microseconds=1)).isoformat()
        self.verify(latest)
        self.report["started_at"] = expired.isoformat()
        with self.assertRaises(Rejected):
            self.verify(latest)

    def test_frozen_proposal_cannot_lose_its_validity_window(self):
        with patch.dict(self.fx.values):
            del self.fx.values["proposal_expires_at"]
            with self.assertRaises(Rejected):
                self.verify()

    def test_control_proposal_must_match_its_own_request(self):
        self.assertEqual(
            digest(canonical(self.control["proposal"])),
            self.control["request"]["proposal_reference"],
        )
        self.control["proposal"] = self.packet["actual_proposal"]
        with self.assertRaises(Rejected):
            self.verify()

    def test_missing_approval_denial_cannot_cite_the_successful_request(self):
        refusal = self.control["negatives"]["missing-approval"]
        self.assertEqual(refusal["request"], self.control["request"] | {"approval_reference": None})
        refusal["request"] = self.control["request"]
        with self.assertRaises(Rejected):
            self.verify()

    def test_foreign_environment_denial_must_observe_a_different_environment(self):
        refusal = self.control["negatives"]["foreign-environment-replay"]
        self.assertEqual(refusal["request"], self.control["request"])
        self.assertNotEqual(refusal["environment"], self.control["selection"]["environment"])
        with patch.dict(refusal, environment=self.control["selection"]["environment"]):
            with self.assertRaises(Rejected):
                self.verify()
        refusal["request"]["approval_reference"] = None
        with self.assertRaises(Rejected):
            self.verify()
