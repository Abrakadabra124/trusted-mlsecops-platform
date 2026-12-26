"""Hosted producer orchestration checked with explicit synthetic observations and no infrastructure."""

import unittest
from copy import deepcopy
from io import StringIO
from unittest.mock import DEFAULT, Mock, patch

from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_campaign_publish as campaign
from scripts import ci_candidate_transfer as bridge
from scripts.ci_campaign_guard_qualification import SourceRun


class PublishOriginalTests(unittest.TestCase):
    prepare_name = "prepare"
    prepare_args = {}

    def setUp(self):
        self.events = []
        self.metadata = SourceRun(self)
        self.run, self.source = self.metadata.owner, self.metadata.source
        self.writer = object()
        self.origin = dict(workspace_id="c" * 32, container_id="a" * 64)
        self.key = bytes(range(32))
        self.now = 2200
        self.values = dict(proposal_issued_at=900, captured_at=999, proposal_expires_at=4000)
        self.packets = {
            name: {"context": {"issued_at": 1000, "expires_at": 2800}}
            for name in (
                "candidate-shared",
                "candidate-serving",
                "upstream-serving",
                "validation-serving",
            )
        }
        self.prepared = dict(
            owner=dict(run_owner=self.run, expected=self.source), reports={}, sealed=self.packets
        )

        def fresh(*args):
            self.events.append("fresh")
            return self.values, self.now

        self.fresh = self.enterContext(patch.object(bridge, "_fresh", side_effect=fresh))

        def observe(module, name, value, *, create=False, event=None):
            def seen(*args, **kwargs):
                self.events.append(event or name)
                return DEFAULT

            return self.enterContext(
                patch.object(module, name, side_effect=seen, return_value=value, create=create)
            )

        self.marker = observe(campaign.storage_bootstrap, "validate", self.origin)
        self.cleanup = observe(campaign.cluster_owner, "cleanup", None)
        original = observe(campaign.producer, "prepare", self.prepared)
        isolated = observe(campaign.producer, "prepare_from_isolation", self.prepared, create=True)
        if self.prepare_name == "prepare":
            self.prepare = original
            self.addCleanup(isolated.assert_not_called)
        else:
            self.prepare = isolated
            self.addCleanup(original.assert_not_called)
        self.stop = observe(campaign.recovery, "stop_owned", None)
        self.capture = observe(campaign, "capture_recovery", "9" * 64, create=True)
        self.verify = observe(campaign, "verify_recovery", None, create=True)
        self.security_pin = "6" * 64
        self.statistical_pin = "8" * 64
        self.decision_pin = digest(b"decision receipt")
        self.statistical_proof = {"receipt_pin": "4" * 64}
        self.statistics = observe(campaign.statistical, "capture", self.statistical_proof)
        self.read_statistics = observe(campaign.statistical, "recheck", None, event="statistics")

        self.proof = {"receipt_pin": "7" * 64}
        self.m23 = observe(campaign.security, "finish", self.proof)
        self.read_security = observe(campaign.security, "recheck", None, event="security")
        self.plan = {"source_revision": self.source["source_revision"]}
        self.measurement_pin = digest(b"inventory measurement")
        self.inventory_proof = dict(receipt_pin=digest(b"inventory archive"), plan=self.plan.copy())
        self.start_inventory = observe(campaign.inventory, "start", self.measurement_pin)
        self.finish_inventory = observe(
            campaign.inventory, "finish", self.inventory_proof, event="inventory.finish"
        )
        self.read_inventory = observe(
            campaign.inventory, "recheck", None, event="inventory.recheck"
        )
        self.observe = observe(campaign.receipt, "offline_pin", "f" * 64)
        self.publish = observe(campaign.handoff, "publish", ("public", {"private": "receipt"}))
        self.checkpoint = Mock()

    def run_campaign(self, **changes):
        def source_api(method, path):
            if path == self.metadata.run_path:
                self.events.append("run_metadata")
            return self.metadata.api(method, path)

        args = dict(
            api=self.writer,
            source_api=source_api,
            key=self.key,
            run_owner=self.run,
            source=self.source,
            checkpoint=self.checkpoint,
        )
        if self.prepare_args:
            args["recovery_plan"] = self.plan
            args["security_pin"] = self.security_pin
            args["statistical_pin"] = self.statistical_pin
        return campaign.publish_original("root", "state", **(args | self.prepare_args | changes))

    def test_single_prepare_stop_observation_and_signed_publication(self):
        self.assertEqual(self.run_campaign(), ("public", {"private": "receipt"}))
        self.assertEqual(
            self.events,
            [
                "run_metadata",
                "validate",
                "cleanup",
                self.prepare_name,
                *(["capture", "capture_recovery"] if self.prepare_args else []),
                "stop_owned",
                "validate",
                "offline_pin",
                *(
                    ["verify_recovery", "finish", "statistics", "fresh"]
                    if self.prepare_args
                    else []
                ),
                "run_metadata",
                "publish",
                "offline_pin",
                *(["verify_recovery", "security", "statistics"] if self.prepare_args else []),
                "run_metadata",
                "fresh",
            ],
        )
        self.prepare.assert_called_once_with("root", "state", key=self.key, **self.prepare_args)
        self.publish.assert_called_once()
        self.assertIs(self.publish.call_args.kwargs["owner"], self.prepared["owner"])
        self.assertIs(self.publish.call_args.kwargs["packets"], self.packets)
        self.assertIs(self.publish.call_args.kwargs["reports"], self.prepared["reports"])
        self.assertEqual(
            self.publish.call_args.kwargs["origin"], self.origin | {"offline_pin": "f" * 64}
        )
        self.assertIs(self.publish.call_args.kwargs["checkpoint"], self.checkpoint)
        self.assertIs(self.publish.call_args.args[0], self.writer)
        self.assertEqual(self.metadata.requests.count(("GET", self.metadata.run_path)), 3)
        self.fresh.assert_called_with("root", "state", self.prepared["owner"])
        self.assertEqual(self.fresh.call_count, 2 if self.prepare_args else 1)
        self.start_inventory.assert_not_called()
        self.finish_inventory.assert_not_called()
        self.read_inventory.assert_not_called()
        if not self.prepare_args:
            self.capture.assert_not_called()
            self.verify.assert_not_called()
            self.m23.assert_not_called()
            self.read_security.assert_not_called()

    def test_originals_require_isolation_and_callable_before_authorization(self):
        callback = Mock()
        invalid = (False, object()) if self.prepare_args else (False, callback)
        for value in invalid:
            with self.assertRaises(Rejected):
                self.run_campaign(on_originals=value, decision_pin=self.decision_pin)
        self.assertEqual(self.events, [])
        self.assertEqual(self.metadata.requests, [])
        callback.assert_not_called()

    def test_decision_pin_without_callback_refused_before_authorization(self):
        for pin in (self.decision_pin, None, False):
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.run_campaign(decision_pin=pin)
        self.assertEqual(self.events, [])
        self.assertEqual(self.metadata.requests, [])

    def test_wrong_or_duplicate_statistical_pins_stop_before_authorization(self):
        invalid = (None, self.security_pin, "5" * 64, "bad")
        if self.prepare_args:
            invalid += (campaign._UNSET,)
        for pin in invalid:
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.run_campaign(statistical_pin=pin)
        self.assertEqual(self.events, [])
        self.assertEqual(self.metadata.requests, [])

    def test_missing_unexpected_or_reused_security_receipt_is_never_accepted(self):
        pins = (
            (campaign._UNSET, None, "5" * 64, "bad")
            if self.prepare_args
            else (self.security_pin, None)
        )
        for pin in pins:
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.run_campaign(security_pin=pin)
        self.assertEqual(self.events, [])
        self.publish.assert_not_called()

    def test_plan_must_match_the_publication_mode(self):
        for plan in (
            None,
            False,
            {},
            "not-a-plan",
            campaign._UNSET if self.prepare_args else self.plan,
        ):
            with self.subTest(plan=plan), self.assertRaises(Rejected):
                self.run_campaign(recovery_plan=plan)
        self.assertEqual(self.events, [])
        self.capture.assert_not_called()
        self.publish.assert_not_called()

    def test_only_explicit_argument_selects_the_preparation_and_pin(self):
        self.metadata.env["M05_ORIGINAL_RECEIPT"] = "e" * 64
        self.metadata.rows[self.metadata.run_path]["inputs"] = {"isolation_pin": "a" * 64}
        with (
            patch("os.environ", self.metadata.env),
            patch("sys.argv", ["publish", "--isolation-pin", "b" * 64]),
        ):
            self.run_campaign()
        self.prepare.assert_called_once_with("root", "state", key=self.key, **self.prepare_args)

    def test_environment_or_caller_mismatch_fails_before_proposal(self):
        for changes in (
            dict(run_owner=self.run | {"run_attempt": 2}),
            dict(source=self.source | {"source_revision": "d" * 40}),
            dict(run_owner=self.run | {"producer_job": "serving"}),
            dict(key=b""),
            dict(checkpoint=None),
        ):
            with self.assertRaises(Rejected):
                self.run_campaign(**changes)
        self.prepare.assert_not_called()
        self.stop.assert_not_called()
        self.publish.assert_not_called()

    def test_unconfirmed_storage_or_failed_cleanup_blocks_preparation(self):
        self.marker.side_effect = Rejected("storage_identity_changed")
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.marker.side_effect = None
        self.marker.return_value = self.origin
        self.cleanup.side_effect = Rejected("cleanup")
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.prepare.assert_not_called()
        self.stop.assert_not_called()
        self.publish.assert_not_called()

    def test_failed_source_shutdown_never_reaches_store(self):
        self.stop.side_effect = Rejected("shutdown")
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.prepare.assert_called_once()
        self.observe.assert_not_called()
        self.publish.assert_not_called()

    def test_producer_state_change_or_failed_offline_check_refuses_publication(self):
        self.marker.side_effect = [self.origin, self.origin | {"container_id": "f" * 64}]
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.marker.side_effect = None
        self.marker.return_value = self.origin
        self.observe.side_effect = Rejected("offline")
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.publish.assert_not_called()

    def test_unexpected_freeze_owner_or_source_refuses_publication(self):
        for field, new in (
            ("run_owner", self.run | {"run_attempt": 2}),
            ("expected", self.source | {"source_fingerprint": "f" * 64}),
        ):
            self.prepare.side_effect = None
            self.prepare.return_value = self.prepared | {
                "owner": self.prepared["owner"] | {field: new}
            }
            with self.assertRaises(Rejected):
                self.run_campaign()
        self.stop.assert_not_called()
        self.publish.assert_not_called()

    def test_store_refusal_never_retries_preparation_or_upload(self):
        self.publish.side_effect = Rejected("store")
        with self.assertRaisesRegex(Rejected, "store"):
            self.run_campaign()
        self.prepare.assert_called_once()
        self.publish.assert_called_once()
        self.assertEqual(self.fresh.call_count, int(bool(self.prepare_args)))

    def test_cleanup_receipt_is_checkpointed_but_no_success_output_on_readback_drift(self):
        self.observe.side_effect = ["f" * 64, "0" * 64]
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.publish.assert_called_once()

    def test_last_readback_can_leave_a_single_packet_with_only_599_seconds(self):
        for name in self.packets:
            with (
                self.subTest(name=name),
                patch.dict(self.packets[name], context={"issued_at": 999, "expires_at": 2799}),
            ):
                self.now = 2199

                def complete_upload(*args, **kwargs):
                    self.now = 2200
                    return "public", {"private": "receipt"}

                self.publish.side_effect = complete_upload
                with self.assertRaises(Rejected):
                    self.run_campaign()

    def test_checkout_matching_receipt_of_another_dispatch_never_mutates(self):
        self.metadata.env["GITHUB_SHA"] = "d" * 40
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.assertEqual(self.events, [])
        self.assertEqual(self.metadata.requests, [])

    def test_attempt_superseded_during_prepare_blocks_first_store_mutation(self):
        def prepare(*args, **kwargs):
            self.metadata.rows[self.metadata.run_path]["run_attempt"] = 2
            return self.prepared

        self.prepare.side_effect = prepare
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.publish.assert_not_called()

    def test_attempt_superseded_during_upload_withholds_success(self):
        def publish(*args, **kwargs):
            self.metadata.rows[self.metadata.run_path]["run_attempt"] = 2
            return "public", {"private": "receipt"}

        self.publish.side_effect = publish
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.publish.assert_called_once()

    def test_standard_frozen_state_and_window_readers_can_refuse_after_upload(self):
        self.fresh.side_effect = ([(self.values, self.now)] if self.prepare_args else []) + [
            Rejected("frozen_state_changed")
        ]
        with self.assertRaises(Rejected):
            self.run_campaign()
        self.publish.assert_called_once()
        self.fresh.side_effect = lambda *args: (self.values, self.now)
        self.packets["upstream-serving"]["context"]["expires_at"] += 1
        with self.assertRaises(Rejected):
            self.run_campaign()


class PublishFromIsolationTests(PublishOriginalTests):
    prepare_name = "prepare_from_isolation"
    prepare_args = {"isolation_pin": "5" * 64}

    def setUp(self):
        super().setUp()
        self.prepared["owner"]["freeze_pin"] = "1" * 64
        self.recovered = dict(
            recovery_pins=dict(
                M16=dict(report="a" * 64, traffic_packet="b" * 64, rollback_packet="c" * 64),
                M17=dict(report="d" * 64, recovery_packet="e" * 64),
            ),
            bundle_pin="2" * 64,
        )
        self.callback = Mock()

    def run_protected(self):
        self.verify.return_value = self.recovered
        return self.run_campaign(on_originals=self.callback, decision_pin=self.decision_pin)

    def test_callback_without_decision_pin_never_starts_preparation(self):
        self.verify.side_effect = [self.recovered, deepcopy(self.recovered)]
        with self.assertRaises(Rejected):
            self.run_campaign(on_originals=self.callback)
        self.assertEqual(self.events, [])
        self.assertEqual(self.metadata.requests, [])
        self.callback.assert_not_called()

    def test_malformed_or_reused_decision_pin_refused_before_authorization(self):
        for pin in (
            None,
            False,
            b"1" * 64,
            "a" * 63,
            "A" * 64,
            self.prepare_args["isolation_pin"],
            self.security_pin,
            self.statistical_pin,
        ):
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.run_campaign(on_originals=self.callback, decision_pin=pin)
        self.assertEqual(self.events, [])
        self.assertEqual(self.metadata.requests, [])
        self.callback.assert_not_called()

    def test_inventory_requires_successful_preparation_owner_and_statistics(self):
        with patch.dict(self.prepared["owner"], run_owner={}), self.assertRaises(Rejected):
            self.run_protected()
        self.statistics.assert_not_called()
        self.statistics.side_effect = Rejected("statistical capture")
        with self.assertRaisesRegex(Rejected, "statistical capture"):
            self.run_protected()
        self.prepare.side_effect = Rejected("isolation")
        with self.assertRaisesRegex(Rejected, "isolation"):
            self.run_protected()
        self.start_inventory.assert_not_called()
        self.capture.assert_not_called()
        self.publish.assert_not_called()
        self.callback.assert_not_called()

    def test_invalid_or_reused_inventory_measurement_stops_before_recovery(self):
        for pin in (
            None,
            False,
            b"1" * 64,
            "1" * 65,
            "A" * 64,
            self.prepare_args["isolation_pin"],
            self.security_pin,
            self.statistical_pin,
            self.decision_pin,
        ):
            self.start_inventory.return_value = pin
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.run_protected()
        self.capture.assert_not_called()
        self.finish_inventory.assert_not_called()
        self.publish.assert_not_called()
        self.callback.assert_not_called()

    def test_inventory_errors_abort_once_at_the_failing_step(self):
        for step, previous, uploads in (
            ("start", "capture", 0),
            ("finish", "verify_recovery", 0),
            ("recheck", "security", 1),
        ):
            self.events.clear()
            with (
                self.subTest(step=step),
                patch.object(campaign.inventory, step, side_effect=Rejected(step)) as failed,
                self.assertRaisesRegex(Rejected, f"^{step}$"),
            ):
                self.run_protected()
            failed.assert_called_once()
            self.assertEqual(self.events[-1], previous)
            self.assertEqual(self.events.count("publish"), uploads)
            self.assertEqual(self.events.count("fresh"), uploads)
            self.callback.assert_not_called()

    def test_invalid_inventory_proof_blocks_handoff(self):
        for proof in (
            None,
            {},
            {"receipt_pin": self.inventory_proof["receipt_pin"]},
            self.inventory_proof | dict(plan={}),
            self.inventory_proof | dict(extra=True),
            self.inventory_proof | dict(receipt_pin="invalid"),
            self.inventory_proof | dict(receipt_pin=self.measurement_pin),
        ):
            self.finish_inventory.return_value = proof
            with self.subTest(proof=proof), self.assertRaises(Rejected):
                self.run_protected()
        self.publish.assert_not_called()
        self.read_inventory.assert_not_called()
        self.callback.assert_not_called()

    def test_inventory_recheck_cannot_return_a_replacement_or_signal_failure(self):
        for value in (False, self.inventory_proof):
            self.read_inventory.return_value = value
            with self.assertRaises(Rejected):
                self.run_protected()
        self.assertEqual(self.read_inventory.call_count, 2)
        self.assertEqual(self.fresh.call_count, 2)
        self.callback.assert_not_called()

    def test_inventory_receipt_cannot_be_replaced_during_handoff(self):
        def replace(*args, **kwargs):
            self.inventory_proof["receipt_pin"] = digest(b"replacement")
            return "public", {"private": "receipt"}

        self.publish.side_effect = replace
        with self.assertRaises(Rejected):
            self.run_protected()
        self.publish.assert_called_once()
        self.callback.assert_not_called()

    def test_missing_or_changed_recovery_result_withholds_originals(self):
        changed = deepcopy(self.recovered)
        changed["recovery_pins"]["M17"]["recovery_packet"] = "0" * 64
        for second in (None, {}, changed, self.recovered | dict(bundle_pin="0" * 64)):
            self.verify.reset_mock()
            self.verify.side_effect = [self.recovered, second]
            with self.assertRaises(Rejected):
                self.run_protected()
            self.assertEqual(self.verify.call_count, 2)
            self.callback.assert_not_called()
        for first in (None, {}):
            self.verify.side_effect = [first, self.recovered]
            with self.assertRaises(Rejected):
                self.run_protected()
            self.callback.assert_not_called()

    def test_readback_cannot_overwrite_first_recovery_observation(self):
        self.verify.side_effect = None
        self.verify.return_value = self.recovered

        def publish(*args, **kwargs):
            self.recovered["recovery_pins"]["M16"]["report"] = "0" * 64
            return "public", {"private": "receipt"}

        self.publish.side_effect = publish
        with self.assertRaises(Rejected):
            self.run_protected()
        self.assertEqual(self.verify.call_count, 2)
        self.callback.assert_not_called()

    def test_incomplete_or_reused_pins_never_reach_callback(self):
        incomplete = deepcopy(self.recovered)
        del incomplete["recovery_pins"]["M16"]["traffic_packet"]
        for result in (
            None,
            incomplete,
            self.recovered | dict(extra=True),
            self.recovered | dict(bundle_pin=self.proof["receipt_pin"]),
            self.recovered | dict(bundle_pin=self.inventory_proof["receipt_pin"]),
            self.recovered | dict(bundle_pin=self.decision_pin),
            self.recovered | dict(bundle_pin="A" * 64),
        ):
            self.verify.side_effect = [result, deepcopy(result)]
            with self.assertRaises(Rejected):
                self.run_protected()
            self.callback.assert_not_called()

    def test_archive_receipts_must_be_distinct_from_measurements_and_each_other(self):
        proofs = (self.proof, self.statistical_proof, self.inventory_proof)
        for i, proof in enumerate(proofs):
            for pin in (
                None,
                "bad",
                self.prepare_args["isolation_pin"],
                self.security_pin,
                self.statistical_pin,
                self.decision_pin,
                self.measurement_pin,
                proofs[i - 1]["receipt_pin"],
            ):
                with (
                    self.subTest(archive=i, pin=pin),
                    patch.dict(proof),
                    self.assertRaises(Rejected),
                ):
                    del proof["receipt_pin"]
                    if pin is not None:
                        proof["receipt_pin"] = pin
                    self.run_protected()
                self.callback.assert_not_called()

    def test_recovery_bundle_and_archives_cannot_reuse_private_measurements(self):
        for pin in (self.measurement_pin, self.security_pin, self.statistical_pin):
            for archive, key in (
                (self.recovered, "bundle_pin"),
                (self.recovered["recovery_pins"]["M16"], "traffic_packet"),
                (self.recovered["recovery_pins"]["M17"], "report"),
            ):
                with (
                    self.subTest(key=key, pin=pin),
                    patch.dict(archive, {key: pin}),
                    self.assertRaises(Rejected),
                ):
                    self.run_protected()
                self.callback.assert_not_called()

    def test_refusals_before_and_after_handoff_withhold_originals(self):
        self.verify.side_effect = None
        self.verify.return_value = self.recovered
        for module, name, effects in (
            (campaign, "capture_recovery", [Rejected("capture")]),
            (campaign.recovery, "stop_owned", [Rejected("stop")]),
            (campaign.receipt, "offline_pin", [Rejected("offline")]),
            (campaign, "verify_recovery", [Rejected("recovery")]),
            (campaign, "verify_recovery", [self.recovered, Rejected("readback")]),
            (campaign.handoff, "publish", [Rejected("store")]),
            (campaign.receipt, "offline_pin", ["f" * 64, "0" * 64]),
            (campaign.security, "finish", [None]),
            (campaign.statistical, "capture", [None]),
            (campaign.security, "recheck", [Rejected("security")]),
            (campaign.statistical, "recheck", [None, Rejected("statistics")]),
            (campaign.witness, "validate_originals", [Rejected("witness")]),
            (campaign.guard, "authorize", [None, None, Rejected("attempt")]),
            (bridge, "_fresh", [(self.values, self.now), (self.values, self.now + 1)]),
        ):
            with (
                self.subTest(module=module.__name__, step=name),
                patch.object(module, name, side_effect=effects),
                self.assertRaises(Rejected),
            ):
                self.run_protected()
            self.callback.assert_not_called()

    def test_callback_refusal_is_never_retried(self):
        self.verify.side_effect = [self.recovered, deepcopy(self.recovered)]
        self.callback.side_effect = Rejected("refused")
        with self.assertRaisesRegex(Rejected, "^refused$"):
            self.run_protected()
        self.callback.assert_called_once()
        self.publish.assert_called_once()

    def test_originals_sent_once_after_last_window_with_only_verified_archive_pins(self):
        self.verify.return_value = self.recovered
        expected = dict(
            schema_version=3,
            release_ready=False,
            freeze_pin=self.prepared["owner"]["freeze_pin"],
            isolation_pin=self.prepare_args["isolation_pin"],
            criteria_sha256=digest(canonical(self.plan)),
            offline_pin="f" * 64,
            recovery_pins=self.recovered["recovery_pins"],
            bundle_pin=self.recovered["bundle_pin"],
            security_pin=self.proof["receipt_pin"],
            statistical_pin=self.statistical_proof["receipt_pin"],
            decision_pin=self.decision_pin,
            inventory_pin=self.inventory_proof["receipt_pin"],
        )

        def receive(originals):
            self.events.append("originals")
            self.assertTrue(canonical(originals) == canonical(expected))
            return "ignored"

        output = StringIO()
        with (
            patch("sys.stdout", output),
            patch("sys.stderr", output),
            patch.object(
                campaign.witness, "validate_originals", wraps=campaign.witness.validate_originals
            ) as validate,
        ):
            result = self.run_campaign(on_originals=receive, decision_pin=self.decision_pin)
        self.assertFalse(output.getvalue())
        validate.assert_called_once_with(expected)
        self.assertEqual(
            self.events,
            [
                "run_metadata",
                "validate",
                "cleanup",
                "prepare_from_isolation",
                "capture",
                "start",
                "capture_recovery",
                "stop_owned",
                "validate",
                "offline_pin",
                "verify_recovery",
                "inventory.finish",
                "finish",
                "statistics",
                "fresh",
                "run_metadata",
                "publish",
                "offline_pin",
                "verify_recovery",
                "security",
                "inventory.recheck",
                "statistics",
                "run_metadata",
                "fresh",
                "originals",
            ],
        )
        owner = self.prepared["owner"]
        self.start_inventory.assert_called_once_with("root", **self.prepare_args)
        self.finish_inventory.assert_called_once_with(
            "root",
            "state",
            owner=owner,
            plan=self.plan,
            measurement_pin=self.measurement_pin,
            offline_pin="f" * 64,
            **self.prepare_args,
        )
        self.read_inventory.assert_called_once_with(
            "root", "state", owner=owner, proof=self.inventory_proof, offline_pin="f" * 64
        )
        self.assertIs(self.read_inventory.call_args.kwargs["proof"], self.inventory_proof)
        self.publish.assert_called_once_with(
            self.writer,
            key=self.key,
            owner=owner,
            reports=self.prepared["reports"],
            packets=self.packets,
            origin=self.origin | {"offline_pin": "f" * 64},
            checkpoint=self.checkpoint,
        )
        self.assertEqual(result, ("public", {"private": "receipt"}))

    def test_original_security_joins_the_stopped_producer_and_survives_handoff(self):
        self.run_campaign()
        owner = self.prepared["owner"]
        self.m23.assert_called_once_with(
            "root",
            "state",
            owner=owner,
            plan=self.plan,
            security_pin=self.security_pin,
            offline_pin="f" * 64,
            **self.prepare_args,
        )
        self.read_security.assert_called_once_with(
            "root", "state", owner=owner, proof=self.proof, offline_pin="f" * 64
        )

    def test_security_gate_failure_withholds_upload_or_public_key(self):
        for i, step in enumerate((self.m23, self.read_security)):
            self.publish.reset_mock()
            step.side_effect = Rejected("security-refused")
            with self.subTest(i=i), self.assertRaisesRegex(Rejected, "security-refused"):
                self.run_campaign()
            self.assertEqual(self.publish.call_count, i)
            step.side_effect = None
            step.return_value = self.proof

    def test_statistics_must_survive_both_checks(self):
        for before in (True, False):
            self.publish.reset_mock()
            self.read_statistics.side_effect = (
                [Rejected("statistical-refused")]
                if before
                else [None, Rejected("statistical-refused")]
            )
            with self.assertRaisesRegex(Rejected, "statistical-refused"):
                self.run_campaign()
            self.assertEqual(self.publish.call_count, int(not before))

    def test_same_recovery_receipt_is_mandatory_on_both_sides_of_handoff(self):
        self.run_campaign()
        self.statistics.assert_called_once_with(
            "root",
            "state",
            owner=self.prepared["owner"],
            plan=self.plan,
            statistical_pin=self.statistical_pin,
            **self.prepare_args,
        )
        self.assertEqual(self.read_statistics.call_count, 2)
        for invocation in self.read_statistics.call_args_list:
            self.assertIs(invocation.kwargs["proof"], self.statistical_proof)
        binding = dict(owner=self.prepared["owner"], plan=self.plan, **self.prepare_args)
        self.capture.assert_called_once_with("root", "state", key=self.key, **binding)
        self.assertEqual(self.verify.call_count, 2)
        for call in self.verify.call_args_list:
            self.assertEqual(call.args, ("root", "state"))
            self.assertEqual(
                call.kwargs, dict(**binding, receipt_pin="9" * 64, offline_pin="f" * 64)
            )

    def test_capture_refusal_never_publishes(self):
        self.capture.side_effect = Rejected("recovery-failed")
        with self.assertRaisesRegex(Rejected, "recovery-failed"):
            self.run_campaign()
        self.verify.assert_not_called()
        self.publish.assert_not_called()
        self.checkpoint.assert_not_called()

    def test_recovery_leaving_599_seconds_stops_before_first_upload(self):
        self.now = 2201
        with self.assertRaisesRegex(Rejected, "remaining_window"):
            self.run_campaign()
        self.verify.assert_called_once()
        self.publish.assert_not_called()
        self.checkpoint.assert_not_called()

    def test_corrupt_archive_before_or_after_publication_never_returns_success(self):
        for after in (False, True):
            self.publish.reset_mock()
            self.verify.side_effect = [None] * int(after) + [Rejected("recovery-readback")]
            with self.subTest(after=after), self.assertRaisesRegex(Rejected, "recovery-readback"):
                self.run_campaign()
            self.assertEqual(self.publish.call_count, int(after))

    def test_explicit_invalid_pin_never_selects_a_producer(self):
        for pin in (None, False, b"5" * 64, "", "5" * 63, "5" * 65, "A" * 64, "g" * 64):
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.run_campaign(isolation_pin=pin)
        self.assertEqual(self.events, [])
        self.prepare.assert_not_called()
        self.publish.assert_not_called()

    def test_missing_or_rejected_m05_never_reissues_or_publishes(self):
        for error in (FileNotFoundError("M05"), Rejected("isolation-attempt"), OSError("read")):
            with self.subTest(error=error):
                self.prepare.reset_mock()
                self.prepare.side_effect = error
                with self.assertRaises(type(error)) as caught:
                    self.run_campaign()
                self.assertIs(caught.exception, error)
                self.prepare.assert_called_once_with(
                    "root", "state", key=self.key, **self.prepare_args
                )
        self.stop.assert_not_called()
        self.publish.assert_not_called()
        self.checkpoint.assert_not_called()
