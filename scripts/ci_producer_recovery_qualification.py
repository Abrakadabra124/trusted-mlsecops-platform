"""Producer recovery checkpoints, with stopped container observations controlled."""

import copy
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, digest, write_json
from scripts import ci_producer_recovery as job


class RecoveryHandoff(unittest.TestCase):
    """One real coordinator call. Native observations and private HTTP are synthetic."""

    def test_original_archives_must_survive_remote_handoff(self):
        self.run_handoff(substitute=True)

    def test_inventory_refusal_withholds_even_intact_recovery_archives(self):
        self.run_handoff(substitute=False, inventory_error=True)

    def test_verified_originals_match_both_archives_and_local_copy(self):
        self.run_handoff(substitute=False)

    def run_handoff(self, *, substitute, inventory_error=False):
        from scripts import ci_campaign_publish as publish
        from scripts.ci_recovery_campaign_qualification import ArchiveVerification

        ArchiveVerification.setUpClass()
        self.addCleanup(ArchiveVerification.doClassCleanups)
        fx = ArchiveVerification()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        source = dict(
            workspace_id="1" * 32,
            container_id="2" * 64,
            port=15439,
            network_id="3" * 64,
            volume="first",
        )
        target = dict(
            workspace_id="4" * 32,
            container_id="5" * 64,
            port=15440,
            network_id="6" * 64,
            volume="second",
        )
        restored = fx.state / job.restore.TARGET
        packet = dict(recovery=dict(source=source, target=target))

        def simulate(root, state, owner, progress):
            self.assertIs(owner, fx.owner)
            restored.mkdir()
            pin = job.producer.put(state, job.restore.PACKET, packet)
            report = job.read_json(state / job.campaign.recovery.REPORT)
            report["artifact_hashes"]["recovery_packet"] = pin
            fx.pins["M17"]["recovery_packet"] = pin
            fx.publish("M17", report)
            return fx.pins

        def upload(*args, **kwargs):
            for replay in fx.replays.values():
                replay.assert_called_once()
            if substitute:
                write_json(fx.state / job.campaign.recovery.REPORT, {"substituted": True})
            return "public", {}

        context = dict(issued_at=1000, expires_at=2800)
        prepared = dict(
            owner=fx.owner,
            reports={},
            sealed={k: dict(context=context) for k in publish.control.PHASES},
        )
        values = fx.values | dict(proposal_issued_at=900, captured_at=999, proposal_expires_at=4000)
        decision_pin = digest(b"decision original")
        measurement_pin = digest(b"inventory measurement")
        inventory_proof = dict(receipt_pin=digest(b"inventory archive"), plan=fx.plan)
        received = []
        outcome = (
            self.assertRaisesRegex(Rejected, "digest-mismatch") if substitute else nullcontext()
        )
        if inventory_error:
            outcome = self.assertRaisesRegex(Rejected, "inventory readback")
        with (
            patch.object(publish.guard, "authorize"),
            patch.object(publish.cluster_owner, "cleanup"),
            patch.object(
                job.storage_bootstrap,
                "validate",
                side_effect={fx.state: source, restored: target}.__getitem__,
            ),
            patch.object(job.producer, "prepare_from_isolation", return_value=prepared),
            patch.object(job.restore, "stop_owned"),
            patch.object(
                job.receipt,
                "offline_pin",
                side_effect={fx.state: "7" * 64, restored: "8" * 64}.__getitem__,
            ),
            patch.object(job.bridge, "_fresh", return_value=(values, 2200)),
            patch.object(job.campaign, "capture", side_effect=simulate) as capture,
            patch.object(publish.security, "finish", return_value={"receipt_pin": "4" * 64}),
            patch.object(publish.security, "recheck"),
            patch.object(publish.statistical, "capture", return_value={"receipt_pin": "5" * 64}),
            patch.object(publish.statistical, "recheck"),
            patch.object(publish.inventory, "start", return_value=measurement_pin) as start,
            patch.object(publish.inventory, "finish", return_value=inventory_proof) as finish,
            patch.object(
                publish.inventory,
                "recheck",
                return_value=None,
                side_effect=Rejected("inventory readback") if inventory_error else None,
            ) as recheck,
            patch.object(publish.handoff, "publish", side_effect=upload) as mutation,
        ):
            with outcome:
                result = publish.publish_original(
                    fx.root,
                    fx.state,
                    api=object(),
                    source_api=object(),
                    key=bytes(range(32)),
                    run_owner=fx.owner["run_owner"],
                    source={
                        k: values[k] for k in ("source_revision", "source_fingerprint", "image_id")
                    },
                    checkpoint=lambda record: None,
                    isolation_pin="9" * 64,
                    security_pin=digest(b"security original"),
                    statistical_pin=digest(b"statistical original"),
                    decision_pin=decision_pin,
                    recovery_plan=fx.plan,
                    on_originals=received.append,
                )
            capture.assert_called_once()
            start.assert_called_once_with(fx.root, isolation_pin="9" * 64)
            finish.assert_called_once_with(
                fx.root,
                fx.state,
                owner=fx.owner,
                plan=fx.plan,
                isolation_pin="9" * 64,
                measurement_pin=measurement_pin,
                offline_pin="7" * 64,
            )
            mutation.assert_called_once()
            self.assertEqual([reader.call_count for reader in fx.replays.values()], [2, 2])
        if substitute:
            recheck.assert_not_called()
        else:
            recheck.assert_called_once_with(
                fx.root, fx.state, owner=fx.owner, proof=inventory_proof, offline_pin="7" * 64
            )
        if substitute or inventory_error:
            self.assertFalse(received)
        else:
            self.assertEqual(result, ("public", {}))
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["schema_version"], 3)
            self.assertEqual(received[0]["decision_pin"], decision_pin)
            self.assertEqual(received[0]["inventory_pin"], inventory_proof["receipt_pin"])
            self.assertTrue(received[0]["recovery_pins"] == fx.pins)
            bundle_pin = digest((fx.state / job.bundle.FILE).read_bytes())
            self.assertTrue(received[0]["bundle_pin"] == bundle_pin)


def synthetic_copy(root, state, **kwargs):
    raw = b"synthetic-local-packet"
    path = state / job.bundle.FILE
    path.parent.mkdir()
    path.write_bytes(raw)
    return digest(raw)


class StoppedPair(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.state.mkdir()
        self.target = self.state / job.restore.TARGET
        self.source = dict(source_revision="1" * 40, source_fingerprint="2" * 64)
        owner = dict(
            run_owner=dict(run_id=1, run_attempt=1, producer_job="producer"),
            expected=self.source,
            freeze_pin="3" * 64,
            freeze={},
        )
        self.binding = dict(
            owner=owner,
            isolation_pin="4" * 64,
            plan=dict(**self.source, cases={"M16": "a" * 64, "M17": "b" * 64}),
        )
        self.ids = {
            folder: dict(
                workspace_id=c * 32, container_id=c * 64, volume=c, network_id=c * 64, port=port
            )
            for folder, c, port in ((self.state, "5", 15439), (self.target, "6", 15440))
        }
        self.observed = {self.state: "7" * 64, self.target: "8" * 64}
        self.packet = dict(recovery=dict(source=self.ids[self.state], target=self.ids[self.target]))
        self.pins = dict(
            M16=dict(report="9" * 64, traffic_packet="a" * 64, rollback_packet="b" * 64),
            M17=dict(report="c" * 64, recovery_packet=self.write_packet()),
        )
        self.ids = copy.deepcopy(self.ids)
        self.mock(job.producer, "run_owner", owner["run_owner"])
        self.mock(job.bridge, "_fresh", (self.source, 1100))
        self.probe = self.mock(job.campaign, "capture", self.pins)

        def measured(*args):
            self.target.mkdir()
            return self.pins

        self.probe.side_effect = measured
        self.pack = self.mock(job.bundle, "seal")
        self.pack.side_effect = synthetic_copy
        self.read = self.mock(job.campaign, "verify_archives", {"M16": 8, "M17": 10})
        self.mock(job.storage_bootstrap, "validate").side_effect = self.ids.__getitem__
        self.mock(job.receipt, "offline_pin").side_effect = self.observed.__getitem__

    def mock(self, module, name, value=None):
        return self.enterContext(patch.object(module, name, return_value=value, create=True))

    def write_packet(self):
        file = self.state / job.restore.PACKET
        write_json(file, self.packet)
        return digest(file.read_bytes())

    def capture(self):
        return job.capture_recovery(self.root, self.state, key=bytes(range(32)), **self.binding)

    def test_missing_or_corrupt_private_copy_refuses_even_with_intact_receipt(self):
        pin = self.capture()
        copy = self.state / job.bundle.FILE
        self.assertEqual(
            job.read_json(self.state / job.RECEIPT)["bundle_pin"], digest(copy.read_bytes())
        )
        self.pack.assert_called_once_with(
            self.root,
            self.state,
            key=bytes(range(32)),
            owner=self.binding["owner"],
            values=self.source,
            pins=self.pins,
        )
        copy.write_bytes(b"changed")
        with self.assertRaises(Rejected):
            self.verify(pin)
        copy.unlink()
        with self.assertRaises(Rejected):
            self.verify(pin)
        self.pack.assert_called_once()

    def test_record_never_issued_on_local_copy_failure(self):
        self.pack.side_effect = Rejected("local-refused")
        with self.assertRaisesRegex(Rejected, "local-refused"):
            self.capture()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def verify(self, pin, **overrides):
        return job.verify_recovery(
            self.root,
            self.state,
            **(self.binding | dict(receipt_pin=pin, offline_pin="7" * 64) | overrides),
        )

    def test_receipt_replaced_during_replay_withholds_verified_pins(self):
        pin = self.capture()

        def replace_receipt(*args, **kwargs):
            write_json(self.state / job.RECEIPT, {"changed": True})

        self.read.side_effect = replace_receipt
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            self.verify(pin)

    def test_two_stops_bound_to_recovery_and_independent_receipt(self):
        pin = self.capture()
        raw = (self.state / job.RECEIPT).read_bytes()
        self.assertEqual(digest(raw), pin)
        row = decode(raw)
        self.assertIs(row["release_ready"], False)
        self.assertEqual(row["pins"], self.pins)
        self.assertEqual(row["criteria_sha256"], digest(canonical(self.binding["plan"])))
        expected = dict(recovery_pins=row["pins"], bundle_pin=row["bundle_pin"])
        for _ in range(2):
            self.assertTrue(self.verify(pin) == expected)
        self.probe.assert_called_once()
        self.assertGreaterEqual(self.read.call_count, 2)
        with self.assertRaises(Rejected):
            self.capture()
        self.probe.assert_called_once()
        self.assertEqual((self.state / job.RECEIPT).read_bytes(), raw)

    def test_restarted_or_substituted_container_refused(self):
        pin = self.capture()
        for directory in self.ids:
            with (
                self.subTest(folder=directory.name),
                patch.dict(self.observed, {directory: "e" * 64}),
                self.assertRaises(Rejected),
            ):
                self.verify(pin)
            for key in self.ids[directory]:
                with (
                    self.subTest(folder=directory.name, key=key),
                    patch.dict(self.ids[directory], {key: "different"}),
                    self.assertRaises(Rejected),
                ):
                    self.verify(pin)

    def test_recovery_packet_and_both_stores_must_be_independent(self):
        for key in self.ids[self.target]:
            repeated = {key: self.ids[self.state][key]}
            with (
                patch.dict(self.ids[self.target], repeated),
                patch.dict(self.packet["recovery"]["target"], repeated),
            ):
                self.pins["M17"]["recovery_packet"] = self.write_packet()
                with self.subTest(key=key), self.assertRaises(Rejected):
                    self.capture()
            self.target.rmdir()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_receipt_cannot_be_rebound_or_recreated(self):
        pin = self.capture()
        owner = self.binding["owner"]
        for changes in (
            dict(receipt_pin="d" * 64),
            dict(offline_pin="e" * 64),
            dict(isolation_pin="f" * 64),
            dict(owner=owner | dict(freeze_pin="0" * 64)),
            dict(plan=self.binding["plan"] | dict(cases={})),
            dict(owner=owner | dict(run_owner=owner["run_owner"] | dict(run_attempt=2))),
        ):
            with self.subTest(key=next(iter(changes))), self.assertRaises(Rejected):
                self.verify(pin, **changes)
        write_json(self.state / job.restore.PACKET, {})
        with self.assertRaises(Rejected):
            self.verify(pin)
        write_json(self.state / job.RECEIPT, {"release_ready": True})
        with self.assertRaises(Rejected):
            self.verify(pin)
        self.probe.assert_called_once()

    def test_replay_refusal_or_restart_during_archive_read(self):
        pin = self.capture()
        self.read.side_effect = Rejected("archive")
        with self.assertRaisesRegex(Rejected, "archive"):
            self.verify(pin)

        def restarted(*args, **kwargs):
            self.observed[self.target] = "e" * 64
            return {"M16": 8, "M17": 10}

        self.read.side_effect = restarted
        with self.assertRaises(Rejected):
            self.verify(pin)

    def test_no_native_work_on_foreign_revision_or_attempt(self):
        for field, bad in (
            ("plan", self.binding["plan"] | dict(source_revision="0" * 40)),
            ("owner", self.binding["owner"] | dict(run_owner={})),
        ):
            with patch.dict(self.binding, {field: bad}), self.assertRaises(Rejected):
                self.capture()
        self.probe.assert_not_called()

    def test_preexisting_target_blocks_capture_and_unclaimed_cleanup(self):
        source = self.ids[self.state]
        job.stop_target(self.state, source)
        self.target.mkdir()
        with self.assertRaises(Rejected):
            self.capture()
        self.probe.assert_not_called()
        with patch.object(job.restore, "stop_owned") as stop, self.assertRaises(Rejected):
            job.stop_target(self.state, source)
        stop.assert_not_called()

    def test_independent_cleanup_requires_original_restore_identity(self):
        source, target = self.ids[self.state], self.ids[self.target]
        stop = self.mock(job.restore, "stop_owned")
        self.capture()
        (self.state / job.producer.ISOLATION_CLAIM).mkdir()
        with self.assertRaisesRegex(Rejected, "artifact_unavailable"):
            job.stop_target(self.state, source)
        document = dict(
            status="storage-restored-not-release-ready",
            release_ready=False,
            source_workspace=source["workspace_id"],
            target_workspace=target["workspace_id"],
            port=15440,
            container_id=target["container_id"],
        )
        for key in document:
            write_json(self.target / "recovery.json", document | {key: "other"})
            with self.subTest(key=key), self.assertRaises(Rejected):
                job.stop_target(self.state, source)
        stop.assert_not_called()
        write_json(self.target / "recovery.json", document)
        original = job.read_json(self.state / job.RECEIPT)
        for changed in (
            dict(run_owner={}),
            dict(pins=self.pins | {"M17": dict(self.pins["M17"], recovery_packet="d" * 64)}),
        ):
            write_json(self.state / job.RECEIPT, original | changed)
            with self.assertRaises(Rejected):
                job.stop_target(self.state, source)
        stop.assert_not_called()
        write_json(self.state / job.RECEIPT, original)
        job.stop_target(self.state, source)
        stop.assert_called_once_with(self.target)
        self.observed[self.target] = "f" * 64
        with self.assertRaises(Rejected):
            job.stop_target(self.state, source)
        self.observed[self.target] = "8" * 64
        (self.state / job.RECEIPT).unlink()
        job.stop_target(self.state, source)
        self.assertEqual(stop.call_count, 3)
