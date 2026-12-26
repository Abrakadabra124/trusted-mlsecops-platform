"""Offline checks for the original producer M19 archive and the split reader."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest, read_json
from scripts import ci_inventory_replay_qualification as fixtures
from scripts import ci_original_inventory as job


def pin(label):
    return digest(label.encode())


def prepare(state, owner, measured):
    isolation = job.campaign.isolation
    producer = job.producer
    origin = producer.put(
        state,
        isolation.RECEIPT,
        dict(
            schema_version=1,
            owner=owner,
            release_ready=False,
            intake_pin=pin("intake"),
            reports={name: pin(name) for name in isolation.lab.GATES},
            upstream={name: pin(name) for name in producer.upstream.GATES},
        ),
    )
    with (
        patch.object(isolation, "resume", return_value=owner),
        patch.object(producer, "source"),
        patch.object(job.campaign.measurement, "measure", return_value=measured) as measure,
    ):
        result = job.start(state.parent, isolation_pin=origin)
        measure.assert_called_once_with(state.parent, owner=owner)
    return dict(
        owner=owner, isolation_pin=origin, measurement_pin=result, offline_pin=pin("offline")
    )


class SplitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.enterContext(patch.object(job.producer, "hosted"))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("process")))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("socket")))
        self.plan = dict(schema_version=1, source_revision="1" * 40, source_fingerprint=pin("tree"))
        self.source = {k: pin(k) for k in job.producer.transfer.delivery.SOURCE}
        self.source.update(source_revision="1" * 40, source_fingerprint=pin("tree"))
        self.enterContext(patch.dict(os.environ, fixtures.environment(self.source)))
        self.owner = dict(
            run_owner=fixtures.RUN, freeze={}, freeze_pin=pin("freeze"), expected=self.source
        )
        self.measured = {
            name: job.producer.put(self.state, path, {"fixture": name})
            for name, path in job.replay.MEASURED.items()
        }
        self.args = prepare(self.state, self.owner, self.measured)
        self.offline = self.enterContext(
            patch.object(job.receipt, "offline_pin", return_value=pin("offline"))
        )
        self.fresh = self.enterContext(patch.object(job.bridge, "_fresh", return_value=({}, 0)))
        self.capture = self.enterContext(patch.object(job.replay, "capture", side_effect=self.save))
        self.reader = self.enterContext(
            patch.object(job.replay, "verify", return_value={"M19": 14})
        )

    def save(self, root, *, owner, measured):
        report = {"cases": list(range(14))}
        report_pin = job.producer.put(self.state, job.replay.REPORT, report)
        archive = self.state / job.replay.retention.STORE
        archive.mkdir()
        self.assertEqual(final.retain(archive, canonical(report) + b"\n"), report_pin)
        return measured | dict(report=report_pin)

    def finish(self, **any_args):
        return job.finish(self.root, self.state, plan=self.plan, **(self.args | any_args))

    def inputs(self, proof, **changes):
        options = dict(self.args)
        options.pop("measurement_pin")
        options.update(
            inventory_pin=proof["receipt_pin"], criteria_sha256=digest(canonical(self.plan))
        )
        return job.inputs(self.root, **(options | changes))

    def check(self, proof):
        return job.recheck(
            self.root, self.state, owner=self.owner, proof=proof, offline_pin=pin("offline")
        )

    def test_requires_original_stopped_source_before_capture(self):
        for field in ("isolation_pin", "offline_pin", "measurement_pin"):
            with self.subTest(field=field), self.assertRaises((Rejected, final.Missing)):
                self.finish(**{field: pin("different")})
        with self.assertRaises(Rejected):
            self.finish(owner=self.owner | dict(freeze_pin=pin("another")))
        self.capture.assert_not_called()

    def test_rejects_changed_stop_after_gate(self):
        self.offline.side_effect = [pin("offline"), pin("restarted")]
        with self.assertRaises(Rejected):
            self.finish()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_rejects_replacement_measurement(self):
        def change(root, **kwargs):
            return self.save(root, **kwargs) | dict(workspace=pin("foreign"))

        self.capture.side_effect = change
        with self.assertRaises(Rejected):
            self.finish()
        self.reader.assert_not_called()

    def test_receiver_rejects_other_context_and_missing_or_extended_receipt(self):
        proof = self.finish()
        for field in ("isolation_pin", "offline_pin", "criteria_sha256", "inventory_pin"):
            with self.subTest(field=field), self.assertRaises((Rejected, final.Missing)):
                self.inputs(proof, **{field: pin("other")})
        record = read_json(self.state / job.RECEIPT)
        for change in (
            dict(extra=True),
            dict(release_ready=True),
            dict(count=True),
            dict(count=13),
            dict(measurement_pin=pin("foreign")),
            dict(pins=record["pins"] | dict(sql=pin("other"))),
        ):
            changed = job.producer.put(self.state, job.RECEIPT, record | change)
            with (
                self.subTest(field=next(iter(change))),
                self.assertRaises((Rejected, final.Missing)),
            ):
                self.inputs(proof, inventory_pin=changed)

    def test_reading_report_cannot_hide_late_change_of_either_receipt(self):
        proof = self.finish()
        read = final.blob
        for name in (job.campaign.RECEIPT, job.RECEIPT):
            path = self.state / name
            original = path.read_bytes()

            def mutate(*args, **kwargs):
                raw = read(*args, **kwargs)
                path.write_bytes(original + b" ")
                return raw

            with (
                self.subTest(receipt=name),
                patch.object(final, "blob", side_effect=mutate),
                self.assertRaisesRegex(Rejected, "digest-mismatch"),
            ):
                self.inputs(proof)
            path.write_bytes(original)

    def test_changed_archive_readback_or_lost_observation_stops(self):
        proof = self.finish()
        self.reader.return_value = {"M19": 13}
        with self.assertRaises(Rejected):
            self.check(proof)
        self.reader.return_value = {"M19": 14}
        (self.state / job.replay.REPORT).unlink()
        with self.assertRaises(final.Missing):
            self.check(proof)

    def test_immutable_plan_and_post_replay_measurement(self):
        proof = self.finish()

        def mutate(*a, **kw):
            path = self.state / job.campaign.RECEIPT
            path.write_bytes(path.read_bytes() + b" ")
            return {"M19": 14}

        self.reader.side_effect = mutate
        with self.assertRaises(Rejected):
            self.check(proof)
        self.capture.assert_called_once()

    def test_capture_once_and_final_check(self):
        proof = self.finish()
        self.assertEqual(set(proof), {"receipt_pin", "plan"})
        with self.assertRaises(Rejected):
            self.finish()
        self.assertIsNone(self.check(proof))
        args = dict(
            source=self.source,
            run_owner=fixtures.RUN,
            plan=self.plan,
            inventory_pin=proof["receipt_pin"],
            isolation_pin=self.args["isolation_pin"],
            offline_pin=pin("offline"),
        )
        with self.assertRaises(Rejected):
            job.verify(
                self.root,
                self.state,
                **(args | dict(source=self.source | dict(source_revision="2" * 40))),
            )
        self.assertIsNone(job.verify(self.root, self.state, **args))
        values = self.inputs(proof)
        self.assertEqual(values["producer_inventory_pin"], proof["receipt_pin"])
        self.assertEqual(values["inventory_archive"], self.state / job.replay.retention.STORE)
        self.assertEqual(values["inventory_pins"] | self.measured, values["inventory_pins"])
        self.capture.assert_called_once()


class FourDeployments(unittest.TestCase):
    def exercise(self, root, *, owner, measured, plan):
        state = root / ".runtime"
        args = prepare(state, owner, measured)
        with (
            patch.object(job.bridge, "_fresh", return_value=({}, 0)),
            patch.object(job.receipt, "offline_pin", return_value=args["offline_pin"]),
            patch("socket.socket", side_effect=AssertionError("socket")),
            patch("subprocess.Popen", side_effect=AssertionError("command")),
        ):
            proof = job.finish(root, state, plan=plan, **args)
            job.recheck(root, state, owner=owner, proof=proof, offline_pin=args["offline_pin"])
            context = dict(
                isolation_pin=args["isolation_pin"],
                inventory_pin=proof["receipt_pin"],
                offline_pin=args["offline_pin"],
            )
            source = {k: owner["expected"][k] for k in job.producer.transfer.delivery.SOURCE}
            job.verify(
                root, state, source=source, run_owner=owner["run_owner"], plan=plan, **context
            )
            self.assertEqual(read_json(state / job.RECEIPT)["count"], 14)
            options = job.inputs(
                root, owner=owner, criteria_sha256=digest(canonical(plan)), **context
            )
            return options["inventory_pins"]

    def test_original_gate_then_replay_four_deployments(self):
        check = fixtures.SignedEvidence()
        self.addCleanup(check.doCleanups)
        check.with_four_deployments(self.exercise)
