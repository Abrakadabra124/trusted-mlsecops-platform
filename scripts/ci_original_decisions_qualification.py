"""Offline M06/M10 integration using the real original report readers."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_decision_campaign as campaign
from scripts import ci_decision_criteria_qualification as samples
from scripts import ci_isolation_campaign as isolation
from scripts import m18_criteria as criteria
from scripts import m18_decision_retention as retention


class SplitDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for target in ("subprocess.Popen", "socket.socket", "psycopg.connect"):
            cls.enterClassContext(patch(target, side_effect=AssertionError(target)))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory())).resolve()
        cls.state = cls.root / ".runtime"
        cls.attempt = dict(
            repository=producer.ci_transfer.REPOSITORY,
            producer_job="producer",
            run_id=43,
            run_attempt=1,
        )
        cls.pins, cls.values, freeze, keys = samples.originals(cls.state)
        cls.owner = dict(
            freeze=freeze,
            freeze_pin=digest(b"freeze"),
            run_owner=cls.attempt,
            expected={k: cls.values[k] for k in samples.combined.transfer.IDENTITY},
        )
        cls.source = {k: cls.values[k] for k in producer.transfer.delivery.SOURCE}
        cls.keys_path = cls.state / "trusted-keys.json"
        cls.keys_path.write_bytes(canonical(keys))
        cls.plan = dict(
            schema_version=1,
            source_revision=samples.REVISION,
            source_fingerprint=cls.values["source_fingerprint"],
            **criteria.merge(
                m.inventory(samples.ROOT)
                for m in (
                    samples.m18_foundation_plan,
                    samples.m18_isolation_plan,
                    samples.m18_delivery_plan,
                    samples.m18_serving_plan,
                )
            ),
        )
        cls.isolation_pin = producer.put(
            cls.state,
            isolation.RECEIPT,
            dict(
                schema_version=1,
                owner=cls.owner,
                release_ready=False,
                intake_pin=digest(b"intake"),
                reports={g: digest(g.encode()) for g in isolation.lab.GATES},
                upstream={g: digest(g.encode()) for g in producer.upstream.GATES},
            ),
        )
        cls.record = dict(
            schema_version=1,
            run_owner=cls.attempt,
            isolation_pin=cls.isolation_pin,
            freeze_pin=cls.owner["freeze_pin"],
            pins=cls.pins,
            release_ready=False,
        )
        cls.archives = {g: cls.state / f"m18-{g}-originals" for g in samples.GATES}
        for gate, ref in cls.pins.items():
            (cls.state / f"evidence/{gate}.json").write_bytes(final.blob(cls.archives[gate], ref))

    def setUp(self):
        from scripts import ci_original_decisions as decisions

        self.reader = decisions
        self.enterContext(patch.object(producer, "hosted"))
        self.enterContext(patch.object(producer, "run_owner", return_value=self.attempt))
        self.fresh = self.enterContext(
            patch.object(bridge, "_fresh", return_value=(self.values, 0))
        )
        self.bind()

    def bind(self, **changes):
        self.pin = producer.put(self.state, campaign.RECEIPT, self.record | changes)
        self.bound = dict(isolation_pin=self.isolation_pin, decision_pin=self.pin)

    def verify(self, **changes):
        args = dict(run_owner=self.attempt, source=self.source, plan=self.plan, **self.bound)
        return self.reader.verify(self.root, self.state, **(args | changes))

    def test_rehashed_receipt_must_match_both_the_attempt_and_the_freeze(self):
        foreign = digest(b"foreign")
        for change in (
            dict(schema_version=True),
            dict(extra=1),
            dict(release_ready=True),
            dict(isolation_pin=foreign),
            dict(freeze_pin=foreign),
            dict(run_owner=self.attempt | dict(run_attempt=2)),
            dict(pins={"M06": self.pins["M06"]}),
            dict(pins=self.pins | dict(M10="invalid")),
            dict(pins={"M06": foreign, "M10": foreign}),
        ):
            self.bind(**change)
            with self.subTest(field=tuple(change)), self.assertRaises(Rejected):
                self.reader.inputs(self.root, owner=self.owner, **self.bound)
        self.fresh.assert_not_called()

    def test_wrong_source_receipt_or_producer_stops_before_archive_reads(self):
        with patch.object(retention, "replay") as replay:
            for change in (
                dict(source=self.source | dict(source_revision="f" * 40)),
                dict(run_owner=self.attempt | dict(run_attempt=2)),
                dict(decision_pin=digest(b"other")),
                dict(isolation_pin=digest(b"other")),
            ):
                with self.subTest(field=tuple(change)), self.assertRaises(Rejected):
                    self.verify(**change)
            with self.assertRaises(Rejected):
                self.reader.verify(
                    self.root,
                    self.root,
                    source=self.source,
                    plan=self.plan,
                    run_owner=self.attempt,
                    **self.bound,
                )
            replay.assert_not_called()

    def test_real_decision_replay_without_native_serving_directory(self):
        self.assertFalse((self.state / "ci-serving-native").exists())
        options = self.reader.inputs(self.root, owner=self.owner, **self.bound)
        self.assertEqual(
            options,
            dict(
                repeat_archive=self.archives["M06"],
                repeat_pin=self.pins["M06"],
                promotion_archive=self.archives["M10"],
                promotion_pin=self.pins["M10"],
                producer_decision_pin=self.pin,
            ),
        )
        with patch.object(retention, "replay", wraps=retention.replay) as replay:
            self.assertIsNone(self.verify())
            self.assertIsNone(self.verify())
        self.assertEqual([c.args[1] for c in replay.call_args_list], ["M06", "M10"] * 2)
        self.fresh.assert_called_with(self.root, self.state, self.owner)
        self.assertFalse((self.state / "ci-serving-native").exists())

    def test_missing_archive_not_replaced_with_named_report(self):
        for gate, archive in self.archives.items():
            ref = self.pins[gate]
            path = archive / samples.combined.transfer.CAS / ref
            original = path.read_bytes()
            try:
                path.unlink()
                with self.subTest(missing=gate), self.assertRaises(final.Missing):
                    self.verify()
                self.assertFalse(path.exists())
                self.assertEqual((self.state / f"evidence/{gate}.json").read_bytes(), original)
            finally:
                path.write_bytes(original)

    def test_report_or_trust_inputs_cannot_change(self):
        for path in (self.keys_path, *(self.state / f"evidence/{g}.json" for g in self.pins)):
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b" ")
                with self.subTest(path=path.name), self.assertRaises(Rejected):
                    self.verify()
            finally:
                path.write_bytes(raw)
        for gate in self.pins:
            cases = self.plan["cases"] | {gate: []}
            with self.subTest(cases=gate), self.assertRaises(Rejected):
                self.verify(plan=self.plan | dict(cases=cases))

    def test_changed_receipt_at_final_criteria_check_is_rejected(self):
        compare = criteria.compare
        for name in (isolation.RECEIPT, campaign.RECEIPT):
            path = self.state / name
            raw = path.read_bytes()

            def change(gate, report, plan):
                if gate == "M10":
                    path.write_bytes(raw + b" ")
                return compare(gate, report, plan)

            try:
                with (
                    patch.object(criteria, "compare", side_effect=change),
                    self.assertRaises(Rejected),
                ):
                    self.verify()
                self.assertNotEqual(raw, path.read_bytes())
            finally:
                path.write_bytes(raw)
