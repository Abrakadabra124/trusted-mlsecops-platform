"""The original M08 and M09 must survive both reads without recapture."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from mlsecops.contracts import Rejected, digest
from scripts import ci_original_statistical as stats


def capture_pair(root, owner, values, plan, *, isolation_pin=digest(b"M05")):
    """Build synthetic primary files and pass them through the real archive producer."""
    from scripts import m18_adversarial_retention_qualification as fixtures

    runner = owner["run_owner"]
    state = root / ".runtime"
    fx = fixtures.AdversarialRetentionContracts()
    fx.state = state
    gates = stats.campaign.checks.GATES
    pins, materials = {}, {}
    for gate in gates:
        base = Path("scripts") if gate == "M08" else Path(".")
        for filename in stats.archive.contract_manifest(fixtures.ROOT, gate):
            target = root / base / filename
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes((fixtures.ROOT / base / filename).read_bytes())
        _, report, pins[gate] = fx.build(gate, values, root)
        # M08 binds the original bytes, M09 binds the canonical JSON representation.
        materials[gate] = report["artifact_hashes"]["campaign"]
    intake = digest(b"intake")
    receipt = stats.producer.put(
        state,
        stats.campaign.RECEIPT,
        dict(
            schema_version=1,
            run_owner=runner,
            intake_pin=intake,
            pins=pins,
            release_ready=False,
        ),
    )
    with (
        patch.object(stats.producer, "hosted"),
        patch.object(stats.producer, "run_owner", return_value=runner),
        patch.object(stats.bridge, "_fresh", return_value=(values, 0)),
        patch.object(
            stats.campaign.isolation, "_read", return_value=dict(owner=owner, intake_pin=intake)
        ),
    ):
        proof = stats.capture(
            root,
            state,
            owner=owner,
            plan=plan,
            isolation_pin=isolation_pin,
            statistical_pin=receipt,
        )
    return proof, materials


class RetainedStatistics(unittest.TestCase):
    def test_unmocked_readers_reject_lost_material_from_either_campaign(self):
        from scripts import m18_adversarial_retention_qualification as fixtures
        from scripts import m18_delivery_plan, m18_foundation_plan

        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        state = root / ".runtime"
        gates = stats.campaign.checks.GATES
        values = fixtures.fixture_values(*gates)
        source = {k: values[k] for k in ("source_revision", "source_fingerprint")}
        plan = dict(
            schema_version=1,
            **source,
            **m18_delivery_plan.inventory(fixtures.ROOT),
            rejections=m18_foundation_plan.inventory(fixtures.ROOT)["rejections"],
        )
        runner = dict(run_id=17, run_attempt=1, producer_job="producer")
        owner = dict(
            run_owner=runner,
            freeze_pin=digest(b"original"),
            expected=dict(source, image_id="sha256:" + digest(b"image")),
        )
        proof, materials = capture_pair(root, owner, values, plan)
        intake = digest(b"intake")
        with (
            patch.object(stats.producer, "hosted"),
            patch.object(stats.producer, "run_owner", return_value=runner),
            patch.object(stats.bridge, "_fresh", return_value=(values, 0)),
            patch.object(
                stats.campaign.isolation, "_read", return_value=dict(owner=owner, intake_pin=intake)
            ),
        ):
            stats.recheck(root, state, owner=owner, proof=proof)
            for gate, pin in materials.items():
                with self.subTest(gate=gate):
                    blob = state / stats.archive.STORE / "evidence/M18-objects" / pin
                    raw = blob.read_bytes()
                    blob.unlink()
                    with self.assertRaises(Rejected):
                        stats.recheck(root, state, owner=owner, proof=proof)
                    self.assertFalse(blob.exists())
                    blob.write_bytes(raw)


class OriginalStatistics(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.run = dict(run_id=17, run_attempt=1, producer_job="producer")
        self.source = dict(
            source_revision="a" * 40,
            source_fingerprint=digest(b"source"),
            image_id="sha256:" + digest(b"image"),
        )
        self.owner = dict(expected=self.source, run_owner=self.run, freeze_pin=digest(b"freeze"))
        self.plan = dict(schema_version=1, cases={"M08": ["one"], "M09": ["two"]})
        self.m05 = digest(b"isolation")
        self.intake = digest(b"intake")
        self.pins = {
            g: stats.producer.put(
                self.state, f"evidence/{g}.json", dict(gate=g, cases=self.plan["cases"][g])
            )
            for g in ("M08", "M09")
        }
        self.record = dict(
            schema_version=1,
            run_owner=self.run,
            intake_pin=self.intake,
            release_ready=False,
            pins=self.pins,
        )
        self.pin = stats.producer.put(self.state, stats.campaign.RECEIPT, self.record)
        self.options = dict(isolation_pin=self.m05, statistical_pin=self.pin, plan=self.plan)
        self.values = dict(self.source, model=digest(b"model"))
        self.mock(stats.producer, "hosted")
        self.mock(stats.producer, "run_owner", self.run)
        self.origin = self.mock(
            stats.campaign.isolation, "_read", dict(owner=self.owner, intake_pin=self.intake)
        )
        self.compare = self.mock(stats.criteria, "compare", 1)
        self.fresh = self.mock(stats.bridge, "_fresh", (self.values, 0))
        self.store = self.mock(stats.archive, "retain")
        self.replay = self.mock(stats.archive, "replay")

        def retain(root, state, values, gate, pin, archive):
            self.assertEqual(values, self.values)
            raw = (state / f"evidence/{gate}.json").read_bytes()
            self.assertEqual(stats.final.retain(archive, raw), pin)

        self.store.side_effect = retain

    def mock(self, module, name, value=None):
        return self.enterContext(patch.object(module, name, return_value=value))

    def preflight(self, **changes):
        args = dict(self.options, run_owner=self.run, source=self.source)
        return stats.preflight(self.root, self.state, **(args | changes))

    def capture(self):
        return stats.capture(self.root, self.state, owner=self.owner, **self.options)

    def read(self, proof):
        return stats.recheck(self.root, self.state, owner=self.owner, proof=proof)

    def test_rejects_foreign_owner_intake_source_and_changed_report_before_retention(self):
        for changes in (
            dict(statistical_pin=self.m05),
            dict(source={"source_revision": "0" * 40}),
            dict(run_owner=dict(self.run, run_attempt=2)),
        ):
            with self.assertRaises(Rejected):
                self.preflight(**changes)
        with (
            patch.dict(self.origin.return_value, intake_pin=digest(b"other")),
            self.assertRaises(Rejected),
        ):
            self.capture()
        self.compare.side_effect = Rejected("unregistered")
        with self.assertRaisesRegex(Rejected, "unregistered"):
            self.preflight()
        self.compare.side_effect = None
        (self.state / "evidence/M09.json").write_bytes(b"changed")
        with self.assertRaises(Rejected):
            self.capture()
        self.store.assert_not_called()
        self.replay.assert_not_called()

    def test_synthetic_archive_is_read_twice_without_recapture(self):
        self.assertEqual(
            self.preflight(),
            {
                stats.campaign.RECEIPT: self.pin,
                **{f"evidence/{g}.json": p for g, p in self.pins.items()},
            },
        )
        proof = self.capture()
        self.read(proof)
        self.assertEqual(self.store.call_count, 2)
        archive = self.state / stats.archive.STORE
        self.assertEqual(
            self.replay.call_args_list,
            [call(self.root, archive, self.values, g, p) for g, p in self.pins.items()] * 2,
        )
        self.assertGreaterEqual(self.fresh.call_count, 2)
        with self.assertRaises(Rejected):
            self.capture()
        for gate, pin in self.pins.items():
            path = archive / "evidence/M18-objects" / pin
            raw = path.read_bytes()
            path.write_bytes(raw + b" ")
            with self.assertRaises(Rejected):
                self.read(proof)
            path.write_bytes(raw)
        self.store.assert_called()
        self.assertEqual(self.store.call_count, 2)

    def test_foreign_owner_semantic_failure_changed_criteria_or_lost_freshness(self):
        proof = self.capture()
        with (
            patch.dict(
                self.origin.return_value, owner=dict(self.owner, freeze_pin=digest(b"other"))
            ),
            self.assertRaises(Rejected),
        ):
            self.read(proof)
        self.replay.side_effect = Rejected("archive-invalid")
        with self.assertRaisesRegex(Rejected, "archive-invalid"):
            self.read(proof)
        self.replay.side_effect = None
        self.compare.return_value = 2
        with self.assertRaises(Rejected):
            self.read(proof)
        self.compare.return_value = 1
        self.fresh.side_effect = Rejected("expired")
        with self.assertRaisesRegex(Rejected, "expired"):
            self.read(proof)
        self.fresh.side_effect = None
        proof["plan"]["cases"].clear()
        with self.assertRaises(Rejected):
            self.read(proof)
        self.assertEqual(self.store.call_count, 2)
