"""Keep archive replay independent of the M11/M12 criteria verdict."""

import unittest
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, digest, write_json
from scripts import ci_shared_criteria as reader
from scripts import m18_serving_plan
from scripts import m18_shared_retention_qualification as fixture


class SharedArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.SharedRetentionTests.setUpClass()
        cls.addClassCleanup(fixture.SharedRetentionTests.doClassCleanups)

    def test_signed_archive_after_removing_source_and_damage_to_non_report_object(self):
        plan = dict(**m18_serving_plan.inventory(fixture.ROOT), rejections={})
        fx = fixture.SharedRetentionTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        root = fx.root.resolve()
        owner = {k: fx.pins[k] for k in ("expected", "freeze", "freeze_pin", "run_owner")}
        plan.update({k: owner["expected"][k] for k in ("source_revision", "source_fingerprint")})
        packet = root / ".runtime" / reader.consumer.PRIVATE_PACKET
        packet.parent.mkdir()
        fx.destination = packet.parent / "retained"
        pin = fx.retain()
        original = fx.replay(pin)
        reports = {}
        for gate in reader.retention.GATES:
            name = gate + ".json"
            raw = (fx.state / "evidence" / name).read_bytes()
            reports[gate] = decode(raw)
            (packet.parent / name).write_bytes(raw)
        write_json(
            packet,
            dict(
                schema_version=1,
                authority=owner,
                reports=reports,
                retention=dict(index_pin=pin, replay=original),
                receipt=original["receipt"],
                cleanup=dict(cluster=True, sql=True),
                release_ready=False,
            ),
        )
        self.assertEqual(fx.state.resolve(), root / ".runtime/consumer")
        fx.state.rename(root / ".runtime/retired-consumer")
        inputs = dict(expected=digest(canonical(plan)), run_owner=owner["run_owner"])
        # This fixture has signed evidence, but no complete pre-registered measurement.
        with self.assertRaises(reader.criteria.Mismatch):
            reader.verify(root, plan, **inputs)
        with patch.object(reader.criteria, "compare", side_effect=[1, 2]) as compare:
            self.assertEqual(reader.verify(root, plan, **inputs), {"M11": 1, "M12": 2})
            compare.reset_mock()
            path = fx.destination / "evidence/M18-objects" / fx.pins["actual_pin"]
            path.write_bytes(b"{}")
            with self.assertRaises(Rejected):
                reader.verify(root, plan, **inputs)
            compare.assert_not_called()
