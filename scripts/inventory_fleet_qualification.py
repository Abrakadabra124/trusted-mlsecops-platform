"""Four live deployment roles and their shared qualification trust authority."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, digest, write_json
from scripts import candidate_serving_reader_qualification as fixtures
from scripts import inventory_fleet_native as native


class SharedAuthority(unittest.TestCase):
    def test_collector_requires_external_pin_even_if_fleet_inputs_are_present(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            state = Path(directory)
            path = state / native.materials.FILE
            packet = {"reports": {"current": "original"}}
            write_json(path, packet)
            with self.assertRaisesRegex(FileNotFoundError, "M19 fleet owner pin unavailable"):
                native.pinned(state)
            os.environ["M19_FLEET_INPUTS_SHA256"] = digest(path.read_bytes())
            self.assertEqual(native.pinned(state), packet)
            write_json(path, {"reports": {"current": "different"}})
            with self.assertRaises(Rejected):
                native.pinned(state)

    def test_signed_member_keeps_permit_identity_and_obeys_shared_dataset_revocation(self):
        from mlsecops import signing
        from mlsecops.candidate_serving_reader import fleet_policy

        fx = fixtures.CandidateReaderContracts()
        fx.setUpClass()
        self.addCleanup(fx.tearDownClass)
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        pin = digest(canonical(fx.permit))
        roster = dict(
            schema_version=1,
            campaign_id=fx.permit["campaign_id"],
            environment="local-cpu",
            permits=dict(current=pin, previous="1" * 64, independent="2" * 64),
        )
        envelope = signing.sign(roster, "inventory-qualification-fleet", fx.key)
        self.assertEqual(
            fleet_policy(envelope, fx.public, fx.permit["campaign_id"], pin),
            digest(canonical(roster)),
        )
        fx.policy["promotion_policy_sha256"] = digest(canonical(roster))
        reader = fx.reader(fleet_envelope=envelope)
        loaded = reader.load()
        self.assertEqual(loaded.permit_sha256, pin)
        fx.policy.update(
            version=2, revoked_artifacts=[fx.verified["manifest"]["materials"]["split_manifest"]]
        )
        with self.assertRaisesRegex(Rejected, "trust_artifact_revoked"):
            reader.check(loaded)
        for campaign, member, env in (
            ("c" * 32, pin, envelope),
            (roster["campaign_id"], "f" * 64, envelope),
            (roster["campaign_id"], pin, signing.sign(roster, "release-approval", fx.key)),
        ):
            with self.subTest(member=member), self.assertRaises(Rejected):
                fleet_policy(env, fx.public, campaign, member)
