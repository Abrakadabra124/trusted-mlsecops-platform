"""Offline checks for the original host evidence and training resource ownership."""

import unittest
from pathlib import PurePath
from unittest.mock import Mock, call, patch

from mlsecops import canary_native_evidence, contracts
from mlsecops.contracts import Rejected, canonical, digest
from scripts import controller_serving_handoff as handoff

ROOT = PurePath("fixture")
STATE = ROOT / ".runtime"
DEMO = STATE / "storage-demo.json"
PROPOSAL = STATE / "evidence/release-native.json"
PUBLIC = STATE / "trusted-keys.json"
TRUST = STATE / "storage-trust.json"
OWNER_ROLES = ("curator", "evaluator", "approver", "trust")


class HostSnapshotTests(unittest.TestCase):
    def stub(self, module, name, **options):
        return self.enterContext(patch.object(module, name, **options))

    def setUp(self):
        self.refs = dict(candidate_reference="c" * 64, evaluation_reference="e" * 64)
        self.model = b"original model"
        self.metadata = dict(image_id="sha256:" + "1" * 64, model_digest=digest(self.model))
        self.evaluation = dict(
            candidate_reference=self.refs["candidate_reference"],
            report=dict(model_digest=self.metadata["model_digest"], run_id="original"),
        )
        demo = dict(
            candidate=dict(
                candidate_reference=self.refs["candidate_reference"], metadata=self.metadata
            ),
            evaluation_reference=self.refs["evaluation_reference"],
            evaluation=self.evaluation,
        )
        self.proposal = dict(proposal_reference="a" * 64)
        self.policy = dict(profile="fixture")
        self.public = {role: handoff.signing.encode64(role.encode()) for role in OWNER_ROLES}
        self.trust = {role: self.public[role] for role in ("curator", "evaluator")}
        self.files = {
            DEMO: canonical(demo),
            PROPOSAL: canonical(self.proposal),
            PUBLIC: canonical(self.public) + b"\n",
            TRUST: canonical(self.trust) + b"\n",
            ROOT / "policies/local-cpu.json": canonical(self.policy),
        }
        self.pins = dict(
            demo_pin=digest(self.files[DEMO]),
            proposal_pin=digest(self.files[PROPOSAL]),
            keys_pin=digest(canonical(self.public)),
        )
        # Keep packet pinning, JSON decoding and byte digests real, with no filesystem access.
        for module in (canary_native_evidence, contracts, handoff):
            self.stub(module, "bounded_read", side_effect=lambda path, *args: self.files[path])
        self.stub(handoff, "os", environ={"GITHUB_SHA": "b" * 40})
        self.stub(handoff, "time").time.return_value = 1234.5
        self.fingerprint = self.stub(handoff, "source_fingerprint", return_value="f" * 64)
        self.keys = {}
        for role in OWNER_ROLES:
            key = Mock()
            key.public_key.return_value.public_bytes_raw.return_value = role.encode()
            self.keys[STATE / "keys" / f"{role}.pem"] = key
        self.load_key = self.stub(handoff.signing, "load_key", side_effect=self.keys.__getitem__)
        self.load = self.stub(handoff.release_bundle, "load", return_value={"bundle": "original"})
        self.bind = self.stub(
            handoff, "bind_proposal", return_value=(self.refs, {"model": self.model})
        )
        self.read_evaluation = self.stub(
            handoff.storage_pipeline, "read_evaluation", return_value=self.evaluation
        )
        self.validate = self.stub(
            handoff.storage_bootstrap, "validate", return_value={"name": "host"}
        )
        self.ledger = self.stub(
            handoff.storage_restore,
            "ledger",
            return_value={"candidates": {"rows": 1, "sha256": "1" * 64}},
        )

    def snapshot(self):
        return handoff.host_snapshot(ROOT, STATE, **self.pins)

    def refused(self, reason):
        with self.assertRaisesRegex(Rejected, f"^{reason}$"):
            self.snapshot()
        self.validate.assert_not_called()
        self.ledger.assert_not_called()

    def test_changed_packet_bytes_fail_before_key_loading(self):
        for path in (DEMO, PROPOSAL):
            with self.subTest(path=path), patch.dict(self.files, {path: self.files[path] + b" "}):
                self.refused("canary_native_evidence")
                self.load_key.assert_not_called()

    def test_changed_public_keys_fail_before_local_key_loading(self):
        self.files[PUBLIC] = canonical(self.public | {"approver": "changed"})
        self.refused("serving_handoff_owner_keys")
        self.load_key.assert_not_called()

    def test_storage_trust_must_match_both_source_roles(self):
        for role in ("curator", "evaluator"):
            with self.subTest(role=role):
                self.files[TRUST] = canonical(self.trust | {role: "changed"})
                self.refused("serving_handoff_owner_keys")
                self.load_key.assert_not_called()

    def test_each_local_role_must_match_before_bundle_loading(self):
        for path, key in self.keys.items():
            public = key.public_key.return_value
            with (
                self.subTest(path=path),
                patch.object(public, "public_bytes_raw", return_value=b"x"),
            ):
                self.refused("serving_handoff_owner_keys")
                self.load.assert_not_called()

    def test_other_candidate_or_evaluation_rejected_before_readback(self):
        for field in self.refs:
            with self.subTest(field=field):
                self.bind.return_value = self.refs | {field: "0" * 64}, {"model": self.model}
                self.refused("serving_handoff_signed_subject")
                self.read_evaluation.assert_not_called()

    def test_changed_model_with_original_references_rejected_before_readback(self):
        self.bind.return_value = self.refs, {"model": b"other model"}
        self.refused("serving_handoff_signed_subject")
        self.read_evaluation.assert_not_called()

    def test_changed_report_with_original_model_and_references_rejected(self):
        report = self.evaluation["report"] | {"run_id": "other"}
        self.read_evaluation.return_value = self.evaluation | {"report": report}
        self.refused("serving_handoff_signed_subject")

    def test_original_snapshot_binds_source_publisher_model_and_evaluation(self):
        result = self.snapshot()
        client = STATE / "storage-clients/promoter"
        publisher = self.public["approver"]
        self.assertCountEqual(self.load_key.call_args_list, [call(path) for path in self.keys])
        self.fingerprint.assert_called_once_with(ROOT)
        self.load.assert_called_once_with(
            client, self.proposal["proposal_reference"], publisher_public=publisher
        )
        self.bind.assert_called_once_with(
            self.proposal,
            self.load.return_value,
            policy=self.policy,
            source_trust=self.trust,
            publisher_public=publisher,
            clock=1234,
            expected=dict(
                source_revision="b" * 40,
                source_fingerprint="f" * 64,
                image_id=self.metadata["image_id"],
            ),
        )
        self.read_evaluation.assert_called_once_with(
            client,
            self.refs["evaluation_reference"],
            self.refs["candidate_reference"],
            self.policy,
            self.trust,
        )
        self.validate.assert_called_once_with(STATE)
        self.ledger.assert_called_once_with("host")
        self.assertEqual(
            result,
            dict(
                owner={"name": "host"},
                ledger=self.ledger.return_value,
                demo=self.pins["demo_pin"],
                proposal=self.pins["proposal_pin"],
                keys=self.pins["keys_pin"],
                keys_file=digest(self.files[PUBLIC]),
                trust_file=digest(self.files[TRUST]),
                candidate=self.refs["candidate_reference"],
                evaluation=self.refs["evaluation_reference"],
            ),
        )

    def test_snapshot_distinguishes_file_bytes_even_when_trust_is_unchanged(self):
        before = self.snapshot()
        for path, field in ((PUBLIC, "keys_file"), (TRUST, "trust_file")):
            with self.subTest(path=path), patch.dict(self.files, {path: self.files[path] + b" "}):
                after = self.snapshot()
                self.assertNotEqual(after, before)
                self.assertEqual(after, before | {field: digest(self.files[path])})

    def test_snapshot_exposes_ledger_drift_at_unchanged_row_count(self):
        before = self.snapshot()
        self.assertEqual(self.snapshot(), before)
        changed = {"candidates": {"rows": 1, "sha256": "2" * 64}}
        self.ledger.return_value = changed
        after = self.snapshot()
        self.assertNotEqual(before, after)
        self.assertEqual(after, before | {"ledger": changed})


class HandoffTests(unittest.TestCase):
    def test_fewer_candidate_rows_rejected_without_history_reads(self):
        original = {table: {"rows": 0} for table in handoff.storage_schema.TABLES}
        original["candidates"] = {"rows": 2}
        current = original | {"candidates": {"rows": 1}}
        with (
            patch.object(handoff.kube_storage, "admin") as previous,
            patch.object(handoff.storage_bootstrap, "admin") as present,
        ):
            with self.assertRaisesRegex(Rejected, "^serving_handoff_history_missing$"):
                handoff.preserved_history(STATE, {"name": "host"}, original, current)
            previous.assert_not_called()
            present.assert_not_called()

    def test_owned_node_returns_only_exclusive_volumes_and_original_identity(self):
        cluster = handoff.cluster
        node = {
            "Name": "/" + cluster.NODE,
            "Id": "owner",
            "Config": {
                "Labels": {
                    "io.x-k8s.kind.cluster": cluster.NAME,
                    "io.x-k8s.kind.role": "control-plane",
                }
            },
            "Mounts": [
                {"Type": "volume", "Name": "data"},
                {"Type": "bind"},
                {"Type": "volume", "Name": "logs"},
            ],
        }
        with (
            patch.object(
                cluster, "validate_cluster", return_value={"namespace_uid": "uid"}
            ) as validate,
            patch.object(handoff.storage_bootstrap, "inspect", return_value=node) as inspect,
            patch.object(
                handoff, "command", side_effect=[cluster.NODE, "owner", "owner"]
            ) as command,
        ):
            result = handoff.owned_node(STATE)
        validate.assert_called_once_with(STATE)
        inspect.assert_called_once_with("container", cluster.NODE)
        self.assertEqual(
            command.call_args_list,
            [
                call(["kind", "get", "nodes", "--name", cluster.NAME]),
                call(["docker", "ps", "-aq", "--no-trunc", "--filter", "volume=data"]),
                call(["docker", "ps", "-aq", "--no-trunc", "--filter", "volume=logs"]),
            ],
        )
        self.assertEqual(result, dict(container="owner", namespace="uid", volumes=["data", "logs"]))
