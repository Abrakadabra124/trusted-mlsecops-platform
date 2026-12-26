"""Offline contract for the M23 handoff before and after a verified producer stop."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from mlsecops.contracts import Rejected, canonical, digest, write_json
from scripts import ci_security_campaign as job


class SecurityCampaign(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.m05, self.m21 = digest(b"m05"), digest(b"m21")
        self.run = {"run_id": 1, "run_attempt": 2}
        self.source = dict(source_revision="a" * 40)
        self.keys = {"public": "synthetic"}
        freeze = {
            "storage-demo.json": digest(b"demo"),
            job.isolation.PROPOSAL: digest(b"proposal"),
            "trusted-keys.json": job.producer.put(self.state, "trusted-keys.json", self.keys),
        }
        self.owner = dict(
            freeze=freeze,
            freeze_pin=digest(b"freeze"),
            run_owner=self.run,
            expected=dict(
                source_revision=self.source["source_revision"],
                candidate_reference=digest(b"candidate"),
                evaluation_reference=digest(b"evaluation"),
            ),
        )
        reports = {k: digest(k.encode()) for k in ("M03", "M04", "M05", "M07", "M20")}
        self.origin = dict(
            intake_pin=self.m21,
            owner=self.owner,
            upstream=dict(M02=digest(b"M02"), M03=reports["M03"], M07=reports["M07"]),
            reports={k: reports[k] for k in ("M04", "M05", "M20")} | {"M01": digest(b"1")},
        )
        self.handoff = dict(
            status="pass",
            release_ready=False,
            proposal_packet=freeze[job.isolation.PROPOSAL],
            demo_packet=freeze["storage-demo.json"],
            keys=digest(canonical(self.keys)),
            candidate=self.owner["expected"]["candidate_reference"],
            evaluation=self.owner["expected"]["evaluation_reference"],
            reports=reports,
        )
        self.pins = {k: digest(k.encode()) for k in job.replay.MEASURED}
        self.plan, self.expected = {}, digest(b"criteria")
        self.offline = digest(b"offline")
        self.delete, self.bootstrap = Mock(), Mock()
        self.stub(job.producer, "hosted", None)
        self.stub(job.producer, "source", self.source)
        self.stub(job.producer, "run_owner", self.run)
        self.stub(job.isolation, "_read", self.origin)
        self.resume = self.stub(job.isolation, "resume", self.owner)
        self.stub(job.clusters, "hooks", (self.delete, self.bootstrap))
        self.replace = self.stub(job.handoff, "replace", None)
        self.replace.side_effect = self.swap
        self.measure = self.stub(job.measurement, "measure", self.pins)
        self.stop = self.stub(job.serving, "offline_check", None)
        self.reader = self.stub(job.replay, "finish", {"M23": 136})

    def stub(self, module, name, value):
        return self.enterContext(patch.object(module, name, return_value=value))

    def swap(self, root, state, **kw):
        self.assertEqual((root, state), (self.root, self.state))
        self.assertIs(kw["delete"], self.delete)
        self.assertIs(kw["bootstrap"], self.bootstrap)
        self.assertEqual(kw["keys_pin"], digest(canonical(self.keys)))
        write_json(state / job.HANDOFF, self.handoff)
        return self.handoff

    def start(self):
        return job.start(self.root, isolation_pin=self.m05)

    def finish(self, pin):
        return job.finish(
            self.root,
            self.plan,
            expected=self.expected,
            isolation_pin=self.m05,
            intake_pin=self.m21,
            receipt_pin=pin,
        )

    def test_cannot_replace_cluster_after_expiry(self):
        self.resume.side_effect = Rejected("expired")
        with self.assertRaises(Rejected):
            self.start()
        self.replace.assert_not_called()

    def test_mismatched_report_prevents_observation(self):
        self.handoff["reports"]["M05"] = digest(b"other")
        with self.assertRaises(Rejected):
            self.start()
        self.measure.assert_not_called()

    def test_missing_transition_cannot_create_receipt(self):
        del self.pins["transition"]
        with self.assertRaises(Rejected):
            self.start()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def overlap(self, slots=4):
        from mlsecops import security_gate_sources as sources

        self.stub(sources, "_capacity", slots)
        return job.start(self.root, isolation_pin=self.m05, overlap=True)

    def test_wrong_original_reports_block_parallel_sources_before_first_observation(self):
        self.stub(job.handoff, "reconcile", {**self.handoff["reports"], "M05": digest(b"wrong")})
        with self.assertRaises(Rejected):
            self.overlap()
        self.measure.assert_not_called()
        self.replace.assert_not_called()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_missing_handoff_or_changed_reports_inside_sources_cannot_issue_receipt(self):
        self.stub(job.handoff, "reconcile", self.handoff["reports"].copy())
        with self.assertRaises(Rejected):
            self.overlap()
        self.replace.assert_not_called()
        self.handoff["reports"]["M05"] = digest(b"other")
        self.measure.side_effect = lambda *a, **kw: kw["handoff"]()
        with self.assertRaises(Rejected):
            self.overlap()
        self.replace.assert_called_once()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_parallel_handoff_is_one_shot_and_cannot_change_before_receipt(self):
        self.stub(job.handoff, "reconcile", self.handoff["reports"])

        def replace_twice(root, *, owner, handoff):
            handoff()
            handoff()
            return self.pins

        self.measure.side_effect = replace_twice
        with self.assertRaises(Rejected):
            self.overlap()
        self.replace.assert_called_once()
        self.assertFalse((self.state / job.RECEIPT).exists())

    def test_parallel_handoff_pins_the_original_before_serving_preparation(self):
        reconcile = self.stub(job.handoff, "reconcile", self.handoff["reports"])

        def scheduled(root, *, owner, handoff):
            self.assertEqual(owner, self.owner)
            reconcile.assert_called_once()
            self.replace.assert_not_called()
            self.assertEqual(handoff(), digest((self.state / job.HANDOFF).read_bytes()))
            return self.pins

        self.measure.side_effect = scheduled
        with job.measurement.timing() as elapsed:
            receipt = self.overlap()
        self.assertEqual(list(elapsed), ["handoff", "handoff_ready", "total"])
        self.assertEqual(receipt, digest((self.state / job.RECEIPT).read_bytes()))
        self.replace.assert_called_once()

    def test_smaller_host_keeps_sequential_verified_replacement(self):
        def sequential(root, *, owner):
            self.replace.assert_called_once()
            return self.pins

        self.measure.side_effect = sequential
        self.overlap(slots=3)

    def test_repeat_and_changed_handoff_rejected(self):
        pin = self.start()
        with self.assertRaises(Rejected):
            self.start()
        self.replace.assert_called_once()
        (self.state / job.HANDOFF).write_bytes(b"{}")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.reader.assert_not_called()

    def test_different_attempt_and_intake_stop_before_replay(self):
        pin = self.start()
        self.run["run_attempt"] += 1
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.run["run_attempt"] -= 1
        self.m21 = digest(b"other")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.reader.assert_not_called()

    def prepare_worker(self):
        from mlsecops import controller_bootstrap, kube_trust

        self.node = dict(container="node1", namespace="owned", volumes=["v1"])
        self.handoff["new_cluster"] = self.node
        self.start()
        self.enterContext(patch.object(job.measurement, "CHECKOUT", self.root))
        self.enterContext(
            patch.dict(
                "os.environ",
                {"GITHUB_SHA": self.source["source_revision"], "GITHUB_WORKSPACE": str(self.root)},
                clear=True,
            )
        )
        self.claim = self.state / job.measurement.CLAIM
        self.claim.mkdir()
        self.witness = Mock(
            record=dict(
                source=self.source,
                cluster=dict(observed=True, containers={"node1": {}}),
            )
        )
        self.stub(job.clusters, "_read", self.witness)
        self.current = self.stub(job.handoff, "owned_node", self.node)
        self.trust = self.stub(kube_trust, "bootstrap", dict(status="ready", release_ready=False))
        self.controller = self.stub(
            controller_bootstrap,
            "bootstrap",
            dict(status="ready", release_ready=False, profile=self.source),
        )

    def test_wrong_node_source_or_missing_claim_cannot_start_early_preparation(self):
        self.prepare_worker()
        for change in (
            patch.dict(self.witness.record, source={}),
            patch.dict(self.witness.record["cluster"], observed=False),
            patch.dict(self.witness.record["cluster"], containers={"foreign": {}}),
            patch.object(self.current, "return_value", self.node | {"namespace": "other"}),
            patch.dict("os.environ", GITHUB_SHA="b" * 40),
            patch.dict("os.environ", GITHUB_WORKSPACE=str(self.state)),
            patch.dict("os.environ", M23_SQL_SHA256="private"),
        ):
            with change, self.assertRaisesRegex(Rejected, "^M23_preparation_failed$"):
                job.measurement._prepare_serving()
        self.claim.rmdir()
        with self.assertRaisesRegex(Rejected, "^M23_preparation_failed$"):
            job.measurement._prepare_serving()
        self.trust.assert_not_called()
        self.controller.assert_not_called()

    def test_preparation_cannot_adopt_prior_state(self):
        self.prepare_worker()
        for relative in ("serving/resources.json", "kubernetes-trust/resources.json"):
            path = self.state / relative
            write_json(path, {})
            with self.assertRaisesRegex(Rejected, "^M23_preparation_failed$"):
                job.measurement._prepare_serving()
            path.unlink()
        self.trust.assert_not_called()
        self.controller.assert_not_called()

    def test_failed_setup_or_profile_change_never_becomes_a_success(self):
        self.prepare_worker()
        self.trust.side_effect = Rejected("private")
        with self.assertRaisesRegex(Rejected, "^M23_preparation_failed$"):
            job.measurement._prepare_serving()
        self.controller.assert_not_called()
        self.trust.side_effect = None
        self.controller.return_value["profile"] = {"source_revision": "b" * 40}
        with self.assertRaisesRegex(Rejected, "^M23_preparation_failed$"):
            job.measurement._prepare_serving()

    def test_preparation_timing_is_limited_to_known_offsets(self):
        with job.measurement.timing() as elapsed:
            for name in ("sources", "setup_start", "private", "setup_ready", "inventory"):
                job.measurement.mark(name)
        self.assertEqual(
            list(elapsed), ["sources", "setup_start", "setup_ready", "inventory", "total"]
        )
        self.assertEqual(sorted(elapsed.values()), list(elapsed.values()))

    def test_worker_prepares_only_infrastructure_and_returns_no_materials(self):
        self.prepare_worker()
        self.assertIs(job.measurement._prepare_serving(), True)
        self.trust.assert_called_once_with(self.state)
        self.controller.assert_called_once_with(
            self.root, self.state, job.producer.IMAGE, serving=True
        )
        job.clusters._read.assert_called_once_with(self.state, 1)
        self.current.assert_called_once_with(self.state)
        self.reader.assert_not_called()
        self.stop.assert_not_called()

    def test_unverified_storage_stops_before_replay(self):
        pin = self.start()
        self.stop.side_effect = Rejected("not stopped")
        with self.assertRaises(Rejected):
            self.finish(pin)
        self.reader.assert_not_called()

    def test_handled_as_one_proposal_before_and_after_cleanup(self):
        pin = self.start()
        write_json(self.state / job.serving.OFFLINE, dict(offline_pin=self.offline))
        self.assertEqual(self.finish(pin), {"M23": 136})
        self.stop.assert_called_once_with(self.state, self.source, self.run)
        self.measure.assert_called_once_with(self.root, owner=self.owner)
        self.reader.assert_called_once_with(
            self.root,
            owner=self.owner,
            measured=self.pins,
            offline_pin=self.offline,
            plan=self.plan,
            expected=self.expected,
        )
