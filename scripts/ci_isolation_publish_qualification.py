"""Offline M21/M05 to both consumers. Synthetic M16/M17, real signed transfer and readers."""

import os
import unittest
from pathlib import Path
from unittest.mock import call, patch

from mlsecops import intake_gate, signing
from mlsecops.contracts import Rejected, bounded_read, canonical, digest, read_json
from scripts import ci_campaign_producer as producer
from scripts import ci_campaign_producer_qualification as packets
from scripts import ci_campaign_publish as campaign
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_original_publish as original
from scripts import ci_serving_job as serving
from scripts import m18_intake_retention_qualification as archives
from scripts import m18_isolation_retention_qualification as lab
from scripts.ci_campaign_guard_qualification import SourceRun
from scripts.ci_private_assets_qualification import StoreAPI

RECOVERY_PIN = digest(b"synthetic M16/M17 receipt")


class IsolationPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packets.PacketTests.setUpClass()
        cls.addClassCleanup(packets.PacketTests.doClassCleanups)

    def setUp(self):
        for target in ("subprocess.Popen", "socket.socket"):
            self.enterContext(patch(target, side_effect=AssertionError("offline only")))
        self.fx = fx = packets.PacketTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        # Windows may spell TEMP using an 8.3 alias. Use the same canonical
        # spelling as the retention reader without relaxing its overlap checks.
        self.root, self.state = fx.root.resolve(strict=True), fx.state.resolve(strict=True)
        self.trust = fx.sample.fx.release.authorities.keys["root"]
        self.source = fx.sample.fx.source
        sha = self.source["source_revision"]
        run = SourceRun(self)
        self.metadata = run.api
        run.checkout.return_value = self.source
        run.env.update(GITHUB_RUN_ID="123", GITHUB_SHA=sha, GITHUB_WORKFLOW_SHA=sha)
        run.rows[run.base + "/commits/" + sha] = {"sha": sha}
        run.rows[run.base + "/actions/runs/123"] = run.rows[run.run_path] | dict(
            id=123, head_sha=sha
        )
        self.enterContext(patch.object(os, "environ", run.env))
        # PacketTests isolates producer.os from the process. Both readers must
        # see the same synthetic job and attempt, including in refusal cases.
        self.enterContext(patch.object(producer.os, "environ", run.env))
        self.run_owner = producer.run_owner()
        self.api = StoreAPI()
        self.transport = dict(
            api=self.api, run_owner=self.run_owner, source=self.source, key=packets.KEY
        )
        # Stand in for the caller's prevalidated M18 inventory. Its contents must
        # reach both recovery boundaries unchanged, including the original source.
        self.plan = dict(
            schema_version=1,
            source_revision=sha,
            source_fingerprint=self.source["source_fingerprint"],
            cases={g: digest(canonical([g + "-case"])) for g in producer.final.CHILDREN},
            artifacts={g: digest(canonical([g + "-file"])) for g in producer.final.CHILDREN},
            rejections={"M02": {}, "M03": {}},
        )
        self.plan_pin = digest(canonical(self.plan))
        self.journal = []
        self.verified = []
        marker = dict(workspace_id="a" * 32, container_id="c" * 64, port=15439)
        campaign.storage_bootstrap.validate.return_value = marker
        cluster = self.enterContext(patch.object(campaign.cluster_owner, "cleanup"))
        producer.put(self.state, "storage.json", marker)
        observed = dict(Running=True, Status="running", StartedAt="start", FinishedAt="")

        def capture(*args, **kwargs):
            self.fx.fetch.assert_called_once()
            self.stop.assert_not_called()
            self.assertFalse(self.journal or self.api.mutations)
            return RECOVERY_PIN

        def verify(*args, **kwargs):
            self.stop.assert_called_once()
            self.assertEqual(kwargs["offline_pin"], campaign.receipt.offline_pin(self.state))
            self.verified.append(
                (len(self.api.mutations), len(self.journal), len(self.api.downloads))
            )

        self.capture_recovery = self.enterContext(
            patch.object(campaign, "capture_recovery", create=True, side_effect=capture)
        )
        self.verify_recovery = self.enterContext(
            patch.object(campaign, "verify_recovery", create=True, side_effect=verify)
        )
        self.security = self.enterContext(
            patch("scripts.ci_original_security.finish", return_value={"receipt_pin": "3" * 64})
        )
        self.read_security = self.enterContext(patch("scripts.ci_original_security.recheck"))
        self.enterContext(patch("scripts.ci_original_statistical.capture"))
        self.enterContext(patch("scripts.ci_original_statistical.recheck"))

        def stop(args):
            self.capture_recovery.assert_called_once()
            self.verify_recovery.assert_not_called()
            cluster.assert_called_once_with(self.state)
            self.fx.fetch.assert_called_once()
            self.assertFalse(self.api.mutations)
            self.assertEqual(args, ["stop", "--time", "20", marker["container_id"]])
            observed.update(Running=False, Status="exited", FinishedAt="end")

        sql = campaign.storage_bootstrap
        self.stop = self.enterContext(patch.object(sql, "docker", side_effect=stop))
        self.enterContext(
            patch.object(sql, "inspect", return_value=dict(State=observed, RestartCount=0))
        )

    def evaluate_intake(self, demo, pins):
        # Use the storage marker before hashing START. The retention fixture normally
        # has only the fields needed for offline replay, without the producer workspace.
        marker = read_json(self.state / "storage.json")
        workspace = marker["workspace_id"]

        class Observations(archives.IntakeArchives):
            def put(self, name, data):
                if name == intake.source.START:
                    data["owner"].update(workspace=workspace, container=marker["container_id"])
                return super().put(name, data)

        obs = Observations()
        obs.root = Path(__file__).resolve().parents[1]  # Read only the M21 contract sources.
        obs.state, obs.fx = self.state, self.fx.sample.fx
        obs.values, obs.demo = obs.fx.values, demo
        obs.owner = dict(run_owner=producer.run_owner())
        obs.build()
        # Only evaluate may write the outer report and receipt for this attempt.
        (self.state / intake.REPORT).unlink()
        producer.put(
            self.state,
            "workspace.json",
            dict(schema_version=1, product="trusted-mlsecops", workspace_id=workspace),
        )
        with patch.dict(os.environ, GITHUB_OUTPUT=str(self.state / intake.OUTPUTS)):
            start = intake.source.output("start", self.state / intake.source.START)
            capture = intake.source.output("capture", self.state / intake.source.CAPTURE)
        producer.put(self.state, intake.INPUTS, dict(start=start, workspace=workspace))
        primary = read_json(self.state / "evidence/intake-gate.json")
        with patch.object(intake_gate, "qualify", return_value=primary) as probe:
            pin = intake.evaluate(self.root)
        probe.assert_called_once_with(self.root, self.state)
        receipt = intake.source.pinned(self.state / intake.RECEIPT, pin)
        report = digest(bounded_read(self.state / intake.REPORT))
        self.assertEqual(receipt["pins"], dict(start=start, capture=capture, report=report))
        self.assertEqual(receipt["controller_reports"], {g: pins[g] for g in ("M04", "M20")})
        return pin

    def prepare_intake(self):
        # Keep the actual controller reconciliation and M05 archive capture/replay.
        proposal = digest(canonical(self.fx.proposal) + b"\n")
        values = self.fx.sample.fx.values
        pins = lab.build(self.root, self.state, values, proposal)
        demo = read_json(self.state / intake.DEMO)
        refs = ("candidate_reference", "evaluation_reference", "dataset_reference")
        subject = dict(
            **{name: values[name] for name in refs},
            metadata_sha256=digest(canonical(demo["candidate"]["metadata"])),
            evaluation_sha256=digest(canonical(demo["evaluation"])),
            authority_report=digest(
                bounded_read(self.state / "evidence/authority-qualification.json")
            ),
        )
        producer.put(
            self.state,
            "evidence/controller-history-transfer.json",
            signing.sign({"subject": subject}, "controller-history-transfer", self.trust),
        )
        path = self.state / isolation.REPORT
        report = read_json(path)
        path.unlink()
        return self.evaluate_intake(demo, pins), report

    def isolate(self):
        intake_pin, report = self.prepare_intake()
        with patch.object(isolation.acceptance, "report", return_value=report) as probe:
            pin = isolation.start(self.root, intake_pin=intake_pin)
        probe.assert_called_once_with("M05", "local-cpu", self.root, state=self.state)
        self.enterContext(
            patch.object(producer, "freeze_original", side_effect=AssertionError("second freeze"))
        )
        return pin

    def publish(self, pin):
        return campaign.publish_original(
            self.root,
            self.state,
            **self.transport,
            source_api=self.metadata,
            checkpoint=self.journal.append,
            isolation_pin=pin,
            security_pin=digest(b"original security"),
            statistical_pin=digest(b"original statistical"),
            recovery_plan=self.plan,
        )

    def assert_capture(self, pin):
        receipt = isolation._read(self.state, pin, self.run_owner)
        self.assertEqual(digest(canonical(self.plan)), self.plan_pin)
        inputs = dict(owner=receipt["owner"], plan=self.plan, isolation_pin=pin)
        self.capture_recovery.assert_called_once_with(
            self.root, self.state, key=packets.KEY, **inputs
        )
        return inputs

    def assert_verification(self, pin, *, count):
        inputs = self.assert_capture(pin)
        self.stop.assert_called_once()
        offline = campaign.receipt.offline_pin(self.state)
        expected = call(
            self.root, self.state, **inputs, receipt_pin=RECOVERY_PIN, offline_pin=offline
        )
        self.assertEqual(self.verify_recovery.call_args_list, [expected] * count)

    def assert_published(self, pin):
        self.assert_verification(pin, count=2)
        self.security.assert_called_once()
        self.assertEqual(
            self.security.call_args.kwargs["security_pin"], digest(b"original security")
        )
        self.read_security.assert_called_once()
        self.assertIs(self.read_security.call_args.kwargs["proof"], self.security.return_value)
        # No writes before the first check. The second follows all five readbacks.
        self.assertEqual(self.verified, [(0, 0, 0), (len(self.api.mutations), 8, 5)])

    def assert_no_publication(self):
        self.fx.propose.assert_called_once()
        self.fx.capture.assert_called_once()
        self.fx.fetch.assert_called_once()
        self.assertFalse(
            self.journal or self.api.mutations or self.api.assets or self.api.downloads
        )

    def test_recovery_capture_refusal_prevents_shutdown_and_publication(self):
        pin = self.isolate()
        self.capture_recovery.side_effect = Rejected("capture_refused")
        with self.assertRaisesRegex(Rejected, "^capture_refused$"):
            self.publish(pin)
        self.assert_capture(pin)
        self.stop.assert_not_called()
        self.verify_recovery.assert_not_called()
        self.assert_no_publication()

    def test_recovery_verification_refusal_prevents_publication(self):
        pin = self.isolate()
        self.verify_recovery.side_effect = Rejected("verify_refused")
        with self.assertRaisesRegex(Rejected, "^verify_refused$"):
            self.publish(pin)
        self.assert_verification(pin, count=1)
        self.assert_no_publication()

    def test_late_recovery_refusal_withholds_result_and_keeps_cleanup_receipt(self):
        pin = self.isolate()
        self.verify_recovery.side_effect = [None, Rejected("recheck_refused")]
        with self.assertRaisesRegex(Rejected, "^recheck_refused$"):
            self.publish(pin)
        self.assert_verification(pin, count=2)
        self.assertEqual(len(self.journal), 8)
        self.assertEqual(len(self.journal[-1]["storage"]["assets"]), 5)
        self.fx.propose.assert_called_once()
        self.fx.capture.assert_called_once()

    def test_foreign_isolation_cannot_trigger_fallback_or_publication(self):
        self.assert_foreign_isolation(GITHUB_RUN_ID="124")

    def test_different_attempt_of_same_run_cannot_use_m05(self):
        self.assert_foreign_isolation(GITHUB_RUN_ATTEMPT="2")

    def assert_foreign_isolation(self, **changes):
        with patch.dict(os.environ, **changes):
            pin = self.isolate()
        with self.assertRaisesRegex(Rejected, "isolation-attempt"):
            self.publish(pin)
        self.fx.propose.assert_called_once()
        self.fx.capture.assert_called_once()
        self.fx.fetch.assert_not_called()
        self.capture_recovery.assert_not_called()
        self.verify_recovery.assert_not_called()
        self.stop.assert_not_called()
        self.assertFalse(self.journal or self.api.mutations)

    def test_changed_intake_receipt_stops_before_proposal(self):
        pin, report = self.prepare_intake()
        path = self.state / intake.RECEIPT
        path.write_bytes(bounded_read(path) + b" ")
        with (
            patch.object(isolation.acceptance, "report", return_value=report) as probe,
            self.assertRaisesRegex(Rejected, "^digest-mismatch$"),
        ):
            isolation.start(self.root, intake_pin=pin)
        probe.assert_not_called()
        self.fx.propose.assert_not_called()
        self.fx.capture.assert_not_called()
        self.fx.fetch.assert_not_called()
        self.assertFalse((self.state / isolation.RECEIPT).exists())
        self.assertFalse(self.journal or self.api.mutations)

    def test_verified_intake_binds_original_candidate_through_publication(self):
        with patch.object(intake.consumer, "verify", wraps=intake.consumer.verify) as verify:
            pin = self.isolate()
        receipt = isolation._read(self.state, pin, self.run_owner)
        origin = intake.source.pinned(self.state / intake.RECEIPT, receipt["intake_pin"])
        pins = origin["pins"]
        expected = dict(
            start_pin=pins["start"],
            demo_pin=origin["demo"],
            gate_pin=pins["report"],
            revision=self.source["source_revision"],
        )
        wrong = digest(bounded_read(self.state / intake.source.CAPTURE) + b" ")
        self.assertEqual(
            verify.call_args_list,
            [
                call(self.state, capture_pin=pins["capture"], **expected),
                call(self.state, capture_pin=wrong, **expected),
            ],
        )
        self.assertEqual(receipt["owner"]["freeze"][intake.DEMO], origin["demo"])
        for gate in ("M04", "M20"):
            self.assertEqual(receipt["reports"][gate], origin["controller_reports"][gate])
        # Run the outer publisher's real admission check against the original
        # controller receipts, before the lower-level transfer touches the store.
        originals = original._isolation_pins(
            self.root, self.state, pin=pin, run_owner=self.run_owner, source=self.source
        )
        self.assertEqual(originals[isolation.RECEIPT], pin)
        original._recheck(self.state, originals)
        self.assertFalse(self.journal or self.api.mutations)
        public, storage = self.publish(pin)
        self.assert_published(pin)
        self.assertEqual(self.journal[-1]["storage"], storage)
        owner = self.run_owner | {"source_revision": self.source["source_revision"]}
        record = campaign.control.read(
            campaign.handoff.store.fetch_control(self.api, owner),
            trusted_public=public,
            key=packets.KEY,
            run_owner=self.run_owner,
            source=self.source,
        )
        self.assertEqual(record["owner"], receipt["owner"])
        inputs = intake.source.pinned(self.state / intake.REPORT, pins["report"])["input_digests"]
        for field in ("candidate_reference", "evaluation_reference"):
            self.assertEqual(record["owner"]["expected"][field], inputs[field])
        self.fx.propose.assert_called_once()
        self.fx.capture.assert_called_once()
        self.fx.fetch.assert_called_once()

    def test_both_roles_receive_original_candidate_without_another_proposal(self):
        pin = self.isolate()
        receipt = isolation._read(self.state, pin, self.run_owner)
        public, storage = self.publish(pin)
        self.assert_published(pin)
        self.assertEqual(self.journal[-1]["storage"], storage)
        self.assertEqual(self.journal[-1]["issuer"]["public"], public)
        self.assertEqual(len(storage["assets"]), 5)
        self.assertEqual(len(self.journal), 8)
        offline = campaign.receipt.offline_pin(self.state)
        mutations = self.api.mutations.copy()
        with self.assertRaisesRegex(Rejected, "ci_campaign_already_prepared"):
            self.publish(pin)
        self.fx.propose.assert_called_once()
        self.fx.capture.assert_called_once()
        self.fx.fetch.assert_called_once()
        self.assert_published(pin)

        # Neither receiver can fall back to files at the old producer paths.
        self.state.rename(self.root / "retired")
        os.environ["GITHUB_JOB"] = "shared"
        campaign.guard.authorize(
            self.root,
            source_api=self.metadata,
            job="shared",
            run_owner=self.run_owner,
            source=self.source,
        )
        self.api.downloads.clear()
        with campaign.handoff.open_consumer(
            self.root,
            job="shared",
            **self.transport,
            trust_key_path=self.trust,
            trusted_public=public,
        ) as (view, prepared, record, sealed):
            self.assertEqual(record["owner"], receipt["owner"])
            self.assertEqual(record["reports"], self.fx.sample.reports)
            self.assertEqual(record["origin"]["offline_pin"], offline)
            self.assertEqual(set(sealed), {"candidate-shared"})
            shared = sealed["candidate-shared"]
            self.assertEqual(shared["context"]["phase"], "M11-M12")
            self.assertEqual(prepared["manifest_sha256"], shared["manifest_sha256"])
            self.assertFalse(prepared["storage_imported"])
            workspace = prepared["workspace_id"]
        self.assertFalse(view.exists())
        self.assertEqual(
            [self.api.assets[i]["name"] for i, _ in self.api.downloads],
            ["producer-control.bin", "candidate-shared.bin"],
        )
        self.assertEqual(self.api.mutations, mutations)

        os.environ["GITHUB_JOB"] = "serving"
        actual = serving.admit(self.root, self.metadata, self.run_owner, self.source)
        self.api.downloads.clear()
        with campaign.handoff.open_consumer(
            self.root,
            job=actual["producer_job"],
            **self.transport,
            trust_key_path=self.trust,
            trusted_public=public,
        ) as (view, prepared, record, sealed):
            self.assertEqual(record["owner"], receipt["owner"])
            self.assertEqual(record["reports"], self.fx.sample.reports)
            self.assertEqual(record["origin"]["offline_pin"], offline)
            self.assertEqual(
                set(sealed), {"candidate-serving", "upstream-serving", "validation-serving"}
            )
            self.assertNotEqual(prepared["workspace_id"], workspace)
            self.assertEqual(sealed["candidate-serving"]["context"]["phase"], "M13")
            self.assertEqual(prepared["manifest_sha256"], shared["manifest_sha256"])
            self.assertEqual(
                prepared["manifest_sha256"], sealed["candidate-serving"]["manifest_sha256"]
            )
            self.assertFalse(prepared["storage_imported"])
            for gate, expected in self.fx.sample.reports.items():
                self.assertEqual(digest(bounded_read(view / f"evidence/{gate}.json")), expected)
            validation = sealed["validation-serving"]
            with producer.validation.materialize(
                self.root,
                view,
                validation["envelope"],
                **receipt["owner"],
                key=packets.KEY,
                phase="M13",
                expected_context=validation["context"],
                ciphertext_pin=validation["ciphertext_sha256"],
            ) as (path, _):
                self.assertEqual(bounded_read(path), self.fx.content)
        names = [self.api.assets[i]["name"] for i, _ in self.api.downloads]
        self.assertEqual(
            names,
            [
                "producer-control.bin",
                "candidate-serving.bin",
                "upstream-serving.bin",
                "validation-serving.bin",
            ],
        )
        self.assertFalse(view.exists())
        self.assertEqual(self.api.mutations, mutations)


if __name__ == "__main__":
    unittest.main()
