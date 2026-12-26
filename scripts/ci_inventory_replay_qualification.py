"""Offline M19 producer and archived replay. All infrastructure is synthetic."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from mlsecops import acceptance, ci_transfer, storage_bootstrap
from mlsecops import final_evidence as final
from mlsecops import inventory_gate as gate
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, read_json
from scripts import ci_inventory_replay as job
from scripts import frozen_candidate_transfer as transfer
from scripts import inventory_fleet_evidence_qualification as fleet
from scripts import m18_criteria, m18_delivery_plan
from scripts import m18_inventory_retention as retention

ROOT = Path(__file__).resolve().parents[1]
RUN = dict(repository=ci_transfer.REPOSITORY, run_id=1, run_attempt=1, producer_job="producer")


def environment(source):
    return dict(
        GITHUB_SHA=source["source_revision"],
        GITHUB_REPOSITORY=RUN["repository"],
        GITHUB_JOB=RUN["producer_job"],
        GITHUB_RUN_ID="1",
        GITHUB_RUN_ATTEMPT="1",
    )


def authority(state, freeze, values):
    source = {k: values[k] for k in transfer.delivery.SOURCE}
    index = dict(schema_version=1, **source, freeze=freeze, policy_reference=digest(b"policy"))
    return dict(
        run_owner=RUN.copy(),
        freeze=freeze,
        freeze_pin=job.producer.put(state, transfer.RECEIPT, index),
        expected={k: values[k] for k in transfer.IDENTITY},
    )


class Refusals(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.values = {k: digest(k.encode()) for k in transfer.IDENTITY}
        self.values.update(source_revision="a" * 40, image_id="sha256:" + digest(b"image"))
        self.enterContext(patch.dict(os.environ, environment(self.values)))
        self.enterContext(patch.object(job.producer, "hosted"))
        self.enterContext(patch.object(final, "clean"))
        self.keys = {"trust": "synthetic-public-key"}
        self.enterContext(patch.object(final, "frozen", return_value=(self.values, self.keys, {})))
        self.report = self.enterContext(patch.object(acceptance, "report"))
        self.passed = dict(
            gate="M19",
            scope=job.inventory_fleet.SCOPE,
            status="pass",
            exit_code=0,
            release_ready=False,
            source_dirty=False,
        )
        self.keep = self.enterContext(patch.object(retention, "capture"))
        self.replay = self.enterContext(patch.object(retention, "replay"))
        freeze = {
            name: self.write(name, self.keys if name == "trusted-keys.json" else {"file": name})
            for name in transfer.delivery.FILES
        }
        self.owner = authority(self.state, freeze, self.values)
        self.marker = dict(workspace_id="b" * 32, container_id="fixture")
        workspace = dict(product="trusted-mlsecops", schema_version=1, workspace_id="b" * 32)
        self.measured = dict(
            primary=self.write(
                gate.PACKET, dict(schema_version=2, storage_sha256=digest(canonical(self.marker)))
            ),
            fleet_inputs=self.write(retention.FILE, {"fixture": True}),
            workspace=self.write("workspace.json", workspace),
            sql=self.write("storage.json", self.marker),
        )
        self.pins = dict(self.measured, report=digest(b"absent"))
        self.plan = dict(
            schema_version=1,
            **{k: self.values[k] for k in ("source_revision", "source_fingerprint")},
        )
        self.expected = digest(canonical(self.plan))

    def write(self, name, data):
        return job.producer.put(self.state, name, data)

    def capture(self, **changes):
        return job.capture(self.root, owner=self.owner, measured=self.measured | changes)

    def verify(self, **changes):
        args = dict(owner=self.owner, pins=self.pins, plan=self.plan, expected=self.expected)
        return job.verify(self.root, **(args | changes))

    def test_each_measured_digest_and_exact_shape_required_before_gate(self):
        for field in self.measured:
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.capture(**{field: digest(b"other")})
        with self.assertRaises(Rejected):
            self.capture(report=digest(b"foreign"))
        del self.measured["sql"]
        with self.assertRaises(Rejected):
            self.capture()
        self.report.assert_not_called()

    def test_foreign_workspace_or_existing_outputs_stop_before_gate(self):
        sql = self.write("storage.json", self.marker | {"workspace_id": "d" * 32})
        with self.assertRaises(Rejected):
            self.capture(sql=sql)
        self.write("storage.json", self.marker)
        for name in (job.REPORT, retention.STORE):
            pin = self.write(name, {"existing": True})
            with self.assertRaises(Rejected):
                self.capture()
            path = self.state / name
            self.assertEqual(digest(bounded_read(path)), pin)
            path.unlink()
        self.report.assert_not_called()

    def test_attempt_source_freeze_and_candidate_are_independent_inputs(self):
        for target, changes in (
            (self.owner["run_owner"], dict(run_attempt=2)),
            (self.owner["expected"], dict(source_revision="f" * 40)),
            (self.owner["expected"], dict(candidate_reference="0" * 64)),
            (self.owner["freeze"], {"storage-demo.json": "0" * 64}),
            (self.owner, dict(freeze_pin="1" * 64)),
        ):
            with self.subTest(field=next(iter(changes))), patch.dict(target, changes):
                with self.assertRaises(Rejected):
                    self.capture()
                with self.assertRaises(Rejected):
                    self.verify()
        self.report.assert_not_called()
        self.replay.assert_not_called()

    def test_independent_reads_overlap_and_both_are_required_per_call(self):
        together = Barrier(2, timeout=5)

        def checkout(*args):
            together.wait()
            raise Rejected("checkout-changed")

        def frozen(*args):
            together.wait()
            return self.values, self.keys, {}

        with (
            patch.object(final, "clean", side_effect=checkout) as check,
            patch.object(final, "frozen", side_effect=frozen) as read,
        ):
            for action in (self.capture, self.verify):
                with self.assertRaisesRegex(Rejected, "checkout-changed"):
                    action()
            self.assertEqual((check.call_count, read.call_count), (2, 2))
        self.report.assert_not_called()
        self.replay.assert_not_called()

    def test_missing_freeze_does_not_allow_capture_or_archive_replay(self):
        with patch.object(final, "frozen", side_effect=final.Missing("material-missing")):
            for action in (self.capture, self.verify):
                with self.assertRaisesRegex(final.Missing, "material-missing"):
                    action()
        self.report.assert_not_called()
        self.replay.assert_not_called()

    def test_only_pinned_inputs_reach_gate_and_interruption_restores_environment(self):
        freeze = self.owner["freeze"]
        expected = dict(
            M19_PRIMARY_SHA256=self.measured["primary"],
            M19_FLEET_INPUTS_SHA256=self.measured["fleet_inputs"],
            M19_DEMO_SHA256=freeze["storage-demo.json"],
            M19_PROPOSAL_SHA256=freeze[retention.PROPOSAL],
            M19_KEYS_SHA256=digest(canonical(self.keys)),
            M19_TRUST_SHA256=freeze["storage-trust.json"],
            M19_WORKSPACE_ID=self.marker["workspace_id"],
        )

        def interrupt(gate_id, profile, root, state):
            self.assertEqual(
                (gate_id, profile, root, state), ("M19", "local-cpu", self.root, self.state)
            )
            self.assertEqual({k: os.environ[k] for k in expected}, expected)
            self.assertNotEqual(os.environ["M19_KEYS_SHA256"], freeze["trusted-keys.json"])
            raise KeyboardInterrupt

        self.report.side_effect = interrupt
        os.environ.pop("M19_DEMO_SHA256", None)
        os.environ.update(M19_PRIMARY_SHA256="previous", M19_KEYS_SHA256="")
        before = {k: os.environ.get(k) for k in expected}
        with self.assertRaises(KeyboardInterrupt):
            self.capture()
        self.assertEqual({k: os.environ.get(k) for k in expected}, before)
        self.keep.assert_not_called()

    def test_failed_gate_and_authorization_are_never_retained(self):
        for change in (
            dict(scope="partial"),
            dict(status="inconclusive", exit_code=2),
            dict(status="fail", exit_code=1),
            dict(release_ready=True),
            dict(source_dirty=True),
        ):
            self.report.return_value = self.passed | change
            with (
                self.subTest(field=next(iter(change))),
                self.assertRaisesRegex(Rejected, "inventory-result"),
            ):
                self.capture()
        self.assertFalse((self.state / job.REPORT).exists())
        self.keep.assert_not_called()

    def test_crossed_reference_or_substituted_retention_pin_is_rejected(self):
        freeze = self.owner["freeze"]
        refs = dict(
            primary=self.measured["primary"],
            fleet_inputs=self.measured["fleet_inputs"],
            proposal_packet=freeze[retention.PROPOSAL],
            demo=freeze["storage-demo.json"],
            public_keys=digest(canonical(self.keys)),
            source_trust=freeze["storage-trust.json"],
        )
        self.report.return_value = self.passed
        with patch.object(final, "check_gate", return_value=refs):
            for key in refs:
                with self.subTest(key=key), patch.dict(refs, {key: digest(b"other")}):
                    with self.assertRaisesRegex(Rejected, "inventory-references"):
                        self.capture()
            self.keep.assert_not_called()
            self.assertFalse((self.state / job.REPORT).exists())
            self.keep.return_value = {"M19": digest(b"other")}
            with self.assertRaisesRegex(Rejected, "inventory-capture-pin"):
                self.capture()
            self.keep.assert_called_once()

    def test_bad_plan_or_bad_pins_do_not_open_archive(self):
        with self.assertRaises(Rejected):
            self.verify(expected="0" * 64)
        other = self.plan | dict(source_revision="0" * 40)
        with self.assertRaises(Rejected):
            self.verify(plan=other, expected=digest(canonical(other)))
        with self.assertRaises(Rejected):
            self.verify(pins=self.measured)
        with self.assertRaises(Rejected):
            self.verify(pins=self.pins | {"sql": "missing"})
        self.replay.assert_not_called()

    def test_reader_cannot_replace_report_or_hide_missing_archive_object(self):
        self.replay.return_value = {"M19": "e" * 64}
        with self.assertRaisesRegex(Rejected, "inventory-replay-pin"):
            self.verify()
        self.replay.return_value = {"M19": self.pins["report"]}
        with self.assertRaises(final.Missing):
            self.verify()


class SignedEvidence(unittest.TestCase):
    def test_real_frozen_owner_is_historical_and_cannot_be_swapped(self):
        from scripts import frozen_candidate_transfer_qualification as fixtures

        fixtures.TransferTests.setUpClass()
        self.addCleanup(fixtures.TransferTests.doClassCleanups)
        fx = fixtures.TransferTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        fx.owner["run_owner"] = RUN.copy()
        with (
            patch.dict(os.environ, environment(fx.owner["expected"])),
            patch.object(transfer, "window", side_effect=AssertionError("live window")),
        ):
            values, keys = job._original(fx.root, fx.state, fx.owner)
            self.assertEqual(keys, fx.fx.keys)
            self.assertEqual(values["dataset"], fx.fx.values["dataset"])
            path = fx.state / retention.PROPOSAL
            path.write_bytes(bounded_read(path) + b" ")
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                job._original(fx.root, fx.state, fx.owner)

    def test_full_gate_and_archive_with_four_controlled_deployments(self):
        self.with_four_deployments(
            lambda root, *, owner, measured, plan: job.capture(root, owner=owner, measured=measured)
        )

    def with_four_deployments(self, capture):
        # Freeze case and artifact names before the synthetic producer runs.
        inventory = m18_delivery_plan.inventory(ROOT)

        class Fixture(fleet.FourDeployments):
            pass

        self.addCleanup(Fixture.doClassCleanups)
        Fixture.setUpClass()
        fx = Fixture()
        self.addCleanup(fx.doCleanups)
        self.assertFalse(fx.root.samefile(ROOT))
        self.assertEqual(fx.state.resolve(), fx.root.resolve() / ".runtime")

        def qualify(_report, marker, freeze):
            root, state = fx.root.resolve(), fx.state.resolve()
            # This fleet fixture has a signed proposal but no M18 capsule. Supply the
            # independent frozen identities from its source, never from the gate report.
            proposal = fx.files[retention.PROPOSAL]
            bindings = fx.packet["sources"]["current"]["projection"]["bindings"]
            values = dict(
                **proposal["source"],
                candidate_reference=bindings["candidate_reference"],
                evaluation_reference=bindings["evaluation_reference"],
                proposal_reference=proposal["proposal_reference"],
                qualified_model=proposal["model_sha256"],
                model_sha256=proposal["model_sha256"],
                qualified_subject=proposal["subject_sha256"],
                subject_sha256=proposal["subject_sha256"],
                dataset=read_json(state / "storage-demo.json")["dataset"]["dataset_id"],
                policy=digest(canonical(read_json(root / "policies/local-cpu.json"))),
            )
            owner = authority(state, freeze, values)
            measured = dict(
                primary=digest(bounded_read(state / gate.PACKET)),
                fleet_inputs=digest(bounded_read(state / retention.FILE)),
                workspace=job.producer.put(
                    state,
                    "workspace.json",
                    dict(
                        product="trusted-mlsecops",
                        schema_version=1,
                        workspace_id=marker["workspace_id"],
                    ),
                ),
                sql=job.producer.put(state, "storage.json", marker),
            )
            plan = dict(schema_version=1, **inventory, **fx.owner["source"], rejections={})
            with (
                patch.dict(os.environ, environment(values) | {"M19_PRIMARY_SHA256": "old"}),
                patch.object(job.producer, "hosted"),
                patch.object(final, "clean"),
                patch.object(
                    final, "frozen", return_value=(values, fx.files["trusted-keys.json"], {})
                ),
                patch.object(retention, "materials", return_value={"fixture": "e" * 64}),
            ):
                with (
                    patch.object(
                        storage_bootstrap, "inspect", return_value={"State": {"Running": True}}
                    ),
                    self.assertRaises(Rejected),
                ):
                    job.capture(root, owner=owner, measured=measured)
                self.assertFalse((state / job.REPORT).exists())
                with patch.object(acceptance, "report", wraps=acceptance.report) as observed:
                    pins = capture(root, owner=owner, measured=measured, plan=plan)
                observed.assert_called_once_with("M19", "local-cpu", root, state=state.resolve())
                self.assertEqual(os.environ["M19_PRIMARY_SHA256"], "old")
                self.assertEqual(set(pins), set(retention.FIELDS))
                self.assertEqual(
                    pins, measured | {"report": digest(bounded_read(state / job.REPORT))}
                )
                self.check_archive(root, owner, pins, plan)

        with patch.object(fx, "check_archived_delivery", side_effect=qualify) as checked:
            fx.test_normal_post_cleanup_gate_accepts_only_the_pinned_full_capture()
        checked.assert_called_once()

    def check_archive(self, root, owner, pins, plan):
        state = root / ".runtime"
        archive = state / retention.STORE
        report = decode(final.blob(archive, pins["report"]))
        self.assertIs(report["release_ready"], False)
        self.assertEqual(len(report["artifact_hashes"]), 24)
        # Remove only this disposable fixture's original observations after retention.
        for name in (job.REPORT, *job.MEASURED.values()):
            (state / name).unlink()

        def verify(criteria):
            return job.verify(
                root, owner=owner, pins=pins, plan=criteria, expected=digest(canonical(criteria))
            )

        with (
            patch.object(acceptance, "report", side_effect=AssertionError("second gate")),
            patch.object(storage_bootstrap, "inspect", side_effect=AssertionError("inspection")),
            patch.object(storage_bootstrap, "validate", side_effect=AssertionError("storage")),
        ):
            self.assertEqual(verify(plan), {"M19": 14})
            for group in ("cases", "artifacts"):
                with self.subTest(group=group), self.assertRaises(m18_criteria.Mismatch):
                    verify(plan | {group: plan[group] | {"M19": digest(b"changed")}})
            ref = report["artifact_hashes"]["previous_fleet_journal"]
            (archive / "evidence/M18-objects" / ref).unlink()
            with self.assertRaises(final.Missing):
                verify(plan)
