"""Offline producer checks with synthetic M21 records and statistical inputs."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import call, patch

from mlsecops import ci_transfer
from mlsecops.contracts import Rejected, canonical, digest, now, write_json
from scripts import ci_statistical_measure as job
from scripts import m18_intake_retention_qualification as fixtures


class StatisticalMeasure(unittest.TestCase):
    POLICY = {"environment": "local-cpu"}

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.enterContext(
            patch.object(
                os,
                "environ",
                dict(
                    GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
                    GITHUB_RUN_ID="41",
                    GITHUB_RUN_ATTEMPT="2",
                    GITHUB_JOB="producer",
                    GITHUB_SHA="a" * 40,
                ),
            )
        )
        self.enterContext(patch.object(job.producer, "hosted"))
        issue = self.enterContext(patch.object(job.producer, "freeze_original"))
        self.addCleanup(issue.assert_not_called)
        self.acceptance_report = job.acceptance.report
        self.m09_qualify = None
        self.live = self.enterContext(
            patch.object(job.acceptance, "report", autospec=True, side_effect=self.report)
        )
        self.enterContext(
            patch.object(
                job.adversarial,
                "case_inventory",
                side_effect=lambda root, gate: {gate + "-fixture"},
            )
        )
        self.padding = b""
        self.reports = {}
        self.build_intake()
        self.save = self.enterContext(patch.object(job.producer, "put", wraps=job.producer.put))

    def build_intake(self):
        put = job.producer.put
        trust = {"fixture": True}
        for name in ("storage-trust.json", "workspace.json", "storage.json"):
            put(self.state, name, trust)
        (self.root / "data.lock").write_bytes(b"fixture-lock")
        self.values = v = dict(
            source_fingerprint=digest(b"source"),
            source_revision=os.environ["GITHUB_SHA"],
            model=digest(b"model"),
            candidate_reference=digest(b"candidate"),
            dataset_reference=digest(b"dataset"),
            evaluation_reference=digest(b"evaluation"),
            worker_image="sha256:" + digest(b"image"),
            policy=digest(canonical(self.POLICY)),
            trust=digest(canonical(trust)),
            data_lock=digest(b"fixture-lock"),
        )
        self.splits = {
            key + ".json": dict(sha256=digest(key.encode()), rows=5, bytes=23)
            for key in ("train", "validation", "holdout")
        }
        meta = dict(
            source_revision=v["source_revision"],
            source_fingerprint=v["source_fingerprint"],
            model_digest=v["model"],
            input_digest=digest(b"training"),
            image_id=v["worker_image"],
            policy_digest=v["policy"],
            materials=self.splits,
        )
        demo = dict(
            candidate=dict(candidate_reference=v["candidate_reference"], metadata=meta),
            dataset=dict(dataset_reference=v["dataset_reference"]),
            evaluation_reference=v["evaluation_reference"],
            evaluation=dict(
                candidate_reference=v["candidate_reference"], holdout_access=dict(slot=1)
            ),
        )
        # Only build the controlled controller packets in the temporary workspace.
        fixture = fixtures.IntakeArchives()
        fixture.root, fixture.state = Path(__file__).resolve().parents[1], self.state
        fixture.values, fixture.demo = v, demo
        fixture.owner = dict(run_owner=job.producer.run_owner())
        fixture.fx = SimpleNamespace(
            freeze={
                job.intake.DEMO: put(self.state, job.intake.DEMO, demo),
                "trusted-keys.json": put(self.state, "trusted-keys.json", {"fixture": "test"}),
            }
        )
        fixture.build()
        self.receipt = dict(
            schema_version=1,
            source_revision=v["source_revision"],
            **fixture.owner,
            demo=fixture.fx.freeze[job.intake.DEMO],
            pins=fixture.pins,
            controller_reports={gate: digest(gate.encode()) for gate in ("M04", "M20")},
            release_ready=False,
        )
        self.pin = put(self.state, job.intake.RECEIPT, self.receipt)

    def report(self, gate, profile, root, *, state, raise_statistical_rejection=False):
        self.assertEqual((profile, root, state), ("local-cpu", self.root, self.state))
        v = self.values
        if gate == "M09" and self.m09_qualify is not None:
            # Exercise the real status mapping and exception boundary without a live gate.
            write_json(root / "policies/local-cpu.json", self.POLICY)
            with (
                patch.object(job.acceptance, "command", return_value=v["source_revision"]),
                patch.object(
                    job.acceptance, "source_fingerprint", return_value=v["source_fingerprint"]
                ),
                patch("mlsecops.robustness_gate.qualify", side_effect=self.m09_qualify),
            ):
                result = self.acceptance_report(
                    gate,
                    profile,
                    root,
                    state=state,
                    raise_statistical_rejection=raise_statistical_rejection,
                )
            self.reports[gate] = result
            return result
        name = {"M08": "poisoning", "M09": "robustness"}[gate]
        inputs = dict(
            data_lock=v["data_lock"],
            model_digest=v["model"],
            candidate_training_input=digest(b"training"),
            evaluation_reference=v["evaluation_reference"],
            candidate_reference=v["candidate_reference"],
            host_scripts=digest(b"host"),
            protocol=digest(b"protocol"),
        )
        if gate == "M08":
            inputs.update(
                source=v["source_fingerprint"],
                image=v["worker_image"],
                train=digest(b"train"),
                validation=digest(b"validation"),
                security_probes=digest(b"security"),
                trigger_probes=digest(b"trigger"),
            )
        else:
            train = {k: val for k, val in self.splits.items() if k != "holdout.json"}
            inputs.update(
                source_fingerprint=v["source_fingerprint"],
                image_id=v["worker_image"],
                training_materials=digest(canonical(train)),
                probes=digest(b"probes"),
                reference_model_digest=digest(b"control model"),
            )
        hashes = {
            key: digest((gate + key).encode())
            for key in (
                "campaign",
                "primary_materials",
                "contracts",
                "candidate_binding",
            )
        }
        native = {"campaign_id": digest(gate.encode())[:32]}
        native_path = state / f"evidence/{name}.json"
        write_json(native_path, native)
        if self.padding:
            with native_path.open("ab") as output:
                output.write(self.padding)
        hashes["campaign"] = digest(
            native_path.read_bytes() if gate == "M08" else canonical(native)
        )
        cases = [dict(id=gate + "-fixture", status="pass")]
        primary = dict(
            status="pass",
            source_revision=v["source_revision"],
            source_dirty=False,
            release_ready=False,
            cases=cases,
            checks=1,
            input_digests=inputs,
            artifact_hashes=hashes,
        )
        path = state / f"evidence/{name}-gate.json"
        write_json(path, primary)
        result = dict(
            schema_version=1,
            redaction_version=1,
            profile=profile,
            gate=gate,
            status="pass",
            exit_code=0,
            started_at=now(),
            finished_at=now(),
            source_revision=v["source_revision"],
            source_dirty=False,
            policy_digest=v["policy"],
            residual_risks=["Fixture only"],
            cases=cases,
            metrics=dict(checks=1),
            input_digests=inputs | dict(source_fingerprint=v["source_fingerprint"]),
            artifact_hashes=hashes | {name + "_gate": digest(path.read_bytes())},
        )
        self.reports[gate] = result
        return result

    def measure(self):
        return job.measure(self.root, intake_pin=self.pin)

    def reject(self, expected_calls):
        with self.assertRaises(Rejected):
            self.measure()
        self.assertEqual(self.live.call_count, expected_calls)
        self.save.assert_not_called()

    def test_wrong_intake_pin_or_attempt_cannot_start(self):
        original = self.pin
        self.pin = digest(b"wrong")
        self.reject(0)
        self.pin = original
        os.environ["GITHUB_RUN_ATTEMPT"] = "3"
        self.reject(0)

    def test_m21_substitution_or_candidate_drift_cannot_start(self):
        for path in (
            self.state / job.intake.source.CAPTURE,
            self.state / job.intake.DEMO,
            self.state / "trusted-keys.json",
            self.state / "storage-trust.json",
            self.root / "data.lock",
        ):
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                path.write_bytes(b"{}")
                self.reject(0)
                path.write_bytes(raw)

    def test_proposal_and_previous_outputs_prevent_both_calls(self):
        for name in (
            job.producer.CLAIM,
            "evidence/M08.json",
            "evidence/M09.json",
            "evidence/poisoning-gate.json",
            "evidence/robustness-gate.json",
            "evidence/poisoning.json",
            "evidence/robustness.json",
        ):
            with self.subTest(name=name):
                path = self.state / name
                path.write_bytes(b"previous")
                self.reject(0)
                self.assertEqual(path.read_bytes(), b"previous")
                path.unlink()

    def change(self, target, mutate):
        def changed(gate, *args, **kwargs):
            result = self.report(gate, *args, **kwargs)
            if gate == target:
                mutate(result)
            return result

        self.live.side_effect = changed

    def test_consistent_reports_for_the_matrix_evaluation_are_rejected(self):
        # Both the native and wrapped records agree, but M21 pinned another evaluation.
        self.values["evaluation_reference"] = digest(b"other evaluation")
        self.reject(1)

    def test_m09_cannot_overwrite_a_native_result_created_during_m08(self):
        self.change("M08", lambda r: (self.state / "evidence/robustness.json").write_bytes(b"{}"))
        self.reject(1)

    def test_m08_wrong_training_split_stops_before_m09(self):
        self.change("M08", lambda r: r["input_digests"].update(validation=digest(b"other")))
        self.reject(1)

    def test_m09_cannot_replace_candidate_with_control(self):
        self.change(
            "M09",
            lambda r: r["input_digests"].update(
                model_digest=r["input_digests"]["reference_model_digest"]
            ),
        )
        self.reject(2)

    def test_m09_wrong_split_manifest_blocks_both_reports(self):
        self.splits["validation.json"]["rows"] += 1
        self.reject(2)

    def test_inconclusive_m09_cannot_publish_even_m08(self):
        self.change("M09", lambda r: r.update(status="inconclusive", exit_code=2))
        self.reject(2)

    def test_local_gate_label_survives_rejection_without_archiving_partial_results(self):
        self.change("M09", lambda report: report.update(status="inconclusive", exit_code=2))
        with self.assertRaisesRegex(job.GateRejected, "^M09$") as caught:
            self.measure()
        self.assertIsInstance(caught.exception.__cause__, job.final.Missing)
        self.save.assert_not_called()

    def assert_pair_calls(self):
        self.assertEqual(
            self.live.call_args_list,
            [
                call(
                    gate, "local-cpu", self.root, state=self.state, raise_statistical_rejection=True
                )
                for gate in ("M08", "M09")
            ],
        )

    def reject_m09(self, qualify):
        self.m09_qualify = qualify
        with self.assertRaisesRegex(job.GateRejected, "^M09$") as caught:
            self.measure()
        self.assert_pair_calls()
        self.save.assert_not_called()
        for gate in ("M08", "M09"):
            self.assertFalse((self.state / f"evidence/{gate}.json").exists())
        return caught.exception.__cause__

    def test_m09_measured_failure_keeps_status_and_blocks_both_reports(self):
        def failed(root, state):
            evidence = dict(
                status="fail",
                source_dirty=False,
                cases=[dict(id="M09-fixture", status="fail")],
                checks=1,
                metrics={},
                limitations=["Fixture only"],
                artifact_hashes={},
                input_digests={},
            )
            write_json(state / "evidence/robustness-gate.json", evidence)
            return evidence

        cause = self.reject_m09(failed)
        self.assertIsInstance(cause, job.final.Invalid)
        self.assertEqual(str(cause), "gate-not-pass")
        report = self.reports["M09"]
        self.assertEqual((report["status"], report["exit_code"]), ("fail", 1))

    def test_m09_rejection_preserves_original_cause_without_a_result(self):
        original = Rejected("M09_fixture_rejected")
        self.assertIs(self.reject_m09(original), original)
        self.assertEqual(list(self.reports), ["M08"])

    def test_duplicate_cases_cannot_pass(self):
        self.change("M08", lambda r: r["cases"].extend(r["cases"]))
        self.reject(1)

    def test_authorization_cannot_pass(self):
        self.change("M08", lambda r: r.update(release_ready=True))
        self.reject(1)

    def test_changed_demo_blocks_the_second_call(self):
        self.change("M08", lambda r: (self.state / job.intake.DEMO).write_bytes(b"{}"))
        self.reject(1)

    def test_early_proposal_blocks_the_second_call(self):
        self.change("M08", lambda r: (self.state / job.producer.CLAIM).mkdir())
        self.reject(1)

    def test_receipt_changed_during_second_call(self):
        self.change("M09", lambda r: (self.state / job.intake.RECEIPT).write_bytes(b"{}"))
        self.reject(2)

    def test_m09_cannot_reuse_a_mismatched_native_report(self):
        self.change("M09", lambda r: (self.state / "evidence/robustness.json").write_bytes(b"{}"))
        self.reject(2)

    def test_m09_must_preserve_first_primary(self):
        self.change(
            "M09", lambda r: (self.state / "evidence/poisoning-gate.json").write_bytes(b"{}")
        )
        self.reject(2)

    def test_full_native_packets_use_the_archive_bound_on_every_read(self):
        self.padding = b" " * job.final.LIMIT
        self.assertEqual(set(self.measure()), {"M08", "M09"})
        for filename in ("poisoning.json", "robustness.json"):
            size = (self.state / "evidence" / filename).stat().st_size
            self.assertGreater(size, job.final.LIMIT)
            self.assertLessEqual(size, job.adversarial.BULK_LIMIT)

    def test_oversize_native_fails_on_first_read(self):
        with patch.object(job.adversarial, "BULK_LIMIT", 16):
            self.reject(1)

    def test_pair_recheck_rejects_even_whitespace_changes_to_accepted_native(self):
        self.padding = b" " * job.final.LIMIT
        previous = self.state / "evidence/poisoning.json"
        self.change("M09", lambda r: previous.write_bytes(previous.read_bytes() + b" "))
        self.reject(2)

    def test_interrupted_pair_cannot_be_repeated(self):
        self.live.side_effect = RuntimeError("interrupted")
        with self.assertRaises(RuntimeError):
            self.measure()
        self.reject(1)

    def test_success_returns_only_the_two_pins_of_the_saved_bytes(self):
        pins = self.measure()
        self.assertEqual(list(pins), ["M08", "M09"])
        self.assert_pair_calls()
        self.assertEqual(self.save.call_count, 2)
        for gate, pin in pins.items():
            path = self.state / f"evidence/{gate}.json"
            self.assertEqual(path.read_bytes(), canonical(self.reports[gate]) + b"\n")
            self.assertEqual(digest(path.read_bytes()), pin)
        with self.assertRaises(Rejected):
            self.measure()
        self.assertEqual(self.live.call_count, 2)
        self.assertEqual(self.save.call_count, 2)
