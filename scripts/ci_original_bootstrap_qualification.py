"""Original producer orchestration with synthetic keys and controlled runtime boundaries."""

import io
import os
import runpy
import sys
import unittest
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, call, patch

from mlsecops import signing, storage_pki
from mlsecops.contracts import Rejected, atomic_write, canonical, digest, read_json, write_json
from scripts import ci_campaign_publish as publisher
from scripts import ci_decision_campaign as decisions
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_original_bootstrap as adapter
from scripts import ci_original_repeat as original_repeat
from scripts import ci_repeat_campaign as repeat
from scripts import ci_security_campaign as security
from scripts import ci_security_clusters as clusters
from scripts import ci_statistical_campaign as statistical
from scripts import ci_tracking_cleanup as tracking
from scripts import tracking_spike
from scripts.ci_campaign_guard_qualification import SourceRun


class BootstrapFixture(unittest.TestCase):
    controller_output = os.devnull

    def setUp(self):
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("offline only")))
        self.socket = self.enterContext(patch("socket.socket"))
        self.bind = self.socket.return_value.__enter__.return_value.bind
        self.bind.side_effect = lambda address: self.event("tracking-bind")
        self.build = self.replace(tracking_spike, "build", self.tracking_step("tracking-build"))
        self.track = self.replace(tracking, "start", self.tracking_step("tracking-start"))
        self.untrack = self.replace(tracking, "cleanup", self.tracking_step("tracking-clean"))
        self.verify = self.replace(tracking, "verify_stopped", self.tracking_step("tracking-off"))
        self.m06 = self.enterContext(patch.object(repeat, "measure"))
        self.repeat = self.enterContext(
            patch.object(original_repeat, "measure", wraps=original_repeat.measure)
        )
        self.retain = self.enterContext(patch.object(repeat, "capture"))
        self.m10 = self.enterContext(patch.object(decisions.promotion, "capture"))
        self.real_capture = decisions.capture
        self.capture = self.enterContext(patch.object(decisions, "capture"))
        self.tmp = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.tmp / "repo"
        self.root.mkdir()
        policy = Path(__file__).resolve().parents[1] / "policies/local-cpu.json"
        write_json(self.root / "policies/local-cpu.json", read_json(policy))
        self.state = self.root / ".runtime"
        self.state.mkdir()  # ci_campaign_image.receive already removed its owned transfer directory.
        self.trust = self.tmp / "issuer.pem"
        self.original_public = signing.create_key(self.trust)
        self.run = SourceRun(self)
        self.env = self.run.env
        self.env.update(
            GITHUB_WORKSPACE=str(self.root),
            RUNNER_TEMP=str(self.tmp),
            PATH="fixture",
            GITHUB_OUTPUT="public-file",
            PRIVATE_TEST_SECRET="canary",
            M07_FRESH_WORKSPACE_ID="stale",
            R1_SCOPED_TRAINING="0",
            M21_START_SHA256="stale",
        )
        self.enterContext(patch.object(os, "environ", self.env))
        # SourceRun models only environ on guard.os. The real isolation context also uses devnull.
        self.enterContext(patch.object(adapter.guard.os, "devnull", os.devnull, create=True))
        self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.receipt = self.run.source | dict(
            schema_version=1,
            archive_sha256="d" * 64,
            tar_sha256="e" * 64,
            archive_bytes=150,
            tar_bytes=500,
        )
        adapter.native.owner_record(self.root, self.env, create=True)
        self.events = []
        self.refs = dict(
            candidate_reference="1" * 64, evaluation_reference="2" * 64, dataset_reference="3" * 64
        )
        self.marker = None
        self.inventory = dict(
            docker_cpus=4, docker_memory_bytes=15 * 1024**3, disk_free_bytes=12 * 1024**3
        )
        self.enterContext(patch.object(adapter.bootstrap, "collect", return_value=self.inventory))
        self.install = self.replace(adapter.install_ci_tools, "main", lambda: self.event("tools"))
        self.start = self.replace(adapter.cluster_owner, "start", self.cluster_start)
        self.cluster_cleanup = self.replace(
            adapter.cluster_owner, "cleanup", lambda state: self.event("cluster-clean")
        )
        self.statistical = self.enterContext(patch.object(statistical, "start"))
        self.security = self.replace(security, "start", self.security_start)
        self.real_generation_cleanup = clusters.cleanup
        self.generations = self.replace(clusters, "cleanup", lambda root: self.event("generations"))
        self.sql = self.replace(adapter.sql, "bootstrap", self.sql_start)
        self.replace(adapter.sql, "validate", lambda state: read_json(state / "storage.json"))
        self.stop = self.replace(
            adapter.recovery, "stop_owned", lambda state: self.event("sql-stop")
        )
        self.offline = self.replace(
            adapter.receipt, "offline_pin", lambda state: self.event("sql-offline")
        )
        self.connection = MagicMock()
        self.connection.__enter__.return_value.execute.return_value.fetchone.return_value = (
            "ml_publisher",
        )
        self.connect = self.replace(adapter.storage, "connect", lambda path: self.connection)
        self.begin = self.replace(adapter.controller_intake, "begin", self.intake_start)
        self.cli = self.replace(adapter.subprocess, "run", self.gate)
        self.replace(
            adapter.producer, "prepare", lambda *a, **kw: self.fail("bootstrap must not freeze")
        )

    def replace(self, module, name, operation):
        return self.enterContext(patch.object(module, name, side_effect=operation))

    def tracking_step(self, name):
        def passed(*args):
            self.event(name)
            return dict(status="pass", release_ready=False)

        return passed

    def event(self, name):
        self.assertNotIn("PRIVATE_TEST_SECRET", os.environ)
        self.assertNotIn("CANDIDATE_PUBLIC_TOKEN", os.environ)
        self.assertNotIn("CANDIDATE_DECISION_PIN", os.environ)
        self.assertNotIn("M06_ORIGINAL_REPORT", os.environ)
        target = self.controller_output if name in ("M21-start", "M07") else os.devnull
        self.assertEqual(os.environ["GITHUB_OUTPUT"], target)
        self.events.append(name)

    def cluster_start(self, root, state):
        self.event("cluster-start")
        self.assertEqual((root, state), (self.root, self.state))
        self.assertEqual(os.environ["PATH"].split(os.pathsep)[0], str(state / "bin"))
        self.assertEqual(read_json(state / "trusted-keys.json")["trust"], self.original_public)
        write_json(state / "cluster.json", dict(workspace_id=storage_pki.workspace_id(state)))
        (state / adapter.cluster_owner.WITNESS).mkdir()

    def security_start(self, root, *, isolation_pin, overlap):
        self.fail("unexpected M23")

    def sql_start(self, state):
        self.event("sql-start")
        self.marker = dict(workspace_id=storage_pki.workspace_id(state), container_id="7" * 64)
        write_json(state / "storage.json", self.marker)
        return dict(status="ready", container_id=self.marker["container_id"])

    def intake_start(self, root, state):
        self.event("M21-start")
        self.assertEqual((root, state), (self.root, self.state))
        path = state / adapter.controller_intake.START
        write_json(path, dict(owner={"workspace": self.marker["workspace_id"]}))
        return digest(path.read_bytes())

    def gate(self, args, *, cwd, env, check):
        name = args[args.index("--gate") + 1]
        self.event(name)
        self.assertEqual(cwd, self.root)
        self.assertTrue(check)
        output = self.state / "evidence" / (name + ".json")
        self.assertEqual(
            args,
            [
                sys.executable,
                "-B",
                "-W",
                "error",
                "-m",
                "mlsecops.acceptance",
                "--gate",
                name,
                "--state",
                str(self.state),
                "--output",
                str(output),
            ],
        )
        self.assertFalse(
            set(env) & {"PRIVATE_TEST_SECRET", "CANDIDATE_PUBLIC_TOKEN", "CANDIDATE_TRUST_FILE"}
        )
        self.assertEqual(
            env["GITHUB_OUTPUT"], self.controller_output if name == "M07" else os.devnull
        )
        inputs = dict(source_fingerprint=self.run.source["source_fingerprint"])
        report = dict(
            gate=name,
            profile="local-cpu",
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=self.run.source["source_revision"],
            input_digests=inputs,
        )
        if name == "M07":
            start = digest((self.state / adapter.controller_intake.START).read_bytes())
            self.assertEqual(env["M21_START_SHA256"], start)
            self.assertEqual(env["R1_SCOPED_TRAINING"], "1")
            self.assertEqual(env["M07_FRESH_WORKSPACE_ID"], self.marker["workspace_id"])
            self.assertEqual(
                read_json(self.state / "evidence/ci-producer-inputs.json"),
                dict(start=start, workspace=self.marker["workspace_id"]),
            )
            inputs.update(self.refs, worker_image=self.run.source["image_id"])
            write_json(self.state / "evidence/M03.json", report | {"gate": "M03"})
            write_json(
                self.state / "storage-demo.json",
                dict(
                    dataset={"dataset_reference": self.refs["dataset_reference"]},
                    candidate={"candidate_reference": self.refs["candidate_reference"]},
                    evaluation_reference=self.refs["evaluation_reference"],
                ),
            )
            write_json(
                self.state / adapter.controller_intake.CAPTURE, dict(start=start, subject=self.refs)
            )
        else:
            self.assertFalse(
                set(env) & {"M21_START_SHA256", "R1_SCOPED_TRAINING", "M07_FRESH_WORKSPACE_ID"}
            )
            if name == "M01":
                inputs["worker_image"] = self.run.source["image_id"]
        write_json(output, report)

    def prepare(self, **options):
        return adapter.prepare(
            self.root,
            source_api=self.run.api,
            trust_key_path=self.trust,
            image_receipt=self.receipt,
            **options,
        )

    def assert_diagnostic(self, stage, exception_class, *, cluster=False, sql=False):
        self.assertEqual(
            read_json(self.state / "evidence/original-bootstrap-error.private.json"),
            dict(
                code="original_bootstrap_failed",
                stage=stage,
                exception_class=exception_class,
                cluster_cleanup_unconfirmed=cluster,
                sql_cleanup_unconfirmed=sql,
            ),
        )


class OriginalBootstrapTests(BootstrapFixture):
    def test_same_live_state_is_ready_for_publish_after_one_native_m07(self):
        prepared = self.prepare()
        self.assertEqual(
            prepared, dict(state=self.state, run_owner=self.run.owner, source=self.run.source)
        )
        self.assertEqual(
            self.events,
            [
                "tools",
                "cluster-start",
                "sql-start",
                "M01",
                "M02",
                "M21-start",
                "M07",
                "cluster-clean",
            ],
        )
        self.assertEqual(self.run.requests, [("GET", p) for p in self.run.rows] * 2)
        self.connect.assert_called_once_with(self.state / "storage-clients/publisher")
        self.assertEqual(self.env["PATH"].split(os.pathsep)[0], str(self.state / "bin"))
        self.sql.assert_called_once_with(self.state)
        self.assertEqual(read_json(self.state / "storage.json"), self.marker)
        self.assertFalse((self.state / adapter.producer.CLAIM).exists())
        self.repeat.assert_not_called()
        self.build.assert_not_called()
        self.socket.assert_not_called()
        self.capture.assert_not_called()
        self.statistical.assert_not_called()
        self.security.assert_not_called()
        self.generations.assert_not_called()
        with self.assertRaises((Rejected, OSError)):
            self.prepare()
        self.sql.assert_called_once()
        self.stop.assert_not_called()

    def test_wrong_job_receipt_or_public_run_precedes_state_initialization(self):
        with patch.dict(self.env, GITHUB_JOB="shared"), self.assertRaises(Rejected):
            self.prepare()
        with patch.dict(self.receipt, image_id="sha256:" + "f" * 64), self.assertRaises(Rejected):
            self.prepare()
        with (
            patch.dict(self.run.rows[self.run.run_path], status="completed"),
            self.assertRaises(Rejected),
        ):
            self.prepare()
        self.assertEqual(list(self.state.iterdir()), [])

    def test_foreign_state_and_nonexternal_trust_never_start_resources(self):
        with (
            patch.object(self, "trust", self.root / "original.pem"),
            self.assertRaises((Rejected, OSError)),
        ):
            self.prepare()
        (self.state / "foreign").write_bytes(b"existing")
        with self.assertRaises(Rejected):
            self.prepare()
        self.start.assert_not_called()
        self.cluster_cleanup.assert_not_called()

    def test_capacity_does_not_fall_back_to_smaller_profile(self):
        self.inventory["docker_memory_bytes"] -= 1
        with self.assertRaises(Rejected):
            self.prepare()
        self.install.assert_not_called()
        self.start.assert_not_called()

    def test_ambiguous_cluster_start_attempts_owned_cleanup_only(self):
        original = RuntimeError("private start failure")
        self.start.side_effect = original
        with self.assertRaises(RuntimeError) as caught:
            self.prepare()
        self.assertIs(caught.exception, original)
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.stop.assert_not_called()

    def test_partial_sql_without_receipt_never_stops_an_unidentified_container(self):
        original = RuntimeError("partial")
        self.sql.side_effect = original
        with self.assertRaises(RuntimeError) as caught:
            self.prepare()
        self.assertIs(caught.exception, original)
        self.assertTrue(caught.exception.__notes__)
        self.stop.assert_not_called()
        self.cluster_cleanup.assert_called_once_with(self.state)

    def test_cleanup_errors_do_not_replace_gate_error_or_skip_other_cleanup(self):
        original = CalledProcessError(2, ["fixture"])
        self.cli.side_effect = original
        self.cluster_cleanup.side_effect = RuntimeError("private diagnostics")
        with self.assertRaises(CalledProcessError) as caught:
            self.prepare()
        self.assertIs(caught.exception, original)
        self.assertTrue(caught.exception.__notes__)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.assert_diagnostic("M01", "CalledProcessError", cluster=True)

    def test_lost_cluster_cleanup_ack_is_private_and_never_retried_automatically(self):
        class SensitiveExceptionName(Exception):
            pass

        original = SensitiveExceptionName("sensitive error text")
        self.cluster_cleanup.side_effect = original
        with self.assertRaises(SensitiveExceptionName) as caught:
            self.prepare()
        self.assertIs(caught.exception, original)
        self.assertIn("producer_cluster_cleanup_unconfirmed", caught.exception.__notes__)
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.assertTrue((self.state / adapter.cluster_owner.WITNESS).is_dir())
        self.assert_diagnostic("cluster_cleanup", "OtherError", cluster=True)
        self.offline.assert_called_once_with(self.state)

    def test_private_diagnostic_failure_keeps_primary_error(self):
        original = RuntimeError("primary")
        self.start.side_effect = original
        with (
            patch.object(adapter, "write_json", side_effect=OSError("disk")),
            self.assertRaises(RuntimeError) as caught,
        ):
            self.prepare()
        self.assertIs(caught.exception, original)
        self.assertIn("producer_private_diagnostic_unavailable", caught.exception.__notes__)

    def test_success_exit_cannot_certify_a_failed_or_unrelated_gate(self):
        def damaged(args, **kwargs):
            self.gate(args, **kwargs)
            path = Path(args[-1])
            data = read_json(path)
            write_json(path, data | dict(status="inconclusive"))

        self.cli.side_effect = damaged
        with self.assertRaises(Rejected):
            self.prepare()
        self.begin.assert_not_called()
        self.assertEqual(self.events.count("M01"), 1)
        self.offline.assert_called_once()

    def test_changed_sql_owner_never_authorizes_a_stop(self):
        def changed(*args, **kwargs):
            self.gate(*args, **kwargs)
            write_json(self.state / "storage.json", self.marker | dict(container_id="0" * 64))
            raise Rejected("gate refused")

        self.cli.side_effect = changed
        with self.assertRaisesRegex(Rejected, "gate refused") as caught:
            self.prepare()
        self.assertTrue(caught.exception.__notes__)
        self.stop.assert_not_called()
        self.cluster_cleanup.assert_called_once()

    def test_gate_that_evaluated_another_subject_never_hands_off_the_database(self):
        def substituted(args, **kwargs):
            self.gate(args, **kwargs)
            if args[args.index("--gate") + 1] == "M07":
                path = self.state / adapter.controller_intake.CAPTURE
                packet = read_json(path)
                packet["subject"]["evaluation_reference"] = "0" * 64
                write_json(path, packet)

        self.cli.side_effect = substituted
        with self.assertRaises(Rejected):
            self.prepare()
        self.offline.assert_called_once_with(self.state)
        self.assertEqual(self.events.count("M07"), 1)

    def test_publish_original_accepts_the_prepared_binding_and_reaches_freeze_once(self):
        bindings = self.prepare()
        at_freeze = RuntimeError("stop at ordinary producer boundary")
        with (
            adapter.guard.isolated_environment(),
            patch.object(adapter.producer, "prepare", side_effect=at_freeze) as freeze,
            self.assertRaises(RuntimeError) as caught,
        ):
            publisher.publish_original(
                self.root,
                **bindings,
                source_api=self.run.api,
                api=object(),
                key=b"x" * 32,
                checkpoint=lambda record: None,
            )
        self.assertIs(caught.exception, at_freeze)
        freeze.assert_called_once_with(self.root, self.state, key=b"x" * 32)
        self.assertEqual(self.events.count("M07"), 1)
        self.stop.assert_not_called()

    def test_partial_sql_with_durable_marker_is_stopped_and_verified(self):
        original = RuntimeError("lost acknowledgement")

        def interrupted(state):
            self.sql_start(state)
            raise original

        self.sql.side_effect = interrupted
        with self.assertRaises(RuntimeError) as caught:
            self.prepare()
        self.assertIs(caught.exception, original)
        self.assertEqual(read_json(self.state / "storage.json"), self.marker)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)

    def test_post_gate_publisher_connection_failure_stops_sql_after_cluster_cleanup(self):
        self.connection.__enter__.return_value.execute.return_value.fetchone.return_value = (
            "ml_scorer",
        )
        with self.assertRaises(Rejected):
            self.prepare()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)

    def test_module_entrypoint_masks_native_fd_output_and_primary_error(self):
        def noisy(*args):
            os.write(1, b"private information")
            os.write(2, b"private diagnostic")
            raise RuntimeError("private cause")

        self.start.side_effect = noisy
        output, errors = io.StringIO(), io.StringIO()
        supplied = dict(
            CANDIDATE_PUBLIC_TOKEN="fixture-public",
            CANDIDATE_TRUST_FILE=str(self.trust),
            SOURCE_IMAGE_RECEIPT=canonical(self.receipt).decode(),
        )
        with (self.tmp / "wire").open("w+b") as wire:
            with ExitStack() as scope:
                for fd in (1, 2):
                    saved = os.dup(fd)
                    scope.callback(os.close, saved)
                    scope.callback(os.dup2, saved, fd)
                    os.dup2(wire.fileno(), fd)
                scope.enter_context(patch.dict(self.env, supplied))
                scope.enter_context(patch.object(sys, "argv", ["ci_original_bootstrap", "prepare"]))
                scope.enter_context(
                    patch("scripts.ci_campaign_source.Client", return_value=self.run.api)
                )
                scope.enter_context(redirect_stdout(output))
                scope.enter_context(redirect_stderr(errors))
                with self.assertRaises(SystemExit) as stopped:
                    runpy.run_path(adapter.__file__, run_name="__main__")
            wire.seek(0)
            self.assertEqual(wire.read(), b"")
        self.assertEqual(stopped.exception.code, 1)
        self.assertEqual(
            (output.getvalue(), errors.getvalue()), ("original_bootstrap=refused\n", "")
        )
        self.cluster_cleanup.assert_called_once_with(self.state)

    def test_cli_takes_explicit_token_and_original_receipt_and_only_prints_status(self):
        supplied = dict(
            CANDIDATE_PUBLIC_TOKEN="fixture-public",
            CANDIDATE_TRUST_FILE=str(self.trust),
            SOURCE_IMAGE_RECEIPT=canonical(self.receipt).decode(),
        )
        output = io.StringIO()
        with (
            patch.dict(self.env, supplied),
            patch.object(adapter, "PublicClient", return_value=self.run.api) as client,
            redirect_stdout(output),
        ):
            self.assertEqual(adapter.main(["prepare"]), 0)
            client.assert_called_once_with("fixture-public")
        self.assertEqual(output.getvalue(), "original_bootstrap=pass\n")
        self.statistical.assert_not_called()
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(adapter.main(["build"]), 1)
        self.assertEqual(output.getvalue(), "original_bootstrap=refused\n")


class IsolatedBootstrapTests(BootstrapFixture):
    def setUp(self):
        super().setUp()
        self.outputs = self.state / "evidence/producer-outputs.private"
        self.controller_output = str(self.outputs)
        self.env.update(
            M05_ORIGINAL_RECEIPT="c" * 64,
            M21_ORIGINAL_RECEIPT="d" * 64,
            R1_ISOLATION_PROPOSAL_SHA256="e" * 64,
            ISOLATION_PIN="f" * 64,
            SECURITY_PIN="a" * 64,
            STATISTICAL_PIN="9" * 64,
            M23_ORIGINAL_RECEIPT="b" * 64,
            CANDIDATE_DECISION_PIN="8" * 64,
            M06_ORIGINAL_REPORT="7" * 64,
        )
        self.before = self.env.copy()
        self.evaluate = self.enterContext(patch.object(intake, "evaluate", wraps=intake.evaluate))
        self.m06.side_effect = self.m06_report
        self.capture.side_effect = self.capture_decisions
        self.retain.side_effect = self.retain_m06
        self.m10.side_effect = self.m10_report
        self.statistical.side_effect = self.statistical_start
        self.isolate = self.enterContext(patch.object(isolation, "start", wraps=isolation.start))
        self.resume = self.enterContext(patch.object(isolation, "resume", wraps=isolation.resume))
        # Exercise the campaign readers and receipt writers. Substitute the hosted
        # observations, proposal, native probes and the separate archive boundary.
        self.enterContext(patch.object(adapter.producer, "hosted"))
        self.enterContext(patch.object(adapter.producer, "source", return_value=self.run.source))
        self.enterContext(
            patch.object(
                intake.consumer,
                "verify",
                side_effect=[None, Rejected("M21_pin_mismatch:M21-controller-capture.json")],
            )
        )
        self.measure = self.replace(intake.acceptance, "report", self.probe)
        self.issue = self.replace(adapter.producer, "freeze_original", self.freeze)
        self.fresh = self.enterContext(
            patch.object(isolation.bridge, "_fresh", return_value=(self.run.source, 1))
        )
        self.replace(
            isolation.controller_delivery,
            "reconcile",
            lambda state, **kw: {
                gate: self.pin(f"evidence/{gate}.json")
                for gate in ("M03", "M04", "M05", "M07", "M20")
            },
        )
        self.replace(isolation.lab, "capture", lambda *args, **kw: kw["pins"])

    def m06_report(self, root, *, intake_pin):
        self.event("M06")
        self.assertEqual((root, intake_pin), (self.root, self.pin(intake.RECEIPT)))
        self.statistical.assert_not_called()
        self.issue.assert_not_called()
        adapter.producer.require_unproposed(self.state)
        return adapter.producer.put(self.state, repeat.REPORT, dict(gate="M06", status="pass"))

    def capture_decisions(self, root, *, isolation_pin, repeat_pin):
        self.assertEqual(self.events[-2:], ["generations", "cluster-clean"])
        self.assertEqual(self.run.requests, [("GET", p) for p in self.run.rows] * 2)
        self.connection.__exit__.assert_called_once_with(None, None, None)
        self.resume.assert_called_once_with(
            self.root,
            self.state,
            pin=isolation_pin,
            run_owner=self.run.owner,
            source=self.run.source,
        )
        self.assertEqual(isolation_pin, self.pin(isolation.RECEIPT))
        self.assertEqual(repeat_pin, self.pin(repeat.REPORT))
        self.event("decisions")
        self.stop.assert_not_called()
        return self.real_capture(root, isolation_pin=isolation_pin, repeat_pin=repeat_pin)

    def retain_m06(self, root, *, pin, owner):
        self.event("M06-retain")
        self.assertEqual((root, pin), (self.root, self.pin(repeat.REPORT)))
        self.assertEqual(owner["run_owner"], self.run.owner)
        return pin

    def m10_report(self, root, *, owner):
        self.event("M10")
        self.assertEqual(root, self.root)
        self.retain.assert_called_once_with(root, pin=self.pin(repeat.REPORT), owner=owner)
        self.stop.assert_not_called()
        return adapter.producer.put(
            self.state, decisions.promotion.REPORT, dict(gate="M10", status="pass")
        )

    def statistical_start(self, root, *, intake_pin):
        self.event("M08_M09")
        self.bind.assert_called_once_with(("127.0.0.1", 15445))
        self.socket.return_value.__exit__.assert_called_once()
        self.assertNotIn("STATISTICAL_PIN", os.environ)
        self.assertEqual((root, intake_pin), (self.root, self.pin(intake.RECEIPT)))
        self.isolate.assert_not_called()
        self.issue.assert_not_called()
        self.security.assert_not_called()
        adapter.producer.require_unproposed(self.state)
        return digest(b"statistical")

    def security_start(self, root, *, isolation_pin, overlap):
        self.event("M23")
        self.assertEqual(root, self.root)
        self.assertEqual(isolation_pin, self.pin(isolation.RECEIPT))
        self.assertIs(overlap, True)
        self.cluster_cleanup.assert_not_called()
        self.generations.assert_not_called()
        self.stop.assert_not_called()
        self.assertNotIn("SECURITY_PIN", os.environ)
        self.assertNotIn("M23_ORIGINAL_RECEIPT", os.environ)
        return digest(b"security")

    def pin(self, relative):
        return digest((self.state / relative).read_bytes())

    def intake_start(self, root, state):
        self.assertEqual(self.outputs.read_bytes(), b"")
        start = super().intake_start(root, state)
        self.assertEqual(
            adapter.controller_intake.output("start", state / intake.source.START), start
        )
        return start

    def gate(self, args, **kwargs):
        super().gate(args, **kwargs)
        if self.events[-1] != "M07":
            return
        self.assertEqual(
            self.outputs.read_text(encoding="utf-8").splitlines(),
            ["start=" + self.pin(intake.source.START)],
        )
        demo = read_json(self.state / intake.DEMO)
        meta = dict(
            **self.run.source, policy_digest=digest(b"policy"), model_digest=digest(b"model")
        )
        demo["candidate"]["metadata"] = meta
        write_json(self.state / intake.DEMO, demo)
        path = self.state / intake.source.CAPTURE
        capture = read_json(path)
        authority = digest(b"authority")
        capture["subject"]["authority_report"] = authority
        write_json(path, capture | dict(artifacts=dict(authority=authority), release_ready=False))
        intake.source.output("capture", path)
        for gate, field in intake.AUTHORITY_FIELDS.items():
            report = read_json(self.state / "evidence/M07.json")
            inputs = report["input_digests"]
            inputs.update(model_digest=meta["model_digest"])
            if gate == "M20":
                inputs.update(
                    image_id=inputs.pop("worker_image"), policy_digest=meta["policy_digest"]
                )
            report.update(
                gate=gate, policy_digest=meta["policy_digest"], artifact_hashes={field: authority}
            )
            write_json(self.state / f"evidence/{gate}.json", report)
        self.originals = {
            name: self.pin(name)
            for name in (
                intake.DEMO,
                intake.INPUTS,
                intake.OUTPUTS,
                intake.source.START,
                intake.source.CAPTURE,
                *(f"evidence/{gate}.json" for gate in ("M01", "M02", "M03", "M04", "M07", "M20")),
            )
        }

    def freeze(self, root, state, source, owner, progress):
        self.event("proposal")
        self.assertEqual(
            (root, state, source, owner), (self.root, self.state, self.run.source, self.run.owner)
        )
        adapter.producer.require_unproposed(state)
        (state / adapter.producer.CLAIM).mkdir()
        return dict(
            expected=source,
            run_owner=owner,
            freeze_pin=digest(b"freeze"),
            freeze={
                intake.DEMO: self.pin(intake.DEMO),
                "trusted-keys.json": self.pin("trusted-keys.json"),
                isolation.PROPOSAL: digest(b"proposal"),
            },
        )

    def probe(self, gate, profile, root, *, state):
        self.event(gate)
        self.assertEqual((profile, root, state), ("local-cpu", self.root, self.state))
        self.assertNotIn("M05_ORIGINAL_RECEIPT", os.environ)
        self.assertNotIn("M21_ORIGINAL_RECEIPT", os.environ)
        self.assertNotIn("ISOLATION_PIN", os.environ)
        report = dict(
            gate=gate,
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=self.run.source["source_revision"],
        )
        if gate == "M21":
            self.assertEqual(os.environ["M21_START_SHA256"], self.pin(intake.source.START))
            self.assertEqual(os.environ["M21_CAPTURE_SHA256"], self.pin(intake.source.CAPTURE))
        else:
            self.assertEqual(gate, "M05")
            self.assertEqual(os.environ[isolation.ENV], digest(b"proposal"))
            report["input_digests"] = dict(proposal_packet=os.environ[isolation.ENV])
        return report

    def test_ambiguous_flag_cannot_issue_a_proposal(self):
        for flag in ("false", 1, None):
            with self.subTest(flag=flag), self.assertRaises(Rejected):
                self.prepare(with_isolation=flag)
        self.start.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])

    def test_existing_output_is_never_reused_or_truncated(self):
        def stale(*args, **kwargs):
            self.gate(*args, **kwargs)
            if self.events[-1] == "M02":
                self.outputs.write_bytes(b"foreign")

        self.cli.side_effect = stale
        with self.assertRaises((Rejected, FileExistsError)):
            self.prepare(with_isolation=True)
        self.assertEqual(self.outputs.read_bytes(), b"foreign")
        self.begin.assert_not_called()
        self.evaluate.assert_not_called()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.assertEqual(self.env, self.before)

    def test_interrupted_begin_restores_output_before_cleanup(self):
        def interrupt(root, state):
            self.event("M21-start")
            self.assertEqual(self.outputs.read_bytes(), b"")
            raise KeyboardInterrupt

        self.begin.side_effect = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.prepare(with_isolation=True)
        self.assertEqual(self.events[-3:], ["cluster-clean", "sql-stop", "sql-offline"])
        self.assertEqual(self.env, self.before)
        self.evaluate.assert_not_called()

    def invoke(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        supplied = dict(
            CANDIDATE_PUBLIC_TOKEN="fixture-public",
            CANDIDATE_TRUST_FILE=str(self.trust),
            SOURCE_IMAGE_RECEIPT=canonical(self.receipt).decode(),
        )
        with (
            patch.dict(self.env, supplied),
            patch.object(adapter, "PublicClient", return_value=self.run.api),
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            status = adapter.main(["prepare-isolated", *args])
        self.assertEqual(errors.getvalue(), "")
        return status, output.getvalue()

    def test_cli_rejects_extra_arguments_before_prepare(self):
        with patch.object(adapter, "prepare") as prepare:
            self.assertEqual(self.invoke("extra"), (1, "original_bootstrap=refused\n"))
            prepare.assert_not_called()

    def test_cli_never_prints_partial_bindings_for_missing_bad_or_reused_pins(self):
        pins = dict(
            isolation_pin="a" * 64,
            security_pin="b" * 64,
            statistical_pin="c" * 64,
            decision_pin="d" * 64,
        )
        invalid = (None, b"a" * 64, "A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n")
        refused = (1, "original_bootstrap=refused\n")
        with patch.object(adapter, "prepare") as prepare:
            for field in pins:
                others = {key: value for key, value in pins.items() if key != field}
                with self.subTest(missing=field):
                    prepare.return_value = others
                    self.assertEqual(self.invoke(), refused)
                for pin in (*invalid, *others.values()):
                    with self.subTest(field=field, pin=pin):
                        prepare.return_value = pins | {field: pin}
                        self.assertEqual(self.invoke(), refused)
                        self.assertIs(prepare.call_args.kwargs["with_isolation"], True)

    def test_m07_failure_restores_output_before_owned_cleanup(self):
        def abort(*args, **kwargs):
            self.gate(*args, **kwargs)
            if self.events[-1] == "M07":
                raise CalledProcessError(2, ["fixture"])

        self.cli.side_effect = abort
        with self.assertRaises(CalledProcessError):
            self.prepare(with_isolation=True)
        self.assertEqual(self.events[-3:], ["cluster-clean", "sql-stop", "sql-offline"])
        self.assertEqual(self.env, self.before)
        self.evaluate.assert_not_called()
        self.assert_diagnostic("M07", "CalledProcessError")

    def test_replaced_output_is_rejected_even_with_identical_pins(self):
        def swap(*args, **kwargs):
            self.gate(*args, **kwargs)
            if self.events[-1] == "M07":
                atomic_write(self.outputs, self.outputs.read_bytes())

        self.cli.side_effect = swap
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.evaluate.assert_not_called()
        self.assertEqual(self.events[-3:], ["cluster-clean", "sql-stop", "sql-offline"])
        self.assertEqual(self.env, self.before)

    def test_duplicate_capture_blocks_intake_without_rebuilding_originals(self):
        def duplicate(*args, **kwargs):
            self.gate(*args, **kwargs)
            if self.events[-1] == "M07":
                intake.source.output("capture", self.state / intake.source.CAPTURE)

        self.cli.side_effect = duplicate
        with self.assertRaisesRegex(Rejected, "intake-outputs"):
            self.prepare(with_isolation=True)
        self.isolate.assert_not_called()
        self.measure.assert_not_called()
        self.offline.assert_called_once_with(self.state)

    def test_bad_intake_pin_cannot_reach_proposal(self):
        self.evaluate.side_effect = ["A" * 64]
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.repeat.assert_not_called()
        self.build.assert_not_called()
        self.statistical.assert_not_called()
        self.isolate.assert_not_called()
        self.offline.assert_called_once_with(self.state)

    def assert_repeat_abort(self, error, *, cluster=False, sql=False):
        self.repeat.assert_called_once_with(self.root, intake_pin=self.pin(intake.RECEIPT))
        self.statistical.assert_not_called()
        self.isolate.assert_not_called()
        self.issue.assert_not_called()
        self.security.assert_not_called()
        self.resume.assert_not_called()
        self.capture.assert_not_called()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.assertEqual(self.env, self.before)
        self.assert_diagnostic("M06", error, cluster=cluster, sql=sql)

    def test_failed_tracking_build_cannot_advance_or_stop_an_unowned_service(self):
        self.build.side_effect = [dict(status="inconclusive", release_ready=False)]
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.track.assert_not_called()
        self.untrack.assert_not_called()
        self.assert_repeat_abort("Rejected")

    def test_interrupted_tracking_start_preserves_primary_across_every_cleanup(self):
        primary = KeyboardInterrupt("private tracking start")
        self.track.side_effect = primary
        self.untrack.side_effect = SystemExit("private tracking stop")
        self.verify.side_effect = Rejected("private tracking state")
        self.cluster_cleanup.side_effect = RuntimeError("private cluster")
        self.offline.side_effect = OSError("private storage")
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, primary)
        self.m06.assert_not_called()
        folder = self.state / "tracking-service"
        self.untrack.assert_called_once_with(folder)
        self.verify.assert_called_once_with(folder)
        self.assertEqual(
            primary.__notes__,
            [
                "tracking_cleanup_unconfirmed",
                "tracking_shutdown_unconfirmed",
                "producer_cluster_cleanup_unconfirmed",
                "producer_sql_cleanup_unconfirmed",
            ],
        )
        self.assert_repeat_abort("KeyboardInterrupt", cluster=True, sql=True)

    def test_m06_refusal_stops_tracking_before_other_cleanup_and_emits_no_pin(self):
        self.m06.side_effect = Rejected("private measurement")
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.assertEqual(
            self.events[-6:],
            [
                "tracking-clean",
                "tracking-off",
                "tracking-bind",
                "cluster-clean",
                "sql-stop",
                "sql-offline",
            ],
        )
        self.assert_repeat_abort("Rejected")

    def test_bootstrap_output_close_cannot_mask_m06_or_its_cleanup_failure(self):
        private = adapter.private_process

        @contextmanager
        def broken_output():
            with private():
                yield
            raise OSError("private close failure")

        primary = SystemExit("private M06")
        self.m06.side_effect = primary
        self.untrack.side_effect = KeyboardInterrupt()
        with (
            patch.object(adapter, "private_process", broken_output),
            self.assertRaises(SystemExit) as caught,
        ):
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, primary)
        self.assertEqual(
            primary.__notes__,
            ["tracking_cleanup_unconfirmed", "producer_private_output_unconfirmed"],
        )
        self.assert_repeat_abort("SystemExit")

    def test_malformed_m06_pin_never_reaches_statistics(self):
        self.repeat.side_effect = ["a" * 64 + "\n"]
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.assert_repeat_abort("Rejected")

    def test_busy_tracking_port_refuses_before_statistics_even_with_a_saved_report(self):
        self.bind.side_effect = OSError("busy")
        with self.assertRaises(OSError):
            self.prepare(with_isolation=True)
        self.assertTrue((self.state / repeat.REPORT).is_file())
        self.verify.assert_called_once_with(self.state / "tracking-service")
        self.assert_repeat_abort("OSError")

    def assert_statistical_abort(self, exception_class):
        self.statistical.assert_called_once_with(self.root, intake_pin=self.pin(intake.RECEIPT))
        self.isolate.assert_not_called()
        self.issue.assert_not_called()
        self.security.assert_not_called()
        self.generations.assert_not_called()
        self.connect.assert_not_called()
        self.resume.assert_not_called()
        self.capture.assert_not_called()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.assertEqual(self.events[-3:], ["cluster-clean", "sql-stop", "sql-offline"])
        self.assertFalse((self.state / adapter.producer.CLAIM).exists())
        self.assertEqual(self.env, self.before)
        self.assert_diagnostic("M08_M09", exception_class)

    def test_statistical_refusal_blocks_proposal_and_preserves_primary(self):
        original = Rejected("private measurement failure")
        self.statistical.side_effect = original
        with self.assertRaises(Rejected) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, original)
        self.assert_statistical_abort("Rejected")

    def test_bad_statistical_pin_never_issues_or_prints_a_proposal(self):
        self.statistical.side_effect = ["a" * 64 + "\n"]
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.assert_statistical_abort("Rejected")

    def test_m05_reusing_statistical_pin_blocks_m23(self):
        self.isolate.side_effect = [digest(b"statistical")]
        self.security.side_effect = AssertionError("duplicate M05 pin reached M23")
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.security.assert_not_called()
        self.generations.assert_not_called()
        self.resume.assert_not_called()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.assert_diagnostic("M05", "Rejected")

    def test_bad_isolation_pin_stops_sql_and_never_reaches_resume(self):
        self.isolate.side_effect = ["a" * 64 + "\n"]
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.security.assert_not_called()
        self.generations.assert_not_called()
        self.resume.assert_not_called()
        self.offline.assert_called_once_with(self.state)

    def test_failed_m05_never_reissues_or_emits_a_pin(self):
        def inconclusive(gate, *args, **kwargs):
            result = self.probe(gate, *args, **kwargs)
            if gate == "M05":
                result.update(status="inconclusive", exit_code=2)
            return result

        self.measure.side_effect = inconclusive
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.issue.assert_called_once()
        self.resume.assert_not_called()
        self.assertEqual(self.events[-3:], ["cluster-clean", "sql-stop", "sql-offline"])
        self.assertTrue((self.state / adapter.producer.CLAIM).is_dir())
        self.assert_diagnostic("M05", "Rejected")
        self.security.assert_not_called()
        self.generations.assert_not_called()

    def assert_m23_abort(self):
        self.security.assert_called_once_with(
            self.root, isolation_pin=self.pin(isolation.RECEIPT), overlap=True
        )
        self.generations.assert_called_once_with(self.root)
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.resume.assert_not_called()
        self.capture.assert_not_called()
        self.connect.assert_not_called()
        self.assertEqual(self.env, self.before)

    def test_bad_m23_pin_aborts_before_sql_handoff(self):
        self.security.side_effect = ["a" * 64 + "\n"]
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.assert_m23_abort()
        self.assertEqual(
            self.events[-4:], ["generations", "cluster-clean", "sql-stop", "sql-offline"]
        )
        self.assert_diagnostic("M23", "Rejected")

    def test_m23_cannot_return_m05_pin_or_emit_partial_success(self):
        self.security.side_effect = lambda root, **kw: kw["isolation_pin"]
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.assert_m23_abort()
        self.assert_diagnostic("M23", "Rejected")

    def test_m23_reusing_statistical_pin_aborts_before_handoff(self):
        self.security.side_effect = [digest(b"statistical")]
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.assert_m23_abort()
        self.assert_diagnostic("M23", "Rejected")

    def test_m23_interrupt_preserves_primary_and_cleans_generations_first(self):
        original = KeyboardInterrupt("private M23")
        self.security.side_effect = original
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, original)
        self.assert_m23_abort()
        self.assertEqual(
            self.events[-4:], ["generations", "cluster-clean", "sql-stop", "sql-offline"]
        )
        self.assert_diagnostic("M23", "KeyboardInterrupt")

    def test_m23_error_survives_unconfirmed_generation_and_sql_cleanup(self):
        original = RuntimeError("private M23 failure")
        self.security.side_effect = original
        self.generations.side_effect = SystemExit("private cleanup failure")
        self.offline.side_effect = OSError("private SQL failure")
        with self.assertRaises(RuntimeError) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, original)
        self.assert_m23_abort()
        self.assertEqual(
            original.__notes__,
            ["producer_cluster_cleanup_unconfirmed", "producer_sql_cleanup_unconfirmed"],
        )
        self.assert_diagnostic("M23", "RuntimeError", cluster=True, sql=True)

    def test_missing_generation_witness_blocks_handoff_without_deleting_by_name(self):
        def incomplete(root, **kwargs):
            pin = self.security_start(root, **kwargs)
            (self.state / (clusters.STORES[1] + ".started")).mkdir()
            return pin

        self.security.side_effect = incomplete
        self.generations.side_effect = self.real_generation_cleanup
        with (
            patch.object(clusters.producer.driver, "hosted"),
            patch.object(clusters, "_read") as witness,
            self.assertRaisesRegex(Rejected, "security-cluster-missing-witness") as caught,
        ):
            self.prepare(with_isolation=True)
        witness.assert_called_once_with(self.state, 0)
        witness.return_value.cleanup.assert_not_called()
        self.assert_m23_abort()
        self.assertEqual(caught.exception.__notes__, ["producer_cluster_cleanup_unconfirmed"])
        self.assert_diagnostic("security_cluster_cleanup", "Rejected", cluster=True)

    def test_generation_cleanup_lost_ack_is_fatal_even_if_original_is_absent(self):
        original = SystemExit("lost generation ack")
        self.generations.side_effect = original
        with self.assertRaises(SystemExit) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, original)
        self.assert_m23_abort()
        self.assertEqual(original.__notes__, ["producer_cluster_cleanup_unconfirmed"])
        self.assert_diagnostic("security_cluster_cleanup", "SystemExit", cluster=True)

    def test_m23_abort_and_original_cleanup_failure_cannot_hide_each_other(self):
        original = Rejected("private M23")
        self.security.side_effect = original
        self.cluster_cleanup.side_effect = KeyboardInterrupt()
        with self.assertRaises(Rejected) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, original)
        self.assert_m23_abort()
        self.assertEqual(original.__notes__, ["producer_cluster_cleanup_unconfirmed"])
        self.assert_diagnostic("M23", "Rejected", cluster=True)

    def test_lost_cleanup_ack_never_resumes_or_deletes_twice(self):
        self.cluster_cleanup.side_effect = RuntimeError("lost ack")
        with self.assertRaisesRegex(RuntimeError, "lost ack"):
            self.prepare(with_isolation=True)
        self.issue.assert_called_once()
        self.generations.assert_called_once_with(self.root)
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.resume.assert_not_called()
        self.capture.assert_not_called()
        self.offline.assert_called_once_with(self.state)
        self.assert_diagnostic("cluster_cleanup", "RuntimeError", cluster=True)

    def test_isolation_does_not_bypass_publisher_identity(self):
        self.connection.__enter__.return_value.execute.return_value.fetchone.return_value = (
            "other",
        )
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.resume.assert_not_called()
        self.capture.assert_not_called()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)

    def test_expired_on_resume_never_refreshes_the_proposal_or_prints_the_pin(self):
        self.fresh.side_effect = [(self.run.source, 1), Rejected("expired")]
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.issue.assert_called_once()
        self.resume.assert_called_once()
        self.capture.assert_not_called()
        self.assertEqual(self.events[-3:], ["cluster-clean", "sql-stop", "sql-offline"])
        self.assert_diagnostic("isolation_resume", "Rejected")
        self.generations.assert_called_once_with(self.root)
        self.cluster_cleanup.assert_called_once_with(self.state)

    def test_changed_sql_after_cleanup_cannot_be_resumed_or_stopped(self):
        def replace_marker(state):
            write_json(state / "storage.json", self.marker | dict(container_id="0" * 64))

        self.cluster_cleanup.side_effect = replace_marker
        with self.assertRaises(Rejected):
            self.prepare(with_isolation=True)
        self.resume.assert_not_called()
        self.stop.assert_not_called()
        self.offline.assert_not_called()
        self.assert_diagnostic("sql_readback", "Rejected", sql=True)

    def test_resume_detects_changed_upstream_after_cluster_cleanup(self):
        def change(state):
            self.resume.assert_not_called()
            write_json(state / "evidence/M07.json", dict(gate="M07"))

        self.cluster_cleanup.side_effect = change
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            self.prepare(with_isolation=True)
        self.resume.assert_called_once()
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.issue.assert_called_once()
        self.assertEqual(self.events[-2:], ["sql-stop", "sql-offline"])
        self.assert_diagnostic("isolation_resume", "Rejected")

    def assert_decision_abort(self, error):
        self.capture.assert_called_once_with(
            self.root, isolation_pin=self.pin(isolation.RECEIPT), repeat_pin=self.pin(repeat.REPORT)
        )
        self.issue.assert_called_once()
        self.generations.assert_called_once_with(self.root)
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)
        self.assertEqual(self.events[-2:], ["sql-stop", "sql-offline"])
        self.assertEqual(self.env, self.before)
        self.assert_diagnostic("M06_M10", error)

    def test_lost_repeat_archive_cannot_skip_to_m10(self):
        self.retain.side_effect = Rejected("private retention failure")
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.m10.assert_not_called()
        self.assertFalse((self.state / decisions.RECEIPT).exists())
        self.assert_decision_abort("Rejected")

    def test_interrupted_m10_never_retries_the_capture_or_the_proposal(self):
        primary = SystemExit("private M10 failure")
        self.m10.side_effect = primary
        with self.assertRaises(SystemExit) as caught:
            self.prepare(with_isolation=True)
        self.assertIs(caught.exception, primary)
        self.assertFalse((self.state / decisions.RECEIPT).exists())
        self.assert_decision_abort("SystemExit")

    def test_lost_decision_receipt_cannot_produce_a_successful_handoff(self):
        def lost(*args, **kwargs):
            pin = self.capture_decisions(*args, **kwargs)
            (self.state / decisions.RECEIPT).unlink()
            return pin

        self.capture.side_effect = lost
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.assert_decision_abort("Rejected")

    def test_decision_cannot_reuse_isolation_pin(self):
        self.capture.side_effect = lambda root, **kw: kw["isolation_pin"]
        with self.assertRaisesRegex(Rejected, "original_bootstrap_refused"):
            self.prepare(with_isolation=True)
        self.assert_decision_abort("Rejected")

    def test_decision_cannot_reuse_security_pin(self):
        self.capture.side_effect = [digest(b"security")]
        with self.assertRaisesRegex(Rejected, "original_bootstrap_refused"):
            self.prepare(with_isolation=True)
        self.assert_decision_abort("Rejected")

    def test_decision_cannot_reuse_statistical_pin(self):
        self.capture.side_effect = [digest(b"statistical")]
        with self.assertRaisesRegex(Rejected, "original_bootstrap_refused"):
            self.prepare(with_isolation=True)
        self.assert_decision_abort("Rejected")

    def test_invalid_decision_pin_never_leaks_partial_bindings(self):
        self.capture.side_effect = ["a" * 64 + "\n"]
        self.assertEqual(self.invoke(), (1, "original_bootstrap=refused\n"))
        self.assert_decision_abort("Rejected")

    def test_sole_proposal_uses_original_reports_and_resumes_on_live_source(self):
        result = self.prepare(with_isolation=True)
        self.assertEqual(
            self.events,
            [
                "tools",
                "cluster-start",
                "sql-start",
                "M01",
                "M02",
                "M21-start",
                "M07",
                "M21",
                "tracking-build",
                "tracking-start",
                "M06",
                "tracking-clean",
                "tracking-off",
                "tracking-bind",
                "M08_M09",
                "proposal",
                "M05",
                "M23",
                "generations",
                "cluster-clean",
                "decisions",
                "M06-retain",
                "M10",
            ],
        )
        pin = self.pin(isolation.RECEIPT)
        self.assertEqual(
            result,
            dict(
                state=self.state,
                source=self.run.source,
                run_owner=self.run.owner,
                isolation_pin=pin,
                security_pin=digest(b"security"),
                statistical_pin=digest(b"statistical"),
                decision_pin=self.pin(decisions.RECEIPT),
            ),
        )
        self.security.assert_called_once_with(self.root, isolation_pin=pin, overlap=True)
        self.generations.assert_called_once_with(self.root)
        self.cluster_cleanup.assert_called_once_with(self.state)
        self.offline.assert_not_called()
        self.evaluate.assert_called_once_with(self.root)
        self.repeat.assert_called_once_with(self.root, intake_pin=self.pin(intake.RECEIPT))
        self.statistical.assert_called_once_with(self.root, intake_pin=self.pin(intake.RECEIPT))
        self.isolate.assert_called_once_with(self.root, intake_pin=self.pin(intake.RECEIPT))
        self.issue.assert_called_once()
        self.capture.assert_called_once_with(
            self.root, isolation_pin=pin, repeat_pin=self.pin(repeat.REPORT)
        )
        # Bootstrap checks the live owner before capture, which independently rechecks it.
        resumed = call(
            self.root, self.state, pin=pin, run_owner=self.run.owner, source=self.run.source
        )
        self.assertEqual(self.resume.call_args_list, [resumed, resumed])
        self.assertEqual(
            read_json(self.state / decisions.RECEIPT)["pins"],
            dict(M06=self.pin(repeat.REPORT), M10=self.pin(decisions.promotion.REPORT)),
        )
        self.assertEqual(self.originals, {name: self.pin(name) for name in self.originals})
        self.assertEqual(
            self.env, self.before | {"PATH": str(self.state / "bin") + os.pathsep + "fixture"}
        )
        self.assertEqual(self.run.requests, [("GET", p) for p in self.run.rows] * 2)
        self.connect.assert_called_once_with(self.state / "storage-clients/publisher")
        self.stop.assert_not_called()

    def test_private_adapter_only_receives_status_and_four_original_pins(self):
        def noisy_decisions(*args, **kwargs):
            print("private M06 stdout")
            print("private M10 stderr", file=sys.stderr)
            return self.capture_decisions(*args, **kwargs)

        self.capture.side_effect = noisy_decisions

        def noisy_statistical(*args, **kwargs):
            print("private M08 stdout")
            print("private M09 stderr", file=sys.stderr)
            return self.statistical_start(*args, **kwargs)

        self.statistical.side_effect = noisy_statistical

        def noisy(*args, **kwargs):
            print("private M23 stdout")
            print("private M23 stderr", file=sys.stderr)
            return self.security_start(*args, **kwargs)

        self.security.side_effect = noisy
        status, output = self.invoke()
        self.assertEqual(status, 0)
        self.assertEqual(
            output,
            "original_bootstrap=pass\n"
            f"isolation_pin={self.pin(isolation.RECEIPT)}\n"
            f"security_pin={digest(b'security')}\n"
            f"statistical_pin={digest(b'statistical')}\n"
            f"decision_pin={self.pin(decisions.RECEIPT)}\n",
        )
