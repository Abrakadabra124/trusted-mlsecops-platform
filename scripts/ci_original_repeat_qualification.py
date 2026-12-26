"""Offline tracking lifecycle for the original M06. All runner operations are synthetic."""

import io
import os
import sys
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

from mlsecops.ci_transfer import REPOSITORY
from mlsecops.contracts import Rejected, canonical, digest, write_json
from scripts import ci_campaign_producer as producer
from scripts import ci_original_repeat as job
from scripts import ci_repeat_campaign as repeat
from scripts import ci_tracking_cleanup as tracking
from scripts import tracking_spike


class OriginalRepeatTests(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "subprocess.run", "mlsecops.storage.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("offline only")))
        self.socket = self.enterContext(patch("socket.socket"))
        self.probe = self.socket.return_value.__enter__.return_value
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.folder = self.state / "tracking-service"
        self.intake = digest(b"M21")
        self.cwd = self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.path = str(self.state / "bin") + os.pathsep + "fixture"
        self.before = dict(
            GITHUB_WORKSPACE=str(self.root),
            GITHUB_JOB="producer",
            GITHUB_OUTPUT="public",
            CANDIDATE_DECISION_PIN="inherited",
            PATH=self.path,
        )
        self.env = self.before.copy()
        self.enterContext(patch.object(os, "environ", self.env))
        self.hosted = self.enterContext(patch.object(producer, "hosted"))
        self.steps = Mock()
        for name, module in (
            ("build", tracking_spike),
            ("start", tracking),
            ("measure", repeat),
            ("cleanup", tracking),
            ("verify_stopped", tracking),
        ):
            step = self.enterContext(patch.object(module, name))
            step.return_value = dict(status="pass", release_ready=False)
            self.steps.attach_mock(step, name)
        self.steps.attach_mock(self.probe.bind, "bind")
        self.steps.measure.side_effect = self.report
        self.addCleanup(self.assertEqual, self.env, self.before)

    def report(self, root, *, intake_pin):
        self.assertEqual((root, intake_pin), (self.root, self.intake))
        return producer.put(self.state, repeat.REPORT, dict(gate="M06", status="pass"))

    def measure(self):
        return job.measure(self.root, intake_pin=self.intake)

    def assert_stopped(self):
        self.steps.cleanup.assert_called_once_with(self.folder)
        self.steps.verify_stopped.assert_called_once_with(self.folder)
        self.socket.assert_called_once_with()
        self.probe.bind.assert_called_once_with(("127.0.0.1", 15445))
        self.socket.return_value.__exit__.assert_called_once()

    def test_bad_intake_or_wrong_runner_never_builds(self):
        for pin in (None, "A" * 64, "a" * 64 + "\n"):
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                job.measure(self.root, intake_pin=pin)
        self.hosted.side_effect = Rejected("not hosted")
        with self.assertRaises(Rejected):
            self.measure()
        self.steps.build.assert_not_called()
        self.socket.assert_not_called()

    def test_wrong_working_directory_or_workspace_cannot_select_another_dockerfile(self):
        self.cwd.return_value = self.root.parent
        with self.assertRaises(Rejected):
            self.measure()
        self.cwd.return_value = self.root
        with (
            patch.dict(self.env, GITHUB_WORKSPACE=str(self.root.parent)),
            self.assertRaises(Rejected),
        ):
            self.measure()
        self.steps.build.assert_not_called()

    def test_existing_folder_belongs_to_recovery_never_a_fresh_start(self):
        self.folder.mkdir(parents=True)
        with self.assertRaises(Rejected):
            self.measure()
        self.assertEqual(self.steps.mock_calls, [])
        self.socket.assert_not_called()

    def test_build_failure_never_attempts_start_or_unowned_cleanup(self):
        self.steps.build.side_effect = SystemExit(2)
        with self.assertRaises(SystemExit):
            self.measure()
        self.assertEqual(self.steps.mock_calls, [call.build(self.root)])
        self.socket.assert_not_called()

    def test_each_service_status_must_pass_without_release_authority(self):
        for name in ("build", "start", "cleanup", "verify_stopped"):
            step = getattr(self.steps, name)
            for result in (
                None,
                dict(status="inconclusive", release_ready=False),
                dict(status="fail", release_ready=False),
                dict(status="pass"),
                dict(status="pass", release_ready=0),
                dict(status="pass", release_ready=True),
            ):
                with self.subTest(stage=name, result=result):
                    step.return_value = result
                    self.steps.reset_mock()
                    self.socket.reset_mock()
                    with self.assertRaises(Rejected):
                        self.measure()
                    if name in ("build", "start"):
                        self.steps.measure.assert_not_called()
                    if name == "build":
                        self.steps.start.assert_not_called()
                        self.steps.cleanup.assert_not_called()
                    else:
                        self.steps.cleanup.assert_called_once_with(self.folder)
                        self.steps.verify_stopped.assert_called_once_with(self.folder)
            step.return_value = dict(status="pass", release_ready=False)

    def test_partial_start_preserves_interrupt_even_when_stop_and_verification_fail(self):
        primary = KeyboardInterrupt("private start")
        self.steps.start.side_effect = primary
        self.steps.cleanup.side_effect = SystemExit("private stop")
        self.steps.verify_stopped.side_effect = RuntimeError("private verify")
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.measure()
        self.assertIs(caught.exception, primary)
        self.steps.measure.assert_not_called()
        self.steps.cleanup.assert_called_once_with(self.folder)
        self.steps.verify_stopped.assert_called_once_with(self.folder)
        self.assertEqual(
            primary.__notes__,
            ["tracking_cleanup_unconfirmed", "tracking_shutdown_unconfirmed"],
        )

    def test_measurement_error_survives_cleanup_and_busy_port(self):
        primary = SystemExit("private M06")
        self.steps.measure.side_effect = primary
        self.steps.cleanup.side_effect = KeyboardInterrupt()
        self.probe.bind.side_effect = OSError("occupied")
        with self.assertRaises(SystemExit) as caught:
            self.measure()
        self.assertIs(caught.exception, primary)
        self.assert_stopped()

    def test_cleanup_failure_blocks_success_even_if_offline(self):
        primary = OSError("lost acknowledgement")
        self.steps.cleanup.side_effect = primary
        with self.assertRaises(OSError) as caught:
            self.measure()
        self.assertIs(caught.exception, primary)
        self.assert_stopped()

    def test_lost_verification_cannot_hide_cleanup_error(self):
        primary = RuntimeError("private stop")
        self.steps.cleanup.side_effect = primary
        self.steps.verify_stopped.side_effect = KeyboardInterrupt()
        with self.assertRaises(RuntimeError) as caught:
            self.measure()
        self.assertIs(caught.exception, primary)
        self.assertEqual(primary.__notes__, ["tracking_shutdown_unconfirmed"])

    def test_busy_port_after_verified_stop_is_fatal(self):
        self.probe.bind.side_effect = OSError("occupied")
        with self.assertRaises(OSError):
            self.measure()
        self.assert_stopped()

    def test_invalid_or_unsaved_m06_never_returns_a_pin(self):
        for pin in (None, "A" * 64, b"a" * 64, "b" * 64):
            self.steps.reset_mock()
            self.socket.reset_mock()
            self.steps.measure.side_effect = [pin]
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.measure()
            self.assert_stopped()

    def test_m06_replaced_during_cleanup_is_not_delivered(self):
        def replace(folder):
            (self.state / repeat.REPORT).write_bytes(b"replaced")
            return dict(status="pass", release_ready=False)

        self.steps.cleanup.side_effect = replace
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            self.measure()
        self.assert_stopped()

    def test_private_output_setup_failure_prevents_build(self):
        with patch.object(job, "private_process", side_effect=OSError), self.assertRaises(OSError):
            self.measure()
        self.steps.build.assert_not_called()

    @contextmanager
    def broken_output(self):
        with self.private():
            yield
        raise OSError("private output close")

    def test_private_output_close_error_cannot_replace_start_error(self):
        primary = KeyboardInterrupt()
        self.steps.start.side_effect = primary
        self.private = job.private_process
        with (
            patch.object(job, "private_process", self.broken_output),
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            self.measure()
        self.assertIs(caught.exception, primary)
        self.assertIn("tracking_private_output_unconfirmed", primary.__notes__)
        self.assert_stopped()

    def test_private_output_close_failure_blocks_handoff_after_stop(self):
        self.private = job.private_process
        with patch.object(job, "private_process", self.broken_output), self.assertRaises(OSError):
            self.measure()
        self.assert_stopped()

    def test_changed_path_cannot_reach_cleanup_or_escape_to_caller(self):
        def interrupted(*args, **kwargs):
            os.environ["PATH"] = "changed"
            raise KeyboardInterrupt

        def cleanup(folder):
            self.assertEqual(os.environ["PATH"], self.path)
            return dict(status="pass", release_ready=False)

        self.steps.measure.side_effect = interrupted
        self.steps.cleanup.side_effect = cleanup
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.measure()
        self.assertNotIn("tracking_cleanup_unconfirmed", getattr(caught.exception, "__notes__", ()))
        self.assert_stopped()

    def test_unexpected_cwd_change_is_restored_before_cleanup_and_blocks_measurement(self):
        def moved(*args):
            self.cwd.return_value = self.root.parent
            return dict(status="pass", release_ready=False)

        def restore(path):
            self.cwd.return_value = path

        self.steps.start.side_effect = moved
        with patch.object(os, "chdir", side_effect=restore) as chdir, self.assertRaises(Rejected):
            self.measure()
        chdir.assert_called_once_with(self.root)
        self.steps.measure.assert_not_called()
        self.assert_stopped()

    def test_success_is_private_ordered_and_bound_to_original_report(self):
        def noisy(*args):
            self.assertEqual(self.env["GITHUB_OUTPUT"], os.devnull)
            self.assertNotIn("CANDIDATE_DECISION_PIN", self.env)
            self.assertEqual(self.env["PATH"], self.path)
            print("private stdout")
            print("private stderr", file=sys.stderr)
            return dict(status="pass", release_ready=False)

        for op in (
            self.steps.build,
            self.steps.start,
            self.steps.cleanup,
            self.steps.verify_stopped,
        ):
            op.side_effect = noisy
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            pin = self.measure()
        self.assertEqual((output.getvalue(), errors.getvalue()), ("", ""))
        self.assertEqual(pin, digest((self.state / repeat.REPORT).read_bytes()))
        self.assertEqual(
            self.steps.mock_calls,
            [
                call.build(self.root),
                call.start(self.root, self.folder),
                call.measure(self.root, intake_pin=self.intake),
                call.cleanup(self.folder),
                call.verify_stopped(self.folder),
                call.bind(("127.0.0.1", 15445)),
            ],
        )
        self.assert_stopped()


class TrackingRecoveryTests(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "subprocess.run", "mlsecops.storage.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("offline only")))
        self.socket = self.enterContext(patch("socket.socket"))
        self.bind = self.socket.return_value.__enter__.return_value.bind
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.folder = self.root / ".runtime/tracking-service"
        self.env = dict(
            GITHUB_ACTIONS="true",
            GITHUB_WORKSPACE=str(self.root),
            GITHUB_REPOSITORY=REPOSITORY,
            GITHUB_JOB="producer",
            GITHUB_RUN_ID="42",
            GITHUB_RUN_ATTEMPT="3",
            RUNNER_ENVIRONMENT="github-hosted",
            RUNNER_OS="Linux",
            PATH="runner",
        )
        self.enterContext(patch.object(os, "environ", self.env))
        self.enterContext(patch.object(sys, "platform", "linux"))
        self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.hosted = self.enterContext(patch.object(producer, "hosted", wraps=producer.hosted))
        for module, name in ((tracking_spike, "build"), (tracking, "start"), (repeat, "measure")):
            self.enterContext(patch.object(module, name, side_effect=AssertionError("no start")))
        self.cleanup = self.enterContext(patch.object(tracking, "cleanup", wraps=tracking.cleanup))
        self.verify_stopped = tracking.verify_stopped
        self.verify = self.enterContext(
            patch.object(tracking, "verify_stopped", wraps=self.verify_stopped)
        )
        for name in ("docker", "inspect", "verify", "stop", "stop_registered"):
            self.enterContext(patch.object(tracking.service, name))
        self.inventory = tracking.service.docker
        self.inventory.return_value.stdout = b""
        self.owner = tracking._owner(self.folder)
        self.label = tracking.ATTEMPT_LABEL + "=" + digest(canonical(self.owner))
        self.query = ["ps", "--all", "--quiet", "--no-trunc", "--filter", "label=" + self.label]

    def test_wrong_host_workspace_job_or_attempt_refused_before_inventory(self):
        for key, value in (
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("GITHUB_WORKSPACE", str(self.root.parent)),
            ("GITHUB_JOB", "shared"),
            ("GITHUB_RUN_ATTEMPT", "0"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(self.env, {key: value}),
                self.assertRaises(Rejected),
            ):
                job.recover(self.root)
        with self.assertRaises(Rejected):
            job.recover(self.root.parent)
        self.inventory.assert_not_called()
        self.cleanup.assert_not_called()
        self.socket.assert_not_called()

    def test_absent_folder_cannot_hide_even_one_stopped_container_or_failed_inventory(self):
        self.inventory.return_value.stdout = b"a" * 64 + b"\n"
        with self.assertRaises(Rejected):
            job.recover(self.root)
        self.inventory.assert_called_once_with(self.query)
        self.inventory.side_effect = Rejected("unavailable")
        with self.assertRaises(Rejected):
            job.recover(self.root)
        self.cleanup.assert_not_called()
        self.verify.assert_not_called()
        self.socket.assert_not_called()

    def test_folder_must_be_a_directory_and_have_an_owned_journal(self):
        self.folder.parent.mkdir()
        self.folder.write_bytes(b"foreign")
        with self.assertRaises(Rejected):
            job.recover(self.root)
        self.folder.unlink()
        self.folder.mkdir()
        with self.assertRaises(Rejected):
            job.recover(self.root)
        write_json(self.folder / tracking.JOURNAL, {"owner": self.owner})
        with self.assertRaises(Rejected):
            job.recover(self.root)
        self.inventory.assert_not_called()
        tracking.service.inspect.assert_not_called()
        tracking.service.stop.assert_not_called()
        tracking.service.stop_registered.assert_not_called()

    def journal(self, *, partial=False):
        ids = {"pg": "1" * 64, "server": "2" * 64}
        images = {"pg": "sha256:" + "3" * 64, "server": "sha256:" + "4" * 64}
        spec = dict(identity="a" * 32, files={}, image=images["server"])
        spec["config_digest"] = digest(canonical(spec))
        write_json(self.folder / "configuration.json", spec)
        if partial:
            ids.pop("server")
        else:
            resources = dict(
                **ids,
                pg_image=images["pg"],
                server_image=images["server"],
                network="internal",
                edge="edge",
                data="data",
                config="config",
                artifacts="artifacts",
            )
            write_json(self.folder / "resources.json", resources)
        record = dict(
            owner=self.owner,
            identity=spec["identity"],
            config_digest=spec["config_digest"],
            containers={role: dict(id=ids[role], image=images[role]) for role in ids},
        )
        write_json(self.folder / tracking.JOURNAL, record)
        labels = {
            tracking.service.LABEL: spec["identity"],
            tracking.service.CONFIG_LABEL: spec["config_digest"],
            tracking.ATTEMPT_LABEL: digest(canonical(self.owner)),
        }
        rows = {
            role: dict(
                Id=ids[role],
                Image=images[role],
                Name="/" + tracking.service.names(spec)[role],
                Config=dict(Image=images[role], Labels=labels),
                State=dict(Running=False, Status="exited"),
            )
            for role in ids
        }
        if partial:
            tracking.service.inspect.side_effect = [
                rows["pg"] | dict(State=dict(Running=True, Status="running")),
                rows["pg"],
            ]
        else:
            tracking.service.inspect.side_effect = lambda kind, handle: next(
                row for row in rows.values() if row["Id"] == handle
            )
            tracking.service.verify.return_value = rows
            tracking.service.stop.return_value = dict(status="pass", release_ready=False)
        self.inventory.return_value.stdout = "\n".join(ids.values()).encode()
        return ids

    def test_complete_journal_from_another_attempt_cannot_authorize_a_stop(self):
        self.journal()
        self.env["GITHUB_RUN_ATTEMPT"] = "4"
        with self.assertRaises(Rejected):
            job.recover(self.root)
        self.verify.assert_called_once_with(self.folder)
        tracking.service.inspect.assert_not_called()
        tracking.service.stop.assert_not_called()
        tracking.service.stop_registered.assert_not_called()
        self.socket.assert_not_called()

    def test_partial_journal_may_stop_only_the_owned_id_but_cannot_certify_shutdown(self):
        ids = self.journal(partial=True)
        with self.assertRaises(Rejected):
            job.recover(self.root)
        tracking.service.stop_registered.assert_called_once_with(ids)
        tracking.service.stop.assert_not_called()
        self.inventory.assert_called_once_with(self.query)
        self.verify.assert_called_once_with(self.folder)

    def test_cleanup_interruption_still_requires_independent_verification_and_bind(self):
        self.journal()
        self.cleanup.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            job.recover(self.root)
        self.verify.assert_called_once_with(self.folder)
        self.bind.assert_called_once_with(("127.0.0.1", 15445))

    def test_journal_replaced_after_cleanup_is_rejected_by_independent_read(self):
        self.journal()

        def replaced(folder):
            write_json(folder / tracking.JOURNAL, {})
            return self.verify_stopped(folder)

        self.verify.side_effect = replaced
        with self.assertRaises(Rejected):
            job.recover(self.root)
        tracking.service.stop.assert_called_once()
        self.verify.assert_called_once_with(self.folder)
        self.socket.assert_not_called()

    def test_existing_folder_requires_successful_cleanup_verification_and_bind(self):
        ids = self.journal()
        self.bind.side_effect = OSError("busy")
        with self.assertRaises(OSError):
            job.recover(self.root)
        self.bind.side_effect = None
        self.assertIsNone(job.recover(self.root))
        self.assertEqual(self.cleanup.call_args_list, [call(self.folder)] * 2)
        self.assertEqual(self.verify.call_args_list, [call(self.folder)] * 2)
        self.assertEqual(self.bind.call_args_list, [call(("127.0.0.1", 15445))] * 2)
        self.assertEqual(self.inventory.call_args_list, [call(self.query)] * 4)
        self.assertEqual(
            tracking.service.stop.call_args_list, [call(self.folder, expected_ids=ids)] * 2
        )

    def test_no_folder_requires_exact_empty_inventory_without_any_stop(self):
        self.assertIsNone(job.recover(self.root))
        self.hosted.assert_called_once_with()
        self.inventory.assert_called_once_with(self.query)
        self.cleanup.assert_not_called()
        self.verify.assert_not_called()
        tracking.service.stop.assert_not_called()
        tracking.service.stop_registered.assert_not_called()
        self.socket.assert_not_called()
        self.assertFalse(self.folder.exists())

    def test_directory_appearing_during_empty_inventory_cannot_certify_absence(self):
        def changed(args):
            self.folder.mkdir(parents=True)
            return self.inventory.return_value

        self.inventory.side_effect = changed
        with self.assertRaises(Rejected):
            job.recover(self.root)
        self.inventory.assert_called_once_with(self.query)
        self.cleanup.assert_not_called()
        self.socket.assert_not_called()
