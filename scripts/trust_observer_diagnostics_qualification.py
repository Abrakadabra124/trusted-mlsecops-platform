"""Finite exit-code diagnostics must never reveal source data or exceptions."""

import contextlib
import errno
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from mlsecops import security_event_store as journal
from mlsecops import security_trust_events as source
from mlsecops import security_trust_service as service
from mlsecops.contracts import Rejected


class Diagnostics(unittest.TestCase):
    def test_initial_delivery_does_not_poll_journals_during_startup(self):
        from scripts import security_trust_service_native as native

        pin = "a" * 64
        marker = dict(state="trust_observer_first_success", config_sha256=pin, release_ready=False)
        sequence = []
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "child.log"

            def wait_for(ready):
                log.write_bytes(native.canonical(marker))
                self.assertFalse(ready())
                with patch.object(native, "bounded_read", side_effect=Rejected("artifact_changed")):
                    self.assertFalse(ready())
                with patch.object(
                    native, "bounded_read", side_effect=Rejected("artifact_too_large")
                ):
                    with self.assertRaisesRegex(Rejected, "^artifact_too_large$"):
                        ready()
                for invalid in (
                    {**marker, "config_sha256": "b" * 64},
                    {**marker, "release_ready": True},
                    {**marker, "extra": "PRIVATE"},
                ):
                    log.write_bytes(native.canonical(invalid) + b"\n")
                    self.assertFalse(ready())
                log.write_bytes(b"trust_observer_check_failed\n" + native.canonical(marker) + b"\n")
                self.assertTrue(ready())
                self.assertEqual(sequence, [])

            result = native.initial_delivery(
                log,
                pin,
                wait_for,
                lambda verb, path: sequence.append((verb, path)) or (200, {"healthy": True}),
                lambda: sequence.append("receiver") or {"envelope": {"id": 1}},
                lambda: sequence.append("sender") or {"heartbeat": {"id": 1}},
            )
        self.assertEqual(sequence, [("GET", "/health"), "receiver", "sender"])
        self.assertEqual(result, 200)

    def test_initial_signal_alone_never_proves_delivery_or_health(self):
        from scripts import security_trust_service_native as native

        for status, body, received, reason in (
            (503, {"healthy": False}, None, "health"),
            (200, {"healthy": 1}, None, "health"),
            (200, {"healthy": True}, None, "heartbeat"),
            (200, {"healthy": True}, {"envelope": None}, "heartbeat"),
            (200, {"healthy": True}, {"envelope": {"id": 2}}, "heartbeat"),
        ):
            with self.subTest(status=status, received=received):
                health = Mock(return_value=(status, body))
                with self.assertRaisesRegex(
                    Rejected, "^trust_observer_case:initial_" + reason + "$"
                ):
                    native.initial_delivery(
                        None,
                        "a" * 64,
                        Mock(),
                        health,
                        lambda: received,
                        lambda: {"heartbeat": {"id": 1}},
                    )
                health.assert_called_once_with("GET", "/health")

    def test_only_known_failures_map_to_finite_exit_codes(self):
        self.assertTrue(hasattr(source, "diagnostic_code"), "failure classifier is missing")
        for error, code in (
            (Rejected("trust_security_source_unavailable"), 41),
            (Rejected("security_store_busy"), 42),
            (Rejected("security_store_unavailable"), 43),
            (Rejected("trust_security_delivery_unconfirmed"), 44),
            (Rejected("private-path-and-token"), 1),
            (RuntimeError("trust_security_source_unavailable"), 1),
        ):
            self.assertEqual(source.diagnostic_code(error), code)

    def test_wrapped_contention_is_distinct_from_other_filesystem_failures(self):
        for cause, code in (
            (BlockingIOError(errno.EAGAIN, "PRIVATE"), 42),
            (PermissionError(errno.EACCES, "PRIVATE"), 43),
            (BlockingIOError(errno.EIO, "PRIVATE"), 43),
        ):
            unavailable = Rejected("security_store_unavailable")
            unavailable.__context__ = cause
            wrapped = Rejected("trust_security_delivery_unconfirmed")
            wrapped.__context__ = unavailable
            self.assertEqual(source.diagnostic_code(wrapped), code)
        cycle = Rejected("PRIVATE")
        cycle.__context__ = cycle
        self.assertEqual(source.diagnostic_code(cycle), 1)

    def test_diagnostics_require_pinned_heartbeat_and_preserve_ordinary_cli_status(self):
        for arguments, expected, called in (
            ([], 1, True),
            (["--diagnostic-exit-code"], 1, False),
            (["--heartbeat", "--diagnostic-exit-code"], 1, False),
            (["--heartbeat", "--config-sha256", "a" * 64, "--diagnostic-exit-code"], 41, True),
        ):
            with (
                self.subTest(arguments=arguments),
                patch.object(source, "enforce"),
                patch.object(
                    source, "configured", side_effect=Rejected("trust_security_source_unavailable")
                ) as configured,
                contextlib.redirect_stdout(io.StringIO()) as stdout,
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                self.assertEqual(source.main(["--config", "private.json", *arguments]), expected)
                self.assertEqual(configured.called, called)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "trust_security_rejected\n")

    def test_parent_emits_only_known_category_from_numeric_child_status(self):
        for code, category in ((42, "journal_busy"), (97, "unclassified")):
            with patch.object(source, "configuration", return_value=({}, "a" * 64)):
                observer = service.Observer(str(Path("private.json").resolve()))
            process = Mock()
            process.poll.return_value = code
            with (
                patch.object(service.subprocess, "Popen", return_value=process),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                self.assertFalse(observer.once())
            self.assertIsNone(observer.child)
            self.assertEqual(
                json.loads(stderr.getvalue()),
                {
                    "state": "trust_observer_child_failure",
                    "category": category,
                    "release_ready": False,
                },
            )

    @unittest.skipUnless(os.name == "posix", "actual flock requires Linux")
    def test_actual_exclusive_journal_contention_is_classified_without_sql(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "journal"
            root.mkdir(mode=0o700)
            with journal.locked(str(root)):
                try:
                    with journal.locked(str(root)):
                        self.fail("simultaneous exclusive lock accepted")
                except Rejected as error:
                    self.assertEqual(source.diagnostic_code(error), 42)

    @unittest.skipUnless(os.name == "posix", "actual flock requires Linux")
    def test_other_blocking_io_error_is_not_reported_as_lock_contention(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "journal"
            root.mkdir(mode=0o700)
            with patch("fcntl.flock", side_effect=BlockingIOError(errno.EIO, "PRIVATE")):
                try:
                    with journal.locked(str(root)):
                        self.fail("filesystem failure accepted")
                except Rejected as error:
                    self.assertEqual(source.diagnostic_code(error), 1)

    def test_failure_readback_ignores_unknown_categories_and_private_fields(self):
        from scripts import security_trust_service_native as native

        valid = {
            "state": "trust_observer_child_failure",
            "category": "journal_busy",
            "release_ready": False,
        }
        documents = [
            valid,
            {**valid, "category": "PRIVATE"},
            {**valid, "private": "SECRET"},
            {**valid, "category": []},
            {**valid, "release_ready": True},
            [],
        ]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "observer.log"
            path.write_text(
                "PRIVATE\ntrust_observer_check_failed\n"
                + "\n".join(json.dumps(value) for value in documents),
                encoding="utf-8",
            )
            result = native.failure_state(path, lambda: {"records": []}, lambda: {"records": []})
        self.assertEqual(result["observer_failure_categories"]["journal_busy"], 1)
        self.assertEqual(sum(result["observer_failure_categories"].values()), 1)
        self.assertEqual(result["observer_failed_checks"], 1)
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertNotIn("SECRET", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
