"""Exercise the M23 scheduler with synthetic return values and standalone Python processes."""

import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from multiprocessing import active_children
from unittest.mock import MagicMock, patch

from mlsecops import security_gate_sources as sources
from mlsecops.contracts import Rejected, canonical


def synthetic(role):
    return canonical(dict(role=role, pid=os.getpid(), private="M23_SQL_SHA256" in os.environ))


class SourcePool(unittest.TestCase):
    def test_parallel_width_respects_visible_cpu_available_memory_and_role_count(self):
        with patch.object(sources.os, "sched_getaffinity", create=True) as cpus:
            for cores, gib, width in ((2, 8, 2), (8, 3, 3), (10, 9, 4), (1, 1, 1)):
                cpus.return_value = set(range(cores))
                with patch.object(
                    sources.Path, "read_text", return_value=f"MemAvailable: {gib * 1024**2} kB"
                ):
                    self.assertEqual(sources._capacity(), width)
            for invalid in ("", "MemAvailable: 150 kB", "MemAvailable: 1000000 GB"):
                with (
                    patch.object(sources.Path, "read_text", return_value=invalid),
                    self.assertRaises(Rejected),
                ):
                    sources._capacity()

    def test_unapproved_host_stops_before_spawn(self):
        with (
            patch.object(sources, "hosted", side_effect=Rejected("runner")),
            patch.object(sources, "ProcessPoolExecutor") as pool,
            self.assertRaises(Rejected),
        ):
            sources._collect()
        pool.assert_not_called()

    def test_four_distinct_synthetic_workers_are_joined_and_receive_no_sql_pin(self):
        from scripts import ci_campaign_guard as guard

        with (
            patch.dict(os.environ, M23_SQL_SHA256="PRIVATE"),
            # A Windows spawn needs the system directory to import socket (WinError 10106).
            patch.object(
                guard,
                "RUNNER_ENV",
                guard.RUNNER_ENV | ({"SYSTEMROOT"} if os.name == "nt" else set()),
            ),
            patch.object(sources, "hosted"),
            patch.object(sources, "_capacity", return_value=4),
            patch.object(sources, "_observation", synthetic),
        ):
            values = sources._collect()
            self.assertEqual(os.environ["M23_SQL_SHA256"], "PRIVATE")
        self.assertEqual(list(values), ["intake", "identity", "trust", "sequence"])
        pids = {row["pid"] for row in values.values()}
        self.assertEqual(len(pids), 4)
        self.assertNotIn(os.getpid(), pids)
        self.assertFalse(pids.intersection(child.pid for child in active_children()))
        for role, row in values.items():
            self.assertFalse(row["private"])
            self.assertEqual(row["role"], role)

    def test_failure_on_submission_or_read_waits_for_all_started_observers(self):
        for when in ("submit", "result"):
            with (
                self.subTest(when=when),
                patch.object(sources, "hosted"),
                patch.object(sources, "_capacity", return_value=4),
                patch.object(sources, "ProcessPoolExecutor") as pool,
                patch.dict(os.environ, M23_SQL_SHA256="PRIVATE"),
            ):
                workers = [MagicMock() for _ in range(4)]
                pool.side_effect = workers
                submissions = [p.__enter__.return_value.submit for p in workers]
                for submit in submissions:
                    submit.return_value.result.return_value = b"{}"
                target = submissions[1] if when == "submit" else submissions[1].return_value.result
                target.side_effect = RuntimeError("early failure")
                with self.assertRaises(RuntimeError):
                    sources._collect()
                count = 2 if when == "submit" else 4
                self.assertEqual(pool.call_count, count)
                for worker in workers[:count]:
                    worker.__exit__.assert_called_once()
                self.assertEqual(os.environ["M23_SQL_SHA256"], "PRIVATE")

    def test_worker_returns_only_valid_json_from_the_assigned_observer(self):
        with patch.object(sources.intake_native, "qualify", return_value={"ok": True}):
            self.assertEqual(sources._observation("intake"), b'{"ok":true}')

    def test_observer_diagnostics_do_not_escape_the_worker(self):
        def noisy():
            print("PRIVATE")
            print("PRIVATE", file=sys.stderr)
            raise ValueError("PRIVATE")

        output = io.StringIO()
        with (
            patch.object(sources.sequence, "qualify", side_effect=noisy),
            redirect_stdout(output),
            redirect_stderr(output),
            self.assertRaisesRegex(Rejected, "^M23_observer_failed$"),
        ):
            sources._observation("sequence")
        self.assertEqual(output.getvalue(), "")
