"""Exercise the M23 scheduler with synthetic return values and standalone Python processes."""

import io
import os
import sys
import unittest
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from multiprocessing import active_children, get_start_method, parent_process
from unittest.mock import MagicMock, Mock, patch

from mlsecops import security_gate_sources as sources
from mlsecops.contracts import Rejected, canonical

ROLES = ("intake", "identity", "trust", "sequence")


def synthetic(role):
    report = dict(role=role, pid=os.getpid(), private="M23_SQL_SHA256" in os.environ)
    return canonical(dict(report, status="pass", release_ready=False))


def synthetic_prepare():
    if parent_process() is None or get_start_method() != "spawn" or "M23_SQL_SHA256" in os.environ:
        raise AssertionError("expected an isolated spawn")
    return True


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

    @contextmanager
    def scheduler(self, width=4):
        from scripts import ci_campaign_guard as guard
        from scripts import ci_security_measure as measure

        with (
            patch.dict(os.environ, M23_SQL_SHA256="PRIVATE"),
            # A Windows spawn needs the system directory to import socket (WinError 10106).
            patch.object(
                guard,
                "RUNNER_ENV",
                guard.RUNNER_ENV | ({"SYSTEMROOT"} if os.name == "nt" else set()),
            ),
            patch.object(sources, "hosted"),
            patch.object(sources, "_capacity", return_value=width),
            patch.object(sources, "_observation", synthetic),
            patch.object(measure, "_prepare_serving", synthetic_prepare),
        ):
            yield
            self.assertEqual(os.environ["M23_SQL_SHA256"], "PRIVATE")

    @contextmanager
    def fake_pools(self, count=5, width=4):
        workers = [MagicMock() for _ in range(count)]
        submits = [worker.__enter__.return_value.submit for worker in workers]
        for role, submit in zip(ROLES, submits):
            submit.return_value.result.return_value = synthetic(role)
        with (
            self.scheduler(width),
            patch.object(sources, "ProcessPoolExecutor", side_effect=workers) as pool,
        ):
            yield submits
        self.assertEqual(pool.call_count, count)
        for worker in workers:
            worker.__exit__.assert_called_once()
        for role, submit in zip(ROLES, submits):
            submit.assert_called_once_with(synthetic, role)
        if count == 5:
            submits[4].assert_called_once_with(synthetic_prepare)

    def test_preparation_requires_opt_in_and_four_slots(self):
        for width in (1, 2, 3, 4):
            options = {"prepare_serving": True} if width < 4 else {}
            with (
                self.subTest(width=width),
                self.fake_pools(4, width),
                sources.parallel_observers(**options),
            ):
                self.assertEqual(tuple(sources._collect()), ROLES)

    def test_invalid_intake_stops_before_preparation_and_joins_observers(self):
        for status, ready in (("fail", False), ("pass", True), ("pass", 0)):
            with self.subTest(status=status, ready=ready), self.fake_pools(4) as submits:
                submits[0].return_value.result.return_value = canonical(
                    dict(status=status, release_ready=ready)
                )
                with sources.parallel_observers(prepare_serving=True), self.assertRaises(Rejected):
                    sources._collect()

    def test_observer_submit_failure_joins_started_workers_without_preparation(self):
        for index, role in enumerate(ROLES[1:], 1):
            with self.subTest(role=role), self.fake_pools(index + 1) as submits:
                failure = RuntimeError("observer submission failed")
                submits[index].side_effect = failure
                with (
                    sources.parallel_observers(prepare_serving=True),
                    self.assertRaises(RuntimeError) as caught,
                ):
                    sources._collect()
                self.assertIs(caught.exception, failure)

    def test_observer_failure_during_preparation_rejects_and_joins_all_workers(self):
        for index, role in enumerate(ROLES[1:], 1):
            with self.subTest(role=role), self.fake_pools() as submits:
                observer = submits[index].return_value.result
                prepare = submits[4]
                failure = Rejected("M23_observer_failed")

                def finish_preparation():
                    # The observer fails while setup is in flight, before it returns True.
                    prepare.assert_called_once_with(synthetic_prepare)
                    observer.assert_not_called()
                    observer.side_effect = failure
                    return True

                prepare.return_value.result.side_effect = finish_preparation
                with (
                    sources.parallel_observers(prepare_serving=True),
                    self.assertRaises(Rejected) as caught,
                ):
                    sources._collect()
                self.assertIs(caught.exception, failure)
                prepare.return_value.result.assert_called_once_with()
                observer.assert_called_once_with()

    def test_preparation_failure_joins_every_started_worker(self):
        for failure in (False, 1, "result", "submit"):
            with self.subTest(failure=failure), self.fake_pools() as submits:
                prepare = submits[4]
                result = prepare.return_value.result
                if failure in ("submit", "result"):
                    target = prepare if failure == "submit" else result
                    target.side_effect = RuntimeError("preparation failed")
                    error = (RuntimeError, Rejected)
                else:
                    result.return_value = failure
                    error = Rejected
                with sources.parallel_observers(prepare_serving=True), self.assertRaises(error):
                    sources._collect()
                if failure != "submit":
                    result.assert_called_once()

    def test_four_distinct_synthetic_workers_are_joined_and_receive_no_sql_pin(self):
        self.check_spawn(prepare=False)

    def test_serving_reuses_only_the_joined_intake_slot_without_an_extra_report(self):
        self.check_spawn(prepare=True)

    def check_spawn(self, *, prepare):
        expected = [(synthetic, role) for role in ROLES]
        if prepare:
            expected.append((synthetic_prepare,))
        submitted, closed = [], []
        before = {child.pid for child in active_children()}

        @contextmanager
        def pool(max_workers, mp_context):
            self.assertEqual((max_workers, mp_context.get_start_method()), (1, "spawn"))
            index = len(submitted)
            self.assertEqual(closed, [0] if index == 4 else [])

            def submit(*args):
                self.assertEqual(args, expected[index])
                submitted.append(args)
                return worker.submit(*args)

            with ProcessPoolExecutor(max_workers, mp_context) as worker:
                yield Mock(submit=submit)
            closed.append(index)

        with (
            self.scheduler(),
            patch.object(sources, "ProcessPoolExecutor", pool),
            sources.parallel_observers(prepare_serving=True) if prepare else nullcontext(),
        ):
            values = sources._collect()
        self.assertEqual(submitted, expected)
        self.assertCountEqual(closed, range(len(expected)))
        self.assertFalse({child.pid for child in active_children()} - before)
        self.assertEqual(tuple(values), ROLES)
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
