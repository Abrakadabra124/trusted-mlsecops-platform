"""Synthetic scheduling contracts for the three M19 releases."""

import time
import unittest
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event, Lock, current_thread
from types import SimpleNamespace
from unittest.mock import call, patch, sentinel

from scripts import inventory_fleet_native as native

# Neither alphabetical nor the usual current-first order.
LABELS = ("previous", "independent", "current")
WAIT = 5


class ProposalDeadline(unittest.TestCase):
    def test_expiry_after_submission_does_not_start_prediction(self):
        bound = (None, None, {"manifest": {"expires_at": 102}}, sentinel.batch)
        with (
            patch.object(native.sandbox, "run_worker") as worker,
            patch.object(native.time, "time", side_effect=[100.1, 101.2]),
        ):
            native._fresh(bound)
            with self.assertRaises(ValueError):
                native._predict("image", bound)
            worker.assert_not_called()

    def test_expiry_before_permit_cannot_be_signed(self):
        scores = SimpleNamespace(tolist=lambda: [0.2])
        batch = SimpleNamespace(consume=lambda _: (scores, None, {"model_digest": "m"}))
        bound = (None, None, {"manifest": {"expires_at": 102}}, batch)
        report = {"model_sha256": "m", "subject_sha256": "s"}
        image = {"image_id": "image"}
        with (
            patch.object(native.Golden, "from_expected", return_value=sentinel.golden),
            patch.object(native.signing, "sign") as sign,
            patch.object(native.time, "time", return_value=102),
            self.assertRaises(ValueError),
        ):
            native._finish(None, report, "campaign", image, [[0.1]], bound, (sentinel.raw, image))
        sign.assert_not_called()


class FleetSchedule(unittest.TestCase):
    def setUp(self):
        self.reports = {label: {"proposal_reference": label} for label in LABELS}
        self.expected = {"image_id": "synthetic-image"}
        self.features = [[0.1]]
        self.parent = current_thread()
        self.schedule = []
        self.bounds = {}
        self.responses = {
            label: ({"output": label}, {"image_id": self.expected["image_id"]}) for label in LABELS
        }
        self.prepared = {label: (object(), object(), label, {"permit": label}) for label in LABELS}
        self.bind = self.enterContext(patch.object(native, "_bind", side_effect=self.bind_report))
        self.finish = self.enterContext(
            patch.object(native, "_finish", side_effect=self.finish_report)
        )
        self.worker = self.enterContext(
            patch.object(native.sandbox, "run_worker", side_effect=self.run_worker)
        )

        submit = ThreadPoolExecutor.submit

        def enqueue(pool, *args, **kwargs):
            self.assertIs(current_thread(), self.parent)
            self.schedule.append("submit")
            return submit(pool, *args, **kwargs)

        self.enterContext(patch.object(ThreadPoolExecutor, "submit", enqueue))

    def prepare(self, reports):
        return native.prepare_fleet(
            sentinel.state,
            sentinel.client,
            reports,
            sentinel.policy,
            sentinel.keys,
            sentinel.campaign,
            self.expected,
            self.features,
        )

    def bind_report(self, state, client, report, policy, keys, expected, features):
        self.assertIs(current_thread(), self.parent)
        self.assertEqual((state, client), (sentinel.state, sentinel.client))
        self.assertEqual((policy, keys), (sentinel.policy, sentinel.keys))
        self.assertEqual((expected, features), (self.expected, self.features))
        label = report["proposal_reference"]
        self.assertIs(report, self.reports[label])
        self.schedule.append(("bind", label))
        verified = {"manifest": {"expires_at": int(time.time()) + 600}}
        batch = SimpleNamespace(request={"request": label})
        self.bounds[label] = (object(), object(), verified, batch)
        return self.bounds[label]

    def run_worker(self, image, request, *, timeout):
        return self.responses[request["request"]]

    def finish_report(self, state, report, campaign, expected, features, bound, result):
        self.assertIs(current_thread(), self.parent)
        self.assertEqual((state, campaign), (sentinel.state, sentinel.campaign))
        self.assertEqual((expected, features), (self.expected, self.features))
        label = report["proposal_reference"]
        self.assertIs(report, self.reports[label])
        self.schedule.append(("finish", label))
        self.assertIs(bound, self.bounds[label])
        self.assertIs(result, self.responses[label])
        self.assertEqual(result, ({"output": label}, {"image_id": "synthetic-image"}))
        return self.prepared[label]

    def test_invalid_membership_rejected_before_binding(self):
        missing = [{k: v for k, v in self.reports.items() if k != label} for label in LABELS]
        extra = {"unexpected": {"proposal_reference": "unexpected"}}
        for reports in ({}, *missing, self.reports | extra, missing[0] | extra):
            with self.subTest(labels=tuple(reports)), self.assertRaises(ValueError):
                self.prepare(reports)
        self.bind.assert_not_called()
        self.assertNotIn("submit", self.schedule)
        self.worker.assert_not_called()
        self.finish.assert_not_called()

    def test_expired_first_proposal_never_runs(self):
        def expired(*args, **kwargs):
            bound = self.bind_report(*args, **kwargs)
            bound[2]["manifest"]["expires_at"] = int(time.time()) - 1
            return bound

        self.bind.side_effect = expired
        with self.assertRaises(ValueError):
            self.prepare(self.reports)
        self.assertEqual(self.bind.call_count, 1)
        self.assertNotIn("submit", self.schedule)
        self.worker.assert_not_called()
        self.finish.assert_not_called()

    def test_recheck_next_proposal_after_finishing_previous(self):
        now = int(time.time())

        def advance(*args, **kwargs):
            prepared = self.finish_report(*args, **kwargs)
            self.assertEqual(self.bounds[LABELS[1]][2]["manifest"]["expires_at"], now + 600)
            clock.return_value = now + 601
            return prepared

        self.finish.side_effect = advance
        with patch.object(native.time, "time", return_value=now) as clock:
            with self.assertRaises(ValueError):
                self.prepare(self.reports)
        self.assertEqual(self.bind.call_count, 2)
        self.assertEqual(self.schedule.count("submit"), 1)
        self.worker.assert_called_once_with(
            self.expected["image_id"], {"request": LABELS[0]}, timeout=30
        )
        self.finish.assert_called_once()

    def test_first_bind_failure_stops_before_any_worker(self):
        error = RuntimeError("bind")
        self.bind.side_effect = error
        with self.assertRaises(RuntimeError) as raised:
            self.prepare(self.reports)
        self.assertIs(raised.exception, error)
        self.bind.assert_called_once()
        self.assertNotIn("submit", self.schedule)
        self.worker.assert_not_called()
        self.finish.assert_not_called()

    def test_failed_next_bind_waits_for_in_flight_worker(self):
        started, draining, completed = Event(), Event(), Event()
        error = RuntimeError("next bind")
        shutdown = ThreadPoolExecutor.shutdown
        result = Future.result

        def bind(*args, **kwargs):
            if self.bind.call_count == 1:
                return self.bind_report(*args, **kwargs)
            self.assertTrue(started.wait(timeout=WAIT))
            raise error

        def worker(*args, **kwargs):
            started.set()
            self.assertTrue(draining.wait(timeout=WAIT))
            response = self.run_worker(*args, **kwargs)
            completed.set()
            return response

        # Cleanup may await the future explicitly or join via the executor context.
        def await_result(future, timeout=None):
            if self.bind.call_count == 2:
                draining.set()
            return result(future, timeout=timeout)

        def join(pool, wait=True, **kwargs):
            draining.set()
            shutdown(pool, wait=wait, **kwargs)
            self.assertTrue(wait)

        self.bind.side_effect = bind
        self.worker.side_effect = worker
        with (
            patch.object(Future, "result", await_result),
            patch.object(ThreadPoolExecutor, "shutdown", join),
        ):
            with self.assertRaises(RuntimeError) as raised:
                self.prepare(self.reports)
            self.assertTrue(completed.is_set())
        self.assertIs(raised.exception, error)
        self.assertEqual(self.bind.call_count, 2)
        self.assertEqual(self.schedule.count("submit"), 1)
        self.worker.assert_called_once()
        self.finish.assert_not_called()

    def test_worker_and_finish_errors_stop_even_after_partial_success(self):
        for stage in ("worker", "finish"):
            for index, label in enumerate(LABELS):
                with self.subTest(stage=stage, label=label):
                    self.check_failure(stage, index)

    def check_failure(self, stage, index):
        error = RuntimeError(stage)
        self.schedule.clear()
        self.bounds.clear()
        for mock in (self.bind, self.worker, self.finish):
            mock.reset_mock()
        self.worker.side_effect = self.run_worker
        self.finish.side_effect = self.finish_report
        if stage == "worker":
            self.worker.side_effect = [*(self.responses[k] for k in LABELS[:index]), error]
        else:
            self.finish.side_effect = [*(self.prepared[k] for k in LABELS[:index]), error]

        with self.assertRaises(RuntimeError) as raised:
            self.prepare(self.reports)
        self.assertIs(raised.exception, error)
        self.assertEqual(self.bind.call_count, min(index + 2, len(LABELS)))
        self.assertEqual(self.schedule.count("submit"), index + 1)
        self.assertEqual(self.worker.call_count, index + 1)
        self.assertEqual(self.finish.call_count, index + (stage == "finish"))

    def test_single_worker_overlaps_only_the_next_bind_in_report_order(self):
        workers = set()
        active = Lock()
        started = {label: Event() for label in LABELS}
        binding = {label: Event() for label in LABELS}

        def bind(*args, **kwargs):
            bound = self.bind_report(*args, **kwargs)
            label = bound[3].request["request"]
            index = LABELS.index(label)
            if index:
                binding[label].set()
                self.assertTrue(started[LABELS[index - 1]].wait(timeout=WAIT))
            return bound

        def worker(image, request, *, timeout):
            self.assertTrue(active.acquire(blocking=False), "concurrent sandbox calls")
            try:
                thread = current_thread()
                self.assertIsNot(thread, self.parent)
                workers.add(thread)
                label = request["request"]
                self.assertIs(request, self.bounds[label][3].request)
                index = LABELS.index(label)
                started[label].set()
                if index + 1 < len(LABELS):
                    self.assertTrue(binding[LABELS[index + 1]].wait(timeout=WAIT))
                return self.run_worker(image, request, timeout=timeout)
            finally:
                active.release()

        self.bind.side_effect = bind
        self.worker.side_effect = worker
        with patch.object(native, "ThreadPoolExecutor", wraps=ThreadPoolExecutor) as pool:
            releases = self.prepare(self.reports)
        pool.assert_called_once_with(max_workers=1)
        self.assertEqual(len(workers), 1)
        self.assertFalse(any(thread.is_alive() for thread in workers))
        first, second, third = LABELS
        self.assertEqual(
            self.schedule,
            [
                ("bind", first),
                "submit",
                ("bind", second),
                ("finish", first),
                "submit",
                ("bind", third),
                ("finish", second),
                "submit",
                ("finish", third),
            ],
        )
        self.assertEqual(
            self.worker.call_args_list,
            [call("synthetic-image", {"request": label}, timeout=30) for label in LABELS],
        )
        self.assertIsInstance(releases, dict)
        self.assertEqual(list(releases), list(LABELS))
        for label in LABELS:
            self.assertIs(releases[label], self.prepared[label])
