"""Offline qualification of the two independent image configuration reads."""

import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, Lock, current_thread
from unittest.mock import call, patch

from mlsecops import kube_worker as worker
from mlsecops.contracts import Rejected, canonical, digest

RUNTIME = "sha256:" + "a" * 64
EXPECTED = "sha256:" + "b" * 64
OBSERVED = "containerd://" + RUNTIME


def pod(image=OBSERVED):
    return {"status": {"containerStatuses": [{"imageID": image}]}}


class RunningImageTests(unittest.TestCase):
    def setUp(self):
        # Block process creation even if a validation or resolver mock is bypassed.
        self.enterContext(patch.object(subprocess, "Popen", side_effect=AssertionError("process")))
        self.run = self.enterContext(
            patch.object(subprocess, "run", side_effect=AssertionError("unexpected read"))
        )

    def test_invalid_inputs_never_dispatch_either_read(self):
        with (
            patch.object(worker, "image_config") as resolve,
            patch.object(ThreadPoolExecutor, "submit") as submit,
        ):
            for observed, expected, reason in (
                ({}, EXPECTED, "worker_image_not_observed"),
                (
                    {"status": {"containerStatuses": [{}, {}]}},
                    EXPECTED,
                    "worker_image_not_observed",
                ),
                (pod(OBSERVED + "0"), EXPECTED, "invalid_runtime_image_digest"),
                (pod(RUNTIME[:-1]), "bad", "invalid_runtime_image_digest"),
                (pod(None), EXPECTED, "invalid_runtime_image_digest"),
                (pod(), OBSERVED, "invalid_image_descriptor"),
                (pod(), EXPECTED.upper(), "invalid_image_descriptor"),
                (pod(), EXPECTED + "\n", "invalid_image_descriptor"),
                (pod(), None, "invalid_image_descriptor"),
            ):
                with self.subTest(expected=expected, observed=observed):
                    with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                        worker.verify_running_image(observed, expected)
            submit.assert_not_called()
            resolve.assert_not_called()
            self.run.assert_not_called()

    def test_manifest_still_requires_a_bare_digest_before_reading(self):
        for invalid in (OBSERVED, EXPECTED + "\n", EXPECTED.upper(), EXPECTED[:-1]):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(Rejected, "^invalid_image_descriptor$"),
            ):
                worker.image_manifest(invalid)
        self.run.assert_not_called()

    def test_single_error_propagates_without_skipping_the_other_read(self):
        def read(identifier):
            if identifier == failing:
                raise error
            return RUNTIME

        for failing in (RUNTIME, EXPECTED):
            error = Rejected("ambiguous_image_platform")
            with (
                self.subTest(failing=failing),
                patch.object(worker, "image_config", side_effect=read) as resolve,
            ):
                with self.assertRaises(Rejected) as raised:
                    worker.verify_running_image(pod(), EXPECTED)
                self.assertIs(raised.exception, error)
                self.assertCountEqual(resolve.call_args_list, [call(RUNTIME), call(EXPECTED)])

    def test_runtime_error_wins_in_both_completion_orders_and_workers_join(self):
        submit = ThreadPoolExecutor.submit

        def observe(pool, function, identifier):
            future = submit(pool, function, identifier)
            futures[identifier] = future
            if identifier == first:
                future.add_done_callback(lambda _: finished.set())
            return future

        def read(identifier):
            with lock:
                threads[identifier] = current_thread()
            paired.wait()
            if identifier != first and not finished.wait(5):
                raise AssertionError("first read did not finish")
            raise errors[identifier]

        for first in (EXPECTED, RUNTIME):
            errors = {RUNTIME: Rejected("runtime"), EXPECTED: Rejected("expected")}
            paired = Barrier(2, timeout=5)
            finished = Event()
            lock = Lock()
            threads, futures = {}, {}
            with (
                self.subTest(first=first),
                patch.object(ThreadPoolExecutor, "submit", observe),
                patch.object(worker, "image_config", read),
            ):
                with self.assertRaises(Rejected) as raised:
                    worker.verify_running_image(pod(), EXPECTED)
                self.assertIs(raised.exception, errors[RUNTIME])
                self.assertEqual(set(threads), {RUNTIME, EXPECTED})
                self.assertFalse(any(thread.is_alive() for thread in threads.values()))
                for identifier, error in errors.items():
                    self.assertIs(futures[identifier].exception(timeout=0), error)

    def test_distinct_and_equal_digests_always_overlap_and_return_original_id(self):
        def read(identifier):
            paired.wait()
            return RUNTIME

        for expected in (EXPECTED, RUNTIME):
            paired = Barrier(2, timeout=5)
            with (
                self.subTest(expected=expected),
                patch.object(worker, "ThreadPoolExecutor", wraps=ThreadPoolExecutor) as pool,
                patch.object(worker, "image_config", side_effect=read) as resolve,
            ):
                self.assertEqual(worker.verify_running_image(pod(), expected), OBSERVED)
                pool.assert_called_once_with(max_workers=2)
                self.assertCountEqual(resolve.call_args_list, [call(RUNTIME), call(expected)])

    def test_equal_digest_cannot_hide_different_results(self):
        with (
            patch.object(worker, "image_config", side_effect=[RUNTIME, EXPECTED]) as resolve,
            self.assertRaisesRegex(Rejected, "^runtime_image_config_mismatch$"),
        ):
            worker.verify_running_image(pod(), RUNTIME)
        self.assertEqual(resolve.call_args_list, [call(RUNTIME), call(RUNTIME)])

    def test_repeat_rereads_both_descriptors_and_rejects_changed_content(self):
        config = canonical({"os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": ["x"]}})
        expected = "sha256:" + digest(config)
        manifest = canonical({"config": {"digest": expected}})
        runtime = "sha256:" + digest(manifest)
        content = {runtime: manifest, expected: config}

        def fetch(args, **options):
            return subprocess.CompletedProcess(args, 0, stdout=content[args[-1]])

        self.run.side_effect = fetch
        self.assertEqual(worker.verify_running_image(pod(runtime), expected), runtime)
        self.assertCountEqual(
            [c.args[0][-1] for c in self.run.call_args_list], [runtime, expected, expected]
        )
        self.run.reset_mock()
        content[expected] = b"changed"
        with self.assertRaisesRegex(Rejected, "^image_descriptor_digest_mismatch$"):
            worker.verify_running_image(pod(runtime), expected)
        self.assertCountEqual(
            [c.args[0][-1] for c in self.run.call_args_list], [runtime, expected, expected]
        )


if __name__ == "__main__":
    unittest.main()
