"""Additional scheduler failures, separate from the pre-registered M13 case IDs."""

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from mlsecops.contracts import Rejected
from scripts import feedback_privacy_native as probe
from scripts.feedback_privacy_qualification import HostedFeedback


class FeedbackSchedule(HostedFeedback, unittest.TestCase):
    def test_failed_file_drains_running_peer_and_blocks_publication(self):
        for fault, reason in (
            ("capture", "controlled_capture_failure"),
            ("stdout", "feedback_privacy_output_canary"),
            ("stderr", "feedback_privacy_output_canary"),
            ("returncode", "feedback_privacy_output_contract"),
        ):
            started, draining, finished = (threading.Event() for _ in range(3))

            def reject_file(index):
                reply = {"returncode": 1, "stdout": b"", "stderr": b"feedback_rejected\n"}
                if index == 1:
                    started.set()
                    self.assertTrue(draining.wait(5))
                    finished.set()
                if index == 0:
                    self.assertTrue(started.wait(5))
                    if fault == "capture":
                        raise Rejected(reason)
                    reply[fault] = 0 if fault == "returncode" else b"d" * 32
                return reply

            class ObservedPool(ThreadPoolExecutor):
                def shutdown(pool, wait=True, **options):
                    # Keep the peer active until the caller starts draining the pool.
                    draining.set()
                    super().shutdown(wait=wait, **options)
                    self.assertTrue(wait)
                    self.assertTrue(finished.is_set())

            with (
                self.subTest(fault=fault),
                patch.object(probe, "ThreadPoolExecutor", wraps=ObservedPool) as factory,
            ):
                self.run_hosted(reject_file, failure=reason)
                factory.assert_called_once_with(max_workers=3)
                self.assertTrue(finished.is_set())
