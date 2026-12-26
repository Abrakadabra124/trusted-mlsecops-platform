"""Synthetic outage capture and evidence checks. No serving or operator services."""

import asyncio
import inspect
import io
import unittest
from collections import OrderedDict
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import DEFAULT, Mock, call, patch

from mlsecops import monitoring
from mlsecops import security_outage_probe as probe
from mlsecops.contracts import Rejected, canonical, decode, digest
from mlsecops.monitoring_stream import Accumulator, ClosedWindow
from scripts.security_outage_packet_qualification import fixture


class CaptureFailures(unittest.IsolatedAsyncioTestCase):
    async def test_previously_captured_window_is_never_read_again(self):
        previous = Mock()
        previous.document.side_effect = AssertionError("reread previous window")
        latest = ClosedWindow(b'{"sequence":2}', (("current", True),))
        runtime = SimpleNamespace(
            task=asyncio.current_task(),
            snapshot=dict,
            _windows=OrderedDict([("z", (previous, None)), ("a", (latest, None))]),
        )
        result = await asyncio.to_thread(probe.capture, runtime)
        self.assertEqual(
            result["windows"], [{"document": {"sequence": 2}, "predictions": [["current", True]]}]
        )

    async def test_snapshot_and_latest_errors_propagate_without_fallback(self):
        windows = OrderedDict(first=(ClosedWindow(b"{}", ()), None))
        runtime = SimpleNamespace(task=asyncio.current_task(), _windows=windows, snapshot=Mock())
        failure = RuntimeError("snapshot failed")
        runtime.snapshot.side_effect = failure
        with self.assertRaises(RuntimeError) as raised:
            await asyncio.to_thread(probe.capture, runtime)
        self.assertIs(raised.exception, failure)
        runtime.snapshot = dict
        for bad, code in (
            (ClosedWindow(b"{", ()), "invalid_json"),
            (ClosedWindow(b"{}", (("bad", float("nan")),)), "invalid_json_value"),
        ):
            windows["last"] = (bad, None)
            with self.subTest(code=code), self.assertRaisesRegex(Rejected, code):
                await asyncio.to_thread(probe.capture, runtime)

    async def test_failed_submission_closes_unstarted_coroutine(self):
        runtime = SimpleNamespace(task=asyncio.current_task())
        failure = RuntimeError("loop stopped")
        with (
            patch.object(asyncio, "run_coroutine_threadsafe", side_effect=failure) as submit,
            self.assertRaises(RuntimeError) as raised,
        ):
            probe.capture(runtime)
        self.assertIs(raised.exception, failure)
        operation, loop = submit.call_args.args
        self.assertIs(loop, asyncio.get_running_loop())
        self.assertEqual(inspect.getcoroutinestate(operation), inspect.CORO_CLOSED)

    async def test_timeout_cancels_future_and_preserves_exception(self):
        runtime = SimpleNamespace(task=asyncio.current_task())
        future = Mock()
        failure = TimeoutError()
        future.result.side_effect = failure
        with (
            patch.object(asyncio, "run_coroutine_threadsafe", return_value=future) as submit,
            self.assertRaises(TimeoutError) as raised,
        ):
            probe.capture(runtime)
        submit.call_args.args[0].close()  # The test double never scheduled the coroutine.
        self.assertIs(raised.exception, failure)
        future.result.assert_called_once_with(timeout=3)
        future.cancel.assert_called_once_with()


class ProbeLimits(unittest.TestCase):
    def test_insufficient_rows_reject_before_sending(self):
        expected = {"features": [[0.1] * 6], "monitoring": {"rows": []}}
        with (
            patch.object(probe, "request") as send,
            self.assertRaisesRegex(Rejected, "validation_rows"),
        ):
            probe.cycle(1, "t", "o", None, expected, "ready")
        send.assert_not_called()

    def test_empty_then_pending_window_cannot_bypass_ten_second_deadline(self):
        row = [0.1] * len(probe.FEATURES)
        expected = {"features": [row], "monitoring": {"rows": [{"features": row}] * 999}}
        snapshots = [
            {"state": {"faults": [], "pending_windows": 0}, "windows": []},
            {"state": {"faults": [], "pending_windows": 1}, "windows": [{}]},
        ]
        with (
            patch.object(probe, "request") as send,
            patch.object(probe, "capture", side_effect=snapshots),
            patch.object(probe, "time") as clock,
            self.assertRaisesRegex(Rejected, "monitor_timeout"),
        ):
            clock.monotonic.side_effect = [1, 10.99, 11]
            probe.cycle(1, "t", "o", None, expected, "ready")
        self.assertEqual(send.call_count, 10)
        self.assertEqual(clock.sleep.call_args_list, [call(0.2)] * 10 + [call(0.05)])

    def test_delayed_ack_cannot_exceed_128_cycles(self):
        channel = Mock()
        channel.poll.return_value = None
        with (
            patch.object(probe, "cycle", return_value={}) as cycle,
            self.assertRaisesRegex(Rejected, "window_capacity"),
        ):
            probe.campaign(1, "t", "o", None, {}, channel)
        self.assertEqual(cycle.call_count, 128)
        self.assertEqual(channel.poll.call_count, 128)


class CaptureContracts(unittest.IsolatedAsyncioTestCase):
    async def test_empty_then_current_snapshot_is_detached_on_owner_loop(self):
        owner = asyncio.get_running_loop()
        state = {"reports": [], "faults": [], "pending_windows": 0}
        document = {"sequence": 1, "histograms": {"prediction": [1000]}}
        predictions = [["id", True]]
        reads = []

        def read(name, value):
            self.assertIs(asyncio.get_running_loop(), owner)
            reads.append(name)
            return value

        class Current:
            def document(self):
                return read("document", document)

            @property
            def predictions(self):
                return read("predictions", predictions)

        windows = OrderedDict()

        class Owner:
            task = asyncio.current_task()

            def snapshot(self):
                return read("snapshot", state)

            @property
            def _windows(self):
                if asyncio.get_running_loop() is not owner:
                    raise AssertionError("history read outside the owner loop")
                return windows

        runtime = Owner()
        empty = await asyncio.to_thread(probe.capture, runtime)
        self.assertEqual(empty, {"state": state, "windows": []})
        state["reports"].append({"sequence": 1})
        windows["last"] = (Current(), None)
        result = await asyncio.to_thread(probe.capture, runtime)
        self.assertEqual(reads, ["snapshot", "snapshot", "document", "predictions"])
        self.assertEqual(empty["state"]["reports"], [])
        result["state"]["reports"][0]["sequence"] = 2
        result["windows"][0]["document"]["histograms"]["prediction"][0] = 0
        result["windows"][0]["predictions"][0][1] = False
        self.assertEqual(state["reports"][0]["sequence"], 1)
        self.assertEqual(document["histograms"]["prediction"], [1000])
        self.assertEqual(predictions, [["id", True]])


class CampaignEvidence(unittest.TestCase):
    def test_twenty_full_windows_keep_every_cycle_and_serialize_only_the_latest(self):
        packet, ref, trace, golden = fixture()
        first = packet["windows"][0]
        rows = [row for batch in first["http"] for row in batch["features"]]
        expected = {
            "features": rows[:1],
            "monitoring": {"rows": [{"features": r} for r in rows[1:]]},
        }
        ref_hash = digest(canonical(ref))
        evaluator = monitoring.Evaluator(ref, ref_hash)
        windows = OrderedDict()
        responses, times, reports = [], [], []
        closed_windows = []
        for sequence in range(1, 21):
            start = sequence * 3000
            stream = Accumulator(ref, ref_hash, started_at_ms=start)
            for batch, record in enumerate(first["http"]):
                request_id = f"{sequence * 10 + batch:032x}"
                response = {**record["response"], "request_id": request_id}
                stream.add(trace, record["features"], response["predictions"], request_id)
                responses.append(response)
            closed = stream.close(sequence=sequence, ended_at_ms=start + 3000)
            closed_windows.append(closed)
            reports.append(evaluator.evaluate(closed.document()))
            responses.append(
                {
                    **first["monitor"],
                    "windows_evaluated": sequence,
                    "observations": sequence * 1000,
                    "reports": reports.copy(),
                }
            )
            times.extend([(start + 50) * 1000000, (start + 3010) * 1000000])

        def snapshot():
            closed = closed_windows[len(windows)]
            windows[closed.sha256] = (closed, None)
            return {"pending_windows": 0, "faults": []}

        serialized = []

        def count(value):
            serialized.append([len(item["predictions"]) for item in value["windows"]])
            return canonical(value)

        async def run_campaign():
            runtime = SimpleNamespace(
                task=asyncio.current_task(), snapshot=snapshot, _windows=windows
            )
            return await asyncio.to_thread(probe.campaign, 1, "t", "o", runtime, expected, channel)

        channel = Mock()
        channel.poll.side_effect = [None, None, None, {}] * 4
        with (
            patch.object(probe, "request", side_effect=responses) as send,
            patch.object(probe, "time") as clock,
            patch.object(probe, "canonical", count),
        ):
            clock.monotonic.return_value = 0
            clock.time_ns.side_effect = times
            packet["windows"] = asyncio.run(run_campaign())
        self.assertEqual(send.call_count, 220)
        self.assertEqual(clock.sleep.call_args_list, [call(0.2)] * 200)
        self.assertEqual(list(windows), [closed.sha256 for closed in closed_windows])
        # Replay the former full-history JSON round trip for the same 20 captures.
        history, previous_sizes = [], []
        for item, closed in zip(packet["windows"], closed_windows, strict=True):
            history.append({"document": closed.document(), "predictions": closed.predictions})
            previous = decode(canonical(history))
            previous_sizes.append(len(previous))
            self.assertEqual(len(previous[-1]["predictions"]), 1000)
            self.assertEqual(item["document"], previous[-1]["document"])
            self.assertEqual(item["predictions"], previous[-1]["predictions"])
        self.assertEqual((previous_sizes[-1], sum(previous_sizes)), (20, 210))
        self.assertEqual(serialized, [[1000]] * 20)

        summary = probe.security_outage_packet.verify(
            packet, reference=ref, context=trace, golden=golden, campaign=packet["campaign"]
        )
        self.assertEqual(summary["observations"], 20000)
        self.assertEqual(
            summary["phase_windows"], {"ready": 9, "outage": 5, "attempt": 5, "recover": 1}
        )
        self.assertEqual(summary["packet_sha256"], digest(canonical(packet)))


class ProbeCompletion(unittest.TestCase):
    def setUp(self):
        packet, ref, trace, golden = fixture()
        self.config = {
            "expected_campaign": packet["campaign"],
            "expected_permit": trace.permit_sha256,
        }
        self.expected = {
            "features": [packet["windows"][0]["http"][0]["features"][0]],
            "scores": [golden.score],
            "model": golden.model,
            "bundle": golden.bundle,
        }
        self.packet = packet
        self.ack = {"packet_sha256": digest(canonical(packet))}
        # Only the probe, its CLI parser and the packet verifier run here.
        self.enterContext(
            patch.multiple(
                probe,
                DIRECTORY=DEFAULT,
                candidate=DEFAULT,
                listen=DEFAULT,
                Client=DEFAULT,
                Channel=DEFAULT,
                campaign=DEFAULT,
                Worker=DEFAULT,
            )
        )
        self.session = self.enterContext(patch.object(probe.trust_session, "Session")).return_value
        self.engine = self.enterContext(patch.object(probe.serving, "Engine")).return_value
        self.enterContext(patch.object(probe.serving_http, "create_app"))
        self.enterContext(patch.object(probe.security_identity_http, "configured"))
        monitor = SimpleNamespace(runtime=object(), reference=ref)
        self.enterContext(
            patch.object(probe.load_monitoring, "session", return_value=nullcontext(monitor))
        )
        probe.Client.return_value.request.return_value = {"items": []}
        self.engine.check.return_value = {
            "ready": True,
            "model_sha256": golden.model,
            "bundle_sha256": golden.bundle,
        }
        self.engine.audit_context = trace
        self.engine.loaded = SimpleNamespace(permit_sha256=trace.permit_sha256, release_ready=False)
        probe.campaign.return_value = packet["windows"]
        self.channel = probe.Channel.return_value

    def test_candidate_failure_closes_session_and_never_sends(self):
        probe.candidate.side_effect = Rejected("candidate_unavailable")
        with self.assertRaisesRegex(Rejected, "candidate_unavailable"):
            probe.qualify(self.config, self.expected)
        self.session.close.assert_called_once_with()
        self.channel.begin.assert_not_called()

    def test_wrong_permit_or_remaining_worker_prevents_finish(self):
        self.engine.loaded.permit_sha256 = "0" * 64
        with self.assertRaisesRegex(Rejected, "candidate_binding"):
            probe.qualify(self.config, self.expected)
        probe.campaign.assert_not_called()
        self.engine.loaded.permit_sha256 = self.config["expected_permit"]
        probe.Client.return_value.request.side_effect = [{"items": []}, {"items": [{}]}]
        with self.assertRaisesRegex(Rejected, "worker_cleanup"):
            probe.qualify(self.config, self.expected)
        self.assertEqual(self.engine.close.call_count, 2)
        self.channel.begin.assert_not_called()

    def test_tampering_with_first_window_or_acknowledging_another_packet_fails(self):
        ledger = self.packet["windows"][0]["document"]
        original = ledger["prediction_ledger_sha256"]
        ledger["prediction_ledger_sha256"] = "0" * 64
        with self.assertRaisesRegex(Rejected, "primary_changed"):
            probe.qualify(self.config, self.expected)
        self.channel.begin.assert_not_called()
        ledger["prediction_ledger_sha256"] = original
        self.channel.poll.return_value = {"packet_sha256": "0" * 64}
        with self.assertRaisesRegex(Rejected, "finish_binding"):
            probe.qualify(self.config, self.expected)

    def test_finish_waits_for_matching_hash_and_keeps_packet_private(self):
        self.channel.poll.side_effect = [None, self.ack]
        with (
            patch.object(probe, "enforce"),
            patch.object(probe, "read_json", side_effect=[self.config, self.expected]),
            patch.object(probe.time, "sleep") as sleep,
            patch("sys.argv", ["probe", "--config", "config", "--request", "request"]),
            patch("sys.stdout", io.StringIO()) as output,
        ):
            self.assertEqual(probe.main(), 0)
        sleep.assert_called_once_with(0.1)
        phase, payload = self.channel.begin.call_args.args
        self.assertEqual(phase, "finish")
        self.assertEqual(payload["packet"], self.packet)
        self.assertEqual(payload["summary"]["packet_sha256"], self.ack["packet_sha256"])
        self.assertEqual(
            decode(output.getvalue()), {**payload["summary"], "worker_cleanup_verified": True}
        )


if __name__ == "__main__":
    unittest.main()
