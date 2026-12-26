"""Exercise M13 orchestration through the session, worker and final audit boundaries."""

import unittest
from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch

from mlsecops.contracts import Rejected, decode
from scripts import kube_privacy_probe as probe


@dataclass(frozen=True)
class Context:
    candidate: str = "fixture"


class Lifecycle(unittest.TestCase):
    def setUp(self):
        def replace(obj, name, **kwargs):
            return self.enterContext(patch.object(obj, name, **kwargs))

        self.root = Path(self.enterContext(TemporaryDirectory())).resolve() / "case"
        self.enterContext(patch.object(probe, "DIRECTORY", self.root))
        self.enterContext(patch.object(probe, "PHASE", "startup"))
        self.context = dict(candidate="fixture")
        self.config = dict(
            expected_campaign="c" * 32,
            proposal_reference="a" * 64,
            publisher_public="fixture",
            context=self.context,
            permit_envelope={},
            permit_public="fixture",
            kubernetes_worker=dict(
                source_revision="a" * 40, source_fingerprint="b" * 64, image_id="fixture"
            ),
        )
        self.expected = dict(
            features=[[0.1] * len(probe.FEATURES)], scores=[0.5], model="a" * 64, bundle="b" * 64
        )
        self.pods = replace(probe, "Client").return_value.request
        self.pods.side_effect = [{"items": []}, {"items": []}]
        replace(probe.security_identity_http, "configured")
        replace(probe.release_bundle, "load")
        replace(probe.audit_correlation_probe, "candidate", return_value=self.context)
        replace(probe.audit_correlation_probe, "exercise", return_value="match")
        self.receipt = dict(correlation="match")
        replace(probe.audit_evidence_probe, "retain", return_value=self.receipt)
        replace(probe.audit_snapshot, "load_packet", return_value=b"synthetic packet")
        self.send = replace(probe, "send", side_effect=[{"observed": True}, self.receipt])
        self.client_inputs = Mock()
        self.session = probe.trust_session.Session()
        replace(probe.trust_session, "Session", return_value=self.session)
        self.reader = replace(probe, "candidate")
        self.engine = MagicMock()
        self.engine.loaded.release_ready = False
        self.engine.audit_context = Context()
        self.build = replace(probe.serving, "Engine", return_value=self.engine)
        self.worker = replace(probe, "Worker")
        self.worker.return_value.binding = {"session_id": "test"}
        self.worker.return_value.observation = None
        self.http = Mock(
            side_effect=[
                (200, {"predictions": [{"score": 0.5}]}),
                (401, {}),
                (429, {}),
                (503, {}),
                (503, {}),
            ]
        )
        self.http.metrics_credential = "fixture"
        self.monitor = replace(probe.load_monitoring, "session").return_value.__enter__.return_value
        self.monitor.finish.return_value = ({}, {"status": "pass"})
        self.monitor.runtime.snapshot.return_value = {"faults": []}
        replace(probe, "valid", return_value=True)
        replace(probe, "context_matrix", return_value={})
        replace(probe, "check_clients", return_value={})
        replace(probe, "privacy_matrix", side_effect=self.privacy)
        replace(probe.monitoring_privacy_probe, "exercise", return_value={"status": "pass"})
        replace(probe, "site", side_effect=self.site)

    @contextmanager
    def site(self, engine, *, audit_export, **kwargs):
        self.assertFalse(self.session.closed)
        self.assertIs(engine, self.engine)
        engine.close.side_effect = self.build.call_args.kwargs["close_reader"]
        try:
            yield self.http
            audit_export(self.root)
        finally:
            engine.close()

    def privacy(self, request, body, check, observe):
        observe(tuple(bytes([i]) for i in range(6)))
        worker = self.build.call_args.kwargs["worker_factory"]("fixture", "image")
        worker.observation = self.worker.call_args.kwargs["observer"](worker, b"observed")
        return {"status": "pass"}

    def run_probe(self):
        return probe.qualify(self.config, self.expected, self.client_inputs)

    def test_missing_failure_record_never_exposes_transport_errors(self):
        for present in (False, True):
            if present:
                self.root.mkdir()
            with (
                self.subTest(directory=present),
                patch.object(probe, "enforce"),
                patch.object(
                    probe.worker_transport, "capture", side_effect=Rejected("fixture-secret")
                ),
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(probe.main(["--config", "config", "--request", "body"]), 1)
                self.assertNotIn("fixture-secret", output.getvalue())
                result = decode(output.getvalue().encode())
                self.assertEqual(result["status"], "fail")
                self.assertFalse(result["release_ready"])

    def test_preexisting_worker_stops_before_reader(self):
        self.pods.side_effect = [{"items": [{"name": "old"}]}]
        with self.assertRaisesRegex(Rejected, "privacy_initial_worker_present"):
            self.run_probe()
        self.reader.assert_not_called()

    def test_changed_audit_reply_rejected_and_reader_closed(self):
        self.send.side_effect = [{"observed": True}, {"correlation": "changed"}]
        with self.assertRaisesRegex(Rejected, "operator-reverified-primary-packet"):
            self.run_probe()
        self.assertTrue(self.session.closed)
        self.engine.close.assert_called_once()

    def test_stale_worker_does_not_pass_after_engine_closes(self):
        self.pods.side_effect = [{"items": []}, {"items": [{"name": "left"}]}]
        with self.assertRaisesRegex(Rejected, "final-worker-absence"):
            self.run_probe()
        self.assertTrue(self.session.closed)

    def test_closed_engine_cannot_hide_monitor_failure(self):
        self.monitor.runtime.snapshot.return_value = {"faults": ["failure"]}
        with self.assertRaisesRegex(Rejected, "privacy-monitoring-shutdown"):
            self.run_probe()
        self.assertTrue(self.session.closed)

    def test_audit_and_worker_belong_to_one_reader_lifetime(self):
        report = self.run_probe()
        self.reader.assert_called_once_with(self.config, connection_factory=self.session.connection)
        self.assertTrue(self.session.closed)
        self.engine.invalidate.assert_called_once()
        self.engine.close.assert_called_once()
        self.assertEqual([c.args[1] for c in self.send.call_args_list], ["worker", "audit"])
        self.assertEqual(len(self.client_inputs.call_args.args[0]), 9)
        self.assertEqual(len(self.send.call_args_list[0].args[3]["needles"]), 9)
        self.assertEqual(report["audit"], self.receipt)
        self.assertEqual(report["status"], "pass")
        self.assertIs(report["release_ready"], False)
