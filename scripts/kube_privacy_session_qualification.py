"""M13 engine ownership and fresh trust reads with synthetic services only."""

import time
import unittest
from unittest.mock import Mock, call, patch

import psycopg

from mlsecops import signing, storage, trust, trust_session
from mlsecops.contracts import Rejected, canonical, digest
from mlsecops.trust_targets import Target
from scripts import candidate_serving_reader_qualification as fixtures
from scripts import kube_privacy_probe as probe


class PrivacySessionLifecycle(unittest.TestCase):
    def setUp(self):
        self.session = trust_session.Session()
        self.new_session = self.enterContext(
            patch.object(trust_session, "Session", return_value=self.session)
        )
        self.enterContext(patch.object(probe, "PHASE"))
        self.enterContext(patch.object(probe, "DIRECTORY"))
        self.enterContext(patch.object(probe.security_identity_http, "configured"))
        api = self.enterContext(patch.object(probe, "Client"))
        api.return_value.request.return_value = {"items": []}
        self.enterContext(patch.object(probe.release_bundle, "load"))
        self.enterContext(patch.object(probe.audit_correlation_probe, "candidate"))
        self.reader = self.enterContext(patch.object(probe, "candidate"))
        self.monitor = self.enterContext(patch.object(probe.load_monitoring, "session"))
        self.site = self.enterContext(patch.object(probe, "site"))
        self.enterContext(patch.object(probe, "Worker"))

    def rejected(self, reason):
        config = {
            "proposal_reference": "a" * 64,
            "publisher_public": "publisher",
            "context": {},
            "permit_envelope": {},
            "permit_public": "permit",
            "expected_campaign": "c" * 32,
            "kubernetes_worker": dict.fromkeys(
                ("source_revision", "source_fingerprint", "image_id")
            ),
        }
        with self.assertRaisesRegex(Rejected, reason):
            probe.qualify(config, {"features": [[0.5] * len(probe.FEATURES)]}, Mock())
        self.new_session.assert_called_once_with()
        self.reader.assert_called_once_with(config, connection_factory=self.session.connection)
        self.assertTrue(self.session.closed)
        self.assertIsNone(self.session.current)

    def test_reader_build_failure_closes_session(self):
        self.reader.side_effect = Rejected("reader_build")
        self.rejected("reader_build")
        self.monitor.assert_not_called()

    def test_engine_build_failure_closes_session(self):
        with patch.object(probe.serving, "Engine", side_effect=Rejected("engine_build")):
            self.rejected("engine_build")
        self.monitor.assert_not_called()

    def test_monitor_start_failure_closes_session_before_site(self):
        self.monitor.return_value.__enter__.side_effect = Rejected("monitor_start")
        self.rejected("monitor_start")
        self.site.assert_not_called()

    def test_site_start_failure_closes_engine_and_session(self):
        self.site.return_value.__enter__.side_effect = Rejected("site_start")
        self.rejected("site_start")
        self.assertTrue(self.site.call_args.args[0].stopped.is_set())
        self.monitor.return_value.__exit__.assert_called_once()

    def test_request_error_closes_session_without_retry(self):
        request = self.site.return_value.__enter__.return_value
        request.side_effect = Rejected("request_failed")
        self.rejected("request_failed")
        request.assert_called_once()
        self.assertTrue(self.site.call_args.args[0].stopped.is_set())
        self.monitor.return_value.__exit__.assert_called_once()


class PrivacyTrustReads(unittest.TestCase):
    """Use the signed candidate fixture, real Engine, reader, lease and Session."""

    @classmethod
    def setUpClass(cls):
        fixtures.CandidateReaderContracts.setUpClass()
        cls.addClassCleanup(fixtures.CandidateReaderContracts.tearDownClass)

    def setUp(self):
        fixture = fixtures.CandidateReaderContracts()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        reader = fixture.reader()
        self.key = fixture.key.with_name("trust.pem")
        self.policy = fixture.policy
        self.config = {
            "context": reader.context,
            "publisher_public": reader.publisher,
            "proposal_reference": reader.reference,
            "permit_envelope": reader.permit,
            "permit_public": reader.public,
            "expected_campaign": reader.campaign,
            "expected_permit": reader.policy,
            "trust_root": signing.create_key(self.key),
        }
        self.clock = self.enterContext(patch.object(trust_session, "time")).monotonic
        self.clock.return_value = 0
        self.files = {"client.crt": digest(b"synthetic")}
        self.params = {"user": "ml_serving", "sslmode": "verify-full"}
        self.materials = self.enterContext(
            patch.object(storage, "connection_materials", return_value=(self.params, self.files))
        )
        self.connections = []
        self.events = []
        self.connect = self.enterContext(patch.object(storage, "connect", side_effect=self.open))
        self.batch = [[0.5] * len(probe.FEATURES)] * 100

    def open(self, directory, *, expected_host):
        connection = Mock(closed=False, autocommit=False)
        connection.close.side_effect = lambda: setattr(connection, "closed", True)
        connection.execute.return_value.fetchone.side_effect = self.row
        self.connections.append(connection)
        return connection

    def row(self):
        self.events.append("read")
        version = self.policy["version"]
        content = canonical(signing.sign(self.policy, "trust-policy", self.key))
        return self.config["trust_root"], version, digest(content), content, int(time.time())

    def worker(self, model, image):
        def predict(rows):
            self.events.append("predict")
            return [0.5] * len(rows)

        worker = Mock(image=image, binding={"model_sha256": digest(model)})
        worker.predict.side_effect = predict
        return worker

    def test_corrupt_second_read_drops_connection_and_fences_result(self):
        with probe._privacy_engine(self.config, self.worker) as engine:
            engine.activate()
            connection = self.connections[0]
            before = connection.execute.call_count
            good = self.row()
            connection.execute.return_value.fetchone.side_effect = [
                good,
                (*good[:2], "0" * 64, *good[3:]),
            ]
            worker = engine.worker
            with self.assertRaisesRegex(Rejected, "serving_prediction_rejected"):
                engine.predict(self.batch)
            worker.predict.assert_called_once()
            self.assertTrue(engine.generation.is_set())
            self.assertIsNone(engine.loaded)
            self.assertTrue(connection.closed)
            self.assertEqual(connection.execute.call_count - before, 2)
            self.connect.assert_called_once()

    def test_query_failure_drops_connection_without_retrying_refresh(self):
        with probe._privacy_engine(self.config, self.worker) as engine:
            engine.activate()
            connection = self.connections[0]
            before = connection.execute.call_count
            connection.execute.side_effect = psycopg.OperationalError("synthetic outage")
            with self.assertRaises(trust.Unavailable):
                engine.reader.trust.refresh()
            self.assertTrue(connection.closed)
            self.assertEqual(connection.execute.call_count - before, 1)
            self.connect.assert_called_once()

    def test_changed_role_denied_before_query_or_prediction(self):
        with probe._privacy_engine(self.config, self.worker) as engine:
            engine.activate()
            before = len(self.events)
            self.params["user"] = "ml_trainer"
            with self.assertRaisesRegex(Rejected, "serving_prediction_rejected"):
                engine.predict(self.batch)
            self.assertEqual(len(self.events), before)
            self.assertTrue(self.connections[0].closed)
            self.connect.assert_called_once()

    def test_revocation_on_reused_connection_stops_next_prediction(self):
        with probe._privacy_engine(self.config, self.worker) as engine:
            engine.activate()
            engine.predict(self.batch)
            self.policy.update(version=2, revoked_artifacts=[engine.loaded.model_sha256])
            worker = engine.worker
            with self.assertRaisesRegex(Rejected, "serving_prediction_rejected"):
                engine.predict(self.batch)
            self.assertEqual(engine.reader.trust.floor, 2)
            worker.predict.assert_called_once()
            self.connect.assert_called_once()
        self.assertTrue(self.connections[0].closed)

    def test_ten_batches_one_connection_and_twenty_ordered_reads(self):
        with probe._privacy_engine(self.config, self.worker) as engine:
            engine.activate()
            connection = self.connections[0]
            before = connection.execute.call_count
            start = len(self.events)
            for index in range(10):
                self.clock.return_value = index * 0.5
                result = engine.predict(self.batch)
                self.assertEqual(len(result["predictions"]), 100)
            self.assertEqual(self.events[start:], ["read", "predict", "read"] * 10)
            self.assertEqual(connection.execute.call_count - before, 20)
            self.assertTrue(connection.autocommit)
            pinned = call("/trust-client", expected_host=Target.PRIMARY.host)
            self.assertEqual(self.connect.call_args_list, [pinned])
            # Each read revalidates the client, plus one check after opening.
            self.assertEqual(self.materials.call_args_list, [pinned] * (before + 20 + 1))
            self.assertFalse(connection.closed)
        self.assertTrue(connection.closed)
        connection.close.assert_called_once()

    def test_expiry_and_new_credentials_replace_only_the_transport(self):
        with probe._privacy_engine(self.config, self.worker) as engine:
            engine.activate()
            self.clock.return_value = 4.999
            engine.predict(self.batch)
            self.connect.assert_called_once()
            self.clock.return_value = 5
            engine.predict(self.batch)
            self.assertEqual(len(self.connections), 2)
            self.assertTrue(self.connections[0].closed)
            self.files["client.crt"] = digest(b"rotated")
            engine.predict(self.batch)
            self.assertEqual(len(self.connections), 3)
            self.assertTrue(self.connections[1].closed)
            self.assertFalse(self.connections[2].closed)
        self.assertTrue(self.connections[2].closed)

    def test_distinct_engines_and_pinned_authorities_never_share_connections(self):
        other = {**self.config, "trust_target": Target.MODEL_REVOCATION.value}
        with probe._privacy_engine(self.config, self.worker) as first:
            first.activate()
            with probe._privacy_engine(other, self.worker) as second:
                second.activate()
                self.assertEqual(
                    self.connect.call_args_list,
                    [
                        call("/trust-client", expected_host=Target.PRIMARY.host),
                        call("/trust-client", expected_host=Target.MODEL_REVOCATION.host),
                    ],
                )
                second.close()
                self.assertTrue(self.connections[1].closed)
                self.assertFalse(self.connections[0].closed)
            first.predict(self.batch)
            self.assertEqual(len(self.connections), 2)
        self.assertTrue(self.connections[0].closed)


if __name__ == "__main__":
    unittest.main()
