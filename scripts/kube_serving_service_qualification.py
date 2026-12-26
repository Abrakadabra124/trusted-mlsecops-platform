"""Persistent serving contracts. No local cluster, SQL or container execution."""

import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import kube_resource_readback
from mlsecops.contracts import Rejected, canonical, digest, write_json
from scripts.kube_serving_runtime_qualification import PROFILE


class PersistentServing(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec("mlsecops.kube_serving_service"))
        from mlsecops import kube_serving_service
        from scripts.kube_promotion_native import configuration

        self.subject = kube_serving_service
        self.promotion = configuration(
            "/client",
            "/trust-client",
            dict(
                context={"policy": {"environment": "local-cpu"}},
                trusted_root="root",
                expected_policy="a" * 64,
                expected_serving_image=PROFILE["image_id"],
            ),
            "authority",
        )

    def test_wrong_image_unknown_promotion_fields_or_identity_cannot_form_service(self):
        for promotion in (
            {**self.promotion, "extra": True},
            {**self.promotion, "expected_serving_image": "sha256:" + "f" * 64},
            {**self.promotion, "security_audit_config": "/foreign/audit.json"},
        ):
            with self.assertRaises(Rejected):
                self.subject.configuration(promotion, PROFILE)

    def test_persistent_service_has_one_identity_and_no_promotion_or_worker_credentials(self):
        config = self.subject.configuration(self.promotion, PROFILE)
        before = canonical(self.promotion)
        config["context"]["policy"]["environment"] = "changed"
        self.assertEqual(canonical(self.promotion), before)
        config = self.subject.configuration(self.promotion, PROFILE)
        self.assertEqual(config["token_file"], "/security/service.token")
        self.assertEqual(config["identity_audit_file"], "/security/identity-audit.json")
        self.assertNotIn("security_audit_config", config)
        mapping, deployment = self.subject.documents("a" * 32, PROFILE, config)
        self.assertTrue(mapping["immutable"])
        self.assertNotIn(b'service.token":', canonical(mapping))
        self.assertEqual(deployment["spec"]["strategy"], {"type": "Recreate"})
        self.assertEqual(deployment["spec"]["replicas"], 1)
        spec = deployment["spec"]["template"]["spec"]
        self.assertEqual(spec["restartPolicy"], "Always")
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["serviceAccountName"], "serving")
        self.assertEqual(
            [
                v["persistentVolumeClaim"]["claimName"]
                for v in spec["volumes"]
                if "persistentVolumeClaim" in v
            ],
            ["security-serving"],
        )
        encoded = canonical(spec)
        self.assertNotIn(b"security-promoter", encoded)
        self.assertNotIn(b"security-trust", encoded)
        self.assertNotIn(b"security_event_provision", encoded)
        self.assertNotIn(b"/request.json", encoded)
        container = spec["containers"][0]
        self.assertEqual(
            container["command"],
            ["python", "-m", "mlsecops.serving_http", "--config", "/config.json"],
        )
        self.assertIn(b"/readyz", canonical(container["readinessProbe"]))
        self.assertIn(b"/livez", canonical(container["livenessProbe"]))
        self.assertNotIn("ports", container)
        self.assertEqual(container["resources"]["limits"]["memory"], "1Gi")
        for initializer in spec["initContainers"]:
            self.assertFalse({"startupProbe", "readinessProbe", "livenessProbe"} & set(initializer))
        initializer = next(c for c in spec["initContainers"] if c["name"] == "http-audit-directory")
        self.assertEqual(initializer["volumeMounts"], [{"name": "scratch", "mountPath": "/tmp"}])

    def test_restart_never_starts_replacement_before_owned_processes_are_gone(self):
        config = self.subject.configuration(self.promotion, PROFILE)
        document = self.subject.documents("a" * 32, PROFILE, config)[1]
        key = self.subject.kube_storage.reference(document)
        marker = dict(
            workspace_id="a" * 32,
            profile=PROFILE,
            config=config,
            resources={key: "deployment-owned"},
            ready=True,
        )
        events = []

        def scale(state, current, previous, desired):
            self.assertIs(current, marker)
            events.append((previous, desired))

        def empty(state):
            self.assertEqual(events, [(1, 0)])
            events.append("empty")

        with (
            patch.object(self.subject, "validate", return_value=marker),
            patch.object(
                self.subject, "pod", return_value={"metadata": {"uid": "old", "name": "pod"}}
            ),
            patch.object(self.subject, "set_replicas", side_effect=scale),
            patch.object(self.subject, "wait_empty", side_effect=empty),
            patch.object(self.subject, "wait_live", return_value="new"),
            patch.object(self.subject.kube_security_events, "save"),
        ):
            self.assertEqual(self.subject.restart("state"), {"before": "old", "after": "new"})
        self.assertEqual(events, [(1, 0), "empty", (0, 1)])
        self.assertTrue(marker["ready"])

    def test_stuck_shutdown_keeps_marker_incomplete_and_never_starts_another_replica(self):
        marker = {"ready": True}
        with (
            patch.object(self.subject, "validate", return_value=marker),
            patch.object(
                self.subject, "pod", return_value={"metadata": {"uid": "old", "name": "pod"}}
            ),
            patch.object(self.subject, "set_replicas") as scale,
            patch.object(self.subject, "wait_empty", side_effect=Rejected("cleanup_deadline")),
            patch.object(self.subject, "wait_live") as wait,
            patch.object(self.subject.kube_security_events, "save"),
            self.assertRaisesRegex(Rejected, "cleanup_deadline"),
        ):
            self.subject.restart("state")
        scale.assert_called_once_with("state", marker, 1, 0)
        wait.assert_not_called()
        self.assertFalse(marker["ready"])

    def test_readback_refuses_a_replacement_during_execution(self):
        for after in ("owned", "foreign"):
            with (
                patch.object(self.subject, "validate", return_value={}),
                patch.object(
                    self.subject,
                    "pod",
                    side_effect=[
                        {"metadata": {"name": "pod", "uid": uid}} for uid in ("owned", after)
                    ],
                ),
                patch.object(
                    self.subject, "kubectl", return_value=SimpleNamespace(stdout=b'{"safe":true}')
                ),
            ):
                if after == "owned":
                    self.assertEqual(self.subject.execute("state", "code"), {"safe": True})
                else:
                    with self.assertRaisesRegex(Rejected, "pod_changed"):
                        self.subject.execute("state", "code")

    def test_large_audit_readback_remains_bounded(self):
        with (
            patch.object(self.subject, "validate", return_value={}),
            patch.object(
                self.subject, "pod", return_value={"metadata": {"name": "pod", "uid": "owned"}}
            ),
            patch.object(
                self.subject,
                "kubectl",
                return_value=SimpleNamespace(stdout=canonical({"projection": "a" * 70000})),
            ) as api,
        ):
            self.assertEqual(len(self.subject.execute("state", "code")["projection"]), 70000)
            api.return_value = SimpleNamespace(
                stdout=canonical({"projection": "a" * self.subject.READBACK_BYTES})
            )
            with self.assertRaises(Rejected):
                self.subject.execute("state", "code")

    def test_scale_uses_uid_and_resource_version_but_accepts_next_server_version(self):
        config = self.subject.configuration(self.promotion, PROFILE)
        document = self.subject.documents("a" * 32, PROFILE, config)[1]
        key = self.subject.kube_storage.reference(document)
        marker = dict(
            workspace_id="a" * 32, profile=PROFILE, config=config, resources={key: "owned"}
        )
        observed = copy.deepcopy(document)
        observed["metadata"].update(uid="owned", resourceVersion="17")

        def replace(state, arguments, value):
            self.assertEqual(arguments, ["replace", "-f", "-", "-o", "json"])
            self.assertEqual(value["metadata"]["uid"], "owned")
            self.assertEqual(value["metadata"]["resourceVersion"], "17")
            self.assertEqual(value["spec"]["replicas"], 0)
            result = copy.deepcopy(value)
            result["metadata"]["resourceVersion"] = "18"
            return SimpleNamespace(stdout=canonical(result))

        with (
            patch.object(self.subject.kube_storage, "get", return_value=observed),
            patch.object(self.subject, "kubectl", side_effect=replace),
        ):
            self.subject.set_replicas("state", marker, 1, 0)
        for changed in (
            {**observed, "metadata": {**observed["metadata"], "uid": "foreign"}},
            {**observed, "metadata": {**observed["metadata"], "resourceVersion": None}},
            {**observed, "spec": {**observed["spec"], "replicas": 2}},
        ):
            with (
                patch.object(self.subject.kube_storage, "get", return_value=changed),
                patch.object(self.subject, "kubectl") as api,
                self.assertRaises(Rejected),
            ):
                self.subject.set_replicas("state", marker, 1, 0)
            api.assert_not_called()

    def test_live_old_pod_or_worker_blocks_replacement_until_deadline(self):
        for pods, jobs in (([{}], []), ([], [{}])):
            with (
                patch.object(
                    self.subject,
                    "kubectl",
                    side_effect=[
                        SimpleNamespace(stdout=canonical({"items": pods})),
                        SimpleNamespace(stdout=canonical({"items": jobs})),
                    ],
                ),
                patch.object(self.subject.time, "monotonic", side_effect=[0, 46]),
                self.assertRaisesRegex(Rejected, "cleanup_deadline"),
            ):
                self.subject.wait_empty("state")
        with patch.object(
            self.subject, "kubectl", return_value=SimpleNamespace(stdout=b'{"items":[]}')
        ):
            self.subject.wait_empty("state")

    def test_corrupt_marker_or_audit_identity_never_reaches_cluster_mutation(self):
        config = self.subject.configuration(self.promotion, PROFILE)
        marker = dict(
            schema_version=1,
            ready=True,
            workspace_id="a" * 32,
            profile=PROFILE,
            config=config,
            config_sha256=digest(canonical(config)),
            audit_pin="b" * 64,
            resources={},
        )
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            target = state / "kubernetes-serving-service/resources.json"
            for field, value, reason in (
                ("ready", False, "marker"),
                ("workspace_id", "c" * 32, "marker"),
                ("config_sha256", "d" * 64, "marker"),
                ("audit_pin", "e" * 64, "audit_pin"),
                ("resources", {}, "inventory"),
            ):
                write_json(target, {**marker, field: value})
                with (
                    patch.object(self.subject, "workspace_id", return_value="a" * 32),
                    patch.object(
                        self.subject.kube_security_events,
                        "validate",
                        return_value={"pins": {"serving": "b" * 64}},
                    ),
                    patch.object(self.subject, "kubectl") as api,
                    patch.object(kube_resource_readback, "kubectl") as batch,
                    patch.object(self.subject.kube_storage, "get") as single,
                    self.subTest(field=field),
                    self.assertRaisesRegex(Rejected, f"^kube_serving_service_{reason}$"),
                ):
                    self.subject.validate(state)
                api.assert_not_called()
                batch.assert_not_called()
                single.assert_not_called()

    def test_missing_or_changed_marker_never_adopts_or_restarts_service(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            with (
                patch.object(self.subject, "kubectl") as api,
                self.assertRaises(Rejected),
            ):
                self.subject.restart(state)
            api.assert_not_called()

    def prepare_validation(self, *, suspended=False):
        config = self.subject.configuration(self.promotion, PROFILE)
        self.observed = list(self.subject.documents("a" * 32, PROFILE, config))
        for document in self.observed:
            document["metadata"]["uid"] = "owned-" + document["kind"]
        self.marker = dict(
            schema_version=1,
            ready=not suspended,
            workspace_id="a" * 32,
            profile=PROFILE,
            config=config,
            config_sha256=digest(canonical(config)),
            audit_pin="b" * 64,
            resources={
                self.subject.kube_storage.reference(d): d["metadata"]["uid"] for d in self.observed
            },
        )
        if suspended:
            self.marker["handoff"] = "c" * 32
            self.observed[1]["spec"]["replicas"] = 0
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        write_json(self.state / "kubernetes-serving-service/resources.json", self.marker)
        self.enterContext(patch.object(self.subject, "workspace_id", return_value="a" * 32))
        self.enterContext(
            patch.object(
                self.subject.kube_security_events,
                "validate",
                return_value={"pins": {"serving": "b" * 64}},
            )
        )

        def read_batch(state, arguments, request):
            self.assertEqual(state, self.state)
            self.assertEqual(arguments, ["get", "-f", "-", "-o", "json"])
            self.assertEqual(
                [item["kind"] for item in request["items"]], ["ConfigMap", "Deployment"]
            )
            result = {"apiVersion": "v1", "kind": "List", "items": self.observed[::-1]}
            return SimpleNamespace(stdout=canonical(result))

        self.batch = self.enterContext(
            patch.object(kube_resource_readback, "kubectl", side_effect=read_batch)
        )
        self.single = self.enterContext(
            patch.object(
                self.subject.kube_storage,
                "get",
                side_effect=AssertionError("unexpected single GET"),
            )
        )
        self.api = self.enterContext(patch.object(self.subject, "kubectl"))

    def test_reversed_batch_checks_both_uids_and_specs_in_request_order(self):
        self.prepare_validation()
        mapping, deployment = self.observed
        for target, change, reason in (
            (mapping["metadata"], {"uid": "other"}, "identity_changed:ConfigMap"),
            (mapping["data"], {"config.json": "{}"}, "drift:ConfigMap"),
            (deployment["metadata"], {"uid": "other"}, "identity_changed:Deployment"),
            (deployment["spec"], {"replicas": 0}, "drift:Deployment"),
            (
                deployment["spec"]["template"]["spec"],
                {"serviceAccountName": "other"},
                "drift:Deployment",
            ),
        ):
            with (
                self.subTest(reason=reason, change=change),
                patch.dict(target, change),
                self.assertRaisesRegex(Rejected, f"^cluster_storage_resource_{reason}/"),
            ):
                self.subject.validate(self.state)
        mapping["data"]["config.json"] = "{}"
        deployment["metadata"]["uid"] = "other"
        with self.assertRaisesRegex(Rejected, "^cluster_storage_resource_drift:ConfigMap/"):
            self.subject.validate(self.state)

    def test_failed_batch_cannot_reuse_previous_validation_or_retry_individually(self):
        self.prepare_validation()
        self.assertEqual(self.subject.validate(self.state), self.marker)
        self.batch.assert_called_once()
        self.batch.side_effect = Rejected("kubernetes_request_failed:get:not_found")
        with self.assertRaisesRegex(Rejected, "^kubernetes_request_failed:get:not_found$"):
            self.subject.validate(self.state)
        self.assertEqual(self.batch.call_count, 2)
        self.single.assert_not_called()
        self.api.assert_not_called()

    def test_incomplete_or_duplicate_batch_is_rejected_without_single_reads(self):
        self.prepare_validation()
        mapping, deployment = self.observed
        for items in ([mapping], [deployment], [mapping, mapping]):
            self.observed = items
            with (
                self.subTest(kinds=[item["kind"] for item in items]),
                self.assertRaisesRegex(Rejected, "^kube_resource_readback_inventory$"),
            ):
                self.subject.validate(self.state)
        self.single.assert_not_called()
        self.api.assert_not_called()

    def test_restart_reads_both_resources_again_after_scaling(self):
        self.prepare_validation()
        mapping, deployment = self.observed
        deployment["metadata"]["resourceVersion"] = "17"

        def get_current(state, document):
            self.assertEqual(document["kind"], "Deployment")
            return copy.deepcopy(deployment)

        def replace(state, arguments, value):
            self.assertEqual(arguments, ["replace", "-f", "-", "-o", "json"])
            self.assertEqual(
                value["metadata"]["resourceVersion"], deployment["metadata"]["resourceVersion"]
            )
            deployment["spec"]["replicas"] = value["spec"]["replicas"]
            deployment["metadata"]["resourceVersion"] = str(
                int(value["metadata"]["resourceVersion"]) + 1
            )
            if value["spec"]["replicas"] == 1:
                mapping["metadata"]["uid"] = "replaced"
            return SimpleNamespace(stdout=canonical(deployment))

        self.single.side_effect = get_current
        self.api.side_effect = replace
        with (
            patch.object(self.subject, "pod", return_value={"metadata": {"uid": "old"}}),
            patch.object(self.subject, "wait_empty"),
            patch.object(self.subject, "wait_live", return_value="new"),
            self.assertRaisesRegex(
                Rejected, "^cluster_storage_resource_identity_changed:ConfigMap/"
            ),
        ):
            self.subject.restart(self.state)
        self.assertEqual(self.batch.call_count, 2)
        self.assertEqual(self.single.call_count, 2)
        self.assertEqual(self.api.call_count, 2)

    def test_suspended_validation_requires_matching_ticket_and_zero_owned_replicas(self):
        self.prepare_validation(suspended=True)
        for nonce in (None, "d" * 32, "c" * 31, True, "g" * 32):
            with self.subTest(nonce=nonce), self.assertRaisesRegex(Rejected, "marker"):
                self.subject.validate(self.state, suspended=nonce)
        self.batch.assert_not_called()
        self.assertEqual(self.subject.validate(self.state, suspended="c" * 32), self.marker)
        self.batch.assert_called_once()
        self.observed[1]["spec"]["replicas"] = 1
        with self.assertRaisesRegex(Rejected, "^cluster_storage_resource_drift:Deployment/"):
            self.subject.validate(self.state, suspended="c" * 32)
        self.assertEqual(self.batch.call_count, 2)
        self.api.assert_not_called()

    def test_bootstrap_checks_existing_audit_before_creating_any_service(self):
        with (
            patch.object(
                self.subject.kube_security_events, "validate", side_effect=Rejected("audit_missing")
            ),
            patch.object(self.subject, "kubectl") as api,
            self.assertRaisesRegex(Rejected, "audit_missing"),
        ):
            self.subject.bootstrap(Path("unused"), PROFILE, self.promotion)
        api.assert_not_called()

    def test_no_public_listener_or_alternative_credential_paths(self):
        config = self.subject.configuration(self.promotion, PROFILE)
        for field, value in (
            ("token_file", "/tmp/token"),
            ("identity_audit_file", "/security/audit.json"),
            ("audit_directory", "/audit/state"),
            ("kubernetes_worker", {**PROFILE, "image_id": "sha256:" + "e" * 64}),
        ):
            changed = copy.deepcopy(config)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.subject.documents("a" * 32, PROFILE, changed)


if __name__ == "__main__":
    unittest.main()
