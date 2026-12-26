"""Operator ownership boundaries, without Docker, Kubernetes or SQL execution."""

import copy
import importlib.util
import io
import runpy
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import kube_resource_readback, kube_storage, signing
from mlsecops import kube_security_resources as resources
from mlsecops.contracts import Rejected, canonical, decode, digest, read_json, write_json


class AuditOperator(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec("mlsecops.kube_security_events"))
        from mlsecops import kube_security_events

        self.subject = kube_security_events
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.marker = {"resources": {}}
        self.workspace = "a" * 32
        self.document = resources.base_resources(self.workspace)[0]

    def test_creation_never_adopts_existing_resource_and_checks_recorded_uid(self):
        observed = {
            **copy.deepcopy(self.document),
            "metadata": {**self.document["metadata"], "uid": "owned"},
        }
        with (
            patch.object(kube_storage, "get", return_value=observed),
            patch.object(self.subject, "kubectl") as api,
        ):
            with self.assertRaisesRegex(Rejected, "unowned"):
                self.subject.create("state", self.directory, self.marker, self.document)
            api.assert_not_called()
        with (
            patch.object(kube_storage, "get", return_value=None),
            patch.object(
                self.subject, "kubectl", return_value=SimpleNamespace(stdout=canonical(observed))
            ) as api,
        ):
            self.assertEqual(
                self.subject.create("state", self.directory, self.marker, self.document), observed
            )
            api.assert_called_once()
        key = kube_storage.reference(self.document)
        self.assertEqual(self.marker["resources"][key], "owned")
        with (
            patch.object(kube_storage, "get", return_value=observed),
            patch.object(self.subject, "kubectl") as api,
        ):
            self.subject.create("state", self.directory, self.marker, self.document)
            api.assert_not_called()
        for changed in (None, {**observed, "metadata": {**observed["metadata"], "uid": "foreign"}}):
            with (
                patch.object(kube_storage, "get", return_value=changed),
                self.assertRaises(Rejected),
            ):
                self.subject.create("state", self.directory, self.marker, self.document)

    def test_service_ip_is_bound_to_owned_service_and_ipv4_only(self):
        service = next(
            d for d in resources.base_resources(self.workspace) if d["kind"] == "Service"
        )
        service["metadata"]["uid"] = "service-owned"
        service["spec"].update(
            clusterIP="10.96.0.10", clusterIPs=["10.96.0.10"], ipFamilies=["IPv4"]
        )
        self.marker["resources"][kube_storage.reference(service)] = "service-owned"
        with patch.object(kube_storage, "get", return_value=service):
            self.assertEqual(
                self.subject.service_address("state", self.workspace, self.marker), "10.96.0.10"
            )
        for field, value in (
            ("clusterIP", "8.8.8.8"),
            ("clusterIPs", ["10.96.0.11"]),
            ("ipFamilies", ["IPv6"]),
            ("externalIPs", ["8.8.8.8"]),
        ):
            changed = copy.deepcopy(service)
            changed["spec"][field] = value
            with (
                patch.object(kube_storage, "get", return_value=changed),
                self.assertRaises(Rejected),
            ):
                self.subject.service_address("state", self.workspace, self.marker)

    def test_pvc_binding_and_backing_volume_identity_are_not_inferred_from_name(self):
        claim = next(
            d
            for d in resources.base_resources(self.workspace)
            if d["kind"] == "PersistentVolumeClaim"
        )
        observed = copy.deepcopy(claim)
        observed["metadata"]["uid"] = "claim-owned"
        observed["spec"]["volumeName"] = "pv-owned"
        observed["status"] = {"phase": "Bound"}
        volume = {
            "metadata": {"uid": "volume-owned"},
            "spec": {
                "persistentVolumeReclaimPolicy": "Retain",
                "storageClassName": resources.CLASS,
                "claimRef": {
                    "uid": "claim-owned",
                    "name": claim["metadata"]["name"],
                    "namespace": claim["metadata"]["namespace"],
                },
                "hostPath": {"path": "/owned/volume"},
            },
        }
        with patch.object(kube_storage, "get", side_effect=[observed, volume]):
            result = self.subject.volume("state", claim, "claim-owned")
        self.assertEqual(result["uid"], "volume-owned")
        for field, value in (
            ("persistentVolumeReclaimPolicy", "Delete"),
            ("storageClassName", "foreign"),
            ("claimRef", {"uid": "foreign"}),
        ):
            changed = copy.deepcopy(volume)
            changed["spec"][field] = value
            with (
                patch.object(kube_storage, "get", side_effect=[observed, changed]),
                self.assertRaises(Rejected),
            ):
                self.subject.volume("state", claim, "claim-owned")
        for changed in (
            None,
            {**observed, "status": {"phase": "Pending"}},
            {**observed, "spec": claim["spec"]},
        ):
            with (
                patch.object(kube_storage, "get", return_value=changed),
                self.assertRaises(Rejected),
            ):
                self.subject.volume("state", claim, "claim-owned")

    def test_private_pod_refuses_extra_env_host_access_or_ephemeral_container(self):
        expected = resources.runtime_spec("pinned-image", "collector")
        self.subject.pod_spec(expected, copy.deepcopy(expected))
        changes = []
        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            changed = copy.deepcopy(expected)
            changed[flag] = True
            changes.append(changed)
        changed = copy.deepcopy(expected)
        changed["ephemeralContainers"] = [{"name": "foreign"}]
        changes.append(changed)
        for collection in ("containers", "initContainers"):
            for field, value in (
                ("env", [{"name": "PYTHONPATH", "value": "/tmp"}]),
                ("envFrom", [{"secretRef": {"name": "foreign"}}]),
                ("volumeDevices", [{"name": "foreign"}]),
                ("lifecycle", {"postStart": {"exec": {"command": ["false"]}}}),
            ):
                changed = copy.deepcopy(expected)
                changed[collection][0][field] = value
                changes.append(changed)
        for changed in changes:
            with self.assertRaises(Rejected):
                self.subject.pod_spec(expected, changed)


class AuditBootstrap(unittest.TestCase):
    setUp = AuditOperator.setUp  # Reuse fixture setup without rediscovering its tests.

    def world(self):
        self.objects, self.creates, self.deletes = {}, [], []
        self.reads, self.batch_edits = [], {}
        self.profile = {"image": "pinned@sha256:" + "b" * 64, "image_id": "sha256:" + "b" * 64}
        self.root_key = signing.create_key(self.directory / "root.pem")
        self.context = dict(environment="local-cpu", initial_root=self.root_key, policy="c" * 64)
        self.bad_code = self.bad_owner = self.bad_report = self.fail_kind = False
        self.denied_deletes = ()
        self.pods_override = None

        def lookup(document):
            return copy.deepcopy(self.objects.get(kube_storage.reference(document)))

        def get(state, document):
            if document["kind"] in ("Service", "PersistentVolumeClaim", "PersistentVolume"):
                self.reads.append(document["kind"])
            return lookup(document)

        def kubectl(state, arguments, document=None, **options):
            if arguments == ["get", "-f", "-", "-o", "name", "--ignore-not-found"]:
                names = [
                    f"{item['kind']}/{item['metadata']['name']}\n"
                    for item in document["items"]
                    if kube_storage.reference(item) in self.objects
                ]
                return SimpleNamespace(stdout="".join(names).encode())
            if arguments == ["get", "-f", "-", "-o", "json"]:
                requested = document["items"]
                self.reads.append({kube_storage.reference(item) for item in requested})
                items = [lookup(item) for item in reversed(requested)]
                for kind, edit in self.batch_edits.items():
                    if all(item["kind"] == kind for item in requested):
                        edit(items)
                return SimpleNamespace(
                    stdout=canonical({"apiVersion": "v1", "kind": "List", "items": items})
                )
            operation = arguments[0]
            if operation == "create":
                if document["kind"] == "Job":
                    prefix = "Job/" + document["metadata"]["namespace"] + "/"
                    self.assertFalse(any(key.startswith(prefix) for key in self.objects))
                if document["kind"] == self.fail_kind:
                    raise Rejected("test_create_failure")
                observed = copy.deepcopy(document)
                observed["metadata"]["uid"] = "owned-" + str(len(self.creates))
                key = kube_storage.reference(observed)
                self.creates.append(key)
                if document["kind"] == "Service":
                    observed["spec"].update(
                        clusterIP="10.96.0.10", clusterIPs=["10.96.0.10"], ipFamilies=["IPv4"]
                    )
                if document["kind"] == "PersistentVolumeClaim":
                    name = (
                        "pv-"
                        + document["metadata"]["namespace"]
                        + "-"
                        + document["metadata"]["name"]
                    )
                    observed["spec"]["volumeName"] = name
                    observed["status"] = {"phase": "Bound"}
                    self.objects["PersistentVolume/_/" + name] = {
                        "apiVersion": "v1",
                        "kind": "PersistentVolume",
                        "metadata": {"name": name, "uid": name + "-uid"},
                        "spec": {
                            "persistentVolumeReclaimPolicy": "Retain",
                            "storageClassName": resources.CLASS,
                            "claimRef": {
                                "uid": observed["metadata"]["uid"],
                                "name": document["metadata"]["name"],
                                "namespace": document["metadata"]["namespace"],
                            },
                        },
                    }
                if document["kind"] == "Deployment":
                    # Both live readers must see a fully populated, read-only inventory.
                    namespace = observed["metadata"]["namespace"]
                    self.objects[f"ReplicaSet/{namespace}/owned-rs"] = {
                        "metadata": {
                            "uid": "rs-owned",
                            "ownerReferences": [
                                {
                                    "uid": observed["metadata"]["uid"],
                                    "kind": "Deployment",
                                    "controller": True,
                                }
                            ],
                        },
                    }
                self.objects[key] = observed
                return SimpleNamespace(stdout=canonical(observed))
            if operation == "delete":
                key = "/".join((arguments[1], arguments[arguments.index("-n") + 1], arguments[2]))
                self.deletes.append(key)
                if key.startswith(self.denied_deletes):
                    raise Rejected(key)
                del self.objects[key]
            elif operation == "rollout":
                pass
            elif operation == "logs":
                return SimpleNamespace(stdout=canonical(self.report))
            elif operation == "get":
                namespace = arguments[arguments.index("-n") + 1]
                deployment = next(
                    v
                    for v in self.objects.values()
                    if v.get("kind") == "Deployment" and v["metadata"]["namespace"] == namespace
                )
                pod = {
                    "metadata": {
                        "name": "owned-pod",
                        "uid": "pod-owned",
                        "ownerReferences": [
                            {
                                "name": "owned-rs",
                                "uid": "rs-owned",
                                "kind": "ReplicaSet",
                                "controller": True,
                            }
                        ],
                    },
                    "spec": copy.deepcopy(deployment["spec"]["template"]["spec"]),
                    "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                }
                return SimpleNamespace(
                    stdout=canonical(
                        {"items": [pod] if self.pods_override is None else self.pods_override(pod)}
                    )
                )
            else:
                raise AssertionError(operation)
            return SimpleNamespace(stdout=b"")

        def wait(state, namespace, name, timeout):
            job = self.objects[f"Job/{namespace}/{name}"]
            config = self.objects[f"ConfigMap/{namespace}/{name}"]
            value = decode(config["data"]["provision.json"].encode())
            self.report = {
                key: value[key]
                for key in ("schema_version", "role", "producer_id", "registry_sha256")
            }
            self.report.update(
                state_sha256=digest(value["producer_id"].encode()), release_ready=False
            )
            if self.bad_report:
                self.report["role"] = "foreign"
            pod = {
                "metadata": {
                    "name": "job-pod",
                    "ownerReferences": [
                        {"uid": "foreign" if self.bad_owner else job["metadata"]["uid"]}
                    ],
                },
                "spec": copy.deepcopy(job["spec"]["template"]["spec"]),
                "status": {
                    "containerStatuses": [
                        {"state": {"terminated": {"exitCode": 1 if self.bad_code else 0}}}
                    ]
                },
            }
            return {"type": "Complete"}, pod, 0.01

        for module, name, replacement in (
            (kube_storage, "get", get),
            (kube_resource_readback, "kubectl", kubectl),
            (self.subject, "kubectl", kubectl),
            (self.subject, "wait_job", wait),
            (self.subject, "verify_running_image", lambda *_: None),
            (self.subject, "workspace_id", lambda _: self.workspace),
            (self.subject, "image_profile", lambda *_: self.profile),
            (kube_storage, "validate", lambda _: {}),
            (self.subject.kube_trust, "validate", lambda _: {}),
        ):
            self.enterContext(patch.object(module, name, replacement))

    def bootstrap(self):
        return self.subject.bootstrap(self.directory, self.directory, **self.context)

    def state_marker(self, changed=None):
        path = self.subject.directory(self.directory) / "resources.json"
        marker = read_json(path)
        if changed is not None:
            changed(marker)
            write_json(path, marker)
        return marker

    def test_provision_starts_disjoint_pairs_before_wait_and_serializes_receipts(self):
        self.world()
        roles = ("collector", "trust", "promoter", "serving")
        wait_job = self.subject.wait_job
        waited = []

        def observe(state, namespace, name, timeout):
            role = roles[len(waited)]
            batch = roles[:2] if len(waited) < 2 else roles[2:]
            jobs = [key for key in self.objects if key.startswith("Job/")]
            self.assertEqual(
                [key.split("/")[1] for key in jobs], [resources.identity(r)[0] for r in batch]
            )
            self.assertEqual(len(self.deletes), 0 if len(waited) < 2 else 4)
            marker = self.state_marker()
            self.assertEqual(set(marker["pins"]), set(waited))
            self.assertEqual(set(marker["volumes"]), set(waited))
            for key in jobs:
                self.assertEqual(marker["resources"][key], self.objects[key]["metadata"]["uid"])
            job = self.objects[f"Job/{namespace}/{name}"]
            self.assertEqual((timeout, job["spec"]["activeDeadlineSeconds"]), (120, 120))
            self.assertEqual(namespace, resources.identity(role)[0])
            self.assertEqual(
                job["spec"]["template"]["spec"],
                resources.provision_spec(self.profile["image"], role, name),
            )
            result = wait_job(state, namespace, name, timeout)
            self.assertEqual(self.report["role"], role)
            waited.append(role)
            return result

        with (
            patch.object(self.subject, "wait_job", observe),
            patch.object(self.subject, "kubectl", wraps=self.subject.kubectl) as api,
            patch.object(self.subject, "verify_running_image") as images,
        ):
            marker = self.bootstrap()
        self.assertEqual(tuple(waited), roles)
        self.assertEqual(len({v["uid"] for v in marker["volumes"].values()}), 4)
        self.assertEqual(
            [call.args[1] for call in api.call_args_list if call.args[1][0] == "logs"],
            [
                [
                    "logs",
                    "job-pod",
                    "-c",
                    "worker",
                    "-n",
                    resources.identity(r)[0],
                    "--limit-bytes=4097",
                ]
                for r in roles
            ],
        )
        self.assertEqual(
            [
                call.args[1]
                for call in images.call_args_list
                if call.args[0]["metadata"]["name"] == "job-pod"
            ],
            [self.profile["image_id"]] * 4,
        )

    def test_bootstrap_records_real_materials_public_pins_owned_resources_and_exact_retry(self):
        self.world()
        marker = self.bootstrap()
        self.assertTrue(marker["ready"])
        self.assertEqual(set(marker["pins"]), set(resources.ROLES))
        self.assertEqual(len(self.deletes), 8)
        self.assertFalse(any(k.startswith(("Job/", "ConfigMap/")) for k in marker["resources"]))
        before = canonical(marker), list(self.creates)
        self.assertEqual(self.bootstrap(), marker)
        self.assertEqual(before, (canonical(self.state_marker()), self.creates))
        for changed in (
            {"profile": {}},
            {"environment": "other"},
            {"initial_root": "foreign"},
            {"authority_root": "foreign"},
        ):
            with self.assertRaises(Rejected):
                self.subject.validate(self.directory, **changed)

    def test_rotated_profile_retains_anchor_and_requires_owned_signed_config(self):
        from scripts import kube_observer_profile_qualification as profiles

        fixture = profiles.ObserverProfile()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.world()
        self.context["initial_root"] = fixture.fx.old_public
        marker = self.bootstrap()
        marker["observer"] = fixture.created()
        mapping = self.subject.kube_observer_profile.mapping(
            self.workspace, marker["observer"], marker["context"]
        )
        self.subject.create(self.directory, self.subject.directory(self.directory), marker, mapping)
        document = self.subject.runtime(marker, "trust")
        key = kube_storage.reference(document)
        document["metadata"]["uid"] = marker["resources"][key]
        self.objects[key] = document
        self.subject.save(self.subject.directory(self.directory), marker)
        created = list(self.creates)
        for root in (fixture.fx.old_public, fixture.fx.new_public):
            self.assertEqual(self.subject.validate(self.directory, authority_root=root), marker)
        self.assertEqual(marker["context"]["initial_root"], fixture.fx.old_public)
        with self.assertRaises(Rejected):
            self.subject.validate(self.directory, initial_root=fixture.fx.new_public)
        changed = copy.deepcopy(marker)
        changed["observer"]["rotations"][0]["package"]["acceptance"]["signatures"] = []
        self.subject.save(self.subject.directory(self.directory), changed)
        with self.assertRaises(Rejected):
            self.subject.validate(self.directory)
        self.subject.save(self.subject.directory(self.directory), marker)
        self.objects[kube_storage.reference(mapping)]["metadata"]["uid"] = "foreign"
        with self.assertRaises(Rejected):
            self.subject.validate(self.directory)
        self.assertEqual(created, self.creates)

    def test_validate_rejects_changes_only_in_fresh_volume_batches(self):
        self.world()
        self.bootstrap()
        pvc, pv = "PersistentVolumeClaim", "PersistentVolume"

        def duplicate_volume(claims):
            claims[0]["spec"]["volumeName"] = claims[1]["spec"]["volumeName"]

        for kind, error, edit in (
            (pvc, "resource_identity_changed", lambda xs: xs[0]["metadata"].update(uid="other")),
            (pvc, "volume_unbound", lambda xs: xs[0]["status"].update(phase="Pending")),
            (pvc, "readback_duplicate_request", duplicate_volume),
            (pv, "volume_changed", lambda xs: xs[0]["metadata"].update(uid="other")),
            (pv, "volume_binding", lambda xs: xs[0]["spec"]["claimRef"].update(uid="other")),
            (pvc, "readback_inventory", lambda xs: xs.pop()),
            (pv, "readback_inventory", lambda xs: xs.append(xs[0])),
        ):
            self.batch_edits = {kind: edit}
            with (
                self.subTest(kind=kind, error=error),
                patch.object(self.subject, "live") as live,
                self.assertRaisesRegex(Rejected, error),
            ):
                self.subject.validate(self.directory)
            live.assert_not_called()

    def test_validate_rereads_four_claims_then_their_volumes_on_every_call(self):
        self.world()
        marker = self.bootstrap()
        inventory = set(marker["resources"])
        claims = {key for key in inventory if key.startswith("PersistentVolumeClaim/")}
        volumes = {
            "PersistentVolume/_/" + self.objects[key]["spec"]["volumeName"] for key in claims
        }
        self.assertEqual((len(claims), len(volumes)), (4, 4))
        self.reads.clear()
        for _ in range(2):
            self.assertEqual(self.subject.validate(self.directory), marker)
        self.assertEqual(self.reads, [inventory, "Service", claims, volumes] * 2)

    def test_validate_overlaps_fresh_pod_reads_and_checks_readiness_on_retry(self):
        self.world()
        marker = self.bootstrap()
        api = self.subject.kubectl
        paired = threading.Barrier(2, timeout=5)
        lock = threading.Lock()
        seen = []
        collector, trust = (resources.identity(role)[0] for role in ("collector", "trust"))

        def read(state, arguments):
            namespace = arguments[arguments.index("-n") + 1]
            with lock:
                seen.append(namespace)
            paired.wait()
            result = api(state, arguments)
            if namespace == unready:
                pods = decode(result.stdout)
                pods["items"][0]["status"]["conditions"] = []
                result.stdout = canonical(pods)
            return result

        with patch.object(self.subject, "kubectl", read):
            unready = None
            self.assertEqual(self.subject.validate(self.directory), marker)
            self.assertCountEqual(seen, [collector, trust])
            for unready in (trust, collector):
                seen.clear()
                with self.assertRaisesRegex(Rejected, "kube_security_runtime_not_owned_or_ready"):
                    self.subject.validate(self.directory)
                self.assertCountEqual(seen, [collector, trust])

    def test_validate_joins_live_workers_and_reports_collector_error_first(self):
        self.world()
        self.bootstrap()
        submit = ThreadPoolExecutor.submit
        collector = resources.identity("collector")[0]

        # Make the second rejection wait for the first future, not a timing estimate.
        def observe(pool, function, state, document, marker, **options):
            future = submit(pool, function, state, document, marker, **options)
            if document["metadata"]["namespace"] == first:
                future.add_done_callback(lambda _: finished.set())
            return future

        def fail(state, document, marker, **options):
            namespace = document["metadata"]["namespace"]
            with lock:
                workers.append(threading.current_thread())
            paired.wait()
            if namespace != first:
                self.assertTrue(finished.wait(5))
            if namespace == collector:
                raise error
            raise Rejected("trust_failed")

        for first in (resources.identity("trust")[0], collector):
            error = Rejected("collector_failed")
            paired = threading.Barrier(2, timeout=5)
            finished = threading.Event()
            workers = []
            lock = threading.Lock()
            with (
                self.subTest(first=first),
                patch.object(ThreadPoolExecutor, "submit", observe),
                patch.object(self.subject, "live", fail),
            ):
                with self.assertRaises(Rejected) as raised:
                    self.subject.validate(self.directory)
                self.assertIs(raised.exception, error)
                self.assertEqual(len(workers), 2)
                self.assertFalse(any(worker.is_alive() for worker in workers))

    def test_same_namespace_serving_and_observer_volumes_cannot_be_swapped_or_recreated(self):
        self.world()
        marker = self.bootstrap()
        self.assertNotEqual(marker["pins"]["trust"], marker["pins"]["serving"])
        self.assertNotEqual(marker["volumes"]["trust"], marker["volumes"]["serving"])
        created = list(self.creates)
        original = self.state_marker()
        self.state_marker(lambda m: m["volumes"].update(serving=m["volumes"]["trust"]))
        with self.assertRaisesRegex(Rejected, "volume_changed"):
            self.subject.validate(self.directory)
        write_json(self.subject.directory(self.directory) / "resources.json", original)
        key = "PersistentVolumeClaim/ml-serving/security-serving"
        del self.objects[key]
        with self.assertRaises(Rejected):
            self.bootstrap()
        self.assertEqual(created, self.creates)
        self.assertNotIn(key, self.objects)

    def assert_preflight_rejected(self, diagnostic):
        with (
            patch.object(self.subject, "image_profile", return_value=self.profile) as image,
            patch.object(
                self.subject, "save", side_effect=AssertionError("premature save")
            ) as save,
            patch.object(self.subject.materials, "create") as materials,
            patch.object(self.subject, "create") as create,
            patch.object(self.subject, "provision") as provision,
            patch.object(self.subject, "kubectl") as api,
            patch.object(kube_storage, "get", wraps=kube_storage.get) as single,
            self.assertRaisesRegex(Rejected, f"^{diagnostic}$") as stopped,
        ):
            self.bootstrap()
        for operation in (image, save, materials, create, provision, api, single):
            operation.assert_not_called()
        self.assertFalse(self.subject.directory(self.directory).exists())
        return stopped.exception

    def test_preflight_last_conflict_or_unexpected_output_blocks_all_mutations(self):
        self.world()
        last = resources.base_resources(self.workspace)[-1]
        self.objects[kube_storage.reference(last)] = last
        self.assert_preflight_rejected("kube_security_unowned_profile")
        self.objects.clear()
        for output in (b"\n", b"unexpected/name\n"):
            with (
                self.subTest(output=output),
                patch.object(
                    kube_resource_readback, "kubectl", return_value=SimpleNamespace(stdout=output)
                ),
            ):
                self.assert_preflight_rejected("kube_security_unowned_profile")

    def test_preflight_invalid_last_address_stops_before_dispatch(self):
        self.world()
        base = resources.base_resources(self.workspace)
        for extra, error in (
            (base[0], "kube_resource_readback_duplicate_request"),
            ({**base[-1], "apiVersion": ""}, "kube_resource_readback_identity"),
            (
                {**base[-1], "metadata": {"name": "x", "namespace": 1}},
                "kube_resource_readback_identity",
            ),
            (None, "kube_resource_readback_identity"),
        ):
            with (
                self.subTest(error=error),
                patch.object(resources, "base_resources", return_value=[*base, extra]),
                patch.object(kube_resource_readback, "kubectl") as batch,
            ):
                self.assert_preflight_rejected(error)
                batch.assert_not_called()

    def test_preflight_last_request_error_survives_another_batch_conflict(self):
        self.world()
        base = resources.base_resources(self.workspace)
        first, last = (kube_resource_readback.identity(base[i]) for i in (0, -1))
        error = Rejected("kubernetes_request_failed:get:forbidden")

        def read(state, arguments, request):
            addresses = kube_resource_readback.identities(request["items"])
            if last in addresses:
                raise error
            return SimpleNamespace(stdout=b"namespace/ml-audit\n" if first in addresses else b"")

        with patch.object(kube_resource_readback, "kubectl", read):
            self.assertIs(self.assert_preflight_rejected(str(error)), error)

    def test_preflight_joins_all_readers_on_first_failure(self):
        self.world()
        first = kube_resource_readback.identity(self.document)
        error = Rejected("kubernetes_request_failed:get:timeout")
        started = threading.Barrier(4, timeout=5)
        draining = threading.Barrier(4, timeout=5)
        shutdown = ThreadPoolExecutor.shutdown
        workers = []
        lock = threading.Lock()

        def read(state, keys):
            with lock:
                workers.append(threading.current_thread())
            started.wait()
            if first in keys:
                raise error
            # Keep all three peers in flight until the failing caller starts shutdown.
            draining.wait()
            return False

        def join(pool, wait=True, **options):
            try:
                draining.wait()
            finally:
                shutdown(pool, wait=wait, **options)
            self.assertTrue(wait)

        with (
            patch.object(kube_resource_readback, "present", read),
            patch.object(ThreadPoolExecutor, "shutdown", join),
        ):
            self.assertIs(self.assert_preflight_rejected(str(error)), error)
        self.assertEqual(len(set(workers)), 4)
        self.assertFalse(any(worker.is_alive() for worker in workers))

    def test_preflight_maps_only_base_addresses_once_before_image_preparation(self):
        self.world()
        base = resources.base_resources(self.workspace)
        expected = []
        for document in base:
            self.assertNotEqual(document["kind"], "Secret")
            metadata = document["metadata"]
            expected.append(
                {
                    "apiVersion": document["apiVersion"],
                    "kind": document["kind"],
                    "metadata": {k: metadata[k] for k in ("name", "namespace") if k in metadata},
                }
            )

        with (
            patch.object(kube_storage, "get") as single,
            patch.object(
                kube_resource_readback, "present", wraps=kube_resource_readback.present
            ) as workers,
            patch.object(
                kube_resource_readback, "kubectl", wraps=kube_resource_readback.kubectl
            ) as api,
            patch.object(self.subject, "image_profile", side_effect=Rejected("image_failed")),
            self.assertRaisesRegex(Rejected, "^image_failed$"),
        ):
            self.bootstrap()
        single.assert_not_called()
        self.assertFalse(self.subject.directory(self.directory).exists())
        self.assertEqual(workers.call_count, 4)
        addresses = []
        for call in workers.call_args_list:
            state, keys = call.args
            self.assertEqual(state, self.directory)
            self.assertIs(type(keys), tuple)
            for key in keys:
                self.assertIs(type(key), tuple)
                self.assertTrue(all(type(field) is str for field in key))
            addresses.extend(keys)
        self.assertCountEqual(addresses, kube_resource_readback.identities(base))
        self.assertEqual(api.call_count, 4)
        seen = []
        for call in api.call_args_list:
            state, arguments, request = call.args
            self.assertEqual(state, self.directory)
            self.assertEqual(arguments, ["get", "-f", "-", "-o", "name", "--ignore-not-found"])
            self.assertEqual(
                request, {"apiVersion": "v1", "kind": "List", "items": request["items"]}
            )
            seen.extend(request["items"])
        self.assertCountEqual(seen, expected)

    def test_preflight_profile_appearing_during_image_load_is_never_overwritten(self):
        self.world()
        local = self.subject.directory(self.directory)

        def prepare(*args):
            local.mkdir()
            return self.profile

        with (
            patch.object(self.subject, "image_profile", prepare),
            patch.object(self.subject, "save") as save,
            patch.object(self.subject.materials, "create") as create,
            self.assertRaises(Rejected),
        ):
            self.bootstrap()
        save.assert_not_called()
        create.assert_not_called()
        self.assertEqual(self.creates, [])

    def test_preflight_late_conflict_still_requires_a_fresh_get_before_create(self):
        self.world()
        base = resources.base_resources(self.workspace)
        last = kube_storage.reference(base[-1])

        def prepare(*args):
            self.objects[last] = base[-1]
            return self.profile

        with (
            patch.object(self.subject, "image_profile", prepare),
            patch.object(kube_storage, "get", wraps=kube_storage.get) as fresh,
            self.assertRaisesRegex(Rejected, "^kube_security_unowned_resource$"),
        ):
            self.bootstrap()
        self.assertEqual([call.args[1] for call in fresh.call_args_list], base)
        self.assertEqual(self.creates, [kube_storage.reference(d) for d in base[:-1]])
        self.assertNotIn(last, self.state_marker()["resources"])

    def test_foreign_profile_or_existing_incomplete_directory_never_creates_or_rekeys(self):
        self.world()
        first = resources.base_resources(self.workspace)[0]
        self.objects[kube_storage.reference(first)] = first
        with self.assertRaisesRegex(Rejected, "unowned_profile"):
            self.bootstrap()
        self.assertEqual(self.creates, [])
        self.assertFalse(self.subject.directory(self.directory).exists())
        self.objects.clear()
        self.subject.directory(self.directory).mkdir()
        with self.assertRaises(Rejected):
            self.bootstrap()
        self.assertEqual(self.creates, [])

    def assert_batch_stopped(self, count, *, retained=()):
        temporary = [key for key in self.creates if key.startswith(("Job/", "ConfigMap/"))]
        self.assertEqual(len(temporary), count)
        self.assertEqual(self.deletes, list(reversed(temporary)))
        marker = self.state_marker()
        self.assertFalse(marker["ready"])
        for inventory in (marker["resources"], self.objects):
            self.assertEqual(set(temporary).intersection(inventory), set(retained))
        self.assertFalse(any(key.startswith(("Secret/", "Deployment/")) for key in self.creates))
        return marker

    def test_reject_two_jobs_in_same_namespace_before_create(self):
        self.world()
        with self.assertRaisesRegex(Rejected, "kube_security_provision_namespace"):
            self.subject.provision(self.directory, self.directory, {}, None, "trust", "serving")
        self.assertEqual(self.creates, [])

    def test_second_job_quota_denial_cleans_config_and_first_job_before_wait(self):
        self.world()
        create = self.subject.create

        def deny(state, local, marker, document):
            if kube_storage.reference(document).startswith("Job/ml-serving/"):
                raise Rejected("kubernetes_request_failed:create:quota")
            return create(state, local, marker, document)

        with (
            patch.object(self.subject, "create", deny),
            patch.object(self.subject, "wait_job", wraps=self.subject.wait_job) as wait,
            self.assertRaisesRegex(Rejected, "kubernetes_request_failed:create:quota"),
        ):
            self.bootstrap()
        wait.assert_not_called()
        self.assertEqual(self.assert_batch_stopped(3)["pins"], {})

    def test_partial_second_start_without_uid_never_deletes_by_name_alone(self):
        self.world()
        api = self.subject.kubectl

        def lose_uid(state, arguments, document=None, **options):
            result = api(state, arguments, document, **options)
            if arguments[0] == "create" and kube_storage.reference(document).startswith(
                "Job/ml-serving/"
            ):
                return SimpleNamespace(stdout=canonical(document))
            return result

        with (
            patch.object(self.subject, "kubectl", lose_uid),
            self.assertRaisesRegex(Rejected, "kube_security_resource_uid"),
        ):
            self.bootstrap()
        temporary = [key for key in self.creates if key.startswith(("Job/", "ConfigMap/"))]
        self.assertEqual(len(temporary), 4)
        self.assertEqual(self.deletes, list(reversed(temporary[:-1])))
        self.assertIn(temporary[-1], self.objects)
        marker = self.state_marker()
        self.assertFalse(marker["ready"])
        self.assertFalse(set(temporary).intersection(marker["resources"]))

    def test_first_wait_failure_propagates_original_diagnostic_after_cleanup(self):
        self.world()
        error = Rejected("kubernetes_job_wait_deadline")
        with (
            patch.object(self.subject, "wait_job", side_effect=error) as wait,
            self.assertRaises(Rejected) as raised,
        ):
            self.bootstrap()
        self.assertIs(raised.exception, error)
        wait.assert_called_once()
        self.assertEqual(self.assert_batch_stopped(4)["pins"], {})

    def test_partial_second_start_after_uid_recorded_unwinds_both_jobs(self):
        self.world()
        save = self.subject.save

        def fail_second_job_save(local, marker):
            if any(key.startswith("Job/ml-serving/") for key in marker["resources"]):
                raise OSError("marker_write_failed")
            save(local, marker)

        with (
            patch.object(self.subject, "save", fail_second_job_save),
            self.assertRaisesRegex(OSError, "marker_write_failed"),
        ):
            self.bootstrap()
        self.assertEqual(self.assert_batch_stopped(4)["pins"], {})

    def test_cleanup_failure_keeps_initial_error_and_still_cleans_other_job(self):
        self.world()
        self.bad_report = True
        self.denied_deletes = ("Job/ml-serving/",)
        with self.assertRaisesRegex(Rejected, "kube_security_cleanup_unconfirmed") as error:
            self.bootstrap()
        self.assertEqual(str(error.exception.__context__), "kube_security_provision_receipt")
        failed = self.deletes[0]
        self.assertEqual([str(e) for e in error.exception.__cause__.exceptions], [failed])
        self.assertTrue(failed.startswith("Job/ml-serving/"))
        marker = self.assert_batch_stopped(4, retained=[failed])
        self.assertEqual(marker["resources"][failed], self.objects[failed]["metadata"]["uid"])

    def test_cleanup_denied_for_both_jobs_preserves_all_diagnostics_and_blocks_next_pair(self):
        self.world()
        self.denied_deletes = ("Job/", "ConfigMap/")
        with self.assertRaisesRegex(Rejected, "kube_security_cleanup_unconfirmed") as error:
            self.bootstrap()
        self.assert_batch_stopped(4, retained=self.deletes)
        latest = error.exception
        previous = latest.__context__
        self.assertEqual(str(previous), "kube_security_cleanup_unconfirmed")
        self.assertEqual(
            [str(e) for failure in (previous, latest) for e in failure.__cause__.exceptions],
            self.deletes,
        )

    def test_second_job_image_failure_preserves_only_verified_first_pin(self):
        self.world()
        with (
            patch.object(
                self.subject, "verify_running_image", side_effect=[None, Rejected("image")]
            ),
            self.assertRaisesRegex(Rejected, "image"),
        ):
            self.bootstrap()
        marker = self.assert_batch_stopped(4)
        self.assertEqual(list(marker["pins"]), ["collector"])
        self.assertEqual(list(marker["volumes"]), ["collector"])

    def test_provisioning_failure_cleans_only_known_jobs_and_cannot_reinitialize(self):
        self.world()
        self.bad_report = True
        with self.assertRaisesRegex(Rejected, "provision_receipt"):
            self.bootstrap()
        self.assert_batch_stopped(4)
        before = list(self.creates)
        self.bad_report = False
        with self.assertRaises(Rejected):
            self.bootstrap()
        self.assertEqual(self.creates, before)
        self.assertFalse(self.state_marker()["ready"])

    def provision_fixture(self):
        self.world()
        owned = self.subject.materials.create(
            self.directory / "materials", workspace=self.workspace, **self.context
        )
        marker = dict(
            workspace_id=self.workspace, resources={}, profile=self.profile, pins={}, volumes={}
        )
        return marker, owned

    def test_provision_rejects_malformed_or_mismatched_receipts_without_pins(self):
        marker, owned = self.provision_fixture()
        api = self.subject.kubectl

        def invalid_logs(state, arguments, *args, **options):
            if arguments[0] == "logs":
                return SimpleNamespace(
                    stdout=content
                    if isinstance(content, bytes)
                    else canonical({**self.report, **content})
                )
            return api(state, arguments, *args, **options)

        for content, reason in (
            (b"x" * 4097, "document_too_large"),
            (b"{", "invalid_json"),
            ({"extra": True}, "security_shape"),
            ({"schema_version": True}, "security_schema"),
            ({"state_sha256": "bad"}, "security_identifier"),
            ({"producer_id": "foreign"}, "provision_receipt"),
            ({"registry_sha256": "foreign"}, "provision_receipt"),
            ({"release_ready": 0}, "provision_receipt"),
        ):
            with (
                self.subTest(
                    reason=reason, field=tuple(content) if isinstance(content, dict) else None
                ),
                patch.object(self.subject, "kubectl", invalid_logs),
                self.assertRaisesRegex(Rejected, reason),
            ):
                self.subject.provision(
                    self.directory, self.directory, marker, owned, "promoter", "serving"
                )
            self.assertEqual(marker["resources"], {})
            self.assertEqual(marker["pins"], {})
            self.assertEqual(marker["volumes"], {})

    def test_failed_job_wrong_owner_and_create_failure_are_not_adopted_as_success(self):
        marker, owned = self.provision_fixture()
        for flag in ("bad_code", "bad_owner", "fail_kind"):
            setattr(self, flag, "Job" if flag == "fail_kind" else True)
            with self.assertRaises(Rejected):
                self.subject.provision(self.directory, self.directory, marker, owned, "promoter")
            setattr(self, flag, False)
            self.assertEqual(marker["resources"], {})
            self.assertEqual(marker["pins"], {})

    def test_missing_inventory_changed_service_or_volume_refuses_before_any_repair(self):
        self.world()
        self.bootstrap()
        original = self.state_marker()
        for change in (
            lambda m: m.update(schema_version=True),
            lambda m: m.update(ready=False),
            lambda m: m.update(pins={}),
            lambda m: m.update(volumes={}),
            lambda m: m.update(resources={}),
            lambda m: m.update(address="10.96.0.11"),
            lambda m: m["volumes"]["collector"].update(uid="foreign"),
        ):
            self.state_marker(change)
            with self.assertRaises(Rejected):
                self.subject.validate(self.directory)
            write_json(self.subject.directory(self.directory) / "resources.json", original)
        before = list(self.creates)
        service = self.objects["Service/ml-audit/collector"]["spec"]
        with (
            patch.dict(service, clusterIP="10.96.0.11", clusterIPs=["10.96.0.11"]),
            self.assertRaisesRegex(Rejected, "kube_security_service_changed"),
        ):
            self.bootstrap()
        claim_key = "PersistentVolumeClaim/ml-promoter/security-events"
        self.objects[claim_key]["metadata"]["uid"] = "replacement"
        with self.assertRaises(Rejected):
            self.subject.validate(self.directory)
        self.assertEqual(self.creates, before)

    def test_pod_count_owner_readiness_and_extra_env_are_checked_live(self):
        self.world()
        marker = self.bootstrap()
        document = resources.deployment(self.workspace, self.profile["image"], "collector")
        variants = [lambda p: [], lambda p: [p, p]]

        def changed(field, value):
            def mutate(pod):
                pod["metadata"][field] = value
                return [pod]

            return mutate

        variants.extend(
            (
                changed("ownerReferences", []),
                changed("ownerReferences", [{"kind": "Job"}]),
                changed("deletionTimestamp", "now"),
            )
        )

        def not_ready(pod):
            pod["status"]["conditions"] = []
            return [pod]

        variants.append(not_ready)
        self.pods_override = not_ready
        self.assertTrue(self.subject.live(self.directory, document, marker, require_ready=False))
        for invalid in (None, 0, "false"):
            with self.assertRaisesRegex(Rejected, "readiness_mode"):
                self.subject.live(self.directory, document, marker, require_ready=invalid)
        for variant in variants:
            self.pods_override = variant
            with self.assertRaises(Rejected):
                self.subject.live(self.directory, document, marker)
        self.pods_override = None
        with (
            patch.object(kube_storage, "get", return_value={"metadata": {"uid": "foreign"}}),
            self.assertRaises(Rejected),
        ):
            self.subject.live(self.directory, document, marker)

    def test_cleanup_refuses_foreign_uid_or_unconfirmed_deletion(self):
        self.world()
        doc = resources.resource("ConfigMap", "owned", self.workspace, "ml-audit", data={})
        marker = {"resources": {}}
        self.subject.create(self.directory, self.directory, marker, doc)
        key = kube_storage.reference(doc)
        self.objects[key]["metadata"]["uid"] = "foreign"
        with self.assertRaisesRegex(Rejected, "cleanup_unconfirmed"):
            self.subject.cleanup(self.directory, self.directory, marker, [doc])
        self.assertEqual(self.deletes, [])
        self.objects[key]["metadata"]["uid"] = marker["resources"][key]
        with (
            patch.object(self.subject, "kubectl"),
            self.assertRaisesRegex(Rejected, "cleanup_unconfirmed"),
        ):
            self.subject.cleanup(self.directory, self.directory, marker, [doc])
        self.assertIn(key, marker["resources"])

    def test_cli_success_failure_keyboard_interrupt_and_module_entrypoint_are_private(self):
        self.world()
        arguments = [
            "--state",
            str(self.directory),
            "--environment",
            "local-cpu",
            "--initial-root",
            self.root_key,
            "--policy",
            "c" * 64,
        ]
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            self.assertEqual(self.subject.main(arguments), 0)
        self.assertEqual(
            set(decode(output.getvalue().encode())), {"status", "registry_sha256", "release_ready"}
        )
        for error, code in ((Rejected("private fixture"), 1), (KeyboardInterrupt(), 130)):
            with (
                patch.object(self.subject, "bootstrap", side_effect=error),
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()) as errors,
            ):
                self.assertEqual(self.subject.main(arguments), code)
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(errors.getvalue(), "kube_security_rejected\n")
        with (
            patch.object(sys, "argv", ["security", "--unexpected"]),
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            runpy.run_path(self.subject.__file__, run_name="__main__")
        self.assertEqual(stopped.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
