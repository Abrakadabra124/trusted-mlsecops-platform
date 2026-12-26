"""Batch GET must preserve exact resource inventory and every existing drift check."""

import copy
import importlib.util
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import kube_resource_readback, kube_storage, kube_trust, storage_pki
from mlsecops.contracts import Rejected, canonical, digest


class ResourceReadback(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec("mlsecops.kube_resource_readback"))
        from mlsecops import kube_resource_readback

        self.subject = kube_resource_readback
        self.documents = [
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "same", "namespace": "control"},
                "data": {"key": "private-canary"},
            },
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "same", "namespace": "serving"},
                "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
            },
        ]
        self.observed = copy.deepcopy(self.documents)
        for number, item in enumerate(self.observed):
            item["metadata"]["uid"] = f"owned-{number}"

    def response(self, value):
        return patch.object(
            self.subject, "kubectl", return_value=SimpleNamespace(stdout=canonical(value))
        )

    def test_one_read_requests_only_named_resources_without_secret_payload(self):
        with self.response(
            {"apiVersion": "v1", "kind": "List", "items": self.observed[::-1]}
        ) as call:
            actual = self.subject.read("state", self.documents)
        self.assertEqual(actual, self.observed)
        call.assert_called_once()
        self.assertEqual(call.call_args.args[:2], ("state", ["get", "-f", "-", "-o", "json"]))
        request = call.call_args.args[2]
        self.assertEqual(request["kind"], "List")
        self.assertEqual(len(request["items"]), 2)
        for item in request["items"]:
            self.assertEqual(set(item), {"apiVersion", "kind", "metadata"})
            self.assertEqual(set(item["metadata"]), {"name", "namespace"})
        self.assertNotIn("private-canary", canonical(request).decode())

    def test_single_object_and_cluster_scoped_address(self):
        doc = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "owned"}}
        actual = copy.deepcopy(doc)
        actual["metadata"]["uid"] = "namespace-uid"
        with self.response(actual) as call:
            self.assertEqual(self.subject.read("state", [doc]), [actual])
        self.assertEqual(call.call_args.args[2]["items"][0]["metadata"], {"name": "owned"})

    def test_missing_duplicate_extra_wrong_namespace_or_version_is_refused(self):
        foreign = copy.deepcopy(self.observed[0])
        foreign["metadata"]["namespace"] = "foreign"
        version = copy.deepcopy(self.observed[0])
        version["apiVersion"] = "foreign/v1"
        for items in (
            [],
            self.observed[:1],
            self.observed * 2,
            [self.observed[0], self.observed[0]],
            [foreign, self.observed[1]],
            [version, self.observed[1]],
            [None, self.observed[1]],
        ):
            with (
                self.subTest(items=items),
                self.response({"apiVersion": "v1", "kind": "List", "items": items}),
                self.assertRaises(Rejected),
            ):
                self.subject.read("state", self.documents)

    def test_malformed_transport_or_resource_metadata_is_refused(self):
        for value in (
            None,
            [],
            {},
            {"apiVersion": "v1", "kind": "List", "items": {}},
            {"apiVersion": "wrong", "kind": "List", "items": self.observed},
            {"apiVersion": "v1", "kind": "Secret", "metadata": None},
            {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": 1}},
        ):
            with self.subTest(value=value), self.response(value), self.assertRaises(Rejected):
                self.subject.read("state", self.documents)

    def test_every_fresh_read_keeps_existing_uid_secret_and_network_checks(self):
        for edit in (
            lambda items: items[0]["metadata"].update(uid="foreign"),
            lambda items: items[0]["data"].update(extra="unauthorized"),
            lambda items: items[1]["spec"].update(ingress=[{}]),
        ):
            items = copy.deepcopy(self.observed)
            edit(items)
            with (
                self.response({"apiVersion": "v1", "kind": "List", "items": items}),
                self.assertRaises(Rejected),
            ):
                actual = self.subject.read("state", self.documents)
                for number, (document, observed) in enumerate(
                    zip(self.documents, actual, strict=True)
                ):
                    kube_storage.verify_resource(document, observed, f"owned-{number}")

    def test_read_does_not_cache_inventory_across_calls(self):
        with self.response({"apiVersion": "v1", "kind": "List", "items": self.observed}) as call:
            self.subject.read("state", self.documents)
            call.side_effect = Rejected("read-unavailable")
            with self.assertRaisesRegex(Rejected, "read-unavailable"):
                self.subject.read("state", self.documents)
        self.assertEqual(call.call_count, 2)

    def test_duplicate_or_malformed_request_never_reaches_kubectl(self):
        for documents in (
            [self.documents[0]] * 2,
            [None],
            [{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "x", "namespace": 2}}],
        ):
            with patch.object(self.subject, "kubectl") as call, self.assertRaises(Rejected):
                self.subject.read("state", documents)
            call.assert_not_called()

    def test_duplicate_stops_before_consuming_the_rest_of_the_request(self):
        def documents():
            yield self.documents[0]
            yield self.documents[0]
            self.fail("continued after duplicate resource address")

        with (
            patch.object(self.subject, "kubectl") as call,
            self.assertRaisesRegex(Rejected, "^kube_resource_readback_duplicate_request$"),
        ):
            self.subject.read("state", documents())
        call.assert_not_called()

    def test_empty_inventory_needs_no_process(self):
        with patch.object(self.subject, "kubectl") as call:
            self.assertEqual(self.subject.read("state", []), [])
        call.assert_not_called()

    def test_storage_live_binding_is_read_only_after_every_resource_passes(self):
        marker = {
            "spec_digest": digest(canonical(self.documents)),
            "resources": {
                kube_storage.reference(document): f"owned-{number}"
                for number, document in enumerate(self.documents)
            },
        }
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(kube_storage, "validate_cluster"),
            patch.object(kube_storage, "local_state", return_value=Path(directory)),
            patch.object(kube_storage, "desired", return_value=self.documents),
            patch.object(kube_storage, "read_json", return_value=marker),
            patch.object(kube_storage, "live_state", return_value={"pod_uid": "live"}) as live,
        ):
            with self.response({"apiVersion": "v1", "kind": "List", "items": self.observed[::-1]}):
                self.assertEqual(kube_storage.validate("state")["pod_uid"], "live")
            live.assert_called_once_with("state", marker)
            for number in range(len(self.observed)):
                items = copy.deepcopy(self.observed)
                items[number]["metadata"]["uid"] = "foreign"
                live.reset_mock()
                with (
                    self.response({"apiVersion": "v1", "kind": "List", "items": items}),
                    self.assertRaises(Rejected),
                ):
                    kube_storage.validate("state")
                live.assert_not_called()


class StoragePreflight(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.marker = self.state / "kubernetes-storage" / "resources.json"
        (self.state / "workspace.json").write_bytes(canonical({"workspace_id": "a" * 32}))
        self.docs = [
            {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": str(i)}} for i in range(9)
        ]
        for name in ("validate_cluster", "export_clients"):
            self.enterContext(patch.object(kube_storage, name))
        self.enterContext(patch.object(kube_storage.storage_pki, "initialize"))
        self.enterContext(patch.object(kube_storage, "desired", return_value=self.docs))
        self.cli = self.enterContext(patch.object(kube_storage, "kubectl"))

    def test_four_named_batches_cover_each_storage_profile_exactly_once(self):
        for build, roles in (
            (kube_storage.resources, storage_pki.ROLES),
            (kube_trust.resources, kube_trust.READERS),
        ):
            files = {"key": b"private-canary"}
            documents = build("a" * 32, files, {role: files for role in roles})
            self.cli.reset_mock()
            self.cli.return_value = SimpleNamespace(stdout=b"")
            with (
                self.subTest(profile=build.__module__),
                patch.object(kube_resource_readback, "kubectl", self.cli),
            ):
                self.assertFalse(kube_storage.any_present(self.state, documents))
                self.assertEqual(self.cli.call_count, 4)
                seen = []
                for call in self.cli.call_args_list:
                    state, arguments, request = call.args
                    self.assertEqual(state, self.state)
                    self.assertEqual(
                        arguments, ["get", "-f", "-", "-o", "name", "--ignore-not-found"]
                    )
                    self.assertEqual(
                        request, {"kind": "List", "apiVersion": "v1", "items": request["items"]}
                    )
                    seen.extend(request["items"])
                for item in seen:
                    self.assertEqual(set(item), {"apiVersion", "kind", "metadata"})
                    self.assertLessEqual(set(item["metadata"]), {"name", "namespace"})
                self.assertCountEqual(
                    [kube_resource_readback.identity(d) for d in seen],
                    [kube_resource_readback.identity(d) for d in documents],
                )

    def test_only_immutable_addresses_cross_the_worker_boundary(self):
        submit = kube_storage.ThreadPoolExecutor.submit
        submitted = []

        def check(pool, operation, state, batch):
            self.assertIsInstance(state, Path)
            self.assertIs(type(batch), tuple)
            for key in batch:
                self.assertIs(type(key), tuple)
                self.assertTrue(all(type(field) is str for field in key))
            submitted.extend(batch)
            return submit(pool, operation, state, batch)

        with (
            patch.object(kube_storage.ThreadPoolExecutor, "submit", check),
            patch.object(
                kube_resource_readback, "kubectl", return_value=SimpleNamespace(stdout=b"")
            ),
        ):
            self.assertFalse(kube_storage.any_present(self.state, self.docs))
        self.assertCountEqual(submitted, [kube_resource_readback.identity(d) for d in self.docs])

    def test_inventory_validates_all_names_before_dispatch(self):
        with patch.object(kube_resource_readback, "kubectl") as batch:
            self.assertFalse(kube_storage.any_present(self.state, []))
            for extra in (None, self.docs[0]):
                with self.subTest(extra=extra), self.assertRaises(Rejected):
                    kube_storage.any_present(self.state, [*self.docs, extra])
        batch.assert_not_called()
        self.cli.assert_not_called()

    def test_first_inventory_overlaps_and_last_conflict_prevents_any_create(self):
        barrier = threading.Barrier(4, timeout=5)
        workers = set()
        seen = []

        def inspect(state, arguments, request):
            self.assertEqual(state, self.state)
            self.assertFalse(self.marker.exists())
            with lock:
                workers.add(threading.get_ident())
                seen.extend(request["items"])
            barrier.wait()
            conflict = self.docs[-1] in request["items"]
            return SimpleNamespace(stdout=b"secret/8\n" if conflict else b"")

        lock = threading.Lock()
        with (
            patch.object(kube_resource_readback, "kubectl", inspect),
            self.assertRaisesRegex(Rejected, "^cluster_storage_unowned_resources$"),
        ):
            kube_storage.bootstrap(self.state)
        self.assertEqual(len(workers), 4)
        self.assertCountEqual(seen, self.docs)
        self.assertFalse(self.marker.exists())
        self.cli.assert_not_called()

    def test_inventory_error_and_late_ownership_change_both_prevent_create(self):
        def failed(state, arguments, request):
            if self.docs[-1] in request["items"]:
                raise Rejected("read_failed")
            return SimpleNamespace(stdout=b"")

        with (
            patch.object(kube_resource_readback, "kubectl", failed),
            self.assertRaisesRegex(Rejected, "^read_failed$"),
        ):
            kube_storage.bootstrap(self.state)
        self.assertFalse(self.marker.exists())
        self.cli.assert_not_called()
        with (
            patch.object(
                kube_resource_readback, "kubectl", return_value=SimpleNamespace(stdout=b"")
            ),
            patch.object(
                kube_storage, "get", side_effect=lambda *_: {} if self.marker.exists() else None
            ) as fresh,
            self.assertRaisesRegex(Rejected, "^cluster_storage_unowned_resource:"),
        ):
            kube_storage.bootstrap(self.state)
        self.assertTrue(self.marker.exists())
        fresh.assert_called_once_with(self.state, self.docs[0])
        self.cli.assert_not_called()


class StorageServerReadback(unittest.TestCase):
    """Exercise live_state through psql argument construction, without child processes."""

    def setUp(self):
        self.marker = {
            "resources": {f"PersistentVolumeClaim/{kube_storage.NAMESPACE}/postgres-data": "claim"}
        }
        claim = {
            "metadata": {"uid": "claim"},
            "spec": {"volumeName": "data"},
            "status": {"phase": "Bound"},
        }
        volume = {
            "metadata": {"uid": "volume"},
            "spec": {
                "persistentVolumeReclaimPolicy": "Retain",
                "storageClassName": kube_storage.CLASS,
                "claimRef": {
                    "namespace": kube_storage.NAMESPACE,
                    "name": "postgres-data",
                    "uid": "claim",
                },
            },
        }
        spec = {"containers": [{"name": "postgres"}]}
        pod = {
            "metadata": {"uid": "pod"},
            "spec": spec,
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }
        template = {"kind": "StatefulSet", "spec": {"template": {"spec": spec}}}
        self.enterContext(
            patch.object(
                kube_storage, "kubectl", return_value=SimpleNamespace(stdout=canonical(claim))
            )
        )
        self.enterContext(patch.object(kube_storage, "volume_and_pod", return_value=(volume, pod)))
        self.enterContext(patch.object(kube_storage, "desired", return_value=[template]))
        self.streams = self.enterContext(patch("mlsecops.storage_snapshot.binary_streams"))
        self.server = kube_storage.SERVER_VERSION_CHECKSUMS.encode("ascii")

    def read(self, output, *, returncode=0, stderr=b""):
        self.streams.reset_mock()
        self.streams.return_value = {"stdout": output, "returncode": returncode, "stderr": stderr}
        try:
            return kube_storage.live_state("synthetic", self.marker)
        finally:
            self.streams.assert_called_once()

    def test_rejects_malformed_or_multiple_rows(self):
        row = self.server + b"|0\n"
        for output in (
            None,
            row.decode(),
            b"",
            b"\n",
            self.server + b"\n",
            b"|0\n",
            self.server + b"|\n",
            self.server + b"\t0\n",
            self.server + b"|0|0\n",
            self.server + b"|00\n",
            self.server + b"|+0\n",
            self.server + b"|0 \n",
            b" " + row,
            row[:-1],
            row + row,
            b"\n" + row,
            row + b"\n",
            self.server + b"\n|0\n",
            row + b"PRIVATE_CANARY\n",
            self.server + b"|0\r\n",
            b"\xff|0\n",
        ):
            with (
                self.subTest(output=output),
                self.assertRaisesRegex(Rejected, "^cluster_storage_server_readback_invalid$"),
            ):
                self.read(output)

    def test_version_checksums_and_access_rule_failures(self):
        for output in (b"180006:on|0\n", b"180007:off|0\n", b"180007:off|3\n"):
            with (
                self.subTest(output=output),
                self.assertRaisesRegex(
                    Rejected, "^cluster_storage_server_version_or_checksums_invalid$"
                ),
            ):
                self.read(output)
        with self.assertRaisesRegex(Rejected, "^cluster_storage_hba_invalid$"):
            self.read(self.server + b"|12\n")

    def test_failed_or_warned_process_cannot_supply_a_valid_row(self):
        for code, error in ((3, b""), (0, b"permission denied")):
            with (
                self.subTest(code=code),
                self.assertRaisesRegex(Rejected, "^backup_process_failed_or_warned$"),
            ):
                self.read(self.server + b"|0\n", returncode=code, stderr=error)

    def test_other_admin_calls_keep_multiline_output_and_arguments(self):
        self.streams.return_value = {"stdout": b"1\n2\n", "returncode": 0, "stderr": b""}
        self.assertEqual(kube_storage.admin("synthetic", "SELECT 1 UNION ALL SELECT 2;"), "1\n2")
        self.streams.assert_called_once()
        args = self.streams.call_args.args[0]
        self.assertEqual(
            args[args.index("psql") :],
            f"psql -X -qAt -v ON_ERROR_STOP=1 -h /tmp -U postgres -d {kube_storage.DATABASE}".split(),
        )

    def test_one_select_per_read_and_no_reuse(self):
        self.assertEqual(
            self.read(self.server + b"|0\n"), {"volume_uid": "volume", "pod_uid": "pod"}
        )
        args, sql, limit, timeout = self.streams.call_args.args
        self.assertEqual((limit, timeout), (65536, 30))
        self.assertEqual(
            args[args.index("exec") :],
            (
                f"exec -i postgres-0 -n {kube_storage.NAMESPACE} -c postgres -- "
                f"psql -X -qAt -F | -v ON_ERROR_STOP=1 -h /tmp -U postgres -d {kube_storage.DATABASE}"
            ).split(),
        )
        self.assertEqual(
            sql,
            (
                b"SELECT current_setting('server_version_num') || ':' || current_setting('data_checksums'), "
                b"count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;"
            ),
        )
        with self.assertRaisesRegex(Rejected, "^cluster_storage_hba_invalid$"):
            self.read(self.server + b"|1\n")


class StorageLiveState(unittest.TestCase):
    pvc_get = ["get", "pvc", "postgres-data", "-n", kube_storage.NAMESPACE, "-o", "json"]
    claim_key = f"PersistentVolumeClaim/{kube_storage.NAMESPACE}/postgres-data"

    def setUp(self):
        self.marker = {"resources": {self.claim_key: "claim-1"}, "ready": False}
        self.claim = {
            "metadata": {"uid": "claim-1"},
            "spec": {"volumeName": "data-42"},
            "status": {"phase": "Bound"},
        }
        self.volume = {
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {"name": "data-42", "uid": "volume-1"},
            "spec": {
                "persistentVolumeReclaimPolicy": "Retain",
                "storageClassName": kube_storage.CLASS,
                "claimRef": {
                    "name": "postgres-data",
                    "namespace": kube_storage.NAMESPACE,
                    "uid": "claim-1",
                },
            },
        }
        spec = {"containers": [{"name": "postgres"}]}
        self.pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "postgres-0", "namespace": kube_storage.NAMESPACE, "uid": "pod-1"},
            "spec": copy.deepcopy(spec),
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }
        self.requests = []
        self.enterContext(patch.object(kube_storage, "kubectl", self.direct_get))
        self.enterContext(
            patch.object(kube_storage.kube_resource_readback, "kubectl", self.batch_get)
        )
        template = {"kind": "StatefulSet", "spec": {"template": {"spec": spec}}}
        self.enterContext(patch.object(kube_storage, "desired", return_value=[template]))
        self.admin = self.enterContext(
            patch.object(
                kube_storage,
                "admin",
                side_effect=[kube_storage.SERVER_VERSION_CHECKSUMS + "|0"] * 2,
            )
        )

    def direct_get(self, state, arguments):
        # Serve the old individual GETs too, so a regression fails on the request count.
        self.requests.append((state, arguments))
        item = {"pvc": self.claim, "pv": self.volume, "pod": self.pod}[arguments[1]]
        return SimpleNamespace(stdout=canonical(item))

    def batch_get(self, state, arguments, request):
        self.requests.append((state, arguments, request))
        response = {"apiVersion": "v1", "kind": "List", "items": [self.pod, self.volume]}
        return SimpleNamespace(stdout=canonical(response))

    def test_two_gets_per_live_state_with_reversed_batch_and_fresh_pod_uid(self):
        request = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "data-42"}},
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "postgres-0", "namespace": kube_storage.NAMESPACE},
                },
            ],
        }
        marker = self.marker.copy()
        for uid in ("pod-1", "pod-2"):
            self.pod["metadata"]["uid"] = uid
            self.requests.clear()
            self.admin.reset_mock()
            live = kube_storage.live_state("state", marker)
            self.assertEqual(live, {"volume_uid": "volume-1", "pod_uid": uid})
            marker.update(live, ready=True)
            self.assertEqual(self.admin.call_count, 1)
            self.assertIs(self.admin.call_args.kwargs["single_row"], True)
            self.assertEqual(len(self.requests), 2)
            self.assertEqual(
                self.requests,
                [("state", self.pvc_get), ("state", ["get", "-f", "-", "-o", "json"], request)],
            )

    def test_replaced_claim_on_next_read_stops_before_admin(self):
        marker = {**self.marker, **kube_storage.live_state("state", self.marker)}
        self.admin.reset_mock()
        self.claim["metadata"]["uid"] = "claim-2"
        with self.assertRaisesRegex(
            Rejected, "^cluster_storage_volume_identity_or_retention_changed$"
        ):
            kube_storage.live_state("state", marker)
        self.admin.assert_not_called()

    def test_fresh_claim_and_matching_volume_must_still_have_the_recorded_uid(self):
        for saved, current in (
            ("claim-1", "replacement"),
            ("claim-1", None),
            (None, "claim-1"),
            ("", ""),
            (True, True),
        ):
            resources = {} if saved is None else {self.claim_key: saved}
            metadata = {} if current is None else {"uid": current}
            self.requests.clear()
            self.admin.reset_mock()
            self.admin.side_effect = [kube_storage.SERVER_VERSION_CHECKSUMS + "|0"]
            with (
                self.subTest(saved=saved, current=current),
                patch.dict(self.marker, resources=resources),
                patch.dict(self.claim, metadata=metadata),
                patch.dict(self.volume["spec"]["claimRef"], uid=current),
            ):
                self.assert_rejected_before_admin(
                    "cluster_storage_volume_identity_or_retention_changed"
                )
                self.assertEqual(len(self.requests), 2)

    def assert_rejected_before_admin(self, reason):
        with self.assertRaisesRegex(Rejected, f"^{reason}$"):
            kube_storage.live_state("state", {**self.marker, "volume_uid": "volume-1"})
        self.admin.assert_not_called()

    def test_unbound_or_unnamed_claim_stops_after_pvc(self):
        for phase, name in (("Pending", "data-42"), ("Bound", "")):
            with self.subTest(phase=phase, name=name):
                self.claim["status"]["phase"] = phase
                self.claim["spec"]["volumeName"] = name
                self.requests.clear()
                self.assert_rejected_before_admin("cluster_storage_volume_unbound")
                self.assertEqual(self.requests, [("state", self.pvc_get)])

    def test_claim_binding_retention_class_and_volume_uid_guard_admin(self):
        spec = self.volume["spec"]
        for target, field, value in (
            (spec["claimRef"], "uid", "another-claim"),
            (spec["claimRef"], "namespace", "other"),
            (spec["claimRef"], "name", "other-data"),
            (spec, "persistentVolumeReclaimPolicy", "Delete"),
            (spec, "storageClassName", "other-class"),
            (self.volume["metadata"], "uid", "another-volume"),
        ):
            with self.subTest(field=field, value=value), patch.dict(target, {field: value}):
                self.assert_rejected_before_admin(
                    "cluster_storage_volume_identity_or_retention_changed"
                )

    def test_valid_readback_does_not_override_server_or_access_rule_failure(self):
        for responses, reason in (
            (["180007:off|0"], "cluster_storage_server_version_or_checksums_invalid"),
            ([kube_storage.SERVER_VERSION_CHECKSUMS + "|1"], "cluster_storage_hba_invalid"),
        ):
            with self.subTest(reason=reason):
                self.admin.reset_mock()
                self.admin.side_effect = responses
                with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                    kube_storage.live_state("state", {**self.marker, "volume_uid": "volume-1"})
                self.assertEqual(self.admin.call_count, len(responses))

    def test_pod_readiness_and_template_guard_admin(self):
        for target, field, value in (
            (self.pod["status"], "conditions", [{"type": "Ready", "status": "False"}]),
            (self.pod["status"], "conditions", [{"type": "Running", "status": "True"}]),
            (self.pod["spec"], "containers", [{"name": "other"}]),
            (self.pod["spec"], "initContainers", [{"name": "extra"}]),
            (self.pod["spec"], "ephemeralContainers", [{"name": "extra"}]),
        ):
            with self.subTest(field=field, value=value), patch.dict(target, {field: value}):
                self.assert_rejected_before_admin("cluster_storage_pod_not_ready_or_policy_changed")


if __name__ == "__main__":
    unittest.main()
