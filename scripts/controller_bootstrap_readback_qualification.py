"""Synthetic controller inventory checks. No cluster or workspace files are used."""

import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import controller_bootstrap as bootstrap
from mlsecops import kube_resource_readback, kube_storage
from mlsecops.contracts import Rejected, canonical
from mlsecops.kube_storage_resources import WORKSPACE

OWNER = "a" * 32


def inventory(serving=True):
    records = {}
    for index, doc in enumerate(bootstrap.resources(OWNER, "fixture", serving=serving)):
        uid = f"owned-{index}"
        doc["metadata"]["uid"] = uid
        records[kube_storage.reference(doc)] = {"uid": uid, "document": doc}
    return {"workspace_id": OWNER, "resources": records, "ready": True}


def response(items):
    return SimpleNamespace(stdout=canonical({"apiVersion": "v1", "kind": "List", "items": items}))


class ControllerReadback(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(bootstrap, "workspace_id", return_value=OWNER))
        self.enterContext(patch.object(kube_storage, "kubectl", side_effect=AssertionError))
        self.batch = self.enterContext(patch.object(kube_resource_readback, "kubectl"))
        self.batch.return_value = response([])
        self.enterContext(patch.object(bootstrap, "kubectl", side_effect=AssertionError))
        self.marker = inventory()
        self.items = deepcopy([r["document"] for r in self.marker["resources"].values()])

    def test_wrong_workspace_stops_before_read(self):
        self.marker["workspace_id"] = "b" * 32
        with self.assertRaisesRegex(Rejected, "^controller_workspace_mismatch$"):
            bootstrap.verify_saved("state", self.marker)
        self.batch.assert_not_called()

    def test_saved_address_or_uid_mismatch_never_reaches_transport(self):
        record = next(iter(self.marker["resources"].values()))
        doc = record["document"]
        for target, changes in (
            (doc, {"kind": "Role"}),
            (doc, {"apiVersion": "other/v1"}),
            (doc["metadata"], {"namespace": "other"}),
            (doc["metadata"], {"name": "other"}),
            (doc["metadata"], {"uid": "other"}),
            (doc["metadata"], {"labels": {WORKSPACE: "other"}}),
            (doc["metadata"], {"deletionTimestamp": "2026-01-01T00:00:00Z"}),
            (record, {"uid": False}),
            (record, {"uid": ""}),
            (record, {"document": None}),
        ):
            with self.subTest(changes=changes), patch.dict(target, changes):
                with self.assertRaises(Rejected):
                    bootstrap.verify_saved("state", self.marker)
                self.batch.assert_not_called()

    def test_incomplete_ready_or_foreign_inventory_is_refused_before_read(self):
        records = self.marker["resources"]
        first = next(iter(records))
        foreign = deepcopy(records[first])
        foreign["document"]["metadata"]["namespace"] = "outside"
        extra = {kube_storage.reference(foreign["document"]): foreign}
        for ready, saved in (
            (1, records),
            (True, {}),
            (True, {first: records[first]}),
            (False, extra),
            (False, {first: None}),
            (False, None),
        ):
            with self.subTest(ready=ready, first_key=next(iter(saved or {}), None)):
                self.marker.update(ready=ready, resources=saved)
                with self.assertRaises(Rejected):
                    bootstrap.verify_saved("state", self.marker)
                self.batch.assert_not_called()

    def test_bootstrap_cannot_read_another_profiles_marker_or_write_after_drift(self):
        state = Path.cwd()
        with (
            patch.object(kube_storage, "validate"),
            patch.object(bootstrap, "image_profile", return_value={"image": "fixture"}),
            patch.object(Path, "exists", return_value=True),
            patch.object(bootstrap, "read_json", return_value=self.marker),
            patch.object(bootstrap, "write_json") as write,
        ):
            with self.assertRaisesRegex(Rejected, "^controller_resource_inventory_invalid$"):
                bootstrap.bootstrap(state, state, "fixture", replace=True, serving=False)
            self.batch.assert_not_called()
            self.items[-1]["metadata"]["uid"] = "replaced"
            self.batch.return_value = response(self.items)
            with self.assertRaisesRegex(Rejected, "^controller_resource_identity_or_spec_changed$"):
                bootstrap.bootstrap(state, state, "fixture", replace=True, serving=True)
            self.batch.assert_called_once()
            write.assert_not_called()

    def test_missing_duplicate_extra_and_malformed_responses_are_refused(self):
        extra = deepcopy(self.items[-1])
        extra["metadata"]["name"] = "extra"
        for items in ([], self.items[:-1], self.items[:-1] + self.items[:1], self.items + [extra]):
            with self.subTest(count=len(items)), self.assertRaises(Rejected):
                self.batch.return_value = response(items)
                bootstrap.verify_saved("state", self.marker)
        self.batch.return_value = SimpleNamespace(stdout=b"{")
        with self.assertRaises(Rejected):
            bootstrap.verify_saved("state", self.marker)

    def test_wrong_identity_owner_deletion_and_full_body_drift_are_refused(self):
        policy, admission, binding, role, role_binding = self.items
        meta = role_binding["metadata"]
        for target, changes in (
            (meta, {"uid": "different"}),
            (meta, {"uid": None}),
            (meta, {"namespace": "ml-train"}),
            (meta, {"name": "foreign"}),
            (meta, {"labels": {WORKSPACE: "other"}}),
            (meta, {"labels": None}),
            (meta, {"deletionTimestamp": "2026-01-01T00:00:00Z"}),
            (meta, {"deletionTimestamp": False}),
            (role_binding, {"kind": "Role"}),
            (role_binding, {"apiVersion": "wrong/v1"}),
            (role_binding, {"subjects": []}),
            (role_binding["roleRef"], {"name": "changed"}),
            (role["rules"][0], {"verbs": ["*"]}),
            (binding["spec"], {"validationActions": []}),
            (admission["spec"], {"failurePolicy": "Ignore"}),
            (policy["spec"], {"ingress": [{}]}),
            (policy, {"unexpected": True}),
        ):
            with self.subTest(changes=changes), patch.dict(target, changes):
                self.batch.return_value = response(self.items[::-1])
                with self.assertRaises(Rejected):
                    bootstrap.verify_saved("state", self.marker)

    def test_json_boolean_cannot_replace_number_in_saved_body(self):
        first = next(iter(self.marker["resources"].values()))
        first["document"]["spec"]["priority"] = 1
        self.items[0]["spec"]["priority"] = True
        self.batch.return_value = response(self.items)
        with self.assertRaisesRegex(Rejected, "^controller_resource_identity_or_spec_changed$"):
            bootstrap.verify_saved("state", self.marker)

    def test_fresh_read_failure_propagates_without_reusing_previous_result(self):
        self.batch.side_effect = [response(self.items), Rejected("unavailable")]
        bootstrap.verify_saved("state", self.marker)
        with self.assertRaisesRegex(Rejected, "^unavailable$"):
            bootstrap.verify_saved("state", self.marker)
        self.assertEqual(self.batch.call_count, 2)

    def test_each_profile_uses_one_exact_request_and_accepts_reordered_results(self):
        for serving, count in ((True, 5), (False, 10)):
            with self.subTest(serving=serving):
                marker = inventory(serving)
                original = deepcopy(marker)
                items = [r["document"] for r in marker["resources"].values()]
                observed = deepcopy(items)
                observed[0]["metadata"]["resourceVersion"] = "2"
                observed[0]["status"] = {"changed": True}
                self.batch.reset_mock()
                self.batch.return_value = response(observed[::-1])
                self.assertIs(bootstrap.verify_saved("state", marker), marker)
                self.assertEqual(marker, original)
                self.assertEqual(len(items), count)
                expected = bootstrap.resources(OWNER, "fixture", serving=serving)
                addresses = [
                    {
                        "apiVersion": doc["apiVersion"],
                        "kind": doc["kind"],
                        "metadata": {k: v for k, v in doc["metadata"].items() if k != "labels"},
                    }
                    for doc in expected
                ]
                self.batch.assert_called_once_with(
                    "state",
                    ["get", "-f", "-", "-o", "json"],
                    {"apiVersion": "v1", "kind": "List", "items": addresses},
                )

    def test_only_saved_resources_are_read_during_interrupted_bootstrap(self):
        self.marker["ready"] = False
        saved = self.marker["resources"]
        first = next(iter(saved))
        self.marker["resources"] = {}
        self.assertIs(bootstrap.verify_saved("state", self.marker), self.marker)
        self.batch.assert_not_called()
        self.marker["resources"][first] = saved[first]
        self.batch.return_value = SimpleNamespace(stdout=canonical(self.items[0]))
        self.assertIs(bootstrap.verify_saved("state", self.marker), self.marker)
        self.batch.assert_called_once()
        self.assertEqual(len(self.batch.call_args.args[2]["items"]), 1)


class BootstrapTransitions(unittest.TestCase):
    def exercise(self, serving, mode="repeat", *, drift=None, fail_final=False, bad_reply=None):
        state = Path.cwd()
        upgrade = mode == "upgrade"
        path = state / ("serving/resources.json" if serving else "controllers/resources.json")
        marker = inventory(serving)
        original = bootstrap.resources(OWNER, "fixture", serving=serving)
        marker["spec_digest"] = bootstrap.digest(canonical(original))
        records = marker["resources"]
        self.target = next(k for k in records if k.startswith("ValidatingAdmissionPolicy/"))
        if mode == "fresh":
            records.clear()
        elif mode == "resume" or drift == "incomplete":
            marker["ready"] = False
            del records[next(reversed(records))]
        if drift == "profile":
            marker["spec_digest"] = "other"
        if drift == "stale":
            records[self.target]["document"]["spec"]["failurePolicy"] = "Ignore"
        self.previous = deepcopy(records)
        live = {k: deepcopy(r["document"]) for k, r in records.items()}
        self.snapshots = []
        self.operations = []
        self.reads = []

        def save(destination, value):
            self.assertEqual(destination, path)
            self.snapshots.append(deepcopy(value))

        def read_batch(state, args, request):
            self.reads.append(len(request["items"]))
            if self.snapshots:
                self.assertFalse(any(m["ready"] for m in self.snapshots))
                if fail_final:
                    raise Rejected("final_read_failed")
            return response(list(live.values())[::-1])

        def get(state, doc):
            key = kube_storage.reference(doc)
            if drift == "preexisting" or (drift == "late" and self.snapshots):
                return deepcopy(doc)
            observed = deepcopy(live.get(key))
            if observed is not None:
                observed["metadata"]["resourceVersion"] = "42"
                if key == self.target and drift:
                    if drift == "missing":
                        return None
                    if drift == "body":
                        observed["spec"]["failurePolicy"] = "Ignore"
                    elif isinstance(drift, dict):
                        observed["metadata"].update(drift)
                    live[key] = deepcopy(observed)
            return observed

        def apply(state, args, doc):
            key = kube_storage.reference(doc)
            self.operations.append(args[0])
            result = deepcopy(doc)
            if args[0] == "create":
                self.assertNotIn(key, live)
                result["metadata"]["uid"] = f"created-{len(live)}"
            else:
                self.assertEqual(args[0], "replace")
                self.assertEqual(doc["metadata"]["uid"], live[key]["metadata"]["uid"])
                self.assertEqual(doc["metadata"]["resourceVersion"], "42")
                if bad_reply:
                    result["metadata"].update(bad_reply)
            live[key] = result
            return SimpleNamespace(stdout=canonical(result))

        image = "upgrade" if upgrade else "fixture"
        with (
            patch.object(Path, "exists", return_value=mode != "fresh"),
            patch.object(bootstrap, "workspace_id", return_value=OWNER),
            patch.object(bootstrap, "image_profile", return_value={"image": image}),
            patch.object(bootstrap, "read_json", return_value=deepcopy(marker)),
            patch.object(bootstrap, "write_json", side_effect=save),
            patch.object(bootstrap, "no_active_jobs") as jobs,
            patch.object(bootstrap, "check_policy"),
            patch.object(kube_storage, "validate"),
            patch.object(kube_storage, "get", side_effect=get),
            patch.object(kube_resource_readback, "kubectl", side_effect=read_batch),
            patch.object(bootstrap, "kubectl", side_effect=apply),
        ):
            report = bootstrap.bootstrap(state, state, image, replace=upgrade, serving=serving)
            self.assertEqual(jobs.call_count, int(upgrade))
            return report

    def test_drift_after_initial_read_cannot_be_adopted_or_replaced(self):
        for serving in (True, False):
            for mode in ("repeat", "upgrade"):
                for drift in (
                    "missing",
                    "body",
                    {"uid": "foreign"},
                    {"labels": {WORKSPACE: "foreign"}},
                    {"deletionTimestamp": "2026-01-01T00:00:00Z"},
                    {"namespace": "foreign"},
                ):
                    with self.subTest(serving=serving, mode=mode, drift=drift):
                        with self.assertRaises(Rejected):
                            self.exercise(serving, mode, drift=drift)
                        self.assertEqual(self.operations, [])
                        self.assertFalse(self.snapshots[-1]["ready"])
                        self.assertEqual(
                            self.snapshots[-1]["resources"][self.target], self.previous[self.target]
                        )

    def test_ownership_and_upgrade_permissions_are_not_relaxed(self):
        for mode, drift, reason in (
            ("fresh", "preexisting", "unowned_resources"),
            ("fresh", "late", "unowned_resource"),
            ("repeat", "profile", "profile_change_requires_replace"),
            ("repeat", "stale", "resource_update_not_authorized"),
            ("upgrade", "incomplete", "resource_set_change_requires_migration"),
        ):
            with self.subTest(mode=mode, drift=drift):
                with self.assertRaisesRegex(Rejected, f"^controller_{reason}$"):
                    self.exercise(True, mode, drift=drift)
                self.assertEqual(self.operations, [])
                self.assertFalse(any(m["ready"] for m in self.snapshots))

    def test_missing_version_blocks_replace(self):
        for serving in (True, False):
            with self.subTest(serving=serving):
                with self.assertRaises(Rejected):
                    self.exercise(serving, "upgrade", drift={"resourceVersion": None})
                self.assertEqual(self.operations, [])
                self.assertFalse(self.snapshots[-1]["ready"])

    def test_replace_reply_cannot_change_recorded_identity(self):
        for serving in (True, False):
            for change in ({"uid": "foreign"}, {"labels": {}}, {"namespace": "other"}):
                with self.subTest(serving=serving, change=change):
                    with self.assertRaises(Rejected):
                        self.exercise(serving, "upgrade", bad_reply=change)
                    self.assertEqual(self.operations, ["replace"])
                    self.assertFalse(self.snapshots[-1]["ready"])
                    self.assertEqual(
                        self.snapshots[-1]["resources"][self.target], self.previous[self.target]
                    )

    def test_final_failure_never_persists_ready(self):
        for serving in (True, False):
            for mode in ("fresh", "repeat", "upgrade", "resume"):
                with self.subTest(serving=serving, mode=mode):
                    with self.assertRaisesRegex(Rejected, "^final_read_failed$"):
                        self.exercise(serving, mode, fail_final=True)
                    self.assertTrue(self.snapshots)
                    self.assertFalse(any(m["ready"] for m in self.snapshots))

    def test_resume_and_upgrade_publish_ready_only_after_full_readback(self):
        for serving, count in ((True, 5), (False, 10)):
            for mode, reads, operations in (
                ("fresh", [count], ["create"] * count),
                ("repeat", [count, count], []),
                ("resume", [count - 1, count], ["create"]),
                ("upgrade", [count, count], ["replace"] * (count // 5)),
            ):
                with self.subTest(serving=serving, mode=mode):
                    report = self.exercise(serving, mode)
                    self.assertEqual(report["status"], "ready")
                    self.assertEqual(self.reads, reads)
                    self.assertEqual(self.operations, operations)
                    self.assertTrue(self.snapshots[-1]["ready"])
                    self.assertEqual(len(self.snapshots[-1]["resources"]), count)


if __name__ == "__main__":
    unittest.main()
