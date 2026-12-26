"""Real witnesses/Recovery with strict Docker boundaries; no infrastructure."""

import copy
import importlib
import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path
from threading import Event, current_thread
from unittest.mock import call, patch

from mlsecops import cluster, kube_storage, storage_bootstrap, storage_pki
from mlsecops.contracts import Rejected, bounded_read, digest, read_json, write_json
from scripts import ci_consumer_recovery as recovery
from scripts import serving_campaign as campaign
from scripts.ci_consumer_native_qualification import DockerBoundary, workspace
from scripts.ci_producer_cluster_qualification import OWNER, SOURCE

PHASES = ("M13", "M14", "M15")
ALL_IDS = ["ps", "--all", "--quiet", "--no-trunc"]
SQL_ID = "1" * 64
IDS = {phase: str(i + 2) * 64 for i, phase in enumerate(PHASES)}


class LifecycleLoadTests(unittest.TestCase):
    def setUp(self):
        from scripts import ci_serving_native_qualification as baseline

        self.fx = baseline.DriverTests()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.native = self.fx.m
        self.lifecycle = self.native.lifecycle.Lifecycle
        self.enterContext(
            patch.object(self.native.lifecycle, "load_image", side_effect=AssertionError("no load"))
        )
        self.enterContext(patch.object(self.lifecycle, "load", self.fx.native_load))
        self.cleanup = self.enterContext(patch.object(self.lifecycle, "cleanup"))

    def assert_refused(self, reason):
        result = self.fx.execute(cleanup=True)
        self.assertEqual((result["status"], result["stage"]), ("fail", "cleanup"))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.cleanup.assert_not_called()
        self.fx.assert_location(
            result,
            self.native.lifecycle,
            f'raise Rejected("ci_serving_recovery_journal_{reason}") from None',
        )

    def test_materialize_failure_before_begin_never_creates_or_adopts_a_witness(self):
        self.fx.faults["materialize"] = Rejected("PRIVATE-materialize")
        with patch.object(self.native.recovery_campaign, "capture", return_value={}):
            result = self.fx.execute(with_recovery=True)
        self.assertEqual((result["status"], result["stage"]), ("fail", "materialize"))
        self.assertEqual(result["gate_counts"], dict.fromkeys(PHASES, 0))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.assertNotIn("begin", self.fx.events)
        self.assertEqual(self.fx.events.count("offline"), 2)
        self.assert_refused("missing")
        self.assertFalse((self.fx.producer / self.native.lifecycle.DIRECTORY).exists())

    def test_unreadable_directory_is_distinct_from_missing_ownership(self):
        for error, reason in (
            (NotADirectoryError, "not_directory"),
            (PermissionError, "denied"),
            (OSError, "unreadable"),
        ):
            with (
                self.subTest(reason=reason),
                patch.object(Path, "iterdir", side_effect=error("PRIVATE-path")),
            ):
                self.assert_refused(reason)


class ServingRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(
            importlib.util.find_spec("scripts.ci_serving_recovery"), "lifecycle missing"
        )
        self.module = importlib.import_module("scripts.ci_serving_recovery")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.producer, self.state = self.root / "producer", self.root / "consumer"
        workspace(self.producer, "a" * 32)
        workspace(self.state, "b" * 32)
        self.docker = DockerBoundary()
        self.spec = dict(
            workspace_id="b" * 32,
            config_digest="c" * 64,
            name="consumer",
            volume="consumer-data",
            network="consumer-net",
            port=15440,
        )
        self.enterContext(patch.object(storage_bootstrap, "docker", self.docker.docker))
        self.enterContext(
            patch.object(storage_bootstrap, "specification", return_value=(self.spec, {}))
        )
        self.enterContext(patch.object(storage_pki, "initialize"))
        self.enterContext(patch.object(storage_pki, "validate", return_value={}))
        self.enterContext(
            patch.object(
                storage_bootstrap,
                "validate",
                side_effect=lambda state: read_json(state / "storage.json"),
            )
        )
        self.sql_boot = self.enterContext(
            patch.object(storage_bootstrap, "bootstrap", side_effect=self.sql)
        )
        self.cluster_boot = self.enterContext(
            patch.object(cluster, "bootstrap", side_effect=self.node)
        )
        self.kube_boot = self.enterContext(
            patch.object(kube_storage, "bootstrap", side_effect=self.kube)
        )
        image_id = SOURCE["image_id"]
        self.load_image = self.enterContext(
            patch.object(
                self.module,
                "load_image",
                return_value=("trusted-mlsecops:sha-" + image_id.removeprefix("sha256:"), image_id),
            )
        )
        self.enterContext(patch.object(cluster, "command", side_effect=self.command))
        self.enterContext(patch.object(campaign, "command", side_effect=self.command))
        self.enterContext(
            patch.object(
                cluster,
                "validate_cluster",
                side_effect=lambda state: read_json(state / "cluster.json"),
            )
        )
        self.enterContext(
            patch.object(
                kube_storage,
                "validate",
                side_effect=lambda state: read_json(state / "kubernetes-storage/marker.json"),
            )
        )
        self.owned = self.enterContext(
            patch.object(campaign, "owned_node", side_effect=self.owned_node)
        )
        for target in ("subprocess.run", "subprocess.Popen", "socket.socket"):
            self.enterContext(patch(target, side_effect=AssertionError("no infrastructure")))
        self.life = self.module.Lifecycle.begin(
            self.producer, self.state, run_owner=OWNER, source=SOURCE
        )

    def record(self, name):
        return read_json(self.producer / self.module.DIRECTORY / name / recovery.RECORD)

    def load(self, **changes):
        return self.module.Lifecycle.load(
            self.producer, **(dict(run_owner=OWNER, source=SOURCE) | changes)
        )

    def command(self, args):
        if args == ["kind", "get", "clusters"]:
            return (
                cluster.NAME
                if any(
                    row["Config"]["Labels"].get(recovery.KIND_LABEL) == cluster.NAME
                    for row in self.docker.rows.values()
                )
                else ""
            )
        if args == ["docker", "ps", "-aq", "--no-trunc"]:
            return "\n".join(self.docker.rows)
        if args == ["docker", "volume", "ls", "--format", "{{.Name}}"]:
            return "\n".join(self.docker.volumes)
        raise AssertionError(args)

    def sql(self, state, *, port):
        self.assertEqual(state, self.state)
        self.assertEqual(port, 15440)
        self.assertFalse(self.record("SQL")["sql"]["observed"])
        self.docker.add(
            SQL_ID,
            self.spec["name"],
            {storage_bootstrap.WORKSPACE_LABEL: "b" * 32, storage_bootstrap.CONFIG_LABEL: "c" * 64},
        )
        write_json(state / "storage.json", self.spec | dict(container_id=SQL_ID))

    def node(self, state):
        self.assertEqual(state, self.state)
        self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])
        armed = [
            g
            for g in PHASES
            if (entry := self.record(g)["cluster"]) is not None and entry["observed"] is False
        ]
        self.assertEqual(len(armed), 1)
        phase = armed[0]
        self.docker.add(
            IDS[phase],
            cluster.NODE,
            {recovery.KIND_LABEL: cluster.NAME, "io.x-k8s.kind.role": "control-plane"},
        )
        name = phase + "-volume"
        self.docker.volumes.add(name)
        self.docker.volume_info[name] = dict(
            Name=name, Driver="local", CreatedAt=phase, Labels=None, Options=None
        )
        self.docker.rows[IDS[phase]]["Mounts"] = [dict(Type="volume", Name=name)]
        write_json(state / "cluster.json", dict(workspace_id="b" * 32, namespace_uid=phase))
        (state / "kubeconfig").write_bytes(b"private-fixture-kubeconfig")

    def kube(self, state):
        phase = read_json(state / "cluster.json")["namespace_uid"]
        write_json(state / "kubernetes-storage/marker.json", dict(volume_uid=phase))

    def owned_node(self, state):
        phase = read_json(state / "cluster.json")["namespace_uid"]
        return dict(container=IDS[phase], namespace=phase, volumes=[phase + "-volume"])

    def active(self):
        pin = self.life.bootstrap_sql(self.state)
        self.life.start(self.state, pin)
        return pin

    def assert_m13_recoverable(self):
        self.assertTrue(self.record("M13")["cluster"]["observed"])
        reloaded = self.load()
        for life in (self.life, reloaded):
            self.assertNotIn("active", life.record["phases"].values())
        self.assertEqual(reloaded.cleanup(), dict.fromkeys((*PHASES, "SQL"), True))
        self.assertNotIn(IDS["M13"], self.docker.rows)
        self.assertFalse(self.docker.volumes)
        self.assertFalse(self.docker.rows[SQL_ID]["State"]["Running"])

    def test_unrecorded_m13_observation_blocks_both_operations(self):
        pin = self.life.bootstrap_sql(self.state)
        with patch.object(recovery.Recovery, "observe_cluster", return_value=None) as observe:
            with self.assertRaises(Rejected):
                self.life.start(self.state, pin)
            observe.assert_called_once()
        self.assertFalse(self.record("M13")["cluster"]["observed"])
        self.load_image.assert_not_called()
        self.kube_boot.assert_not_called()
        self.assertNotIn("active", self.load().record["phases"].values())
        self.assertFalse(self.load().cleanup()["M13"])
        self.assertIn(IDS["M13"], self.docker.rows)

    def assert_foreign_node_refused(self, **changes):
        self.owned.side_effect = lambda state: self.owned_node(state) | changes
        with self.assertRaises(Rejected):
            self.active()
        self.owned.assert_called_with(self.state)
        self.load_image.assert_not_called()
        self.kube_boot.assert_not_called()
        self.assert_m13_recoverable()

    def test_foreign_m13_container_blocks_both_operations(self):
        self.assert_foreign_node_refused(container="f" * 64)

    def test_foreign_m13_volume_blocks_both_operations(self):
        self.assert_foreign_node_refused(volumes=["foreign-volume"])

    def assert_preparation_refused(self):
        with self.assertRaises(Rejected):
            self.active()
        self.load_image.assert_called_once_with(self.state, SOURCE["image_id"])
        self.kube_boot.assert_called_once_with(self.state)
        marker = read_json(self.state / "kubernetes-storage/marker.json")
        self.assertEqual(marker, {"volume_uid": "M13"})
        self.assert_m13_recoverable()

    def test_m13_namespace_change_during_preparation_blocks_activation(self):
        def replace_namespace(state):
            self.owned.assert_called_with(state)
            self.kube(state)
            self.owned.side_effect = lambda path: self.owned_node(path) | {"namespace": "foreign"}

        self.kube_boot.side_effect = replace_namespace
        self.assert_preparation_refused()

    def test_m13_image_load_error_blocks_activation_after_storage(self):
        self.load_image.side_effect = Rejected("image load failed")
        self.assert_preparation_refused()

    def test_changed_m13_image_id_with_expected_tag_blocks_activation(self):
        tag, _ = self.load_image.return_value
        self.load_image.return_value = tag, "sha256:" + "f" * 64
        self.assert_preparation_refused()

    def test_changed_m13_image_tag_with_expected_id_blocks_activation(self):
        self.load_image.return_value = "trusted-mlsecops:sha-" + "f" * 64, SOURCE["image_id"]
        self.assert_preparation_refused()

    def test_m13_rechecks_source_pin_after_preparation(self):
        def change_marker(state):
            self.kube(state)
            path = state / "storage.json"
            path.write_bytes(bounded_read(path) + b" ")

        self.kube_boot.side_effect = change_marker
        self.assert_preparation_refused()

    def synchronize_preload(self, *, fail_storage=False):
        caller = current_thread()
        loading, storage_done, loaded = Event(), Event(), Event()

        def load(state, image):
            self.assertIsNot(current_thread(), caller)
            self.assertEqual(image, SOURCE["image_id"])
            self.owned.assert_called_with(state)
            loading.set()
            self.assertTrue(storage_done.wait(timeout=5))
            loaded.set()
            return self.load_image.return_value

        def storage(state):
            try:
                self.assertIs(current_thread(), caller)
                self.owned.assert_called_with(state)
                self.assertTrue(loading.wait(timeout=5))
                if fail_storage:
                    raise Rejected("storage bootstrap failed")
                self.kube(state)
            finally:
                storage_done.set()

        self.load_image.side_effect = load
        self.kube_boot.side_effect = storage
        return loaded

    def test_m13_storage_failure_waits_for_image_before_cleanup(self):
        loaded = self.synchronize_preload(fail_storage=True)
        with self.assertRaisesRegex(Rejected, "storage bootstrap failed"):
            self.active()
        self.assertTrue(loaded.is_set())
        self.load_image.assert_called_once_with(self.state, SOURCE["image_id"])
        self.kube_boot.assert_called_once_with(self.state)
        self.assert_m13_recoverable()

    def test_m13_overlaps_pinned_image_load_with_storage_on_calling_thread(self):
        loaded = self.synchronize_preload()
        self.active()
        self.assertTrue(loaded.is_set())
        self.load_image.assert_called_once_with(self.state, SOURCE["image_id"])
        self.kube_boot.assert_called_once_with(self.state)
        self.assertEqual(
            self.load().record["phases"], dict(M13="active", M14="unused", M15="unused")
        )

    def test_both_transitions_join_preloads_before_activation(self):
        pin = self.active()
        for phase, successor in (("M13", "M14"), ("M14", "M15")):
            self.load_image.reset_mock()
            self.kube_boot.reset_mock()
            loaded = self.synchronize_preload()
            self.life.transition(self.state, phase, pin)
            self.assertTrue(loaded.is_set())
            self.load_image.assert_called_once_with(self.state, SOURCE["image_id"])
            self.kube_boot.assert_called_once_with(self.state)
            current = self.load().record
            self.assertIsNone(current["pending"])
            self.assertEqual(current["phases"][phase], "retired")
            self.assertEqual(current["phases"][successor], "active")
        self.assertEqual(self.load().cleanup(), dict.fromkeys((*PHASES, "SQL"), True))

    def assert_pending_cleanup(self, phase, successor, pin):
        reloaded = self.load()
        self.assertEqual(reloaded.record["pending"], [phase, successor])
        self.assertEqual(reloaded.record["phases"][phase], "retired")
        self.assertEqual(reloaded.record["phases"][successor], "starting")
        self.assertNotIn("active", reloaded.record["phases"].values())
        with self.assertRaises(Rejected):
            reloaded.transition(self.state, phase, pin)
        self.assertEqual(reloaded.cleanup(), dict.fromkeys((*PHASES, "SQL"), True))
        self.assertFalse(self.docker.volumes)
        self.assertFalse(self.docker.rows[SQL_ID]["State"]["Running"])

    def test_m14_wrong_image_blocks_activation_and_retry(self):
        pin = self.active()
        self.load_image.reset_mock()
        tag, _ = self.load_image.return_value
        self.load_image.return_value = tag, "sha256:" + "f" * 64
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M13", pin)
        self.assert_pending_cleanup("M13", "M14", pin)
        self.load_image.assert_called_once_with(self.state, SOURCE["image_id"])

    def test_m15_foreign_node_blocks_preload_and_storage(self):
        pin = self.active()
        self.life.transition(self.state, "M13", pin)
        self.load_image.reset_mock()
        self.kube_boot.reset_mock()

        def foreign(state):
            node = self.owned_node(state)
            if node["namespace"] == "M15":
                node["container"] = IDS["M14"]
            return node

        self.owned.side_effect = foreign
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M14", pin)
        self.load_image.assert_not_called()
        self.kube_boot.assert_not_called()
        self.assert_pending_cleanup("M14", "M15", pin)

    def test_m14_changed_namespace_during_preload_is_not_activated(self):
        pin = self.active()

        def change_namespace(state):
            self.kube(state)
            self.owned.side_effect = lambda path: self.owned_node(path) | {"namespace": "foreign"}

        self.kube_boot.side_effect = change_namespace
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M13", pin)
        self.assert_pending_cleanup("M13", "M14", pin)

    def test_m15_waits_for_image_when_storage_fails(self):
        pin = self.active()
        self.life.transition(self.state, "M13", pin)
        loaded = self.synchronize_preload(fail_storage=True)
        with self.assertRaisesRegex(Rejected, "storage bootstrap failed"):
            self.life.transition(self.state, "M14", pin)
        self.assertTrue(loaded.is_set())
        self.assert_pending_cleanup("M14", "M15", pin)

    def test_wrong_run_source_and_producer_workspace_refuse_without_actions(self):
        for changes in (
            dict(run_owner=OWNER | {"run_attempt": 2}),
            dict(source=SOURCE | {"image_id": "sha256:" + "f" * 64}),
        ):
            with self.assertRaises(Rejected):
                self.load(**changes)
        path = self.producer / "workspace.json"
        path.write_bytes(bounded_read(path) + b" ")
        with self.assertRaises(Rejected):
            self.life.cleanup()
        self.assertFalse(self.docker.mutations)

    def test_missing_record_and_foreign_child_witness_are_not_absence(self):
        self.active()
        directory = self.producer / self.module.DIRECTORY
        (directory / "M15" / recovery.RECORD).unlink()
        record = self.record("M13")
        record["run_owner"]["run_id"] += 1
        write_json(directory / "M13" / recovery.RECORD, record)
        result = self.load().cleanup()
        self.assertFalse(result["M15"] or result["M13"])
        self.assertTrue(result["SQL"])
        self.assertIn(IDS["M13"], self.docker.rows)

    def test_foreign_ids_labels_and_shared_volume_are_never_deleted(self):
        self.active()
        original = copy.deepcopy(self.docker.rows)
        for kind in ("id", "label", "shared"):
            self.docker.rows = copy.deepcopy(original)
            if kind == "id":
                self.docker.rows["f" * 64] = self.docker.rows.pop(IDS["M13"])
                self.docker.rows["f" * 64]["Id"] = "f" * 64
            elif kind == "label":
                self.docker.rows[IDS["M13"]]["Config"]["Labels"]["foreign"] = "owner"
            else:
                self.docker.add("f" * 64, "foreign", {})
                self.docker.rows["f" * 64]["Mounts"] = [dict(Type="volume", Name="M13-volume")]
            result = self.load().cleanup()
            self.assertFalse(result["M13"])
            self.assertFalse(any(action[0] == "rm" for action in self.docker.mutations))

    def test_unrelated_container_vanishes_during_both_id_checks_on_transition(self):
        pin = self.active()
        transient = ["e" * 64, "f" * 64]
        listed = []

        def disappear(args, **kwargs):
            if args != ALL_IDS:
                return self.docker.docker(args, **kwargs)
            handle = transient[len(listed)]
            self.docker.add(handle, "temporary-trust", {})
            result = self.docker.docker(args, **kwargs)
            del self.docker.rows[handle]
            listed.append(handle)
            return result

        with patch.object(storage_bootstrap, "docker", side_effect=disappear) as docker:
            self.life.transition(self.state, "M13", pin)
        self.assertEqual(listed, transient)
        for handle in transient:
            self.assertNotIn(
                call(["container", "inspect", handle], check=False), docker.call_args_list
            )
        self.assertEqual(
            self.docker.mutations, [("rm", "--force", IDS["M13"]), ("volume", "rm", "M13-volume")]
        )
        self.assertIn(IDS["M14"], self.docker.rows)
        self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])

    def test_invalid_or_duplicate_unrelated_id_rejects_entire_list_before_inspect(self):
        self.active()
        witness = self.life._witness("M13")

        def corrupt(args, **kwargs):
            result = self.docker.docker(args, **kwargs)
            if args == ALL_IDS:
                result.stdout += b"\n" + bad.encode()
            return result

        for bad in ("f" * 12, "g" * 64, SQL_ID):
            with (
                self.subTest(bad=bad),
                patch.object(storage_bootstrap, "docker", side_effect=corrupt) as docker,
            ):
                with self.assertRaises(Rejected):
                    witness.delete_cluster()
                self.assertEqual(docker.call_args, call(ALL_IDS))
                self.assertFalse(self.docker.mutations)

    def test_renamed_and_unlabelled_recorded_node_fails_identity_check(self):
        self.active()
        node = self.docker.rows[IDS["M13"]]
        node["Name"] = "/renamed"
        node["Config"]["Labels"] = {}
        with patch.object(storage_bootstrap, "inspect", wraps=storage_bootstrap.inspect) as inspect:
            with self.assertRaises(Rejected):
                self.life._witness("M13").delete_cluster()
            inspect.assert_called_once_with("container", IDS["M13"])
        self.assertFalse(self.docker.mutations)

    def test_changed_recorded_identity_blocks_deletion(self):
        self.active()
        record = self.record("M13")
        record["cluster"]["containers"][IDS["M13"]]["id"] = "f" * 64
        write_json(self.producer / self.module.DIRECTORY / "M13" / recovery.RECORD, record)
        with self.assertRaises(Rejected):
            self.load()._witness("M13").delete_cluster()
        self.assertFalse(self.docker.mutations)
        self.assertEqual(self.record("M13"), record)

    def test_hidden_recorded_id_after_remove_blocks_volume_delete(self):
        self.active()

        def still_live(args, **kwargs):
            result = self.docker.docker(args, **kwargs)
            if args[0] == "rm":
                self.docker.add(IDS["M13"], "renamed", {})
            return result

        with patch.object(storage_bootstrap, "docker", side_effect=still_live):
            with self.assertRaises(Rejected):
                self.life._witness("M13").delete_cluster()
        self.assertEqual(self.docker.mutations, [("rm", "--force", IDS["M13"])])
        self.assertIn("M13-volume", self.docker.volumes)

    def test_new_unlabelled_volume_user_after_remove_blocks_volume_delete(self):
        self.active()
        foreign = "f" * 64

        def attach(args, **kwargs):
            result = self.docker.docker(args, **kwargs)
            if args[0] == "rm":
                self.docker.add(foreign, "unrelated", {})
                self.docker.rows[foreign]["Mounts"] = [dict(Type="volume", Name="M13-volume")]
            return result

        with patch.object(storage_bootstrap, "docker", side_effect=attach):
            with self.assertRaises(Rejected):
                self.life._witness("M13").delete_cluster()
        self.assertEqual(self.docker.mutations, [("rm", "--force", IDS["M13"])])
        self.assertIn("M13-volume", self.docker.volumes)

    def test_out_of_order_duplicate_and_unknown_phases_fail_closed(self):
        with self.assertRaises(Rejected):
            self.life.start(self.state, "f" * 64)
        pin = self.active()
        for phase in ("M14", "M15", "../M13", "M11-M12", None):
            with self.assertRaises(Rejected):
                self.life.transition(self.state, phase, pin)
        with self.assertRaises(Rejected):
            self.life.start(self.state, pin)
        with self.assertRaises(Rejected):
            self.life.bootstrap_sql(self.state)
        self.assertFalse(self.docker.mutations)

    def test_partial_sql_and_cluster_bootstrap_observed_in_finally(self):
        def failed_sql(*args, **kwargs):
            self.sql(*args, **kwargs)
            raise Rejected("partial")

        self.sql_boot.side_effect = failed_sql
        with self.assertRaises(Rejected):
            self.life.bootstrap_sql(self.state)
        self.assertTrue(self.record("SQL")["sql"]["observed"])
        self.assertTrue(all(self.load().cleanup().values()))

    def test_partial_cluster_bootstrap_can_cleanup_after_view_deletion(self):
        pin = self.life.bootstrap_sql(self.state)

        def failed(state):
            self.node(state)
            (state / "cluster.json").unlink()
            raise Rejected("partial-kind")

        self.cluster_boot.side_effect = failed
        with self.assertRaises(Rejected):
            self.life.start(self.state, pin)
        self.load_image.assert_not_called()
        self.kube_boot.assert_not_called()
        self.assertTrue(self.record("M13")["cluster"]["observed"])
        shutil.rmtree(self.state)
        with patch.object(cluster, "validate_cluster", side_effect=AssertionError("no API")):
            self.assertTrue(all(self.load().cleanup().values()))
        self.assertFalse(self.docker.rows[SQL_ID]["State"]["Running"])
        self.assertEqual(self.docker.volumes, set())

    def test_observation_failure_prevents_adoption_or_retry(self):
        pin = self.life.bootstrap_sql(self.state)
        with patch.object(
            recovery.Recovery, "observe_cluster", side_effect=Rejected("observation")
        ):
            with self.assertRaises(Rejected):
                self.life.start(self.state, pin)
        with self.assertRaises(Rejected):
            self.load().start(self.state, pin)
        self.load_image.assert_not_called()
        self.kube_boot.assert_not_called()
        result = self.load().cleanup()
        self.assertFalse(result["M13"])
        self.assertTrue(result["SQL"])
        self.assertIn(IDS["M13"], self.docker.rows)

    def test_all_phases_preserve_sql_pin_and_archive_before_bootstrap(self):
        pin = self.active()
        self.load_image.assert_called_once_with(self.state, SOURCE["image_id"])
        packets = []
        for phase in ("M13", "M14"):
            packets.append(self.life.transition(self.state, phase, pin))
            self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])
            self.assertEqual(digest(bounded_read(self.state / "storage.json")), pin)
            retired = self.state / "ci-serving-retired" / phase
            self.assertEqual(read_json(retired / "cluster.json")["namespace_uid"], phase)
        self.assertEqual(len(campaign.chain(packets, pin)), 3)
        self.assertEqual(
            self.load_image.call_args_list, [call(self.state, SOURCE["image_id"])] * len(PHASES)
        )
        directory = self.producer / self.module.DIRECTORY
        for name in ("SQL", *PHASES):
            owner = self.producer if name == "SQL" else self.state
            self.assertEqual(
                bounded_read(directory / name / "workspace.json"),
                bounded_read(owner / "workspace.json"),
            )
            self.assertEqual(
                {
                    str(p.relative_to(directory / name)).replace("\\", "/")
                    for p in (directory / name).rglob("*")
                    if p.is_file()
                },
                {"workspace.json", recovery.RECORD},
            )
        self.assertTrue(all(self.load().cleanup().values()))
        self.assertTrue(all(self.load().cleanup().values()))
        with self.assertRaises(Rejected):
            self.load().transition(self.state, "M14", pin)

    def test_reverse_cleanup_attempts_sql_after_cluster_failure(self):
        self.active()
        self.docker.fail_remove = True
        order = []
        original = self.life._witness

        def observed(name):
            order.append(name)
            return original(name)

        with patch.object(self.life, "_witness", observed):
            result = self.life.cleanup()
        self.assertEqual(order, ["M15", "M14", "M13", "SQL"])
        self.assertFalse(result["M13"])
        self.assertTrue(result["SQL"])

    def test_transition_failure_blocks_retry_and_preserves_sql_for_cleanup(self):
        pin = self.active()
        self.kube_boot.side_effect = Rejected("storage bootstrap failed")
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M13", pin)
        self.assertTrue(self.record("M14")["cluster"]["observed"])
        self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])
        with self.assertRaises(Rejected):
            self.load().transition(self.state, "M13", pin)
        self.assertTrue(all(self.load().cleanup().values()))

    def test_marker_archive_failure_blocks_next_phase_without_adoption(self):
        pin = self.active()
        with patch.object(Path, "rename", side_effect=OSError("archive")):
            with self.assertRaises(OSError):
                self.life.transition(self.state, "M13", pin)
        self.assertIsNone(self.record("M14")["cluster"])
        self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])
        with self.assertRaises(Rejected):
            self.load().transition(self.state, "M13", pin)
        self.assertTrue(all(self.load().cleanup().values()))

    def test_changed_sql_pin_workspace_or_live_identity_blocks_transition(self):
        pin = self.active()
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M13", "f" * 64)
        path = self.state / "workspace.json"
        raw = bounded_read(path)
        path.write_bytes(raw + b" ")
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M13", pin)
        path.write_bytes(raw)
        self.docker.rows[SQL_ID]["Config"]["Labels"]["foreign"] = "owner"
        with self.assertRaises(Rejected):
            self.life.transition(self.state, "M13", pin)
        self.assertFalse(self.docker.mutations)

    def test_exclusive_begin_and_state_inside_witness_are_refused(self):
        with self.assertRaises(FileExistsError):
            self.module.Lifecycle.begin(self.producer, self.state, run_owner=OWNER, source=SOURCE)
        with self.assertRaises(Rejected):
            self.module.Lifecycle.begin(self.state, self.state, run_owner=OWNER, source=SOURCE)

    def test_noop_delete_never_advances_phase(self):
        pin = self.active()
        with patch.object(recovery.Recovery, "delete_cluster", return_value=None):
            with self.assertRaises(Rejected):
                self.life.transition(self.state, "M13", pin)
        self.assertIsNone(self.record("M14")["cluster"])
        self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])

    def test_missing_phase_directory_does_not_skip_independent_sql_cleanup(self):
        self.active()
        shutil.rmtree(self.producer / self.module.DIRECTORY / "M15")
        result = self.load().cleanup()
        self.assertFalse(result["M15"])
        self.assertTrue(result["M13"] and result["SQL"])

    def test_incomplete_or_foreign_future_witness_blocks_new_resources(self):
        pin = self.life.bootstrap_sql(self.state)
        path = self.producer / self.module.DIRECTORY / "M15" / recovery.RECORD
        raw = bounded_read(path)
        for fault in ("missing", "foreign"):
            with self.subTest(fault=fault):
                if fault == "missing":
                    path.unlink()
                else:
                    record = read_json(path)
                    record["source"]["source_revision"] = "f" * 40
                    write_json(path, record)
                with self.assertRaises((Rejected, FileNotFoundError)):
                    self.load().start(self.state, pin)
                self.cluster_boot.assert_not_called()
                path.write_bytes(raw)

    def test_sql_failure_is_reported_after_all_cluster_removal(self):
        pin = self.active()
        self.docker.fail_stop = True
        result = self.life.cleanup()
        self.assertTrue(all(result[g] for g in PHASES))
        self.assertFalse(result["SQL"])
        self.assertTrue(self.docker.rows[SQL_ID]["State"]["Running"])
        with self.assertRaises(Rejected):
            self.load().transition(self.state, "M13", pin)
        self.docker.fail_stop = False
        self.assertTrue(all(self.load().cleanup().values()))

    def test_missing_prepared_pki_cannot_create_keys_or_sql(self):
        with patch.object(storage_pki, "validate", side_effect=Rejected("missing PKI")):
            with self.assertRaises(Rejected):
                self.life.bootstrap_sql(self.state)
        self.sql_boot.assert_not_called()
        self.assertIsNone(self.record("SQL")["sql"])

    def test_malformed_external_bindings_and_missing_owner_manifest_refuse(self):
        for changes in (
            dict(run_owner=OWNER | {"run_id": True}),
            dict(run_owner=OWNER | {"repository": "foreign/repo"}),
            dict(run_owner=OWNER | {"producer_job": "../bad"}),
            dict(source=SOURCE | {"image_id": "tag:latest"}),
            dict(source=SOURCE | {"extra": "field"}),
        ):
            with self.assertRaises(Rejected):
                self.load(**changes)
        (self.producer / self.module.DIRECTORY / "lifecycle.json").unlink()
        with self.assertRaises((Rejected, FileNotFoundError)):
            self.load()
        self.assertFalse(self.docker.mutations)

    def test_cleanup_record_write_failure_cannot_return_success(self):
        self.active()
        with patch.object(self.module, "write_json", side_effect=OSError("record")):
            with self.assertRaises(OSError):
                self.life.cleanup()
        self.assertNotIn(IDS["M13"], self.docker.rows)
        self.assertFalse(self.docker.rows[SQL_ID]["State"]["Running"])


if __name__ == "__main__":
    unittest.main()
