"""Three disposable cluster identities with the existing simulated producer fixture."""

import unittest
from threading import Barrier, current_thread
from unittest.mock import call, patch

from mlsecops.contracts import Rejected, write_json
from scripts import ci_handoff_hooks_qualification as hooks_fixture
from scripts import ci_producer_cluster_qualification as fake
from scripts import ci_security_clusters as clusters
from scripts import controller_serving_handoff as handoff


class Generations(unittest.TestCase):
    def setUp(self):
        case = fake.ProducerClusterTests()
        case.setUp()
        self.fixture = f = self.enterContext(case.fixture())
        self.root, self.state = f.root, f.producer
        case.helper.start(self.root, self.state)
        self.assertEqual(len(f.nodes), 1)

    def next_cluster(self, index, fail=False):
        f = self.fixture
        delete, bootstrap = clusters.hooks(self.root, index)
        delete()
        self.assertFalse(f.nodes)
        self.assertFalse(f.volumes)
        self.enterContext(patch.object(fake, "HANDLE", str(index) * 64))
        self.enterContext(patch.object(fake, "VOLUME", f"volume-{index}"))

        def create(state):
            self.assertEqual(state, self.state)
            f.create_node()
            if fail:
                raise RuntimeError("unready")
            return {"namespace_uid": f"namespace-{index}"}

        f.bootstrap_mock.side_effect = create
        observed = bootstrap()
        self.assertEqual(
            observed,
            handoff.ObservedCluster(str(index) * 64, f"namespace-{index}", fake.SOURCE["image_id"]),
        )
        return delete, bootstrap

    def test_success_without_a_witnessed_node_cannot_start_preparation(self):
        delete, bootstrap = clusters.hooks(self.root, 1)
        delete()
        self.fixture.bootstrap_mock.side_effect = lambda state: {"namespace_uid": "new"}
        with self.assertRaises(Rejected):
            bootstrap()
        clusters.cleanup(self.root)
        self.assertFalse(self.fixture.nodes or self.fixture.volumes)

    def test_transition_cannot_reuse_the_handoff_container(self):
        self.next_cluster(1)
        delete, bootstrap = clusters.hooks(self.root, 2)
        delete()
        self.enterContext(patch.object(fake, "VOLUME", "volume-2"))

        def reuse(state):
            self.fixture.create_node()
            return {"namespace_uid": "namespace-2"}

        self.fixture.bootstrap_mock.side_effect = reuse
        with self.assertRaises(Rejected):
            bootstrap()
        self.assertEqual(self.fixture.bootstrap_mock.call_count, 3)
        clusters.cleanup(self.root)
        self.assertFalse(self.fixture.nodes or self.fixture.volumes)

    def test_wrong_order_and_unsupported_phases_fail_before_commands(self):
        for index in (False, True, 0, -1, 3, "1"):
            with self.assertRaises(Rejected):
                clusters.hooks(self.root, index)
        _, bootstrap = clusters.hooks(self.root, 1)
        with self.assertRaises(Rejected):
            bootstrap()
        self.assertFalse(self.fixture.mutations())

    def test_other_attempt_cannot_remove_or_replace_the_node(self):
        with patch.object(
            clusters.producer.driver, "run_owner", return_value=dict(fake.OWNER, run_attempt=2)
        ):
            with self.assertRaises(Rejected):
                delete, _ = clusters.hooks(self.root, 1)
                delete()
            with self.assertRaises(Rejected):
                clusters.cleanup(self.root)
        self.assertFalse(self.fixture.mutations())

    def test_failure_after_node_created_remains_recoverable(self):
        with self.assertRaisesRegex(RuntimeError, "unready"):
            self.next_cluster(1, fail=True)
        self.assertIn("1" * 64, self.fixture.nodes)
        clusters.cleanup(self.root)
        self.assertFalse(self.fixture.nodes)
        self.assertFalse(self.fixture.volumes)

    def test_failed_delete_blocks_bootstrap_and_allows_verified_cleanup(self):
        delete, bootstrap = clusters.hooks(self.root, 1)
        self.fixture.ignore_removal = True
        with self.assertRaises(Rejected):
            delete()
        with self.assertRaises(Rejected):
            bootstrap()
        self.fixture.ignore_removal = False
        clusters.cleanup(self.root)
        self.assertFalse(self.fixture.nodes)

    def test_duplicate_start_never_overwrites_recovery_record(self):
        delete, bootstrap = self.next_cluster(1)
        for callback in (delete, bootstrap):
            with self.assertRaises(Rejected):
                callback()
        self.assertIn("1" * 64, self.fixture.nodes)
        clusters.cleanup(self.root)

    def test_missing_journal_never_counts_as_cleanup_even_if_node_disappeared(self):
        self.next_cluster(1)
        self.fixture.nodes.clear()
        hidden = self.state / clusters.STORES[1]
        hidden.rename(self.state / "lost-in-temporary-fixture")
        with self.assertRaises(Rejected):
            clusters.cleanup(self.root)
        with self.assertRaises(Rejected):
            delete, _ = clusters.hooks(self.root, 1)
            delete()
        self.assertIn("volume-1", self.fixture.volumes)

    def test_non_directory_pair_is_not_an_absent_generation(self):
        name = clusters.STORES[1]
        for path in (name, name + ".started"):
            (self.state / path).write_bytes(b"not a witness")
        with self.assertRaises(Rejected):
            clusters.cleanup(self.root)
        self.assertFalse(self.fixture.mutations())

    def test_no_takeover_on_changed_workspace_or_sql_entry(self):
        self.next_cluster(1)
        record = clusters.producer.recovery.Recovery(self.state / clusters.STORES[1])
        record.record["sql"] = {}
        record.save()
        before = self.fixture.mutations()
        with self.assertRaises(Rejected):
            clusters.cleanup(self.root)
        self.assertEqual(before, self.fixture.mutations())
        record.record["sql"] = None
        record.save()
        write_json(self.state / "workspace.json", {"workspace_id": "f" * 32})
        with self.assertRaises(Rejected):
            clusters.cleanup(self.root)
        self.assertEqual(before, self.fixture.mutations())

    def test_destroy_newest_first_then_confirm_all_three_independently(self):
        self.next_cluster(1)
        self.next_cluster(2)
        clusters.cleanup(self.root)
        calls = self.fixture.mutations()
        self.assertEqual(
            [row[-1] for row in calls if row[0] == "rm"], ["d" * 64, "1" * 64, "2" * 64]
        )
        clusters.cleanup(self.root)
        self.assertEqual(self.fixture.mutations(), calls)
        for folder in clusters.STORES:
            witness = clusters.producer.recovery.Recovery(self.state / folder)
            self.assertIsNone(witness.record["sql"])
            self.assertEqual(witness.record["cleanup"], dict(sql=True, cluster=True))


class NodeReadback(unittest.TestCase):
    def test_current_node_reads_overlap_but_mount_users_follow_both(self):
        cluster = handoff.cluster
        barrier = Barrier(2, timeout=2)
        handles = iter(("first", "second"))
        seen = []

        def inspect(kind, name):
            self.assertEqual((kind, name), ("container", cluster.NODE))
            barrier.wait()
            seen.append(next(handles))
            return dict(
                Id=seen[-1],
                Name="/" + name,
                Config={
                    "Labels": {
                        "io.x-k8s.kind.cluster": cluster.NAME,
                        "io.x-k8s.kind.role": "control-plane",
                    }
                },
                Mounts=[dict(Type="volume", Name="data")],
            )

        def command(args):
            if args[0] == "kind":
                barrier.wait()
                return cluster.NODE
            self.assertEqual(args[-1], "volume=data")
            return seen[-1] if len(seen) == 1 else "second\nforeign"

        with (
            patch.object(cluster, "validate_cluster", return_value={"namespace_uid": "uid"}),
            patch.object(handoff.storage_bootstrap, "inspect", inspect),
            patch.object(handoff, "command", command),
        ):
            self.assertEqual(handoff.owned_node("fixture")["container"], "first")
            with self.assertRaisesRegex(Rejected, "shared_node_volume"):
                handoff.owned_node("fixture")
        self.assertEqual(seen, ["first", "second"])


class WitnessedHandoff(unittest.TestCase):
    def setUp(self):
        case = self.case = hooks_fixture.HandoffHooksTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.resolve = self.enterContext(
            patch.object(handoff, "resolve_image", return_value="image")
        )
        self.cluster = self.enterContext(
            patch.object(
                handoff.cluster,
                "validate_cluster",
                create=True,
                return_value={"namespace_uid": "second"},
            )
        )
        case.steps.bootstrap.return_value = handoff.ObservedCluster("new", "second", "image")

    def test_pinned_copy_and_storage_overlap_after_bootstrap_before_probe(self):
        case = self.case
        barrier = Barrier(2, timeout=2)
        threads = []

        def load(state, image):
            if case.checks.load_image.call_count == 2:
                case.steps.bootstrap.assert_called_once_with()
                self.assertEqual(image, "image")
                threads.append(current_thread())
                barrier.wait()
            return "tag", "image"

        def storage(state):
            self.assertEqual(case.checks.probe.call_count, 1)
            barrier.wait()

        case.checks.load_image.side_effect = load
        case.steps.storage.side_effect = storage
        case.assert_success(case.invoke(), call.delete(), call.bootstrap())
        self.assertFalse(threads[0].is_alive())
        self.resolve.assert_called_once_with("trusted-mlsecops:dev")
        self.cluster.assert_called_once_with(case.state)

    def test_old_generation_or_wrong_image_stops_before_copy_and_storage(self):
        case = self.case
        observed = case.steps.bootstrap.return_value
        for change in (dict(container="old"), dict(namespace="first"), dict(image_id="other")):
            case.steps.bootstrap.return_value = observed._replace(**change)
            with self.subTest(change=change), self.assertRaises(Rejected):
                case.invoke()
            case.steps.storage.assert_not_called()
            self.assertEqual(case.checks.load_image.call_count, 1)
            case.steps.report.assert_not_called()

    def test_drift_during_preparation_refuses_probe_and_report(self):
        case = self.case
        for target, change in (
            (case.new, dict(container="foreign")),
            (case.new, dict(namespace="other")),
            (case.fresh, dict(volume_uid="training")),
            (case.fresh, dict(pod_uid="p1")),
            (case.empty, dict(models=dict(rows=1))),
            (self.cluster.return_value, dict(namespace_uid="other")),
        ):
            with (
                patch.dict(target, change),
                self.subTest(change=change),
                self.assertRaises(Rejected),
            ):
                case.invoke()
            self.assertEqual(case.checks.probe.call_count, 1)
            case.steps.report.assert_not_called()
        self.resolve.return_value = "retagged"
        with self.assertRaises(Rejected):
            case.invoke()
        self.assertEqual(case.checks.probe.call_count, 1)
        case.steps.report.assert_not_called()

    def test_mismatched_copy_does_not_run_the_serving_probe(self):
        case = self.case
        for loaded in (("tag", "other"), ("other", "image")):
            case.checks.load_image.side_effect = [("tag", "image"), loaded]
            with self.subTest(loaded=loaded), self.assertRaises(Rejected):
                case.invoke()
            self.assertEqual(case.checks.probe.call_count, 1)
            case.steps.report.assert_not_called()

    def test_either_failure_joins_copy_before_cleanup_and_never_retries(self):
        case = self.case
        for failure in ("storage", "copy"):
            barrier = Barrier(2, timeout=2)
            workers = []

            def load(state, image):
                if case.checks.load_image.call_count == 2:
                    workers.append(current_thread())
                    barrier.wait()
                    if failure == "copy":
                        raise RuntimeError(failure)
                return "tag", "image"

            def storage(state):
                barrier.wait()
                if failure == "storage":
                    raise RuntimeError(failure)

            case.checks.load_image.side_effect = load
            case.steps.storage.side_effect = storage
            with self.subTest(failure=failure), self.assertRaisesRegex(RuntimeError, failure):
                case.invoke()
            self.assertFalse(workers[0].is_alive())
            self.assertEqual(case.checks.load_image.call_count, 2)
            self.assertEqual(case.checks.probe.call_count, 1)
            case.steps.report.assert_not_called()
