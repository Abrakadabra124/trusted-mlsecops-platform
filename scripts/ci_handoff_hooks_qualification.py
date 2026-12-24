"""Synthetic handoff tests. All paths, commands and infrastructure are in memory."""

import inspect
import unittest
from pathlib import PurePosixPath
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from mlsecops.contracts import Rejected, canonical, digest
from scripts import controller_serving_handoff as handoff

PINS = dict(demo_pin="a" * 64, proposal_pin="b" * 64, keys_pin="c" * 64)
SHA = "d" * 40
MARKERS = ("cluster.json", "kubeconfig", "kubernetes-storage", "controllers")
CHECKS = [
    ["kind", "get", "clusters"],
    ["docker", "ps", "-aq", "--no-trunc"],
    ["docker", "volume", "ls", "--format", "{{.Name}}"],
]


class HandoffHooksTests(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.run", "subprocess.Popen", "socket.socket", "psycopg.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("no infrastructure")))

        steps = self.steps = Mock()
        checks = self.checks = Mock()
        existing = self.existing = set()

        class Workspace(PurePosixPath):
            def resolve(self):
                return self

            def exists(self):
                return self in existing

            def mkdir(self, *, mode):
                steps.mkdir(self, mode=mode)

            def rename(self, target):
                steps.rename(self, target)

        self.root = Workspace("/synthetic")
        self.state = self.root / ".runtime"
        self.retired = self.state / "retired-training-cluster"
        self.cleanup = self.retired / "teardown-kubeconfig"
        existing.update(self.state / name for name in MARKERS)
        env = dict(GITHUB_WORKSPACE=str(self.root), GITHUB_SHA=SHA)
        self.enterContext(
            patch.multiple(
                handoff,
                Path=Workspace,
                os=SimpleNamespace(environ=env),
                hosted=checks.hosted,
                reconcile=checks.reconcile,
                host_snapshot=checks.host_snapshot,
                owned_node=checks.owned_node,
                read_json=checks.read_json,
                signing=checks.signing,
                preserved_history=checks.preserved_history,
                load_image=checks.load_image,
                probe=checks.probe,
                safe_child=checks.safe_child,
                bounded_read=steps.read,
                atomic_write=steps.copy,
                command=steps.command,
                cluster=SimpleNamespace(
                    NAME=handoff.cluster.NAME, bootstrap=steps.native_bootstrap
                ),
                kube_storage=SimpleNamespace(validate=checks.validate, bootstrap=steps.storage),
                kube_storage_migration=checks.migration,
                write_json=steps.report,
            )
        )
        checks.safe_child.side_effect = lambda root, name: root / name
        steps.read.return_value = b"original-config"
        self.owner = dict(workspace_id="workspace", container_id="host")
        self.ledger = {"models": {"rows": 1}}
        self.empty = {"models": {"rows": 0}}
        self.host = dict(owner=self.owner, ledger=self.ledger, candidate="c", evaluation="e")
        self.old = dict(container="old", namespace="first", volumes=["data"])
        self.new = dict(container="new", namespace="second", volumes=["fresh"])
        self.private = dict(volume_uid="training", pod_uid="p1")
        self.fresh = dict(volume_uid="serving", pod_uid="p2")
        self.denied = dict(status="pass", role="serving", result="database-maintenance-denied")
        roles = ("authenticated-role", "tls-1.3", "read-releases", "read-candidates")
        cases = [dict(id="serving:" + role, status="pass") for role in roles]
        self.access = dict(status="pass", role="serving", count=len(cases), cases=cases)
        checks.reconcile.return_value = ["verified"]
        checks.read_json.return_value = {"trust": "synthetic"}
        checks.signing.verify.return_value = dict(
            workspace="workspace", host_container="host", volume_uid="training", after=self.ledger
        )
        checks.load_image.return_value = ("tag", "image")
        self.hooks = dict(delete=steps.delete, bootstrap=steps.bootstrap)
        self.pre_delete = [
            call.command(["git", "-C", str(self.root), "rev-parse", "HEAD"]),
            call.command(["git", "-C", str(self.root), "status", "--porcelain"]),
            call.mkdir(self.retired, mode=0o700),
            call.read(self.state / "kubeconfig"),
            call.copy(self.cleanup, b"original-config"),
        ]
        self.archive = [call.command(args) for args in CHECKS] + [
            call.rename(self.state / name, self.retired / name) for name in MARKERS
        ]

    def invoke(self, *, hooks=None, outputs=("", "", ""), limits=(0, -1), **changes):
        self.steps.reset_mock()
        self.checks.reset_mock()
        self.steps.command.side_effect = [SHA, "", *outputs]
        self.checks.host_snapshot.side_effect = [self.host, changes.get("host", self.host)]
        self.checks.owned_node.side_effect = [self.old, changes.get("old", self.old), self.new]
        self.checks.validate.side_effect = [self.private, self.fresh]
        self.checks.migration.ledger.side_effect = [
            self.ledger,
            self.empty,
            changes.get("readback", self.empty),
        ]
        self.checks.migration.connection_limit.side_effect = limits
        self.checks.probe.side_effect = [self.denied, self.access]
        return handoff.replace(
            self.root, self.state, **PINS, **(self.hooks if hooks is None else hooks)
        )

    def test_hooks_are_optional_keyword_only_parameters(self):
        parameters = inspect.signature(handoff.replace).parameters
        for name in self.hooks:
            self.assertIs(parameters[name].kind, inspect.Parameter.KEYWORD_ONLY)
            self.assertIsNone(parameters[name].default)
            with self.assertRaisesRegex(Rejected, "^serving_handoff_hooks$"):
                self.invoke(hooks={name: self.hooks[name]})
            self.assertEqual(self.checks.mock_calls, [])
            self.assertEqual(self.steps.mock_calls, [])

    def test_invalid_pair_stops_before_any_action(self):
        class Deferred:
            async def __call__(self):
                return None

        def lazy():
            yield None

        async def stream():
            yield None

        for invalid in (
            None,
            "command",
            0,
            lambda arg: arg,
            lambda *, arg: arg,
            Mock(__signature__="invalid"),
            Deferred(),
            lazy,
            stream,
        ):
            for name in self.hooks:
                with self.subTest(name=name, invalid=invalid):
                    with self.assertRaisesRegex(Rejected, "^serving_handoff_hooks$"):
                        self.invoke(hooks=self.hooks | {name: invalid})
                    self.assertEqual(self.checks.mock_calls, [])
                    self.assertEqual(self.steps.mock_calls, [])

    def test_changed_node_blocks_cleanup_copy_and_delete(self):
        with self.assertRaisesRegex(Rejected, "training_node_changed"):
            self.invoke(old=self.new)
        self.assertEqual(self.steps.mock_calls, self.pre_delete[:3])

    def test_delete_failure_never_falls_back_or_archives(self):
        self.steps.delete.side_effect = RuntimeError("delete failed")
        with self.assertRaisesRegex(RuntimeError, "delete failed"):
            self.invoke()
        self.assertEqual(self.steps.mock_calls, self.pre_delete + [call.delete()])

    def test_any_survivor_stops_before_archive_and_bootstrap(self):
        for index, survivor in enumerate((handoff.cluster.NAME, "old", "data")):
            with self.subTest(survivor=survivor):
                with self.assertRaisesRegex(Rejected, "training_node_survived"):
                    self.invoke(outputs=[""] * index + [survivor])
                self.assertEqual(
                    self.steps.mock_calls,
                    self.pre_delete + [call.delete()] + self.archive[: index + 1],
                )

    def test_bootstrap_failure_stops_before_storage_without_fallback(self):
        self.steps.bootstrap.side_effect = Rejected("bootstrap failed")
        with self.assertRaisesRegex(Rejected, "bootstrap failed"):
            self.invoke()
        self.assertEqual(
            self.steps.mock_calls,
            self.pre_delete + [call.delete()] + self.archive + [call.bootstrap()],
        )

    def test_host_identity_or_history_change_blocks_report(self):
        for change in (
            dict(owner=self.owner | {"container_id": "another"}),
            dict(ledger=self.empty),
        ):
            with self.subTest(change=change):
                with self.assertRaisesRegex(Rejected, "host_changed"):
                    self.invoke(host=self.host | change)
                self.steps.storage.assert_called_once_with(self.state)
                self.steps.report.assert_not_called()

    def test_workspace_storage_and_fence_refusals_precede_cleanup(self):
        with patch.dict(handoff.os.environ, GITHUB_SHA="wrong"):
            with self.assertRaisesRegex(Rejected, "handoff_workspace"):
                self.invoke()
            self.assertEqual(self.steps.mock_calls, self.pre_delete[:1])
        with self.assertRaisesRegex(Rejected, "training_storage"):
            self.invoke(limits=(1,))
        self.assertEqual(self.steps.mock_calls, self.pre_delete[:2])
        self.denied["result"] = "allowed"
        with self.assertRaisesRegex(Rejected, "fence_control"):
            self.invoke()
        self.assertEqual(self.steps.mock_calls, self.pre_delete[:2])

    def test_missing_marker_blocks_both_hooks(self):
        self.existing.remove(self.state / "controllers")
        with self.assertRaisesRegex(Rejected, "requires_original_training_cluster"):
            self.invoke()
        self.assertEqual(self.steps.mock_calls, self.pre_delete[:2])

    def test_copy_and_archive_errors_block_the_next_hook(self):
        self.steps.copy.side_effect = OSError("copy failed")
        with self.assertRaisesRegex(OSError, "copy failed"):
            self.invoke()
        self.assertEqual(self.steps.mock_calls, self.pre_delete)
        self.steps.copy.side_effect = None
        self.steps.rename.side_effect = OSError("rename failed")
        with self.assertRaisesRegex(OSError, "rename failed"):
            self.invoke()
        self.assertEqual(
            self.steps.mock_calls, self.pre_delete + [call.delete()] + self.archive[:4]
        )

    def test_reused_identities_or_nonempty_private_storage_block_report(self):
        for target, fields in (
            (self.new, {"container": "old"}),
            (self.new, {"namespace": "first"}),
            (self.fresh, {"volume_uid": "training"}),
            (self.fresh, {"pod_uid": "p1"}),
            (self.empty, self.ledger),
        ):
            with self.subTest(fields=fields), patch.dict(target, fields):
                with self.assertRaisesRegex(Rejected, "private_sql_not_fresh"):
                    self.invoke()
                self.steps.storage.assert_called_once_with(self.state)
                self.steps.report.assert_not_called()
        with self.assertRaisesRegex(Rejected, "private_sql_not_fresh"):
            self.invoke(limits=(0, 0))
        self.steps.report.assert_not_called()

    def test_serving_readback_requires_roles_and_unchanged_ledger(self):
        with self.assertRaisesRegex(Rejected, "serving_readback"):
            self.invoke(readback=self.ledger)
        self.steps.report.assert_not_called()
        self.access["cases"][0]["status"] = "fail"
        with self.assertRaisesRegex(Rejected, "serving_readback"):
            self.invoke()
        self.steps.report.assert_not_called()

    def assert_success(self, report, delete, bootstrap):
        self.assertEqual(
            self.steps.mock_calls,
            self.pre_delete
            + [delete]
            + self.archive
            + [
                bootstrap,
                call.storage(self.state),
                call.report(self.state / "evidence/controller-serving-handoff.json", report),
            ],
        )
        self.checks.hosted.assert_called_once_with()
        self.checks.reconcile.assert_called_once_with(self.state, revision=SHA, **PINS)
        snapshot = call(
            self.root, self.state, PINS["demo_pin"], PINS["proposal_pin"], PINS["keys_pin"]
        )
        self.assertEqual(self.checks.host_snapshot.call_args_list, [snapshot, snapshot])
        self.checks.preserved_history.assert_called_once_with(
            self.state, self.owner, self.ledger, self.ledger
        )
        self.assertEqual(self.checks.owned_node.call_args_list, [call(self.state)] * 3)
        self.assertEqual(self.checks.validate.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.checks.migration.ledger.call_args_list, [call(self.state)] * 3)
        self.assertEqual(
            self.checks.migration.connection_limit.call_args_list, [call(self.state)] * 2
        )
        self.assertEqual(
            self.checks.probe.call_args_list,
            [
                call(self.state, "tag", "image", "ml-serving", "serving", op)
                for op in ("maintenance", "sql")
            ],
        )
        self.assertEqual(report["status"], "pass")
        self.assertIs(report["release_ready"], False)
        self.assertEqual(report["host_container"], "host")
        self.assertEqual(report["host_ledger"], digest(canonical(self.ledger)))
        self.assertEqual((report["old_volume"], report["new_volume"]), ("training", "serving"))
        self.assertEqual((report["old_cluster"], report["new_cluster"]), (self.old, self.new))

    def test_trusted_hooks_replace_only_delete_and_cluster_bootstrap(self):
        def delete():
            self.steps.delete()

        def bootstrap():
            self.steps.bootstrap()

        report = self.invoke(hooks=dict(delete=delete, bootstrap=bootstrap))
        self.assert_success(report, call.delete(), call.bootstrap())

    def test_omitted_and_explicit_none_preserve_native_calls(self):
        delete = call.command(
            [
                "kind",
                "delete",
                "cluster",
                "--name",
                handoff.cluster.NAME,
                "--kubeconfig",
                str(self.cleanup),
            ],
            timeout=120,
        )
        for hooks in ({}, dict(delete=None, bootstrap=None)):
            with self.subTest(hooks=hooks):
                report = self.invoke(hooks=hooks, outputs=("", "", "", ""))
                self.assert_success(report, delete, call.native_bootstrap(self.state))


if __name__ == "__main__":
    unittest.main()
