"""Three disposable cluster identities with the existing simulated producer fixture."""

import unittest
from unittest.mock import patch

from mlsecops.contracts import Rejected, write_json
from scripts import ci_producer_cluster_qualification as fake
from scripts import ci_security_clusters as clusters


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

        f.bootstrap_mock.side_effect = create
        bootstrap()
        return delete, bootstrap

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
