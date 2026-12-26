"""Isolated original M23 checkpoint. External systems and native measurements are controlled."""

import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, digest, read_json, write_json
from scripts import ci_original_security as security
from scripts.ci_producer_cluster_qualification import OWNER, SOURCE


class OriginalSecurity(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.run = OWNER.copy()
        self.plan = dict(schema_version=1, cases={"M23": "b" * 64}, artifacts={"M23": "c" * 64})
        self.m05 = digest(b"m05")
        self.owner = dict(
            run_owner=self.run,
            freeze_pin=digest(b"freeze"),
            freeze={security.campaign.isolation.PROPOSAL: digest(b"proposal")},
            expected=SOURCE.copy(),
        )
        self.offline = digest(b"shutdown")
        self.measurements = {}
        for field, path in security.paths(self.state).items():
            write_json(path, dict(measured=field))
            self.measurements[field] = digest(path.read_bytes())
        self.handoff = security.producer.put(
            self.state, security.campaign.HANDOFF, dict(accepted=True)
        )
        self.record = dict(
            schema_version=1,
            run_owner=self.run,
            isolation_pin=self.m05,
            freeze_pin=self.owner["freeze_pin"],
            handoff_pin=self.handoff,
            measured=self.measurements,
            release_ready=False,
        )
        self.m23 = self.put()
        self.mock(security.producer, "hosted")
        self.mock(security.producer, "run_owner", self.run)
        self.origin = self.mock(security.campaign.isolation, "_read", dict(owner=self.owner))
        self.stopped = self.mock(security.receipt, "offline_pin", self.offline)
        self.generations = []
        for i, name in enumerate(security.campaign.clusters.STORES):
            self.generations.append(
                dict(
                    source=SOURCE,
                    run_owner=self.run,
                    cleanup=dict(sql=True, cluster=True),
                    cluster=dict(observed=True, containers={digest(str(i).encode()): []}),
                )
            )
            if i:
                security.campaign.clusters._claim(self.state, i).mkdir()
        from types import SimpleNamespace

        self.mock(security.campaign.clusters, "_read").side_effect = lambda state, i: (
            SimpleNamespace(record=self.generations[i])
        )
        self.pins = {
            k: self.measurements[k] for k in (*security.replay.STAGES, "transition", "workspace")
        }
        self.pins.update(
            proposal=self.owner["freeze"][security.campaign.isolation.PROPOSAL],
            index=digest(b"index"),
            report=security.producer.put(self.state, security.replay.REPORT, dict(status="pass")),
        )
        self.report = (self.state / security.replay.REPORT).read_bytes()
        (self.state / security.replay.REPORT).unlink()
        self.capture = self.mock(security.replay, "finish_with_pins")

        def captured(*args, **kwargs):
            (self.state / security.replay.REPORT).write_bytes(self.report)
            return 19, self.pins.copy()

        self.capture.side_effect = captured
        self.read = self.mock(security.replay, "_retain", (19, self.pins["index"]))

    def mock(self, module, name, value=None):
        return self.enterContext(patch.object(module, name, return_value=value))

    def put(self, **changes):
        return security.producer.put(self.state, security.campaign.RECEIPT, self.record | changes)

    def check(self, **changes):
        args = dict(
            isolation_pin=self.m05, security_pin=self.m23, run_owner=self.run, source=SOURCE
        )
        return security.preflight(self.root, self.state, **(args | changes))

    def finish(self, **changes):
        args = dict(
            owner=self.owner,
            plan=self.plan,
            security_pin=self.m23,
            isolation_pin=self.m05,
            offline_pin=self.offline,
        )
        return security.finish(self.root, self.state, **(args | changes))

    def recheck(self, proof, **changes):
        return security.recheck(
            self.root,
            self.state,
            **(dict(owner=self.owner, proof=proof, offline_pin=self.offline) | changes),
        )

    def test_preflight_requires_every_observation_and_both_original_receipts(self):
        files = self.check()
        self.assertEqual(len(files), len(self.measurements) + 2)
        self.assertEqual(files[security.campaign.RECEIPT], self.m23)
        self.assertEqual(files[security.campaign.HANDOFF], self.handoff)
        for name, pin in files.items():
            raw = (self.state / name).read_bytes()
            self.assertEqual(digest(raw), pin)
            (self.state / name).write_bytes(raw + b" ")
            with self.subTest(name=name), self.assertRaises(Rejected):
                self.check()
            (self.state / name).write_bytes(raw)
        self.capture.assert_not_called()

    def test_changed_receipt_owner_missing_generation_and_reuse_refused(self):
        for changes in (
            dict(isolation_pin=self.m23),
            dict(run_owner=self.run | dict(run_id=999)),
            dict(source=SOURCE | dict(image_id="sha256:" + "1" * 64)),
        ):
            with self.subTest(field=next(iter(changes))), self.assertRaises(Rejected):
                self.check(**changes)
        for field in ("isolation_pin", "freeze_pin", "handoff_pin"):
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.check(security_pin=self.put(**{field: digest(b"other")}))
        self.put()
        for changes in (
            dict(cleanup={"sql": True, "cluster": False}),
            dict(source={}),
            dict(cluster=self.generations[0]["cluster"]),
            dict(cluster=dict(observed=False, containers={})),
        ):
            with patch.dict(self.generations[1], changes), self.assertRaises(Rejected):
                self.check()
        security.campaign.clusters._claim(self.state, 2).rmdir()
        with self.assertRaises(Rejected):
            self.check()

    def test_capture_and_post_handoff_only_replay_the_original_index(self):
        proof = self.finish()
        self.recheck(proof)
        self.recheck(proof)
        self.capture.assert_called_once()
        self.assertEqual(self.capture.call_args.kwargs["expected"], digest(canonical(self.plan)))
        self.assertEqual(self.capture.call_args.kwargs["measured"], self.measurements)
        self.assertEqual(self.read.call_count, 2)
        self.assertEqual(self.read.call_args.kwargs["index_pin"], self.pins["index"])
        with self.assertRaises(Rejected):
            self.finish()
        self.capture.assert_called_once()
        self.assertFalse(read_json(self.state / security.ARCHIVE_RECEIPT)["release_ready"])

    def test_stop_owner_or_frozen_candidate_change_blocks_capture(self):
        for changes in (
            dict(owner=self.owner | dict(freeze_pin="0" * 64)),
            dict(offline_pin="a" * 64),
            dict(security_pin="2" * 64),
        ):
            with self.subTest(field=next(iter(changes))), self.assertRaises(Rejected):
                self.finish(**changes)
        self.capture.assert_not_called()

    def test_unbound_pins_or_restarted_sql_never_issue_proof(self):
        with patch.dict(self.pins, proposal=digest(b"other")), self.assertRaises(Rejected):
            self.finish()
        self.assertFalse((self.state / security.ARCHIVE_RECEIPT).exists())
        self.stopped.side_effect = [self.offline, "f" * 64]
        with self.assertRaises(Rejected):
            self.finish()
        self.assertFalse((self.state / security.ARCHIVE_RECEIPT).exists())

    def test_no_success_on_changed_counts_owner_copy_or_stop(self):
        proof = self.finish()
        for changed in ((18, self.pins["index"]), (19, digest(b"other"))):
            with (
                patch.object(security.replay, "_retain", return_value=changed),
                self.assertRaises(Rejected),
            ):
                self.recheck(proof)
        changed = deepcopy(proof)
        changed["plan"]["cases"]["M23"] = "a" * 64
        with self.assertRaises(Rejected):
            self.recheck(changed)
        with self.assertRaises(Rejected):
            self.recheck(proof, owner=self.owner | dict(freeze_pin="f" * 64))
        self.stopped.side_effect = [self.offline, "e" * 64]
        with self.assertRaises(Rejected):
            self.recheck(proof)
        self.stopped.side_effect = None
        write_json(self.state / security.ARCHIVE_RECEIPT, {})
        with self.assertRaises(Rejected):
            self.recheck(proof)
        self.capture.assert_called_once()
