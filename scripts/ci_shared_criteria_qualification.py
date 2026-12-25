"""Synthetic M11/M12 packet, original files and retained bytes for shared criteria."""

import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from mlsecops.contracts import Rejected, canonical, digest, write_json
from scripts import ci_shared_criteria as check
from scripts import m18_criteria as criteria
from scripts import m18_shared_retention as retention

COUNTS = {"M11": 149, "M12": 201}


class SharedCriteriaTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.folder = self.root / ".runtime/ci-consumer-native"
        self.retained = self.folder / "retained"
        self.objects = self.retained / "evidence/M18-objects"
        self.objects.mkdir(parents=True)

        source = dict(source_revision="a" * 40, source_fingerprint=digest(b"source"))
        self.plan = dict(
            schema_version=1,
            **source,
            cases={gate: digest(gate.encode()) for gate in COUNTS},
        )
        self.expected = digest(canonical(self.plan))
        self.owner = dict(
            repository="synthetic/test", run_id=12, run_attempt=1, producer_job="producer"
        )
        authority = dict(
            run_owner=self.owner.copy(),
            expected=dict(**source, image_id="sha256:" + digest(b"image")),
            freeze_pin=digest(b"freeze"),
            freeze={"storage-demo.json": digest(b"demo")},
        )
        reports, rows, self.pins = {}, {}, {}
        for gate in COUNTS:
            report = dict(gate=gate, status="pass", exit_code=0, metrics=dict(checks=1))
            reports[gate] = report
            raw = canonical(report) + b"\n"
            pin = digest(raw)
            self.pins[gate] = pin
            (self.folder / f"{gate}.json").write_bytes(raw)
            (self.objects / pin).write_bytes(raw)
            rows[gate] = dict(report_sha256=pin, checks=1)

        receipt = dict(
            reports=rows,
            actual_sha256=digest(b"actual"),
            native_sha256=digest(b"native"),
            release_ready=False,
        )
        replay = dict(
            scope=retention.SCOPE,
            classification=retention.transfer.CLASSIFICATION,
            receipt=deepcopy(receipt),
            release_ready=False,
        )
        self.packet = dict(
            schema_version=1,
            authority=authority,
            reports=reports,
            receipt=receipt,
            cleanup=dict(cluster=True, sql=True),
            release_ready=False,
            retention=dict(index_pin=digest(b"index"), replay=replay),
        )
        self.arguments = dict(
            **authority,
            report_pins=self.pins,
            actual_pin=receipt["actual_sha256"],
            native_pin=receipt["native_sha256"],
        )
        self.authority = self.enterContext(
            patch.object(retention, "authority", return_value=deepcopy(self.arguments))
        )
        self.replay = self.enterContext(
            patch.object(retention, "replay", return_value=deepcopy(replay))
        )
        # Different from the receipt's checks so only compare can supply the returned counts.
        self.compare = self.enterContext(
            patch.object(criteria, "compare", side_effect=lambda gate, report, plan: COUNTS[gate])
        )

    def verify(self, **changes):
        write_json(self.folder / "packet.json", self.packet)
        args = dict(plan=self.plan, expected=self.expected, run_owner=self.owner)
        return check.verify(self.root, **(args | changes))

    def test_changed_plan_or_foreign_run(self):
        with self.assertRaises(Rejected):
            self.verify(expected=digest(canonical(self.plan) + b"\n"))
        with self.assertRaises(Rejected):
            cases = self.plan["cases"] | {"M12": digest(b"changed")}
            self.verify(plan=self.plan | {"cases": cases})
        with self.assertRaises(Rejected):
            self.verify(run_owner=self.owner | {"run_attempt": 2})

    def test_exact_cleanup_required(self):
        for cleanup in (
            dict(cluster=False, sql=True),
            dict(cluster=True, sql=False),
            dict(cluster=True),
            dict(cluster=True, sql=True, extra=True),
        ):
            with self.subTest(cleanup=cleanup), self.assertRaises(Rejected):
                self.packet["cleanup"] = cleanup
                self.verify()

    def test_packet_cannot_authorize_release(self):
        self.packet["release_ready"] = True
        with self.assertRaises(Rejected):
            self.verify()

    def test_even_matching_replay_cannot_authorize_release(self):
        self.packet["retention"]["replay"]["release_ready"] = True
        self.replay.return_value["release_ready"] = True
        with self.assertRaises(Rejected):
            self.verify()

    def test_packet_receipt_differs_from_replayed_receipt(self):
        self.packet["receipt"]["actual_sha256"] = digest(b"other")
        with self.assertRaises(Rejected):
            self.verify()

    def test_replay_differs_despite_matching_receipt(self):
        self.replay.return_value["scope"] = "other"
        with self.assertRaises(Rejected):
            self.verify()

    def test_packet_report_differs_from_original(self):
        reports = self.packet["reports"]
        for gate in COUNTS:
            with self.subTest(gate=gate), self.assertRaises(Rejected):
                self.packet["reports"] = reports | {gate: reports[gate] | {"status": "fail"}}
                self.verify()

    def test_changed_original_or_retained_bytes_even_when_json_is_unchanged(self):
        for gate, pin in self.pins.items():
            for path in (self.folder / f"{gate}.json", self.objects / pin):
                with self.subTest(gate=gate, file=path.name):
                    raw = path.read_bytes()
                    path.write_bytes(raw[:-1] + b" ")
                    try:
                        with self.assertRaises(Rejected):
                            self.verify()
                    finally:
                        path.write_bytes(raw)

    def test_replay_uses_receipt_pins_and_returns_only_compared_counts(self):
        self.assertEqual(self.verify(), COUNTS)
        self.authority.assert_called_once_with(**self.arguments)
        self.replay.assert_called_once_with(
            self.root,
            self.retained,
            index_pin=self.packet["retention"]["index_pin"],
            **self.arguments,
        )
        self.assertEqual(
            self.compare.call_args_list,
            [call(gate, self.packet["reports"][gate], self.plan) for gate in COUNTS],
        )
