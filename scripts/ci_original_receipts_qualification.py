"""Offline custody checks for the producer's seven original CP5 receipts."""

import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_campaign_producer as producer
from scripts import ci_decision_campaign as decision
from scripts import ci_intake_campaign as intake
from scripts import ci_inventory_campaign as measurement
from scripts import ci_isolation_campaign as isolation
from scripts import ci_original_inventory as inventory
from scripts import ci_original_receipts as receipts
from scripts import ci_original_security as security
from scripts import ci_original_statistical as statistical
from scripts import ci_tip_witness_qualification as witness

SECURITY = security.ARCHIVE_RECEIPT
STATS = statistical.RECEIPT
ARCHIVES = (inventory.RECEIPT, SECURITY, STATS)
LINKED = (decision.RECEIPT, measurement.RECEIPT, *ARCHIVES)


def pin(name):
    return digest(name.encode())


class OriginalReceipts(unittest.TestCase):
    def setUp(self):
        for target in (
            "socket.socket",
            "socket.getaddrinfo",
            "subprocess.Popen",
            "psycopg.connect",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(target)))
        self.state = Path(self.enterContext(TemporaryDirectory())).resolve() / "producer"
        self.run = dict(
            repository=producer.ci_transfer.REPOSITORY,
            producer_job="producer",
            run_id=19,
            run_attempt=2,
        )
        expected = {name: pin(name) for name in producer.transfer.IDENTITY}
        expected.update(source_revision="a" * 40, image_id="sha256:" + pin("image"))
        self.owner = dict(
            run_owner=self.run,
            freeze_pin=witness.ORIGINALS_V3["freeze_pin"],
            expected=expected,
            freeze={name: pin(name) for name in producer.transfer.delivery.FILES},
        )
        self.measured = {k: pin(k) for k in inventory.replay.MEASURED}
        self.secure = {k: pin(k) for k in ("index", *security.replay.retention.PIN_FIELDS)}
        self.secure["proposal"] = self.owner["freeze"][isolation.PROPOSAL]
        self.reports = {g: pin(g) for g in isolation.lab.GATES}
        self.issue()

    def issue(self, target=None, raw=None, **changes):
        """Re-pin every ancestor and the witness, even when injecting bad receipt bytes."""
        self.expected = {}
        self.originals = originals = deepcopy(witness.ORIGINALS_V3)

        def put(name, **record):
            record.update(schema_version=1, release_ready=False)
            if target == name:
                record.update(changes)
            if target == name and raw is not None:
                (self.state / name).write_bytes(raw)
                result = digest(raw)
            else:
                result = producer.put(self.state, name, record)
            self.expected[name] = result
            return result

        origin = put(
            intake.RECEIPT,
            run_owner=self.run,
            source_revision=self.owner["expected"]["source_revision"],
            demo=self.owner["freeze"][intake.DEMO],
            pins={k: pin(k) for k in intake.retention.FIELDS},
            controller_reports={g: self.reports[g] for g in intake.AUTHORITY_FIELDS},
        )
        originals["isolation_pin"] = put(
            isolation.RECEIPT,
            owner=self.owner,
            upstream={g: pin(g) for g in producer.upstream.GATES},
            reports=self.reports,
            intake_pin=origin,
        )
        common = dict(
            run_owner=self.run,
            freeze_pin=originals["freeze_pin"],
            isolation_pin=originals["isolation_pin"],
        )
        originals["decision_pin"] = put(
            decision.RECEIPT, **common, pins=dict(M06=pin("M06"), M10=pin("M10"))
        )
        live = put(measurement.RECEIPT, **common, measured=self.measured)
        common.update(status="inconclusive", criteria_sha256=originals["criteria_sha256"])
        originals["statistical_pin"] = put(
            STATS,
            **common,
            statistical_pin=pin("statistical measurement"),
            counts=dict(M08=3, M09=4),
            pins=dict(M08=pin("M08"), M09=pin("M09")),
        )
        common.update(offline_pin=originals["offline_pin"])
        originals["inventory_pin"] = put(
            inventory.RECEIPT,
            **common,
            measurement_pin=live,
            pins=self.measured | dict(report=pin("M19")),
            count=14,
        )
        originals["security_pin"] = put(
            SECURITY, **common, security_pin=pin("security measurement"), pins=self.secure, count=19
        )

    def read(self):
        return receipts.files(self.state, self.originals)

    def test_reject_legacy_and_malformed_originals_before_reading(self):
        with patch.object(final, "pinned", side_effect=AssertionError("untrusted witness")):
            for value in (
                None,
                witness.ORIGINALS,
                witness.ORIGINALS_V2,
                self.originals | dict(schema_version=3.0),
                self.originals | dict(release_ready=True),
                self.originals | dict(intake_pin=pin("injected")),
                self.originals | dict(decision_pin="bad"),
                self.originals | dict(bundle_pin=self.originals["inventory_pin"]),
                self.originals | dict(recovery_pins={}),
            ):
                with self.subTest(value=type(value)), self.assertRaises(Rejected):
                    receipts.files(self.state, value)

    def test_missing_or_changed_bytes_in_each_position(self):
        for name in self.expected:
            path = self.state / name
            raw = path.read_bytes()
            path.unlink()
            with self.subTest(missing=name), self.assertRaises(final.Missing):
                self.read()
            path.write_bytes(b"{}\n")
            with self.subTest(changed=name), self.assertRaisesRegex(Rejected, "digest-mismatch"):
                self.read()
            path.write_bytes(raw)

    def test_even_rehashed_receipts_must_be_canonical_and_bounded(self):
        oversized = canonical(dict(padding="x" * final.LIMIT)) + b"\n"
        for name in self.expected:
            original = (self.state / name).read_bytes()
            for raw, reason in (
                (original.rstrip(), "controller-receipt"),
                (b"[]\n", "controller-receipt"),
                (b'{"a":1,"a":2}\n', "invalid_json"),
                (oversized, "artifact_too_large"),
            ):
                self.issue(name, raw=raw)
                with (
                    self.subTest(name=name, reason=reason),
                    self.assertRaisesRegex(Rejected, reason),
                ):
                    self.read()

    def test_no_child_read_before_parent_authentication(self):
        for parent, child in (
            (isolation.RECEIPT, intake.RECEIPT),
            (inventory.RECEIPT, measurement.RECEIPT),
        ):
            path = self.state / parent
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with patch.object(final, "pinned", wraps=final.pinned) as reads:
                with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                    self.read()
                self.assertNotIn(
                    self.state / child, [call.args[0] for call in reads.call_args_list]
                )
            path.write_bytes(original)

    def refuse(self, name, **changes):
        self.issue(name, **changes)
        with self.subTest(name=name, fields=tuple(changes)), self.assertRaises(Rejected):
            self.read()

    def test_receipt_headers_and_common_context_after_repinning(self):
        for name in self.expected:
            self.refuse(name, schema_version=True)
            self.refuse(name, release_ready=0)
            self.refuse(name, extra=1)
        for name in (intake.RECEIPT, *LINKED):
            self.refuse(name, run_owner=self.run | dict(run_attempt=3))
        for name in LINKED:
            self.refuse(name, freeze_pin=pin("other"))
            self.refuse(name, isolation_pin=pin("other"))
        for name in ARCHIVES:
            self.refuse(name, criteria_sha256=pin("other"))
            self.refuse(name, status="pass")
        for name in (inventory.RECEIPT, SECURITY):
            self.refuse(name, offline_pin=pin("other"))
            self.refuse(name, count=True)

    def test_controller_links_and_decision_pins(self):
        self.refuse(isolation.RECEIPT, owner=self.owner | dict(freeze_pin=pin("other")))
        self.refuse(isolation.RECEIPT, owner=self.owner | dict(freeze=None))
        self.refuse(isolation.RECEIPT, owner=self.owner | dict(expected={}))
        self.refuse(isolation.RECEIPT, reports=self.reports | dict(M05="bad"))
        self.refuse(isolation.RECEIPT, upstream={})
        self.refuse(isolation.RECEIPT, intake_pin="../intake")
        self.refuse(intake.RECEIPT, demo=pin("other"))
        self.refuse(intake.RECEIPT, source_revision="b" * 40)
        self.refuse(intake.RECEIPT, controller_reports=dict(M04=pin("other"), M20=pin("M20")))
        self.refuse(intake.RECEIPT, pins={})
        self.refuse(decision.RECEIPT, pins=dict(M06=pin("M06"), M10=pin("M06")))
        self.refuse(decision.RECEIPT, pins=dict(M06=pin("M06"), M10="bad"))

    def test_archive_and_measurement_links(self):
        self.refuse(inventory.RECEIPT, measurement_pin="bad")
        self.refuse(inventory.RECEIPT, measurement_pin=pin("other"))
        self.refuse(measurement.RECEIPT, measured=self.measured | dict(sql=pin("other")))
        self.refuse(inventory.RECEIPT, pins=self.measured)
        self.refuse(SECURITY, pins=self.secure | dict(workspace=pin("other")))
        self.refuse(SECURITY, pins=self.secure | dict(proposal=pin("other")))
        self.refuse(SECURITY, pins=self.secure | dict(index="bad"))
        self.refuse(SECURITY, security_pin=pin("statistical measurement"))
        self.refuse(STATS, statistical_pin=self.originals["decision_pin"])
        self.refuse(STATS, pins=dict(M08=pin("M08"), M09=pin("M08")))
        self.refuse(STATS, counts=dict(M08=1, M09=0))
        self.refuse(STATS, counts=dict(M08=1))

    def test_exact_seven_without_plan_or_archives(self):
        def snapshot():
            return {
                p.relative_to(self.state).as_posix(): p.read_bytes()
                for p in self.state.rglob("*")
                if p.is_file()
            }

        before = snapshot()
        witness_bytes = canonical(self.originals)
        self.assertEqual(len(before), 7)
        self.assertEqual({k: digest(v) for k, v in before.items()}, self.expected)
        output = StringIO()
        with (
            redirect_stdout(output),
            redirect_stderr(output),
            patch.object(final, "pinned", wraps=final.pinned) as reads,
        ):
            result = self.read()
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(result, self.expected)
        self.assertCountEqual(
            [call.args[0] for call in reads.call_args_list], [self.state / k for k in before]
        )
        result.clear()
        self.assertEqual(self.read(), self.expected)
        self.assertEqual(canonical(self.originals), witness_bytes)
        self.assertEqual(snapshot(), before)
