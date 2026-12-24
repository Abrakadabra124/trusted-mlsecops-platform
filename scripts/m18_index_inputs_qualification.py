"""Synthetic index inputs only. Keep all bytes in memory and never issue approvals."""

import errno
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import contracts
from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import m18_index_inputs as inputs

STATE = Path(__file__).resolve().parents[1] / ".synthetic-index-state"
DRAFTS = STATE / "m18-combined-drafts"
OBJECTS = "evidence/M18-objects"
GOVERNANCE = STATE / "evidence/M18-governance.json"


def line(value):
    return canonical(value) + b"\n"


def pins(names):
    return {name: digest(name.encode()) for name in names}


class IndexInputs(unittest.TestCase):
    def setUp(self):
        self.files = {}
        self.reads = []

        def lstat(path):
            if path not in self.files:
                raise FileNotFoundError(errno.ENOENT, "missing fixture")
            return SimpleNamespace(st_mode=stat.S_IFREG)

        def read_bytes(path, limit):
            self.reads.append(path)
            self.assertEqual(limit, final.LIMIT)
            return self.files[path]

        # Keep final.blob, final.pinned, JSON decoding and digest checks real.
        self.enterContext(patch.object(Path, "lstat", lstat))
        for module in (contracts, final):
            self.enterContext(patch.object(module, "bounded_read", read_bytes))
        for target in ("atomic_write", "frozen", "qualify"):
            self.enterContext(patch.object(final, target, side_effect=AssertionError(target)))

        self.plan = digest(b"external plan")
        self.proposal = digest(b"proposal")
        self.header = dict(
            schema_version=1,
            source_revision="a" * 40,
            source_fingerprint=digest(b"source"),
            image_id="sha256:" + digest(b"image"),
            freeze=pins(
                (
                    "storage-demo.json",
                    "storage-trust.json",
                    "trusted-keys.json",
                    "evidence/release-native.json",
                )
            ),
            policy_reference=digest(b"policy"),
        )
        self.governance = pins(
            (
                "docs/model-card.md",
                "docs/dataset-card.md",
                "coverage",
                "image_audit",
                "runtime_before",
                "runtime_after",
                "documentation",
                "expiry",
                "retention",
                "teardown",
                "redaction",
                "limitations",
                "review",
            )
        )
        self.files[GOVERNANCE] = line(self.governance)
        self.reports = pins(f"M{i:02}" for i in range(1, 24) if i != 18)
        self.retained = {g: digest(("private-" + g).encode()) for g in ("M13", "M15")}
        self.draft = dict(
            **self.header,
            scope="M18-private-index-draft",
            status="inconclusive",
            release_ready=False,
            proposal_reference=self.proposal,
            freeze_sha256=self.put(STATE, line(self.header)),
            plan=self.plan,
            reports=self.reports,
            retained=self.retained,
        )

    def put(self, state, raw):
        pin = digest(raw)
        self.files[state / OBJECTS / pin] = raw
        return pin

    def read(self, draft, **pins):
        raw = draft if isinstance(draft, bytes) else line(draft)
        args = dict(draft_pin=self.put(DRAFTS, raw), plan_pin=self.plan)
        return inputs.read(STATE, **(args | pins))

    def reject(self, draft, **pins):
        with self.assertRaises(Rejected) as raised:
            self.read(draft, **pins)
        self.assertNotIsInstance(raised.exception, final.Missing)

    def test_external_pins_checked_before_reading(self):
        for field in ("draft_pin", "plan_pin"):
            for bad in (None, "../other", "A" * 64, "0" * 63):
                with self.subTest(field=field, bad=bad):
                    self.reject(self.draft, **{field: bad})
        self.assertEqual(self.reads, [])
        self.reject(self.draft, plan_pin=digest(b"another plan"))

    def test_missing_draft_cannot_be_recovered_from_receipt_or_main_store(self):
        pin = self.put(STATE, line(self.draft))
        self.files[DRAFTS / "receipts" / (pin + ".json")] = line(self.draft)
        with self.assertRaises(final.Missing):
            inputs.read(STATE, draft_pin=pin, plan_pin=self.plan)
        self.assertEqual(self.reads, [])

    def test_draft_requires_exact_pinned_canonical_line(self):
        raw = line(self.draft)
        for changed in (
            raw[:-1],
            raw + b"\n",
            raw[:-1] + b"\r\n",
            b" " + raw,
            b'{"plan":null,' + raw[1:],
        ):
            with self.subTest(change=changed[:15]):
                self.reject(changed)
        pin = self.put(DRAFTS, raw)
        self.files[DRAFTS / OBJECTS / pin] = line(dict(self.draft, plan=digest(b"other")))
        with self.assertRaises(final.Invalid):
            inputs.read(STATE, draft_pin=pin, plan_pin=self.plan)

    def test_exact_private_schema_and_release_denial(self):
        self.reject([])
        for key in self.draft:
            with self.subTest(missing=key):
                self.reject({k: v for k, v in self.draft.items() if k != key})
        for name, bad in (
            ("schema_version", True),
            ("schema_version", 1.0),
            ("schema_version", 2),
            ("status", "pass"),
            ("scope", "public"),
            ("release_ready", 0),
            ("release_ready", True),
            ("governance", self.governance),
            ("proposal_reference", False),
            ("policy_reference", "x" * 64),
            ("freeze_sha256", "../other"),
            ("plan", "B" * 64),
        ):
            with self.subTest(field=name, value=bad):
                self.reject(self.draft | {name: bad})

    def test_incomplete_reports_are_missing_but_unknown_gates_are_invalid(self):
        with self.assertRaises(final.Missing):
            self.read(dict(self.draft, reports={}))
        for gate in self.reports:
            partial = self.reports.copy()
            del partial[gate]
            with self.subTest(gate=gate), self.assertRaises(final.Missing):
                self.read(dict(self.draft, reports=partial))
        substituted = self.reports.copy()
        substituted["M24"] = substituted.pop("M22")
        for reports in (
            [],
            {"M18": self.plan},
            substituted,
            dict(self.reports, M18=self.plan),
            {"M01": "bad"},
        ):
            with self.subTest(count=len(reports)):
                self.reject(dict(self.draft, reports=reports))

    def test_all_map_entries_are_hashes(self):
        for name in ("reports", "retained", "freeze"):
            for key in self.draft[name]:
                with self.subTest(name=name, key=key):
                    self.reject(self.draft | {name: self.draft[name] | {key: "A" * 64}})
        for name in ("retained", "freeze"):
            table = self.draft[name]
            for bad in (list(table), {}, dict(table, extra=self.plan)):
                with self.subTest(name=name):
                    self.reject(self.draft | {name: bad})

    def test_matching_malformed_headers_still_fail(self):
        for name, bad in (
            ("source_revision", "a" * 39),
            ("source_revision", False),
            ("source_fingerprint", "x" * 64),
            ("image_id", digest(b"image")),
            ("image_id", "sha256:" + "Z" * 64),
            ("image_id", None),
            ("policy_reference", "bad"),
            ("freeze", dict(self.header["freeze"], extra=self.plan)),
            ("freeze", dict.fromkeys(self.header["freeze"], None)),
        ):
            with self.subTest(field=name, value=bad):
                header = self.header | {name: bad}
                self.reject(dict(self.draft | header, freeze_sha256=self.put(STATE, line(header))))

    def test_original_freeze_must_match_exactly_in_main_store(self):
        legacy = self.header.copy()
        del legacy["schema_version"]
        for altered in (
            legacy,
            dict(self.header, schema_version=True),
            dict(self.header, schema_version=1.0),
            dict(self.header, source_revision="b" * 40),
            dict(self.header, extra=False),
            dict(self.header, source_fingerprint=self.plan),
            dict(self.header, image_id="sha256:" + self.plan),
            dict(self.header, freeze=dict.fromkeys(self.header["freeze"], self.plan)),
            dict(self.header, policy_reference=self.plan),
        ):
            with self.subTest(freeze=altered):
                self.reject(dict(self.draft, freeze_sha256=self.put(STATE, line(altered))))
        pin = self.draft["freeze_sha256"]
        self.files[STATE / OBJECTS / pin] = line(legacy)
        self.reject(self.draft)
        del self.files[STATE / OBJECTS / pin]
        self.put(DRAFTS, line(self.header))
        with self.assertRaises(final.Missing):
            self.read(self.draft)

    def test_correct_freeze_bytes_under_a_foreign_hash_are_invalid(self):
        wrong_pin = digest(b"foreign freeze")
        self.files[STATE / OBJECTS / wrong_pin] = line(self.header)
        with self.assertRaisesRegex(final.Invalid, "digest-mismatch"):
            self.read(dict(self.draft, freeze_sha256=wrong_pin))
        for raw in (canonical(self.header), line(self.header) + b"\n"):
            self.reject(dict(self.draft, freeze_sha256=self.put(STATE, raw)))

    def test_governance_only_accepts_exact_direct_hash_map(self):
        for name in self.governance:
            partial = self.governance.copy()
            del partial[name]
            for bad in (partial, partial | {name: "0" * 65}):
                with self.subTest(name=name, count=len(bad)):
                    self.files[GOVERNANCE] = line(bad)
                    self.reject(self.draft)
        for bad in (
            [self.governance],
            {"governance": self.governance},
            dict(self.governance, extra=self.plan),
        ):
            self.files[GOVERNANCE] = line(bad)
            self.reject(self.draft)
        del self.files[GOVERNANCE]
        with self.assertRaises(final.Missing):
            self.read(self.draft)

    def test_exact_index_without_trusting_or_requiring_a_receipt(self):
        expected = dict(
            **self.header,
            plan=self.plan,
            reports=self.reports,
            retained=self.retained,
            governance=self.governance,
        )
        raw = line(self.draft)
        pin = self.put(DRAFTS, raw)
        for receipt, state in ((False, STATE), (True, str(STATE))):
            if receipt:
                self.files[DRAFTS / "receipts" / (pin + ".json")] = b"untrusted"
            self.reads.clear()
            before = self.files.copy()
            index, proposal = inputs.read(state, draft_pin=pin, plan_pin=self.plan)
            self.assertEqual(canonical(index), canonical(expected))
            self.assertEqual(proposal, self.proposal)
            self.assertEqual(self.files, before)
            self.assertCountEqual(
                self.reads,
                [DRAFTS / OBJECTS / pin, STATE / OBJECTS / self.draft["freeze_sha256"], GOVERNANCE],
            )
