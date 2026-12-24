"""Unsigned in-memory archives. Exercise checked_files without issuing approvals."""

import stat
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import material_bundle, release_bundle, signing
from mlsecops.contracts import Rejected, canonical, digest
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_index_inputs as inputs
from scripts import m18_restore_freeze as restore
from scripts.m18_all_reports_qualification import tags
from scripts.m18_join_inputs_qualification import document

ROOT = Path(__file__).resolve().parents[1] / ".synthetic-restore"
STATE = ROOT / ".runtime" / "temporary"
ROLES = ("serving", "shared")
OTHER = digest(b"foreign")
ORIGINAL_INDEX = release_bundle.index
ORIGINAL_FROZEN = final.frozen


class RestoreFreeze(unittest.TestCase):
    def setUp(self):
        self.options = document()
        del self.options["schema_version"]
        self.archives = [ROOT / ".runtime/m18-join-inputs" / role for role in ROLES]
        self.files, self.writes, self.reads = {}, {}, []
        self.enterContext(patch.object(Path, "lstat", autospec=True, side_effect=self.stat_file))
        self.enterContext(patch.object(final, "bounded_read", self.read_file))
        for target in ("os.scandir", "mlsecops.signing.sign", "mlsecops.signing.create_key"):
            self.enterContext(patch(target, side_effect=AssertionError(target)))

        # Only the envelope readers and final semantic replay are controlled.
        self.release = self.enterContext(
            patch.object(release_bundle, "index", side_effect=lambda doc, key: doc)
        )
        self.enterContext(patch.object(material_bundle, "_index", side_effect=lambda doc, key: doc))
        self.closure = {}

        def store(raw):
            pin = digest(raw)
            self.closure[transfer.CAS + pin] = raw
            return pin

        binary = b"\x00\xffsynthetic\r\n"
        row = dict(namespace="candidates", sha256=store(binary), bytes=len(binary))
        refs = {name: store(name.encode()) for name in release_bundle.DOCUMENTS}
        refs["capsule"] = store(canonical(dict(objects=[row])))
        proposal = store(canonical(dict(materials=refs)))
        self.keys = dict.fromkeys(signing.ROLES, signing.encode64(bytes(32)))
        self.closure.update(
            {
                "storage-demo.json": b'{"synthetic":true}\n',
                "trusted-keys.json": canonical(self.keys) + b"\n",
                "storage-trust.json": canonical(
                    dict(
                        curator=self.keys["curator"],
                        evaluator=self.keys["evaluator"],
                        source_approval_digest=digest(b"fixture"),
                    )
                )
                + b"\n",
                transfer.delivery.PROPOSAL: canonical(
                    dict(
                        proposal_reference=proposal,
                        finished_at="2020-01-01T00:00:00+00:00",
                        full_M10="inconclusive",
                        cases=[],
                    )
                )
                + b"\n",
            }
        )
        freeze = {name: digest(self.closure[name]) for name in transfer.delivery.FILES}
        expected = dict(self.options["serving_owner"]["expected"], proposal_reference=proposal)
        source = {name: expected[name] for name in transfer.delivery.SOURCE}
        self.header = dict(schema_version=1, **source, freeze=freeze, policy_reference=store(b"{}"))
        self.closure[transfer.RECEIPT] = canonical(self.header) + b"\n"
        pin = digest(self.closure[transfer.RECEIPT])
        for role, archive in zip(ROLES, self.archives, strict=True):
            self.options[role + "_archive"] = archive
            self.options[role + "_owner"].update(
                expected=expected.copy(), freeze=freeze.copy(), freeze_pin=pin
            )
            for raw in self.closure.values():
                self.files[archive / transfer.CAS / digest(raw)] = raw
            self.files[archive / transfer.CAS / OTHER] = b"foreign"

        plan = self.options["plan_pin"]
        raw = (
            canonical(
                dict(
                    **self.header,
                    **inputs.PRIVATE,
                    freeze_sha256=pin,
                    proposal_reference=proposal,
                    reports=tags(final.CHILDREN),
                    retained=tags(("M13", "M15")),
                    plan=plan,
                )
            )
            + b"\n"
        )
        store_path = ROOT / inputs.DRAFTS
        self.files[store_path / transfer.CAS / digest(raw)] = raw
        self.draft = inputs._draft(store_path, digest(raw), plan)
        self.reads.clear()
        self.values = dict(expected, model=expected["model_sha256"])
        self.frozen = self.enterContext(
            patch.object(final, "frozen", return_value=(self.values, self.keys, None))
        )

    def stat_file(self, path):
        if path in (STATE, STATE / "evidence"):
            return SimpleNamespace(st_mode=stat.S_IFDIR)
        if path not in self.files:
            raise FileNotFoundError
        return SimpleNamespace(st_mode=stat.S_IFREG)

    def read_file(self, path, limit):
        self.reads.append(path)
        self.assertLessEqual(len(self.files[path]), limit)
        return self.files[path]

    def put(self, name, raw):
        self.assertNotIn(name, self.writes)
        self.writes[name] = raw
        self.files[STATE / name] = raw

    def stage(self, **changes):
        return restore.stage(
            ROOT, STATE, options=self.options, draft=self.draft | changes, put=self.put
        )

    def reject(self, error=Rejected, **changes):
        with self.assertRaises(error):
            self.stage(**changes)
        self.assertFalse(self.writes)
        self.frozen.assert_not_called()

    def test_each_archive_needs_every_original_even_when_the_other_is_complete(self):
        for archive in self.archives:
            for name, raw in self.closure.items():
                path = archive / transfer.CAS / digest(raw)
                with self.subTest(role=archive.name, file=name), patch.dict(self.files):
                    del self.files[path]
                    self.reject(final.Missing)
                    self.files[path] = bytes([raw[0] ^ 1]) + raw[1:]
                    self.reject(final.Invalid)

    def test_separate_roles_and_matching_owners_required(self):
        with patch.dict(self.options, shared_archive=self.archives[0]):
            self.reject()
        owner = self.options["shared_owner"]
        for field, value in (
            ("freeze_pin", OTHER),
            ("freeze", dict.fromkeys(owner["freeze"], OTHER)),
            ("expected", dict(owner["expected"], model_sha256=OTHER)),
        ):
            with self.subTest(field=field), patch.dict(owner, {field: value}):
                self.reject()

    def test_each_draft_binding_must_match(self):
        for field in (
            "freeze_sha256",
            "proposal_reference",
            "policy_reference",
            *transfer.delivery.SOURCE,
        ):
            with self.subTest(field=field):
                self.reject(**{field: OTHER})
        for name in self.header["freeze"]:
            with self.subTest(name=name):
                self.reject(freeze=self.header["freeze"] | {name: OTHER})

    def test_matching_pins_cannot_replace_the_canonical_receipt(self):
        raw = canonical(self.header)
        for role, archive in zip(ROLES, self.archives, strict=True):
            self.files[archive / transfer.CAS / digest(raw)] = raw
            self.options[role + "_owner"]["freeze_pin"] = digest(raw)
        self.reject(freeze_sha256=digest(raw))

    def test_unsigned_proposal_cannot_pass_real_envelope_reader(self):
        self.release.side_effect = ORIGINAL_INDEX
        self.reject()

    def test_incomplete_proposal_fails_real_frozen_replay(self):
        self.frozen.side_effect = ORIGINAL_FROZEN
        with self.assertRaisesRegex(final.Invalid, "actual-proposal-refusal"):
            self.stage()

    def test_failed_receipt_write_stops_replay(self):
        def put(name, raw):
            if name == transfer.CAS + self.draft["freeze_sha256"]:
                raise OSError("synthetic write failure")
            self.put(name, raw)

        with self.assertRaisesRegex(OSError, "synthetic write failure"):
            restore.stage(ROOT, STATE, options=self.options, draft=self.draft, put=put)
        self.frozen.assert_not_called()

    def test_even_an_unexpected_difference_after_verification_stops_all_writes(self):
        checked = transfer.checked_files
        for extra in (False, True):

            def divergent(*args, **kwargs):
                files, header, manifest = checked(*args, **kwargs)
                if self.release.call_count == 2:
                    name = transfer.CAS + OTHER if extra else transfer.delivery.DEMO
                    files[name] = b"foreign"
                return files, header, manifest

            self.release.reset_mock()
            with self.subTest(extra=extra), patch.object(transfer, "checked_files", divergent):
                self.reject(final.Invalid)

    def test_every_replayed_identity_field_is_required(self):
        for name in transfer.IDENTITY:
            with self.subTest(field=name), patch.dict(self.values, {name: OTHER}):
                self.writes.clear()
                with self.assertRaises(final.Invalid):
                    self.stage()
                self.assertTrue(self.writes)

    def test_exact_originals_and_receipt_at_both_paths(self):
        before = deepcopy((self.options, self.draft, self.files))
        self.assertEqual(self.stage(), (self.values, self.keys))
        self.assertEqual((self.options, self.draft), before[:2])
        self.assertCountEqual(
            self.reads,
            [
                archive / transfer.CAS / digest(raw)
                for archive in self.archives
                for raw in self.closure.values()
            ],
        )
        receipt = transfer.CAS + self.draft["freeze_sha256"]
        expected = self.closure | {receipt: self.closure[transfer.RECEIPT]}
        self.assertEqual(self.writes, expected)
        self.assertEqual(self.files, before[2] | {STATE / k: v for k, v in expected.items()})
        self.frozen.assert_called_once_with(
            ROOT,
            STATE,
            self.header,
            self.header["source_revision"],
            self.header["source_fingerprint"],
        )
        self.assertEqual(inputs._header(STATE, self.draft), self.header)
