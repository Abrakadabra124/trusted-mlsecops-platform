"""Synthetic, opaque bytes only. No drafts, approvals or infrastructure."""

import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, digest
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_owner_plan as owner
from scripts import m18_restore_files as restore

FIRST = "storage-demo.json"
LAST = "evidence/M23.json"
RAW = b"\x00synthetic\r\n\xff"
PIN = digest(RAW)
CAS = transfer.CAS + PIN
DRAFT = "m18-combined-drafts/" + CAS


def put(root, name, raw=RAW):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


class RestoreFiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.stage = self.root / "stage"
        self.dest = self.root / "private" / "restore"
        self.manifest = {FIRST: PIN, LAST: PIN}
        for name in self.manifest:
            put(self.stage, name)

    def reject_before_write(self, manifest):
        with patch.object(owner, "_install") as write, self.assertRaises(Rejected):
            restore.install(self.stage, self.dest, manifest)
        write.assert_not_called()
        self.assertFalse((self.dest / FIRST).exists())

    def test_bad_manifest_never_selects_a_path(self):
        bad = [
            None,
            [],
            {},
            {None: PIN},
            {Path(FIRST): PIN},
            *[{FIRST: value} for value in (None, 1, PIN.upper(), PIN[:-1], PIN + "\n")],
        ]
        for name in (
            "",
            "../" + FIRST,
            "./" + FIRST,
            str(self.stage / FIRST),
            FIRST.upper(),
            "evidence/m23.json",
            "Evidence/M23.json",
            "evidence\\M23.json",
            "evidence//M23.json",
            LAST + ":stream",
            "evidence/M18.json",
            final.INDEX,
            "evidence/M18-governance.json",
            "evidence/M18-scope.json",
            "m18-combined-drafts/" + LAST,
            "ready",
            CAS.upper(),
            CAS + "/extra",
            CAS[:-1],
            DRAFT + ".",
            transfer.CAS + digest(b"other"),
            "m18-combined-drafts/" + transfer.CAS + digest(b"other"),
        ):
            bad.append({FIRST: PIN, name: PIN})
        with patch.object(final, "pinned", side_effect=AssertionError):
            for manifest in bad:
                with self.subTest(manifest=manifest):
                    self.reject_before_write(manifest)
        self.assertFalse(self.dest.parent.exists())

    def test_late_missing_changed_or_non_regular_source(self):
        path = self.stage / LAST
        path.unlink()
        self.reject_before_write(self.manifest)
        path.write_bytes(b"changed")
        self.reject_before_write(self.manifest)
        path.unlink()
        path.mkdir()
        self.reject_before_write(self.manifest)
        self.assertFalse(self.dest.parent.exists())

    def test_late_destination_collision_including_blocked_parent(self):
        target = put(self.dest, LAST, b"other")
        self.reject_before_write(self.manifest)
        self.assertEqual(target.read_bytes(), b"other")
        target.unlink()
        target.parent.rmdir()
        target.parent.write_bytes(RAW)
        self.reject_before_write(self.manifest)

    def test_links_on_either_side_even_with_matching_bytes(self):
        for root in (self.stage, self.dest):
            path = put(root, LAST)
            alias = self.root / "alias"
            os.link(path, alias)
            self.reject_before_write(self.manifest)
            path.unlink()
            path.symlink_to(alias)
            self.reject_before_write(self.manifest)
            alias.unlink()
            self.reject_before_write(self.manifest)
            path.unlink()
            put(root, LAST)

    def test_linked_parent_and_linked_root(self):
        other = self.root / "other"
        put(other, LAST)
        self.dest.mkdir(parents=True)
        link = self.dest / "evidence"
        link.symlink_to(other / "evidence", target_is_directory=True)
        self.reject_before_write(self.manifest)
        link.unlink()
        self.dest.rmdir()
        self.dest.symlink_to(other, target_is_directory=True)
        self.reject_before_write(self.manifest)
        self.assertFalse((other / FIRST).exists())

    def test_non_symlink_reparse_points(self):
        original = Path.lstat

        def reparse(path):
            info = original(path)
            if path != selected:
                return info
            return SimpleNamespace(
                st_mode=info.st_mode,
                st_nlink=1,
                st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
            )

        target = put(self.dest, LAST)
        for selected in (self.stage, self.stage / LAST, self.dest.parent, target.parent, target):
            with self.subTest(path=selected), patch.object(Path, "lstat", reparse):
                self.reject_before_write(self.manifest)

    def test_exact_disk_spelling_including_parent(self):
        path = self.stage / LAST
        path.rename(path.with_name("m23.json"))
        self.reject_before_write(self.manifest)
        path.with_name("m23.json").rename(path)
        path.parent.rename(self.stage / "Evidence")
        self.reject_before_write(self.manifest)

    def test_destination_case_alias_even_on_case_sensitive_hosts(self):
        target = put(self.dest, "evidence/m23.json")
        resolve = Path.resolve

        def alias(path, *args, **kwargs):
            if path == self.dest / LAST:
                return target
            return resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", alias):
            self.reject_before_write(self.manifest)
        self.assertEqual(target.read_bytes(), RAW)

    def test_limit_inclusive_for_each_file(self):
        raw = b"x" * 64
        with patch.object(final, "LIMIT", 1):
            put(self.stage, LAST, raw + b"x")
            self.reject_before_write({FIRST: PIN, LAST: digest(raw + b"x")})
            put(self.stage, LAST, raw)
            restore.install(self.stage, self.dest, {FIRST: PIN, LAST: digest(raw)})
        self.assertEqual((self.dest / LAST).read_bytes(), raw)

    def test_destination_cannot_replace_a_missing_source(self):
        put(self.dest, LAST)
        (self.stage / LAST).unlink()
        self.reject_before_write(self.manifest)

    def test_link_substituted_during_final_readback(self):
        read = final.pinned
        alias = put(self.root, "alias")

        def substitute(path, pin, limit):
            raw = read(path, pin, limit)
            if path == self.dest / FIRST:
                path.unlink()
                path.symlink_to(alias)
            return raw

        with patch.object(final, "pinned", substitute), self.assertRaises(Rejected):
            restore.install(self.stage, self.dest, {FIRST: PIN})

    def test_changed_source_between_preflight_and_copy(self):
        install = owner._install

        def change(path, raw):
            install(path, raw)
            (self.stage / LAST).write_bytes(b"changed")
            self.manifest[LAST] = digest(b"changed")

        with patch.object(owner, "_install", change), self.assertRaises(Rejected):
            restore.install(self.stage, self.dest, self.manifest)
        self.assertFalse((self.dest / LAST).exists())

    def test_competing_create_is_not_overwritten(self):
        install = owner._install

        def compete(path, raw):
            put(self.dest, FIRST, b"other")
            install(path, raw)

        with patch.object(owner, "_install", compete), self.assertRaises(Rejected):
            restore.install(self.stage, self.dest, {FIRST: PIN})
        self.assertEqual((self.dest / FIRST).read_bytes(), b"other")

    def test_readback_covers_earlier_files_after_last_write(self):
        first = put(self.dest, FIRST)
        install = owner._install

        def change(path, raw):
            install(path, raw)
            first.write_bytes(b"changed")

        with patch.object(owner, "_install", change), self.assertRaises(Rejected):
            restore.install(self.stage, self.dest, self.manifest)
        self.assertEqual((self.dest / LAST).read_bytes(), RAW)

    def test_each_allowed_name_and_no_unrequested_files(self):
        names = (
            *transfer.delivery.FILES,
            transfer.RECEIPT,
            "evidence/M18-plan.json",
            *(f"evidence/{gate}.json" for gate in final.CHILDREN),
            CAS,
            DRAFT,
        )
        files = {name: RAW if name in (CAS, DRAFT) else RAW + name.encode() for name in names}
        put(self.stage, "unrelated")
        for name, raw in files.items():
            put(self.stage, name, raw)
        manifest = {name: digest(raw) for name, raw in files.items()}
        restore.install(self.stage, self.dest, manifest)
        with patch.object(owner, "_install", side_effect=AssertionError):
            restore.install(self.stage, self.dest, manifest)
        actual = {
            p.relative_to(self.dest).as_posix(): p.read_bytes()
            for p in self.dest.rglob("*")
            if p.is_file()
        }
        self.assertEqual(actual, files)
        for name in files:
            self.assertEqual((self.dest / name).lstat().st_nlink, 1)

    def test_single_object_and_partial_retry(self):
        put(self.stage, CAS)
        restore.install(self.stage, self.dest, {CAS: PIN})
        self.assertFalse((self.dest / FIRST).exists())
        with patch.object(owner, "_install", wraps=owner._install) as create:
            restore.install(self.stage, self.dest, {CAS: PIN, FIRST: PIN})
        create.assert_called_once_with(self.dest / FIRST, RAW)
