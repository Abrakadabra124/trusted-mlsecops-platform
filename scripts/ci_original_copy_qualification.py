"""Synthetic originals in isolated local directories. No service or release authority."""

import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, digest
from scripts import ci_original_copy as copy
from scripts import ci_recovery_bundle as bundle
from scripts import m18_owner_plan as owner

FIRST = "archive/evidence/M18-objects/" + digest(b"first")
LAST = "evidence/M14.json"
RAW = b"\x00synthetic\r\n\xff"
PIN = digest(RAW)


def put(root, name, raw=RAW):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


class OriginalCopy(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.base / ".runtime"
        self.dest = self.base / "private" / "state"
        self.dest.mkdir(parents=True)
        self.manifest = {FIRST: digest(b"first"), LAST: PIN}
        put(self.source, FIRST, b"first")
        put(self.source, LAST)

    def reject(self, manifest):
        with (
            patch.object(owner, "_install", side_effect=AssertionError),
            self.assertRaises(Rejected),
        ):
            copy.install(self.source, self.dest, manifest)
        self.assertFalse((self.dest / "archive").exists())

    def test_untrusted_shapes_and_pins_rejected_before_reads(self):
        with patch.object(final, "pinned", side_effect=AssertionError):
            for manifest in (
                None,
                [],
                {},
                {None: PIN},
                {Path(LAST): PIN},
                *[{FIRST: PIN, LAST: p} for p in (None, 0, PIN.upper(), PIN[:-1], PIN + "\n")],
            ):
                with self.subTest(manifest=manifest):
                    self.reject(manifest)
                    with self.assertRaises(Rejected):
                        copy.verify(self.source, manifest)

    def test_unsafe_components_rejected_before_reads(self):
        with patch.object(final, "pinned", side_effect=AssertionError):
            for name in (
                "",
                ".",
                "..",
                "./file",
                "a/./b",
                "../file",
                "a/../b",
                "/root",
                "//host/share",
                "C:/file",
                r"a\b",
                "a//b",
                "file/",
                "file:stream",
                "a:stream/b",
                ".hidden",
                "a/.hidden/file",
                "file.",
                "dir./file",
                "file ",
                " name",
                "file\x00",
                "file\n",
                "dir/*",
                "a?b",
                "x|y",
                "a/CON",
                "NUL.txt",
                "aux/file",
                "COM1.log",
                "lpt9",
                "SHORT~1",
                "x" * 256,
                "ev\u0456dence/file",
            ):
                with self.subTest(name=name):
                    self.reject({FIRST: PIN, name: PIN})

    def test_manifest_file_parent_and_case_collisions_in_both_orders(self):
        with patch.object(final, "pinned", side_effect=AssertionError):
            for alias in ("evidence", "Evidence/other", "evidence/m14.JSON", LAST + "/child"):
                for pair in ((LAST, alias), (alias, LAST)):
                    with self.subTest(pair=pair):
                        self.reject(dict.fromkeys(pair, PIN))

    def test_only_absolute_existing_plain_disjoint_roots(self):
        invalid = (
            None,
            "relative",
            self.source / LAST,
            self.base / "absent",
            self.source / ".." / "private",
            self.source.as_posix() + "/.",
            self.source.as_posix() + ":stream",
            "//host/share",
            r"\\?\C:\dir",
        )
        with patch.object(final, "pinned", side_effect=AssertionError):
            for root in invalid:
                with self.subTest(root=root), self.assertRaises(Rejected):
                    copy.verify(root, self.manifest)
                for pair in ((root, self.dest), (self.source, root)):
                    with self.subTest(pair=pair), self.assertRaises(Rejected):
                        copy.install(*pair, self.manifest)
            for pair in (
                (self.source, self.source),
                (self.source, self.base),
                (self.base, self.dest),
            ):
                with self.subTest(pair=pair), self.assertRaises(Rejected):
                    copy.install(*pair, self.manifest)
        self.assertFalse((self.base / "absent").exists())

    def test_late_missing_changed_or_directory_source_even_with_valid_destination(self):
        put(self.dest, LAST)
        path = self.source / LAST
        path.unlink()
        with self.assertRaises(final.Missing):
            copy.verify(self.source, self.manifest)
        self.reject(self.manifest)
        path.write_bytes(b"changed")
        self.reject(self.manifest)
        path.unlink()
        path.mkdir()
        self.reject(self.manifest)

    def test_late_target_conflict_directory_and_blocked_parent(self):
        path = put(self.dest, LAST, b"preserve")
        self.reject(self.manifest)
        self.assertEqual(path.read_bytes(), b"preserve")
        path.unlink()
        path.mkdir()
        self.reject(self.manifest)
        path.rmdir()
        path.parent.rmdir()
        path.parent.write_bytes(RAW)
        self.reject(self.manifest)

    def test_hardlinks_symlinks_and_dangling_links_on_either_side(self):
        for root in (self.source, self.dest):
            path = put(root, LAST)
            alias = self.base / "alias"
            os.link(path, alias)
            self.reject(self.manifest)
            path.unlink()
            path.symlink_to(alias)
            self.reject(self.manifest)
            alias.unlink()
            self.reject(self.manifest)
            path.unlink()
            put(root, LAST)

    def test_linked_parent_root_and_ancestor(self):
        real = put(self.base / "other", LAST)
        link = self.dest / "evidence"
        link.symlink_to(real.parent, target_is_directory=True)
        self.reject(self.manifest)
        link.unlink()
        for link in (self.dest, self.dest.parent):
            link.rmdir()
            link.symlink_to(real.parent.parent, target_is_directory=True)
            self.reject(self.manifest)
            link.unlink()
        self.assertFalse((real.parent.parent / "archive").exists())

    def test_windows_junction(self):
        if os.name == "nt":
            import _winapi

            link = self.dest / "evidence"
            _winapi.CreateJunction(str(self.source / "evidence"), str(link))
            self.addCleanup(link.rmdir)
            self.assertTrue(link.is_junction())
            self.reject(self.manifest)

    def test_hidden_and_reparse_attributes(self):
        original = Path.lstat

        def marked(path):
            info = original(path)
            if path != selected:
                return info
            return SimpleNamespace(
                st_mode=info.st_mode,
                st_nlink=1,
                st_file_attributes=flag,
                st_dev=info.st_dev,
                st_ino=info.st_ino,
            )

        target = put(self.dest, LAST)
        for flag in (stat.FILE_ATTRIBUTE_HIDDEN, stat.FILE_ATTRIBUTE_REPARSE_POINT):
            for selected in (self.source, self.source / LAST, self.dest, target.parent, target):
                with self.subTest(flag=flag, path=selected), patch.object(Path, "lstat", marked):
                    self.reject(self.manifest)

    def test_disk_aliases_even_for_missing_leaf(self):
        path = self.source / LAST
        path.rename(path.with_name("m14.json"))
        self.reject(self.manifest)
        path.with_name("m14.json").rename(path)
        other = self.dest / "Evidence"
        other.mkdir()
        resolve = Path.resolve

        def alias(path, *args, **kwargs):
            if path.as_posix().startswith((self.dest / "evidence").as_posix()):
                return other / path.relative_to(self.dest / "evidence")
            return resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", alias):
            self.reject(self.manifest)

    def test_limits_are_bound_to_the_exact_manifest_key(self):
        with patch.object(final, "LIMIT", 1), patch.object(bundle, "LIMIT", 80):
            for name, size in (
                (LAST, 65),
                ("other/" + bundle.FILE, 65),
                (bundle.FILE.upper(), 65),
                (bundle.FILE, 81),
            ):
                data = b"x" * size
                path = put(self.source, name, data)
                with (
                    self.subTest(name=name),
                    self.assertRaisesRegex(Rejected, "artifact_too_large"),
                ):
                    copy.verify(self.source, {name: digest(data)})
                self.reject({FIRST: self.manifest[FIRST], name: digest(data)})
                path.unlink()
                path.parent.rmdir()

    def test_source_is_reread_before_each_create_with_snapshot_pins(self):
        install = owner._install

        def change(path, raw):
            install(path, raw)
            put(self.source, LAST, b"changed")
            self.manifest[LAST] = digest(b"changed")

        with patch.object(owner, "_install", change), self.assertRaises(Rejected):
            copy.install(self.source, self.dest, self.manifest)
        self.assertFalse((self.dest / LAST).exists())

    def test_competing_create_is_preserved_and_fails_readback(self):
        install = owner._install

        def compete(path, raw):
            put(self.dest, LAST, b"other")
            install(path, raw)

        with patch.object(owner, "_install", compete), self.assertRaises(Rejected):
            copy.install(self.source, self.dest, {LAST: PIN})
        self.assertEqual((self.dest / LAST).read_bytes(), b"other")

    def test_recheck_reused_destination_and_source_after_last_write(self):
        install = owner._install

        def corrupt(path, raw):
            install(path, raw)
            put(root, FIRST, b"changed")

        for root in (self.source, self.dest):
            for folder in (self.source, self.dest):
                put(folder, FIRST, b"first")
            with patch.object(owner, "_install", corrupt), self.assertRaises(Rejected):
                copy.install(self.source, self.dest, self.manifest)
            (self.dest / LAST).unlink()

    def test_replaced_root_with_matching_bytes_after_install(self):
        install = owner._install

        def replace_root(path, raw):
            install(path, raw)
            root.rename(self.base / ("old-" + root.name))
            put(root, LAST)

        for root in (self.source, self.dest):
            with patch.object(owner, "_install", replace_root), self.assertRaises(Rejected):
                copy.install(self.source, self.dest, {LAST: PIN})
            (self.dest / LAST).unlink()

    def test_link_added_during_readback(self):
        pinned = final.pinned

        def link(path, pin, limit):
            raw = pinned(path, pin, limit)
            if path == self.dest / LAST:
                os.link(path, self.base / "extra")
            return raw

        with patch.object(final, "pinned", link), self.assertRaises(Rejected):
            copy.install(self.source, self.dest, self.manifest)

    def test_exact_limits_for_file_and_bundle(self):
        with patch.object(final, "LIMIT", 1), patch.object(bundle, "LIMIT", 80):
            files = {LAST: b"a" * 64, bundle.FILE: b"b" * 80}
            for name, raw in files.items():
                put(self.source, name, raw)
            manifest = {name: digest(raw) for name, raw in files.items()}
            copy.install(self.source, self.dest, manifest)
            copy.verify(self.dest, manifest)
            for name, raw in files.items():
                self.assertEqual((self.dest / name).read_bytes(), raw)

    def test_only_listed_bytes_no_enumeration_and_no_writes_on_replay(self):
        extra = put(self.source, "archive/extra")
        untouched = put(self.dest, "unrelated", b"keep")
        files = {
            FIRST: b"first",
            LAST: RAW,
            "evidence/M18-plan.json": RAW,
            "trusted-keys.json": RAW,
        }
        for name, raw in files.items():
            put(self.source, name, raw)
        manifest = {name: digest(raw) for name, raw in files.items()}
        allowed = {root / name for root in (self.source, self.dest) for name in files}
        pinned = final.pinned

        def listed(path, pin, limit):
            self.assertIn(path, allowed)
            return pinned(path, pin, limit)

        with (
            patch("os.scandir", side_effect=AssertionError),
            patch("os.listdir", side_effect=AssertionError),
            patch.object(final, "pinned", listed),
        ):
            copy.verify(self.source, manifest)
            copy.install(str(self.source), self.dest.as_posix(), manifest)
            with patch.object(owner, "_install", side_effect=AssertionError):
                copy.install(self.source, self.dest, manifest)
                copy.verify(self.dest, manifest)
        self.assertEqual(extra.read_bytes(), RAW)
        self.assertEqual(untouched.read_bytes(), b"keep")
        self.assertEqual(
            {p.relative_to(self.dest).as_posix() for p in self.dest.rglob("*") if p.is_file()},
            {*files, "unrelated"},
        )
        for name, raw in files.items():
            target = self.dest / name
            self.assertEqual(target.read_bytes(), raw)
            self.assertEqual(target.lstat().st_nlink, 1)
            self.assertFalse(target.samefile(self.source / name))
            self.assertEqual((self.source / name).read_bytes(), raw)

    def test_interruption_then_resume_only_missing_file(self):
        install = owner._install

        def interrupt(path, raw):
            if path == self.dest / LAST:
                raise InterruptedError
            install(path, raw)

        with patch.object(owner, "_install", interrupt), self.assertRaises(InterruptedError):
            copy.install(self.source, self.dest, self.manifest)
        first = self.dest / FIRST
        before = first.stat()
        self.assertEqual(first.read_bytes(), b"first")
        with self.assertRaises(final.Missing):
            copy.verify(self.dest, self.manifest)
        with patch.object(owner, "_install", wraps=install) as create:
            copy.install(self.source, self.dest, self.manifest)
        create.assert_called_once_with(self.dest / LAST, RAW)
        self.assertTrue(os.path.samestat(before, first.stat()))
        self.assertEqual(before.st_mtime_ns, first.stat().st_mtime_ns)
        copy.verify(self.dest, self.manifest)
