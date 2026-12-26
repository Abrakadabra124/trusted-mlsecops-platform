"""Offline operator checks with real synthetic source files, private inputs and signed tips."""

import io
import os
import runpy
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

from mlsecops import final_evidence as final
from mlsecops import signing
from mlsecops.contracts import Rejected, atomic_write, canonical, digest
from scripts import ci_operator_tip as operator
from scripts import ci_original_media as media
from scripts import ci_primary_draft as draft
from scripts import ci_tip_witness as witness
from scripts import ci_tip_witness_qualification as tips
from scripts import m18_primary_witness as primary

CONFIG = "CANDIDATE_TIP_CONFIG"
FOLDER = "CANDIDATE_TIP_DIRECTORY"
TRANSFER = "CANDIDATE_TRANSFER_KEY"
MEDIA = "CANDIDATE_ORIGINAL_MEDIA"


class OriginalMedia(unittest.TestCase):
    def setUp(self):
        for service in ("socket.getaddrinfo", "socket.socket.connect", "subprocess.Popen"):
            blocked = self.enterContext(patch(service, side_effect=AssertionError("offline only")))
            self.addCleanup(blocked.assert_not_called)
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.base / "checkout"
        self.state = self.root / ".runtime"
        self.folder = self.base / "tip"
        self.config = self.base / "operator.json"
        self.drive = self.base / "media"
        for path in (self.root, self.state, self.folder, self.drive):
            path.mkdir(mode=0o700)
        self.enterContext(patch.object(media, "ROOT", self.root))
        self.cwd = self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        for name in (
            "mlsecops/example.py",
            "pyproject.toml",
            ".python-version",
            "Dockerfile",
            "uv.lock",
            "policies/local-cpu.json",
        ):
            atomic_write(self.root / name, b"synthetic\n")
        self.source = tips.fixture.SOURCE | dict(
            source_fingerprint=final.source_fingerprint(self.root)
        )
        self.git = self.enterContext(patch.object(final, "command", side_effect=self.command))
        self.signer = self.base / "issuer.pem"
        self.key = bytes(range(32))
        self.cfg = dict(
            journal_release=tips.fixture.PIN,
            origin_release=tips.ORIGIN,
            source=self.source,
            run_owner=tips.fixture.OWNER,
            trusted_public=signing.create_key(self.signer),
        )
        self.raw = canonical(self.cfg) + b"\n"
        atomic_write(self.config, self.raw, mode=0o600)
        self.path = self.folder / operator.FILE
        self.packet = self.seal()
        atomic_write(self.path, self.packet, mode=0o600)
        self.env = {
            CONFIG: str(self.config),
            FOLDER: str(self.folder),
            TRANSFER: signing.encode64(self.key),
            MEDIA: str(self.drive),
        }
        self.files = {"manifest.json": b"synthetic inventory", "archive.bin": b"original bytes"}
        self.entries = {name: digest(raw) for name, raw in self.files.items()}
        self.manifest = Mock(return_value=self.entries.copy())
        self.install = Mock(side_effect=self.copy_files)
        self.verify = Mock(side_effect=self.read_files)
        self.enterContext(
            patch.object(
                media, "_services", return_value=(self.manifest, self.install, self.verify)
            )
        )

    def seal(self, pins=tips.ORIGINALS_V3):
        return witness.seal(
            tips.TIP, key=self.key, key_path=self.signer, originals=pins, **self.cfg
        )

    def command(self, args):
        self.assertTrue(self.env.keys().isdisjoint(os.environ))
        self.assertEqual(args[:3], ["git", "-C", str(self.root)])
        self.assertEqual(os.environ["GIT_OPTIONAL_LOCKS"], "0")
        if args[3:] == ["rev-parse", "HEAD"]:
            return self.source["source_revision"]
        self.assertEqual(args[3:], ["status", "--porcelain"])
        return ""

    def seed(self, state):
        for name, raw in self.files.items():
            atomic_write(state / name, raw, mode=0o600)

    @staticmethod
    def copy_files(source, destination, manifest):
        for name in manifest:
            atomic_write(destination / name, (source / name).read_bytes(), mode=0o600)

    def read_files(self, state, manifest):
        for name, pin in manifest.items():
            if digest((state / name).read_bytes()) != pin:
                raise Rejected("corrupt synthetic archive")

    def invoke(self, *args, env=None, success=False):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(os, "environ", (self.env if env is None else env).copy()),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = media.main(list(args))
            self.assertTrue(self.env.keys().isdisjoint(os.environ))
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(
            out.getvalue(), "original_media=pass\n" if success else "original_media=refused\n"
        )
        self.assertEqual(code, 0 if success else 1)

    def reject_before_io(self, env=None):
        self.invoke("export", env=env)
        self.git.assert_not_called()
        self.manifest.assert_not_called()
        self.install.assert_not_called()
        self.verify.assert_not_called()

    def test_reject_arguments_and_untrusted_working_directory(self):
        for args in ((), ("pin",), ("EXPORT",), ("verify", str(self.drive)), ("restore", "extra")):
            with self.subTest(args=args):
                self.invoke(*args)
        self.cwd.return_value = self.drive
        self.reject_before_io()

    def test_consume_all_private_inputs_on_every_error(self):
        for name in self.env:
            for value in (None, "", "invalid"):
                with self.subTest(name=name, value=value):
                    env = self.env.copy()
                    if value is None:
                        del env[name]
                    else:
                        env[name] = value
                    self.reject_before_io(env)

    def test_no_hosted_environment_tokens_manual_pins_or_alternate_inputs(self):
        for name in (
            *sorted(primary.FORBIDDEN | draft.MANUAL_PINS),
            "CI",
            "RUNNER_ENVIRONMENT",
            "GITHUB_RUN_ID",
            "ACTIONS_RUNTIME_TOKEN",
            "SYSTEM_ACCESSTOKEN",
            "GH_ENTERPRISE_TOKEN",
            "OTHER_TOKEN_FILE",
            "CANDIDATE_DRAFT_CONFIG",
            "CANDIDATE_ORIGINAL_ROOT",
            "M18_PLAN_SHA256",
            "M18_JOIN_SHA256",
            "OTHER_PIN",
            "PIN_OVERRIDE",
        ):
            with self.subTest(name=name):
                self.reject_before_io(self.env | {name: ""})

    def test_local_absolute_disjoint_existing_inputs_only(self):
        for name in (MEDIA, FOLDER, CONFIG):
            for value in (
                "relative",
                r"\\server\share\private",
                "//server/share/private",
                str(self.base / "absent"),
                str(self.folder / ".." / self.drive.name),
                str(self.root / "policies"),
            ):
                with self.subTest(name=name, value=value):
                    self.reject_before_io(self.env | {name: value})
        for path in (self.folder, self.config, self.base, self.root, self.state):
            with self.subTest(path=path):
                self.reject_before_io(self.env | {MEDIA: str(path)})
        for name, path in ((FOLDER, self.folder), (CONFIG, self.config)):
            nested = self.drive / path.name
            path.rename(nested)
            try:
                self.reject_before_io(self.env | {name: str(nested)})
            finally:
                nested.rename(path)
        child = self.folder / "media"
        child.mkdir(mode=0o700)
        self.reject_before_io(self.env | {MEDIA: str(child)})
        child.rmdir()
        self.state.rmdir()
        self.reject_before_io()
        self.assertFalse(self.state.exists())

    def test_git_markers_on_media_and_ancestors(self):
        for parent in (self.drive, self.base):
            marker = parent / ".git"
            marker.touch()
            self.reject_before_io()
            marker.unlink()
            marker.mkdir()
            self.reject_before_io()
            marker.rmdir()
        dot_git = self.base / "external" / ".git"
        dot_git.mkdir(parents=True, mode=0o700)
        self.reject_before_io(self.env | {MEDIA: str(dot_git)})

    def test_reject_links_including_ancestors_and_runtime(self):
        link = self.base / "link"
        link.symlink_to(self.drive, target_is_directory=True)
        self.reject_before_io(self.env | {MEDIA: str(link)})
        nested = self.drive / "nested"
        nested.mkdir(mode=0o700)
        self.reject_before_io(self.env | {MEDIA: str(link / "nested")})
        self.state.rmdir()
        self.state.symlink_to(nested, target_is_directory=True)
        self.reject_before_io()

    def test_reject_junction_on_windows_or_nonprivate_mode_on_posix(self):
        if os.name == "nt":
            import _winapi

            alias = self.base / "junction"
            _winapi.CreateJunction(str(self.drive), str(alias))
            self.assertTrue(alias.is_junction())
            self.reject_before_io(self.env | {MEDIA: str(alias)})
        else:
            self.drive.chmod(0o750)
            self.reject_before_io()

    def test_reject_hardlinks_or_extra_tip_files(self):
        extra = self.folder / "extra"
        extra.touch()
        self.reject_before_io()
        extra.unlink()
        for path in (self.config, self.path):
            link = self.base / "alias"
            link.hardlink_to(path)
            self.reject_before_io()
            link.unlink()

    def test_require_exact_bounded_config_and_canonical_key(self):
        for field in operator.FIELDS:
            self.config.write_bytes(canonical({k: v for k, v in self.cfg.items() if k != field}))
            self.reject_before_io()
        for raw in (
            b'{"source":null,' + self.raw[1:],
            canonical(self.cfg | {"extra": True}),
            self.raw + b" " * 4096,
        ):
            self.config.write_bytes(raw)
            self.reject_before_io()
        self.config.write_bytes(self.raw)
        for encoded in (
            self.env[TRANSFER] + "\n",
            signing.encode64(bytes(31)),
            signing.encode64(bytes(32)),
        ):
            self.reject_before_io(self.env | {TRANSFER: encoded})

    def test_reject_legacy_tampering_foreign_release_and_key(self):
        for packet in (
            self.seal(None),
            self.seal(tips.ORIGINALS),
            self.seal(tips.ORIGINALS_V2),
            self.packet[:-1],
            self.packet + b"\0",
        ):
            self.path.write_bytes(packet)
            self.reject_before_io()
        self.path.write_bytes(self.packet)
        for delta in (
            dict(trusted_public=signing.create_key(self.base / "other.pem")),
            dict(origin_release=tips.ORIGIN | dict(release_id=702)),
            dict(run_owner=self.cfg["run_owner"] | dict(run_attempt=2)),
        ):
            self.config.write_bytes(canonical(self.cfg | delta))
            self.reject_before_io()

    def test_dirty_wrong_revision_or_changed_source_denies_access(self):
        for answers in (["f" * 40], [self.source["source_revision"], "dirty"]):
            self.git.side_effect = answers
            self.invoke("restore")
        self.git.side_effect = self.command
        (self.root / "Dockerfile").write_bytes(b"changed")
        self.invoke("verify")
        self.manifest.assert_not_called()
        self.install.assert_not_called()

    def test_transport_key_does_not_replace_publisher_signature(self):
        binding = dict(
            journal=self.cfg["journal_release"],
            origin=self.cfg["origin_release"],
            run_owner=self.cfg["run_owner"],
            source=self.source,
            trusted_public=self.cfg["trusted_public"],
        )
        signed = signing.sign(
            dict(binding=binding, tip=tips.TIP, originals=tips.ORIGINALS_V3),
            witness.KIND,
            self.signer,
        )
        signed["signatures"][0]["sig"] = signing.encode64(bytes(64))
        nonce = os.urandom(12)
        body = witness._cipher(self.key).encrypt(
            nonce, canonical(signed), witness.MAGIC + canonical(binding)
        )
        self.path.write_bytes(witness.MAGIC + nonce + body)
        self.reject_before_io()

    def test_invalid_manifest_or_failed_source_read_prevents_install(self):
        self.seed(self.state)
        for value in (None, {}, [], False):
            self.manifest.return_value = value
            self.invoke("export")
        self.manifest.return_value = self.entries.copy()
        (self.state / "archive.bin").write_bytes(b"corrupt")
        self.invoke("export")
        self.verify.assert_called()
        self.install.assert_not_called()
        self.assertEqual(list(self.drive.iterdir()), [])

    def test_failures_and_interrupts_never_disclose_private_details(self):
        self.seed(self.state)
        for service in (self.manifest, self.verify, self.install):
            original = service.side_effect
            for error in (OSError, KeyboardInterrupt):

                def fail(*args, error=error, **kwargs):
                    print(self.env[TRANSFER])
                    print(self.path, file=sys.stderr)
                    raise error(self.env[TRANSFER], str(self.config))

                service.side_effect = fail
                service.reset_mock()
                self.invoke("export")
                service.assert_called_once()
            service.side_effect = original

    def test_recheck_external_bytes_before_any_write(self):
        self.seed(self.state)

        def replace(state, manifest):
            self.read_files(state, manifest)
            self.config.write_bytes(canonical(self.cfg))

        self.verify.side_effect = replace
        self.invoke("export")
        self.verify.assert_called_once()
        self.install.assert_not_called()

    def test_recheck_inputs_after_install_including_valid_reencryption(self):
        self.seed(self.state)
        other = self.seal()
        self.assertNotEqual(other, self.packet)
        for path, changed in (
            (self.config, canonical(self.cfg)),
            (self.path, other),
            (self.root / "Dockerfile", b"other"),
        ):
            original = path.read_bytes()

            def replace(*args):
                self.copy_files(*args)
                path.write_bytes(changed)

            self.install.side_effect = replace
            self.install.reset_mock()
            self.invoke("export")
            self.install.assert_called_once()
            path.write_bytes(original)

    def test_no_second_git_read_if_credentials_reappear(self):
        self.seed(self.drive)
        names = (
            TRANSFER,
            "CANDIDATE_STORE_WRITE",
            "GITHUB_ACTIONS",
            "GITHUB_RUN_ID",
            "M18_PLAN_SHA256",
        )
        for name in names:

            def inject(*args):
                self.copy_files(*args)
                os.environ[name] = ""

            self.git.reset_mock()
            self.install.side_effect = inject
            self.invoke("restore")
            self.assertEqual(self.git.call_count, 2)
        self.assertEqual(self.install.call_count, len(names))

    def test_reject_different_readback_manifest_and_changed_originals(self):
        self.seed(self.drive)

        def substitute(state, **context):
            if state == self.state:
                return {**self.entries, "unexpected": digest(b"other")}
            return self.entries.copy()

        self.manifest.side_effect = substitute
        self.invoke("restore")
        self.install.assert_called_once()
        self.assertEqual(self.manifest.call_args.args, (self.state,))

        def mutate(state, **context):
            context["originals"]["recovery_pins"]["M17"]["report"] = digest(b"other")
            return self.entries.copy()

        self.manifest.side_effect = mutate
        self.invoke("verify")

    def test_no_success_without_full_verification_after_install(self):
        self.seed(self.state)

        def corrupt(*args):
            self.copy_files(*args)
            (self.drive / "archive.bin").write_bytes(b"truncated")

        self.install.side_effect = corrupt
        self.invoke("export")
        self.verify.assert_called_with(self.drive, self.entries)

    def test_refuse_changes_during_last_readback(self):
        self.seed(self.drive)

        def replace(state, manifest):
            self.read_files(state, manifest)
            if state == self.state:
                self.path.write_bytes(self.seal())

        self.verify.side_effect = replace
        self.invoke("restore")
        self.verify.assert_called_with(self.state, self.entries)

    def test_recheck_checkout_after_full_readback(self):
        self.seed(self.state)

        def change_source(state, manifest):
            self.read_files(state, manifest)
            if state == self.drive:
                (self.root / "Dockerfile").write_bytes(b"changed during final verification")

        self.verify.side_effect = change_source
        self.invoke("export")
        self.verify.assert_called_with(self.drive, self.entries)

    def test_directory_replacement_cannot_reuse_identical_copies(self):
        self.seed(self.state)

        def replace(*args):
            self.drive.rename(self.base / "reserved")
            self.drive.mkdir(mode=0o700)
            self.copy_files(*args)

        self.install.side_effect = replace
        self.invoke("export")
        self.install.assert_called_once()

    def test_module_entry_point_refuses_unknown_mode_without_paths(self):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", ["ci_original_media", str(self.drive)]),
            patch.object(os, "environ", self.env.copy()),
            redirect_stdout(out),
            redirect_stderr(err),
            self.assertRaises(SystemExit) as exit_status,
        ):
            runpy.run_path(media.__file__, run_name="__main__")
        self.assertEqual(exit_status.exception.code, 1)
        self.assertEqual((out.getvalue(), err.getvalue()), ("original_media=refused\n", ""))

    def check_readback(self, source, destination):
        context = dict(
            packet=self.packet,
            originals=tips.ORIGINALS_V3,
            trusted_public=self.cfg["trusted_public"],
        )
        self.assertEqual(
            self.manifest.call_args_list, [call(source, **context), call(destination, **context)]
        )
        self.assertEqual(
            self.verify.call_args_list,
            [call(source, self.entries), call(destination, self.entries)],
        )
        self.assertEqual(self.git.call_count, 4)
        self.assertEqual(self.path.read_bytes(), self.packet)
        self.assertEqual(self.config.read_bytes(), self.raw)
        for name, content in self.files.items():
            self.assertEqual((source / name).read_bytes(), content)
            self.assertEqual((destination / name).read_bytes(), content)

    def test_export_only_authenticated_files_and_restore_without_originals_or_signer(self):
        self.signer.unlink()
        self.seed(self.state)
        unrelated = self.state / "unrelated"
        unrelated.write_bytes(b"do not export")
        self.invoke("export", success=True)
        self.install.assert_called_once_with(self.state, self.drive, self.entries)
        self.check_readback(self.state, self.drive)
        self.assertEqual({p.name for p in self.drive.iterdir()}, self.entries.keys())

        for name in self.entries:
            (self.state / name).unlink()
        for service in (self.git, self.manifest, self.verify, self.install):
            service.reset_mock()
        self.invoke("restore", success=True)
        self.install.assert_called_once_with(self.drive, self.state, self.entries)
        self.check_readback(self.drive, self.state)
        self.assertEqual(unrelated.read_bytes(), b"do not export")

    def test_verify_reads_only_media_without_install_or_runtime_materials(self):
        self.seed(self.drive)
        before = {p: (p.stat().st_ino, p.stat().st_mtime_ns) for p in self.drive.iterdir()}
        self.invoke("verify", success=True)
        self.check_readback(self.drive, self.drive)
        self.install.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual(
            before, {p: (p.stat().st_ino, p.stat().st_mtime_ns) for p in self.drive.iterdir()}
        )


if __name__ == "__main__":
    unittest.main()
