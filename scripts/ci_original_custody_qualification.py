"""Private read-set of the seven original producers, never a release verdict."""

import secrets
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import signing
from mlsecops.contracts import Rejected, canonical, decode, digest
from scripts import ci_original_custody as custody
from scripts import ci_tip_witness_qualification as fixture


class Custody(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / "producer"
        self.signer = self.root / "signer.pem"
        self.public = signing.create_key(self.signer)
        self.originals = fixture.ORIGINALS_V3.copy()
        self.key = secrets.token_bytes(32)
        self.context = dict(
            journal_release=fixture.fixture.PIN,
            origin_release=fixture.ORIGIN,
            run_owner=fixture.fixture.OWNER,
            source=fixture.fixture.SOURCE,
            trusted_public=self.public,
            key=self.key,
        )
        self.packet = self.witness()
        self.path = self.state / custody.FILE
        self.receipts = {"evidence/receipt.json": digest(b"receipt")}
        self.files = self.enterContext(
            patch.object(custody.receipts, "files", return_value=self.receipts)
        )
        self.archives = {name: self.state / name for name in custody.STORES}
        self.refs = {
            name: final.retain(folder, name.encode()) for name, folder in self.archives.items()
        }

    def witness(self):
        return fixture.witness.seal(
            fixture.TIP, key_path=self.signer, originals=self.originals, **self.context
        )

    def observe(self, skip=None):
        with custody.observe(self.state) as seen:
            for name, folder in self.archives.items():
                if name != skip:
                    for _ in range(2):
                        final.blob(folder, self.refs[name])
        return seen

    def seal(self, seen, **kwargs):
        values = dict(
            packet=self.packet,
            originals=self.originals,
            trusted_public=self.public,
            key_path=self.signer,
        )
        custody.seal(self.state, seen, **(values | kwargs))

    def read(self, **kwargs):
        values = dict(packet=self.packet, originals=self.originals, trusted_public=self.public)
        return custody.manifest(self.state, **(values | kwargs))

    def test_absent_role_or_read_failure_does_not_get_signed(self):
        item = next(iter(self.archives))
        seen = self.observe(skip=item)
        folder, pin = self.archives[item], self.refs[item]
        with self.assertRaises(Rejected):
            self.seal(seen)
        other = final.retain(folder, b"abc")
        with custody.observe(self.state) as failed:
            with self.assertRaises(Rejected):
                final.blob(folder, other, 1)
            final.blob(self.state, final.retain(self.state, b"outside"))
        self.assertFalse(any(failed.values()))
        final.blob(folder, pin)
        self.assertFalse(any(failed.values()))
        self.assertFalse(self.path.exists())

    def test_scope_restored_on_failure_and_nested_reads_do_not_escape(self):
        item = next(iter(self.archives))
        folder, pin = self.archives[item], self.refs[item]
        with custody.observe(self.state) as outer:
            with self.assertRaises(RuntimeError), custody.observe(self.state) as inner:
                final.blob(folder, pin)
                raise RuntimeError
            self.assertFalse(any(outer.values()))
            final.blob(folder, pin)
        self.assertEqual(outer[item], {pin})
        self.assertEqual(inner[item], {pin})

    def test_witness_key_version_and_untrusted_entries(self):
        seen = self.observe()
        other = signing.create_key(self.root / "foreign.pem")
        with self.assertRaises(Rejected):
            self.seal(seen, trusted_public=other)
        self.assertFalse(self.path.exists())
        self.seal(seen)
        for changes in (
            dict(trusted_public=other),
            dict(packet=self.witness()),
            dict(originals=fixture.ORIGINALS_V2),
            dict(originals=self.originals | dict(criteria_sha256="f" * 64)),
        ):
            with self.assertRaises(Rejected):
                self.read(**changes)
        original = self.path.read_bytes()
        for raw in (original + b" ", b"{}", b"not-json"):
            self.path.write_bytes(raw)
            with self.assertRaises(Rejected):
                self.read()
        with self.assertRaises(Rejected):
            self.seal(seen)
        self.assertEqual(self.path.read_bytes(), b"not-json")

    def test_correct_signature_cannot_authorize_unbounded_or_arbitrary_files(self):
        self.seal(self.observe())
        record = signing.verify(decode(self.path.read_bytes()), custody.KIND, self.public)
        name = next(iter(self.archives))
        pin = self.refs[name]
        for bad in (
            {"..": [pin]},
            {name: []},
            {name: [pin, pin]},
            {name: ["../secrets"]},
            {name: pin},
        ):
            value = record | dict(archives=record["archives"] | bad)
            self.path.write_bytes(canonical(signing.sign(value, custody.KIND, self.signer)))
            with self.assertRaises(Rejected):
                self.read()
        with patch.object(custody, "MAX_OBJECTS", 1), self.assertRaises(Rejected):
            self.seal(self.observe())

    def test_only_verified_reads_are_eligible_even_with_other_valid_objects(self):
        unrelated = self.state / "secrets"
        final.blob(unrelated, final.retain(unrelated, b"unrelated"))
        unused = final.retain(next(iter(self.archives.values())), b"unused")
        seen = self.observe()
        self.seal(seen)
        manifest = self.read()
        self.assertEqual(
            manifest,
            self.receipts
            | {
                custody.FILE: digest(self.path.read_bytes()),
                custody.bundle.FILE: self.originals["bundle_pin"],
                **{f"{name}/evidence/M18-objects/{pin}": pin for name, pin in self.refs.items()},
            },
        )
        self.assertNotIn(unused, manifest.values())
        self.assertEqual(self.receipts, {"evidence/receipt.json": digest(b"receipt")})
        self.files.assert_called_with(self.state, self.originals)
        self.seal(seen)
        self.assertEqual(self.read(), manifest)


class MediaRoundTrip(unittest.TestCase):
    def test_real_private_cli_with_signed_packet_and_no_producer_after_export(self):
        from mlsecops.contracts import atomic_write
        from scripts import ci_original_media as media
        from scripts import ci_original_media_qualification as operators
        from scripts import ci_original_receipts_qualification as sources

        # Reuse only the temporary operator filesystem and isolated git command.
        # Exercise the actual inventory verifier, receipt readers and file installers.
        real = media._services
        operator = operators.OriginalMedia()
        self.addCleanup(operator.doCleanups)
        operator.setUp()
        self.enterContext(patch.object(media, "_services", real))
        producer = sources.OriginalReceipts()
        self.addCleanup(producer.doCleanups)
        producer.setUp()
        producer.state = state = operator.state
        producer.run = producer.owner["run_owner"] = operator.cfg["run_owner"]
        producer.owner["expected"].update(operator.source)
        producer.issue()
        encrypted = b"opaque synthetic M16/M17 payload"
        atomic_write(state / custody.bundle.FILE, encrypted)
        producer.originals["bundle_pin"] = digest(encrypted)
        packet = operator.seal(producer.originals)
        atomic_write(operator.path, packet, mode=0o600)
        ignored = state / "private" / "ignored"
        atomic_write(ignored, b"never copy")
        with custody.observe(state) as seen:
            for name in custody.STORES:
                archive = state / name
                final.retain(archive, b"not verified")
                final.blob(archive, final.retain(archive, name.encode()))
        custody.seal(
            state,
            seen,
            packet=packet,
            originals=producer.originals,
            trusted_public=operator.cfg["trusted_public"],
            key_path=operator.signer,
        )
        operator.invoke("export", success=True)
        operator.invoke("export", success=True)
        self.assertEqual(sum(p.is_file() for p in operator.drive.rglob("*")), 16)
        self.assertFalse((operator.drive / "private").exists())
        operator.signer.unlink()
        state.rename(operator.base / "retired")
        state.mkdir(mode=0o700)
        operator.invoke("verify", success=True)
        self.assertFalse(list(state.iterdir()))
        operator.invoke("restore", success=True)
        operator.invoke("restore", success=True)
        self.assertEqual(producer.read(), producer.expected)
        self.assertEqual((state / custody.bundle.FILE).read_bytes(), encrypted)
        # A damaged medium must be refused even when the receiver already has good bytes.
        (operator.drive / custody.bundle.FILE).write_bytes(b"truncated")
        operator.invoke("verify")
        operator.invoke("restore")
        self.assertEqual((state / custody.bundle.FILE).read_bytes(), encrypted)
