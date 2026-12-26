"""Isolated recovery frames. No database, network, server, or signing authority."""

import shutil
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_recovery_bundle as bundle


class NativeBytes(unittest.TestCase):
    def test_two_distinct_fixtures_roundtrip_and_replay_separately(self):
        # These independent controls are intentionally NOT an authorized pair.
        from scripts.m18_canary_retention_qualification import OriginalCanary
        from scripts.m18_recovery_retention_qualification import Retention

        self.addCleanup(OriginalCanary.doClassCleanups)
        OriginalCanary.setUpClass()
        first = OriginalCanary
        self.addCleanup(Retention.doClassCleanups)
        Retention.setUpClass()
        second = Retention()
        self.addCleanup(second.doCleanups)
        second.setUp()
        second.capture()
        raw = bundle._encode(
            bundle.canary.verified_objects(first.root, first.folder, **first.owner),
            bundle.recovery.verified_objects(second.root, second.archive, **second.owner),
        )
        with TemporaryDirectory() as tmp:
            view = Path(tmp)
            bundle._unpack(view, raw)
            for gate, fx in (("M16", first), ("M17", second)):
                reader = bundle.READERS[gate]
                opened = reader.replay(fx.root, view / reader.STORE, **fx.owner)
                self.assertEqual(opened, {gate: fx.owner["pins"]["report"]})
                other = second if gate == "M16" else first
                with self.assertRaises(Rejected):
                    reader.replay(
                        fx.root,
                        view / reader.STORE,
                        **(fx.owner | dict(run_owner=other.owner["run_owner"])),
                    )


class LocalCopy(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.state.mkdir()
        self.key = bytes(range(32))
        self.source = dict(
            source_revision="a" * 40, source_fingerprint="b" * 64, image_id="sha256:" + "c" * 64
        )
        self.owner = dict(
            run_owner=dict(
                repository="Abrakadabra124/trusted-mlsecops-platform",
                run_id=103,
                run_attempt=1,
                producer_job="producer",
            ),
            freeze_pin="d" * 64,
            freeze={"frozen": "e" * 64},
            expected=self.source | dict(proposal_reference="f" * 64),
        )
        self.backup = "1" * 64
        self.manifest = b'{"proof":"synthetic"}' + b"\n"
        self.dump = b"PGDMP-separate-private-fixture"
        self.objects = {}
        self.pins = {}
        for gate, reader in bundle.READERS.items():
            raw = {
                name: canonical(dict(inventory=dict(backup_id=self.backup)))
                if name == "recovery_packet"
                else canonical([gate, name])
                for name in reader.FIELDS
            }
            self.pins[gate] = {k: digest(v) for k, v in raw.items()}
            self.objects[gate] = {digest(v): v for v in raw.values()}
            # No arbitrary file (even an existing CAS entry) can be copied.
            final.retain(self.state / reader.STORE, b"unrelated")
        self.opts = dict(owner=self.owner, values=self.source, pins=self.pins, key=self.key)
        self.canary = self.enterContext(
            patch.object(bundle.canary, "verified_objects", return_value=self.objects["M16"])
        )
        self.restore = self.enterContext(
            patch.object(
                bundle.recovery,
                "verified_objects",
                return_value=(self.objects["M17"], self.backup, self.manifest, self.dump),
            )
        )

    def seal(self):
        self.pin = bundle.seal(self.root, self.state, **self.opts)
        self.path = self.state / bundle.FILE
        self.raw = self.path.read_bytes()
        self.assertEqual(digest(self.raw), self.pin)

    def reject(self, **overrides):
        with (
            self.assertRaises(Rejected),
            bundle.restored(self.root, **(self.opts | dict(bundle_pin=self.pin) | overrides)),
        ):
            self.fail("unverified originals")
        self.assertFalse(list(self.state.glob(".originals-*")))

    def test_loss_of_originals_private_backup_only_and_repeat(self):
        self.seal()
        for reader in bundle.READERS.values():
            shutil.rmtree(self.state / reader.STORE)
        for raw in (self.dump, self.manifest, self.key, b"unrelated"):
            self.assertNotIn(raw, self.raw)
        with self.assertRaises(Rejected):
            bundle.seal(self.root, self.state, **self.opts)
        for _ in range(2):
            with bundle.restored(self.root, bundle_pin=self.pin, **self.opts) as restored:
                for gate, reader in bundle.READERS.items():
                    archive = restored / reader.STORE
                    actual = {
                        p.name: p.read_bytes() for p in (archive / bundle.transfer.CAS).iterdir()
                    }
                    self.assertEqual(actual, self.objects[gate])
                    self.assertNotIn(digest(self.dump), actual)
                target = restored / bundle.recovery.STORE / "backups" / self.backup
                self.assertEqual((target / "data.dump").read_bytes(), self.dump)
                self.assertEqual((target / "manifest.json").read_bytes(), self.manifest)
            self.assertFalse(restored.exists())
        self.assertEqual(self.path.read_bytes(), self.raw)

    def test_external_pins_attempt_candidate_and_key(self):
        self.seal()
        self.reject(key=b"x" * 32)
        self.reject(key=b"short")
        self.reject(bundle_pin="8" * 64)
        for group in ("run_owner", "freeze", "expected"):
            owner = deepcopy(self.owner)
            field = {
                "run_owner": "run_attempt",
                "freeze": "frozen",
                "expected": "proposal_reference",
            }[group]
            owner[group][field] = 2 if group == "run_owner" else "8" * 64
            self.reject(owner=owner)
        self.reject(owner=self.owner | dict(freeze_pin="0" * 64))
        for gate, row in self.pins.items():
            for field in row:
                pins = deepcopy(self.pins)
                pins[gate][field] = "9" * 64
                self.reject(pins=pins)
                pins[gate][field] = (
                    row["report"] if field != "report" else self.pins["M16"]["traffic_packet"]
                )
                self.reject(pins=pins)
                del pins[gate][field]
                self.reject(pins=pins)
        self.reject(pins={"M16": self.pins["M16"]})

    def test_no_fallback_after_corruption_or_inventory_changes(self):
        self.seal()
        for damaged in (b"", self.raw[:-1], self.raw + b"x", b"X" + self.raw[1:]):
            self.path.write_bytes(damaged)
            self.reject(bundle_pin=digest(damaged))
        self.path.write_bytes(self.raw)
        self.canary.return_value = self.objects["M16"] | {digest(b"extra"): b"extra"}
        self.reject()
        self.canary.return_value = self.objects["M16"]
        self.restore.side_effect = Rejected("native replay")
        self.reject()

    def test_bad_original_does_not_create_private_copy(self):
        pins = self.objects["M16"]
        credential_marker = b"-" * 5 + b"BEGIN PRIVATE KEY" + b"-" * 5
        for extra in (
            {digest(self.dump): self.dump},
            {"bad": b"extra"},
            {digest(b"a"): b"b"},
            {digest(b""): b""},
            {digest(credential_marker): credential_marker},
        ):
            self.canary.return_value = pins | extra
            with self.assertRaises(Rejected):
                bundle.seal(self.root, self.state, **self.opts)
            self.assertFalse((self.state / bundle.FILE).exists())

    def test_bad_frame_lengths_duplicates_truncation_and_open_references(self):
        one, two = self.objects.values()
        good = bundle._encode(one, (two, self.backup, self.manifest, self.dump))
        with self.assertRaises(Rejected):
            bundle._encode(one, (two, "not-an-id", self.manifest, self.dump))
        for bad in (
            b"",
            b"\0" * 4,
            b"\xff" * 4,
            good[:20],
            good[:-1],
            good + b"x",
            good.replace(next(iter(one)).encode(), b"0" * 64),
        ):
            with self.subTest(size=len(bad)), self.assertRaises(Rejected):
                bundle._unpack(self.state, bad)
        with patch.object(bundle, "MAX_TOTAL", 1), self.assertRaises(Rejected):
            bundle._encode(one, (two, self.backup, self.manifest, self.dump))
