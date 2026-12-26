"""Exercise offline role resolution without real storage, keys or infrastructure."""

import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops.contracts import Rejected, digest, write_json
from scripts import ci_primary_draft as draft
from scripts import m18_join_inputs as join
from scripts import m18_primary_archives as archives
from scripts.m18_join_inputs_qualification import document


class PrimaryArchives(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.record = document()
        # The generic join fixture uses the same label for two reports. An actual
        # signed inventory requires each digest to be distinct.
        self.record["canary_pins"]["report"] = digest(b"M16")
        self.record["recovery_pins"]["report"] = digest(b"M17")
        self.plan = self.record["plan_pin"]
        self.join = self.state / "evidence/M18-join.json"
        self.pin = self.save()
        self.pair = self.state / draft.STORE / "10-1"
        self.bundle = self.state / draft.bundle.FILE
        self.bundle.parent.mkdir()
        self.bundle.write_bytes(b"controlled envelope")
        self.roles = {k: self.state / (k + "-only") for k in join.ROLES}
        self.roles["review"] = self.state / "m18-join-inputs/review"
        for k in ("serving", "shared"):
            self.roles[k] = self.pair / k
        for k, path in self.roles.items():
            if k not in ("canary", "recovery"):
                path.mkdir(parents=True)
        self.originals = {k: digest(k.encode()) for k in draft.ci_tip_witness._PINS_BY_VERSION[3]}
        self.originals.update(
            schema_version=3,
            release_ready=False,
            bundle_pin=digest(self.bundle.read_bytes()),
            freeze_pin=self.record["serving_owner"]["freeze_pin"],
            recovery_pins=dict(
                M16=self.record["canary_pins"].copy(), M17=self.record["recovery_pins"].copy()
            ),
        )
        self.security = self.state / draft.security.ARCHIVE_RECEIPT
        self.write_receipt()
        draft.ci_tip_witness.validate_originals(self.originals)
        self.events = []

        @contextmanager
        def witness(root, *, owner, plan_pin):
            self.assertEqual(
                (root, plan_pin, owner), (self.root, self.plan, self.record["serving_owner"])
            )
            self.events.append("witness")
            yield b"x" * 32, self.originals
            self.events.append("witness-readback")

        @contextmanager
        def restored(root, **options):
            self.assertEqual(options["pins"], self.originals["recovery_pins"])
            self.assertEqual(options["key"], b"x" * 32)
            self.assertEqual(options["bundle_pin"], self.originals["bundle_pin"])
            self.assertEqual(options["owner"], self.record["serving_owner"])
            with tempfile.TemporaryDirectory(dir=self.state) as private:
                folder = Path(private)
                for k, reader in (
                    ("canary", draft.combined.canary),
                    ("recovery", draft.combined.recovery),
                ):
                    self.roles[k] = folder / reader.STORE
                    self.roles[k].mkdir()
                self.events.append("decrypted")
                yield folder
            self.events.append("removed")

        self.enterContext(
            patch.dict(
                sys.modules, {"scripts.m18_primary_witness": SimpleNamespace(opened=witness)}
            )
        )
        self.enterContext(patch.object(draft.bundle, "restored", restored))
        self.enterContext(patch.object(draft.combined, "_frozen_values", return_value=({}, {})))
        self.enterContext(patch.object(draft, "_producer_options", side_effect=self.groups))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("process")))

    def write_receipt(self):
        record = {
            k: self.originals[k]
            for k in ("freeze_pin", "isolation_pin", "criteria_sha256", "offline_pin")
        }
        write_json(self.security, record)
        self.originals["security_pin"] = digest(self.security.read_bytes())

    def save(self):
        write_json(self.join, self.record)
        return digest(self.join.read_bytes())

    def groups(self, root, serving, plan_pin, **pins):
        self.assertEqual(pins["stopped"], self.originals["offline_pin"])
        result = {
            "producer_controller_pins": dict(
                isolation=self.originals["isolation_pin"], intake=digest(b"intake")
            )
        }
        for k in ("decision_pin", "security_pin", "inventory_pin", "statistical_pin"):
            self.assertEqual(pins[k], self.originals[k])
            result["producer_" + k] = pins[k]
        for role in (
            "intake",
            "promotion",
            "repeat",
            "inventory",
            "security",
            "adversarial",
            "isolation",
        ):
            result[role + "_archive"] = self.roles[role]
            field = role + ("_pin" if role in join.SINGLE else "_pins")
            result[field] = self.record[field]
        return result

    def open(self):
        return archives.opened(self.root, plan_pin=self.plan, join_pin=self.pin)

    def test_incomplete_binding_and_unsigned_downgrade_refused(self):
        for change in (
            {"schema_version": 2},
            {"offline_pin": digest(b"new")},
            {"freeze_pin": digest(b"wrong")},
        ):
            with patch.dict(self.originals, change), self.assertRaises(Rejected), self.open():
                self.fail("unverified")
        self.assertNotIn("decrypted", self.events)

    def test_missing_pair_never_falls_back_to_join_directory(self):
        self.roles["shared"].rmdir()
        (self.state / "m18-join-inputs/shared").mkdir()
        with self.assertRaises(draft.final.Missing), self.open():
            self.fail("fallback")
        self.assertFalse(self.roles["shared"].exists())

    def test_other_recovery_pin_cannot_be_adopted(self):
        self.record["canary_pins"]["traffic_packet"] = digest(b"other")
        self.pin = self.save()
        with self.assertRaises(Rejected), self.open():
            self.fail("foreign pin")

    def test_replacing_join_or_envelope_during_read_refuses_and_removes_dump(self):
        for path in (self.join, self.bundle, self.security):
            saved = path.read_bytes()
            with self.subTest(path=path.name), self.assertRaises(Rejected), self.open():
                path.write_bytes(b"changed")
            self.assertFalse(self.roles["recovery"].exists())
            path.write_bytes(saved)

    def test_in_memory_change_after_replay_refused(self):
        with self.assertRaisesRegex(Rejected, "primary-mutated"), self.open() as options:
            options["shared_index_pin"] = digest(b"changed index")
        self.assertFalse(self.roles["recovery"].exists())

    def test_order_and_paths_are_fixed_and_temporary_roles_disappear(self):
        with self.open() as kwargs:
            self.assertEqual(kwargs["plan_pin"], self.plan)
            self.assertEqual(kwargs["producer_join_pin"], self.pin)
            self.assertEqual(self.events, ["witness", "decrypted"])
            for role, path in self.roles.items():
                self.assertEqual(kwargs[role + "_archive"], path)
                self.assertTrue(path.is_dir())
        self.assertEqual(self.events, ["witness", "decrypted", "removed", "witness-readback"])
        self.assertFalse(self.roles["recovery"].exists())
        self.assertFalse(self.roles["canary"].exists())
        self.assertEqual(list((self.state / "m18-join-inputs").iterdir()), [self.roles["review"]])
