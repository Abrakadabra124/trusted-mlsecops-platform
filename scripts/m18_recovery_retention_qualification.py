"""Original recovery replay with real signed materials and simulated runner resources."""

import io
import os
import runpy
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from unittest.mock import patch

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, write_json
from scripts import m17_recovery_native as native
from scripts import m17_recovery_native_qualification as fixtures
from scripts import m18_recovery_retention as retained


class Retention(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RecoveryNative.setUpClass()
        cls.addClassCleanup(fixtures.RecoveryNative.doClassCleanups)

    def setUp(self):
        f = self.f = fixtures.RecoveryNative()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.root, self.state = f.root, f.state
        self.archive = f.state / retained.STORE
        self.packet = f.captured()
        f.cli("stop")
        at = datetime.fromisoformat(f.statement["completed_at"])
        following = at.replace(hour=2, minute=0, second=0, microsecond=0)
        if following <= at:
            following += timedelta(days=1)
        self.packet["schedule"].update(
            unit="mlsecops-daily-backup-" + f.campaign + ".timer",
            calendar="*-*-* 02:00:00 UTC",
            last_trigger_utc=at.isoformat(),
            service_started_at=at.isoformat(),
            service_exited_at=at.isoformat(),
            next_elapse_utc=following.isoformat(),
        )
        f.retain(self.packet)
        with patch.object(acceptance, "command", return_value=f.revision):
            report = acceptance.report("M17", "local-cpu", f.root, f.state)
        self.assertEqual(report["status"], "pass", report["residual_risks"])
        write_json(f.state / retained.REPORT, report)
        self.report = report
        self.refs = report["artifact_hashes"]
        validation = canonical([{"features": row} for row in f.features])
        self.owner = dict(
            values=dict(
                **{
                    k: report["input_digests"][k]
                    for k in ("source_fingerprint", *final.BINDINGS["M17"].split())
                },
                policy=report["policy_digest"],
                validation=final.retain(f.state, validation),
            ),
            freeze={
                k: digest(bounded_read(f.state / k))
                for k in (retained.DEMO, retained.KEYS, retained.PROPOSAL)
            },
            pins=dict(
                report=digest(bounded_read(f.state / retained.REPORT)),
                recovery_packet=os.environ["M17_PRIMARY_SHA256"],
            ),
            run_owner=dict(run_id=403, run_attempt=2),
        )

    def capture(self):
        return retained.capture(self.root, self.state, **self.owner)

    def test_signed_freeze_and_original_producer_pins_are_required(self):
        values = self.owner["values"]
        path = self.state / retained.frozen.RECEIPT
        write_json(
            path,
            dict(
                source_revision=values["source_revision"],
                source_fingerprint=values["source_fingerprint"],
                freeze=self.owner["freeze"],
            ),
        )
        env = dict(
            os.environ,
            M18_FREEZE_SHA256=digest(bounded_read(path)),
            M17_REPORT_SHA256=self.owner["pins"]["report"],
        )
        with (
            patch.object(final, "clean") as clean,
            patch.object(final, "frozen", return_value=(values, self.f.public, {})) as read,
        ):
            self.assertEqual(retained.owner_inputs(self.root, self.state, env), self.owner)
            write_json(path, {})
            with self.assertRaises(Rejected):
                retained.owner_inputs(self.root, self.state, env)
            read.assert_called_once()
            clean.assert_called_once()

    def test_archive_alone_preserves_the_dump_and_every_report_reference(self):
        expected = {"M17": self.owner["pins"]["report"]}
        self.assertEqual(self.capture(), expected)
        copy = self.root / "copy"
        shutil.copytree(self.archive, copy)
        self.state.rename(self.root / "unavailable")
        self.f.vault.rename(self.root / "old-vault")
        self.f.inspect.reset_mock()
        self.assertEqual(retained.replay(self.root, copy, **self.owner), expected)
        self.f.inspect.assert_not_called()
        for pin in self.refs.values():
            self.assertEqual(digest(final.blob(copy, pin)), pin)
        for item in (
            copy / "backups" / self.f.pin / "manifest.json",
            copy / "backups" / self.f.pin / "data.dump",
            copy / "evidence/M18-objects" / self.refs["revoked_approver"],
            copy / "evidence/M18-objects" / self.refs["golden_features"],
        ):
            raw = item.read_bytes()
            for bad in (None, b"changed"):
                if bad is None:
                    item.unlink()
                else:
                    item.write_bytes(bad)
                with self.assertRaises((Rejected, FileNotFoundError)):
                    retained.replay(self.root, copy, **self.owner)
            item.write_bytes(raw)

    def test_replay_rejects_manifest_without_the_original_newline(self):
        self.capture()
        path = self.archive / "backups" / self.f.pin / "manifest.json"
        path.write_bytes(canonical(self.packet["recovery"]["manifest"]))
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            retained.replay(self.root, self.archive, **self.owner)

    def test_verified_objects_rejects_dump_replaced_after_verification(self):
        self.capture()
        verify = retained._verify

        def replace_dump(*args, **kwargs):
            result = verify(*args, **kwargs)
            path = self.archive / "backups" / self.f.pin / "data.dump"
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            return result

        with (
            patch.object(retained, "_verify", side_effect=replace_dump),
            self.assertRaisesRegex(Rejected, "digest-mismatch"),
        ):
            retained.verified_objects(self.root, self.archive, **self.owner)

    def test_verified_objects_returns_exact_originals_and_ignores_foreign_object(self):
        self.capture()
        expected = {
            *self.refs.values(),
            self.owner["pins"]["report"],
            self.owner["values"]["validation"],
            self.owner["freeze"][retained.KEYS],
            digest(bounded_read(self.f.vault / "owner.json")),
        }
        foreign = final.retain(self.archive, b"unrelated packet")
        with patch.object(final, "pinned", wraps=final.pinned) as read:
            objects, backup_id, manifest_raw, dump_raw = retained.verified_objects(
                self.root, self.archive, **self.owner
            )
        self.assertNotIn(foreign, [call.args[1] for call in read.call_args_list])
        self.assertEqual(objects, {pin: final.blob(self.state, pin) for pin in expected})
        self.assertEqual(backup_id, self.f.pin)
        self.assertEqual(manifest_raw, bounded_read(self.f.archive / "manifest.json"))
        self.assertEqual(dump_raw, self.f.shared.archive_bytes)
        backup = self.archive / "backups" / backup_id
        read.assert_any_call(backup / "manifest.json", digest(manifest_raw), final.LIMIT)
        read.assert_any_call(
            backup / "data.dump", digest(dump_raw), retained.storage_backup.MAX_ARCHIVE
        )
        for store in (self.archive, self.state):
            self.assertFalse((store / "evidence/M18-objects" / digest(dump_raw)).exists())

    def test_foreign_attempt_changed_frozen_input_and_edited_numbers_never_commit(self):
        owner = self.owner
        for changes in (
            dict(run_owner=dict(run_id=403, run_attempt=3)),
            dict(values=dict(owner["values"], validation="1" * 64)),
            dict(pins=dict(owner["pins"], recovery_packet="2" * 64)),
        ):
            with self.assertRaises(Rejected):
                retained.capture(self.root, self.state, **(owner | changes))
        self.report["metrics"]["golden_rows"] = 999
        write_json(self.state / retained.REPORT, self.report)
        forged = digest(bounded_read(self.state / retained.REPORT))
        owner["pins"]["report"] = forged
        with self.assertRaises(Rejected):
            self.capture()
        self.assertFalse((self.archive / "evidence/M18-objects" / forged).exists())

    def test_valid_archive_cannot_supply_a_missing_original_from_live_directories(self):
        self.capture()
        self.capture()
        self.assertFalse(
            (self.state / "evidence/M18-objects" / digest(self.f.shared.archive_bytes)).exists()
        )
        (self.archive / "evidence/M18-objects" / self.refs["daily_inventory"]).unlink()
        with self.assertRaises(Rejected):
            retained.replay(self.root, self.archive, **self.owner)

    def test_public_output_and_early_refusal(self):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(retained, "__file__", str(self.root / "scripts/test.py")),
            patch.object(retained, "owner_inputs", return_value=self.owner),
            patch.object(final, "clean") as clean,
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            self.assertEqual(retained.main(), 0)
            clean.assert_called()
            self.assertEqual(
                decode(out.getvalue().encode()),
                dict(gate="M17", original_replay="pass", release_ready=False),
            )
            with patch.object(native, "hosted", side_effect=Rejected("sensitive")):
                self.assertEqual(retained.main(), 1)
            self.assertEqual(err.getvalue(), "M17 originals unavailable\n")

    def test_script_fails_closed_before_any_read_outside_the_owned_runner(self):
        err = io.StringIO()
        with (
            patch.object(native, "hosted", side_effect=Rejected("private detail")),
            redirect_stderr(err),
            self.assertRaises(SystemExit) as code,
        ):
            runpy.run_path(retained.__file__, run_name="__main__")
        self.assertEqual(code.exception.code, 1)
        self.assertEqual(err.getvalue(), "M17 originals unavailable\n")
