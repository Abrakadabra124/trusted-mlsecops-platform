"""Offline M16 archive tests with signed decisions and real traffic replay."""

import copy
import io
import os
import runpy
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest, write_json
from mlsecops.trust_acceptance import materials
from scripts import canary_native_evidence_qualification as traffic
from scripts import canary_rollback_native_qualification as rollback
from scripts import canary_rollout_native as native
from scripts import m18_canary_retention as archive


class OriginalCanary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parents[1]
        fx = traffic.Native("runTest")
        cls.addClassCleanup(fx.doCleanups)
        fx.image_id = "sha256:" + "a" * 64
        features = traffic.expected()
        features["features"][0] = [0.5] * 6
        with patch.object(traffic, "expected", return_value=features):
            fx.setUp()
        rollback.SignedDrill.setUpClass()
        cls.addClassCleanup(rollback.SignedDrill.doClassCleanups)
        cls.state = fx.state
        write_json(fx.state / "storage.json", {"container_id": "fixture"})
        cls.folder = fx.state / archive.STORE
        cls.runner = fx.inputs["runner"]
        cls.source = fx.inputs["source"]
        fx.record["methods"] = fx.inputs["methods"] = digest(canonical(materials(cls.root)))
        write_json(fx.state / native.PACKET, fx.record)
        primary = digest((fx.state / native.PACKET).read_bytes())
        record = dict(
            schema_version=1,
            owner=fx.inputs,
            traffic_sha256=primary,
            started_at=fx.record["finished_at"],
            finished_at="2026-01-01T00:02:00+00:00",
            drill=rollback.SignedDrill.packet,
        )
        write_json(fx.state / native.ROLLBACK_PACKET, record)
        cls.env = dict(
            **cls.runner,
            T19_PRIMARY_SHA256=primary,
            T19_ROLLBACK_SHA256=digest((fx.state / native.ROLLBACK_PACKET).read_bytes()),
            T19_PROPOSAL_SHA256=fx.inputs["proposal_pin"],
            M16_DEMO_SHA256=digest((fx.state / "storage-demo.json").read_bytes()),
        )
        with (
            patch.dict(os.environ, cls.env),
            patch.object(acceptance, "command", return_value=cls.source["source_revision"]),
            patch.object(
                acceptance, "source_fingerprint", return_value=cls.source["source_fingerprint"]
            ),
            patch.object(native, "hosted"),
            patch.object(native, "capture_inputs", return_value=fx.inputs),
            patch.object(native, "validate", return_value={"container_id": "fixture"}),
            patch.object(native, "inspect", return_value={"State": {"Running": False}}),
        ):
            report = acceptance.report("M16", "local-cpu", cls.root, fx.state)
        if report["status"] != "pass":
            raise AssertionError("controlled gate failed")
        cls.report = report
        write_json(fx.state / "evidence/M16.json", report)
        cls.env["M16_REPORT_SHA256"] = digest((fx.state / "evidence/M16.json").read_bytes())
        cls.owner = archive.owner_inputs(cls.root, fx.state, cls.source, cls.env)
        cls.result = archive.capture(cls.root, fx.state, **cls.owner)

    def replay(self, **changes):
        return archive.replay(self.root, self.folder, **(self.owner | changes))

    def test_originals_without_live_services(self):
        with patch.object(native, "inspect", side_effect=AssertionError("live inspection")):
            self.assertEqual(self.replay(), {"M16": self.env["M16_REPORT_SHA256"]})
            self.assertEqual(self.result, self.replay())
            self.assertEqual(archive.capture(self.root, self.state, **self.owner), self.result)
        self.assertFalse(list(self.state.glob("m16-replay-*")))

    def test_replay_from_only_private_objects_in_another_directory(self):
        with TemporaryDirectory() as temporary:
            isolated = Path(temporary) / "originals"
            shutil.copytree(self.folder, isolated)
            self.assertFalse((isolated.parent / "storage.json").exists())
            self.assertEqual(archive.replay(self.root, isolated, **self.owner), self.result)
            self.assertEqual(list(isolated.parent.iterdir()), [isolated])

    def test_post_cleanup_entrypoint_never_exports_private_references(self):
        source = {"source": self.source}
        for after, code in ((source, 0), ({"source": {}}, 1)):
            with (
                self.subTest(code=code),
                patch.object(native, "hosted"),
                patch.object(native, "capture_inputs", side_effect=[source, after]),
                patch.object(archive, "owner_inputs", return_value=self.owner),
                patch.object(archive, "capture", return_value=self.result),
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(archive.main(), code)
                self.assertEqual(
                    out.getvalue(),
                    ""
                    if code
                    else '{"gate":"M16","original_replay":"pass","release_ready":false}\n',
                )
                self.assertEqual(err.getvalue(), "M16 originals unavailable\n" if code else "")

    def test_host_failure_stays_private_and_stops_before_capture(self):
        with (
            patch.object(native, "hosted", side_effect=Rejected("PRIVATE")),
            patch.object(archive, "capture") as collect,
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(archive.main(), 1)
            collect.assert_not_called()
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), "M16 originals unavailable\n")
            err.seek(0)
            err.truncate()
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(archive.__file__, run_name="__main__")
            self.assertEqual(stopped.exception.code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), "M16 originals unavailable\n")

    def test_missing_object_never_borrowed_from_source_or_other_archive(self):
        for name in ("candidate_journal", "method_materials", "traffic_rows", "rollback_packet"):
            with self.subTest(name=name):
                pin = self.report["artifact_hashes"][name]
                raw = final.blob(self.state, pin)
                path = self.folder / "evidence/M18-objects" / pin
                self.assertEqual(path.read_bytes(), raw)
                path.unlink()
                try:
                    with self.assertRaises(Rejected):
                        self.replay()
                    with self.assertRaisesRegex(final.Missing, "^material-missing$"):
                        archive.verified_objects(self.root, self.folder, **self.owner)
                    self.assertFalse(path.exists())
                finally:
                    path.write_bytes(raw)

    def test_verified_objects_reject_replaced_originals(self):
        for name in ("traffic_rows", "method_materials"):
            with self.subTest(name=name):
                pin = self.report["artifact_hashes"][name]
                path = self.folder / "evidence/M18-objects" / pin
                raw = path.read_bytes()
                try:
                    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
                    with self.assertRaisesRegex(final.Invalid, "^digest-mismatch$"):
                        archive.verified_objects(self.root, self.folder, **self.owner)
                finally:
                    path.write_bytes(raw)

    def test_verified_objects_reject_changed_bytes_on_final_read(self):
        target = self.report["artifact_hashes"]["candidate_journal"]
        blob = final.blob
        seen = False

        def read(folder, pin, *args):
            nonlocal seen
            raw = blob(folder, pin, *args)
            if pin == target:
                if seen:
                    return raw + b" "
                seen = True
            return raw

        with (
            patch.object(final, "blob", side_effect=read),
            self.assertRaisesRegex(final.Invalid, "^canary-original$"),
        ):
            archive.verified_objects(self.root, self.folder, **self.owner)

    def test_verified_objects_ignore_unrelated_files(self):
        with TemporaryDirectory() as temporary:
            isolated = Path(temporary) / "originals"
            shutil.copytree(self.folder, isolated)
            extra = archive.storage.put(isolated, b"unreferenced object")
            nested = archive.storage.put(isolated / "other", b"unrelated archive")
            objects = archive.verified_objects(self.root, isolated, **self.owner)
            self.assertNotIn(extra, objects)
            self.assertNotIn(nested, objects)

    def test_verified_objects_match_exact_original_bytes(self):
        expected = {
            self.env["M16_REPORT_SHA256"],
            self.env["M16_DEMO_SHA256"],
            *self.report["artifact_hashes"].values(),
        }
        objects = archive.verified_objects(self.root, self.folder, **self.owner)
        self.assertIsInstance(objects, dict)
        self.assertEqual(objects.keys(), expected)
        for pin, raw in objects.items():
            self.assertIsInstance(raw, bytes)
            self.assertEqual(digest(raw), pin)
            self.assertEqual(raw, final.blob(self.state, pin))

    def test_wrong_campaign_source_and_untrusted_workflow_pins(self):
        for group, key, value in (
            ("run_owner", "run_id", 987),
            ("run_owner", "run_attempt", 2),
            ("freeze", "storage-demo.json", "e" * 64),
            ("freeze", "evidence/release-native.json", "b" * 64),
            ("pins", "traffic_packet", "a" * 64),
            ("pins", "rollback_packet", "b" * 64),
            ("values", "candidate_reference", "f" * 64),
            ("values", "qualified_candidate_model", "e" * 64),
        ):
            with self.subTest(key=key), self.assertRaises(Rejected):
                self.replay(**{group: self.owner[group] | {key: value}})

    def test_repinned_report_cannot_replace_observations(self):
        for field, value in (
            ("metrics", {"requests": 1}),
            ("artifact_hashes", {"unlisted": "a" * 64}),
            ("input_digests", {"stable_selection": "b" * 64}),
        ):
            repinned = copy.deepcopy(self.report)
            repinned[field].update(value)
            pin = archive.storage.put(self.folder, canonical(repinned) + b"\n")
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.replay(pins=self.owner["pins"] | {"report": pin})
        self.assertEqual(self.replay(), self.result)
