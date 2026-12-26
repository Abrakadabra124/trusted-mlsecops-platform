"""Closed-boundary tests for joining the live producer to the archived serving measurements."""

import os
import tempfile
import unittest
from functools import partial
from pathlib import Path
from threading import Barrier, Event, current_thread
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest
from scripts import ci_recovery_campaign as joint
from scripts.ci_producer_cluster_qualification import OWNER, SOURCE


def synthetic_backup(archive, objects):
    """Supply separate on-disk bytes for tests that control the native signature reader."""
    from mlsecops import signing
    from mlsecops.contracts import atomic_write, write_json

    raw = b"PGDMP-synthetic-backup"
    envelope = dict(payload=signing.encode64(canonical(dict(archive=dict(sha256=digest(raw))))))
    backup_id = digest(canonical(envelope))
    folder = archive / "backups" / backup_id
    write_json(folder / "manifest.json", envelope)
    atomic_write(folder / "data.dump", raw)
    return objects, backup_id, envelope


class Campaign(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.source = self.state / "ci-serving-native/retained"
        self.source.mkdir(parents=True)
        self.events = []
        self.progress = {}
        self.fault = None
        self.freeze = {
            joint.recovery.KEYS: joint.producer.put(
                self.state, joint.recovery.KEYS, {"mock": "registry"}
            ),
            joint.recovery.PROPOSAL: "1" * 64,
            joint.recovery.DEMO: "2" * 64,
        }
        self.expected = SOURCE | {"proposal_reference": "9" * 64}
        self.owner = dict(
            freeze=self.freeze, freeze_pin="3" * 64, expected=self.expected, run_owner=OWNER
        )
        self.enterContext(
            patch.dict(os.environ, {"T19_PRIMARY_SHA256": "stale", "M17_PRIMARY_SHA256": "stale"})
        )
        self.before = dict(os.environ)
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("not hosted")))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network forbidden")))
        self.enterContext(patch.object(joint.restore, "hosted"))
        self.run_owner = self.enterContext(
            patch.object(joint.producer, "run_owner", return_value=OWNER)
        )
        self.enterContext(patch.object(joint.bridge, "_fresh", return_value=(SOURCE, 123)))
        self.enterContext(
            patch.object(joint.rollout, "traffic", side_effect=lambda *a: self.step("traffic"))
        )
        self.enterContext(
            patch.object(
                joint.rollout, "controlled_rollback", side_effect=lambda *a: self.step("rollback")
            )
        )
        self.enterContext(
            patch.object(joint.restore, "capture", side_effect=lambda *a: self.step("restore"))
        )
        self.native_stop = joint.restore.stop
        self.enterContext(
            patch.object(joint.restore, "stop", side_effect=lambda state: self.step("stop"))
        )
        self.enterContext(patch.object(joint.acceptance, "report", side_effect=self.report))
        for gate, reader in joint.READERS.items():
            self.enterContext(
                patch.object(reader, "capture", side_effect=partial(self.retain, gate))
            )
            self.enterContext(patch.object(reader, "replay", side_effect=self.replay))

    def step(self, key):
        self.events.append(key)
        if self.fault == key:
            raise Rejected("PRIVATE")
        if key == "traffic":
            self.assertEqual(os.environ["T19_PROPOSAL_SHA256"], self.freeze[joint.canary.PROPOSAL])
            self.assertNotIn("T19_PRIMARY_SHA256", os.environ)
            self.assertNotIn("M17_PRIMARY_SHA256", os.environ)
        if key == "rollback":
            self.assertEqual(
                os.environ["T19_PRIMARY_SHA256"],
                digest(bounded_read(self.state / joint.rollout.PACKET)),
            )
        if key == "restore":
            self.assertEqual(os.environ["M17_KEYS_SHA256"], digest(canonical({"mock": "registry"})))
            self.assertEqual(os.environ["M17_DEMO_SHA256"], self.freeze[joint.recovery.DEMO])
        return {"packet": key}

    def report(self, gate, profile, root, state):
        self.assertIn("stop", self.events)
        self.assertEqual((profile, root, state), ("local-cpu", self.root, self.state))
        self.events.append(gate)
        for env, name in (
            ("T19_ROLLBACK_SHA256", joint.rollout.ROLLBACK_PACKET),
            ("M17_PRIMARY_SHA256", joint.restore.PACKET),
        ):
            self.assertEqual(os.environ[env], digest(bounded_read(state / name)))
        count = {"M16": 8, "M17": 10}[gate]
        return dict(
            gate=gate,
            status="inconclusive" if self.fault == gate else "pass",
            release_ready=False,
            exit_code=0,
            cases=[{}] * count,
            metrics={"checks": count},
        )

    def retain(self, gate, root, state, *, pins, values, freeze, run_owner):
        self.assertEqual(self.progress["stage"], gate)
        if gate == "M16":
            self.assertFalse((state / joint.recovery.REPORT).exists())
        self.assertEqual((values, freeze, run_owner), (SOURCE, self.freeze, OWNER))
        reader = joint.READERS[gate]
        self.assertEqual(set(pins), set(reader.FIELDS))
        raw = bounded_read(state / reader.REPORT)
        self.assertEqual(final.retain(state / reader.STORE, raw), pins["report"])
        return {gate: pins["report"]}

    def replay(self, root, archive, *, pins, values, freeze, run_owner):
        gate = "M16" if archive.name == joint.canary.STORE else "M17"
        self.assertEqual(archive, self.state / joint.READERS[gate].STORE)
        self.assertEqual((values, freeze, run_owner), (SOURCE, self.freeze, OWNER))
        self.step("replay-" + gate)
        return {gate: pins["report"]}

    def capture(self):
        try:
            return joint.capture(self.root, self.state, self.owner, self.progress)
        finally:
            self.assertEqual(dict(os.environ), self.before)

    def join(self, pins, *, source=None, owner=None):
        reports = {g: digest(g.encode()) for g in joint.combined.campaign.GATES}
        privacy = final.retain(self.source, b"privacy")
        monitor = final.retain(self.source, b"monitor")
        arguments = dict(
            **(owner or self.owner), report_pins=reports, admission_pins={"M13": privacy}
        )
        receipt = dict(
            **self.expected, source_files=self.freeze, reports=reports, release_ready=False
        )
        trio = dict(
            scope=joint.combined.primary.SCOPE,
            source_revision=SOURCE["source_revision"],
            proposal_reference=self.expected["proposal_reference"],
            release_ready=False,
            reports={g: reports[g] for g in joint.combined.primary.GATES},
            retained={"M13": privacy, "M15": monitor},
        )
        with (
            patch.object(joint.combined, "_frozen_values", return_value=(SOURCE, {})) as fresh,
            patch.object(final, "clean"),
        ):
            result = joint.join(
                self.root,
                self.state,
                self.owner,
                pins,
                source or self.source,
                "4" * 64,
                arguments,
                dict(receipt=receipt, replay=trio),
            )
            fresh.assert_called_once_with(self.root, self.source, arguments)
            return result

    def test_hosted_job_runs_locked_original_and_both_cleanup_steps_without_secrets(self):
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/serving-consumer.yml"
        source = workflow.read_text(encoding="utf-8")
        self.assertEqual(source.count("-m scripts.ci_serving_native with-recovery"), 1)
        order = [
            "id: evaluated",
            "id: stop_producer_cluster",
            "id: consumer_native",
            "-m scripts.ci_serving_native with-recovery",
            "id: stop_sql",
            "stop(state)",
            "offline_pin(state)",
            "id: consumer_cleanup",
            "-m scripts.ci_serving_native cleanup",
        ]
        positions = [source.index(s) for s in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("steps.stop_producer_cluster.outcome == 'success'", source)
        self.assertIn("if: always() && steps.sql.outcome != 'skipped'", source)
        self.assertIn("if: always() && steps.consumer_native.outcome != 'skipped'", source)
        self.assertIn("scripts.ci_recovery_campaign_qualification", source)
        for item in ("secrets.", "upload-artifact", "continue-on-error", "self-hosted"):
            self.assertNotIn(item, source)

    def test_same_frozen_owner_eight_original_reports_and_no_release(self):
        pins = self.capture()
        self.assertEqual(self.join(pins), dict(M16=8, M17=10, original_reports=8))
        self.assertEqual(
            self.events,
            ["traffic", "rollback", "restore", "stop", "M16", "M17", "replay-M16", "replay-M17"],
        )
        receipt = decode(bounded_read(self.state / joint.RECEIPT))
        self.assertEqual(receipt["status"], "inconclusive")
        self.assertFalse(receipt["release_ready"])
        self.assertEqual(
            set(receipt["reports"]), {"M02", "M03", "M07", "M13", "M14", "M15", "M16", "M17"}
        )
        self.assertEqual(receipt["canary_pins"], pins["M16"])
        self.assertEqual(receipt["recovery_pins"], pins["M17"])

    def test_archive_failure_drains_read_only_recovery_before_unpinning(self):
        together = Barrier(2, timeout=5)
        workers = []
        failure = Rejected("canary-archive")

        def report(gate, *args, **kwargs):
            result = self.report(gate, *args, **kwargs)
            if gate == "M17":
                self.assertEqual(self.progress["stage"], "M16")
                self.assertTrue((self.state / joint.canary.REPORT).is_file())
                workers.append(current_thread())
                together.wait()
                raise Rejected("recovery-read")
            return result

        def archive(*args, **kwargs):
            together.wait()
            raise failure

        with (
            patch.object(joint.acceptance, "report", side_effect=report),
            patch.object(joint.canary, "capture", side_effect=archive),
            self.assertRaises(Rejected) as caught,
        ):
            self.capture()
        self.assertIs(caught.exception, failure)
        self.assertEqual(len(workers), 1)
        self.assertFalse(workers[0].is_alive())
        self.assertEqual(self.progress["stage"], "M16")
        self.assertFalse((self.state / joint.recovery.REPORT).exists())
        joint.recovery.capture.assert_not_called()

    def test_recovery_failure_waits_for_canary_archive_and_never_writes_m17(self):
        together = Barrier(2, timeout=5)
        ready = Event()

        def report(gate, *args, **kwargs):
            result = self.report(gate, *args, **kwargs)
            if gate == "M17":
                together.wait()
                ready.set()
                raise Rejected("recovery-read")
            return result

        def archive(*args, **kwargs):
            together.wait()
            self.assertTrue(ready.wait(timeout=5))
            self.assertEqual(self.progress["stage"], "M16")
            return self.retain("M16", *args, **kwargs)

        with (
            patch.object(joint.acceptance, "report", side_effect=report),
            patch.object(joint.canary, "capture", side_effect=archive),
            self.assertRaisesRegex(Rejected, "recovery-read"),
        ):
            self.capture()
        self.assertEqual(self.progress["stage"], "M17")
        self.assertFalse((self.state / joint.recovery.REPORT).exists())
        joint.recovery.capture.assert_not_called()

    def test_abort_at_capture_or_stop_blocks_the_live_reports(self):
        for step in ("traffic", "rollback", "restore", "stop"):
            self.events.clear()
            self.fault = step
            with self.assertRaises(Rejected):
                self.capture()
            self.assertEqual(self.events[-1], "stop")
            self.assertNotIn("M16", self.events)
            self.assertEqual(self.progress["stage"], "restore_cleanup" if step == "stop" else step)

    def test_reserve_can_fail_after_both_stores_stop_before_any_live_report(self):
        values = dict(proposal_issued_at=1000, captured_at=1010, proposal_expires_at=2800)
        clocks = iter((2200, 2201))

        def fresh(root, state, owner):
            self.assertEqual((root, state, owner), (self.root, self.state, self.owner))
            current = joint.bridge.transfer.window(values, next(clocks))
            return values, current

        with patch.object(joint.bridge, "_fresh", side_effect=fresh) as check:
            with self.assertRaises(Rejected):
                self.capture()
        self.assertEqual(check.call_count, 2)
        self.assertEqual(self.events, ["traffic", "rollback", "restore", "stop"])
        self.assertEqual(self.progress["stage"], "restore")
        joint.acceptance.report.assert_not_called()
        self.assertFalse((self.state / joint.RECEIPT).exists())

    def test_primary_error_and_stage_survive_simultaneous_cleanup_failure(self):
        for stage, module, operation, primary in (
            ("traffic", joint.rollout, "traffic", Rejected("PRIVATE-traffic")),
            ("rollback", joint.rollout, "controlled_rollback", KeyboardInterrupt("PRIVATE")),
            ("restore", joint.restore, "capture", Rejected("PRIVATE-restore")),
        ):
            with self.subTest(stage=stage):
                with (
                    patch.object(module, operation, side_effect=primary),
                    patch.object(joint.restore, "stop", side_effect=OSError("PRIVATE")) as stop,
                    self.assertRaises(type(primary)) as caught,
                ):
                    self.capture()
                self.assertIs(caught.exception, primary)
                self.assertEqual(primary.__notes__, ["restore_cleanup_unverified"])
                self.assertEqual(self.progress["stage"], stage)
                stop.assert_called_once_with(self.state)
                joint.acceptance.report.assert_not_called()

    def test_both_stores_must_confirm_stop_before_handoff_on_port_15440(self):
        target = self.state / joint.restore.TARGET
        markers = {
            target: dict(container_id="a" * 64, port=15440),
            self.state: dict(container_id="b" * 64, port=15439),
        }
        for directory, marker in markers.items():
            joint.producer.put(directory, "storage.json", marker)

        def stop(state):
            self.native_stop(state)
            self.step("stop")

        def inspect(kind, handle):
            self.assertEqual(kind, "container")
            return {"State": {"Running": handle not in requested or handle == stuck}}

        def docker(args):
            self.assertEqual(args[:-1], ["stop", "--time", "20"])
            requested.append(args[-1])

        storage = joint.restore.storage_bootstrap
        handles = [marker["container_id"] for marker in markers.values()]
        for stuck in (*handles, None):
            requested = []
            self.events.clear()
            joint.acceptance.report.reset_mock()
            with (
                self.subTest(stuck=stuck),
                patch.object(joint.restore, "stop", side_effect=stop),
                patch.object(storage, "validate", side_effect=markers.__getitem__),
                patch.object(storage, "inspect", side_effect=inspect),
                patch.object(storage, "docker", side_effect=docker),
            ):
                if stuck is None:
                    self.capture()
                    self.assertEqual(self.events[-3:], ["stop", "M16", "M17"])
                else:
                    with self.assertRaisesRegex(Rejected, "m17_recovery_binding"):
                        self.capture()
                    self.assertEqual(self.progress["stage"], "restore_cleanup")
                    joint.acceptance.report.assert_not_called()
                self.assertEqual(requested, handles)

    def test_foreign_attempt_and_inconclusive_gate_never_yield_a_receipt(self):
        self.run_owner.return_value = OWNER | {"run_attempt": 3}
        with self.assertRaises(Rejected):
            self.capture()
        self.assertEqual(self.events, [])
        self.run_owner.return_value = OWNER
        self.fault = "M16"
        with self.assertRaises(Rejected):
            self.capture()
        self.assertNotIn("M17", self.events)
        self.assertFalse((self.state / joint.RECEIPT).exists())

        self.fault = "M17"
        with self.assertRaisesRegex(Rejected, "recovery-gate"):
            self.capture()
        self.assertEqual(self.progress["stage"], "M17")
        self.assertFalse((self.state / joint.recovery.REPORT).exists())
        joint.recovery.capture.assert_not_called()

    def test_reject_mixed_or_partial_archives_and_failed_post_cleanup_replay(self):
        pins = self.capture()
        for options in (
            dict(owner=self.owner | {"freeze_pin": "5" * 64}),
            dict(source=self.state / joint.canary.STORE),
            {},
        ):
            self.fault = "replay-M17"
            with self.assertRaises(Rejected):
                self.join(pins, **options)
        self.assertEqual(self.events.count("replay-M16"), 1)
        self.assertFalse((self.state / joint.RECEIPT).exists())


class ArchiveVerification(unittest.TestCase):
    """Original producer evidence, two private stores and the pre-measurement plan."""

    @classmethod
    def setUpClass(cls):
        from scripts import m18_delivery_plan

        inventory = m18_delivery_plan.criteria(Path(__file__).resolve().parents[1])
        cls.entries = {g: inventory[g] for g in joint.READERS}

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        for target in ("subprocess.Popen", "socket.socket"):
            self.enterContext(patch(target, side_effect=AssertionError("offline only")))
        for module, name in (
            (joint.bridge, "_fresh"),
            (joint.producer.storage, "get"),
            (joint.producer.storage, "connect"),
            (joint.acceptance, "report"),
        ):
            self.enterContext(patch.object(module, name, side_effect=AssertionError(name)))
        self.run = self.enterContext(patch.object(joint.producer, "run_owner", return_value=OWNER))
        transfer = joint.bridge.transfer
        expected = {k: digest(k.encode()) for k in transfer.IDENTITY} | SOURCE
        freeze = {k: digest(k.encode()) for k in transfer.delivery.FILES}
        self.owner = dict(run_owner=OWNER, expected=expected, freeze=freeze, freeze_pin="1" * 64)
        self.values = dict(
            **expected,
            qualified_candidate_model=expected["model_sha256"],
            qualified_candidate_subject=expected["subject_sha256"],
            dataset_reference="2" * 64,
        )
        self.plan = dict(
            schema_version=1,
            source_revision=SOURCE["source_revision"],
            source_fingerprint=SOURCE["source_fingerprint"],
            rejections={"M02": {}, "M03": {}},
            cases={},
            artifacts={},
        )
        self.pins, self.replays, self.checks = {}, {}, {}
        for gate, reader in joint.READERS.items():
            names, artifacts = self.entries[gate]
            self.plan["cases"][gate] = reader.EXPECTED
            self.plan["artifacts"][gate] = digest(canonical(sorted(artifacts)))
            refs = {k: digest(k.encode()) for k in artifacts}
            refs["proposal_packet"] = freeze[reader.PROPOSAL]
            if gate == "M17":
                refs["demo"] = freeze[reader.DEMO]
            cases = [dict(id=name, status="pass", expected=True, actual=True) for name in names]
            report = dict(
                gate=gate,
                schema_version=1,
                status="pass",
                exit_code=0,
                release_ready=False,
                source_dirty=False,
                source_revision=SOURCE["source_revision"],
                input_digests={
                    k: self.values[k] for k in ("source_fingerprint", *final.BINDINGS[gate].split())
                },
                artifact_hashes=refs,
                cases=cases,
                metrics=dict(checks=len(cases)),
            )
            self.pins[gate] = {k: refs[k] for k in reader.FIELDS if k != "report"}
            # Run the archive readers and their readbacks. Only native evidence is synthetic.
            self.checks[gate] = self.enterContext(patch.object(reader, "_verify"))
            self.replays[gate] = self.enterContext(
                patch.object(reader, "replay", wraps=reader.replay)
            )
            self.publish(gate, report)

    def publish(self, gate, report):
        reader = joint.READERS[gate]
        pin = joint.producer.put(self.state, reader.REPORT, report)
        raw = bounded_read(self.state / reader.REPORT)
        self.assertEqual(final.retain(self.state / reader.STORE, raw), pin)
        self.pins[gate]["report"] = pin
        objects = {pin: raw}
        self.checks[gate].return_value = (
            objects if gate == "M16" else synthetic_backup(self.state / reader.STORE, objects)
        )

    def verify(self, **changes):
        args = dict(owner=self.owner, pins=self.pins, values=self.values, plan=self.plan)
        return joint.verify_archives(self.root, self.state, **(args | changes))

    def test_refuse_foreign_attempt_candidate_and_plan_before_replay(self):
        for field in ("run_id", "run_attempt", "producer_job"):
            self.run.return_value = OWNER | {field: 99}
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.verify()
        self.run.return_value = OWNER
        for field in ("source_revision", "source_fingerprint"):
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.verify(plan=self.plan | {field: "0" * len(SOURCE[field])})
        with self.assertRaises(Rejected):
            self.verify(values=self.values | {"candidate_reference": "0" * 64})
        for replay in self.replays.values():
            replay.assert_not_called()

    def test_refuse_missing_extra_invalid_and_reused_pins_before_replay(self):
        a, b = self.pins.values()
        for pins in (
            {"M16": a},
            self.pins | {"M15": a},
            dict(M16=b, M17=a),
            self.pins | {"M16": dict(report=a["report"])},
            self.pins | {"M17": b | {"extra": "a" * 64}},
            self.pins | {"M17": b | {"recovery_packet": "X" * 64}},
            self.pins | {"M17": b | {"report": a["report"]}},
            self.pins | {"M16": a | {"traffic_packet": b["recovery_packet"]}},
        ):
            with self.subTest(fields=list(pins)), self.assertRaises(Rejected):
                self.verify(pins=pins)
        for replay in self.replays.values():
            replay.assert_not_called()

    def test_refuse_identical_nested_or_external_stores_before_replay(self):
        for store in (joint.canary.STORE, joint.canary.STORE + "/nested", "../outside"):
            with patch.object(joint.recovery, "STORE", store), self.assertRaises(Rejected):
                self.verify()
        with patch.object(joint.canary, "STORE", joint.recovery.STORE + "/nested"):
            with self.assertRaises(Rejected):
                self.verify()
        for replay in self.replays.values():
            replay.assert_not_called()

    def test_no_fallback_to_other_archive_or_shared_objects_for_equal_json(self):
        for gate, reader in joint.READERS.items():
            live = self.state / reader.REPORT
            raw = bounded_read(live)
            pin = self.pins[gate]["report"]
            for base in (
                self.state,
                self.state / joint.canary.STORE,
                self.state / joint.recovery.STORE,
            ):
                final.retain(base, raw)
            archived = self.state / reader.STORE / "evidence/M18-objects" / pin
            for path in (live, archived):
                with self.subTest(gate=gate, path=path):
                    path.write_bytes(raw.rstrip())
                    with self.assertRaises(Rejected):
                        self.verify()
                    path.unlink()
                    with self.assertRaises(Rejected):
                        self.verify()
                    path.write_bytes(raw)

    def test_refuse_different_readback_even_with_successful_reader(self):
        raw = bounded_read(self.state / joint.canary.REPORT)
        with (
            patch.object(joint.canary, "replay", return_value={"M16": self.pins["M16"]["report"]}),
            patch.object(final, "blob", return_value=raw.rstrip()),
            self.assertRaisesRegex(Rejected, "recovery-original"),
        ):
            self.verify()

    def test_reader_cannot_redirect_the_original_report_pin(self):
        original = self.pins["M16"]["report"]

        def redirect(*args, pins, **kwargs):
            pins["report"] = self.pins["M17"]["report"]
            return {"M16": pins["report"]}

        with patch.object(joint.canary, "replay", side_effect=redirect):
            with self.assertRaisesRegex(Rejected, "recovery-replay"):
                self.verify()
        self.assertEqual(self.pins["M16"]["report"], original)

    def test_refuse_mixed_recovery_demo(self):
        freeze = self.owner["freeze"] | {joint.recovery.DEMO: "0" * 64}
        with self.assertRaisesRegex(Rejected, "recovery-packets"):
            self.verify(owner=self.owner | {"freeze": freeze})

    def test_refuse_mixed_replay_results_or_reader_failure(self):
        for gate, replay in self.replays.items():
            other = "M17" if gate == "M16" else "M16"
            for result in (
                {gate: self.pins[other]["report"]},
                {other: self.pins[gate]["report"]},
                {g: p["report"] for g, p in self.pins.items()},
            ):
                with patch.object(joint.READERS[gate], "replay", return_value=result):
                    with self.assertRaises(Rejected):
                        self.verify()
            replay.side_effect = Rejected("reader")
            with self.assertRaisesRegex(Rejected, "reader"):
                self.verify()
            replay.side_effect = None

    def test_repinned_packet_mix_and_invalid_criteria_are_rejected(self):
        for gate, reader in joint.READERS.items():
            original = decode(bounded_read(self.state / reader.REPORT))
            for section, key, value in (
                ("artifact_hashes", reader.FIELDS[1], "0" * 64),
                ("artifact_hashes", "proposal_packet", "0" * 64),
                ("input_digests", "candidate_reference", "0" * 64),
                ("metrics", "checks", 0),
                ("metrics", "skipped", 1),
            ):
                with self.subTest(gate=gate, key=key):
                    self.publish(gate, original | {section: original[section] | {key: value}})
                    with self.assertRaises(Rejected):
                        self.verify()
            self.publish(gate, original)
            for field in ("cases", "artifacts"):
                changed = self.plan[field] | {gate: "0" * 64}
                with self.assertRaisesRegex(Rejected, gate + " criteria-" + field):
                    self.verify(plan=self.plan | {field: changed})

    def test_replay_each_original_with_its_own_authority_and_return_only_counts(self):
        self.assertEqual(self.verify(), {"M16": 8, "M17": 10})
        for gate, replay in self.replays.items():
            self.checks[gate].assert_called_once()
            replay.assert_called_once_with(
                self.root,
                self.state / joint.READERS[gate].STORE,
                pins=self.pins[gate],
                values=self.values,
                freeze=self.owner["freeze"],
                run_owner=OWNER,
            )
        self.assertFalse((self.state / joint.RECEIPT).exists())
