"""Original repeat and denial packets. No infrastructure, new permits or approvals."""

import copy
import os
import shutil
import subprocess
import unittest
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, now, write_json
from scripts import m18_combined_retention_qualification as joint
from scripts import m18_decision_retention as original
from scripts import m18_isolation_retention as lab
from scripts import m18_isolation_retention_qualification as fixtures
from scripts import m18_owner_restore as restore
from scripts import m18_promotion_replay as promotion
from scripts import m18_restore_files as files
from scripts import reproducibility_offline_qualification as repeats


class OriginalRepeat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(repeats.OfflineRepeat.doClassCleanups)
        # After patch.dict(os.environ) on Windows the native environment may have
        # lost empty Git configuration values still present in Python. Forward the
        # full mapping to both real git calls without overriding any config.
        with patch.object(subprocess, "run", partial(subprocess.run, env=os.environ.copy())):
            repeats.OfflineRepeat.setUpClass()

    def _repeat_restore(self, source, scratch):
        fx = repeats.OfflineRepeat
        saved = original.capture(fx.state, "M06", fx.pin, fx.values, {}, {})
        archive = shutil.copytree(saved, Path(source) / "repeat")
        writer = restore.Writer(Path(scratch))
        draft = dict(reports={"M06": fx.pin})
        approved = dict(
            cases={"M06": digest(canonical(original.repeat.CASE_IDS))},
            artifacts={"M06": digest(canonical(sorted(original.REPEAT_FILES)))},
        )

        def stage():
            latest = final.timestamp(now())
            return restore._stage_role(
                writer, archive, ("M06",), draft, approved, fx.values, {}, latest
            )

        return archive, writer, stage

    def test_missing_repeat_holdout_cannot_be_borrowed_from_scratch(self):
        fx = repeats.OfflineRepeat
        ref = fx.values["split_materials"]["holdout.json"]["sha256"]
        self.assertNotIn(ref, fx.report["artifact_hashes"].values())
        with TemporaryDirectory() as source, TemporaryDirectory() as scratch:
            archive, writer, stage = self._repeat_restore(source, scratch)
            name = restore.transfer.CAS + ref
            raw = final.blob(archive, ref)
            writer.put(name, raw)
            (archive / name).unlink()
            self.assertEqual(final.blob(writer.state, ref), raw)
            with self.assertRaisesRegex(final.Missing, "material-missing"):
                stage()

    def test_installed_six_runs_and_original_candidate_replay_without_archive(self):
        fx = repeats.OfflineRepeat
        dest = Path(self.enterContext(TemporaryDirectory()))
        with TemporaryDirectory() as source, TemporaryDirectory() as scratch:
            _, writer, stage = self._repeat_restore(source, scratch)
            self.assertEqual(stage(), {"M06": fx.report})
            files.install(writer.state, dest, writer.manifest)
        report = final.published_report(dest, "M06", fx.pin)
        self.assertEqual(report, fx.report)
        final.primary("M06", report, partial(final.blob, dest), fx.values)

    def test_six_native_records_and_signed_candidate_without_source_tree(self):
        fx = repeats.OfflineRepeat
        archive = original.capture(fx.state, "M06", fx.pin, fx.values, {}, {})
        self.assertEqual(archive, fx.state.resolve() / "m18-M06-originals")
        # No model, manifest, vectors or metadata can be supplied by the live source.
        with TemporaryDirectory() as tmp:
            saved = shutil.copytree(archive, Path(tmp) / "repeat")
            self.assertEqual(original.replay(saved, "M06", fx.pin, fx.values, {}, {}), fx.pin)
            for ref in (
                fx.values["policy"],
                fx.report["artifact_hashes"]["vector:repeat-1"],
                fx.values["evaluation_artifacts"]["metadata"],
                fx.pin,
            ):
                path = saved / "evidence/M18-objects" / ref
                data = bounded_read(path)
                path.unlink()
                with self.assertRaises(Rejected):
                    original.replay(saved, "M06", fx.pin, fx.values, {}, {})
                path.write_bytes(data)
            with self.assertRaises(Rejected):
                original.replay(
                    saved, "M06", fx.pin, fx.values | dict(model_digest=digest(b"foreign")), {}, {}
                )
            with self.assertRaises(Rejected):
                original.replay(saved, "M22", fx.pin, fx.values, {}, {})
            with self.assertRaises(Rejected):
                original.capture(fx.state, "M06", digest(b"foreign"), fx.values, {}, {})


class OriginalPromotion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(joint.CombinedTests.doClassCleanups)
        joint.CombinedTests.setUpClass()

    def setUp(self):
        self.fx = joint.CombinedTests()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.root = self.fx.root
        self.src = Path(self.enterContext(TemporaryDirectory(dir=self.fx.runtime)))
        self.freeze = self.fx.args["serving_owner"]["freeze"]
        self.public = decode(final.blob(self.fx.six, self.freeze["trusted-keys.json"]))
        self.args = (self.fx.frozen_values, self.freeze, self.public)
        self.packet = copy.deepcopy(self.fx.promotion_packet)
        self.report = copy.deepcopy(self.fx.promotion_report)
        self.proposal = self.freeze["evidence/release-native.json"]
        final.retain(self.src, final.blob(self.fx.six, self.proposal))

    def publish(self):
        self.report["artifact_hashes"] = dict(
            actual_proposal_report=self.proposal,
            promotion_primary=final.retain(self.src, canonical(self.packet) + b"\n"),
        )
        path = self.src / "evidence/M10.json"
        write_json(path, self.report)
        return digest(bounded_read(path))

    def _proposal_restore(self, scratch):
        pin = self.publish()
        archive = original.capture(self.src, "M10", pin, *self.args)
        writer = restore.Writer(Path(scratch))
        values, freeze, keys = self.args
        draft = dict(reports={"M10": pin}, freeze=freeze)
        approved = decode(self.fx.plan)

        def stage():
            latest = final.timestamp(now())
            return restore._stage_role(
                writer, archive, ("M10",), draft, approved, values, keys, latest
            )

        return pin, archive, writer, stage

    def test_missing_proposal_cannot_be_borrowed_from_scratch(self):
        with TemporaryDirectory() as scratch:
            _, archive, writer, stage = self._proposal_restore(scratch)
            name = restore.transfer.CAS + self.proposal
            writer.put(name, final.blob(archive, self.proposal))
            (archive / name).unlink()
            with self.assertRaisesRegex(final.Missing, "material-missing"):
                stage()

    def test_restored_candidate_denial_replays_without_archive(self):
        with TemporaryDirectory() as install:
            dest = Path(install)
            with TemporaryDirectory() as scratch:
                pin, archive, writer, stage = self._proposal_restore(scratch)
                self.assertEqual(stage(), {"M10": self.report})
                files.install(writer.state, dest, writer.manifest)
            self.assertTrue(self.doCleanups())
            self.assertFalse(archive.exists())
            report = final.published_report(dest, "M10", pin)
            self.assertIs(decode(final.blob(dest, self.proposal))["release_ready"], False)
            promotion.verify_primary(
                report, partial(final.blob, dest), *self.args, final.timestamp(now())
            )
            outcomes = {case["id"]: case["actual"] for case in report["cases"]}
            self.assertEqual(outcomes["actual-candidate-denied"], "release_assurance_required")
            self.assertEqual(report["metrics"]["actual_release_authorization"], "inconclusive")

    def test_resealed_control_cannot_authorize_actual_model_or_hide_sequence(self):
        for change in (
            lambda p: p["controlled"].update(subject=self.fx.frozen_values["release_subject"]),
            lambda p: p["actual"]["cli"].update(release_ready=True),
            lambda p: p["actual"].update(reason="approved"),
            lambda p: p["actual"]["after"]["head"].update(sequence=1),
            lambda p: p["input_files"].update({"storage-demo.json": digest(b"other")}),
        ):
            self.packet = copy.deepcopy(self.fx.promotion_packet)
            change(self.packet)
            with self.assertRaises(Rejected):
                original.capture(self.src, "M10", self.publish(), *self.args)
            self.assertFalse((self.src / "m18-M10-originals").exists())

    def fifteen(self):
        args = self.fx._retained_pair()
        pins = fixtures.build(self.root, self.src, self.fx.frozen_values, self.proposal)
        isolation = self.fx.runtime / "isolation-proof"
        self.addCleanup(shutil.rmtree, isolation, True)
        lab.capture(
            self.root,
            self.src,
            isolation,
            pins=pins,
            values=self.fx.frozen_values,
            proposal=self.proposal,
        )
        pin = self.publish()
        store = original.capture(self.src, "M10", pin, *self.args)
        plan = decode(bounded_read(self.fx.plan_path))
        for gate in (*pins, "M10"):
            report = decode(bounded_read(self.src / "evidence" / (gate + ".json")))
            plan["cases"][gate] = digest(canonical(sorted(c["id"] for c in report["cases"])))
            plan["artifacts"][gate] = digest(canonical(sorted(report["artifact_hashes"])))
        write_json(self.fx.plan_path, plan)
        args.update(
            plan_pin=digest(bounded_read(self.fx.plan_path)),
            isolation_archive=isolation,
            isolation_pins=pins,
            promotion_archive=store,
            promotion_pin=pin,
        )
        return args

    def test_fifteen_same_candidate_reports_with_signed_denial_and_disjoint_control(self):
        args = self.fifteen()
        pin, store = args["promotion_pin"], args["promotion_archive"]
        isolation = args["isolation_archive"]
        shutil.rmtree(self.src / "evidence")
        result = self.fx.assemble(**args)
        draft = decode(final.blob(self.fx.output, result["index_sha256"]))
        self.assertEqual(len(draft["reports"]), 15)
        self.assertEqual(draft["reports"]["M10"], pin)
        self.assertIs(draft["release_ready"], False)
        self.assertEqual(draft["status"], "inconclusive")
        with self.fx.replay_results():
            for change in (
                dict(promotion_pin=None),
                dict(promotion_archive=None),
                dict(repeat_archive=store, repeat_pin=pin),
                dict(repeat_archive=isolation, repeat_pin=pin),
            ):
                with self.assertRaises(Rejected):
                    self.fx.assemble(**(args | change))
            (store / "evidence/M18-objects" / self.proposal).unlink()
            with self.assertRaises(Rejected):
                self.fx.assemble(**args)
