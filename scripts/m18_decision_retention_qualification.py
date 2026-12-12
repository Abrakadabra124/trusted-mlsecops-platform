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
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, write_json
from scripts import m18_combined_retention_qualification as joint
from scripts import m18_decision_retention as original
from scripts import m18_isolation_retention as lab
from scripts import m18_isolation_retention_qualification as fixtures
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
