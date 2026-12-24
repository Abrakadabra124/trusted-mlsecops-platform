"""Check original M06 split bytes on offline replay using only synthetic fixture data."""

import os
import shutil
import subprocess
import unittest
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import signing
from mlsecops.contracts import Rejected, canonical, decode, digest
from mlsecops.reproducibility_gate import NAMES
from scripts import m18_decision_retention as original
from scripts import reproducibility_offline_qualification as repeats
from scripts.reproducibility_native import projection


def data_variant(archive, pin, fixture_key, filename):
    """Build a separately pinned producer report before teardown, leaving the original intact."""
    report = decode(final.blob(archive, pin))
    primary = "reproducibility_qualification"
    packet = decode(final.blob(archive, report["artifact_hashes"][primary]))
    refs = packet["artifact_hashes"]
    campaign = decode(final.blob(archive, refs["native_campaign"]))
    metadata = decode(final.blob(archive, refs["metadata:data"]))
    index = NAMES.index("data")
    record = campaign["records"][index]

    # Only the training split is allowed to change. Keep the same validation/holdout
    # rows, but let the fixture producer sign one extra byte in the selected file.
    manifests = campaign["local_manifests"]
    envelope = manifests.pop(metadata["dataset_id"])
    manifest = signing.verify(envelope, "dataset", campaign["curator"])
    item = manifest["objects"][filename]
    raw = final.blob(archive, item["sha256"]) + b"\n"
    item.update(sha256=final.retain(archive, raw), bytes=len(raw))
    dataset = digest(canonical(manifest))
    manifests[dataset] = signing.sign(manifest, "dataset", fixture_key)
    metadata.update(dataset_id=dataset, materials=manifest["objects"])
    record["inputs"]["dataset"] = dataset

    # Keep the synthetic receipt and both reports consistent with the new manifest.
    # A stale hash would test file corruption instead of the cross-run binding.
    exported = projection(record, metadata, "data")
    receipt = campaign["tracking_receipts"][index]
    receipt["record_digest"] = digest(canonical(exported))
    campaign["tracking_readbacks"][index].update(params=exported["params"], artifact=exported)
    cases = {case["id"]: case for case in packet["cases"]}
    for case, value in (
        ("materials:data", digest(canonical(record))),
        ("tracking-read-back:data", receipt["record_digest"]),
    ):
        cases[case].update(expected=value, actual=value)
    refs["metadata:data"] = final.retain(archive, canonical(metadata) + b"\n")
    refs["native_campaign"] = final.retain(archive, canonical(campaign))
    report["cases"] = packet["cases"]
    report["artifact_hashes"] = {**refs, primary: final.retain(archive, canonical(packet) + b"\n")}
    return final.retain(archive, canonical(report) + b"\n")


class OriginalSplits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Campaign(repeats.OfflineRepeat):
            pass

        saved = Path(cls.enterClassContext(TemporaryDirectory()))
        try:
            # Preserve empty Git configuration values on Windows, as in OriginalRepeat.
            with patch.object(subprocess, "run", partial(subprocess.run, env=os.environ.copy())):
                Campaign.setUpClass()
            cls.pin, cls.values, cls.source = Campaign.pin, Campaign.values, Campaign.state
            archive = original.capture(cls.source, "M06", cls.pin, cls.values, {}, {})
            cls.saved = shutil.copytree(archive, saved / "original")
            cls.variants = {
                name: data_variant(cls.saved, cls.pin, Campaign.campaign / "keys/curator.pem", name)
                for name in ("validation.json", "holdout.json")
            }
        finally:
            Campaign.doClassCleanups()

    def test_six_original_runs_after_source_cleanup(self):
        self.assertFalse(self.source.exists())
        self.assertEqual(
            original.replay(self.saved, "M06", self.pin, self.values, {}, {}), self.pin
        )
        refs = decode(final.blob(self.saved, self.pin))["artifact_hashes"]
        for name in NAMES:
            with self.subTest(run=name):
                meta = decode(final.blob(self.saved, refs["metadata:" + name]))
                for filename, frozen in self.values["split_materials"].items():
                    observed = meta["materials"][filename]
                    if name == "data" and filename == "train.json":
                        self.assertNotEqual(observed["sha256"], frozen["sha256"])
                    else:
                        self.assertEqual(observed, frozen)

    def test_changed_object_cannot_replay_under_original_pin(self):
        self.assertFalse(self.source.exists())
        with TemporaryDirectory() as tmp:
            damaged = shutil.copytree(self.saved, Path(tmp) / "damaged")
            ref = self.values["split_materials"]["holdout.json"]["sha256"]
            path = damaged / "evidence/M18-objects" / ref
            path.write_bytes(final.blob(damaged, ref) + b"\n")
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                original.replay(damaged, "M06", self.pin, self.values, {}, {})

    def test_data_mutation_must_preserve_original_validation_and_holdout_bytes(self):
        self.assertFalse(self.source.exists())
        for filename, pin in self.variants.items():
            with self.subTest(split=filename):
                self.assertNotEqual(pin, self.pin)
                refs = decode(final.blob(self.saved, pin))["artifact_hashes"]
                meta = decode(final.blob(self.saved, refs["metadata:data"]))
                frozen = final.blob(self.saved, self.values["split_materials"][filename]["sha256"])
                changed = final.blob(self.saved, meta["materials"][filename]["sha256"])
                self.assertEqual(changed, frozen + b"\n")
                self.assertEqual(decode(changed), decode(frozen))
                with self.assertRaisesRegex(Rejected, "^repeat-signed-splits$"):
                    original.replay(self.saved, "M06", pin, self.values, {}, {})
