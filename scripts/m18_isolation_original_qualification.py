"""Offline M05 handoff from the original M04/M20. All runtime observations are synthetic."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import acceptance, isolation_gates
from mlsecops import final_evidence as final
from mlsecops.contracts import (
    Rejected,
    bounded_read,
    canonical,
    decode,
    digest,
    now,
    read_json,
    write_json,
)
from scripts import isolation_native as native
from scripts import m18_criteria as criteria
from scripts import m18_isolation_plan as plan
from scripts import m18_isolation_retention as lab
from scripts import m18_isolation_retention_qualification as fixtures

ROOT = Path(__file__).resolve().parents[1]


class OriginalIsolation(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.evidence = self.state / "evidence"
        for name in ("m18-foundation-intake.json", "local-cpu.json"):
            write_json(self.root / "policies" / name, read_json(ROOT / "policies" / name))
        self.proposal = self.evidence / "release-native.json"
        write_json(self.proposal, {"proposal_reference": digest(b"proposal")})
        self.pin = digest(bounded_read(self.proposal))
        source = dict(source_revision="a" * 40, source_fingerprint=digest(b"source"))
        self.plan = plan.inventory(ROOT) | source | dict(rejections={})
        policy = digest(canonical(read_json(self.root / "policies/local-cpu.json")))
        self.values = dict(
            **source,
            image_id=digest(b"image"),
            worker_image=digest(b"image"),
            policy=policy,
            policy_digest=policy,
            dataset_reference=digest(b"dataset"),
            candidate_reference=digest(b"candidate"),
            evaluation_reference=digest(b"evaluation"),
            proposal_reference=digest(b"proposal"),
            model=digest(b"model"),
            model_digest=digest(b"model"),
            model_sha256=digest(b"model"),
            subject_sha256=digest(b"subject"),
            release_subject=digest(b"subject"),
        )

    def test_internally_consistent_short_archive_fails_pre_measurement_criteria(self):
        pins = fixtures.build(self.root, self.state, self.values, self.pin)
        store = self.state / lab.STORE
        args = dict(pins=pins, values=self.values, proposal=self.pin)
        lab.capture(self.root, self.state, store, **args)
        lab.replay(self.root, store, **args)
        for gate in ("M04", "M05", "M20"):
            report = decode(final.blob(store, pins[gate]))
            with (
                self.subTest(gate=gate),
                self.assertRaisesRegex(criteria.Mismatch, f"^{gate} criteria-cases$"),
            ):
                criteria.compare(gate, report, self.plan)

    def test_pinned_m05_needs_original_cluster_and_never_issues_another_proposal(self):
        # Expand only the fixture's M04 components. Keep the real access and PID checks.
        names = plan.names(ROOT)["cases"]
        components = {name: set() for name in isolation_gates.required_access_cases()}
        for item in names["M04"]:
            group, _, key = item.partition(":")
            components[group].add(key)
        with patch.object(fixtures, "isolation_gates", wraps=isolation_gates) as factory:
            factory.required_access_cases.return_value = components
            fixtures.build(self.root, self.state, self.values, self.pin)
        access = read_json(self.evidence / "M04.json")
        self.assertEqual(criteria.compare("M04", access, self.plan), 764)
        serving = read_json(self.evidence / "training-serving.json")
        training = read_json(self.evidence / "training-isolation.json")

        for name in ("M05", "training-isolation", "training-serving"):
            (self.evidence / (name + ".json")).unlink()

        def observe(*args, during_serving):
            during_serving(None, None, None)
            return serving

        fingerprint = self.values["source_fingerprint"]
        with (
            patch.dict(os.environ, R1_ISOLATION_PROPOSAL_SHA256=self.pin),
            patch.object(native, "load_image", return_value=("tag", self.values["image_id"])),
            patch.object(native, "source_fingerprint", return_value=fingerprint),
            patch.object(native, "validate_cluster", return_value={"namespace_uid": "n"}),
            patch.object(native.kube_storage, "validate", return_value={"volume_uid": "v"}),
            patch.object(native.release_native, "qualify", side_effect=AssertionError) as issue,
            patch.object(native.candidate_serving_native, "qualify", side_effect=observe) as serve,
            patch.object(native, "exercise", return_value=training["serving_under_fault"]),
            patch.object(acceptance, "source_fingerprint", return_value=fingerprint),
            patch.object(acceptance, "command", side_effect=[self.values["source_revision"], ""]),
        ):
            with patch.object(native, "validate_cluster", return_value={"namespace_uid": "other"}):
                with self.assertRaisesRegex(Rejected, "resources_or_evidence_changed"):
                    native.qualify(self.root, self.state, "tag")
            with patch.dict(os.environ, R1_ISOLATION_PROPOSAL_SHA256=digest(b"other")):
                with self.assertRaisesRegex(Rejected, "canary_native_evidence"):
                    native.qualify(self.root, self.state, "tag")
            serve.assert_not_called()
            with patch.dict(serving, candidate_reference=digest(b"other")):
                with self.assertRaisesRegex(Rejected, "scoped_candidate_mismatch"):
                    native.qualify(self.root, self.state, "tag")
            serve.reset_mock()
            report = acceptance.report("M05", "local-cpu", self.root, self.state)
            serve.assert_called_once()
            issue.assert_not_called()
        final.check_gate(
            "M05", report, self.values, final.timestamp(now()), self.plan["cases"]["M05"]
        )
        self.assertEqual(criteria.compare("M05", report, self.plan), 58)
        self.assertEqual(report["input_digests"]["proposal_packet"], self.pin)
        self.assertEqual(report["cases"], training["cases"])
        for key, pin in training["artifact_hashes"].items():
            self.assertEqual(report["artifact_hashes"][key], pin)
        self.assertEqual(digest(bounded_read(self.proposal)), self.pin)
