"""Offline M08/M09 report formats against the pre-run M18 delivery plan."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode
from scripts import m18_adversarial_retention as retention
from scripts import m18_adversarial_retention_qualification as fixtures
from scripts import m18_combined_retention as combined
from scripts import m18_delivery_plan as plan

ROOT = Path(__file__).resolve().parents[1]
# Both plan and fixture use case_inventory. Pin the reviewed IDs independently of either.
CASE_PINS = {
    "M08": "3a1f7f1157aca702b5b2359f4d5362e6a3a5d402d9bcb4497f16225c5f26cbb6",
    "M09": "4217b480188aef2adbf48cabcc0c75797bf4e5f69f469cee0693c9a12bfd773e",
}


class MaterialFormats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.planned = plan.inventory(ROOT)
        cls.archive = Path(cls.enterClassContext(TemporaryDirectory()))
        fixture = fixtures.AdversarialRetentionContracts()
        fixture.state = cls.archive
        cls.pins = {}
        for gate in CASE_PINS:
            values, _, pin = fixture.build(gate)
            retention.retain(ROOT, cls.archive, values, gate, pin)
            cls.pins[gate] = pin

    def test_renamed_case_or_artifact_fails_even_with_a_new_report_digest(self):
        for gate, pin in self.pins.items():
            for field in ("cases", "artifacts"):
                with self.subTest(gate=gate, field=field):
                    report = decode(final.blob(self.archive, pin))
                    if field == "cases":
                        report["cases"][0]["id"] = "unregistered"
                    else:
                        refs = report["artifact_hashes"]
                        refs["unregistered"] = refs.pop("candidate_binding")
                    changed = final.retain(self.archive, canonical(report) + b"\n")
                    with self.assertRaisesRegex(final.Invalid, "combined-plan-" + field):
                        combined._planned_reports(self.archive, {gate: changed}, self.planned)

    def test_retained_reports_match_preregistered_cases_and_artifacts(self):
        common = {"campaign", "primary_materials", "contracts", "candidate_binding"}
        for gate, primary in (("M08", "poisoning_gate"), ("M09", "robustness_gate")):
            with self.subTest(gate=gate):
                self.assertEqual(self.planned["cases"][gate], CASE_PINS[gate])
                self.assertEqual(
                    self.planned["artifacts"][gate], plan.names_pin(common | {primary})
                )
        combined._planned_reports(self.archive, self.pins, self.planned)
