"""The expected M18 delivery criteria precede training and any challenge receipt."""

import unittest
from pathlib import Path
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import m18_delivery_plan as plan

ROOT = Path(__file__).resolve().parents[1]
COUNTS = {
    "M06": (19, 21),
    "M07": (97, 9),
    "M08": (69, 5),
    "M09": (44, 5),
    "M10": (19, 2),
    "M16": (8, 8),
    "M17": (10, 11),
    "M19": (14, 24),
    "M21": (124, 6),
    "M22": (44, 6),
}


class DeliveryPlan(unittest.TestCase):
    def test_reject_unknown_root_and_malformed_cases_before_measurements(self):
        with self.assertRaises(Rejected):
            plan.inventory(ROOT / "scripts")
        for rows in ([], ["one", "one"], ["one", ""], [1], ["unittest.loader._FailedTest.fixture"]):
            with self.subTest(rows=rows), self.assertRaises(Rejected):
                plan.names_pin(rows)

    def test_absent_cases_and_collisions_fail_closed(self):
        for attr, original in (("REPEAT_FILES", plan.decisions.REPEAT_FILES), ("REPEAT_FILES", ())):
            with (
                patch.object(plan.decisions, attr, (*original, *original)),
                self.assertRaises(Rejected),
            ):
                plan.inventory(ROOT)
        with patch.object(plan.absolute, "matrix", return_value=[]), self.assertRaises(Rejected):
            plan.inventory(ROOT)

    def test_no_report_source_and_every_prerequisite_fixed(self):
        with (
            patch.object(final, "published_report", side_effect=AssertionError),
            patch.object(final, "blob", side_effect=AssertionError),
        ):
            actual = plan.inventory(ROOT)
        self.assertEqual(set(actual), {"cases", "artifacts"})
        for kind in actual:
            self.assertEqual(set(actual[kind]), set(COUNTS) | {"M23"})
        for gate, (cases, artifacts) in plan.criteria(ROOT).items():
            with self.subTest(gate=gate):
                self.assertEqual((len(cases), len(artifacts)), COUNTS[gate])
                self.assertEqual(actual["cases"][gate], digest(canonical(sorted(cases))))
                self.assertEqual(actual["artifacts"][gate], digest(canonical(sorted(artifacts))))
                self.assertTrue(
                    set(final.REQUIRED_ARTIFACTS.get(gate, "").split()) <= set(artifacts)
                )
                if gate in final.PRIMARY:
                    self.assertIn(final.PRIMARY[gate], artifacts)
        for gate, module in (("M16", plan.canary), ("M17", plan.recovery), ("M19", plan.fleet)):
            self.assertEqual(actual["cases"][gate], module.EXPECTED)
        self.assertEqual(actual["cases"]["M23"], plan.security.case_inventory(ROOT))
        self.assertEqual(actual["artifacts"]["M23"], plan.security.artifact_inventory())

    def test_review_is_mandatory_and_joint_inventory_has_all_four_journals(self):
        entries = plan.criteria(ROOT)
        cases, artifacts = entries["M22"]
        self.assertEqual(
            {c for c in cases if c.startswith("review-")}, {"review-label-flip", "review-backdoor"}
        )
        self.assertNotIn("independent-reviewer-challenges", cases)
        self.assertIn("review_decision", artifacts)
        self.assertEqual(
            {a for a in entries["M19"][1] if a.endswith("_fleet_journal")},
            {r + "_fleet_journal" for r in ("previous", "primary", "canary", "independent")},
        )
        self.assertTrue(
            {"delivery_source", "proposal_packet", "source_trust"} <= set(entries["M19"][1])
        )
