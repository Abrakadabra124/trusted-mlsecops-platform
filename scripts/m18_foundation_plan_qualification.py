"""Isolated pre-registration checks. The fixture contains policy files only."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops.contracts import Rejected, canonical, digest
from scripts.m18_foundation_plan import inventory

ROOT = Path(__file__).resolve().parents[1]
INTAKE = "m18-foundation-intake.json"
INTEGRITY = "m18-integrity.json"
OUTCOMES = "m18-integrity-outcomes.json"


class FoundationPlan(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.policies = self.root / "policies"
        self.policies.mkdir()
        for name in (INTAKE, INTEGRITY, OUTCOMES):
            (self.policies / name).write_bytes((ROOT / "policies" / name).read_bytes())

    def read(self, name):
        return json.loads((self.policies / name).read_bytes())

    def write(self, name, data):
        (self.policies / name).write_bytes(canonical(data) + b"\n")

    def test_missing_policy_cannot_fall_back_to_the_checkout(self):
        for name in (INTAKE, INTEGRITY, OUTCOMES):
            with self.subTest(name=name):
                path = self.policies / name
                original = path.read_bytes()
                path.unlink()
                with self.assertRaises(Rejected):
                    inventory(self.root)
                path.write_bytes(original)

    def test_duplicate_json_key_is_rejected_even_when_values_match(self):
        path = self.policies / OUTCOMES
        raw = canonical(self.read(OUTCOMES))
        entry = b'"wrong-curator":["reject","untrusted_key"]'
        self.assertEqual(raw.count(entry), 1)
        path.write_bytes(raw.replace(entry, entry + b"," + entry))
        with self.assertRaises(Rejected):
            inventory(self.root)

    def test_intake_cannot_drop_add_or_change_outcomes(self):
        original = self.read(INTAKE)
        for gate, name, value in (
            ("M01", "clean-checkout", 1),
            ("M01", "extra-case", True),
            ("M02", "approved-byte-tamper", "other_reason"),
            ("M02", "source-tamper", True),
            ("M02", "lineage-repeat-stable", None),
        ):
            with self.subTest(gate=gate, name=name):
                policy = {g: rows.copy() for g, rows in original.items()}
                if value is None:
                    del policy[gate][name]
                else:
                    policy[gate][name] = value
                self.write(INTAKE, policy)
                with self.assertRaises(Rejected):
                    inventory(self.root)

    def test_each_original_integrity_pin_is_checked(self):
        original = self.read(INTEGRITY)
        for field in ("filesystem", "storage", "pipeline", "case_inventory"):
            with self.subTest(field=field):
                self.write(INTEGRITY, {**original, field: "0" * 64})
                with self.assertRaisesRegex(Rejected, "M03-" + field):
                    inventory(self.root)

    def test_unchanged_ids_cannot_hide_modified_component_outcomes(self):
        original = self.read(OUTCOMES)
        for group, name, pair in (
            ("filesystem", "approved-repeat-readable", [1, 1]),
            ("storage", "wrong-role", ["reject", "other"]),
            ("pipeline", "wrong-curator", ["untrusted_key", "untrusted_key"]),
        ):
            with self.subTest(group=group):
                changed = {**original[group], name: pair}
                self.write(OUTCOMES, {**original, group: changed})
                with self.assertRaisesRegex(Rejected, "M03-" + group):
                    inventory(self.root)

    def test_resealing_a_changed_component_does_not_authorize_it(self):
        outcomes = self.read(OUTCOMES)
        outcomes["pipeline"]["wrong-curator"] = ["reject", "different_reason"]
        self.write(OUTCOMES, outcomes)
        pins = self.read(INTEGRITY)
        pins["pipeline"] = digest(canonical(outcomes["pipeline"]))
        self.write(INTEGRITY, pins)
        with self.assertRaisesRegex(Rejected, "M03-integrity-policy-changed"):
            inventory(self.root)

    def test_renamed_case_is_detected_even_if_component_pin_matches(self):
        outcomes = self.read(OUTCOMES)
        storage = outcomes["storage"]
        storage["other-role"] = storage.pop("wrong-role")
        self.write(OUTCOMES, outcomes)
        pins = self.read(INTEGRITY)
        pins["storage"] = digest(canonical(storage))
        self.write(INTEGRITY, pins)
        with self.assertRaisesRegex(Rejected, "M03-case_inventory-mismatch"):
            inventory(self.root)

    def test_unknown_components_are_rejected(self):
        for name in (INTAKE, INTEGRITY, OUTCOMES):
            with self.subTest(name=name):
                original = self.read(name)
                self.write(name, {**original, "unknown": {}})
                with self.assertRaises(Rejected):
                    inventory(self.root)
                self.write(name, original)

    def test_policy_only_inventory_matches_the_frozen_contract(self):
        plan = inventory(self.root)
        self.assertEqual(set(plan), {"cases", "artifacts", "rejections"})
        self.assertEqual(
            plan["cases"],
            {
                "M01": "418bdcfc73395f41a064d30f9fcd1c2669cbb1d8a2027b58f54148135fd1c921",
                "M02": "902d0ccdfa97d5746685e727665a821c37e1b816de4597976d39f57e4b998d03",
                "M03": "a09170059da147ea198b46d458d8f06432f3a1c383c70b1fe8dead59209e8871",
            },
        )
        self.assertEqual(
            plan["artifacts"],
            {
                "M01": digest(canonical(["foundation_qualification"])),
                "M02": digest(canonical(["data_qualification"])),
                "M03": digest(
                    canonical(["filesystem", "integrity_qualification", "pipeline", "storage"])
                ),
            },
        )
        self.assertEqual(set(plan["rejections"]), {"M02", "M03"})
        intake = self.read(INTAKE)
        self.assertEqual((len(intake["M01"]), len(intake["M02"])), (10, 44))
        expected = {k: v for k, v in intake["M02"].items() if isinstance(v, str)}
        self.assertEqual(len(expected), 18)
        self.assertEqual(plan["rejections"]["M02"], expected)
        rejected = plan["rejections"]["M03"]
        self.assertEqual(len(rejected), 29)
        self.assertEqual(sum(k.startswith("storage:") for k in rejected), 9)
        self.assertEqual(sum(k.startswith("pipeline:") for k in rejected), 20)
        self.assertEqual(rejected["storage:wrong-role"], "reject")
        self.assertEqual(rejected["pipeline:wrong-curator"], "untrusted_key")
        self.assertEqual(
            digest(canonical(rejected)),
            "01364a876f21c0e06616806b9490b20c0f27e7b5794be2e5f0883a1f5f3e4156",
        )
        self.assertEqual(plan, inventory(ROOT))

    def test_all_component_pairs_and_only_the_two_integration_names(self):
        pins = self.read(INTEGRITY)
        outcomes = self.read(OUTCOMES)
        ids = {
            "integration:approved-sql-hashes-unchanged",
            "integration:idempotent-sql-publication",
        }
        for group, count in (("filesystem", 36), ("storage", 367), ("pipeline", 26)):
            pairs = outcomes[group]
            self.assertEqual(len(pairs), count)
            self.assertEqual(digest(canonical(pairs)), pins[group])
            ids.update(f"{group}:{name}" for name in pairs)
        self.assertEqual(len(ids), 431)
        self.assertEqual(digest(canonical(sorted(ids))), pins["case_inventory"])
        self.assertEqual(inventory(self.root)["cases"]["M03"], pins["case_inventory"])

    def test_reordered_policies_and_fresh_results(self):
        plan = inventory(self.root)
        for name in (INTAKE, INTEGRITY, OUTCOMES):
            data = self.read(name)
            raw = json.dumps(dict(reversed(data.items())), indent=4)
            (self.policies / name).write_text(raw, encoding="utf-8")
        changed = inventory(str(self.root))
        self.assertEqual(changed, plan)
        changed["rejections"]["M03"].clear()
        self.assertEqual(inventory(self.root), plan)


if __name__ == "__main__":
    unittest.main()
