"""Qualification of the M18 shared/frozen profile. No gate or test suite is run."""

import ast
import unittest
from collections import Counter
from pathlib import Path

from mlsecops.contracts import Rejected, canonical, digest
from scripts import (
    inference_contracts,
    load_contracts,
    monitoring_contracts,
    privacy_contracts,
    trust_contracts,
)
from scripts import m18_serving_plan as plan

ROOT = Path(__file__).resolve().parents[1]
# Controlled methods, native/aggregate IDs, final artifact keys.
COUNTS = {
    "M11": (125, 24, 22),
    "M12": (139, 62, 17),
    "M13": (507, 8, 4),
    "M14": (147, 7, 15),
    "M15": (181, 7, 5),
}
# Reviewed names from the source contracts, independent of any run or archive.
CASES = {
    "M11": "a94ca391caf925d616d085e22ccfec92bf8cfc6a781bed1fb2e9a7921665a222",
    "M12": "62cb7eb3cb3fb4f7fc6bcc74c4763bb48802c322c8d35d9c5b198fe40e802df9",
    "M13": "9f6f54a3ef088d8a41b97cbdbff83b656a74a137342950f3a33cde6963e297a1",
    "M14": "1e516c7d75056d19cbeb722790dcebfedbab74b231d5dea38ab8d158ed35448e",
    "M15": "74bde1c92361ea5277166fae103af083eb78ab3d46fe630b6a98a267dbb30027",
}
ARTIFACTS = {
    "M11": "169f91091ec5c8269c849f6e49e71d675589921e3cf2474b816f4a9aff3cb856",
    "M12": "bef9efae2b9e7849acd5d85cf4ccfc5ffe9aa43ed554e00604e4068745c2a75b",
    "M13": "2ef2dfc27a13bf7af837b3491562ffe5bcaf1c0d4120a7250172c54a43631991",
    "M14": "9dfc9ccb0ab844580b56dc523dcecc7ff1a81f2a1168ab66bcebc4900881388b",
    "M15": "855ddbf5b8fcc61e3d0bd45b3e41a7caeaffd4ad99a85a84255dd214437bd35d",
}


def assignment(filename, field, function=None):
    tree = ast.parse((ROOT / filename).read_text(encoding="utf-8"))
    if function:
        (tree,) = (f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == function)
    (value,) = (
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == field for t in node.targets)
    )
    return value


class ServingPlan(unittest.TestCase):
    def test_foreign_root_is_rejected(self):
        with self.assertRaises(Rejected):
            plan.inventory(ROOT / "scripts")

    def test_only_local_qualification_modules_are_allowed(self):
        for module in (
            "scripts.other",
            "other.test_qualification",
            "scripts.a.b_qualification",
            "scripts../outside_qualification",
            "scripts./absolute_qualification",
        ):
            with (
                self.subTest(module=module),
                self.assertRaisesRegex(Rejected, "serving-plan-module"),
            ):
                plan._module_ids(ROOT, module)

    def test_duplicates_and_empty_names_cannot_disappear_into_a_set(self):
        for names in ((), ("",), (" ",), ("a", "a"), ("a", None)):
            with self.subTest(names=names), self.assertRaises(Rejected):
                plan._names_digest(names)

    def test_controlled_schedule_rejects_missing_repeated_or_renamed_tests(self):
        names = list(plan._controlled(ROOT, "M11"))
        for replacement in ([], [names[0]], [names[-1] + "_changed"]):
            with self.subTest(replacement=replacement), self.assertRaises(Rejected):
                plan._check_controlled("M11", names[:-1] + replacement)

    def test_duplicate_definitions_and_async_methods_are_not_collapsed(self):
        src = "class Suite(unittest.TestCase):\n    def test_x(self): pass\n    async def test_x(self): pass"
        names = plan._method_ids("scripts.sample_qualification", src)
        self.assertEqual(names, ["scripts.sample_qualification.Suite.test_x"] * 2)
        with self.assertRaises(Rejected):
            plan._names_digest(names)

    def test_all_controlled_ids_match_original_discovery_without_running_tests(self):
        # These are the pre-measurement discovery functions used by the five producers.
        expected = {
            "M11": trust_contracts.case_ids(),
            "M12": inference_contracts.case_ids(ROOT),
            "M13": privacy_contracts.case_ids(ROOT),
            "M14": load_contracts.case_ids(),
            "M15": monitoring_contracts.case_ids(),
        }
        occurrences = Counter()
        for gate, current in expected.items():
            with self.subTest(gate=gate):
                controlled = plan._controlled(ROOT, gate)
                self.assertEqual(len(controlled), COUNTS[gate][0])
                self.assertCountEqual(controlled, current)
                occurrences.update(controlled)
        # Some controlled suites intentionally participate in two or three different gates.
        self.assertEqual(Counter(occurrences.values()), {1: 793, 2: 108, 3: 30})

    def test_shared_m11_frozen_criteria_and_all_clock_keys(self):
        criteria = assignment("scripts/m18_shared_retention.py", "criteria", "semantics")
        fixed = [item.value for item in criteria.elts if isinstance(item, ast.Constant)]
        self.assertEqual(len(fixed), 11)
        producer = assignment("mlsecops/trust_acceptance.py", "criteria", "qualify")
        base = [item.value for item in producer.elts if isinstance(item, ast.Constant)]
        (joins,) = (
            item.value
            for item in producer.elts
            if isinstance(item, ast.Starred) and isinstance(item.value, ast.IfExp)
        )
        self.assertEqual(ast.unparse(joins.test), "frozen is not None")
        self.assertCountEqual(fixed, [*base, *ast.literal_eval(joins.body)])
        # trust_gate._reconcile and release_signers supply the remaining metric keys.
        roles = ast.literal_eval(assignment("mlsecops/trust_gate.py", "roles", "release_signers"))
        timings = [
            "actual-outage",
            "actual-blackhole",
            "actual-policy-change",
            "actual-model_revocation",
            "actual-key_revocation",
            "actual-root-rotation",
            "controlled-outage",
            "controlled-blackhole",
            "controlled-policy-change",
            "controlled-revocation",
            *("signer-" + role for role in roles),
        ]
        self.assertCountEqual(plan._NATIVE["M11"], ["M11-" + s for s in fixed + timings])

    def test_joint_m12_uses_only_selected_unprefixed_native_ids(self):
        from mlsecops.inference_gate import NATIVE_CASES

        self.assertCountEqual(plan._NATIVE["M12"], NATIVE_CASES)

    def test_frozen_trio_uses_the_public_aggregate_ids(self):
        for gate, stem in (("M13", "privacy"), ("M14", "load"), ("M15", "monitoring")):
            with self.subTest(gate=gate):
                names = ast.literal_eval(assignment(f"mlsecops/{stem}_gate.py", "names", "qualify"))
                self.assertCountEqual(plan._NATIVE[gate], [f"{gate}-{n}" for n in names])

    def test_shared_keys_match_the_original_retention_contract(self):
        path = "scripts/m18_shared_retention.py"
        common = [
            *ast.literal_eval(assignment(path, "ARTIFACTS")),
            "shared_native",
            "pinned_actual",
            "proposal_packet",
        ]
        for gate, extra in (
            ("M11", ["method_materials", "storage_demo", "signed_evaluation"]),
            ("M12", ["contract_materials"]),
        ):
            fields = ast.literal_eval(assignment(path, gate + "_FILES"))
            self.assertCountEqual(plan._ARTIFACTS[gate], [*common, *fields, *extra])

    def test_frozen_keys_include_only_public_artifact_hashes(self):
        common = ["method_materials", "controlled_contracts"]
        self.assertCountEqual(plan._ARTIFACTS["M13"], common + ["proposal_packet", "frozen_demo"])
        sealed = common + ["proposal_packet", "storage_demo", "signed_evaluation"]
        self.assertCountEqual(plan._ARTIFACTS["M15"], sealed)
        packets = ast.literal_eval(assignment("mlsecops/load_gate.py", "PACKETS"))
        candidate = ast.literal_eval(
            assignment("mlsecops/load_gate.py", "artifact_names", "retained")
        )
        retained = [
            "retained_" + name.replace("-", "_").replace(".", "_")
            for name in (*packets, *("candidate-" + n for n in candidate))
        ]
        self.assertCountEqual(plan._ARTIFACTS["M14"], sealed + ["private_observation"] + retained)

    def test_exact_profile_and_independent_fresh_results(self):
        result = plan.inventory(ROOT)
        self.assertEqual(result, dict(cases=CASES, artifacts=ARTIFACTS))
        for gate, (n_control, n_native, n_keys) in COUNTS.items():
            with self.subTest(gate=gate):
                native, keys = plan._NATIVE[gate], plan._ARTIFACTS[gate]
                self.assertEqual((len(native), len(keys)), (n_native, n_keys))
                cases = [*plan._controlled(ROOT, gate), *native]
                self.assertEqual(len(set(cases)), n_control + n_native)
                self.assertEqual(digest(canonical(sorted(cases))), CASES[gate])
                self.assertEqual(digest(canonical(sorted(keys))), ARTIFACTS[gate])
        result["cases"].clear()
        result["artifacts"].clear()
        self.assertEqual(plan.inventory(str(ROOT)), dict(cases=CASES, artifacts=ARTIFACTS))


if __name__ == "__main__":
    unittest.main()
