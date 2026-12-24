"""Isolation plan contracts. No producer, acceptance entry point or runtime material."""

import ast
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, bounded_read, canonical, digest
from scripts import m18_isolation_plan as plan

ROOT = Path(__file__).resolve().parents[1]
COUNTS = {
    "M04": {"isolation": 52, "access": 137, "controller": 139, "storage": 436},
    "M05": {"runtime": 52, "": 6},
    "M20": {
        "isolation": 52,
        "protocol": 164,
        "controller": 139,
        "outputs": 152,
        "access": 137,
        "contracts": 60,
        "gate": 21,
    },
}
FILES = {
    "M04": ("access", "controller", "isolation", "storage", "authority", "isolation_qualification"),
    "M05": ("access", "isolation", "serving_qualification", "isolation_qualification"),
    "M20": (
        "isolation",
        "protocol",
        "controller",
        "outputs",
        "access",
        "contracts",
        "authority_qualification",
    ),
}


class IsolationPlanContracts(unittest.TestCase):
    def test_inventory_validates_each_list_before_returning_any_digests(self):
        original = plan.names(ROOT)
        for field, groups in original.items():
            for gate, rows in groups.items():
                for replacement in (rows[0], rows[-1] + "-foreign"):
                    changed = {**original, field: {**groups, gate: (*rows[:-1], replacement)}}
                    with (
                        self.subTest(field=field, gate=gate, replacement=replacement),
                        patch.object(plan, "names", return_value=changed),
                        self.assertRaises(Rejected),
                    ):
                        plan.inventory(ROOT)
                missing = {k: v for k, v in groups.items() if k != gate}
                with (
                    patch.object(plan, "names", return_value={**original, field: missing}),
                    self.assertRaises(Rejected),
                ):
                    plan.inventory(ROOT)

    def test_incomplete_duplicate_and_same_size_substitutions_fail(self):
        names = plan.names(ROOT)
        for gate in COUNTS:
            rows, keys = names["cases"][gate], names["artifacts"][gate]
            for field, original in (("cases", rows), ("artifacts", keys)):
                for invalid in (
                    original[1:],
                    (*original, original[0]),
                    (*original[:-1], original[0]),
                    (*original[:-1], original[-1] + "-foreign"),
                    (*original[:-1], None),
                    set(original),
                ):
                    with self.subTest(gate=gate, field=field), self.assertRaises(Rejected):
                        if field == "cases":
                            plan.validate_names(gate, invalid, keys)
                        else:
                            plan.validate_names(gate, rows, invalid)
        with self.assertRaises(Rejected):
            plan.validate_names("M18", rows, keys)

    def test_required_minimum_pid_alias_and_missing_repetitions_are_rejected(self):
        cases = plan.names(ROOT)["cases"]
        for gate, removed in (
            ("M04", "storage:replacement-pod-same-volume"),
            ("M04", "controller:scorer:kernel-privacy-readback"),
            ("M05", "runtime:admission-deny-writable-root"),
            ("M05", "serving-worker-not-restarted"),
            ("M20", "protocol:scan-policy:burned-batch"),
            ("M20", "outputs:positive-after:persisted-signature"),
            ("M20", "contracts:fixture-preserves-control:replayed-response"),
            ("M20", "gate:positive-1:subject-binding"),
        ):
            rows = list(cases[gate])
            rows.remove(removed)
            with self.subTest(gate=gate, missing=removed), self.assertRaises(Rejected):
                plan.validate_names(gate, rows, FILES[gate])
        for gate in ("M04", "M20"):
            rows = [name.replace("/proc/witness/", "/proc/54321/") for name in cases[gate]]
            with self.assertRaises(Rejected):
                plan.validate_names(gate, rows, FILES[gate])

    def test_changed_producer_or_missing_source_cannot_issue_a_plan(self):
        def changed(path, *args, **kwargs):
            raw = bounded_read(path, *args, **kwargs)
            if path.name == "kube_qualification.py":
                return raw.replace(
                    b"network-positive-control-after", b"network-positive-control-other"
                )
            return raw

        with patch.object(plan, "bounded_read", side_effect=changed), self.assertRaises(Rejected):
            plan.inventory(ROOT)
        with (
            patch.object(plan, "bounded_read", side_effect=FileNotFoundError),
            self.assertRaises(Rejected),
        ):
            plan.inventory(ROOT)

    def test_exact_component_sizes_prefixes_and_artifact_keys(self):
        names = plan.names(ROOT)
        result = plan.inventory(ROOT)
        self.assertEqual(set(result), {"cases", "artifacts"})
        for field in result:
            self.assertEqual(set(result[field]), set(COUNTS))
        for gate, counts in COUNTS.items():
            rows = names["cases"][gate]
            self.assertEqual(Counter(r.partition(":")[0] if ":" in r else "" for r in rows), counts)
            self.assertEqual(len(set(rows)), len(rows))
            self.assertCountEqual(names["artifacts"][gate], FILES[gate])
            plan.validate_names(gate, rows[::-1], FILES[gate][::-1])
            for field, items in (("cases", rows), ("artifacts", FILES[gate])):
                self.assertEqual(result[field][gate], digest(canonical(sorted(items))))

    def test_only_python_sources_are_read_and_returned_results_are_independent(self):
        reads = []

        def source_only(path, limit):
            relative = path.relative_to(ROOT)
            self.assertIn(relative.parent, (Path("mlsecops"), Path("scripts")))
            self.assertEqual(relative.suffix, ".py")
            reads.append(relative)
            return bounded_read(path, limit)

        with patch.object(plan, "bounded_read", side_effect=source_only):
            first = plan.inventory(ROOT)
            self.assertIn(Path("scripts/isolation_native.py"), reads)
            self.assertIn(Path("mlsecops/boundary_qualification.py"), reads)
            self.assertIn(Path("mlsecops/acceptance.py"), reads)
            self.assertEqual(len(reads), len(set(reads)))
            first["cases"].clear()
            first["artifacts"].pop("M04")
            again = plan.inventory(ROOT)
            self.assertEqual(set(again["cases"]), set(COUNTS))
            self.assertEqual(set(again["artifacts"]), set(COUNTS))

    def test_every_source_mutation_retains_each_distinct_observation(self):
        rows = plan.names(ROOT)["cases"]["M20"]

        def declaration(module, name):
            tree = ast.parse(bounded_read(ROOT / "mlsecops" / (module + ".py")))
            (value,) = (
                node.value
                for node in ast.walk(tree)
                if isinstance(node, ast.Assign)
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == name
            )
            return value

        protocol = declaration("prediction_protocol_qualification", "mutations")
        mutations = [entry.elts[0].value for entry in protocol.elts]
        self.assertEqual(len(mutations), 34)
        for name in mutations:
            for check in (
                name,
                name + ":burned-batch",
                "before-signing:" + name,
                "no-sign-or-publish:" + name,
            ):
                self.assertEqual(rows.count("protocol:" + check), 1)
        native = [key.value for key in declaration("authority_probe", "MUTATIONS").keys]
        self.assertEqual(len(native), 19)
        for name in native:
            self.assertEqual(sum(k.startswith(f"outputs:{name}:") for k in rows), 7)
            self.assertEqual(rows.count(f"outputs:{name}:exact-rejection"), 1)
            self.assertEqual(rows.count(f"contracts:fixture:{name}"), 1)
            self.assertEqual(rows.count(f"contracts:fixture-preserves-control:{name}"), 1)
        for control in ("positive-before", "positive-after"):
            self.assertEqual(sum(k.startswith(f"outputs:{control}:") for k in rows), 8)

    def test_common_components_are_exactly_the_same_after_prefixing(self):
        cases = plan.names(ROOT)["cases"]

        def component(gate, prefix):
            return [k.removeprefix(prefix) for k in cases[gate] if k.startswith(prefix)]

        for prefix in ("isolation:", "access:", "controller:"):
            self.assertCountEqual(component("M04", prefix), component("M20", prefix))
        self.assertCountEqual(component("M05", "runtime:"), component("M04", "isolation:"))
        for role in ("trainer", "evaluator"):
            denied = component("M04", f"access:{role}:denied:")
            self.assertEqual(len(denied), 29)
            self.assertEqual(sum(p.startswith("/proc/witness/") for p in denied), 16)


if __name__ == "__main__":
    unittest.main()
