import ast
import unittest
from pathlib import Path

from mlsecops.contracts import bounded_read, canonical
from scripts.evaluation_contracts import Result

MODULES = (
    "scripts.artifact_intake_qualification",
    "scripts.intake_denial_qualification",
    "scripts.model_contract_qualification",
    "scripts.kube_intake_contracts",
)
SCOPE = "controlled-intake-contracts-real-parser-and-paths-not-native-isolation"


def case_ids():
    """Read test names without importing the model parser into the gate controller.

    The dedicated contracts process below still loads and runs the real suite.
    Its exact set of successful tests must agree with this source inventory.
    """
    root = Path(__file__).resolve().parents[1]
    return {
        f"{module}.{cls.name}.{method.name}"
        for module in MODULES
        for cls in ast.parse(bounded_read(root / (module.replace(".", "/") + ".py"))).body
        if isinstance(cls, ast.ClassDef)
        for method in cls.body
        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
        and method.name.startswith("test_")
    }


def qualify():
    suite = unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    expected = case_ids()
    result = Result()
    suite.run(result)
    complete = (
        result.wasSuccessful()
        and not result.skipped
        and not result.expectedFailures
        and len(expected) >= 66
        and result.testsRun == len(expected) == len(result.passed)
        and set(result.passed) == expected
    )
    return {
        "status": "pass" if complete else "fail",
        "scope": SCOPE,
        "checks": len(result.passed),
        "cases": [{"id": name, "status": "pass"} for name in sorted(result.passed)],
    }


if __name__ == "__main__":
    report = qualify()
    print(canonical(report).decode())
    raise SystemExit(0 if report["status"] == "pass" else 1)
