"""Pre-run M18 inventories for joint M11/M12 and frozen M13/M14/M15.

ci_consumer_native.consumer and ci_serving_native.consumer persist acceptance.report's
cases and artifact_hashes unchanged. Only the public keys enter this inventory.
The private admissions and the original packet contents remain replay inputs.
"""

import ast
import re
from pathlib import Path

from mlsecops.contracts import Rejected, bounded_read, canonical, digest
from scripts import (
    inference_contracts,
    load_contracts,
    monitoring_contracts,
    privacy_contracts,
    trust_contracts,
)

# Pin the reviewed controlled method names. A changed suite needs explicit review
# even if its size stays the same. Discovery never imports the qualification modules.
_SUITES = {
    "M11": trust_contracts.MODULES,
    "M12": inference_contracts.MODULES,
    "M13": privacy_contracts.MODULES,
    "M14": load_contracts.MODULES,
    "M15": monitoring_contracts.MODULES,
}
_CONTROLLED_PINS = {
    "M11": "cb33b7247e0dc5367b88ef6e7515f6eaa22851a1f2ee4281092410b9b7aaa14b",
    "M12": "69b2b8a910358eb0c2414f94eed69d8973bdb1349ea0473e51a30141a0cc7dc0",
    "M13": "d00ad675cfeabbdd401c894d01077df9dd9ac6ea1983d989065b93f180bb66e5",
    "M14": "c023b18b39ea6435220dc1e68910e31335adfedadf16d8e1ab537a810bdcbdfb",
    "M15": "d15f22699303c4104e384b00ec1aff13be01fd18708cd46683281525e8c84b86",
}

# trust_acceptance.qualify includes the frozen joins. The timing *keys* are fixed
# by trust_gate._reconcile and release_signers, independently of measured delays.
_TRUST = (
    "actual-candidate-binding",
    "five-clock-cache-faults",
    "still-valid-trust-version-replay",
    "independent-key-model-authorities",
    "signed-approval-expiry",
    "still-valid-release-sequence-replay",
    "authorized-and-denied-whole-bundle-rollback",
    "signer-sql-policy-history",
    "frozen-proposal-signed-evaluation",
    "production-refusal-controlled-subject-separation",
    "isolated-rotation-cleanup",
    *(
        "actual-" + s
        for s in (
            "outage",
            "blackhole",
            "policy-change",
            "model_revocation",
            "key_revocation",
            "root-rotation",
        )
    ),
    *("controlled-" + s for s in ("outage", "blackhole", "policy-change", "revocation")),
    *("signer-" + role for role in ("publisher", "assessor", "approver")),
)

# inference_gate.joint_cases selects these unprefixed IDs from the richer shared job.
# Keep a declarative schedule here so building the plan never imports the native runner.
_INFERENCE = (
    "initial-worker-absence",
    "verified-ready",
    "ready-model",
    "ready-bundle",
    "golden-status",
    "golden-model",
    "golden-bundle",
    "golden-parity-1e-6",
    "finite-bounded-scores",
    "unauthorized-401",
    "413-over-64KiB",
    "64KiB-accepted",
    "100-rows-status",
    "100-rows-count",
    "outside-support-status",
    "outside-support-abstains",
    "outside-support-no-score",
    "429-busy",
    "ready-after-invalid",
    "one-persistent-worker",
    "actual-candidate-not-release",
    "qualification-audit-context",
    "qualification-permit-payload",
    "qualification-permit-envelope",
    "stopped-worker-503",
    "stopped-worker-not-ready",
    "final-worker-absence",
    *(
        "422-" + name
        for name in (
            "empty",
            "malformed",
            "fields",
            "version",
            "boolean-version",
            "unknown-feature",
            "missing-feature",
            "boolean-feature",
            "empty-batch",
            "101-rows",
            "nan",
            "inf",
            "negative-inf",
        )
    ),
    *(
        f"{fault}-{check}"
        for fault in (
            "unsigned-permit",
            "unsigned-proposal",
            "changed-model",
            "mutable-model",
            "malformed-model",
        )
        for check in ("ready-503", "predict-503", "worker-constructions", "cleanup")
    ),
    "unsigned-permit-signature-reason",
    "unsigned-proposal-signature-reason",
)

# The trio publishes aggregate criteria, not each underlying probe observation.
_NATIVE = {
    "M11": tuple("M11-" + name for name in _TRUST),
    "M12": _INFERENCE,
    "M13": (
        "M13-fresh-source-image-and-methods",
        "M13-actual-signed-primary-and-retained-audit",
        "M13-distinct-controlled-release-primary-and-cli",
        "M13-closed-service-windows-and-leak-controls",
        "M13-http-auth-quota-fenced-privacy",
        "M13-finite-approved-metrics-and-public-export",
        "M13-terminal-native-worker-output",
        "M13-post-cleanup-retained-packet-recheck",
    ),
    "M14": (
        "M14-fresh-source-image-methods",
        "M14-signed-candidate-golden-binding",
        "M14-full-client-window-and-latency",
        "M14-independent-resource-window",
        "M14-bounded-overload-and-recovery",
        "M14-active-monitor-accounting-and-signed-receipts",
        "M14-retained-packets-after-owned-cleanup",
    ),
    "M15": (
        "M15-fresh-source-image-methods",
        "M15-signed-candidate-validation-reference",
        "M15-ten-clean-and-two-shift-windows",
        "M15-delayed-signed-label-quality",
        "M15-scheduled-signed-delivery-within-120s",
        "M15-feedback-quarantine-and-no-auto-promotion",
        "M15-terminal-worker-and-retained-primary",
    ),
}

# m18_shared_retention.inventory requires the same eleven actual files for both gates.
_COMMON = ("config.json", "request.json", "reference.json", "probe.json")
_SHARED = (
    *_COMMON,
    "root-rotation.json",
    "independent-authorities.json",
    "outage.json",
    "blackhole.json",
    "policy-change.json",
    "key-revocation.json",
    "model-revocation.json",
    "shared_native",
    "pinned_actual",
    "proposal_packet",
)
_TRIO = ("method_materials", "controlled_contracts", "proposal_packet")
_SEALED = (*_TRIO, "storage_demo", "signed_evaluation")  # performance_delivery.seal
_LOAD_PACKETS = (
    "start-request.json",
    "finish-request.json",
    "resources.json",
    *("candidate-" + name for name in (*_COMMON, "monitor-worker.json", "monitor-reference.json")),
)
_ARTIFACTS = {
    "M11": (
        *_SHARED,
        "method_materials",
        "frozen_binding",
        "kubernetes-serving",
        "release-key-native",
        "release-key-serving",
        "trust-contracts",
        "storage_demo",
        "signed_evaluation",
    ),
    "M12": (*_SHARED, "native", "contracts", "contract_materials"),
    "M13": (*_TRIO, "frozen_demo"),
    "M14": (
        *_SEALED,
        "private_observation",
        *("retained_" + name.replace("-", "_").replace(".", "_") for name in _LOAD_PACKETS),
    ),
    "M15": _SEALED,
}


def _names_digest(names):
    if not names or any(not isinstance(n, str) or not n.strip() for n in names):
        raise Rejected("serving-plan-invalid-names")
    if len(set(names)) != len(names):
        raise Rejected("serving-plan-duplicate-name")
    return digest(canonical(sorted(names)))


def _method_ids(module, source):
    # All five current suites use top-level unittest classes. Keep multiplicity
    # through validation, including async methods and platform-conditional tests.
    return [
        f"{module}.{cls.name}.{method.name}"
        for cls in ast.parse(source, filename=module).body
        if isinstance(cls, ast.ClassDef)
        for method in cls.body
        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
        and method.name.startswith("test_")
    ]


def _check_controlled(gate, names):
    if _names_digest(names) != _CONTROLLED_PINS[gate]:
        raise Rejected(f"{gate}-controlled-inventory-changed")


def _module_ids(root, module):
    if not re.fullmatch(r"scripts\.[a-z][a-z0-9_]*_qualification", module):
        raise Rejected("serving-plan-module")
    path = root / "scripts" / (module.removeprefix("scripts.") + ".py")
    return _method_ids(module, bounded_read(path).decode("utf-8"))


def _controlled(root, gate):
    ids = [name for module in _SUITES[gate] for name in _module_ids(root, module)]
    _check_controlled(gate, ids)
    return ids


def inventory(root):
    """Return only the two M18 digest maps for the shared and frozen serving gates."""
    root = Path(root).resolve()
    if root != Path(__file__).resolve().parents[1]:
        raise Rejected("serving-plan-source-root")
    cases, artifacts = {}, {}
    for gate in _SUITES:
        cases[gate] = _names_digest([*_controlled(root, gate), *_NATIVE[gate]])
        artifacts[gate] = _names_digest(_ARTIFACTS[gate])
    return {"cases": cases, "artifacts": artifacts}
