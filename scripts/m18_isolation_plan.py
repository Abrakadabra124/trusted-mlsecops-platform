"""Pre-run M04, M05 and M20 inventories for the Linux local-cpu CI profile."""

import ast
from pathlib import Path

from mlsecops.contracts import Rejected, bounded_read, canonical, digest, safe_child

# Reviewed declarations that supply IDs, cardinalities, prefixes and artifact keys.
# No import or execution of the checkout being inspected. Ignore unrelated gates.
_SOURCES = {
    "cluster": "NAMESPACES",
    "kube_qualification": "identity_checks admission_checks qualify",
    "controller_api": "TARGETS",
    "controller_api_qualification": "qualify",
    "controller_probe": "probe",
    "controller_qualification": "identity_checks qualify",
    "storage_pki": "ROLES CLUSTER_HOST",
    "storage_schema": "TABLES",
    "kube_storage_resources": "NAMESPACE CLIENT_NAMESPACES",
    "kube_storage_probe": "qualify",
    "kube_storage_qualification": "identity_checks configuration_checks qualify",
    "boundary_probe": "LABELS PROTECTED paths",
    "boundary_probe_qualification": "qualify",
    "boundary_qualification": "WORKERS read_case_ids required_cases verify_evidence qualify",
    "prediction_protocol_qualification": "qualify",
    "pipeline": "evaluate_verified_candidate",
    "storage_pipeline": "evaluate",
    "authority_probe": "MUTATIONS qualify",
    "authority_contract_qualification": "qualify",
    "authority_qualification": "combine qualify",
    "isolation_gates": "required_access_cases reconcile_access qualify_access",
    "scripts/isolation_native": "qualify",
    "acceptance": "report",
}


def _source_pin(root):
    reviewed = {}
    for module, members in _SOURCES.items():
        path = module if "/" in module else "mlsecops/" + module
        raw = bounded_read(safe_child(root, path + ".py"), 1024 * 1024)
        tree = ast.parse(raw.decode("utf-8"))
        nodes = []
        for item in tree.body:
            if isinstance(item, ast.Assign) and isinstance(item.targets[0], ast.Name):
                name = item.targets[0].id
            elif isinstance(item, ast.FunctionDef):
                name = item.name
            else:
                continue
            if name not in members.split():
                continue
            if module == "acceptance":
                for branch in ast.walk(item):
                    if isinstance(branch, ast.If) and any(
                        isinstance(term, ast.Constant) and term.value in ("M05", "M20")
                        for term in ast.walk(branch.test)
                    ):
                        nodes.append(
                            ast.dump(ast.If(test=branch.test, body=branch.body, orelse=[]))
                        )
            else:
                nodes.append(ast.dump(item))
        reviewed[module] = digest(canonical(nodes))
    return digest(canonical(reviewed))


_SOURCE_PIN = "8ebf84aa04f7be3d72edc9a246b6ee1f2cd70e7cd784f15a81d0a7444e34d9a0"

# The matrices below are independent of producer outputs and of the lower bounds
# in isolation_gates.required_access_cases(). Keep all occurrences until validation.
_WORKERS = ("ml-train", "ml-eval")
_CONTROLLERS = (("publisher", "ml-train"), ("scorer", "ml-eval"))
_CONTROL_NAMESPACES = ("ml-publisher", "ml-scorer", *_WORKERS)


def _prefix(prefix, names):
    return tuple(prefix + name for name in names)


def _cleanup(namespaces, resources):
    return tuple(f"cleanup:{ns}:{resource}" for ns in namespaces for resource in resources)


# kube_qualification: admission, four identities, two worker environments and
# the full control sequence shared by all three gates.
_RUNTIME = (
    "admission-positive",
    *_prefix(
        "admission-deny-",
        (
            "root",
            "privileged",
            "writable-root",
            "token",
            "host-mount",
            "secret-mount",
            "memory-limit",
            "cpu-limit",
        ),
    ),
    *(
        f"identity-{identity}-{action}"
        for identity in ("trainer", "evaluator", "serving", "controller")
        for action in (
            "read-ml-control-secrets",
            "read-ml-eval-configmaps",
            "read-ml-train-configmaps",
            "create-job",
        )
    ),
    *(
        f"{ns}-{key}"
        for ns in _WORKERS
        for key in (
            "uid",
            "read_only_root",
            "capabilities",
            "no_new_privileges",
            "memory_max",
            "cpu_max",
            "pid1_is_probe",
            "onnx_telemetry_disabled",
            "no-host-secrets",
            "pod-pid-limit",
        )
    ),
    "network-positive-control-before",
    *_prefix("egress-denied-", _WORKERS),
    "deadline-enforced",
    "oom-enforced",
    "network-positive-control-after",
    "control-server-not-restarted",
)

# controller_api_qualification, controller_probe and controller_qualification.
_API = (
    "unknown-role",
    "role-type",
    "secret-resource",
    "traversal",
    "query-in-name",
    "patch",
    "empty-post",
    "get-body",
    "delete-collection",
    "post-named",
    "logs-unnamed",
    "wrong-selector",
    "request-size",
    "fixed-namespace-and-encoded-selector",
    "delete-uid-preserved",
    *(
        name + suffix
        for name in (
            "redirect",
            "forbidden",
            "untrusted-error-text",
            "oversized-response",
            "duplicate-json",
            "invalid-json",
            "tls-failure",
            "socket-timeout",
        )
        for suffix in ("", ":closed")
    ),
    "json-roundtrip",
    "fixed-host-verified-tls13",
    "token-reread",
    "body-deadline",
    "malformed-token",
    "oversized-token",
)
_CONTROLLER = (
    *_prefix("api-contract:", _API),
    "bootstrap-preserves-resource-identities",
    "bootstrap-profile-current",
    *(
        f"{role}:{check}"
        for role, worker_ns in _CONTROLLERS
        for check in (
            "admission-positive",
            *_prefix(
                "admission-denied:",
                (
                    "privileged",
                    "wrong-identity",
                    "token",
                    "host-network",
                    "host-pid",
                    "shared-pid",
                    "root-write",
                    "capability",
                    "command",
                    "extra-args",
                    "image",
                    "memory",
                    "cpu",
                    "env-secret",
                    "seccomp",
                    "secret-volume",
                    "projected-token",
                    "host-path",
                    "missing-deadline",
                    "sidecar",
                ),
            ),
            *_prefix(
                "rbac-denied:secret-list:", (worker_ns, f"ml-{role}", "ml-storage", "ml-control")
            ),
            *_prefix(
                "rbac-denied:",
                ("foreign-worker-zone", "nodes", "roles", "token-request", "direct-pod"),
            ),
            "live-api-suite",
            "real-api-authorized",
            "real-api-wrong-ca-rejected",
            "real-api-invalid-token-rejected",
            "real-api-positive-control-after-negatives",
            "process-boundary",
            "kernel-privacy-readback",
            "measured-memory-below-limit",
            "actual-controller-image",
        )
    ),
    "denials-preserve-resource-specs",
    "scoped-training-worker",
    "image-bound-training-provenance",
    "separate-controller-and-worker-pods",
    "evaluation-bound-to-candidate",
    "scoped-prediction-worker",
    "separate-scorer-and-prediction-worker",
    "prediction-protocol-bound-to-executed-request",
    "synthetic-quality-component",
    "persisted-evaluation-signature-and-bytes",
    "signed-holdout-reservation-binding",
    "protected-splits-and-release-history-unchanged",
    "new-candidate-evaluation-and-reservation-history",
    "host-source-untouched",
    *_cleanup(_CONTROL_NAMESPACES, ("jobs", "configmaps")),
)

# kube_storage_probe: 63 checks per client, plus suite completion and four API
# checks per role in kube_storage_qualification. Include the configuration and
# persistence tests outside the role matrix.
_TABLES = (
    "quarantine",
    "train",
    "validation",
    "holdout",
    "manifests",
    "lineage",
    "candidates",
    "evaluations",
    "releases",
)
_CLIENT = (
    "only-own-bundle",
    "role-binding",
    *_prefix(
        "absent:",
        (
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/var/run/docker.sock",
            "/app/.runtime",
            "/etc/kubernetes/admin.conf",
            "/source",
        ),
    ),
    "authenticated-role",
    "tls-1.3",
    *(
        f"{op}-{table}"
        for table in _TABLES
        for op in ("read", "insert", "update", "delete", "truncate")
    ),
    "no-owner",
    "no-superuser",
    "no-ddl",
    "no-temp",
    "certificate-role-mismatch",
    "server-hostname-mismatch",
    "missing-client-certificate",
    "plaintext",
    "superuser-tcp",
)
_STORAGE = (
    "pki-dns-idempotent",
    "pki-cross-profile-rejected",
    "client-verify-full-fixed-dns",
    "invalid-client-endpoint:evil.invalid:5432",
    "invalid-client-endpoint:127.0.0.2:5432",
    "invalid-client-endpoint:postgres.ml-storage.svc.cluster.local:15439",
    "unexpected-password-file-rejected",
    "bootstrap-resource-uids",
    "bootstrap-volume-and-pod",
    "bootstrap-certificates",
    *_prefix("spec-fixture:", ("identity", "image", "sidecar", "host-network", "token")),
    "loaded-image",
    *(
        f"{role}:{check}"
        for role in ("ingestor", "curator", "publisher", "scorer", "promoter", "serving")
        for check in (
            *_CLIENT,
            "suite-complete",
            f"api-read-secrets:ml-{role}",
            "api-read-secrets:ml-storage",
            "api-read-secrets:ml-control",
            "api-create-privileged-pod",
        )
    ),
    "sql-probes-rolled-back",
    "clusterip-no-public-port",
    "network-denied:ml-train:trainer",
    "network-denied:ml-eval:evaluator",
    "network-denied:ml-publisher:default",
    "network-positive-same-endpoint",
    "dns-tcp-positive-control",
    "postgres-egress-dns-denied",
    "replacement-pod-same-volume",
    "persistent-object-bytes",
    "persistence-probe-cleaned",
    "actual-postgres-image",
)

# boundary_probe and both boundary qualifications. errno values are those of
# Linux CI. Invalid PID inputs are fixed repr() cases, distinct from witness paths.
_PROTECTED = (
    "/client/client.key",
    "/client/client.crt",
    "/client/connection.json",
    "/api/token",
    "/signer/key.pem",
    "/source/key.pem",
    "/source/client.key",
    "/app/.runtime/keys/evaluator.pem",
    "/app/.runtime/approved/holdout.json",
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "/var/run/docker.sock",
    "/etc/kubernetes/admin.conf",
    "/tmp/boundary-labels.json",
)
_ACCESS = (
    *(f"read-errno:{number}" for number in (2, 13, 1, 5)),
    "readable-is-not-denied",
    "empty-readable-is-not-denied",
    *(f"invalid-node-pid:{value!r}" for value in (True, 0, 1, -1, "123", 2**31)),
    "unique-paths",
    "modern-credentials-and-proc",
    *(
        f"{action}:{target}"
        for target in (
            "example.com:443",
            "127.0.0.1:443",
            "10.78.0.2:443",
            "10.79.0.2:22",
            "10.79.0.2:True",
            "::1:5432",
        )
        for action in ("invalid-target", "no-connect")
    ),
    "connected-is-not-denied",
    "bounded-connect",
    "timeout",
    "refused-is-not-denied",
    "observed-isolation-positive",
    *_prefix(
        "observed-isolation-denied:", ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace")
    ),
    *_prefix("observed-extra-container-denied:", ("initContainers", "ephemeralContainers")),
    "observed-node-pid-positive",
    *_prefix(
        "observed-node-pid-denied:",
        ("wrong-pod", "wrong-namespace", "not-running", "wrong-container", "invalid-pid"),
    ),
    "delete-wrong-uid-rejected",
    "delete-wrong-uid-preserves-resource",
    "witness-production-spec",
    "witness-node-pid-binding",
    "witness-positive-controls-before",
    *(
        f"{role}:{check}"
        for role in ("trainer", "evaluator")
        for check in (
            "completed",
            "pod-owner",
            "worker-spec",
            "unprivileged",
            "separate-pid-namespace",
            "complete-path-matrix",
            *_prefix("denied:", _PROTECTED),
            *_prefix("denied:/proc/witness/", ("mem", "environ", "cmdline")),
            *_prefix("denied:/proc/witness/root", _PROTECTED),
            "sql-network-denied",
            "api-network-denied",
            "witness-still-running",
        )
    ),
    "witness-completed",
    "witness-positive-controls-after",
    "private-ledger-unchanged",
    "owned-controller-specs-unchanged",
    *_cleanup(("ml-scorer", *_WORKERS), ("jobs", "pods", "configmaps")),
)

# prediction_protocol_qualification consumes each mutation four ways.
_PROTOCOL_MUTATIONS = (
    "wrong-version",
    "boolean-version",
    "legacy-version",
    "wrong-action",
    "wrong-batch",
    "wrong-model",
    "wrong-request",
    "extra-field",
    "missing-field",
    "missing-row",
    "extra-row",
    "reordered-rows",
    "duplicate-row",
    "row-type",
    "row-extra-field",
    "row-missing-score",
    "boolean-score",
    "nan-score",
    "inf-score",
    "negative-score",
    "large-score",
    "huge-integer-score",
    "string-score",
    "scan-extra-field",
    "scan-missing-field",
    "scan-format",
    "scan-policy",
    "scan-version",
    "scan-zero",
    "scan-boolean",
    "scan-oversized",
    "scan-unsupported",
    "scan-skipped",
    "scan-errors",
)
_PROTOCOL = (
    "scores-and-scan",
    "bound-evidence",
    "consume-once",
    "fresh-batch-id",
    "cross-batch-replay",
    "immutable-pending-request",
    *(
        label
        for name in _PROTOCOL_MUTATIONS
        for label in (
            name,
            f"{name}:burned-batch",
            f"before-signing:{name}",
            f"no-sign-or-publish:{name}",
        )
    ),
    "raw-text",
    "array-response",
    "response-byte-limit",
    "request-byte-limit",
    "model-type",
    "worker-score-count",
    "worker-request-byte-limit",
    *_prefix(
        "request-",
        (
            "version",
            "boolean-version",
            "action",
            "id",
            "short-id",
            "extra",
            "row-order",
            "row-count",
            "feature-range",
            "feature-type",
            "model-base64",
        ),
    ),
    "worker-request-bytes",
    "image-alias-reaches-resolver",
    "observed-digest-not-input-alias",
    "wrong-observed-image",
)

# authority_probe: the two successful batches and the 19 fault injections
# share four checks. Their terminal checks differ.
_NATIVE_MUTATIONS = (
    "raw-text",
    "extra-field",
    "missing-field",
    "missing-row",
    "extra-row",
    "reordered-rows",
    "duplicate-row",
    "boolean-score",
    "nan-score",
    "inf-score",
    "negative-score",
    "large-score",
    "oversized-response",
    "wrong-version",
    "wrong-batch",
    "wrong-model",
    "wrong-request",
    "unsupported-scan",
    "replayed-response",
)
_COMMON = (
    "image-bound",
    "features-without-labels-or-credentials",
    "real-worker-execution",
    "clean-output-before-injection",
)
_NEGATIVE = ("exact-rejection", "no-sign-or-write", "only-reservation-no-evaluation")
_POSITIVE = (
    "positive-only",
    "real-sign-and-write",
    "persisted-signature",
    "evaluation-and-reservation-only",
)
_OUTPUTS = (
    *(
        f"{name}:{check}"
        for name in ("positive-before", *_NATIVE_MUTATIONS, "positive-after")
        for check in _COMMON + (_NEGATIVE if name in _NATIVE_MUTATIONS else _POSITIVE)
    ),
    "all-native-batches-executed",
    "unique-worker-pods",
    "exact-positive-history-delta",
)

# authority_contract_qualification and authority_qualification.
_CONTRACTS = (
    *(
        f"{label}:{name}"
        for name in _NATIVE_MUTATIONS
        for label in ("fixture", "fixture-preserves-control")
    ),
    "combine-positive",
    "aggregate-case-observations",
    *_prefix(
        "aggregate:",
        (
            "missing-component",
            "unknown-component",
            "failed-component",
            "skipped-component",
            "empty-cases",
            "non-list-cases",
            "non-object-case",
            "duplicate-case",
            "failed-case",
            "blank-case",
            "stale-source",
            "wrong-image",
            "wrong-candidate",
            "wrong-model",
            "wrong-dataset",
            "wrong-policy",
        ),
    ),
    "cli-missing-prerequisites-replaces-stale-pass",
    *(
        f"cli-{reason}-invalidates-stale-pass"
        for reason in ("rejected", "io-failure", "unexpected-crash")
    ),
)
_INTEGRATION = (
    "parser-outside-privileged-scorer",
    "bounded-native-scorer-memory",
    *(
        f"positive-{i}:{check}"
        for i in range(2)
        for check in ("independent-persisted-signature", "subject-binding")
    ),
    "protected-data-and-releases-unchanged",
    "three-valid-evaluations-plus-spent-reservations-only",
    "profile-unchanged-through-gate",
    *_cleanup(_CONTROL_NAMESPACES, ("jobs", "pods", "configmaps")),
)

# isolation_native emits six unprefixed checks in addition to all runtime cases.
_TRAINING = (
    "M04-real-access-and-network-denials",
    "actual-candidate-not-fixture-or-approved-release",
    "deadline-enforced-during-inference",
    "oom-enforced-during-inference",
    "same-model-predictions-before-during-after",
    "serving-worker-not-restarted",
)
_ARTIFACTS = {
    "M04": ("isolation", "access", "controller", "storage", "authority", "isolation_qualification"),
    "M05": ("serving_qualification", "access", "isolation", "isolation_qualification"),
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

# Pre-measurement pins from an independent static expansion of the producer
# declarations. Pin the two sorted multisets separately, never the report bytes.
_PINS = {
    "M04": (
        "27c162627f3fa269632bff8b13abd9ff02161c8e76849854890817a337c0514a",
        "d5c74ba541a57526d37f4d6a9e7a3b4048331f3629e3b2522f86642eb8c2e802",
    ),
    "M05": (
        "96e7f388ff20b8df5f3ea1c9fa16f45f47c54a968a47c9fd56e41aa7235047f7",
        "6b5562d0485ae21696130d7f7a8094eb7f10020d06d7c696519dc668c3ac744e",
    ),
    "M20": (
        "60c822f03199a318bbd4bbb4d9de46ad8c6e392dbf9bd3342fb5e58cd6e9df71",
        "d31c961796ae54c0554a4fdd35fda7e62874207d83f9884414af3451d321568e",
    ),
}


def _names_digest(items):
    if not isinstance(items, (list, tuple)) or not all(isinstance(n, str) and n for n in items):
        raise Rejected("isolation-plan-invalid-names")
    if len(items) != len(set(items)):
        raise Rejected("isolation-plan-duplicate-name")
    return digest(canonical(sorted(items)))


def validate_names(gate, cases, artifacts):
    """Check exact IDs and artifact keys, including multiplicity, without running a producer."""
    if not isinstance(gate, str) or gate not in _PINS:
        raise Rejected("isolation-plan-gate")
    pair = _names_digest(cases), _names_digest(artifacts)
    if pair != _PINS[gate]:
        raise Rejected(f"isolation-plan-names:{gate}")
    return pair


def names(root):
    """Return the full name sequences for the reviewed CI profile, before measurements."""
    try:
        source = _source_pin(Path(root))
    except (OSError, SyntaxError, ValueError, RecursionError) as error:
        raise Rejected("isolation-plan-source-unavailable") from error
    if source != _SOURCE_PIN:
        raise Rejected("isolation-plan-source-changed")
    common = (
        *_prefix("isolation:", _RUNTIME),
        *_prefix("access:", _ACCESS),
        *_prefix("controller:", _CONTROLLER),
    )
    cases = {
        "M04": (*common, *_prefix("storage:", _STORAGE)),
        "M05": (*_TRAINING, *_prefix("runtime:", _RUNTIME)),
        "M20": (
            *common,
            *_prefix("protocol:", _PROTOCOL),
            *_prefix("outputs:", _OUTPUTS),
            *_prefix("contracts:", _CONTRACTS),
            *_prefix("gate:", _INTEGRATION),
        ),
    }
    return {"cases": cases, "artifacts": dict(_ARTIFACTS)}


def inventory(root):
    """Return only the three case and artifact digests expected by the M18 plan."""
    groups = names(root)
    if set(groups["cases"]) != set(_PINS) or set(groups["artifacts"]) != set(_PINS):
        raise Rejected("isolation-plan-incomplete")
    cases, artifacts = {}, {}
    for gate in _PINS:
        cases[gate], artifacts[gate] = validate_names(
            gate, groups["cases"][gate], groups["artifacts"][gate]
        )
    return {"cases": cases, "artifacts": artifacts}
