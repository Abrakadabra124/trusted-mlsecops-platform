"""Pre-register M18 decision, evaluation, recovery and security contracts.

The combined delivery profile needs all four M19 fleet journals and both M22
challenges. No runtime, reviewer results or report files define these names.
"""

from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops import inventory_fleet
from mlsecops.contracts import canonical, digest
from scripts import absolute_poisoning as absolute
from scripts import controller_intake
from scripts import m18_adversarial_retention as adversarial
from scripts import m18_canary_retention as canary
from scripts import m18_decision_retention as decisions
from scripts import m18_inventory_retention as fleet
from scripts import m18_recovery_retention as recovery
from scripts import m18_security_retention as security
from scripts import promotion_gate_native as promotion


def names_pin(names):
    final.need(
        bool(names)
        and all(type(name) is str and name.strip() and "_FailedTest" not in name for name in names),
        "delivery-criterion",
    )
    final.same(len(names), len(set(names)), "delivery-duplicate")
    return digest(canonical(sorted(names)))


def _prefixed(groups):
    return [f"{section}:{name}" for section, names in groups.items() for name in names]


def criteria(root):
    """Return case IDs and artifact keys in the full, common-candidate profile."""
    final.need(Path(root).resolve() == Path(__file__).resolve().parents[1], "delivery-plan-root")
    intake = controller_intake.component_cases()
    matrix = [c["id"] for c in absolute.matrix()]
    final.same(len(matrix), 42, "delivery-challenge-matrix")
    return {
        "M06": (decisions.repeat.CASE_IDS, decisions.REPEAT_FILES),
        "M07": (
            [*_prefixed(final.evaluation_cases()), "signed-materials-reconciliation"],
            (
                "candidate_record",
                "metadata",
                "manifest",
                "signed_evaluation",
                "reservation",
                "contracts",
                "native",
                "budget",
                "evaluation_gate",
            ),
        ),
        **{
            gate: (
                adversarial.case_inventory(root, gate),
                (
                    final.PRIMARY[gate],
                    "campaign",
                    "primary_materials",
                    "contracts",
                    "candidate_binding",
                ),
            )
            for gate in adversarial.NAMES
        },
        "M10": (
            (
                "actual-signed-proposal",
                "actual-candidate-denied",
                "actual-signed-denials-delivered",
                "actual-durable-sequence",
                *("controlled-" + k for k in promotion.NEGATIVES),
                "controlled-recorded-sequence",
                "controlled-repeat-same-request",
            ),
            ("actual_proposal_report", "promotion_primary"),
        ),
        "M16": (
            ["M16-" + name for name in canary.CASES],
            (
                "proposal_packet",
                "traffic_packet",
                "rollback_packet",
                "method_materials",
                "traffic_rows",
                "stable_journal",
                "candidate_journal",
                "candidate_source",
            ),
        ),
        "M17": (
            ["M17-" + name for name in recovery.recovery_gate.CASES],
            (
                "recovery_packet",
                "backup_id",
                "daily_inventory",
                "demo",
                "public_keys",
                "proposal_packet",
                "method_materials",
                "golden_features",
                "controlled_approval",
                "controlled_selection",
                "revoked_approver",
            ),
        ),
        "M19": (
            ["M19-" + name for name in fleet.CASES],
            (
                "primary",
                "proposal",
                "methods",
                "storage_marker",
                "graph",
                "snapshot",
                "inventory_source",
                "traffic_rows",
                "candidate_journal",
                "stable_journal",
                "candidate_source",
                "controlled_rollback",
                "promotion_denials",
                "demo",
                "public_keys",
                "proposal_packet",
                "source_trust",
                "delivery_source",
                "fleet_inputs",
                "fleet",
                *(role + "_fleet_journal" for role in inventory_fleet.ROLES),
            ),
        ),
        "M21": (
            [
                *_prefixed(intake),
                "signed-materials-reconciliation",
                "scoped-controller-native-intake-matrix",
            ],
            (*intake, "intake_gate", "controller_capture"),
        ),
        "M22": (
            [*matrix, "review-label-flip", "review-backdoor"],
            (
                "absolute-poisoning_gate",
                "primary_materials",
                "review_intake",
                "review_primary",
                "review_observations",
                "review_decision",
            ),
        ),
    }


def inventory(root):
    """Produce only criteria. The reviewer and the image policy are independent inputs."""
    entries = criteria(root)
    cases = {gate: names_pin(rows) for gate, (rows, _) in entries.items()}
    artifacts = {gate: names_pin(keys) for gate, (_, keys) in entries.items()}
    cases["M23"] = security.case_inventory(root)
    artifacts["M23"] = security.artifact_inventory()
    return dict(cases=cases, artifacts=artifacts)
