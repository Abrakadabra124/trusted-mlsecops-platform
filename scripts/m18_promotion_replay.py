"""Reopen the original M10 decision and its signed denial receipts with storage offline."""

import re
from decimal import Decimal

from mlsecops import final_evidence as evidence
from mlsecops import release_bundle, release_policy
from mlsecops.contracts import canonical, decode, digest, now, safe_child
from mlsecops.storage import object_id
from scripts import promotion_gate_native as promotion


def unchanged_denial(record, reason):
    evidence.same(record["reason"], reason, "promotion-denial-reason")
    evidence.same(
        record["cli"], {"status": "rejected", "release_ready": False}, "promotion-denial-cli"
    )
    for field in ("after_parent", "after"):
        evidence.same(record[field], record["before"], "promotion-denial-history")


def verify_refusal(record, proposal):
    unchanged_denial(record, "release_assurance_required")
    evidence.same(record["request"]["proposal_reference"], proposal, "promotion-denial-proposal")
    evidence.same(record["before"]["events"], [], "promotion-initial-events")
    evidence.same(
        record["before"]["head"],
        dict(environment=promotion.ENV, sequence=0, request_sha256=None, release_ready=False),
        "promotion-initial-state",
    )
    promotion.check_audit(
        record["audit"],
        registry_root=record["registry_root"],
        registry_pin=record["registry_pin"],
        proposal=proposal,
        windows=record["windows"],
    )


def verify_control(control):
    """Check the separate signed control against its own request and approval window."""
    request, selection, proof = (control[k] for k in ("request", "selection", "proof"))
    evidence.same(
        digest(canonical(control["proposal"])), request["proposal_reference"], "controlled-proposal"
    )
    policy = release_policy.verify_policy(
        proof["policy_envelope"],
        trusted_root=control["trusted_root"],
        expected_policy=selection["policy_sha256"],
        environment=promotion.ENV,
        clock=selection["issued_at"],
    )
    roles = policy["identities"]
    manifest = release_bundle.index(control["proposal"], roles["publisher"]["public_key"])
    evidence.same(digest(canonical(manifest)), control["subject"], "controlled-manifest")
    approval = release_policy.checked(
        proof["approval_envelope"], "release-approval", roles["approver"]["public_key"]
    )
    evidence.subset(
        selection,
        dict(
            environment=promotion.ENV,
            subject_sha256=approval["subject_sha256"],
            issued_at=approval["issued_at"],
            expires_at=approval["expires_at"],
        ),
        "controlled-selection",
    )
    issued, expires = release_policy.window(approval, selection["issued_at"], maximum=3600)
    evidence.same(proof["decision"]["expires_at"], expires, "controlled-deadline")
    # check_transition has already established a single identical committed/retried event.
    # Compare the recorded SQL microseconds directly against the integer bounds.
    # This matches the server's whole-second check without rounding to a float.
    epoch = control["committed"]["events"][0].get("epoch")
    evidence.need(
        isinstance(epoch, str)
        and re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{6})?", epoch) is not None
        and issued <= Decimal(epoch) < expires,
        "controlled-event-time",
    )


def verify_primary(report, obj, values, freeze, keys, latest):
    refs = report["artifact_hashes"]
    evidence.same(
        sorted(refs), ["actual_proposal_report", "promotion_primary"], "promotion-artifacts"
    )
    evidence.same(
        refs["actual_proposal_report"], freeze["evidence/release-native.json"], "promotion-source"
    )
    packet = decode(obj(refs["promotion_primary"]))
    evidence.same(
        packet["actual"]["request"],
        dict(
            schema_version=1,
            proposal_reference=values["proposal_reference"],
            policy_reference=values["policy_reference"],
            assurance_reference=None,
            approval_reference=None,
        ),
        "actual-denial-request",
    )
    evidence.subset(
        packet,
        dict(actual_subject=values["release_subject"], actual_model=values["model"]),
        "promotion-subject",
    )
    for field, reference in (
        ("actual_policy", "policy_reference"),
        ("actual_proposal", "proposal_reference"),
    ):
        evidence.same(digest(canonical(packet[field])), values[reference], field)
    control = packet["controlled"]
    evidence.need(
        object_id(control["subject"]) != values["release_subject"]
        and object_id(control["request"]["proposal_reference"]) != values["proposal_reference"],
        "controlled-subject",
    )
    outcomes = {
        "actual-signed-proposal": values["release_subject"],
        "actual-candidate-denied": "release_assurance_required",
        "actual-signed-denials-delivered": 2,
        "actual-durable-sequence": 0,
        **{"controlled-" + k: v for k, v in promotion.NEGATIVES.items()},
        "controlled-recorded-sequence": 1,
        "controlled-repeat-same-request": control["first"]["request_sha256"],
    }
    evidence.check_gate("M10", report, values, latest, digest(canonical(sorted(outcomes))))
    # Full snapshots include externally verified descriptor times. The digest-only
    # contract has just the proposal report. Expiry bounds capture, not later replay.
    if "trusted-keys.json" in freeze or "proposal_expires_at" in values:
        started = evidence.timestamp(report["started_at"]).timestamp()
        evidence.need(
            release_policy.integer(values.get("proposal_issued_at"))
            <= started
            < release_policy.integer(values.get("proposal_expires_at")),
            "promotion-proposal-window",
        )
    evidence.same({c["id"]: c["actual"] for c in report["cases"]}, outcomes, "promotion-cases")
    evidence.subset(
        packet,
        dict(
            schema_version=1,
            scope=promotion.SCOPE,
            source={k: values[k] for k in ("source_revision", "source_fingerprint", "image_id")},
            input_files=freeze,
            actual_policy_root=keys["trust"],
        ),
        "promotion-frozen-materials",
    )
    verify_refusal(packet["actual"], values["proposal_reference"])
    evidence.same(
        sorted(control["negatives"]), sorted(promotion.NEGATIVES), "promotion-control-inventory"
    )
    for case, reason in promotion.NEGATIVES.items():
        denial = control["negatives"][case]
        unchanged_denial(denial, reason)
        if case == "foreign-environment-replay":
            evidence.need(
                release_policy.name(denial.get("environment")) != promotion.ENV,
                "promotion-foreign-environment",
            )
            evidence.same(denial.get("request"), control["request"], "promotion-foreign-request")
        elif case == "missing-approval":
            evidence.same(denial.get("environment"), promotion.ENV, "promotion-local-environment")
            evidence.same(
                denial.get("request"),
                {**control["request"], "approval_reference": None},
                "promotion-missing-approval",
            )
    promotion.check_transition(
        *(
            control[k]
            for k in (
                "request",
                "subject",
                "before",
                "first",
                "committed",
                "retry",
                "repeated",
                "selection",
                "proof",
            )
        )
    )
    verify_control(control)
    evidence.same(
        report["metrics"],
        dict(
            checks=len(outcomes),
            actual_release_authorization="inconclusive",
            actual_sequence=0,
            controlled_sequence=1,
            controlled_negative_cases=len(promotion.NEGATIVES),
        ),
        "promotion-metrics",
    )


def verify(state, values, freeze, keys, pin):
    report = evidence.published_report(state, "M10", pin)
    refs = report["artifact_hashes"]
    paths = {
        "promotion_primary": "evidence/M10-promotion-primary.json",
        "actual_proposal_report": "evidence/release-native.json",
    }
    materials = {
        refs[k]: evidence.pinned(safe_child(state, path), refs[k]) for k, path in paths.items()
    }
    verify_primary(report, materials.__getitem__, values, freeze, keys, evidence.timestamp(now()))
    for raw in materials.values():
        evidence.retain(state, raw)
