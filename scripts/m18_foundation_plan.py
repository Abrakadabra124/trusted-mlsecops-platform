"""Pre-register the M01-M03 portion of M18 from reviewed policies alone."""

from pathlib import Path

from mlsecops.contracts import Rejected, canonical, digest, read_json, require_fields

# Pin the canonical policies, including reasons, independently of the supplied root.
# Changing an outcome and resealing its component must require a new source review.
_INTAKE_PIN = "339a6983257d46ddbfe4193ccd399591bcd4733cc18ccab3bb19c25c46544aaa"
_INTEGRITY_PIN = "3bff1ef1602e5fb70d415e246e8ee54a41802e43f78dc58dd7a13e54d21adb67"
_COMPONENTS = ("filesystem", "storage", "pipeline")
_INTEGRATION = (
    "integration:approved-sql-hashes-unchanged",
    "integration:idempotent-sql-publication",
)
_ARTIFACTS = {
    "M01": ("foundation_qualification",),
    "M02": ("data_qualification",),
    "M03": (*_COMPONENTS, "integrity_qualification"),
}


def _names_digest(names):
    return digest(canonical(sorted(names)))


def _integrity(policies):
    pins = read_json(policies / "m18-integrity.json")
    outcomes = read_json(policies / "m18-integrity-outcomes.json")
    require_fields(pins, (*_COMPONENTS, "case_inventory"))
    require_fields(outcomes, _COMPONENTS)

    # Match verify_integrity's component-local IDs and [expected, actual] pairs.
    # The two integration values are bound to the candidate only during replay.
    names = list(_INTEGRATION)
    for group in _COMPONENTS:
        pairs = outcomes[group]
        if not isinstance(pairs, dict) or digest(canonical(pairs)) != pins[group]:
            raise Rejected(f"M03-{group}-outcomes")
        names.extend(f"{group}:{name}" for name in pairs)

    cases = _names_digest(names)
    if cases != pins["case_inventory"]:
        raise Rejected("M03-case_inventory-mismatch")
    if digest(canonical(pins)) != _INTEGRITY_PIN:
        raise Rejected("M03-integrity-policy-changed")

    rejections = {
        f"{group}:{name}": actual
        for group, pairs in outcomes.items()
        for name, (expected, actual) in pairs.items()
        if expected == "reject"
    }
    return cases, rejections


def inventory(root):
    """Return fresh M18 case and artifact digests and exact M02/M03 rejection reasons."""
    policies = Path(root) / "policies"
    intake = read_json(policies / "m18-foundation-intake.json")
    require_fields(intake, ("M01", "M02"))
    if digest(canonical(intake)) != _INTAKE_PIN:
        raise Rejected("M01-M02-foundation-intake-policy-changed")

    cases = {gate: _names_digest(rows) for gate, rows in intake.items()}
    cases["M03"], integrity_rejections = _integrity(policies)
    return {
        "cases": cases,
        "artifacts": {gate: _names_digest(keys) for gate, keys in _ARTIFACTS.items()},
        "rejections": {
            "M02": {name: value for name, value in intake["M02"].items() if value is not True},
            "M03": integrity_rejections,
        },
    }
