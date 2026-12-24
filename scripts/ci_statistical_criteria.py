"""Recheck retained M08 and M09 against the pinned plan without new measurements."""

from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import m18_adversarial_retention as adversarial
from scripts import m18_combined_retention as combined
from scripts import m18_criteria as criteria

GATES = ("M08", "M09")


def verify(root, state, *, owner, pins, plan, expected):
    """Bind both originals to the verified serving freeze and return only case counts."""
    raw = canonical(plan)
    final.same(digest(raw), object_id(expected), "criteria-changed")
    plan = decode(raw, final.LIMIT)
    final.need(isinstance(plan, dict), "statistical-criteria-plan")
    owner, pins = decode(canonical([owner, pins]), final.LIMIT)
    require_fields(owner, combined.COMMON)
    require_fields(pins, GATES)
    for pin in pins.values():
        object_id(pin)
    final.need(pins["M08"] != pins["M09"], "statistical-duplicate-pin")
    final.same(owner["run_owner"], producer.run_owner(), "statistical-attempt")

    state = Path(state)
    retained = combined.serving.location(root, state / "ci-serving-native/retained")
    archive = combined.serving.location(root, state / "m18-adversarial-originals")
    final.need(
        not retained.is_relative_to(archive) and not archive.is_relative_to(retained),
        "statistical-overlap",
    )
    final.need(retained.is_dir() and archive.is_dir(), "statistical-archive")

    values, _ = combined._frozen_values(root, retained, owner)
    final.subset(
        plan,
        dict(
            schema_version=1,
            source_revision=values["source_revision"],
            source_fingerprint=values["source_fingerprint"],
        ),
        "statistical-criteria-source",
    )
    for gate in GATES:
        adversarial.replay(root, archive, values, gate, pins[gate])

    # Replay returns material counts. Reopen both original reports by their external pins.
    counts = {}
    for gate in GATES:
        report = decode(final.blob(archive, pins[gate], final.LIMIT))
        counts[gate] = criteria.compare(gate, report, plan)
    return counts
