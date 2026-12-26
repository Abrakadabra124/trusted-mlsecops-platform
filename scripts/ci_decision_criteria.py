"""Recheck archived M06 and M10 decisions after cleanup. Never grant release authority."""

from itertools import combinations
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import m18_combined_retention as combined
from scripts import m18_criteria as criteria
from scripts import m18_decision_retention as decisions

GATES = ("M06", "M10")


def verify(root, state, *, owner, pins, plan, expected):
    """Use the previously verified serving archive and return only checked case counts."""
    raw = canonical(plan)
    final.same(digest(raw), object_id(expected), "criteria-changed")
    plan = decode(raw, final.LIMIT)
    final.need(isinstance(plan, dict), "decision-criteria-plan")
    owner, pins = decode(canonical([owner, pins]), final.LIMIT)
    require_fields(owner, combined.COMMON)
    require_fields(pins, GATES)
    for pin in pins.values():
        object_id(pin)
    final.same(owner["run_owner"], producer.run_owner(), "decision-attempt")

    state = Path(state)
    retained = combined.serving.location(root, state / "ci-serving-native/retained")
    archives = {
        gate: combined.serving.location(root, state / f"m18-{gate}-originals") for gate in GATES
    }
    locations = (retained, *archives.values())
    for a, b in combinations(locations, 2):
        final.need(not a.is_relative_to(b) and not b.is_relative_to(a), "decision-overlap")
    final.need(all(path.is_dir() for path in locations), "decision-archive")

    values, keys = combined._frozen_values(root, retained, owner)
    return _replay(archives, owner, pins, plan, values, keys)


def _replay(archives, owner, pins, plan, values, keys):
    """Both callers establish the freeze and disjoint archive roots independently."""
    require_fields(archives, GATES)
    final.subset(
        plan,
        dict(
            schema_version=1,
            source_revision=values["source_revision"],
            source_fingerprint=values["source_fingerprint"],
        ),
        "decision-criteria-source",
    )
    for gate, archive in archives.items():
        verified = decisions.replay(archive, gate, pins[gate], values, owner["freeze"], keys)
        final.same(verified, pins[gate], "decision-criteria-replay")

    # Reopen both reports by the original caller pins after both semantic checks.
    counts = {}
    for gate, archive in archives.items():
        report = decode(final.blob(archive, pins[gate], final.LIMIT))
        counts[gate] = criteria.compare(gate, report, plan)
    return counts
