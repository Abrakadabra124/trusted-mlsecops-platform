"""Check the four retained isolation reports against pre-registered M18 criteria."""

from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields
from mlsecops.storage import object_id
from scripts import m18_criteria as criteria
from scripts import m18_isolation_retention as isolation


def verify(root, archive, *, pins, values, proposal, plan, expected):
    """Replay original evidence and return only the verified case counts."""
    raw = canonical(plan)
    final.same(digest(raw), object_id(expected), "criteria-changed")
    plan = decode(raw, final.LIMIT)
    final.subset(
        plan,
        dict(
            schema_version=1,
            source_revision=values["source_revision"],
            source_fingerprint=values["source_fingerprint"],
        ),
        "isolation-criteria-source",
    )
    require_fields(pins, isolation.GATES)
    originals = pins.copy()
    archive = Path(archive)
    replayed = isolation.replay(root, archive, pins=pins, values=values, proposal=proposal)
    final.same(replayed, originals, "isolation-criteria-replay")

    # Reopen by the caller's original pins even after semantic replay succeeds.
    counts = {}
    for gate in isolation.GATES:
        report = decode(final.blob(archive, originals[gate], final.LIMIT))
        counts[gate] = criteria.compare(gate, report, plan)
    return counts
