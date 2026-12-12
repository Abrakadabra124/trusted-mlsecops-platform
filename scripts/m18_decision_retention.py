"""Private, disjoint M06 and M10 objects. No service access or release authority."""

from mlsecops import final_evidence as final
from mlsecops import reproducibility_offline as repeat
from mlsecops.contracts import canonical, decode, digest, now, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import m18_promotion_replay as promotion
from scripts import m18_serving_retention as storage

REPEAT_FILES = (
    "native_campaign",
    "candidate_replay",
    "reproducibility_qualification",
    *(kind + ":" + name for name in repeat.NAMES for kind in ("model", "vector", "metadata")),
)


def _verify(gate, raw, values, freeze, keys, read):
    final.evidence_text(raw)
    report = decode(raw)
    final.need(raw == canonical(report) + b"\n", "decision-report-format")
    refs = report["artifact_hashes"]
    latest = final.timestamp(now())
    if gate == "M06":
        require_fields(refs, REPEAT_FILES)
        final.check_gate(gate, report, values, latest, digest(canonical(repeat.CASE_IDS)))
        # This invokes the ordinary six-run verifier, including the independent
        # candidate vector, all three manifests and tracking read-backs.
        final.primary(gate, report, read, values)
    else:
        final.same(gate, "M10", "decision-gate")
        require_fields(refs, ("actual_proposal_report", "promotion_primary"))
        final.same(
            refs["actual_proposal_report"],
            freeze["evidence/release-native.json"],
            "decision-proposal",
        )
        read(refs["actual_proposal_report"])
        promotion.verify_primary(report, read, values, freeze, keys, latest)


def capture(state, gate, pin, values, freeze, keys):
    """Run after the native reader has imported the original preimages into private CAS."""
    final.need(gate in ("M06", "M10"), "decision-export")
    report = final.published_report(state, gate, pin)
    raw = canonical(report) + b"\n"
    final.same(digest(raw), pin, "decision-pin")
    archive = safe_child(state, "m18-" + gate + "-originals")
    required = set()

    def read(ref):
        required.add(object_id(ref))
        return final.blob(state, ref)

    _verify(gate, raw, values, freeze, keys, read)
    # Copy only what the verifier consumed. Materialize the report last.
    for ref in sorted(required):
        storage.put(archive, final.blob(state, ref))
    storage.put(archive, raw)
    replay(archive, gate, pin, values, freeze, keys)
    return archive


def replay(archive, gate, pin, values, freeze, keys):
    """Read the report and every referenced byte strictly from this archive."""
    raw = final.blob(archive, pin)
    _verify(gate, raw, values, freeze, keys, lambda ref: final.blob(archive, ref))
    return pin
