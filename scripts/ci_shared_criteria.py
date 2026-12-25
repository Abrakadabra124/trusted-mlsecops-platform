"""Recheck the retained M11/M12 archive after cleanup without granting release authority."""

from mlsecops import final_evidence as final
from mlsecops.contracts import bounded_read, canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_consumer_native as consumer
from scripts import m18_criteria as criteria
from scripts import m18_shared_retention as retention


def verify(root, plan, *, expected, run_owner):
    """Reopen the same-job private packet and replay every retained object, offline."""
    final.same(digest(canonical(plan)), object_id(expected), "pre-run-criteria")
    state = safe_child(root, ".runtime")
    data = decode(bounded_read(safe_child(state, consumer.PRIVATE_PACKET)))
    final.same(data["schema_version"], 1, "shared-packet-version")
    final.same(data["authority"]["run_owner"], run_owner, "original-owner")
    final.same(data["cleanup"], {"cluster": True, "sql": True}, "shared-cleanup")
    final.need(data["release_ready"] is False, "non-authorizing")
    stored = data["retention"]
    receipt = data["receipt"]
    final.same(stored["replay"]["receipt"], receipt, "replayed-receipt")
    require_fields(receipt["reports"], retention.GATES)
    require_fields(data["reports"], retention.GATES)
    pins = {g: object_id(receipt["reports"][g]["report_sha256"]) for g in retention.GATES}
    authority = retention.authority(
        **data["authority"],
        report_pins=pins,
        actual_pin=object_id(receipt["actual_sha256"]),
        native_pin=object_id(receipt["native_sha256"]),
    )
    folder = safe_child(state, consumer.recovery.DIRECTORY)
    archive = safe_child(folder, "retained")
    replayed = retention.replay(
        root, archive, index_pin=object_id(stored["index_pin"]), **authority
    )
    final.need(replayed["release_ready"] is False, "shared-release")
    final.same(replayed, stored["replay"], "shared-archive-replay")

    counts = {}
    for gate, pin in pins.items():
        raw = final.pinned(safe_child(folder, gate + ".json"), pin)
        final.need(raw == final.blob(archive, pin), "original-bytes")
        report = decode(raw)
        final.same(report, data["reports"][gate], "original-report")
        counts[gate] = criteria.compare(gate, report, plan)
    return counts
