"""Bind M08 and M09 before proposal creation, then retain their originals after cleanup."""

from mlsecops import final_evidence as final
from mlsecops.contracts import decode, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_isolation_campaign as isolation
from scripts import ci_statistical_criteria as checks
from scripts import ci_statistical_measure as measurement
from scripts import m18_adversarial_retention as archive
from scripts import m18_combined_retention as combined

RECEIPT = "evidence/ci-original-statistical.private.json"


def _originals(state, pins):
    require_fields(pins, checks.GATES)
    final.need(pins["M08"] != pins["M09"], "statistical-duplicate-pin")
    for gate, pin in pins.items():
        final.pinned(safe_child(state, f"evidence/{gate}.json"), object_id(pin), 16 * final.LIMIT)


def start(root, *, intake_pin):
    producer.hosted()
    state = root / ".runtime"
    final.need(not safe_child(state, RECEIPT).exists(), "statistical-repeat")
    run = producer.run_owner()
    pins = measurement.measure(root, intake_pin=object_id(intake_pin))
    _originals(state, pins)
    return producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1, run_owner=run, intake_pin=intake_pin, pins=pins, release_ready=False
        ),
    )


def finish(root, plan, *, expected, intake_pin, isolation_pin, receipt_pin):
    """Use the serving snapshot already checked by isolation.finish, never the reports as authority."""
    producer.hosted()
    state = root / ".runtime"
    run = producer.run_owner()
    record = decode(final.pinned(safe_child(state, RECEIPT), object_id(receipt_pin)))
    pins = record["pins"]
    final.same(
        record,
        dict(
            schema_version=1,
            run_owner=run,
            intake_pin=object_id(intake_pin),
            pins=pins,
            release_ready=False,
        ),
        "statistical-attempt",
    )
    origin = isolation._read(state, object_id(isolation_pin), run)
    final.same(origin["intake_pin"], intake_pin, "statistical-intake")
    _originals(state, pins)
    owner = origin["owner"]
    retained = combined.serving.location(root, state / "ci-serving-native/retained")
    values, _ = combined._frozen_values(root, retained, owner)
    target = safe_child(state, archive.STORE)
    final.need(not target.exists(), "statistical-existing-archive")
    for gate in checks.GATES:
        archive.retain(root, state, values, gate, pins[gate], archive=target)
    return checks.verify(root, state, owner=owner, pins=pins, plan=plan, expected=expected)
