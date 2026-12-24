"""Keep the original M19 observations across producer shutdown, without release authority."""

from mlsecops import final_evidence as final
from mlsecops.contracts import decode, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_inventory_measure as measurement
from scripts import ci_inventory_replay as retention
from scripts import ci_isolation_campaign as isolation
from scripts import ci_serving_native as serving
from scripts.m18_inventory_retention import FIELDS

RECEIPT = "evidence/ci-original-inventory.private.json"


def _check(pins):
    require_fields(pins, set(FIELDS) - {"report"})
    for pin in pins.values():
        object_id(pin)


def start(root, *, isolation_pin):
    """Observe while the single original proposal and producer storage are live."""
    producer.hosted()
    state = root / ".runtime"
    final.need(not safe_child(state, RECEIPT).exists(), "inventory-repeat")
    run = producer.run_owner()
    owner = isolation.resume(
        root,
        state,
        pin=object_id(isolation_pin),
        run_owner=run,
        source=producer.source(root, producer.IMAGE),
    )
    measured = measurement.measure(root, owner=owner)
    _check(measured)
    return producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1,
            run_owner=run,
            isolation_pin=isolation_pin,
            freeze_pin=owner["freeze_pin"],
            measured=measured,
            release_ready=False,
        ),
    )


def finish(root, plan, *, expected, isolation_pin, intake_pin, receipt_pin):
    """Follow verified isolation and consumer cleanup, without reopening the live window."""
    producer.hosted()
    state = root / ".runtime"
    run = producer.run_owner()
    origin = isolation._read(state, object_id(isolation_pin), run)
    final.same(origin["intake_pin"], object_id(intake_pin), "inventory-origin")
    owner = origin["owner"]
    record = decode(final.pinned(safe_child(state, RECEIPT), object_id(receipt_pin)))
    measured = record["measured"]
    _check(measured)
    final.same(
        record,
        dict(
            schema_version=1,
            run_owner=run,
            isolation_pin=isolation_pin,
            freeze_pin=owner["freeze_pin"],
            measured=measured,
            release_ready=False,
        ),
        "inventory-receipt",
    )
    serving.offline_check(state, producer.source(root, producer.IMAGE), run)
    pins = retention.capture(root, owner=owner, measured=measured.copy())
    require_fields(pins, FIELDS)
    final.subset(pins, measured, "inventory-observations")
    return retention.verify(root, owner=owner, pins=pins, plan=plan, expected=expected)
