"""Bind M19 observations to the original stopped producer, then replay them offline."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_inventory_campaign as campaign
from scripts import ci_inventory_replay as replay
from scripts import ci_original_controller as controller
from scripts import shared_serving_receipt as receipt

RECEIPT = "evidence/ci-original-inventory-archive.private.json"
start = campaign.start


def _context(owner, isolation_pin, offline_pin, criteria_sha256):
    return dict(
        schema_version=1,
        run_owner=owner["run_owner"],
        freeze_pin=object_id(owner["freeze_pin"]),
        isolation_pin=object_id(isolation_pin),
        offline_pin=object_id(offline_pin),
        criteria_sha256=object_id(criteria_sha256),
        status="inconclusive",
        release_ready=False,
    )


def _measurements(state, context, measurement_pin):
    record = controller._receipt(state, campaign.RECEIPT, object_id(measurement_pin))
    wanted = {
        k: context[k]
        for k in ("schema_version", "run_owner", "isolation_pin", "freeze_pin", "release_ready")
    }
    require_fields(record, (*wanted, "measured"))
    final.subset(record, wanted, "original-inventory-origin")
    measured = record["measured"]
    campaign._check(measured)
    return measured


def _pins(pins, measured, context, measurement_pin):
    require_fields(pins, replay.retention.FIELDS)
    final.subset(pins, measured, "original-inventory-observations")
    refs = [context[k] for k in ("freeze_pin", "isolation_pin", "offline_pin", "criteria_sha256")]
    refs.extend([measurement_pin, *pins.values()])
    final.need(len({object_id(p) for p in refs}) == len(refs), "original-inventory-distinct")


def inputs(root, *, owner, isolation_pin, inventory_pin, offline_pin, criteria_sha256):
    """Open only local, fixed names. The signed receipt pins both the report and live measurements."""
    state = safe_child(root, ".runtime")
    context = _context(owner, isolation_pin, offline_pin, criteria_sha256)
    record = controller._receipt(state, RECEIPT, object_id(inventory_pin))
    require_fields(record, (*context, "measurement_pin", "pins", "count"))
    final.subset(record, context, "original-inventory-owner")
    live = record["measurement_pin"]
    measured = _measurements(state, context, live)
    pins = record["pins"]
    _pins(pins, measured, context, live)
    archive = safe_child(state, replay.retention.STORE)
    report = decode(final.blob(archive, pins["report"], final.LIMIT))
    count = record["count"]
    final.need(type(count) is int and 0 < count == len(report["cases"]), "original-inventory-cases")
    # Reading the report must not conceal a replacement of either issuer receipt.
    for name, pin in ((campaign.RECEIPT, live), (RECEIPT, inventory_pin)):
        final.pinned(safe_child(state, name), pin)
    return dict(
        inventory_archive=archive, inventory_pins=pins, producer_inventory_pin=inventory_pin
    )


def _original(root, state, owner, context):
    producer.hosted()
    final.need(safe_child(root, ".runtime") == state, "original-inventory-state")
    prior = campaign.isolation._read(state, context["isolation_pin"], producer.run_owner())
    final.same(prior["owner"], owner, "original-inventory-freeze")
    bridge._fresh(root, state, owner)
    final.same(receipt.offline_pin(state), context["offline_pin"], "original-inventory-stopped")


def _check(root, state, owner, context, plan, measurement_pin, pins):
    """M17 independently checks both stops around this operation. Never require a future serving job."""
    criteria = context["criteria_sha256"]
    counts = replay.verify(root, owner=owner, pins=pins.copy(), plan=plan, expected=criteria)
    require_fields(counts, ("M19",))
    count = counts["M19"]
    final.need(type(count) is int and count > 0, "original-inventory-count")
    final.same(digest(canonical(plan)), criteria, "original-inventory-plan")
    final.pinned(safe_child(state, replay.REPORT), pins["report"])
    final.pinned(safe_child(state, campaign.RECEIPT), measurement_pin)
    final.pinned(safe_child(state, campaign.isolation.RECEIPT), context["isolation_pin"])
    final.same(receipt.offline_pin(state), context["offline_pin"], "original-inventory-restart")
    return count


def finish(root, state, *, owner, plan, isolation_pin, measurement_pin, offline_pin):
    """Capture once between verified M17 shutdown and producer cleanup."""
    final.need(not safe_child(state, RECEIPT).exists(), "original-inventory-repeat")
    plan = decode(canonical(plan), final.LIMIT)
    context = _context(owner, isolation_pin, offline_pin, digest(canonical(plan)))
    _original(root, state, owner, context)
    measured = _measurements(state, context, measurement_pin)
    pins = replay.capture(root, owner=owner, measured=measured.copy())
    _pins(pins, measured, context, measurement_pin)
    count = _check(root, state, owner, context, plan, measurement_pin, pins)
    record = dict(**context, pins=pins, measurement_pin=measurement_pin, count=count)
    return dict(receipt_pin=producer.put(state, RECEIPT, record), plan=plan)


def _readback(root, state, owner, plan, isolation_pin, offline_pin, inventory_pin):
    context = _context(owner, isolation_pin, offline_pin, digest(canonical(plan)))
    _original(root, state, owner, context)
    record = controller._receipt(state, RECEIPT, inventory_pin)
    options = inputs(
        root,
        owner=owner,
        isolation_pin=isolation_pin,
        inventory_pin=inventory_pin,
        offline_pin=offline_pin,
        criteria_sha256=context["criteria_sha256"],
    )
    count = _check(
        root, state, owner, context, plan, record["measurement_pin"], options["inventory_pins"]
    )
    final.same(count, record["count"], "original-inventory-replay")
    final.pinned(safe_child(state, RECEIPT), inventory_pin)


def recheck(root, state, *, owner, proof, offline_pin):
    require_fields(proof, ("receipt_pin", "plan"))
    pin = object_id(proof["receipt_pin"])
    record = controller._receipt(state, RECEIPT, pin)
    _readback(root, state, owner, proof["plan"], record["isolation_pin"], offline_pin, pin)


def verify(root, state, *, source, run_owner, plan, isolation_pin, inventory_pin, offline_pin):
    """Final independent owner and candidate check before signing the original publisher tip."""
    final.same(run_owner, producer.run_owner(), "original-inventory-run")
    require_fields(source, producer.transfer.delivery.SOURCE)
    owner = campaign.isolation._read(state, isolation_pin, run_owner)["owner"]
    final.subset(owner["expected"], source, "original-inventory-source")
    _readback(root, state, owner, plan, isolation_pin, offline_pin, inventory_pin)
