"""Link M06 and M10 to the original M05 authority without issuing a second proposal."""

from mlsecops import final_evidence as final
from mlsecops.contracts import decode, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_decision_criteria as decisions
from scripts import ci_isolation_campaign as isolation
from scripts import ci_promotion_campaign as promotion
from scripts import ci_repeat_campaign as repeat

RECEIPT = "evidence/ci-original-decisions.private.json"


def _originals(state, pins):
    require_fields(pins, ("M06", "M10"))
    for gate, pin in pins.items():
        final.pinned(safe_child(state, f"evidence/{gate}.json"), object_id(pin), final.LIMIT)


def capture(root, *, isolation_pin, repeat_pin):
    """Called after verified tracking and cluster shutdown, while producer SQL is live."""
    producer.hosted()
    state = root / ".runtime"
    final.need(not safe_child(state, RECEIPT).exists(), "decision-already-recorded")
    run = producer.run_owner()
    owner = isolation.resume(
        root,
        state,
        pin=object_id(isolation_pin),
        run_owner=run,
        source=producer.source(root, producer.IMAGE),
    )
    original = repeat.capture(root, pin=object_id(repeat_pin), owner=owner)
    final.same(original, repeat_pin, "decision-repeat")
    pins = dict(M06=original, M10=promotion.capture(root, owner=owner))
    _originals(state, pins)
    return producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1,
            run_owner=run,
            isolation_pin=isolation_pin,
            freeze_pin=owner["freeze_pin"],
            pins=pins,
            release_ready=False,
        ),
    )


def finish(root, plan, *, expected, isolation_pin, intake_pin, repeat_pin, receipt_pin):
    """Read only the exact two decisions, after successful intake and isolation replay."""
    producer.hosted()
    state = root / ".runtime"
    run = producer.run_owner()
    receipt = decode(final.pinned(safe_child(state, RECEIPT), object_id(receipt_pin)))
    origin = isolation._read(state, object_id(isolation_pin), run)
    final.same(origin["intake_pin"], object_id(intake_pin), "decision-intake")
    owner = origin["owner"]
    final.subset(
        receipt,
        dict(
            schema_version=1,
            run_owner=run,
            isolation_pin=isolation_pin,
            freeze_pin=owner["freeze_pin"],
            release_ready=False,
        ),
        "decision-owner",
    )
    pins = receipt["pins"]
    final.same(pins["M06"], object_id(repeat_pin), "decision-repeat")
    _originals(state, pins)
    return decisions.verify(root, state, owner=owner, pins=pins, plan=plan, expected=expected)
