"""Bind the two original decisions to the split producer and its signed inventory."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_decision_campaign as campaign
from scripts import ci_decision_criteria as decisions
from scripts import ci_isolation_campaign as isolation
from scripts import ci_original_controller as controller

RECEIPT = campaign.RECEIPT


def inputs(root, *, owner, isolation_pin, decision_pin):
    """Derive both archive paths locally. Neither path can come from the receipt."""
    state = safe_child(root, ".runtime")
    require_fields(owner, decisions.combined.COMMON)
    record = controller._receipt(state, RECEIPT, decision_pin)
    binding = dict(
        schema_version=1,
        run_owner=owner["run_owner"],
        freeze_pin=object_id(owner["freeze_pin"]),
        isolation_pin=object_id(isolation_pin),
        release_ready=False,
    )
    require_fields(record, (*binding, "pins"))
    final.subset(record, binding, "split-decisions-owner")
    pins = record["pins"]
    require_fields(pins, decisions.GATES)
    refs = (decision_pin, isolation_pin, owner["freeze_pin"], *pins.values())
    final.need(len({object_id(pin) for pin in refs}) == len(refs), "split-decisions-reuse")
    return dict(
        repeat_archive=safe_child(state, campaign.repeat.STORE),
        repeat_pin=pins["M06"],
        promotion_archive=safe_child(state, campaign.promotion.STORE),
        promotion_pin=pins["M10"],
        producer_decision_pin=decision_pin,
    )


def verify(root, state, *, run_owner, source, plan, isolation_pin, decision_pin):
    """Verify before publication and after producer shutdown, without a serving import."""
    producer.hosted()
    final.need(state == safe_child(root, ".runtime"), "split-decisions-state")
    final.same(run_owner, producer.run_owner(), "split-decisions-run")
    require_fields(source, producer.transfer.delivery.SOURCE)
    original = isolation._read(state, isolation_pin, run_owner)
    owner = original["owner"]
    final.subset(owner["expected"], source, "split-decisions-source")
    options = inputs(root, owner=owner, isolation_pin=isolation_pin, decision_pin=decision_pin)
    pins = dict(M06=options["repeat_pin"], M10=options["promotion_pin"])
    archives = dict(M06=options["repeat_archive"], M10=options["promotion_archive"])
    left, right = archives.values()
    final.need(
        not left.is_relative_to(right) and not right.is_relative_to(left),
        "split-decisions-overlap",
    )
    campaign._originals(state, pins)
    values, _ = bridge._fresh(root, state, owner)
    keys_path = safe_child(state, "trusted-keys.json")
    keys_pin = owner["freeze"]["trusted-keys.json"]
    keys = decode(final.pinned(keys_path, keys_pin))
    # The isolated publisher already pinned this plan before its exclusive claim.
    inventory = decode(canonical(plan), final.LIMIT)
    decisions._replay(archives, owner, pins, inventory, values, keys)
    final.same(plan, inventory, "split-decisions-plan")
    campaign._originals(state, pins)
    for name, ref in (
        ("trusted-keys.json", keys_pin),
        (isolation.RECEIPT, isolation_pin),
        (RECEIPT, decision_pin),
    ):
        final.pinned(safe_child(state, name), ref)
