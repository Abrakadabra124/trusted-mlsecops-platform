"""Bind pre-proposal statistical observations to the isolated producer and its original freeze."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_statistical_campaign as campaign
from scripts import m18_adversarial_retention as archive
from scripts import m18_criteria as criteria

RECEIPT = "evidence/ci-original-statistical-archive.private.json"


def _original(root, state, *, isolation_pin, statistical_pin, run_owner, source, plan):
    producer.hosted()
    final.same(run_owner, producer.run_owner(), "statistical-owner")
    final.need(safe_child(root, ".runtime") == state.resolve(), "statistical-state")
    final.need(object_id(statistical_pin) != object_id(isolation_pin), "statistical-receipts")
    initial = campaign.isolation._read(state, isolation_pin, run_owner)
    owner = initial["owner"]
    final.subset(owner["expected"], source, "statistical-source")
    record = decode(final.pinned(safe_child(state, campaign.RECEIPT), statistical_pin))
    pins = record["pins"]
    final.same(
        record,
        dict(
            schema_version=1,
            run_owner=run_owner,
            intake_pin=object_id(initial["intake_pin"]),
            pins=pins,
            release_ready=False,
        ),
        "statistical-issuer",
    )
    campaign._originals(state, pins)
    files = {campaign.RECEIPT: statistical_pin}
    for gate, pin in pins.items():
        filename = f"evidence/{gate}.json"
        report = decode(final.pinned(safe_child(state, filename), pin))
        criteria.compare(gate, report, plan)
        files[filename] = pin
    return owner, pins, files


def preflight(root, state, *, isolation_pin, statistical_pin, run_owner, source, plan):
    _, _, files = _original(
        root,
        state,
        isolation_pin=isolation_pin,
        statistical_pin=statistical_pin,
        run_owner=run_owner,
        source=source,
        plan=plan,
    )
    return files


def _bound(root, state, owner, plan, isolation_pin, statistical_pin):
    source = {k: owner["expected"][k] for k in producer.transfer.delivery.SOURCE}
    previous, pins, _ = _original(
        root,
        state,
        isolation_pin=isolation_pin,
        statistical_pin=statistical_pin,
        run_owner=owner["run_owner"],
        source=source,
        plan=plan,
    )
    final.same(previous, owner, "statistical-frozen-identity")
    values, _ = bridge._fresh(root, state, owner)
    return values, dict(
        schema_version=1,
        status="inconclusive",
        release_ready=False,
        run_owner=owner["run_owner"],
        freeze_pin=object_id(owner["freeze_pin"]),
        criteria_sha256=digest(canonical(plan)),
        isolation_pin=isolation_pin,
        statistical_pin=statistical_pin,
        pins=pins,
    )


def _verify(root, target, values, pins, plan):
    counts = {}
    for gate in campaign.checks.GATES:
        pin = pins[gate]
        archive.replay(root, target, values, gate, pin)
        report = decode(final.blob(target, pin, final.LIMIT))
        counts[gate] = criteria.compare(gate, report, plan)
    return counts


def capture(root, state, *, owner, plan, isolation_pin, statistical_pin):
    """Retain after M05. No new proposal or post-measurement thresholds."""
    plan = decode(canonical(plan), final.LIMIT)
    target = safe_child(state, archive.STORE)
    final.need(
        not target.exists() and not safe_child(state, RECEIPT).exists(), "statistical-repeat"
    )
    values, binding = _bound(root, state, owner, plan, isolation_pin, statistical_pin)
    pins = binding["pins"]
    for gate in campaign.checks.GATES:
        archive.retain(root, state, values, gate, pins[gate], archive=target)
    counts = _verify(root, target, values, pins, plan)
    pin = producer.put(state, RECEIPT, dict(**binding, counts=counts))
    return dict(receipt_pin=pin, plan=plan)


def recheck(root, state, *, owner, proof):
    """Verify the very same archived measurements without access to write paths."""
    require_fields(proof, ("receipt_pin", "plan"))
    path = safe_child(state, RECEIPT)
    record = decode(final.pinned(path, proof["receipt_pin"]))
    plan = proof["plan"]
    values, binding = _bound(
        root, state, owner, plan, record["isolation_pin"], record["statistical_pin"]
    )
    require_fields(record, (*binding, "counts"))
    final.subset(record, binding, "statistical-binding")
    counts = _verify(root, safe_child(state, archive.STORE), values, binding["pins"], plan)
    final.same(record["counts"], counts, "statistical-counts")
    final.pinned(path, proof["receipt_pin"])
