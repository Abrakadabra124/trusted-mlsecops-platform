"""Original M23 on the isolated producer, before and after the private handoff."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_security_campaign as campaign
from scripts import ci_security_replay as replay
from scripts import shared_serving_receipt as receipt

ARCHIVE_RECEIPT = "evidence/ci-original-security-archive.private.json"


def paths(state):
    result = dict(
        workspace=safe_child(state, "workspace.json"),
        sql=safe_child(state, "storage.json"),
        transition=safe_child(state, campaign.measurement.TRANSITION),
    )
    for stage in replay.STAGES:
        result[stage] = replay.delivery.security_gate.stage_path(state, stage)
        result[stage + "_delivery"] = replay.delivery.path(state, stage)
    return result


def _retired(state, source):
    handles = set()
    for i in range(len(campaign.clusters.STORES)):
        if i:
            final.need(campaign.clusters._claim(state, i).is_dir(), "security-generation-missing")
        record = campaign.clusters._read(state, i).record
        final.same(record["source"], source, "security-generation-source")
        final.same(record["cleanup"], dict(sql=True, cluster=True), "security-generation-cleanup")
        cluster = record["cluster"]
        final.need(
            cluster["observed"] is True and len(cluster["containers"]) == 1,
            "security-generation-observation",
        )
        (handle,) = cluster["containers"]
        final.need(object_id(handle) not in handles, "security-generation-reused")
        handles.add(handle)


def _snapshot(root, state, isolation_pin, security_pin, run_owner, source):
    producer.hosted()
    final.same(producer.run_owner(), run_owner, "security-producer-attempt")
    final.need(safe_child(root, ".runtime") == state.resolve(), "security-producer-workspace")
    final.need(object_id(isolation_pin) != object_id(security_pin), "security-producer-receipts")
    owner = campaign.isolation._read(state, isolation_pin, run_owner)["owner"]
    final.subset(owner["expected"], source, "security-producer-source")
    measured, handoff = campaign.verified_measurements(state, owner, isolation_pin, security_pin)
    _retired(state, source)
    originals = {campaign.RECEIPT: security_pin, campaign.HANDOFF: handoff}
    for field, path in paths(state).items():
        limit = final.LIMIT if field in ("workspace", "sql") else 16 * final.LIMIT
        final.pinned(path, measured[field], limit)
        originals[path.relative_to(state).as_posix()] = measured[field]
    return owner, measured, originals


def preflight(root, state, *, isolation_pin, security_pin, run_owner, source):
    """No issuer, mutation or store access. Supply fixed names for the outer double read."""
    _, _, originals = _snapshot(root, state, isolation_pin, security_pin, run_owner, source)
    return originals


def _binding(root, state, owner, plan, isolation_pin, security_pin, offline_pin):
    source = {k: owner["expected"][k] for k in producer.transfer.delivery.SOURCE}
    prior, measured, _ = _snapshot(
        root, state, isolation_pin, security_pin, owner["run_owner"], source
    )
    final.same(prior, owner, "security-producer-owner")
    final.same(receipt.offline_pin(state), object_id(offline_pin), "security-producer-offline")
    return measured, dict(
        schema_version=1,
        status="inconclusive",
        release_ready=False,
        run_owner=owner["run_owner"],
        freeze_pin=object_id(owner["freeze_pin"]),
        isolation_pin=isolation_pin,
        security_pin=security_pin,
        offline_pin=offline_pin,
        criteria_sha256=digest(canonical(plan)),
    )


def _check(state, owner, measured, pins, count):
    require_fields(pins, ("index", *replay.retention.PIN_FIELDS))
    for pin in pins.values():
        object_id(pin)
    final.need(type(count) is int and count > 0, "security-producer-count")
    expected = {k: measured[k] for k in (*replay.STAGES, "transition", "workspace")}
    expected["proposal"] = owner["freeze"][campaign.isolation.PROPOSAL]
    final.subset(pins, expected, "security-producer-pins")
    final.pinned(safe_child(state, replay.REPORT), pins["report"])


def finish(root, state, *, owner, plan, isolation_pin, security_pin, offline_pin):
    """Verify the native gate on stopped stores, retaining the original private index once."""
    final.need(not safe_child(state, ARCHIVE_RECEIPT).exists(), "security-producer-repeat")
    plan = decode(canonical(plan), final.LIMIT)
    measured, binding = _binding(root, state, owner, plan, isolation_pin, security_pin, offline_pin)
    count, pins = replay.finish_with_pins(
        root,
        owner=owner,
        measured=measured,
        offline_pin=offline_pin,
        plan=plan,
        expected=binding["criteria_sha256"],
    )
    _check(state, owner, measured, pins, count)
    final.same(receipt.offline_pin(state), offline_pin, "security-producer-restart")
    pin = producer.put(state, ARCHIVE_RECEIPT, dict(**binding, pins=pins, count=count))
    return dict(plan=plan, receipt_pin=pin)


def recheck(root, state, *, owner, proof, offline_pin):
    """The pinned index already exists. Never recreate missing originals during readback."""
    require_fields(proof, ("plan", "receipt_pin"))
    plan = proof["plan"]
    path = safe_child(state, ARCHIVE_RECEIPT)
    record = decode(final.pinned(path, proof["receipt_pin"]))
    measured, binding = _binding(
        root, state, owner, plan, record["isolation_pin"], record["security_pin"], offline_pin
    )
    require_fields(record, (*binding, "pins", "count"))
    final.subset(record, binding, "security-producer-binding")
    pins = record["pins"].copy()
    _check(state, owner, measured, pins, record["count"])
    index = pins.pop("index")
    count, actual = replay._retain(root, state, owner, pins, plan, index_pin=index)
    final.same([count, actual], [record["count"], index], "security-producer-replay")
    final.same(receipt.offline_pin(state), offline_pin, "security-producer-restart")
    final.pinned(path, proof["receipt_pin"])
