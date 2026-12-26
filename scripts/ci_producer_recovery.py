"""Original M16/M17 receipts for the isolated producer only. No remote storage."""

from mlsecops import final_evidence as final
from mlsecops import storage_bootstrap
from mlsecops.contracts import canonical, decode, digest, read_json, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_recovery_bundle as bundle
from scripts import ci_recovery_campaign as campaign
from scripts import m17_recovery_native as restore
from scripts import shared_serving_receipt as receipt

RECEIPT = "evidence/ci-producer-recovery.private.json"


def _binding(owner, plan, isolation_pin):
    final.same(producer.run_owner(), owner["run_owner"], "producer-recovery-attempt")
    final.subset(
        plan,
        {key: owner["expected"][key] for key in ("source_revision", "source_fingerprint")},
        "producer-recovery-source",
    )
    return dict(
        schema_version=1,
        release_ready=False,
        status="inconclusive",
        run_owner=owner["run_owner"],
        freeze_pin=object_id(owner["freeze_pin"]),
        isolation_pin=object_id(isolation_pin),
        criteria_sha256=digest(canonical(plan)),
    )


def _stopped(state, pins):
    """Read both live identities against the exact packet captured by M17."""
    require_fields(pins, campaign.READERS)
    for gate, reader in campaign.READERS.items():
        require_fields(pins[gate], reader.FIELDS)
        for pin in pins[gate].values():
            object_id(pin)
    raw = final.pinned(
        safe_child(state, restore.PACKET), pins["M17"]["recovery_packet"], 16 * final.LIMIT
    )
    pair = decode(raw)["recovery"]
    fields = restore.m17_restore_native.IDENTITY
    final.need(
        all(pair["source"][key] != pair["target"][key] for key in fields),
        "producer-recovery-shared",
    )
    stopped = {}
    for name, directory in (("source", state), ("target", safe_child(state, restore.TARGET))):
        marker = storage_bootstrap.validate(directory)
        final.same({key: marker[key] for key in fields}, pair[name], "producer-recovery-identity")
        stopped[name] = object_id(receipt.offline_pin(directory))
    return stopped


def capture_recovery(root, state, *, owner, plan, isolation_pin, key):
    """The caller holds the exclusive isolation claim. Never mint another proposal."""
    binding = _binding(owner, plan, isolation_pin)
    final.need(not safe_child(state, RECEIPT).exists(), "producer-recovery-repeat")
    final.need(
        not safe_child(state, bundle.FILE).parent.exists(), "producer-recovery-existing-copy"
    )
    final.need(not safe_child(state, restore.TARGET).exists(), "producer-recovery-existing-target")
    pins = campaign.capture(root, state, owner, {})
    stopped = _stopped(state, pins)
    values, _ = bridge._fresh(root, state, owner)
    bundle_pin = bundle.seal(root, state, owner=owner, values=values, pins=pins, key=key)
    return producer.put(
        state,
        RECEIPT,
        dict(**binding, pins=pins, stopped=stopped, bundle_pin=object_id(bundle_pin)),
    )


def verify_recovery(root, state, *, owner, plan, isolation_pin, receipt_pin, offline_pin):
    """Reopen only the two recorded archives. Treat changed shutdown state as fatal."""
    binding = _binding(owner, plan, isolation_pin)
    path = safe_child(state, RECEIPT)
    record = decode(final.pinned(path, receipt_pin))
    require_fields(record, (*binding, "pins", "stopped", "bundle_pin"))
    final.subset(record, binding, "producer-recovery-binding")
    pins = record["pins"]
    final.same(record["stopped"]["source"], object_id(offline_pin), "producer-recovery-origin")
    final.same(_stopped(state, pins), record["stopped"], "producer-recovery-before")
    values, _ = bridge._fresh(root, state, owner)
    campaign.verify_archives(root, state, owner=owner, pins=pins, values=values, plan=plan)
    final.pinned(safe_child(state, bundle.FILE), record["bundle_pin"], bundle.LIMIT)
    final.same(_stopped(state, pins), record["stopped"], "producer-recovery-after")
    final.pinned(path, receipt_pin)
    return dict(recovery_pins=pins, bundle_pin=record["bundle_pin"])


def stop_target(state, source):
    """Always-run cleanup after the producer witness and SQL marker were validated.

    An interrupted restore with no completed receipt cannot grant stop authority.
    The independent source shutdown must still run in that case.
    """
    target = safe_child(state, restore.TARGET)
    path = safe_child(state, RECEIPT)
    if not target.exists():
        final.need(not path.exists(), "producer-recovery-target-missing")
        return
    final.need(safe_child(state, producer.ISOLATION_CLAIM).is_dir(), "producer-recovery-unclaimed")
    marker = storage_bootstrap.validate(target)
    final.need(
        marker["port"] == 15440
        and all(source[k] != marker[k] for k in restore.m17_restore_native.IDENTITY),
        "producer-recovery-cleanup-overlap",
    )
    final.subset(
        read_json(safe_child(target, "recovery.json")),
        dict(
            source_workspace=source["workspace_id"],
            target_workspace=marker["workspace_id"],
            container_id=marker["container_id"],
            port=15440,
            status="storage-restored-not-release-ready",
            release_ready=False,
        ),
        "producer-recovery-cleanup-identity",
    )
    record = None
    if path.exists():
        record = read_json(path)
        final.need(isinstance(record, dict), "producer-recovery-cleanup-invalid")
        final.same(record["run_owner"], producer.run_owner(), "producer-recovery-cleanup-attempt")
        raw = final.pinned(
            safe_child(state, restore.PACKET),
            record["pins"]["M17"]["recovery_packet"],
            16 * final.LIMIT,
        )
        pair = decode(raw)["recovery"]
        for role, item in (("source", source), ("target", marker)):
            final.same(
                {key: item[key] for key in restore.m17_restore_native.IDENTITY},
                pair[role],
                "producer-recovery-cleanup-packet",
            )
    restore.stop_owned(target)
    observed = receipt.offline_pin(target)
    final.same(storage_bootstrap.validate(target), marker, "producer-recovery-cleanup-drift")
    if record is not None:
        final.same(read_json(path), record, "producer-recovery-cleanup-receipt")
        final.same(record["stopped"]["target"], observed, "producer-recovery-cleanup-restart")
