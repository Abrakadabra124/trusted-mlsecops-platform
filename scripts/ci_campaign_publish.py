"""Produce a single candidate from the prepared hosted source, then hand it to the private store."""

from mlsecops import storage_bootstrap
from mlsecops.contracts import Rejected, canonical, digest, require_fields
from mlsecops.storage import object_id
from scripts import ci_campaign_control as control
from scripts import ci_campaign_guard as guard
from scripts import ci_campaign_handoff as handoff
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_original_inventory as inventory
from scripts import ci_original_security as security
from scripts import ci_original_statistical as statistical
from scripts import ci_producer_cluster as cluster_owner
from scripts import ci_tip_witness as witness
from scripts import m17_recovery_native as recovery
from scripts import shared_serving_receipt as receipt
from scripts.ci_producer_recovery import capture_recovery, verify_recovery

_UNSET = object()


def _remaining(root, state, prepared):
    values, current = bridge._fresh(root, state, prepared["owner"])
    for name in control.PHASES:
        context = prepared["sealed"][name]["context"]
        bridge._window(context, values, current)
        if context["expires_at"] - current < 600:
            raise Rejected("campaign_producer_remaining_window")


def _archive_pin(proof, measurement_pins):
    pin = proof.get("receipt_pin") if isinstance(proof, dict) else None
    if pin is None or pin in measurement_pins:
        raise Rejected("campaign_archive_receipt")
    return object_id(pin)


def publish_original(
    root,
    state,
    *,
    api,
    source_api,
    key,
    run_owner,
    source,
    checkpoint,
    isolation_pin=_UNSET,
    security_pin=_UNSET,
    statistical_pin=_UNSET,
    decision_pin=_UNSET,
    recovery_plan=_UNSET,
    on_originals=None,
):
    """Return the verification key and a private cleanup receipt only after readback.

    Only omission of all isolation inputs permits a new proposal. An explicit
    M05 pin requires the pre-proposal statistical reports, the M23 handoff
    and the pre-registered criteria inventory.
    source_api reads public run metadata. Only the private store receives api.
    The caller owns durable private checkpointing and cleanup on every exit.
    Collecting originals requires the M06/M10 receipt and adds the M19
    measurement before recovery. The callback receives verified pins once in memory.
    """
    if type(key) is not bytes or len(key) != 32 or not callable(checkpoint):
        raise Rejected("campaign_producer_inputs")
    isolated = isolation_pin is not _UNSET
    collect = on_originals is not None
    if collect and (not isolated or not callable(on_originals)):
        raise Rejected("campaign_originals_callback")
    if collect != (decision_pin is not _UNSET):
        raise Rejected("campaign_decision_receipt")
    if isolated:
        measurement_pins = (isolation_pin, security_pin, statistical_pin)
        if collect:
            measurement_pins += (decision_pin,)
        if len({object_id(pin) for pin in measurement_pins}) != len(measurement_pins):
            raise Rejected("campaign_security_receipt")
        if type(recovery_plan) is not dict or not recovery_plan:
            raise Rejected("campaign_recovery_plan")
    elif recovery_plan is not _UNSET or security_pin is not _UNSET or statistical_pin is not _UNSET:
        raise Rejected("campaign_unexpected_recovery_plan")

    def authorize():
        guard.authorize(
            root, source_api=source_api, job="producer", run_owner=run_owner, source=source
        )

    authorize()
    marker = storage_bootstrap.validate(state)
    cluster_owner.cleanup(state)
    if not isolated:
        prepared = producer.prepare(root, state, key=key)
    else:
        prepared = producer.prepare_from_isolation(
            root, state, key=key, isolation_pin=isolation_pin
        )
    owner = prepared["owner"]
    if (
        canonical(owner["run_owner"]) != canonical(run_owner)
        or {k: owner["expected"][k] for k in source} != source
    ):
        raise Rejected("campaign_frozen_identity")
    if isolated:
        recovery_inputs = dict(owner=owner, plan=recovery_plan, isolation_pin=isolation_pin)
        statistics = statistical.capture(
            root, state, statistical_pin=statistical_pin, **recovery_inputs
        )
        if collect:
            measurement_pin = object_id(inventory.start(root, isolation_pin=isolation_pin))
            if measurement_pin in measurement_pins:
                raise Rejected("campaign_inventory_measurement")
            measurement_pins += (measurement_pin,)
        pin = capture_recovery(root, state, key=key, **recovery_inputs)
    recovery.stop_owned(state)
    if storage_bootstrap.validate(state) != marker:
        raise Rejected("campaign_producer_storage_changed")
    offline = receipt.offline_pin(state)
    origin = {k: marker[k] for k in ("workspace_id", "container_id")} | {"offline_pin": offline}
    if isolated:
        recovery_inputs.update(receipt_pin=object_id(pin), offline_pin=offline)
        verified = verify_recovery(root, state, **recovery_inputs)
        if collect:
            require_fields(verified, ("recovery_pins", "bundle_pin"))
            recovery_snapshot = canonical(verified)
            inventory_proof = inventory.finish(
                root,
                state,
                owner=owner,
                plan=recovery_plan,
                isolation_pin=isolation_pin,
                measurement_pin=measurement_pin,
                offline_pin=offline,
            )
            require_fields(inventory_proof, ("receipt_pin", "plan"))
            if canonical(inventory_proof["plan"]) != canonical(recovery_plan):
                raise Rejected("campaign_inventory_plan")
            inventory_pin = _archive_pin(inventory_proof, measurement_pins)
            inventory_snapshot = canonical(inventory_proof)
        proof = security.finish(
            root,
            state,
            owner=owner,
            plan=recovery_plan,
            security_pin=security_pin,
            isolation_pin=isolation_pin,
            offline_pin=offline,
        )
        statistical.recheck(root, state, owner=owner, proof=statistics)
        # Restore can consume a significant part of the original qualification window.
        _remaining(root, state, prepared)
    authorize()
    result = handoff.publish(
        api,
        key=key,
        owner=owner,
        reports=prepared["reports"],
        packets=prepared["sealed"],
        origin=origin,
        checkpoint=checkpoint,
    )
    if receipt.offline_pin(state) != offline:
        raise Rejected("campaign_producer_readback")
    if isolated:
        rechecked = verify_recovery(root, state, **recovery_inputs)
        security.recheck(root, state, owner=owner, proof=proof, offline_pin=offline)
        if collect:
            checked = inventory.recheck(
                root, state, owner=owner, proof=inventory_proof, offline_pin=offline
            )
            if checked is not None or canonical(inventory_proof) != inventory_snapshot:
                raise Rejected("campaign_inventory_readback")
        statistical.recheck(root, state, owner=owner, proof=statistics)
        if collect:
            if canonical(rechecked) != recovery_snapshot:
                raise Rejected("campaign_recovery_readback")
            originals = witness.validate_originals(
                dict(
                    schema_version=3,
                    release_ready=False,
                    freeze_pin=owner.get("freeze_pin"),
                    isolation_pin=isolation_pin,
                    criteria_sha256=digest(canonical(recovery_plan)),
                    offline_pin=offline,
                    security_pin=_archive_pin(proof, measurement_pins),
                    statistical_pin=_archive_pin(statistics, measurement_pins),
                    decision_pin=decision_pin,
                    inventory_pin=inventory_pin,
                    **rechecked,
                )
            )
            # The private measurement pins are outside the witness schema.
            recovery_archives = {originals["bundle_pin"]}
            for group in originals["recovery_pins"].values():
                recovery_archives.update(group.values())
            if not recovery_archives.isdisjoint(measurement_pins):
                raise Rejected("campaign_archive_receipt")
    authorize()
    _remaining(root, state, prepared)
    if collect:
        on_originals(originals)
    return result
