"""Prepare private phase-specific packets from one original hosted producer proposal."""

import os

from mlsecops import ci_transfer, release_bundle, storage, storage_bootstrap
from mlsecops import final_evidence as final
from mlsecops.contracts import (
    Rejected,
    bounded_read,
    canonical,
    decode,
    digest,
    read_json,
    safe_child,
    write_json,
)
from mlsecops.security_events import hexadecimal
from scripts import ci_campaign_control as control
from scripts import ci_candidate_transfer as bridge
from scripts import ci_upstream_transfer as upstream
from scripts import ci_validation_transfer as validation
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_delivery_freeze, release_native, serving_campaign
from scripts.kube_trust_native import hosted
from scripts.serving_output_native import source

IMAGE = "trusted-mlsecops:dev"
CLAIM = "ci-campaign-proposal-claim"
ISOLATION_CLAIM = "ci-campaign-isolation-claim"


def run_owner():
    if os.environ["GITHUB_REPOSITORY"] != ci_transfer.REPOSITORY:
        raise Rejected("ci_campaign_repository")
    return dict(
        repository=ci_transfer.REPOSITORY,
        run_id=int(os.environ["GITHUB_RUN_ID"]),
        run_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]),
        producer_job=os.environ["GITHUB_JOB"],
    )


def put(state, relative, value):
    path = safe_child(state, relative)
    write_json(path, value)
    raw = canonical(value) + b"\n"
    if bounded_read(path) != raw:
        raise Rejected("ci_campaign_write_readback")
    return digest(raw)


def require_unproposed(producer):
    for name in (transfer.delivery.PROPOSAL, transfer.RECEIPT, CLAIM):
        if safe_child(producer, name).exists():
            raise Rejected("ci_campaign_already_proposed")
    proposals = safe_child(producer, "release-proposals")
    if proposals.exists() and any(proposals.iterdir()):
        raise Rejected("ci_campaign_already_proposed")


def freeze_original(root, producer, original, owner_run, progress):
    require_unproposed(producer)
    # A failed qualifier may have published to storage before writing any file.
    # Keep the exclusive claim even after failure or process interruption.
    try:
        safe_child(producer, CLAIM).mkdir(mode=0o700)
    except FileExistsError:
        raise Rejected("ci_campaign_already_proposed") from None
    progress["stage"] = "proposal"
    proposal = release_native.qualify(root, producer, IMAGE)
    pin = put(producer, transfer.delivery.PROPOSAL, proposal)
    if not (
        proposal["status"] == "pass"
        and proposal["source"] == original
        and proposal["source_dirty"] is False
    ):
        raise Rejected("ci_campaign_proposal")
    progress["stage"] = "freeze"
    freeze = {
        name: digest(bounded_read(safe_child(producer, name)))
        for name in transfer.delivery.FILES
        if name != transfer.delivery.PROPOSAL
    }
    freeze[transfer.delivery.PROPOSAL] = pin
    freeze_pin = m18_delivery_freeze.capture(root, producer, freeze, original["source_revision"])
    index = transfer.delivery.pinned(safe_child(producer, transfer.RECEIPT), freeze_pin)
    values, _, _ = transfer.delivery.frozen(root, producer, index)
    expected = {field: values[field] for field in transfer.IDENTITY}
    if {k: expected[k] for k in transfer.delivery.SOURCE} != original:
        raise Rejected("ci_campaign_frozen_source")
    return dict(freeze_pin=freeze_pin, freeze=freeze, expected=expected, run_owner=owner_run)


def seal_serving(root, producer, owner, key):
    reports = {
        gate: digest(bounded_read(safe_child(producer, "evidence/" + gate + ".json")))
        for gate in upstream.GATES
    }
    args = dict(**owner, key=key, phase="M13")
    candidate = bridge.seal(root, producer, **args)
    receipts = upstream.seal(root, producer, reports=reports, **args)
    values, _ = bridge._fresh(root, producer, owner)
    descriptor = validation._descriptor(producer, values)
    content = storage.get(
        safe_child(producer, "storage-clients/publisher"), "validation", descriptor["sha256"]
    )
    packet = validation.retain(root, producer, content, **owner)
    return reports, dict(
        candidate=candidate,
        upstream=receipts,
        validation=validation.seal(root, producer, packet, **args),
    )


def _preflight(root, producer, key):
    hosted()
    if type(key) is not bytes or len(key) != 32:
        raise Rejected("ci_campaign_key")
    original, owner_run = source(root, IMAGE), run_owner()
    return original, owner_run, storage_bootstrap.validate(producer)


def _pack(root, producer, owner, key):
    shared = bridge.seal(root, producer, key=key, **owner, phase="M11-M12")
    reports, serving = seal_serving(root, producer, owner, key)
    candidate = serving["candidate"]
    if (shared["manifest_sha256"], shared["context"]["payload_sha256"]) != (
        candidate["manifest_sha256"],
        candidate["context"]["payload_sha256"],
    ):
        raise Rejected("ci_campaign_archive_changed")
    sealed = {
        "candidate-shared": shared,
        "candidate-serving": candidate,
        "upstream-serving": serving["upstream"],
        "validation-serving": serving["validation"],
    }
    return dict(owner=owner, reports=reports, sealed=sealed)


def _finish(root, producer, original, batch):
    if source(root, IMAGE) != original:
        raise Rejected("ci_campaign_source_changed")
    values, current = bridge._fresh(root, producer, batch["owner"])
    for packet in batch["sealed"].values():
        bridge._window(packet["context"], values, current)
    return batch


def prepare(root, producer, *, key):
    """Return private owner, original report pins and sealed packets to the trusted caller."""
    original, owner_run, _ = _preflight(root, producer, key)
    owner = freeze_original(root, producer, original, owner_run, {})
    batch = _pack(root, producer, owner, key)
    return _finish(root, producer, original, batch)


def _sole_proposal(producer, owner):
    final.need(safe_child(producer, CLAIM).is_dir(), "campaign-proposal-claim")
    freeze = owner["freeze"]
    pin = freeze[transfer.delivery.PROPOSAL]
    proposal = decode(final.pinned(safe_child(producer, transfer.delivery.PROPOSAL), pin))
    campaign = hexadecimal(proposal["campaign_id"], 32)
    proposals = safe_child(producer, "release-proposals")
    final.need(proposals.is_dir(), "campaign-proposals")
    final.same([path.name for path in proposals.iterdir()], [campaign], "campaign-sole-proposal")
    directory = safe_child(proposals, campaign)
    final.pinned(safe_child(directory, "report.json"), pin)

    # The native policy file includes LF, while the frozen object pins canonical JSON.
    index = transfer.delivery.pinned(safe_child(producer, transfer.RECEIPT), owner["freeze_pin"])
    policy = final.blob(producer, index["policy_reference"], final.LIMIT)
    final.need(
        bounded_read(safe_child(directory, "policy-envelope.json")) == policy + b"\n",
        "campaign-policy",
    )
    keys = decode(
        final.pinned(safe_child(producer, "trusted-keys.json"), freeze["trusted-keys.json"])
    )
    envelope = decode(final.blob(producer, owner["expected"]["proposal_reference"], final.LIMIT))
    manifest = release_bundle.index(envelope, keys["approver"])
    final.same(campaign, manifest["release_id"], "campaign-release-id")


def _isolation_inputs(root, producer, owner, pin, run):
    from scripts import ci_isolation_campaign as isolation

    receipt = isolation._read(producer, pin, run)
    final.same(owner, receipt["owner"], "campaign-isolation-owner")
    _sole_proposal(producer, owner)
    raw = final.pinned(
        safe_child(producer, isolation.REPORT), receipt["reports"]["M05"], 16 * final.LIMIT
    )
    report = decode(raw)
    expected = owner["expected"]
    serving_campaign.bind_report("M05", report, expected | {"worker_image": expected["image_id"]})
    final.subset(
        report,
        dict(
            profile="local-cpu",
            policy_digest=digest(canonical(read_json(root / "policies/local-cpu.json"))),
        ),
        "campaign-isolation-profile",
    )
    final.subset(
        report["input_digests"],
        dict(proposal_packet=owner["freeze"][isolation.PROPOSAL]),
        "campaign-isolation-proposal",
    )
    return receipt["upstream"]


def _check_packets(producer, batch, key, original_reports):
    owner, reports, sealed = batch["owner"], batch["reports"], batch["sealed"]
    final.subset(reports, original_reports, "campaign-isolation-upstream")
    for name, phase in control.PHASES.items():
        context = sealed[name]["context"]
        expected = bridge._context(
            owner, phase, context["payload_sha256"], context["issued_at"], context["expires_at"]
        )
        final.same(context, expected, "campaign-packet-context")

    # Compare the sealed preimages too, even if the live files were restored after export.
    packet = sealed["upstream-serving"]
    raw = ci_transfer.open(
        packet["envelope"],
        key=key,
        expected_context=packet["context"],
        expected_ciphertext_sha256=packet["ciphertext_sha256"],
    )
    files = upstream._unpack(raw, owner, reports)
    for gate, pin in original_reports.items():
        path = f"evidence/{gate}.json"
        final.need(
            files[path] == final.pinned(safe_child(producer, path), pin), "campaign-upstream-bytes"
        )


def prepare_from_isolation(root, producer, *, key, isolation_pin):
    """Use the trusted caller's original M05 receipt once. Never create a proposal here."""
    from scripts import ci_isolation_campaign as isolation

    pin = hexadecimal(isolation_pin)
    original, run, marker = _preflight(root, producer, key)
    # Claim before resume or any export. Failure and interruption consume this attempt.
    try:
        safe_child(producer, ISOLATION_CLAIM).mkdir(mode=0o700)
    except FileExistsError:
        raise Rejected("ci_campaign_already_prepared") from None
    owner = isolation.resume(root, producer, pin=pin, run_owner=run, source=original)
    _isolation_inputs(root, producer, owner, pin, run)
    batch = _pack(root, producer, owner, key)
    final.need(storage_bootstrap.validate(producer) == marker, "campaign-storage-changed")
    reports = _isolation_inputs(root, producer, owner, pin, run_owner())
    _check_packets(producer, batch, key, reports)
    return _finish(root, producer, original, batch)
