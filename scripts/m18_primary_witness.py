"""Authenticate a local v3 journal witness during M18 primary replay."""

import os
from contextlib import contextmanager
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops import key_files, signing
from mlsecops.contracts import canonical, decode, require_fields, safe_child
from mlsecops.storage import object_id

PRIVATE = ("CANDIDATE_TRANSFER_KEY", "CANDIDATE_DRAFT_CONFIG", "CANDIDATE_TIP_DIRECTORY")
FORBIDDEN = {
    "GITHUB_ACTIONS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "CANDIDATE_ACCESS_TOKEN",
    "CANDIDATE_PUBLIC_TOKEN",
    "CANDIDATE_STORE_READ",
    "CANDIDATE_STORE_WRITE",
    "CANDIDATE_DECISION_PIN",
    "CANDIDATE_INVENTORY_PIN",
    "CANDIDATE_REVIEW_PIN",
    "M22_REPORT_SHA256",
}


def _bindings(cfg, owner, plan_pin):
    from scripts import ci_primary_draft as draft
    from scripts import ci_primary_store as primary

    require_fields(cfg, draft.FIELDS)
    run, source = cfg["run_owner"], cfg["source"]
    # The primary store's local binding also validates the full run and source schemas.
    primary._binding("serving", run, source, cfg["primary_release"])
    final.same(run, owner["run_owner"], "primary-run")
    final.subset(owner["expected"], source, "primary-source")
    final.same(cfg["plan_sha256"], object_id(plan_pin), "primary-plan")

    releases = set()
    for role in ("primary", "origin", "journal"):
        release = cfg[role + "_release"]
        require_fields(release, ("repository_id", "release_id", "name", "target_commitish"))
        releases.add(draft.receivers.assets._number(release["release_id"]))
    final.need(len(releases) == 3, "primary-releases")
    names = draft.terminal._job_names(cfg["expected_jobs"])
    final.need(draft.REQUIRED <= names, "primary-jobs")

    receivers = cfg["receiver_keys"]
    require_fields(receivers, draft.receivers.ROLES)
    jobs, keys = set(), set()
    for row in receivers.values():
        require_fields(row, ("job_id", "public"))
        jobs.add(draft.receivers.assets._number(row["job_id"]))
        keys.add(draft.journal._public(row["public"]))
    final.need(len(jobs) == len(keys) == len(receivers), "primary-receivers")


def _read(root, config, folder, *, key, plan_pin, owner):
    from scripts import ci_operator_tip as operator
    from scripts import ci_primary_draft as draft

    final.need((FORBIDDEN | draft.MANUAL_PINS).isdisjoint(os.environ), "primary-offline")
    for path in (config, folder):
        final.need(not path.anchor.startswith(("\\\\", "//")), "primary-local-path")
        final.need(not path.is_relative_to(root), "primary-external-path")
        operator._outside(path)
    raw = key_files.read(config)
    cfg = decode(raw, 4096)
    _bindings(cfg, owner, plan_pin)
    source = cfg["source"]
    final.clean(root, source["source_revision"], source["source_fingerprint"])
    final.pinned(safe_child(root, ".runtime/evidence/M18-plan.json"), plan_pin)

    context = {name: cfg[name] for name in operator.FIELDS}
    packet = operator._local(folder)
    tip, pins = operator.read_record(folder, key=key, **context)
    # read_record reopens the file. Authenticate the byte snapshot as well, so a
    # replacement between the two reads cannot pair unrelated bytes and fields.
    snapshot = operator.witness.open_record(packet, key=key, **context)
    final.same(snapshot, (tip, pins), "primary-snapshot")
    originals = operator.witness.validate_originals(pins)
    final.need(originals["schema_version"] == 3, "primary-version")
    final.same(originals["freeze_pin"], owner["freeze_pin"], "primary-freeze")

    # A valid re-encryption can carry the same signed fields in different bytes.
    # Check both external files again after the operator's independent open.
    operator._outside(config)
    final.need(key_files.read(config) == raw, "primary-config-changed")
    final.need(operator._local(folder) == packet, "primary-packet-changed")
    return (raw, packet, canonical((cfg, tip, originals))), originals


@contextmanager
def opened(root, *, plan_pin, owner):
    """Yield the transfer key and verified v3 pins for one offline restore."""
    # Consume all three even on malformed input, before imports of the campaign readers
    # and before final.clean can start a child. The caller retains its M18 environment.
    encoded, config, folder = (os.environ.pop(name, None) for name in PRIVATE)
    from scripts import ci_campaign_journal as journal

    if None in (encoded, config, folder):
        raise final.Missing("primary-input")
    key = signing.decode64(journal._public(encoded))
    paths = Path(root).resolve(), Path(config), Path(folder)
    owner_bytes = canonical(owner)
    before, originals = _read(*paths, key=key, plan_pin=plan_pin, owner=owner)
    yield key, originals

    # Only a normal exit triggers readback. Preserve a consumer refusal unchanged.
    final.need(set(PRIVATE).isdisjoint(os.environ), "primary-input-reintroduced")
    final.need(canonical(owner) == owner_bytes, "primary-owner-changed")
    after, checked = _read(*paths, key=key, plan_pin=plan_pin, owner=owner)
    final.need(after == before, "primary-witness-changed")
    final.same(originals, checked, "primary-pins-changed")
