"""Keep a runner-private M17 recovery record. Never upload a SQL backup or authorize release."""

import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops import final_evidence as final
from mlsecops import recovery_gate, signing, storage_backup
from mlsecops.contracts import (
    atomic_write,
    canonical,
    decode,
    digest,
    now,
    require_fields,
    safe_child,
)
from mlsecops.security_events import hexadecimal, integer
from scripts import m17_recovery_native as native
from scripts import m18_delivery_freeze as frozen
from scripts import m18_serving_retention as storage

STORE = "m18-M17-originals"
REPORT = "evidence/M17.json"
PROPOSAL = "evidence/release-native.json"
DEMO = "storage-demo.json"
KEYS = "trusted-keys.json"
FIELDS = ("report", "recovery_packet")
EXPECTED = digest(canonical(sorted("M17-" + name for name in recovery_gate.CASES)))


def owner_inputs(root, state, env):
    receipt = decode(final.pinned(safe_child(state, frozen.RECEIPT), env["M18_FREEZE_SHA256"]))
    source = receipt["source_revision"], receipt["source_fingerprint"]
    final.clean(root, *source)
    values, _, _ = final.frozen(root, state, receipt, *source)
    return dict(
        values=values,
        freeze=receipt["freeze"],
        run_owner=dict(
            run_id=int(env["GITHUB_RUN_ID"]), run_attempt=int(env["GITHUB_RUN_ATTEMPT"])
        ),
        pins=dict(report=env["M17_REPORT_SHA256"], recovery_packet=env["M17_PRIMARY_SHA256"]),
    )


def _approval_materials(approval, refs):
    # The normal recovery replay has already verified both signed decisions and their order.
    pool = approval["objects"]
    selection = signing.decode64(pool[refs["controlled_selection"]])
    proof = decode(signing.decode64(pool[decode(selection)["authorization_reference"]]))
    policy = decode(signing.decode64(proof["policy_envelope"]["payload"]))
    return (
        selection,
        signing.decode64(proof["approval_envelope"]["payload"]),
        signing.decode64(policy["identities"]["approver"]["public_key"]),
    )


def _verify(root, store, view, *, pins, values, freeze, run_owner, live):
    require_fields(pins, FIELDS)
    objects = {}

    def take(name, ref, base=store):
        raw = (
            final.pinned(safe_child(base, name), ref, storage.LIMIT)
            if live
            else final.blob(store, ref)
        )
        objects[ref] = raw
        return raw

    raw = take(REPORT, pins["report"])
    final.evidence_text(raw)
    report = decode(raw)
    refs = final.check_gate("M17", report, values, final.timestamp(now()), EXPECTED)
    keys = take(KEYS, freeze[KEYS])
    public = storage_backup.trusted_keys(decode(keys))
    method = canonical(native.methods(root))
    runner = dict(
        GITHUB_RUN_ID=str(integer(run_owner["run_id"], 1)),
        GITHUB_RUN_ATTEMPT=str(integer(run_owner["run_attempt"], 1)),
    )
    owner = dict(
        source_revision=values["source_revision"],
        source_fingerprint=values["source_fingerprint"],
        methods=digest(method),
        runner=runner,
        pins=dict(proposal=freeze[PROPOSAL], demo=freeze[DEMO], keys=digest(canonical(public))),
    )
    packet = decode(take(native.PACKET, pins["recovery_packet"]))
    native.verify_packet(packet, owner)
    campaign = hexadecimal(packet["campaign"], 32)
    vault = safe_child(Path(os.environ["RUNNER_TEMP"]), "m17-owner-" + campaign) if live else store
    inventory = packet["inventory"]
    backup_id = hexadecimal(inventory["backup_id"])
    backup = safe_child(store, "backups/" + backup_id)
    principal = canonical(dict(workspace_id=inventory["workspace_id"], trusted_keys=public)) + b"\n"
    for name, content in (
        (PROPOSAL, take(PROPOSAL, freeze[PROPOSAL])),
        (DEMO, take(DEMO, freeze[DEMO])),
        (KEYS, keys),
        ("vault/owner.json", take("owner.json", digest(principal), vault)),
        ("vault/backup.json", take("backup.json", packet["schedule"]["inventory_sha256"], vault)),
    ):
        atomic_write(safe_child(view, name), content)
    evidence = native.replay_files(root, view, packet, owner, view / "vault", backup)
    checked = recovery_gate.checked(
        root,
        evidence,
        runner,
        pins["recovery_packet"],
        freeze[PROPOSAL],
        owner["pins"]["keys"],
        freeze[DEMO],
    )
    final.subset(
        report,
        dict(
            status=checked["status"],
            scope=checked["scope"],
            release_ready=False,
            started_at=checked["started_at"],
            cases=checked["cases"],
            input_digests=checked["input_digests"],
            artifact_hashes=checked["artifact_hashes"],
            metrics=dict(checks=checked["checks"], **checked["metrics"]),
            residual_risks=checked["limitations"],
        ),
        "recovery-original-report",
    )
    validation = final.blob(store, values["validation"])
    features = [row["features"] for row in decode(validation)[: native.m17_restore_native.ROWS]]
    final.same(len(features), native.m17_restore_native.ROWS, "recovery-golden-count")
    manifest = packet["recovery"]["manifest"]
    for content in (
        validation,
        canonical(features),
        canonical(public),
        method,
        signing.decode64(manifest["payload"]),
        *_approval_materials(packet["approvals"], refs),
    ):
        objects[digest(content)] = content
    final.need(set(refs.values()) <= objects.keys(), "recovery-open-reference")
    return objects, backup_id, manifest


def _backup_files(backup_id, envelope):
    backup = "backups/" + backup_id + "/"
    metadata = decode(signing.decode64(envelope["payload"]))["archive"]
    return (
        (backup + "manifest.json", digest(canonical(envelope) + b"\n"), final.LIMIT),
        (backup + "data.dump", metadata["sha256"], storage_backup.MAX_ARCHIVE),
    )


def capture(root, state, **owner):
    with TemporaryDirectory(prefix="m17-original-", dir=state) as tmp:
        objects, backup_id, envelope = _verify(root, state, Path(tmp), live=True, **owner)
    archive = safe_child(state, STORE)
    # Never place the dump in the shared M18 CAS. Only the signed statement belongs there.
    for name, ref, limit in _backup_files(backup_id, envelope):
        path = safe_child(archive, name)
        if not path.exists():
            atomic_write(path, final.pinned(safe_child(state, name), ref, limit))
        final.pinned(path, ref, limit)
    report = objects.pop(owner["pins"]["report"])
    for raw in objects.values():
        storage.put(archive, raw)
    storage.put(archive, report)
    result = replay(root, archive, **owner)
    for raw in objects.values():
        storage.put(state, raw)
    storage.put(state, report)
    return result


def verified_objects(root, archive, **owner):
    """Return only the required CAS objects, backup ID and separate private backup bytes."""
    with TemporaryDirectory(prefix="m17-replay-", dir=archive.parent) as tmp:
        objects, backup_id, envelope = _verify(root, archive, Path(tmp), live=False, **owner)
    for pin, raw in objects.items():
        final.need(final.blob(archive, pin) == raw, "recovery-original")
    manifest_raw, dump_raw = (
        final.pinned(safe_child(archive, name), ref, limit)
        for name, ref, limit in _backup_files(backup_id, envelope)
    )
    return objects, backup_id, manifest_raw, dump_raw


def replay(root, archive, **owner):
    """Read only the isolated archive. No SQL, running service or runner temporary directory."""
    verified_objects(root, archive, **owner)
    return {"M17": owner["pins"]["report"]}


def main():
    try:
        native.hosted()
        root = Path(__file__).resolve().parents[1]
        state = root / ".runtime"
        owner = owner_inputs(root, state, os.environ)
        capture(root, state, **owner)
        values = owner["values"]
        final.clean(root, values["source_revision"], values["source_fingerprint"])
    except Exception:
        print("M17 originals unavailable", file=sys.stderr)
        return 1
    print(canonical(dict(gate="M17", original_replay="pass", release_ready=False)).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
