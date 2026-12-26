"""Retain and replay the original M16 after its live cleanup check, without reissuing the gate."""

import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops import canary_gate, canary_native_evidence
from mlsecops import final_evidence as final
from mlsecops.contracts import (
    atomic_write,
    canonical,
    decode,
    digest,
    now,
    read_json,
    require_fields,
    safe_child,
)
from mlsecops.security_events import hexadecimal, integer
from mlsecops.trust_acceptance import materials
from scripts import canary_rollout_native as native
from scripts import m18_serving_retention as storage

STORE = "m18-M16-originals"
REPORT = "evidence/M16.json"
PROPOSAL = "evidence/release-native.json"
DEMO = "storage-demo.json"
FIELDS = ("report", "traffic_packet", "rollback_packet")
CASES = (
    "qualified-traffic-0-percent",
    "qualified-traffic-10-percent",
    "qualified-traffic-50-percent",
    "qualified-traffic-100-percent",
    "qualified-revocation-and-return-to-approved-stable",
    "controlled-compatible-whole-bundle-rollback",
    "controlled-revoked-previous-release-refused",
    "controlled-manual-review-pending-without-ml",
)
EXPECTED = digest(canonical(sorted("M16-" + name for name in CASES)))


def owner_inputs(root, state, source, env):
    """The single-job caller pins the demo and proposal before the first request."""
    freeze = {PROPOSAL: env["T19_PROPOSAL_SHA256"], DEMO: env["M16_DEMO_SHA256"]}
    proposal, demo = (
        decode(final.pinned(safe_child(state, name), pin)) for name, pin in freeze.items()
    )
    values = dict(
        **source,
        image_id=proposal["source"]["image_id"],
        policy=digest(canonical(read_json(root / "policies/local-cpu.json"))),
        candidate_reference=demo["candidate"]["candidate_reference"],
        evaluation_reference=demo["evaluation_reference"],
        proposal_reference=proposal["proposal_reference"],
        qualified_candidate_model=proposal["model_sha256"],
        qualified_candidate_subject=proposal["subject_sha256"],
    )
    return dict(
        values=values,
        freeze=freeze,
        run_owner=dict(
            run_id=int(env["GITHUB_RUN_ID"]), run_attempt=int(env["GITHUB_RUN_ATTEMPT"])
        ),
        pins=dict(
            report=env["M16_REPORT_SHA256"],
            traffic_packet=env["T19_PRIMARY_SHA256"],
            rollback_packet=env["T19_ROLLBACK_SHA256"],
        ),
    )


def _verify(root, fetch, view, *, pins, values, freeze, run_owner):
    require_fields(pins, FIELDS)
    objects = {}

    def take(name, ref):
        raw = fetch(name, hexadecimal(ref))
        final.same(digest(raw), ref, "canary-object")
        objects[ref] = raw
        atomic_write(safe_child(view, name), raw)
        return raw

    raw = take(REPORT, pins["report"])
    final.evidence_text(raw)
    report = decode(raw)
    refs = final.check_gate("M16", report, values, final.timestamp(now()), EXPECTED)
    final.subset(
        refs,
        dict(proposal_packet=freeze[PROPOSAL], **{k: pins[k] for k in FIELDS[1:]}),
        "canary-owner",
    )
    take(PROPOSAL, freeze[PROPOSAL])
    take(DEMO, freeze[DEMO])
    packet = decode(take(native.PACKET, pins["traffic_packet"]))
    rollback = decode(take(native.ROLLBACK_PACKET, pins["rollback_packet"]))
    final.need(
        final.timestamp(rollback["finished_at"]) <= final.timestamp(report["finished_at"]),
        "canary-time",
    )
    folder = "evidence/canary-native-" + hexadecimal(packet["campaign"], 32) + "/"
    traffic = hexadecimal(packet["traffic"]["campaign"], 32)
    for name, key in (
        (folder + "candidate-source.json", "candidate_source"),
        (folder + "candidate.jsonl", "candidate_journal"),
        (folder + "stable.jsonl", "stable_journal"),
        (f"evidence/canary-{traffic}/traffic.json", "traffic_rows"),
    ):
        take(name, refs[key])
    method = canonical(materials(root))
    objects[digest(method)] = method
    owner = dict(
        source={k: values[k] for k in ("source_revision", "source_fingerprint")},
        runner=dict(
            GITHUB_RUN_ID=str(integer(run_owner["run_id"], 1)),
            GITHUB_RUN_ATTEMPT=str(integer(run_owner["run_attempt"], 1)),
        ),
        methods=digest(method),
        proposal_pin=freeze[PROPOSAL],
    )
    summary = canary_native_evidence.replay(view, packet, **owner)
    durable = native.replay_rollback(
        view, owner, pins["traffic_packet"], packet, pins["rollback_packet"]
    )
    checked = canary_gate.checked(
        owner,
        packet,
        summary,
        durable,
        freeze[PROPOSAL],
        pins["traffic_packet"],
        pins["rollback_packet"],
    )
    final.subset(
        report,
        dict(
            scope=checked["scope"],
            release_ready=False,
            status=checked["status"],
            started_at=checked["started_at"],
            cases=checked["cases"],
            input_digests=checked["input_digests"],
            artifact_hashes=checked["artifact_hashes"],
            metrics=dict(checks=checked["checks"], **checked["metrics"]),
            residual_risks=checked["limitations"],
        ),
        "canary-original-report",
    )
    final.need(set(refs.values()) <= objects.keys(), "canary-open-reference")
    return objects


def capture(root, state, **owner):
    def read(name, pin):
        return final.pinned(safe_child(state, name), pin, storage.LIMIT)

    with TemporaryDirectory(prefix="m16-original-", dir=state) as tmp:
        objects = _verify(root, read, Path(tmp), **owner)
    archive = safe_child(state, STORE)
    report = objects.pop(owner["pins"]["report"])
    for destination in (state, archive):
        for raw in objects.values():
            storage.put(destination, raw)
        storage.put(destination, report)
    return replay(root, archive, **owner)


def verified_objects(root, archive, **owner) -> dict[str, bytes]:
    """Return only M16 originals verified against the named archive."""

    def read(name, pin):
        return final.blob(archive, pin, storage.LIMIT)

    with TemporaryDirectory(prefix="m16-replay-", dir=archive.parent) as tmp:
        objects = _verify(root, read, Path(tmp), **owner)
    for pin, raw in objects.items():
        final.need(final.blob(archive, pin) == raw, "canary-original")
    return objects


def replay(root, archive, **owner):
    verified_objects(root, archive, **owner)
    return {"M16": owner["pins"]["report"]}


def main():
    """Run only after the live gate has confirmed the stopped storage and emitted its report."""
    try:
        native.hosted()
        root = Path(__file__).resolve().parents[1]
        state = root / ".runtime"
        source = native.capture_inputs(root)["source"]
        owner = owner_inputs(root, state, source, os.environ)
        capture(root, state, **owner)
        final.same(native.capture_inputs(root)["source"], source, "canary-source")
    except Exception:
        print("M16 originals unavailable", file=sys.stderr)
        return 1
    print(canonical(dict(gate="M16", original_replay="pass", release_ready=False)).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
