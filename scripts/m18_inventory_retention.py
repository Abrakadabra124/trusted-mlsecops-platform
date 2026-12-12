"""Preserve original M19 observations and replay the four-deployment graph offline.

Capture follows the ordinary live gate and both cleanup checks. Replay never
authorizes a deployment, creates evidence or inspects a live service.
"""

from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops import final_evidence as final
from mlsecops import inventory_fleet, storage_pki
from mlsecops import inventory_gate as gate
from mlsecops.contracts import (
    atomic_write,
    canonical,
    decode,
    digest,
    now,
    require_fields,
    safe_child,
)
from mlsecops.security_events import hexadecimal
from mlsecops.trust_acceptance import materials
from scripts import m18_serving_retention as storage
from scripts.inventory_fleet_materials import FILE

STORE = "m18-M19-originals"
FIELDS = ("report", "primary", "fleet_inputs", "workspace", "sql")
PROPOSAL = "evidence/release-native.json"
# Fixed before reading any producer output. The draft also checks the external plan.
CASES = (
    "candidate-deployment-graph",
    "signed-dataset-revocation-to-http-503",
    "exact-fixture-rollback-and-independent-branch",
    "controlled-revoked-dataset-rollback-denied",
    "controlled-independent-branch-serves",
    "promotion-rejected-owner",
    "promotion-rejected-dangling",
    "promotion-rejected-cycle",
    "promotion-rejected-digest",
    "four-live-workers-shared-runtime-and-policy",
    "previous-version-served-before-current",
    "exact-observed-ancestor-closure",
    "three-descendants-denied-within-lease",
    "independent-worker-serves-after-all-denials",
)
EXPECTED = digest(canonical(sorted("M19-" + s for s in CASES)))


def _paths(traffic):
    campaign = hexadecimal(traffic["campaign"], 32)
    rows = hexadecimal(traffic["traffic"]["campaign"], 32)
    folder = "evidence/canary-native-" + campaign + "/"
    return dict(
        candidate_source=folder + "candidate-source.json",
        inventory_source=folder + "inventory-source.json",
        candidate_journal=folder + "candidate.jsonl",
        stable_journal=folder + "stable.jsonl",
        traffic_rows=f"evidence/canary-{rows}/traffic.json",
        **{
            r + "_fleet_journal": f"evidence/M19-fleet-{campaign}/{r}.jsonl"
            for r in inventory_fleet.ROLES
        },
    )


def _verify(root, fetch, view, *, pins, values, freeze, run_owner):
    require_fields(pins, FIELDS)
    require_fields(freeze, (*gate.OWNER_FILES.values(), "storage-trust.json"))
    objects = {}

    def take(name, pin):
        raw = fetch(name, hexadecimal(pin))
        final.same(digest(raw), pin, "inventory-pin")
        objects[pin] = raw
        atomic_write(safe_child(view, name), raw)
        return raw

    raw = take("evidence/M19.json", pins["report"])
    final.evidence_text(raw)
    report = decode(raw)
    refs = final.check_gate("M19", report, values, final.timestamp(now()), EXPECTED)
    final.subset(report, dict(scope=inventory_fleet.SCOPE, release_ready=False), "inventory-scope")
    final.subset(refs, {k: pins[k] for k in ("primary", "fleet_inputs")}, "inventory-pins")
    record = decode(take(gate.PACKET, pins["primary"]))
    final.same(record["schema_version"], 2, "inventory-version")
    take(FILE, pins["fleet_inputs"])
    take("workspace.json", pins["workspace"])
    marker = decode(take("storage.json", pins["sql"]))
    workspace = storage_pki.workspace_id(view)
    final.same(marker["workspace_id"], workspace, "inventory-workspace")
    files = {name: decode(take(name, pin)) for name, pin in freeze.items()}
    for key, name in _paths(record["traffic"]).items():
        take(name, refs[key])

    method = canonical(materials(root))
    owner = dict(
        source={k: values[k] for k in ("source_revision", "source_fingerprint")},
        runner=dict(
            GITHUB_RUN_ID=str(run_owner["run_id"]), GITHUB_RUN_ATTEMPT=str(run_owner["run_attempt"])
        ),
        methods=digest(method),
        proposal_pin=freeze[PROPOSAL],
    )
    files["delivery"] = dict(
        schema_version=1,
        owner=owner,
        workspace_id=workspace,
        storage_sha256=digest(canonical(marker)),
        files=freeze,
    )
    keys = canonical(files["trusted-keys.json"])
    checked = gate.replay_evidence(
        root,
        view,
        owner,
        marker,
        files,
        pin=pins["primary"],
        fleet_pin=pins["fleet_inputs"],
        keys_pin=digest(keys),
        demo_pin=freeze["storage-demo.json"],
    )
    final.subset(
        report,
        dict(
            status=checked["status"],
            source_dirty=checked["source_dirty"],
            started_at=checked["started_at"],
            cases=checked["cases"],
            metrics=dict(checks=checked["checks"], **checked["metrics"]),
            artifact_hashes=checked["artifact_hashes"],
            input_digests=checked["input_digests"],
            residual_risks=checked["limitations"],
        ),
        "inventory-replay",
    )
    for content in (
        method,
        keys,
        canonical(marker),
        canonical(files["delivery"]),
        *(canonical(record[k]) for k in ("graph", "snapshot", "durable", "denials", "fleet")),
    ):
        objects[digest(content)] = content
    final.need(set(refs.values()) <= objects.keys(), "inventory-open-reference")
    return objects


def capture(root, state, **owner):
    def read(name, ref):
        return final.pinned(safe_child(state, name), ref, storage.LIMIT)

    with TemporaryDirectory(prefix="m19-original-", dir=state) as directory:
        objects = _verify(root, read, Path(directory), **owner)
    archive = safe_child(state, STORE)
    report = objects.pop(owner["pins"]["report"])
    for destination in (state, archive):
        for raw in objects.values():
            storage.put(destination, raw)
        storage.put(destination, report)
    return replay(root, archive, **owner)


def replay(root, archive, **owner):
    def read(name, ref):
        return final.blob(archive, ref)

    with TemporaryDirectory(prefix="m19-replay-", dir=archive.parent) as directory:
        objects = _verify(root, read, Path(directory), **owner)
    # Derived objects must themselves be present. Recalculation cannot repair a lost preimage.
    for ref, raw in objects.items():
        final.need(final.blob(archive, ref) == raw, "inventory-original-object")
    return {"M19": owner["pins"]["report"]}
