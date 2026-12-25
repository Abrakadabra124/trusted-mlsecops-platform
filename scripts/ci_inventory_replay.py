"""Post-cleanup M19 on the original producer and independent replay of its private archive."""

import os
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

from mlsecops import acceptance, inventory_fleet, inventory_gate, storage_pki
from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, now, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_criteria as criteria
from scripts import m18_inventory_retention as retention

REPORT = "evidence/M19.json"
MEASURED = {
    "primary": inventory_gate.PACKET,
    "fleet_inputs": retention.FILE,
    "workspace": "workspace.json",
    "sql": "storage.json",
}


def _original(root, state, owner):
    """Reopen the signed proposal at its capture time, without starting a new live window."""
    require_fields(owner, ("freeze_pin", "freeze", "expected", "run_owner"))
    final.same(owner["run_owner"], producer.run_owner(), "inventory-attempt")
    expected = owner["expected"]
    require_fields(expected, transfer.IDENTITY)
    revision = expected["source_revision"]
    final.same(revision, os.environ["GITHUB_SHA"], "inventory-revision")
    index = decode(final.pinned(safe_child(state, transfer.RECEIPT), owner["freeze_pin"]))
    final.subset(
        index,
        dict(
            schema_version=1,
            freeze=owner["freeze"],
            **{k: expected[k] for k in transfer.delivery.SOURCE},
        ),
        "inventory-freeze",
    )
    # Both readers use the pinned owner above. Join the single worker even on
    # checkout failure, before exposing inputs to the gate or opening the archive.
    fingerprint = expected["source_fingerprint"]
    with ThreadPoolExecutor(max_workers=1) as reader:
        frozen = reader.submit(final.frozen, root, state, index, revision, fingerprint)
        final.clean(root, revision, fingerprint)
        values, keys, _ = frozen.result()
    final.subset(values, expected, "inventory-candidate")
    return values, keys


def _inputs(state, measured, freeze, keys):
    def read(field):
        path = safe_child(state, MEASURED[field])
        return final.pinned(path, measured[field], retention.storage.LIMIT)

    workspace = decode(read("workspace"))
    marker = decode(read("sql"))
    identity = storage_pki.workspace_id(state)
    final.same(workspace["workspace_id"], identity, "inventory-workspace")
    final.same(marker["workspace_id"], identity, "inventory-storage")
    final.subset(
        decode(read("primary")),
        dict(schema_version=2, storage_sha256=digest(canonical(marker))),
        "inventory-primary",
    )
    read("fleet_inputs")
    # The delivery gate uses canonical public keys. The owner pins the file including LF.
    return dict(
        M19_PROPOSAL_SHA256=freeze[retention.PROPOSAL],
        M19_DEMO_SHA256=freeze["storage-demo.json"],
        M19_KEYS_SHA256=digest(canonical(keys)),
        M19_TRUST_SHA256=freeze["storage-trust.json"],
        M19_WORKSPACE_ID=identity,
        M19_FLEET_INPUTS_SHA256=measured["fleet_inputs"],
        M19_PRIMARY_SHA256=measured["primary"],
    )


def _report(root, state, inputs):
    before = {name: os.environ.get(name) for name in inputs}
    try:
        os.environ.update(inputs)
        return acceptance.report("M19", "local-cpu", root, state=state)
    finally:
        for name, value in before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def capture(root, *, owner, measured):
    """Call once after both cleanups, while the stopped source is still inspectable."""
    producer.hosted()
    state = safe_child(root, ".runtime")
    owner = deepcopy(owner)
    require_fields(measured, MEASURED)
    pins = measured.copy()
    final.need(
        not any(safe_child(state, name).exists() for name in (REPORT, retention.STORE)),
        "inventory-repeat",
    )
    values, keys = _original(root, state, owner)
    freeze = owner["freeze"]
    inputs = _inputs(state, pins, freeze, keys)
    report = _report(root, state, inputs)
    final.subset(
        report,
        dict(
            gate="M19",
            scope=inventory_fleet.SCOPE,
            status="pass",
            exit_code=0,
            source_dirty=False,
            release_ready=False,
        ),
        "inventory-result",
    )
    refs = final.check_gate("M19", report, values, final.timestamp(now()), retention.EXPECTED)
    final.subset(
        refs,
        dict(
            primary=pins["primary"],
            fleet_inputs=pins["fleet_inputs"],
            proposal_packet=freeze[retention.PROPOSAL],
            demo=freeze["storage-demo.json"],
            public_keys=inputs["M19_KEYS_SHA256"],
            source_trust=freeze["storage-trust.json"],
        ),
        "inventory-references",
    )
    pins["report"] = producer.put(state, REPORT, report)
    result = retention.capture(
        root, state, pins=pins.copy(), values=values, freeze=freeze, run_owner=owner["run_owner"]
    )
    final.same(result, {"M19": pins["report"]}, "inventory-capture-pin")
    return pins


def verify(root, *, owner, pins, plan, expected):
    """Replay only retained observations. The original freeze supplies independent identity."""
    raw = canonical(plan)
    final.same(digest(raw), object_id(expected), "criteria-changed")
    plan = decode(raw, final.LIMIT)
    require_fields(pins, retention.FIELDS)
    originals = {name: object_id(pin) for name, pin in pins.items()}
    state = safe_child(root, ".runtime")
    owner = deepcopy(owner)
    values, _ = _original(root, state, owner)
    final.subset(
        plan,
        dict(
            schema_version=1,
            source_revision=values["source_revision"],
            source_fingerprint=values["source_fingerprint"],
        ),
        "inventory-criteria-source",
    )
    archive = safe_child(state, retention.STORE)
    result = retention.replay(
        root,
        archive,
        pins=originals.copy(),
        values=values,
        freeze=owner["freeze"],
        run_owner=owner["run_owner"],
    )
    final.same(result, {"M19": originals["report"]}, "inventory-replay-pin")
    report = decode(final.blob(archive, originals["report"], final.LIMIT))
    return {"M19": criteria.compare("M19", report, plan)}
