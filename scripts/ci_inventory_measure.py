"""Measure M19 on the original producer after M05. The gate runs separately after shutdown."""

import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mlsecops import controller_intake, inventory_fleet, storage_pki
from mlsecops import final_evidence as final
from mlsecops import inventory_gate as gate
from mlsecops.contracts import (
    Rejected,
    bounded_read,
    canonical,
    decode,
    digest,
    require_fields,
    safe_child,
)
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_intake_campaign as intake
from scripts import inventory_deployment_native as native
from scripts import inventory_fleet_materials as materials
from scripts.ci_campaign_guard import isolated_environment

PROPOSAL = producer.transfer.delivery.PROPOSAL
CLAIM = "ci-inventory-measure-claim"
MARKERS = {"workspace": "workspace.json", "sql": "storage.json"}
OUTPUTS = (materials.FILE, gate.PACKET, "evidence/M19.json")


def _original(state, owner):
    """The M05 owner pins the candidate. The earlier controller also identifies its SQL store."""
    freeze = owner["freeze"]
    require_fields(freeze, producer.transfer.delivery.FILES)
    files = {
        name: decode(final.pinned(safe_child(state, name), pin)) for name, pin in freeze.items()
    }
    raw = {key: bounded_read(safe_child(state, path)) for key, path in MARKERS.items()}
    marker = decode(raw["sql"])
    workspace = storage_pki.workspace_id(state)
    final.same(marker["workspace_id"], workspace, "inventory-workspace")
    inputs = decode(bounded_read(safe_child(state, intake.INPUTS)))
    final.same(inputs["workspace"], workspace, "inventory-producer")
    start = decode(final.pinned(safe_child(state, controller_intake.START), inputs["start"]))
    expected, run = owner["expected"], owner["run_owner"]
    final.same(
        start["owner"],
        dict(
            workspace=workspace,
            container=marker["container_id"],
            revision=expected["source_revision"],
            fingerprint=expected["source_fingerprint"],
            run=str(run["run_id"]),
            attempt=str(run["run_attempt"]),
            keys=freeze["trusted-keys.json"],
        ),
        "inventory-controller",
    )
    # M19 consumes canonical public keys. The freeze and delivery receipt pin file bytes.
    os.environ.update(
        M19_PROPOSAL_SHA256=freeze[PROPOSAL],
        M19_DEMO_SHA256=freeze[intake.DEMO],
        M19_TRUST_SHA256=freeze["storage-trust.json"],
        M19_KEYS_SHA256=digest(canonical(files["trusted-keys.json"])),
        M19_WORKSPACE_ID=workspace,
    )
    return {key: digest(content) for key, content in raw.items()}, marker, files[PROPOSAL]


def _unchanged(state, freeze, pins):
    # gate.inputs compares decoded markers. Keep the original file representations too.
    for key, name in MARKERS.items():
        final.pinned(safe_child(state, name), pins[key], 16 * final.LIMIT)
    for name, pin in freeze.items():
        final.pinned(safe_child(state, name), pin)


def _claim(state):
    final.need(not any(safe_child(state, name).exists() for name in OUTPUTS), "inventory-repeat")
    try:
        # A failed native call can already have created the two auxiliary proposals.
        safe_child(state, CLAIM).mkdir(mode=0o700)
    except FileExistsError:
        raise Rejected("inventory-repeat") from None


def _check_capture(record, delivery, expected):
    final.same(record.get("schema_version"), 2, "inventory-schema")
    final.same(record["storage_sha256"], delivery["storage_sha256"], "inventory-sql")
    fleet = record.get("fleet")
    final.need(isinstance(fleet, dict), "inventory-fleet")
    require_fields(fleet["deployments"], inventory_fleet.ROLES)
    binding = delivery["owner"]
    final.same(fleet["owner"], binding, "inventory-fleet-owner")
    traffic = record["traffic"]
    final.same(fleet["campaign"], traffic["campaign"], "inventory-campaign")
    final.same(traffic["proposal_sha256"], binding["proposal_pin"], "inventory-proposal")
    final.subset(traffic, {k: binding[k] for k in ("source", "runner", "methods")}, "inventory-run")
    final.subset(traffic["candidate"], expected, "inventory-candidate")


def measure(root, *, owner):
    """Use the owner returned by ci_isolation_campaign.resume while producer SQL is running."""
    producer.hosted()
    final.need(not any(k.startswith("M19_") for k in os.environ), "inventory-inherited")
    owner = decode(canonical(owner))
    final.same(owner["run_owner"], producer.run_owner(), "inventory-attempt")
    final.same(owner["expected"]["source_revision"], os.environ["GITHUB_SHA"], "inventory-revision")
    final.need(Path(os.environ["GITHUB_WORKSPACE"]).resolve() == root.resolve(), "inventory-root")
    state = safe_child(root, ".runtime")
    with (
        isolated_environment(),
        open(os.devnull, "w", encoding="utf-8") as sink,
        redirect_stdout(sink),
        redirect_stderr(sink),
    ):
        os.environ.pop("GITHUB_OUTPUT", None)
        bridge._fresh(root, state, owner)
        pins, marker, proposal = _original(state, owner)
        binding, live, files = gate.inputs(root, state)
        final.same(live, marker, "inventory-marker")
        final.same(files["delivery"]["files"], owner["freeze"], "inventory-files")
        final.subset(owner["expected"], binding["source"], "inventory-source")
        final.same(binding["proposal_pin"], owner["freeze"][PROPOSAL], "inventory-proposal")
        run = owner["run_owner"]
        final.same(
            binding["runner"],
            dict(GITHUB_RUN_ID=str(run["run_id"]), GITHUB_RUN_ATTEMPT=str(run["run_attempt"])),
            "inventory-runner",
        )
        _claim(state)
        inputs = materials.existing(root, state)
        final.same(inputs["delivery"], files["delivery"], "inventory-delivery")
        require_fields(inputs["reports"], set(inventory_fleet.ROLES.values()))
        final.same(inputs["reports"]["current"], proposal, "inventory-current")
        _unchanged(state, owner["freeze"], pins)
        pins["fleet_inputs"] = producer.put(state, materials.FILE, inputs)
        os.environ["M19_FLEET_INPUTS_SHA256"] = pins["fleet_inputs"]
        record = native.capture(root, state, full=True)
        _check_capture(record, files["delivery"], owner["expected"])
        bridge._fresh(root, state, owner)
        _unchanged(state, owner["freeze"], pins)
        final.pinned(safe_child(state, materials.FILE), pins["fleet_inputs"], 16 * final.LIMIT)
        pins["primary"] = producer.put(state, gate.PACKET, record)
        return pins
