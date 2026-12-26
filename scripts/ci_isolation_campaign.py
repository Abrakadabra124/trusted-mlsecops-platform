"""Bind M05 to the sole proposal while its original cluster still exists."""

import os

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import bounded_read, canonical, decode, digest, require_fields, safe_child
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_intake_campaign as intake
from scripts import ci_recovery_campaign as recovery
from scripts import controller_delivery
from scripts import m18_combined_retention as combined
from scripts import m18_isolation_retention as lab

RECEIPT = "evidence/ci-original-isolation.private.json"
REPORT = "evidence/M05.json"
ENV = "R1_ISOLATION_PROPOSAL_SHA256"
PROPOSAL = producer.transfer.delivery.PROPOSAL


def _read(state, pin, run_owner):
    receipt = decode(final.pinned(safe_child(state, RECEIPT), pin))
    final.subset(receipt, dict(schema_version=1, release_ready=False), "isolation-schema")
    owner = receipt["owner"]
    require_fields(owner, ("freeze", "freeze_pin", "expected", "run_owner"))
    final.same(owner["run_owner"], run_owner, "isolation-attempt")
    require_fields(receipt["reports"], lab.GATES)
    require_fields(receipt["upstream"], producer.upstream.GATES)
    return receipt


def _measure(root, state, proposal):
    final.need(ENV not in os.environ, "isolation-inherited")
    os.environ[ENV] = proposal
    try:
        result = acceptance.report("M05", "local-cpu", root, state=state)
    finally:
        os.environ.pop(ENV, None)
    final.subset(
        result,
        dict(
            gate="M05",
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=os.environ["GITHUB_SHA"],
        ),
        "isolation-result",
    )
    final.same(result["input_digests"]["proposal_packet"], proposal, "isolation-proposal")
    return producer.put(state, REPORT, result)


def start(root, *, intake_pin):
    producer.hosted()
    state = root / ".runtime"
    final.need(
        not any(safe_child(state, p).exists() for p in (RECEIPT, REPORT)), "isolation-repeat"
    )
    run = producer.run_owner()
    origin = decode(final.pinned(safe_child(state, intake.RECEIPT), intake_pin))
    source = producer.source(root, producer.IMAGE)
    final.subset(
        origin,
        dict(
            schema_version=1,
            run_owner=run,
            source_revision=os.environ["GITHUB_SHA"],
            release_ready=False,
        ),
        "isolation-intake",
    )
    final.same(source["source_revision"], os.environ["GITHUB_SHA"], "isolation-revision")
    foundation = digest(bounded_read(safe_child(state, "evidence/M01.json")))
    dataset_report = safe_child(state, "evidence/M02.json")
    dataset_pin = digest(bounded_read(dataset_report))
    owner = producer.freeze_original(root, state, source, run, {})
    freeze = owner["freeze"]
    final.same(freeze[intake.DEMO], origin["demo"], "isolation-demo")
    proposal = freeze[PROPOSAL]
    keys = decode(final.pinned(safe_child(state, "trusted-keys.json"), freeze["trusted-keys.json"]))
    measured = _measure(root, state, proposal)
    scoped = controller_delivery.reconcile(
        state,
        demo_pin=origin["demo"],
        proposal_pin=proposal,
        revision=source["source_revision"],
        keys_pin=digest(canonical(keys)),
    )
    require_fields(origin["controller_reports"], intake.AUTHORITY_FIELDS)
    pins = dict(M01=foundation, M05=measured, **origin["controller_reports"])
    final.subset(scoped, {k: pins[k] for k in ("M04", "M05", "M20")}, "isolation-controller")
    values, _ = bridge._fresh(root, state, owner)
    stored = lab.capture(
        root, state, state / lab.STORE, pins=pins, values=values, proposal=proposal
    )
    final.same(stored, pins, "isolation-capture")
    final.pinned(dataset_report, dataset_pin)
    return producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1,
            owner=owner,
            reports=pins,
            upstream=dict(M02=dataset_pin, M03=scoped["M03"], M07=scoped["M07"]),
            intake_pin=intake_pin,
            release_ready=False,
        ),
    )


def resume(root, state, *, pin, run_owner, source):
    """No new proposal. Recheck the original validity window after cluster shutdown."""
    receipt = _read(state, pin, run_owner)
    owner = receipt["owner"]
    final.subset(owner["expected"], source, "isolation-source")
    bridge._fresh(root, state, owner)
    for gate, expected in receipt["upstream"].items():
        final.pinned(safe_child(state, "evidence/" + gate + ".json"), expected)
    return owner


def _joint(state, joint):
    """Reconcile all duplicated pins with the separate serving export after cleanup."""
    final.subset(
        joint, dict(schema_version=1, status="inconclusive", release_ready=False), "isolation-joint"
    )
    serving = joint["serving_owner"]
    six = serving["report_pins"]
    require_fields(six, combined.campaign.GATES)
    expected = dict(**six, M16=joint["canary_pins"]["report"], M17=joint["recovery_pins"]["report"])
    final.same(joint["reports"], expected, "isolation-reports")
    exported = decode(bounded_read(safe_child(state, "ci-serving-native/retention-private.json")))
    final.same(
        exported,
        dict(authority=serving, index_pin=joint["serving_index_pin"], release_ready=False),
        "isolation-export",
    )


def finish(root, plan, *, expected, pin, intake_pin):
    from scripts import ci_isolation_criteria

    producer.hosted()
    state = root / ".runtime"
    receipt = _read(state, pin, producer.run_owner())
    final.same(receipt["intake_pin"], intake_pin, "isolation-origin")
    joint = decode(bounded_read(safe_child(state, recovery.RECEIPT)))
    serving = joint["serving_owner"]
    final.subset(serving, receipt["owner"], "isolation-owner")
    _joint(state, joint)
    final.subset(joint["reports"], receipt["upstream"], "isolation-upstream")
    for gate, original in receipt["reports"].items():
        final.pinned(safe_child(state, "evidence/" + gate + ".json"), original, 16 * final.LIMIT)
    retained = combined.serving.location(root, state / "ci-serving-native/retained")
    archive = combined.serving.location(root, state / lab.STORE)
    final.need(
        not archive.is_relative_to(retained) and not retained.is_relative_to(archive),
        "isolation-overlap",
    )
    combined.serving.replay(root, retained, index_pin=joint["serving_index_pin"], **serving)
    values, _ = combined._frozen_values(root, retained, serving)
    return ci_isolation_criteria.verify(
        root,
        archive,
        pins=receipt["reports"],
        values=values,
        proposal=serving["freeze"][PROPOSAL],
        plan=plan,
        expected=expected,
    )
