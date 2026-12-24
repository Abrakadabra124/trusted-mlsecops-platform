"""Bind hosted M06 to the original M21 evaluation, then retain it under the M05 freeze."""

import os

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import decode, require_fields, safe_child
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_intake_campaign as intake
from scripts import controller_intake, delivery_candidate
from scripts import m18_decision_retention as retention
from scripts import m18_delivery_freeze as driver

ENV = "M06_DEMO_SHA256"
REPORT = "evidence/M06.json"
STORE = "m18-M06-originals"
PROPOSAL = producer.transfer.delivery.PROPOSAL


def measure(root, *, intake_pin):
    """Run before proposal issuance. The workflow owns tracking startup and cleanup."""
    producer.hosted()
    state = root / ".runtime"
    producer.require_unproposed(state)
    final.need(not safe_child(state, REPORT).exists(), "repeat-already-measured")
    final.need(ENV not in os.environ, "repeat-inherited")
    revision = os.environ["GITHUB_SHA"]
    origin = decode(final.pinned(safe_child(state, intake.RECEIPT), intake_pin))
    final.subset(
        origin,
        dict(
            schema_version=1,
            run_owner=producer.run_owner(),
            source_revision=revision,
            release_ready=False,
        ),
        "repeat-intake",
    )
    pins = origin["pins"]
    require_fields(pins, intake.retention.FIELDS)
    demo_pin = origin["demo"]
    controller_intake.verify(
        state,
        start_pin=pins["start"],
        capture_pin=pins["capture"],
        gate_pin=pins["report"],
        demo_pin=demo_pin,
        revision=revision,
    )
    demo = decode(final.pinned(safe_child(state, intake.DEMO), demo_pin))
    meta = demo["candidate"]["metadata"]
    os.environ[ENV] = demo_pin
    try:
        result = acceptance.report("M06", "local-cpu", root, state=state)
    finally:
        os.environ.pop(ENV, None)
    final.subset(
        result,
        dict(
            gate="M06",
            profile="local-cpu",
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=revision,
            policy_digest=meta["policy_digest"],
        ),
        "repeat-result",
    )
    final.need(result.get("release_ready", False) is False, "repeat-authorization")
    final.subset(
        result["input_digests"],
        dict(
            frozen_demo=demo_pin,
            candidate_reference=demo["candidate"]["candidate_reference"],
            evaluation_reference=demo["evaluation_reference"],
            dataset_reference=demo["dataset"]["dataset_reference"],
            model_digest=meta["model_digest"],
            candidate_training_input=meta["input_digest"],
            source_fingerprint=meta["source_fingerprint"],
            worker_image=meta["image_id"],
        ),
        "repeat-candidate",
    )
    producer.require_unproposed(state)
    final.pinned(safe_child(state, intake.DEMO), demo_pin)
    return producer.put(state, REPORT, result)


def capture(root, *, pin, owner):
    """Reconcile the original proposal and six-run materials without issuing a proposal."""
    producer.hosted()
    state = root / ".runtime"
    final.same(owner["run_owner"], producer.run_owner(), "repeat-attempt")
    final.same(owner["expected"]["source_revision"], os.environ["GITHUB_SHA"], "repeat-revision")
    values, _ = bridge._fresh(root, state, owner)
    freeze = owner["freeze"]
    final.same(values["frozen_demo"], freeze[intake.DEMO], "repeat-demo")
    checkpoint = delivery_candidate.frozen_reports(
        state,
        demo_pin=freeze[intake.DEMO],
        proposal_pin=freeze[PROPOSAL],
        revision=values["source_revision"],
        profile="m06-checkpoint",
    )
    final.same(checkpoint["reports"], {"M06": pin}, "repeat-report")
    keys = decode(final.pinned(safe_child(state, "trusted-keys.json"), freeze["trusted-keys.json"]))
    driver.verify_reproducibility(state, values, pin)
    archive = retention.capture(state, "M06", pin, values, freeze, keys)
    final.need(archive == safe_child(state, STORE), "repeat-archive")
    final.blob(archive, pin)
    return pin
