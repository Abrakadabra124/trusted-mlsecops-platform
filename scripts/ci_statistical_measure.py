"""Measure M08 and M09 on the same verified producer before proposal issuance."""

import os

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import (
    Rejected,
    bounded_read,
    canonical,
    decode,
    digest,
    now,
    require_fields,
    safe_child,
)
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_intake_campaign as intake
from scripts import controller_intake
from scripts import m18_adversarial_retention as adversarial

GATES = ("M08", "M09")
CLAIM = "ci-statistical-measure-claim"


class GateRejected(Rejected):
    """Keep the producer's gate label separate from the private cause."""


def _original(root, state, intake_pin):
    revision = os.environ["GITHUB_SHA"]
    receipt = decode(final.pinned(safe_child(state, intake.RECEIPT), intake_pin))
    final.subset(
        receipt,
        dict(
            schema_version=1,
            run_owner=producer.run_owner(),
            source_revision=revision,
            release_ready=False,
        ),
        "statistical-intake",
    )
    pins = receipt["pins"]
    require_fields(pins, intake.retention.FIELDS)
    controller_intake.verify(
        state,
        start_pin=pins["start"],
        capture_pin=pins["capture"],
        gate_pin=pins["report"],
        demo_pin=receipt["demo"],
        revision=revision,
    )
    files = {
        intake.RECEIPT: intake_pin,
        intake.DEMO: receipt["demo"],
        intake.REPORT: pins["report"],
        intake.source.START: pins["start"],
        intake.source.CAPTURE: pins["capture"],
    }

    def read(name):
        return decode(final.pinned(safe_child(state, name), files[name]))

    demo = read(intake.DEMO)
    inputs = read(intake.REPORT)["input_digests"]
    files["trusted-keys.json"] = read(intake.source.START)["owner"]["keys"]
    for name in ("workspace.json", "storage.json", "storage-trust.json"):
        files[name] = digest(bounded_read(safe_child(state, name)))
    final.same(digest(canonical(read("storage-trust.json"))), inputs["trust"], "statistical-trust")
    meta = demo["candidate"]["metadata"]
    splits = meta["materials"]
    values = dict(
        source_revision=revision,
        source_fingerprint=meta["source_fingerprint"],
        source=meta["source_fingerprint"],
        policy=meta["policy_digest"],
        candidate_reference=demo["candidate"]["candidate_reference"],
        evaluation_reference=demo["evaluation_reference"],
        dataset_reference=demo["dataset"]["dataset_reference"],
        model_digest=meta["model_digest"],
        candidate_training_input=meta["input_digest"],
        image=meta["image_id"],
        image_id=meta["image_id"],
        data_lock=inputs["data_lock"],
        train=splits["train.json"]["sha256"],
        validation=splits["validation.json"]["sha256"],
        training_materials=digest(
            canonical({k: splits[k] for k in ("train.json", "validation.json")})
        ),
    )
    return values, files


def _check(state, gate, report, values, expected_cases, primary):
    refs = final.check_gate(gate, report, values, final.timestamp(now()), expected_cases)
    field = final.PRIMARY[gate]
    require_fields(refs, (field, "campaign", "primary_materials", "contracts", "candidate_binding"))
    for pin in refs.values():
        object_id(pin)
    packet = decode(final.pinned(safe_child(state, primary), refs[field]))
    final.subset(
        packet,
        dict(
            status="pass",
            source_revision=values["source_revision"],
            source_dirty=False,
            release_ready=False,
            cases=report["cases"],
            checks=report["metrics"]["checks"],
            artifact_hashes={k: v for k, v in refs.items() if k != field},
        ),
        "statistical-primary",
    )
    # The acceptance wrapper adds source_fingerprint to M08's native source alias.
    final.same(
        {"source_fingerprint": values["source_fingerprint"], **packet["input_digests"]},
        report["input_digests"],
        "statistical-primary-inputs",
    )
    return refs[field]


def measure(root, *, intake_pin):
    """The caller stops tracking first and retains the returned pins for later archival."""
    producer.hosted()
    state = root / ".runtime"
    producer.require_unproposed(state)
    outputs = {g: f"evidence/{g}.json" for g in GATES}
    primary = {g: f"evidence/{adversarial.NAMES[g]}-gate.json" for g in GATES}
    native = {g: f"evidence/{adversarial.NAMES[g]}.json" for g in GATES}
    values, files = _original(root, state, intake_pin)

    def unchanged():
        producer.require_unproposed(state)
        final.pinned(safe_child(root, "data.lock"), values["data_lock"])
        for name, pin in files.items():
            limit = adversarial.BULK_LIMIT if name in native.values() else final.LIMIT
            final.pinned(safe_child(state, name), pin, limit)
        for name in (*outputs.values(), *primary.values(), *native.values()):
            if name not in files:
                final.need(not safe_child(state, name).exists(), "statistical-duplicate")

    unchanged()
    expected = {g: digest(canonical(sorted(adversarial.case_inventory(root, g)))) for g in GATES}
    # An interrupted native call may already have measured the candidate.
    try:
        safe_child(state, CLAIM).mkdir(mode=0o700)
    except FileExistsError:
        raise Rejected("statistical-duplicate") from None

    reports = {}
    for gate in GATES:
        try:
            result = acceptance.report(
                gate, "local-cpu", root, state=state, raise_statistical_rejection=True
            )
            files[primary[gate]] = _check(
                state, gate, result, values, expected[gate], primary[gate]
            )
            raw = bounded_read(safe_child(state, native[gate]), adversarial.BULK_LIMIT)
            # M08 pins the original file including its newline, M09 the canonical document.
            campaign = digest(raw if gate == "M08" else canonical(decode(raw)))
            final.same(campaign, result["artifact_hashes"]["campaign"], "statistical-campaign")
            files[native[gate]] = digest(raw)
            unchanged()
            reports[gate] = result
        except Rejected as error:
            raise GateRejected(gate) from error

    pins = {}
    for gate, result in reports.items():
        pins[gate] = producer.put(state, outputs[gate], result)
        files[outputs[gate]] = pins[gate]
        unchanged()
    return pins
