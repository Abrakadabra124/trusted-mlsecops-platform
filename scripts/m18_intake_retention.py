"""Preserve original M21 readbacks and verify them independently of the live controller."""

from mlsecops import controller_intake as source
from mlsecops import final_evidence as final
from mlsecops import intake_gate
from mlsecops.contracts import (
    bounded_read,
    canonical,
    decode,
    digest,
    now,
    require_fields,
    safe_child,
)
from mlsecops.storage import object_id
from scripts import controller_intake as intake
from scripts import m18_serving_retention as storage

STORE = "m18-M21-originals"
FIELDS = ("start", "capture", "report")


def _verify(root, fetch, *, pins, values, freeze, run_owner):
    require_fields(pins, FIELDS)
    objects, files = {}, {}

    def read(name, pin):
        ref = object_id(pin)
        raw = fetch(name, ref)
        final.same(digest(raw), ref, "intake-material-pin")
        data = decode(raw)
        final.need(raw == canonical(data) + b"\n", "intake-material-format")
        files[name] = data
        objects[ref] = raw
        return data

    final.same(freeze["storage-demo.json"], values["frozen_demo"], "intake-demo")
    intake.verify_records(
        read,
        start_pin=pins["start"],
        capture_pin=pins["capture"],
        gate_pin=pins["report"],
        demo_pin=freeze["storage-demo.json"],
        revision=values["source_revision"],
        run=str(run_owner["run_id"]),
        attempt=str(run_owner["run_attempt"]),
    )
    report = files["evidence/M21.json"]
    final.evidence_text(objects[pins["report"]])
    components = intake.component_cases()
    cases = {f"{name}:{case}" for name, ids in components.items() for case in ids}
    cases.update(("signed-materials-reconciliation", "scoped-controller-native-intake-matrix"))
    refs = final.check_gate(
        "M21", report, values, final.timestamp(now()), digest(canonical(sorted(cases)))
    )
    require_fields(refs, (*components, "intake_gate", "controller_capture"))
    final.same(
        report["input_digests"]["host_contracts"],
        intake_gate.contract_source(root),
        "intake-source",
    )
    final.subset(
        files[source.START]["owner"],
        dict(fingerprint=values["source_fingerprint"], keys=freeze["trusted-keys.json"]),
        "intake-owner",
    )
    captured = files[source.CAPTURE]
    require_fields(captured["artifacts"], source.PACKETS)
    final.same(
        captured["subject"]["authority_report"],
        captured["artifacts"]["authority"],
        "intake-authority",
    )
    controller = files[source.PACKETS["controller"]]
    demo = files["storage-demo.json"]
    final.subset(
        controller["publisher"]["result"],
        dict(
            metadata=demo["candidate"]["metadata"],
            candidate_reference=values["candidate_reference"],
        ),
        "intake-controller-candidate",
    )
    final.subset(
        controller["scorer"]["result"],
        dict(evaluation=demo["evaluation"], evaluation_reference=values["evaluation_reference"]),
        "intake-controller-evaluation",
    )
    final.same(files[source.MATRIX]["model_digest"], values["model"], "intake-matrix-model")
    primary = files["evidence/intake-gate.json"]
    final.same(primary["component_status"], "pass", "intake-component")
    final.same(
        report["metrics"], dict(checks=primary["checks"], **primary["metrics"]), "intake-metrics"
    )
    final.same(report["residual_risks"], primary["limitations"], "intake-limitations")
    final.primary("M21", report, objects.__getitem__, values)
    return objects


def capture(root, state, **owner):
    objects = _verify(root, lambda name, _: bounded_read(safe_child(state, name)), **owner)
    archive = safe_child(state, STORE)
    report = objects.pop(owner["pins"]["report"])
    for raw in objects.values():
        storage.put(archive, raw)
    storage.put(archive, report)
    return replay(root, archive, **owner)


def replay(root, archive, **owner):
    _verify(root, lambda _, ref: final.blob(archive, ref), **owner)
    return {"M21": owner["pins"]["report"]}
