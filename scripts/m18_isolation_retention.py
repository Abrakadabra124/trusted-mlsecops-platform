"""Retain the original M01, M04, M05 and M20 on one proposal, without starting services."""

import os
import sys
from pathlib import Path

from mlsecops import authority_qualification as authority
from mlsecops import final_evidence as final
from mlsecops.authority_probe import MUTATIONS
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
from scripts import ci_serving_retention as storage
from scripts import m18_delivery_freeze as freeze
from scripts import m18_serving_retention as primary

GATES = ("M01", "M04", "M05", "M20")
COMPONENTS = ("isolation", "protocol", "controller", "outputs", "access")
FILES = {
    "M01": {final.PRIMARY["M01"]: freeze.PRIMARY["M01"]},
    "M04": freeze.ACCESS_FILES,
    "M05": freeze.TRAINING_FILES,
    "M20": {
        **{k: "M20-" + k + ".json" for k in (*COMPONENTS, "contracts")},
        final.PRIMARY["M20"]: "authority-qualification.json",
    },
}
STORE = "m18-isolation-originals"
TRAINING = (
    "M04-real-access-and-network-denials",
    "actual-candidate-not-fixture-or-approved-release",
    "deadline-enforced-during-inference",
    "oom-enforced-during-inference",
    "same-model-predictions-before-during-after",
    "serving-worker-not-restarted",
)
INTEGRATION = (
    "parser-outside-privileged-scorer",
    "bounded-native-scorer-memory",
    *(
        f"positive-{i}:{check}"
        for i in range(2)
        for check in ("independent-persisted-signature", "subject-binding")
    ),
    "protected-data-and-releases-unchanged",
    "three-valid-evaluations-plus-spent-reservations-only",
    "profile-unchanged-through-gate",
    *(
        f"cleanup:{ns}:{resource}"
        for ns in ("ml-scorer", "ml-publisher", "ml-train", "ml-eval")
        for resource in ("jobs", "pods", "configmaps")
    ),
)


def _passes(names):
    return [dict(id=name, status="pass", expected=True, actual=True) for name in names]


def _fields(values, *keys):
    return {k: values[k] for k in keys}


def _authority(report, packet, values, get):
    # Recompute the same five component summaries as the native producer.
    refs = report["artifact_hashes"]
    parts = {name: decode(get(refs[name])) for name in COMPONENTS}
    contracts = decode(get(refs["contracts"]))
    final.subset(contracts, dict(status="pass", checks=len(contracts["cases"])), "lab-contracts")
    binding = _fields(
        values,
        "source_fingerprint",
        "image_id",
        "candidate_reference",
        "dataset_reference",
        "model_digest",
        "policy_digest",
    )
    rows, hashes = authority.combine(parts, binding)
    final.subset(refs, hashes, "lab-authority-components")
    rows.extend({**c, "id": "contracts:" + c["id"]} for c in contracts["cases"])
    rest = _passes("gate:" + n for n in INTEGRATION)
    final.same(
        {
            c["id"]: c["actual"]
            for c in parts["outputs"]["cases"]
            if c["id"].endswith(":exact-rejection")
        },
        {name + ":exact-rejection": reason for name, reason in MUTATIONS.items()},
        "lab-authority-rejections",
    )
    final.same(report["cases"], rows + rest, "lab-authority-cases")
    counts = {k: len(v["cases"]) for k, v in parts.items()}
    counts.update(contracts=len(contracts["cases"]), integration=len(rest))
    final.same(parts["outputs"]["negative_batches"], len(MUTATIONS), "lab-authority-batches")
    final.subset(
        packet,
        dict(
            **binding,
            scope="M20-synthetic-local-worker-evaluator-authority",
            release_ready=False,
            component_checks=counts,
            negative_native_batches=len(MUTATIONS),
            evaluation_reference=values["evaluation_reference"],
        ),
        "lab-authority",
    )
    final.same(
        packet["artifact_hashes"], _fields(refs, *COMPONENTS, "contracts"), "lab-authority-hashes"
    )
    final.same(
        report["input_digests"]["evaluation_reference"],
        values["evaluation_reference"],
        "lab-authority-evaluation",
    )
    final.same(
        report["metrics"],
        dict(checks=len(report["cases"]), negative_native_batches=len(MUTATIONS), **counts),
        "lab-authority-metrics",
    )


def _faults(observed):
    ref = object_id(observed["response_sha256"])
    final.subset(observed, dict(status="pass", serving_worker_unchanged=True), "lab-serving")
    final.same(observed["before"]["response_sha256"], ref, "lab-before")
    require_fields(observed["faults"], ("deadline", "oom"))
    for mode, fault in observed["faults"].items():
        probe, samples = fault["probe"], fault["during"]
        final.need(probe["condition"] == "Failed" and bool(probe["pod_uid"]), "lab-fault-condition")
        if mode == "deadline":
            elapsed = probe["elapsed_seconds"]
            final.need(
                probe["reason"] == "DeadlineExceeded"
                and type(elapsed) in (float, int)
                and 0 <= elapsed <= 45,
                "lab-deadline",
            )
        else:
            final.same(probe["termination"], "OOMKilled", "lab-oom")
        final.need(isinstance(samples, list) and 0 < len(samples) <= 5000, "lab-sample-count")
        for sample in samples:
            final.subset(sample, dict(pod_uid=probe["pod_uid"], response_sha256=ref), "lab-sample")
            final.need(type(sample["running_after_response"]) is bool, "lab-observation")
        count = sum(s["running_after_response"] for s in samples)
        final.need(count > 0, "lab-overlap")
        final.same(probe["observations"], count, "lab-running-count")
        final.same(fault["after"]["response_sha256"], ref, "lab-after")


def _join(reports, packets, get, values, proposal):
    refs = {g: r["artifact_hashes"] for g, r in reports.items()}
    access, training, auth = refs["M04"], refs["M05"], refs["M20"]
    final.same(access["authority"], auth[final.PRIMARY["M20"]], "lab-authority-pin")
    final.subset(access, _fields(auth, "access", "isolation", "controller"), "lab-access-pins")
    # M04 and M20 pin the LF. M05 pins the same components as canonical JSON without LF.
    for key, pin in (("access", access[final.PRIMARY["M04"]]), ("isolation", auth["isolation"])):
        final.same(training[key], digest(canonical(decode(get(pin)))), "lab-training-pins")
    source = _fields(values, "source_fingerprint", "source_revision", "image_id")
    final.subset(packets["M01"], source, "lab-foundation")
    final.same(
        packets["M01"]["images"]["worker"]["image_id"], source["image_id"], "lab-foundation-worker"
    )
    _authority(reports["M20"], packets["M20"], values, get)
    runtime = decode(get(auth["isolation"]))["cases"]
    final.same(
        reports["M05"]["cases"],
        _passes(TRAINING) + [dict(c, id="runtime:" + c["id"]) for c in runtime],
        "lab-training-cases",
    )
    final.same(reports["M05"]["input_digests"]["proposal_packet"], proposal, "lab-proposal-packet")
    identity = _fields(
        values,
        "candidate_reference",
        "model_sha256",
        "evaluation_reference",
        "proposal_reference",
        "subject_sha256",
    )
    final.subset(
        packets["M05"],
        dict(
            **identity,
            proposal_packet=proposal,
            **_fields(source, "source_fingerprint", "image_id"),
        ),
        "lab-isolation",
    )
    final.subset(
        decode(get(training["serving_qualification"])),
        dict(
            **identity,
            status="pass",
            release_ready=False,
            source=source,
            source_dirty=False,
            scope="actual-candidate-serving-qualification-not-release-approval",
        ),
        "lab-serving-owner",
    )
    _faults(packets["M05"]["serving_under_fault"])


def _verify(root, pins, values, proposal, read):
    require_fields(pins, GATES)
    object_id(proposal)
    reports, packets, objects = {}, {}, {}
    schedule = decode(bounded_read(root / "policies/m18-foundation-intake.json"))["M01"]
    latest = final.timestamp(now())

    def load(filename, pin, *, line=True):
        raw = read(filename, object_id(pin), line)
        final.need(digest(raw) == pin, "lab-material-pin")
        value = decode(raw)
        final.need(raw == canonical(value) + (b"\n" if line else b""), "lab-material-format")
        objects[pin] = raw
        return value

    for gate in GATES:
        report = reports[gate] = load(gate + ".json", pins[gate])
        final.evidence_text(objects[pins[gate]])
        refs = report["artifact_hashes"]
        require_fields(refs, FILES[gate])
        for name, path in FILES[gate].items():
            is_primary = name == final.PRIMARY[gate]
            obj = load(path, refs[name], line=gate != "M05" or is_primary)
            if is_primary:
                packets[gate] = obj
        packet = packets[gate]
        final.subset(
            packet, dict(schema_version=1, checks=len(report["cases"])), "lab-primary-count"
        )
        names = sorted(c["id"] for c in packet["cases"])
        if gate == "M01":
            final.same(
                {c["id"]: c["actual"] for c in report["cases"]}, schedule, "lab-foundation-policy"
            )
        final.check_gate(gate, report, values, latest, digest(canonical(names)))
        final.primary(gate, report, objects.__getitem__, values)
    _join(reports, packets, objects.__getitem__, values, proposal)
    return objects


def capture(root, state, archive, *, pins, values, proposal):
    """Allowlist immutable producer files only. Do not copy the working directory."""
    state, archive = (
        storage.location(root, state) if state != root / ".runtime" else storage.plain(state),
        storage.location(root, archive),
    )
    final.need(
        not state.is_relative_to(archive) and not archive.is_relative_to(state / "evidence"),
        "lab-overlap",
    )
    final.need(state == root / ".runtime" or not archive.is_relative_to(state), "lab-nested")

    def read(name, pin, line):
        raw = bounded_read(safe_child(state, "evidence/" + name), primary.LIMIT)
        final.need(raw.endswith(b"\n"), "lab-original-lf")
        return raw if line else raw[:-1]

    objects = _verify(root, pins, values, proposal, read)
    for raw in objects.values():
        primary.put(archive, raw)
    return replay(root, archive, pins=pins, values=values, proposal=proposal)


def replay(root, archive, *, pins, values, proposal):
    archive = storage.location(root, archive)
    _verify(root, pins, values, proposal, lambda name, pin, line: final.blob(archive, pin))
    return dict(pins)


def run(root, mode, freeze_pin, pins):
    final.need(mode in ("capture", "replay"), "lab-mode")
    state = root / ".runtime"
    receipt = decode(final.pinned(safe_child(state, freeze.RECEIPT), freeze_pin))
    revision, fingerprint = receipt["source_revision"], receipt["source_fingerprint"]
    final.clean(root, revision, fingerprint)
    values, _, _ = final.frozen(root, state, receipt, revision, fingerprint)
    args = dict(
        pins=pins, values=values, proposal=receipt["freeze"]["evidence/release-native.json"]
    )
    archive = state / STORE
    if mode == "capture":
        capture(root, state, archive, **args)
    else:
        replay(root, archive, **args)
    final.clean(root, revision, fingerprint)


def main():
    try:
        (mode,) = sys.argv[1:]
        run(
            Path(__file__).resolve().parents[1],
            mode,
            os.environ["M18_FREEZE_SHA256"],
            {g: os.environ[g + "_REPORT_SHA256"] for g in GATES},
        )
    except (Rejected, OSError, KeyError, ValueError, TypeError):
        sys.exit("M18 isolation primary verification failed")
    print("M18 isolation originals verified (4 reports, release_ready=false)")


if __name__ == "__main__":
    main()
