"""Close the existing controller intake on the original producer, before proposal issuance."""

import os

from mlsecops import acceptance
from mlsecops import controller_intake as source
from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, bounded_read, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_recovery_campaign as recovery
from scripts import controller_intake as consumer
from scripts import m18_combined_retention as combined
from scripts import m18_criteria as criteria
from scripts import m18_intake_retention as retention

INPUTS = "evidence/ci-producer-inputs.json"
OUTPUTS = "evidence/producer-outputs.private"
REPORT = "evidence/M21.json"
DEMO = "storage-demo.json"
RECEIPT = "evidence/ci-original-intake.private.json"
AUTHORITY_FIELDS = {"M04": "authority", "M20": "authority_qualification"}


def _original(state):
    """Use pins emitted by begin and controller capture, not regenerated replacements."""
    records = bounded_read(safe_child(state, OUTPUTS), final.LIMIT).decode("utf-8").splitlines()
    pins, packets = {}, {}
    for key, name in (("start", source.START), ("capture", source.CAPTURE)):
        matches = [line[len(key) + 1 :] for line in records if line.startswith(key + "=")]
        final.need(len(matches) == 1, "intake-outputs")
        pins[key] = object_id(matches[0])
        packets[key] = decode(final.pinned(safe_child(state, name), pins[key]))
    inputs = decode(bounded_read(safe_child(state, INPUTS)))
    final.same(pins["start"], inputs["start"], "intake-origin")
    final.same(packets["start"]["owner"]["workspace"], inputs["workspace"], "intake-origin")
    final.same(packets["capture"]["start"], pins["start"], "intake-origin")
    return pins, packets["capture"]


def _controller_reports(state, capture, demo):
    """M04 and M20 share the captured authority but are absent from the serving archive."""
    subject = capture["subject"]
    authority = object_id(subject["authority_report"])
    final.same(capture["artifacts"]["authority"], authority, "intake-origin")
    meta = demo["candidate"]["metadata"]
    common = {
        k: subject[k] for k in ("candidate_reference", "evaluation_reference", "dataset_reference")
    }
    common.update(source_fingerprint=meta["source_fingerprint"], model_digest=meta["model_digest"])
    specific = {
        "M04": dict(worker_image=meta["image_id"]),
        "M20": dict(image_id=meta["image_id"], policy_digest=meta["policy_digest"]),
    }
    reports = {}
    for gate, field in AUTHORITY_FIELDS.items():
        raw = bounded_read(safe_child(state, f"evidence/{gate}.json"))
        report = decode(raw)
        final.subset(
            report,
            dict(
                gate=gate,
                profile="local-cpu",
                status="pass",
                exit_code=0,
                source_dirty=False,
                source_revision=os.environ["GITHUB_SHA"],
                policy_digest=meta["policy_digest"],
            ),
            "intake-origin",
        )
        final.subset(report["input_digests"], common | specific[gate], "intake-origin")
        final.same(report["artifact_hashes"].get(field), authority, "intake-origin")
        reports[gate] = digest(raw)
    return reports


def evaluate(root):
    producer.hosted()
    state = root / ".runtime"
    producer.require_unproposed(state)
    final.need(not any(safe_child(state, p).exists() for p in (RECEIPT, REPORT)), "intake-repeat")
    pins, capture = _original(state)
    raw = bounded_read(safe_child(state, DEMO))
    reports = _controller_reports(state, capture, decode(raw))
    demo = digest(raw)
    revision = os.environ["GITHUB_SHA"]
    environment = dict(
        M21_START_SHA256=pins["start"], M21_CAPTURE_SHA256=pins["capture"], M17_DEMO_SHA256=demo
    )
    before = {k: os.environ.get(k) for k in environment}
    try:
        os.environ.update(environment)
        result = acceptance.report("M21", "local-cpu", root, state=state)
    finally:
        for name, value in before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    final.subset(
        result,
        dict(gate="M21", status="pass", exit_code=0, source_dirty=False, source_revision=revision),
        "intake-result",
    )
    pins["report"] = producer.put(state, REPORT, result)
    args = dict(
        start_pin=pins["start"],
        capture_pin=pins["capture"],
        gate_pin=pins["report"],
        demo_pin=demo,
        revision=revision,
    )
    consumer.verify(state, **args)
    wrong = digest(bounded_read(safe_child(state, source.CAPTURE)) + b" ")
    try:
        consumer.verify(state, **(args | {"capture_pin": wrong}))
    except Rejected as error:
        if str(error) != "M21_pin_mismatch:M21-controller-capture.json":
            raise
    else:
        raise Rejected("M21_delivery_digest_substitution_accepted")
    return producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1,
            run_owner=producer.run_owner(),
            source_revision=revision,
            demo=demo,
            pins=pins,
            controller_reports=reports,
            release_ready=False,
        ),
    )


def finish(root, plan, *, expected, receipt_pin):
    """Read the already verified joint campaign after SQL and consumer cleanup."""
    producer.hosted()
    state = root / ".runtime"
    owner = producer.run_owner()
    counts = criteria.verify(state, plan, expected=expected, owner=owner)
    receipt = decode(final.pinned(safe_child(state, RECEIPT), receipt_pin))
    final.subset(
        receipt,
        dict(
            schema_version=1,
            run_owner=owner,
            source_revision=os.environ["GITHUB_SHA"],
            release_ready=False,
        ),
        "intake-attempt",
    )
    pins = receipt["pins"]
    require_fields(pins, retention.FIELDS)
    reports = receipt.get("controller_reports")
    require_fields(reports, AUTHORITY_FIELDS)
    for gate, pin in reports.items():
        final.pinned(safe_child(state, f"evidence/{gate}.json"), pin, 16 * final.LIMIT)
    joint = decode(bounded_read(safe_child(state, recovery.RECEIPT)))
    six = joint["serving_owner"]
    final.same(six["run_owner"], owner, "intake-serving-owner")
    final.same(six["freeze"][DEMO], receipt["demo"], "intake-serving-demo")
    archive = combined.serving.location(root, state / "ci-serving-native/retained")
    target = combined.serving.location(root, state / retention.STORE)
    final.need(
        not target.is_relative_to(archive) and not archive.is_relative_to(target), "intake-overlap"
    )
    values, _ = combined._frozen_values(root, archive, six)
    final.same(values["source_revision"], receipt["source_revision"], "intake-revision")
    args = dict(pins=pins, values=values, freeze=six["freeze"], run_owner=owner)
    original = {"M21": pins["report"]}
    final.same(retention.capture(root, state, **args), original, "intake-capture")
    final.same(retention.replay(root, target, **args), original, "intake-replay")
    report = decode(final.blob(target, pins["report"], final.LIMIT))
    counts["M21"] = criteria.compare("M21", report, plan)
    return counts
