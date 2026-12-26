"""Verify M23 once on the stopped producer, then compare its retained report to M18."""

import os
from copy import deepcopy

from mlsecops import acceptance, storage_pki
from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, now, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_criteria as criteria
from scripts import m18_security_driver as driver
from scripts import m18_security_retention as retention
from scripts import m23_delivery as delivery

REPORT = "evidence/M23.json"
STAGES = delivery.STAGES
LINKS = tuple(stage + "_delivery" for stage in STAGES)
MEASURED = ("workspace", "sql", *STAGES, *LINKS, "transition")


def _original(root, state, owner, plan):
    """Authenticate the historical freeze without renewing or proposing a candidate."""
    require_fields(owner, ("freeze_pin", "freeze", "expected", "run_owner"))
    final.same(owner["run_owner"], producer.run_owner(), "security-attempt")
    expected = owner["expected"]
    require_fields(expected, transfer.IDENTITY)
    source = {k: expected[k] for k in retention.SOURCE_FIELDS}
    final.same(source["source_revision"], os.environ["GITHUB_SHA"], "security-revision")
    final.subset(plan, dict(schema_version=1, **source), "security-plan-source")
    final.same(plan["cases"]["M23"], retention.case_inventory(root), "security-plan-cases")
    final.same(plan["artifacts"]["M23"], retention.artifact_inventory(), "security-plan-artifacts")
    receipt = decode(final.pinned(safe_child(state, transfer.RECEIPT), owner["freeze_pin"]))
    final.subset(
        receipt,
        dict(schema_version=1, **source, image_id=expected["image_id"], freeze=owner["freeze"]),
        "security-freeze",
    )
    final.clean(root, source["source_revision"], source["source_fingerprint"])
    values, _, _ = transfer.delivery.frozen(root, state, receipt)
    final.subset(values, expected, "security-candidate")
    return values


def _gate(root, state, freeze, measured, offline_pin):
    workspace = decode(final.pinned(safe_child(state, "workspace.json"), measured["workspace"]))
    sql = decode(final.pinned(safe_child(state, "storage.json"), measured["sql"]))
    identity = storage_pki.workspace_id(state)
    final.same(workspace["workspace_id"], identity, "security-workspace")
    final.same(sql["workspace_id"], identity, "security-storage")
    # M23_KEYS_FILE_SHA256 covers the original file including the terminating LF.
    files = freeze | {"storage.json": measured["sql"]}
    inputs = {key: files[name] for key, name in delivery.FILES.items()}
    inputs.update(
        {"M23_" + k.upper() + "_SHA256": measured[k] for k in (*STAGES, *LINKS, "transition")}
    )
    inputs["SOURCE_OFFLINE_SHA256"] = offline_pin
    before = {key: os.environ.get(key) for key in inputs}
    try:
        os.environ.update(inputs)
        # The delivery chain and transition are checked before the public owner swap.
        # The offline witness is checked both before and after it.
        with delivery.authority(root, state, os.environ):
            return acceptance.report("M23", "local-cpu", root, state=state)
    finally:
        for key, value in before.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _retain(root, state, owner, pins, plan, *, index_pin=None):
    run = owner["run_owner"]
    runner = dict(GITHUB_RUN_ID=str(run["run_id"]), GITHUB_RUN_ATTEMPT=str(run["run_attempt"]))
    cases, artifacts = plan["cases"]["M23"], plan["artifacts"]["M23"]
    binding = dict(
        schema_version=1,
        scope=driver.SCOPE,
        frozen_inputs_sha256=owner["freeze_pin"],
        expected_cases_sha256=cases,
        expected_artifacts_sha256=artifacts,
        report_sha256=pins["report"],
        artifact_count=len(retention.ARTIFACTS),
        release_ready=False,
    )

    def run_driver(mode, **options):
        result = driver.run(
            root,
            state,
            mode,
            freeze_pin=owner["freeze_pin"],
            pins=pins.copy(),
            owner=runner.copy(),
            expected_cases=cases,
            expected_artifacts=artifacts,
            **options,
        )
        final.subset(result, binding, "security-" + mode)
        return object_id(result["index_sha256"])

    index = run_driver("capture") if index_pin is None else object_id(index_pin)
    final.same(run_driver("replay", index_pin=index), index, "security-index")
    archive = safe_child(state, retention.ARCHIVE)
    report = decode(final.blob(archive, pins["report"], final.LIMIT))
    return criteria.compare("M23", report, plan), index


def finish(root, *, owner, measured, offline_pin, plan, expected):
    count, _ = finish_with_pins(
        root, owner=owner, measured=measured, offline_pin=offline_pin, plan=plan, expected=expected
    )
    return {"M23": count}


def finish_with_pins(root, *, owner, measured, offline_pin, plan, expected):
    """Call after confirmed cluster teardown and SQL stop on the original producer."""
    producer.hosted()
    raw = canonical(plan)
    final.same(digest(raw), object_id(expected), "criteria-changed")
    plan = decode(raw, final.LIMIT)
    owner = deepcopy(owner)
    require_fields(measured, MEASURED)
    measured = {k: object_id(pin) for k, pin in measured.items()}
    state = safe_child(root, ".runtime")
    final.need(
        not any(safe_child(state, name).exists() for name in (REPORT, retention.ARCHIVE)),
        "security-repeat",
    )
    values = _original(root, state, owner, plan)
    freeze = owner["freeze"]
    report = _gate(root, state, freeze, measured, object_id(offline_pin))
    # A qualification error returns the base acceptance envelope. Only an
    # unsuccessful result may omit source_dirty. check_gate rejects both states.
    fields = delivery.REPORT_FIELDS
    if (
        isinstance(report, dict)
        and report.get("status") in ("fail", "inconclusive")
        and "source_dirty" not in report
    ):
        fields = set(fields) - {"source_dirty"}
    require_fields(report, fields)
    refs = final.check_gate("M23", report, values, final.timestamp(now()), plan["cases"]["M23"])
    proposal = freeze[retention.candidate.PROPOSAL]
    final.subset(
        refs,
        {
            "candidate-outage-proposal_sha256": proposal,
            **{"stage-" + k: measured[k] for k in STAGES},
        },
        "security-references",
    )
    count = criteria.compare("M23", report, plan)
    pins = dict(
        report=producer.put(state, REPORT, report),
        proposal=proposal,
        **{k: measured[k] for k in (*STAGES, "transition", "workspace")},
    )
    archived, index = _retain(root, state, owner, pins, plan)
    final.same(archived, count, "security-count")
    return archived, dict(index=index, **pins)
