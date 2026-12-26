"""Bind the two private receipts and retain the controller history of one proposal."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_isolation_criteria
from scripts import m18_criteria as criteria


def _receipt(state, name, pin):
    raw = final.pinned(safe_child(state, name), pin)
    record = decode(raw)
    final.need(isinstance(record, dict) and raw == canonical(record) + b"\n", "controller-receipt")
    return record


def check_receipts(state, pins):
    """Reopen the exact pair after replay, before publishing a draft."""
    require_fields(pins, ("isolation", "intake"))
    record = _receipt(state, isolation.RECEIPT, pins["isolation"])
    final.same(record.get("intake_pin"), pins["intake"], "controller-link")
    _receipt(state, intake.RECEIPT, pins["intake"])


def inputs(root, *, owner, upstream, isolation_pin):
    """Use only the signed isolation pin and the independently verified serving owner."""
    state = safe_child(root, ".runtime")
    require_fields(owner, ("freeze", "freeze_pin", "expected", "run_owner"))
    require_fields(upstream, producer.upstream.GATES)
    record = _receipt(state, isolation.RECEIPT, isolation_pin)
    binding = dict(schema_version=1, owner=owner, upstream=upstream, release_ready=False)
    require_fields(record, (*binding, "reports", "intake_pin"))
    final.subset(record, binding, "controller-owner")
    reports = record["reports"]
    require_fields(reports, isolation.lab.GATES)
    origin = _receipt(state, intake.RECEIPT, record["intake_pin"])
    expected = dict(
        schema_version=1,
        run_owner=owner["run_owner"],
        source_revision=owner["expected"]["source_revision"],
        demo=owner["freeze"][intake.DEMO],
        controller_reports={gate: reports[gate] for gate in intake.AUTHORITY_FIELDS},
        release_ready=False,
    )
    require_fields(origin, (*expected, "pins"))
    final.subset(origin, expected, "controller-intake")
    pins = origin["pins"]
    require_fields(pins, intake.retention.FIELDS)
    for ref in (*upstream.values(), *reports.values(), *pins.values()):
        object_id(ref)
    return dict(
        isolation_archive=safe_child(state, isolation.lab.STORE),
        isolation_pins=reports,
        intake_archive=safe_child(state, intake.retention.STORE),
        intake_pins=pins,
        producer_controller_pins=dict(isolation=isolation_pin, intake=record["intake_pin"]),
    )


def _verify(root, state, *, run_owner, source, plan, isolation_pin, create):
    producer.hosted()
    final.need(state == safe_child(root, ".runtime"), "controller-state")
    final.same(run_owner, producer.run_owner(), "controller-attempt")
    record = isolation._read(state, isolation_pin, run_owner)
    owner = record["owner"]
    final.subset(owner["expected"], source, "controller-source")
    options = inputs(root, owner=owner, upstream=record["upstream"], isolation_pin=isolation_pin)
    values, _ = bridge._fresh(root, state, owner)
    ci_isolation_criteria.verify(
        root,
        options["isolation_archive"],
        pins=options["isolation_pins"],
        values=values,
        proposal=owner["freeze"][isolation.PROPOSAL],
        plan=plan,
        expected=digest(canonical(plan)),
    )
    pins = options["intake_pins"]
    archive = options["intake_archive"]
    args = dict(pins=pins, values=values, freeze=owner["freeze"], run_owner=run_owner)
    expected = {"M21": pins["report"]}
    if create:
        final.need(not archive.exists(), "controller-repeat")
        final.same(intake.retention.capture(root, state, **args), expected, "controller-capture")
    final.same(intake.retention.replay(root, archive, **args), expected, "controller-replay")
    criteria.compare("M21", decode(final.blob(archive, pins["report"], final.LIMIT)), plan)
    check_receipts(state, options["producer_controller_pins"])


def capture(root, state, *, run_owner, source, plan, isolation_pin):
    """Create M21 once, never recapture the cluster archive or issue a proposal."""
    _verify(
        root,
        state,
        run_owner=run_owner,
        source=source,
        plan=plan,
        isolation_pin=isolation_pin,
        create=True,
    )


def verify(root, state, *, run_owner, source, plan, isolation_pin):
    """Read only. A missing object stops private handoff."""
    _verify(
        root,
        state,
        run_owner=run_owner,
        source=source,
        plan=plan,
        isolation_pin=isolation_pin,
        create=False,
    )
