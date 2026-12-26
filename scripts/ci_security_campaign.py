"""M23 handoff on the M05 producer and replay on the same stopped workspace."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, read_json, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_isolation_campaign as isolation
from scripts import ci_security_clusters as clusters
from scripts import ci_security_measure as measurement
from scripts import ci_security_replay as replay
from scripts import ci_serving_native as serving
from scripts import controller_serving_handoff as handoff

HANDOFF = "evidence/controller-serving-handoff.json"
RECEIPT = "evidence/ci-original-security.private.json"


def _pins(measured):
    require_fields(measured, replay.MEASURED)
    for pin in measured.values():
        object_id(pin)


def start(root, *, isolation_pin, overlap=False):
    producer.hosted()
    state = root / ".runtime"
    final.need(
        not any(safe_child(state, p).exists() for p in (HANDOFF, RECEIPT)), "security-repeat"
    )
    run = producer.run_owner()
    origin = isolation._read(state, object_id(isolation_pin), run)
    owner = isolation.resume(
        root, state, pin=isolation_pin, run_owner=run, source=producer.source(root, producer.IMAGE)
    )
    final.same(origin["owner"], owner, "security-isolation")
    freeze = owner["freeze"]
    keys = decode(final.pinned(safe_child(state, "trusted-keys.json"), freeze["trusted-keys.json"]))
    demo, proposal, public = (
        freeze["storage-demo.json"],
        freeze[isolation.PROPOSAL],
        digest(canonical(keys)),
    )
    inputs = dict(demo_pin=demo, proposal_pin=proposal, keys_pin=public)
    # resume() checks M02 too. The controller handoff has a narrower five-report contract.
    reports = {gate: origin["upstream"][gate] for gate in ("M03", "M07")} | {
        gate: origin["reports"][gate] for gate in ("M04", "M05", "M20")
    }
    expected = owner["expected"]
    pin = None
    attempted = False

    def replace():
        nonlocal pin, attempted
        final.need(not attempted and not safe_child(state, HANDOFF).exists(), "security-repeat")
        attempted = True
        measurement.mark("handoff")
        delete, bootstrap = clusters.hooks(root, 1)
        report = handoff.replace(root, state, **inputs, delete=delete, bootstrap=bootstrap)
        final.subset(
            report,
            dict(
                status="pass",
                release_ready=False,
                keys=public,
                demo_packet=demo,
                proposal_packet=proposal,
                candidate=expected["candidate_reference"],
                evaluation=expected["evaluation_reference"],
                reports=reports,
            ),
            "security-handoff",
        )
        pin = digest(canonical(report) + b"\n")
        final.pinned(safe_child(state, HANDOFF), pin)
        measurement.mark("handoff_ready")
        return pin

    from mlsecops import security_gate_sources as sources

    if overlap is True and sources._capacity() == 4:
        # Independently check every upstream report before any source process.
        # replace() repeats reconciliation against the live original cluster.
        live = handoff.reconcile(state, **inputs, revision=expected["source_revision"])
        final.same(live, reports, "security-handoff-reports")
        measured = measurement.measure(root, owner=owner, handoff=replace)
        final.need(pin is not None, "security-handoff-missing")
    else:
        replace()
        measured = measurement.measure(root, owner=owner)
    _pins(measured)
    final.pinned(safe_child(state, HANDOFF), pin)
    return producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1,
            run_owner=run,
            isolation_pin=isolation_pin,
            freeze_pin=owner["freeze_pin"],
            handoff_pin=pin,
            measured=measured,
            release_ready=False,
        ),
    )


def finish(root, plan, *, expected, isolation_pin, intake_pin, receipt_pin):
    """After verified producer teardown, consumer cleanup and isolation replay only."""
    producer.hosted()
    state = root / ".runtime"
    run = producer.run_owner()
    origin = isolation._read(state, object_id(isolation_pin), run)
    final.same(origin["intake_pin"], object_id(intake_pin), "security-intake")
    owner = origin["owner"]
    measured, _ = verified_measurements(state, owner, isolation_pin, receipt_pin)
    serving.offline_check(state, producer.source(root, producer.IMAGE), run)
    offline = read_json(safe_child(state, serving.OFFLINE))
    return replay.finish(
        root,
        owner=owner,
        measured=measured,
        offline_pin=object_id(offline["offline_pin"]),
        plan=plan,
        expected=expected,
    )


def verified_measurements(state, owner, isolation_pin, receipt_pin):
    """Bind the handoff receipt before using any capture or accepting a stopped store."""
    run = owner["run_owner"]
    record = decode(final.pinned(safe_child(state, RECEIPT), object_id(receipt_pin)))
    measured = record["measured"]
    _pins(measured)
    pin = object_id(record["handoff_pin"])
    final.same(
        record,
        dict(
            schema_version=1,
            run_owner=run,
            isolation_pin=isolation_pin,
            freeze_pin=owner["freeze_pin"],
            handoff_pin=pin,
            measured=measured,
            release_ready=False,
        ),
        "security-attempt",
    )
    final.pinned(safe_child(state, HANDOFF), pin)
    return measured, pin
