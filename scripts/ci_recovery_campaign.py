"""Run the original M16/M17 before producer shutdown, then reopen all three private archives."""

import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import combinations

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import canary_rollout_native as rollout
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import m17_recovery_native as restore
from scripts import m18_canary_retention as canary
from scripts import m18_combined_retention as combined
from scripts import m18_recovery_retention as recovery

RECEIPT = "ci-serving-native/recovery-private.json"
READERS = {"M16": canary, "M17": recovery}
STAGES = ("traffic", "rollback", "restore", "restore_cleanup", *READERS, "joint_replay")


@contextmanager
def _pinned(state, freeze):
    previous = dict(os.environ)
    try:
        for field in ("T19_PRIMARY_SHA256", "T19_ROLLBACK_SHA256", "M17_PRIMARY_SHA256"):
            os.environ.pop(field, None)
        raw = final.pinned(safe_child(state, recovery.KEYS), freeze[recovery.KEYS])
        os.environ.update(
            T19_PROPOSAL_SHA256=freeze[canary.PROPOSAL],
            M17_PROPOSAL_SHA256=freeze[recovery.PROPOSAL],
            M17_DEMO_SHA256=freeze[recovery.DEMO],
            M17_KEYS_SHA256=digest(canonical(decode(raw))),
        )
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)


def capture(root, state, owner, progress):
    """Keep caller-owned packet pins. Never open another proposal or start the receiver here."""
    restore.hosted()
    final.same(producer.run_owner(), owner["run_owner"], "recovery-attempt")
    freeze = owner["freeze"]
    with _pinned(state, freeze):
        try:
            progress["stage"] = "traffic"
            bridge._fresh(root, state, owner)
            traffic = producer.put(state, rollout.PACKET, rollout.traffic(root, state))
            os.environ["T19_PRIMARY_SHA256"] = traffic
            progress["stage"] = "rollback"
            rollback = producer.put(
                state, rollout.ROLLBACK_PACKET, rollout.controlled_rollback(root, state)
            )
            os.environ["T19_ROLLBACK_SHA256"] = rollback
            progress["stage"] = "restore"
            primary = producer.put(state, restore.PACKET, restore.capture(root, state))
            os.environ["M17_PRIMARY_SHA256"] = primary
        except BaseException as error:
            try:
                restore.stop(state)
            except BaseException:
                error.add_note("restore_cleanup_unverified")
            raise

        # Require verified target and source shutdown before serving can reuse port 15440.
        progress["stage"] = "restore_cleanup"
        restore.stop(state)
        progress["stage"] = "restore"
        values, _ = bridge._fresh(root, state, owner)
        pins = dict(
            M16=dict(traffic_packet=traffic, rollback_packet=rollback),
            M17=dict(recovery_packet=primary),
        )

        def publish(gate, result):
            final.subset(
                result,
                dict(gate=gate, status="pass", exit_code=0, release_ready=False),
                "recovery-gate",
            )
            pins[gate]["report"] = producer.put(state, READERS[gate].REPORT, result)

        def retain(gate):
            pin = pins[gate]["report"]
            verified = READERS[gate].capture(
                root,
                state,
                pins=pins[gate],
                values=values,
                freeze=freeze,
                run_owner=owner["run_owner"],
            )
            final.same(verified, {gate: pin}, "recovery-retention")

        progress["stage"] = "M16"
        publish("M16", acceptance.report("M16", "local-cpu", root, state=state))
        # M17 only reads the stopped stores' evidence and its own backup. Keep all
        # writes on the caller and finish the reader before restoring the pinned environment.
        with ThreadPoolExecutor(max_workers=1) as reader:
            recovery_report = reader.submit(
                acceptance.report, "M17", "local-cpu", root, state=state
            )
            retain("M16")
            progress["stage"] = "M17"
            result = recovery_report.result()
        publish("M17", result)
        retain("M17")
    return pins


def verify_archives(root, state, *, owner, pins, values, plan) -> dict[str, int]:
    """Replay both original archives against the producer's fresh identity before handoff."""
    # The criteria module imports READERS to build its full campaign inventory.
    from scripts import m18_criteria

    final.same(producer.run_owner(), owner["run_owner"], "recovery-current-attempt")
    require_fields(owner["expected"], bridge.transfer.IDENTITY)
    final.subset(values, owner["expected"], "recovery-identity")
    m18_criteria._campaign_source(values, plan)

    # Validate both groups before either replay. Keep the caller's report pins
    # independent of the mappings given to the readers and their return values.
    require_fields(pins, READERS)
    groups = {}
    seen = set()
    for gate, reader in READERS.items():
        require_fields(pins[gate], reader.FIELDS)
        groups[gate] = {k: object_id(pins[gate][k]) for k in reader.FIELDS}
        for pin in groups[gate].values():
            final.need(pin not in seen, "recovery-reused-pin")
            seen.add(pin)

    archives = {
        gate: combined.serving.location(root, state / reader.STORE)
        for gate, reader in READERS.items()
    }
    a, b = archives.values()
    final.need(not a.is_relative_to(b) and not b.is_relative_to(a), "recovery-overlap")

    counts = {}
    for gate, reader in READERS.items():
        group = groups[gate]
        pin = group["report"]
        verified = reader.replay(
            root,
            archives[gate],
            pins=group.copy(),
            values=values,
            freeze=owner["freeze"],
            run_owner=owner["run_owner"],
        )
        final.same(verified, {gate: pin}, "recovery-replay")
        live = final.pinned(safe_child(state, reader.REPORT), pin, final.LIMIT)
        archived = final.blob(archives[gate], pin, final.LIMIT)
        final.need(live == archived, "recovery-original")
        report = decode(live)
        counts[gate] = m18_criteria.compare(gate, report, plan)
        final.subset(
            report["input_digests"],
            {k: values[k] for k in final.BINDINGS[gate].split()},
            "recovery-candidate",
        )
        packets = {k: group[k] for k in reader.FIELDS if k != "report"}
        packets["proposal_packet"] = owner["freeze"][reader.PROPOSAL]
        if gate == "M17":
            packets["demo"] = owner["freeze"][reader.DEMO]
        final.subset(report["artifact_hashes"], packets, "recovery-packets")
    return counts


def join(root, state, owner, pins, destination, index_pin, arguments, replay):
    """The serving archive supplies the frozen authority, never missing recovery bytes."""
    final.same(producer.run_owner(), owner["run_owner"], "recovery-current-attempt")
    final.subset(arguments, owner, "recovery-serving-owner")
    require_fields(pins, READERS)
    serving = combined.serving
    source = serving.location(root, destination)
    archives = {
        gate: serving.location(root, state / reader.STORE) for gate, reader in READERS.items()
    }
    for a, b in combinations((source, *archives.values()), 2):
        final.need(not a.is_relative_to(b) and not b.is_relative_to(a), "recovery-overlap")
    checked = combined._serving_inputs(source, replay, arguments)
    reports = dict(checked["reports"])
    require_fields(reports, combined.campaign.GATES)
    values, _ = combined._frozen_values(root, source, arguments)
    counts = {}
    for gate, reader in READERS.items():
        verified = reader.replay(
            root,
            archives[gate],
            pins=pins[gate],
            values=values,
            freeze=owner["freeze"],
            run_owner=owner["run_owner"],
        )
        final.same(verified, {gate: pins[gate]["report"]}, "recovery-replay")
        report = decode(final.blob(archives[gate], verified[gate], final.LIMIT))
        counts[gate] = len(report["cases"])
        final.same(counts[gate], report["metrics"]["checks"], "recovery-checks")
        reports.update(verified)
    require_fields(reports, (*combined.campaign.GATES, *READERS))
    final.clean(root, values["source_revision"], values["source_fingerprint"])
    producer.put(
        state,
        RECEIPT,
        dict(
            schema_version=1,
            status="inconclusive",
            release_ready=False,
            serving_index_pin=index_pin,
            serving_owner=arguments,
            canary_pins=pins["M16"],
            recovery_pins=pins["M17"],
            reports=reports,
        ),
    )
    return dict(**counts, original_reports=len(reports))
