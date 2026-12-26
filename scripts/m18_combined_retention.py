"""Offline private M18 draft with independent replay of each source archive."""

from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops import final_evidence as final
from mlsecops.contracts import atomic_write, canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_serving_retention as serving
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_adversarial_retention as adversarial
from scripts import m18_canary_retention as canary
from scripts import m18_decision_retention as decisions
from scripts import m18_intake_retention as intake
from scripts import m18_inventory_retention as inventory
from scripts import m18_isolation_retention as isolation
from scripts import m18_recovery_retention as recovery
from scripts import m18_review_retention as review
from scripts import m18_security_retention as security
from scripts import m18_serving_retention as primary
from scripts import m18_shared_retention as shared
from scripts import serving_campaign as campaign

DRAFTS = "m18-combined-drafts"
COMMON = ("freeze_pin", "freeze", "expected", "run_owner")


def _owners(serving_owner, shared_owner):
    # Take one snapshot before either reader can observe mutable caller-owned maps.
    left, right = decode(canonical([serving_owner, shared_owner]), final.LIMIT)
    require_fields(
        left, (*COMMON, "report_pins", "admission_pins", "transitions", "consumer_storage_pin")
    )
    require_fields(right, (*COMMON, "report_pins", "actual_pin", "native_pin"))
    final.same({k: left[k] for k in COMMON}, {k: right[k] for k in COMMON}, "combined-owner")
    # Reject identical but invalid inputs before opening the plan. A null freeze
    # would let the delivery reader consult the current job's environment.
    require_fields(left["freeze"], transfer.delivery.FILES)
    return serving.authority(**left), shared.authority(**right)


def _serving_inputs(archive, result, owner):
    receipt, trio = result["receipt"], result["replay"]
    expected = owner["expected"]
    final.subset(
        receipt,
        dict(
            **expected,
            source_files=owner["freeze"],
            reports=owner["report_pins"],
            release_ready=False,
        ),
        "combined-serving-receipt",
    )
    final.subset(
        trio,
        dict(
            scope=primary.SCOPE,
            source_revision=expected["source_revision"],
            proposal_reference=expected["proposal_reference"],
            reports={g: receipt["reports"][g] for g in primary.GATES},
            release_ready=False,
        ),
        "combined-serving-primary",
    )
    require_fields(trio["retained"], ("M13", "M15"))
    final.same(trio["retained"]["M13"], owner["admission_pins"]["M13"], "combined-privacy")
    for pin in trio["retained"].values():
        final.blob(archive, pin)
    return dict(trio, reports=receipt["reports"])


def _shared_inputs(archive, result, owner):
    receipt = result["receipt"]
    expected = owner["expected"]
    final.subset(
        receipt,
        dict(
            actual_sha256=owner["actual_pin"],
            native_sha256=owner["native_pin"],
            proposal_packet=owner["freeze"][transfer.delivery.PROPOSAL],
            proposal_reference=expected["proposal_reference"],
            release_ready=False,
        ),
        "combined-shared-receipt",
    )
    require_fields(receipt["reports"], shared.GATES)
    reports = {g: row["report_sha256"] for g, row in receipt["reports"].items()}
    final.same(reports, owner["report_pins"], "combined-shared-reports")
    # Apply the same strict status, no-skips and input checks as the serving campaign.
    values = dict(
        expected, model=expected["model_sha256"], release_subject=expected["subject_sha256"]
    )
    for gate, pin in reports.items():
        campaign.bind_report(gate, decode(final.blob(archive, pin)), values)
    return dict(proposal_reference=receipt["proposal_reference"], reports=reports, retained={})


def _frozen_values(root, archive, owner):
    # Re-open just the signed closure. Never derive expected training digests
    # from the M08/M09 reports that are being checked against them.
    named = {**owner["freeze"], transfer.RECEIPT: owner["freeze_pin"]}

    def read(name, limit):
        pin = name[len(transfer.CAS) :] if name.startswith(transfer.CAS) else named[name]
        return final.blob(archive, object_id(pin), limit)

    files, index, _ = transfer.checked_files(
        read, **{k: owner[k] for k in ("freeze_pin", "freeze", "expected")}
    )
    with TemporaryDirectory(prefix="m18-frozen-", dir=archive.parent) as tmp:
        view = Path(tmp)
        for name, raw in files.items():
            atomic_write(safe_child(view, name), raw)
        values, keys, _ = transfer.delivery.frozen(root, view, index)
    final.same(
        {k: values[k] for k in transfer.IDENTITY},
        owner["expected"],
        "combined-original-identity",
    )
    return values, keys


def _planned_reports(archive, pins, plan):
    for gate, pin in pins.items():
        report = decode(final.blob(archive, pin))
        final.check_completion(gate, report, len(report["cases"]))
        for name, members in (
            ("cases", [row["id"] for row in report["cases"]]),
            ("artifacts", report["artifact_hashes"]),
        ):
            final.same(
                digest(canonical(sorted(members))), plan[name][gate], "combined-plan-" + name
            )


def _security_report(root, archive, external, values, owner, cases):
    pins = dict(external)
    index = pins.pop("index")
    final.same(pins["proposal"], owner["freeze"][transfer.delivery.PROPOSAL], "combined-proposal")
    final.same(cases, security.case_inventory(root), "combined-security-cases")
    run = owner["run_owner"]
    result = security.replay(
        root,
        archive,
        index_pin=index,
        values=values,
        freeze=owner["freeze"],
        pins=pins,
        owner=dict(GITHUB_RUN_ID=str(run["run_id"]), GITHUB_RUN_ATTEMPT=str(run["run_attempt"])),
        expected_cases=cases,
    )
    final.subset(
        result,
        dict(report_sha256=pins["report"], release_ready=False),
        "combined-security-receipt",
    )
    return {"M23": pins["report"]}


def _publish(output, raw, serving_index_pin, shared_index_pin, plan_pin, groups, expected):
    pin = digest(raw)
    result = dict(status="inconclusive", release_ready=False, index_sha256=pin)
    # Keep the draft schema unchanged. Its private receipt binds both source indexes.
    path = safe_child(output, f"receipts/{pin}.json")
    receipt = (
        canonical(
            dict(
                **result,
                serving_index_sha256=serving_index_pin,
                shared_index_sha256=shared_index_pin,
                plan_sha256=plan_pin,
                **{name + "_reports": pins for name, (_, pins) in groups.items()},
            )
        )
        + b"\n"
    )
    if expected is not None:
        # An externally approved draft can only be re-read, never issued or repaired here.
        final.same(pin, object_id(expected), "combined-draft-pin")
    elif not path.exists():
        primary.put(output, raw)
        final.blob(output, pin, final.LIMIT)
        atomic_write(path, receipt)
    final.pinned(path, digest(receipt))
    final.blob(output, pin, final.LIMIT)
    return result


def assemble_draft(
    root,
    serving_archive,
    shared_archive,
    *,
    serving_owner,
    shared_owner,
    serving_index_pin,
    shared_index_pin,
    plan_pin,
    adversarial_archive=None,
    adversarial_pins=None,
    isolation_archive=None,
    isolation_pins=None,
    repeat_archive=None,
    repeat_pin=None,
    promotion_archive=None,
    promotion_pin=None,
    security_archive=None,
    security_pins=None,
    producer_security_pin=None,
    producer_statistical_pin=None,
    producer_controller_pins=None,
    producer_decision_pin=None,
    producer_inventory_pin=None,
    producer_join_pin=None,
    intake_archive=None,
    intake_pins=None,
    inventory_archive=None,
    inventory_pins=None,
    canary_archive=None,
    canary_pins=None,
    recovery_archive=None,
    recovery_pins=None,
    review_archive=None,
    review_pin=None,
    expected_draft_pin=None,
):
    """Each supplied private archive must be complete, verified and disjoint."""
    if producer_decision_pin is not None:
        object_id(producer_decision_pin)
    if producer_inventory_pin is not None:
        object_id(producer_inventory_pin)
    if producer_join_pin is not None:
        object_id(producer_join_pin)
    controller_pins = None
    if producer_controller_pins is not None:
        controller_pins = decode(canonical(producer_controller_pins), final.LIMIT)
        require_fields(controller_pins, ("isolation", "intake"))
        for pin in controller_pins.values():
            object_id(pin)
    left, right = _owners(serving_owner, shared_owner)
    for pin in (serving_index_pin, shared_index_pin, plan_pin):
        object_id(pin)
    runtime = safe_child(serving.plain(root), ".runtime")
    six = serving.location(root, serving_archive)
    pair = serving.location(root, shared_archive)
    output = serving.location(root, runtime / DRAFTS)
    locations = [six, pair, output]
    groups = {}
    for name, folder, external, gates in (
        ("adversarial", adversarial_archive, adversarial_pins, adversarial.NAMES),
        ("isolation", isolation_archive, isolation_pins, isolation.GATES),
        ("repeat", repeat_archive, None if repeat_pin is None else {"M06": repeat_pin}, ("M06",)),
        ("security", security_archive, security_pins, ("index", *security.PIN_FIELDS)),
        ("intake", intake_archive, intake_pins, intake.FIELDS),
        ("inventory", inventory_archive, inventory_pins, inventory.FIELDS),
        ("canary", canary_archive, canary_pins, canary.FIELDS),
        ("recovery", recovery_archive, recovery_pins, recovery.FIELDS),
        ("review", review_archive, None if review_pin is None else {"M22": review_pin}, ("M22",)),
        (
            "promotion",
            promotion_archive,
            None if promotion_pin is None else {"M10": promotion_pin},
            ("M10",),
        ),
    ):
        final.need((folder is None) == (external is None), "combined-partial-group")
        if folder is None:
            continue
        archive = serving.location(root, folder)
        locations.append(archive)
        pins = decode(canonical(external), final.LIMIT)
        require_fields(pins, gates)
        for pin in pins.values():
            object_id(pin)
        groups[name] = (archive, pins)
    if producer_security_pin is not None or producer_statistical_pin is not None:
        final.need(
            producer_security_pin is not None and "security" in groups,
            "combined-missing-producer-security",
        )
    if producer_statistical_pin is not None:
        final.need("adversarial" in groups, "combined-missing-producer-statistical")
    if controller_pins is not None:
        # The statistical pin already requires the security pin and both archive groups.
        final.need(
            producer_statistical_pin is not None
            and {"isolation", "intake", "canary", "recovery"} <= groups.keys(),
            "combined-missing-producer-controller",
        )
    if producer_decision_pin is not None:
        final.need(
            controller_pins is not None and {"repeat", "promotion"} <= groups.keys(),
            "combined-missing-producer-decision",
        )
    if producer_inventory_pin is not None:
        final.need(
            producer_decision_pin is not None and "inventory" in groups,
            "combined-missing-producer-inventory",
        )
    if producer_join_pin is not None:
        final.need(
            producer_inventory_pin is not None and "review" in groups,
            "combined-missing-producer-join",
        )
    for a, b in combinations(locations, 2):
        final.need(not a.is_relative_to(b) and not b.is_relative_to(a), "combined-overlap")
    path = safe_child(runtime, "evidence/M18-plan.json")
    plan = final.pinned(path, plan_pin)
    criteria = decode(plan)
    if "review" in groups:
        final.need(
            isinstance(criteria, dict) and bool(criteria.get("reviewer_key")),
            "combined-reviewer-required",
        )
    first = serving.replay(root, six, index_pin=serving_index_pin, **left)
    second = shared.replay(root, pair, index_pin=shared_index_pin, **right)
    for result, scope in ((first, serving.SCOPE), (second, shared.SCOPE)):
        final.subset(
            result,
            dict(scope=scope, classification=transfer.CLASSIFICATION, release_ready=False),
            "combined-private-replay",
        )

    # The six-gate assembler's plan check runs against each archive's own CAS.
    # Never materialize a union in which one archive could supply missing bytes for the other.
    def fragment(archive, verified):
        return decode(
            primary._draft_bytes(
                archive,
                verified,
                freeze_pin=left["freeze_pin"],
                proposal_reference=left["expected"]["proposal_reference"],
                plan_raw=plan,
                plan_pin=plan_pin,
            ),
            final.LIMIT,
        )

    draft = fragment(six, _serving_inputs(six, first, left))
    extra = fragment(pair, _shared_inputs(pair, second, right))
    final.same(extra, dict(draft, reports=right["report_pins"], retained={}), "combined-header")
    draft["reports"].update(extra["reports"])
    if groups:
        values, keys = _frozen_values(root, six, left)
    optional = []
    for name, (archive, pins) in groups.items():
        if name == "isolation":
            isolation.replay(
                root,
                archive,
                pins=pins,
                values=values,
                proposal=left["freeze"][transfer.delivery.PROPOSAL],
            )
        elif name in ("intake", "inventory", "canary", "recovery"):
            reader = {
                "intake": intake,
                "inventory": inventory,
                "canary": canary,
                "recovery": recovery,
            }[name]
            pins = reader.replay(
                root,
                archive,
                pins=pins,
                values=values,
                freeze=left["freeze"],
                run_owner=left["run_owner"],
            )
        elif name == "security":
            pins = _security_report(root, archive, pins, values, left, criteria["cases"]["M23"])
        elif name == "review":
            # The operator pins the original report and independent reviewer before joining.
            verified = review.replay(
                root,
                archive,
                pin=pins["M22"],
                values=values,
                keys=keys,
                reviewer=criteria["reviewer_key"],
                cases=criteria["cases"]["M22"],
                artifacts=criteria["artifacts"]["M22"],
            )
            final.same(verified, pins, "combined-review-receipt")
        elif name in ("repeat", "promotion"):
            ((gate, pin),) = pins.items()
            decisions.replay(archive, gate, pin, values, left["freeze"], keys)
        else:
            for gate, pin in pins.items():
                adversarial.replay(root, archive, values, gate, pin)
        _planned_reports(archive, pins, criteria)
        draft["reports"].update(pins)
        optional.extend(pins)
    require_fields(draft["reports"], (*campaign.GATES, *shared.GATES, *optional))
    raw = canonical(draft) + b"\n"
    final.need(len(raw) <= final.LIMIT, "combined-draft-size")
    final.pinned(path, plan_pin)
    final.clean(root, left["expected"]["source_revision"], left["expected"]["source_fingerprint"])
    # Producer receipts can change during replay. Re-open each externally pinned
    # receipt before the first draft write, in addition to the caller's final read.
    if producer_security_pin is not None:
        from scripts.ci_original_security import ARCHIVE_RECEIPT

        final.pinned(safe_child(runtime, ARCHIVE_RECEIPT), object_id(producer_security_pin))
    if producer_statistical_pin is not None:
        from scripts.ci_original_statistical import RECEIPT

        final.pinned(safe_child(runtime, RECEIPT), object_id(producer_statistical_pin))
    if controller_pins is not None:
        from scripts import ci_original_controller

        ci_original_controller.check_receipts(runtime, controller_pins)
    if producer_decision_pin is not None:
        from scripts import ci_decision_campaign

        final.pinned(safe_child(runtime, ci_decision_campaign.RECEIPT), producer_decision_pin)
    if producer_inventory_pin is not None:
        from scripts import ci_original_inventory

        final.pinned(safe_child(runtime, ci_original_inventory.RECEIPT), producer_inventory_pin)
    if producer_join_pin is not None:
        from scripts import ci_original_review

        require_fields(draft["reports"], final.CHILDREN)
        final.need(
            ci_original_review.recheck(runtime, producer_join_pin) is None,
            "combined-join-recheck",
        )
    return _publish(
        output, raw, serving_index_pin, shared_index_pin, plan_pin, groups, expected_draft_pin
    )
