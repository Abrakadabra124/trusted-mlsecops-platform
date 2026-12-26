"""Reopen both signed receiver archives from one completed attempt. No write credentials."""

import os
import sys
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops import key_files, signing
from mlsecops.contracts import Rejected, canonical, decode, digest, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import ci_campaign_journal as journal
from scripts import ci_campaign_terminal as terminal
from scripts import ci_operator_tip as operator
from scripts import ci_origin_backup as backup
from scripts import ci_original_controller as controller
from scripts import ci_original_decisions as decisions
from scripts import ci_original_inventory as inventory
from scripts import ci_original_security as security
from scripts import ci_original_statistical as statistical
from scripts import ci_primary_carrier as carrier
from scripts import ci_recovery_bundle as bundle
from scripts import ci_terminal_primary as receivers
from scripts import ci_tip_witness
from scripts import m18_combined_retention as combined
from scripts.ci_asset_http import Client as PrivateClient
from scripts.ci_campaign_source import Client as PublicClient
from scripts.ci_serving_job import private_process

STORE = "m18-pair"
FIELDS = (*operator.FIELDS, "primary_release", "receiver_keys", "expected_jobs", "plan_sha256")
REQUIRED = {"contracts", "image", "producer", "shared", "serving", "image_cleanup"}
MANUAL_PINS = {
    "M16_REPORT_SHA256",
    "T19_PRIMARY_SHA256",
    "T19_ROLLBACK_SHA256",
    "M17_REPORT_SHA256",
    "M17_PRIMARY_SHA256",
    "CANDIDATE_RECOVERY_SHA256",
    "CANDIDATE_SECURITY_ARCHIVE_SHA256",
    "CANDIDATE_STATISTICAL_ARCHIVE_SHA256",
}


def _need(condition):
    if not condition:
        raise Rejected("parallel_draft_unconfirmed")


def _statistics_group(state, plan, security_record, receipt_pin):
    """Read the two original pre-proposal reports, tied to M23 by the same M05."""
    raw = final.pinned(safe_child(state, statistical.RECEIPT), object_id(receipt_pin))
    record = decode(raw)
    _need(raw == canonical(record) + b"\n")
    expected = {
        k: security_record[k]
        for k in (
            "schema_version",
            "status",
            "release_ready",
            "run_owner",
            "freeze_pin",
            "criteria_sha256",
            "isolation_pin",
        )
    }
    require_fields(record, (*expected, "statistical_pin", "counts", "pins"))
    final.subset(record, expected, "parallel-statistics-owner")
    _need(
        object_id(record["statistical_pin"])
        not in (security_record["isolation_pin"], security_record["security_pin"])
    )
    pins = record["pins"]
    require_fields(pins, combined.adversarial.NAMES)
    archive = safe_child(state, combined.adversarial.STORE)
    counts = {}
    for gate, pin in pins.items():
        report = decode(final.blob(archive, object_id(pin), final.LIMIT))
        counts[gate] = statistical.criteria.compare(gate, report, plan)
    final.same(record["counts"], counts, "parallel-statistics-counts")
    return dict(
        adversarial_archive=archive, adversarial_pins=pins, producer_statistical_pin=receipt_pin
    )


def _security_group(root, frozen, stopped, plan_pin, receipt_pin, statistical_pin=None):
    """Authenticate the externally pinned proof before claiming either receiver archive."""
    state = safe_child(root, ".runtime")
    path = safe_child(state, security.ARCHIVE_RECEIPT)
    raw = final.pinned(path, object_id(receipt_pin))
    record = decode(raw)
    _need(raw == canonical(record) + b"\n")
    plan = decode(final.pinned(safe_child(state, "evidence/M18-plan.json"), plan_pin))
    criteria = {
        k: plan[k]
        for k in ("source_revision", "source_fingerprint", "cases", "artifacts", "rejections")
    }
    criteria["schema_version"] = 1
    expected = dict(
        schema_version=1,
        status="inconclusive",
        release_ready=False,
        run_owner=frozen["run_owner"],
        freeze_pin=frozen["freeze_pin"],
        offline_pin=stopped,
        criteria_sha256=digest(canonical(criteria)),
    )
    require_fields(record, (*expected, "isolation_pin", "security_pin", "pins", "count"))
    final.subset(record, expected, "parallel-security-owner")
    _need(object_id(record["isolation_pin"]) != object_id(record["security_pin"]))
    pins = record["pins"]
    require_fields(pins, ("index", *combined.security.PIN_FIELDS))
    for value in pins.values():
        object_id(value)
    _need(pins["proposal"] == frozen["freeze"][combined.transfer.delivery.PROPOSAL])
    archive = safe_child(state, combined.security.ARCHIVE)
    report = decode(final.blob(archive, pins["report"], final.LIMIT))
    _need(type(record["count"]) is int and 0 < record["count"] == len(report["cases"]))
    options = dict(security_archive=archive, security_pins=pins)
    if statistical_pin is not None:
        options.update(_statistics_group(state, criteria, record, statistical_pin))
    # The operator pins the whole file. Producer receipts bind only its canonical criteria.
    return options, expected["criteria_sha256"]


def _from_bundle(
    root,
    views,
    plan_pin,
    *,
    key,
    pins,
    bundle_pin,
    security_pin=None,
    statistical_pin=None,
    isolation_pin=None,
    decision_pin=None,
    inventory_pin=None,
    join_pin=None,
):
    require_fields(views, receivers.ROLES)
    trusted_pins = decode(canonical(pins), 4096)
    left, _ = combined._owners(views["serving"]["owner"], views["shared"]["owner"])
    values, _ = combined._frozen_values(root, views["serving"]["archive"], left)
    with bundle.restored(
        root, owner=left, values=values, pins=trusted_pins, key=key, bundle_pin=bundle_pin
    ) as private:
        return _join(
            root,
            views,
            plan_pin,
            recovery_pins=trusted_pins,
            private=private,
            security_pin=security_pin,
            statistical_pin=statistical_pin,
            isolation_pin=isolation_pin,
            decision_pin=decision_pin,
            inventory_pin=inventory_pin,
            join_pin=join_pin,
        )


def _recovery_pins(recovery_pins):
    pins = decode(canonical(recovery_pins), 4096)
    require_fields(pins, bundle.READERS)
    for gate, reader in bundle.READERS.items():
        require_fields(pins[gate], reader.FIELDS)
        for pin in pins[gate].values():
            object_id(pin)
    return pins


def _producer_options(
    root,
    serving,
    plan_pin,
    *,
    stopped,
    security_pin,
    statistical_pin,
    isolation_pin,
    decision_pin,
    inventory_pin,
):
    """Read the original producer receipts in both the online join and offline replay."""
    group, criteria_sha256 = _security_group(
        root, serving, stopped, plan_pin, security_pin, statistical_pin
    )
    options = dict(group, producer_security_pin=security_pin)
    if isolation_pin is not None:
        owner = {k: serving[k] for k in combined.COMMON}
        options.update(
            controller.inputs(
                root,
                owner=owner,
                upstream={g: serving["report_pins"][g] for g in controller.producer.upstream.GATES},
                isolation_pin=isolation_pin,
            )
        )
        if decision_pin is not None:
            options.update(
                decisions.inputs(
                    root, owner=owner, isolation_pin=isolation_pin, decision_pin=decision_pin
                )
            )
        if inventory_pin is not None:
            group = inventory.inputs(
                root,
                owner=owner,
                isolation_pin=isolation_pin,
                inventory_pin=inventory_pin,
                offline_pin=stopped,
                criteria_sha256=criteria_sha256,
            )
            require_fields(group, ("inventory_archive", "inventory_pins", "producer_inventory_pin"))
            require_fields(group["inventory_pins"], combined.inventory.FIELDS)
            _need(group["producer_inventory_pin"] == inventory_pin)
            final.same(
                group["inventory_pins"]["workspace"],
                options["security_pins"]["workspace"],
                "parallel-inventory-workspace",
            )
            options.update(group)
    return options


def _join(
    root,
    views,
    plan_pin,
    *,
    recovery_pins=None,
    private=None,
    security_pin=None,
    statistical_pin=None,
    isolation_pin=None,
    decision_pin=None,
    inventory_pin=None,
    join_pin=None,
):
    require_fields(views, receivers.ROLES)
    _need(join_pin is None or inventory_pin is not None)
    _need(statistical_pin is None or security_pin is not None)
    _need(isolation_pin is None or statistical_pin is not None)
    _need(decision_pin is None or isolation_pin is not None)
    _need(inventory_pin is None or decision_pin is not None)
    options = {}
    if recovery_pins is not None:
        # Same two pin maps as ci_recovery_campaign.capture. Neither receiver
        # can provide a missing packet or extend its signed inventory.
        pins = _recovery_pins(recovery_pins)
        for gate, role, reader in (
            ("M16", "canary", combined.canary),
            ("M17", "recovery", combined.recovery),
        ):
            base = root / ".runtime" if private is None else private
            options[role + "_archive"] = base / reader.STORE
            options[role + "_pins"] = pins[gate]
    run = views["shared"]["owner"]["run_owner"]
    final.same(run, views["serving"]["owner"]["run_owner"], "parallel-draft-owner")
    if security_pin is not None:
        _need(recovery_pins is not None and private is not None)
        stopped = object_id(views["serving"]["producer_offline_pin"])
        _need(stopped == views["shared"]["producer_offline_pin"])
        options.update(
            _producer_options(
                root,
                views["serving"]["owner"],
                plan_pin,
                stopped=stopped,
                security_pin=security_pin,
                statistical_pin=statistical_pin,
                isolation_pin=isolation_pin,
                decision_pin=decision_pin,
                inventory_pin=inventory_pin,
            )
        )
    attempt = f"{run['run_id']}-{run['run_attempt']}"
    pair = combined.serving.location(root, root / ".runtime" / STORE / attempt)
    # Claim the attempt once. Even an interrupted first import must never be
    # completed with a role from a later download.
    create = not pair.exists()
    if create:
        pair.mkdir(mode=0o700, parents=True)
    for role, view in views.items():
        target = combined.serving.location(root, pair / role)
        pin = view["index_pin"]
        if create:
            frame = carrier.pack(root, view["archive"], role=role, index_pin=pin)
            carrier.unpack(root, target, frame, role=role, index_pin=pin)
            del frame
        final.blob(target, pin, final.LIMIT)
        options[role + "_owner"] = view["owner"]
        options[role + "_index_pin"] = pin
        options[role + "_archive"] = target
    if join_pin is not None:
        from scripts import ci_original_review as review

        # The owner supplies M22 only. Every other input must already agree
        # with the signed producer and both independently restored receivers.
        verified = review.inputs(root, join_pin=join_pin, plan_pin=plan_pin, options=options)
        require_fields(verified, ("producer_join_pin", "review_archive", "review_pin"))
        _need(verified["producer_join_pin"] == join_pin)
        options.update(verified)
    # The ordinary assembler repeats both semantic checks against the durable copies.
    result = combined.assemble_draft(root, plan_pin=plan_pin, **options)
    final.subset(result, dict(status="inconclusive", release_ready=False), "parallel-draft-status")
    if recovery_pins is not None:
        expected = {
            **options["serving_owner"]["report_pins"],
            **options["shared_owner"]["report_pins"],
            "M16": pins["M16"]["report"],
            "M17": pins["M17"]["report"],
        }
        if security_pin is not None:
            final.pinned(safe_child(root / ".runtime", security.ARCHIVE_RECEIPT), security_pin)
            expected["M23"] = options["security_pins"]["report"]
        if statistical_pin is not None:
            final.pinned(safe_child(root / ".runtime", statistical.RECEIPT), statistical_pin)
            expected.update(options["adversarial_pins"])
        if isolation_pin is not None:
            controller.check_receipts(root / ".runtime", options["producer_controller_pins"])
            expected.update(options["isolation_pins"])
            expected["M21"] = options["intake_pins"]["report"]
        if decision_pin is not None:
            final.pinned(safe_child(root / ".runtime", decisions.RECEIPT), decision_pin)
            expected.update(M06=options["repeat_pin"], M10=options["promotion_pin"])
        if inventory_pin is not None:
            final.pinned(safe_child(root / ".runtime", inventory.RECEIPT), inventory_pin)
            expected["M19"] = options["inventory_pins"]["report"]
        if join_pin is not None:
            _need(review.recheck(root / ".runtime", join_pin) is None)
            expected["M22"] = options["review_pin"]
            require_fields(expected, final.CHILDREN)
        store = combined.serving.location(root, root / ".runtime" / combined.DRAFTS)
        draft = decode(final.blob(store, result["index_sha256"], final.LIMIT))
        final.same(draft["reports"], expected, "parallel-draft-reports")
    return result


def _witness_binding(root, originals):
    path = safe_child(root / ".runtime", security.ARCHIVE_RECEIPT)
    record = decode(final.pinned(path, originals["security_pin"]))
    context = {
        k: originals[k] for k in ("freeze_pin", "isolation_pin", "offline_pin", "criteria_sha256")
    }
    final.subset(record, context, "witness-producer-binding")


def _from_witness(root, views, plan_pin, *, key, originals, join_pin=None):
    # The ordinary bundle reader checks the signed receiver pair. Its security reader
    # then reopens these exact bytes against the owner, pre-registered plan and stop.
    originals = ci_tip_witness.validate_originals(originals)
    extra = {k: originals[k] for k in ("decision_pin", "inventory_pin") if k in originals}
    if join_pin is not None:
        _need(originals["schema_version"] == 3)
        extra["join_pin"] = object_id(join_pin)
    _witness_binding(root, originals)
    return _from_bundle(
        root,
        views,
        plan_pin,
        key=key,
        pins=originals["recovery_pins"],
        bundle_pin=originals["bundle_pin"],
        security_pin=originals["security_pin"],
        statistical_pin=originals["statistical_pin"],
        isolation_pin=originals["isolation_pin"],
        **extra,
    )


def assemble(
    root,
    *,
    reader_api,
    source_api,
    key,
    tip_folder,
    config,
    recovery_pins=None,
    bundle_pin=None,
    security_pin=None,
    statistical_pin=None,
    from_witness=False,
    join_pin=None,
):
    """Check independent job IDs, journal witness and the pre-registered plan before joining."""
    _need(type(from_witness) is bool)
    _need(join_pin is None or from_witness)
    if from_witness:
        _need(all(v is None for v in (recovery_pins, bundle_pin, security_pin, statistical_pin)))
    if statistical_pin is not None:
        _need(object_id(statistical_pin) != object_id(security_pin))
        recovery_pins = _recovery_pins(recovery_pins)
    if security_pin is not None:
        object_id(security_pin)
        object_id(bundle_pin)
        _need(recovery_pins is not None)
    cfg = decode(canonical(config), 4096)
    require_fields(cfg, FIELDS)
    run, source = cfg["run_owner"], cfg["source"]
    receivers.control.binding(run, source)
    sha = source["source_revision"]
    final.clean(root, sha, source["source_fingerprint"])
    plan = safe_child(root, ".runtime/evidence/M18-plan.json")
    plan_pin = cfg["plan_sha256"]
    final.pinned(plan, plan_pin)
    if join_pin is not None:
        from scripts import m18_owner_index

        _need(object_id(join_pin) != plan_pin)
        m18_owner_index._plan(root, root / ".runtime", plan_pin)
    ids = {
        receivers.assets._number(cfg[r + "_release"]["release_id"])
        for r in ("primary", "origin", "journal")
    }
    _need(len(ids) == 3)
    names = terminal._job_names(cfg["expected_jobs"])
    _need(REQUIRED <= names)
    before = terminal._public_observation(source_api, run, sha, names)
    _, observed = before
    _need(observed["conclusion"] == "success")
    for name, row in observed["jobs"].items():
        _need(row["conclusion"] == ("success" if name in REQUIRED else "skipped"))
    witness_context = {k: cfg[k] for k in operator.FIELDS}
    tip, retained = operator.read_record(tip_folder, key=key, **witness_context)
    # No downgrade to a shorter draft, or manual replacement of a signed inventory.
    _need(from_witness == (retained is not None))
    if join_pin is not None:
        _need(ci_tip_witness.validate_originals(retained)["schema_version"] == 3)

    def recover(**expectations):
        return journal.recover(
            reader_api,
            journal=cfg["journal_release"],
            key=key,
            trusted_public=cfg["trusted_public"],
            **expectations,
        )

    checkpoint = terminal._checkpoint(recover, run, source, tip)
    _need(checkpoint["storage"]["release_id"] not in ids)
    context = dict(run_owner=run, source=source, checkpoint=checkpoint)
    originals = backup.reader(reader_api, release=cfg["origin_release"], **context)
    restore = receivers.pair_reader(
        root,
        api=reader_api,
        release=cfg["primary_release"],
        key=key,
        receiver_keys=cfg["receiver_keys"],
        read_asset=originals,
    )
    with restore(terminal=observed, **context) as views:
        _need(terminal._public_observation(source_api, run, sha, names) == before)
        final.pinned(plan, plan_pin)
        if from_witness:
            again = operator.read_record(tip_folder, key=key, **witness_context)
            final.same(list(again), [tip, retained], "witness-readback")
            return _from_witness(
                root, views, plan_pin, key=key, originals=retained, join_pin=join_pin
            )
        if bundle_pin is not None:
            return _from_bundle(
                root,
                views,
                plan_pin,
                key=key,
                pins=recovery_pins,
                bundle_pin=object_id(bundle_pin),
                security_pin=security_pin,
                statistical_pin=statistical_pin,
            )
        return _join(root, views, plan_pin, recovery_pins=recovery_pins)


def main(arguments=None):
    try:
        args = sys.argv[1:] if arguments is None else arguments
        _need(
            args
            in (
                ["assemble"],
                ["assemble-with-recovery"],
                ["assemble-with-bundle"],
                ["assemble-with-security"],
                ["assemble-with-statistics"],
                ["assemble-from-witness"],
                ["assemble-with-review"],
            )
        )
        env = os.environ
        _need(not env.get("GITHUB_ACTIONS") and "CANDIDATE_STORE_WRITE" not in env)
        _need({"CANDIDATE_DECISION_PIN", "CANDIDATE_INVENTORY_PIN"}.isdisjoint(env))
        _need({"CANDIDATE_REVIEW_PIN", "M22_REPORT_SHA256"}.isdisjoint(env))
        reviewed = args == ["assemble-with-review"]
        _need(reviewed == ("M18_JOIN_SHA256" in env))
        join_pin = object_id(env.pop("M18_JOIN_SHA256")) if reviewed else None
        from_witness = args == ["assemble-from-witness"] or reviewed
        _need(not from_witness or MANUAL_PINS.isdisjoint(env))
        statistics = args == ["assemble-with-statistics"]
        secured = args == ["assemble-with-security"] or statistics
        _need(statistics == ("CANDIDATE_STATISTICAL_ARCHIVE_SHA256" in env))
        statistical_pin = (
            object_id(env.pop("CANDIDATE_STATISTICAL_ARCHIVE_SHA256")) if statistics else None
        )
        _need(secured == ("CANDIDATE_SECURITY_ARCHIVE_SHA256" in env))
        security_pin = object_id(env.pop("CANDIDATE_SECURITY_ARCHIVE_SHA256")) if secured else None
        _need(not statistics or statistical_pin != security_pin)
        root = Path(__file__).resolve().parents[1]
        _need(root == Path.cwd())
        config = Path(env.pop("CANDIDATE_DRAFT_CONFIG"))
        operator._outside(config)
        record = decode(key_files.read(config), 4096)
        if reviewed:
            _need(object_id(env.pop("M18_PLAN_SHA256")) == record["plan_sha256"] != join_pin)
        tip_folder = Path(env.pop("CANDIDATE_TIP_DIRECTORY"))
        key = signing.decode64(journal._public(env.pop("CANDIDATE_TRANSFER_KEY")))
        public = env.pop("CANDIDATE_PUBLIC_TOKEN")
        private = env.pop("CANDIDATE_STORE_READ")
        _need(public and private and public != private)
        recovery_pins = None
        bundle_pin = (
            object_id(env.pop("CANDIDATE_RECOVERY_SHA256"))
            if args == ["assemble-with-bundle"] or secured
            else None
        )
        if args != ["assemble"] and not from_witness:
            recovery_pins = dict(
                M16=dict(
                    report=object_id(env.pop("M16_REPORT_SHA256")),
                    traffic_packet=object_id(env.pop("T19_PRIMARY_SHA256")),
                    rollback_packet=object_id(env.pop("T19_ROLLBACK_SHA256")),
                ),
                M17=dict(
                    report=object_id(env.pop("M17_REPORT_SHA256")),
                    recovery_packet=object_id(env.pop("M17_PRIMARY_SHA256")),
                ),
            )
        with private_process():
            assemble(
                root,
                reader_api=PrivateClient(private, write=False),
                source_api=PublicClient(public),
                key=key,
                tip_folder=tip_folder,
                config=record,
                from_witness=from_witness,
                join_pin=join_pin,
                recovery_pins=recovery_pins,
                bundle_pin=bundle_pin,
                security_pin=security_pin,
                statistical_pin=statistical_pin,
            )
    except (Exception, KeyboardInterrupt):
        print("primary_draft=refused")
        return 1
    print("primary_draft=inconclusive")
    return 0


if __name__ == "__main__":
    sys.exit(main())
