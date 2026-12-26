"""Publish once from the original producer via publish or publish-isolated.

Only publish-isolated takes CANDIDATE_ISOLATION_PIN from the trusted M05 step,
CANDIDATE_SECURITY_PIN from M23, CANDIDATE_STATISTICAL_PIN from M08/M09,
CANDIDATE_DECISION_PIN from the joint M06/M10 capture
and M18_CRITERIA_SHA256 from the independent inventory.

The operator supplies CANDIDATE_JOURNAL_RELEASE (descriptor JSON),
CANDIDATE_JOURNAL_PUBLIC, CANDIDATE_JOURNAL_KEY_FILE and the separate
CANDIDATE_ORIGIN_RELEASE descriptor out of band.
"""

import os
import stat
import sys
from contextlib import ExitStack, closing
from pathlib import Path

from mlsecops import controller_intake, key_files, signing
from mlsecops import final_evidence as final
from mlsecops.contracts import (
    Rejected,
    canonical,
    decode,
    digest,
    read_json,
    require_fields,
    safe_child,
)
from mlsecops.security_events import hexadecimal
from scripts import ci_campaign_journal as journal
from scripts import ci_campaign_publish as campaign
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_private_assets as store
from scripts import ci_source_image_native as image
from scripts import install_ci_tools
from scripts.ci_asset_http import Client as PrivateClient
from scripts.ci_campaign_source import Client as PublicClient
from scripts.ci_primary_job import _directory
from scripts.ci_serving_job import private_process

_UNSET = object()
_ISOLATION_ENV = "CANDIDATE_ISOLATION_PIN"
_SECURITY_ENV = "CANDIDATE_SECURITY_PIN"
_STATISTICAL_ENV = "CANDIDATE_STATISTICAL_PIN"
_DECISION_ENV = "CANDIDATE_DECISION_PIN"
_STATISTICAL_RECEIPT = "evidence/ci-original-statistical.private.json"
_CRITERIA_ENV = "M18_CRITERIA_SHA256"


def _need(ok):
    if not ok:
        raise Rejected("original_publish_refused")


def _check_isolated_pins(
    *, isolation_pin, criteria_pin, security_pin, statistical_pin, decision_pin
):
    pins = (isolation_pin, criteria_pin, security_pin, statistical_pin, decision_pin)
    _need(len({hexadecimal(pin) for pin in pins}) == len(pins))


def _tools(state):
    folder = safe_child(state, "bin")
    _directory(folder)
    seen = set()
    for path in folder.iterdir():
        _need(path.name in install_ci_tools.TOOLS)
        info = path.lstat()
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and os.access(path, os.X_OK))
        if os.name == "posix":
            _need(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
        seen.add(path.name)
    _need(seen == install_ci_tools.TOOLS.keys())
    os.environ["PATH"] = str(folder) + os.pathsep + os.environ["PATH"]


def _signer(root, path):
    path = Path(path)
    _need(
        path.is_absolute() and path == path.resolve(strict=True) and not path.is_relative_to(root)
    )
    _directory(path.parent, private=True)
    if os.name == "posix":
        for ancestor in path.parent.parents:
            info = ancestor.stat()
            _need(info.st_uid in (0, os.geteuid()))
            _need(not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX)
    key_files.validate(path.lstat())
    return path


def _cluster(state, binding, marker):
    owner = campaign.cluster_owner
    record = owner.recovery.Recovery(safe_child(state, owner.WITNESS)).record
    image.same(record, dict(workspace_id=marker["workspace_id"], baseline_empty=True, sql=None))
    _need(canonical({name: record[name] for name in binding}) == canonical(binding))
    image.same(record["cluster"], dict(observed=True))
    return record


def _isolation_pins(root, state, *, pin, run_owner, source):
    """Reopen the original proposal and its controller chain before any private store I/O."""
    _need(not safe_child(state, campaign.producer.ISOLATION_CLAIM).exists())
    owner = isolation.resume(root, state, pin=pin, run_owner=run_owner, source=source)
    # The producer checks the sole proposal, resumed owner and M05 report again at export.
    campaign.producer._isolation_inputs(root, state, owner, pin, run_owner)
    receipt = isolation._read(state, pin, run_owner)
    require_fields(
        receipt, ("schema_version", "owner", "reports", "upstream", "intake_pin", "release_ready")
    )
    origin = decode(final.pinned(safe_child(state, intake.RECEIPT), receipt["intake_pin"]))
    revision = source["source_revision"]
    expected = dict(
        schema_version=1,
        run_owner=run_owner,
        source_revision=revision,
        demo=owner["freeze"][intake.DEMO],
        controller_reports={gate: receipt["reports"][gate] for gate in intake.AUTHORITY_FIELDS},
        release_ready=False,
    )
    require_fields(origin, (*expected, "pins"))
    final.subset(origin, expected, "original-publish-intake")
    pins = origin["pins"]
    require_fields(pins, intake.retention.FIELDS)
    intake.consumer.verify(
        state,
        start_pin=pins["start"],
        capture_pin=pins["capture"],
        gate_pin=pins["report"],
        demo_pin=origin["demo"],
        revision=revision,
    )
    reports = receipt["reports"] | receipt["upstream"]
    report_files = {f"evidence/{gate}.json": value for gate, value in reports.items()}
    _need(owner["freeze"].keys().isdisjoint(report_files))
    return {
        **owner["freeze"],
        campaign.producer.transfer.RECEIPT: owner["freeze_pin"],
        isolation.RECEIPT: pin,
        intake.RECEIPT: receipt["intake_pin"],
        controller_intake.START: pins["start"],
        controller_intake.CAPTURE: pins["capture"],
        intake.REPORT: pins["report"],
        **report_files,
    }


def _with_security_files(state, originals, files):
    """Keep the verified criteria inputs intact and the additional pins local."""
    _need(type(files) is dict and files)
    paths = {state / name for name in originals}
    for name, pin in files.items():
        _need(type(name) is str and "\x00" not in name)
        path = safe_child(state, name)
        _need(path != state and path.relative_to(state).as_posix() == name and path not in paths)
        paths.add(path)
        hexadecimal(pin)
    return originals | files


def _recheck(state, originals):
    # Neither live workspace inspection nor journal preflight may replace the pinned records.
    for name, pin in originals.items():
        final.pinned(safe_child(state, name), pin, 16 * final.LIMIT)


def _prepared(root, state, binding):
    marker = campaign.storage_bootstrap.validate(state)
    image.same(
        read_json(state / "evidence/storage-bootstrap.json"),
        dict(status="ready", container_id=marker["container_id"]),
    )
    inputs = read_json(state / "evidence/ci-producer-inputs.json")
    image.same(inputs, dict(workspace=marker["workspace_id"]))
    start = controller_intake.pinned(state / controller_intake.START, inputs["start"])
    current = controller_intake.owner(root, state)
    image.same(
        current,
        dict(
            workspace=marker["workspace_id"],
            container=marker["container_id"],
            revision=binding["source"]["source_revision"],
            fingerprint=binding["source"]["source_fingerprint"],
        ),
    )
    _need(canonical(start["owner"]) == canonical(current))
    capture = read_json(state / controller_intake.CAPTURE)
    demo = read_json(state / "storage-demo.json")
    image.same(capture, dict(start=inputs["start"], release_ready=False))
    image.same(
        capture["subject"],
        dict(
            dataset_reference=demo["dataset"]["dataset_reference"],
            candidate_reference=demo["candidate"]["candidate_reference"],
            evaluation_reference=demo["evaluation_reference"],
        ),
    )
    cluster = _cluster(state, binding, marker)
    image.same(cluster["cleanup"], dict(sql=True, cluster=True))
    image.same(
        campaign.storage_bootstrap.inspect("container", marker["container_id"])["State"],
        dict(Running=True),
    )
    return marker, canonical(cluster["cluster"])


def _cleanup(state, binding, marker, cluster, primary):
    # A failure on one side must not bypass the identity checks on the other.
    try:
        _need(canonical(_cluster(state, binding, marker)["cluster"]) == cluster)
        campaign.cluster_owner.cleanup(state)
    except BaseException:
        primary.add_note("producer_cluster_cleanup_unconfirmed")
    try:
        _need(canonical(campaign.storage_bootstrap.validate(state)) == canonical(marker))
        campaign.recovery.stop_owned(state)
        campaign.receipt.offline_pin(state)
        _need(canonical(campaign.storage_bootstrap.validate(state)) == canonical(marker))
    except BaseException:
        primary.add_note("producer_sql_cleanup_unconfirmed")


def _confirmed(public, storage, last, tip, recovered):
    _need(recovered["complete"] is True and canonical(recovered["tip"]) == canonical(tip))
    closed = recovered["checkpoint"]
    _need(canonical(closed) == last and canonical(closed["storage"]) == canonical(storage))
    _need(journal._public(public) == closed["issuer"]["public"])
    return closed


def _origin(release, journal_id, owner):
    require_fields(release, ("repository_id", "release_id", "target_commitish", "name"))
    image.same(
        release,
        dict(
            repository_id=store.REPOSITORY_ID,
            name=f"ci-origin-{owner['run_id']}-{owner['run_attempt']}",
        ),
    )
    _need(store._number(release["release_id"]) != journal_id)
    store._hex(release["target_commitish"], 40)
    return release.copy()


def _live(root, source_api, api, closed, public, key, binding):
    raw = store.fetch_control(api, closed["storage"]["expected"])
    _need(digest(raw) == closed["issuer"]["control_sha256"])
    record = campaign.control.read(raw, trusted_public=public, key=key, **binding)
    _need(digest(canonical(record["storage"])) == closed["issuer"]["storage_sha256"])
    campaign.guard.authorize(root, job="producer", source_api=source_api, **binding)
    now = campaign.bridge._now()
    store._open(record["storage"])
    for row in record["packets"].values():
        context = row["context"]
        _need(context["issued_at"] <= now <= context["expires_at"] - 600)


def publish(
    root,
    *,
    source_api,
    api,
    key,
    image_receipt,
    descriptor,
    origin_release,
    trusted_public,
    key_path,
    isolation_pin=_UNSET,
    criteria_pin=_UNSET,
    security_pin=_UNSET,
    statistical_pin=_UNSET,
    decision_pin=_UNSET,
):
    """Only omission of all four receipts and the criteria pin permits a new proposal."""
    if isolation_pin is _UNSET:
        _need(
            criteria_pin is _UNSET
            and security_pin is _UNSET
            and statistical_pin is _UNSET
            and decision_pin is _UNSET
            and _DECISION_ENV not in os.environ
        )
    else:
        _check_isolated_pins(
            isolation_pin=isolation_pin,
            criteria_pin=criteria_pin,
            security_pin=security_pin,
            statistical_pin=statistical_pin,
            decision_pin=decision_pin,
        )
    # Closing normally restores fds/env without replacing the original failure or its cleanup notes.
    with closing(ExitStack()) as scope:
        scope.enter_context(private_process())
        from scripts import ci_tip_witness
        from scripts.ci_origin_backup import copy_originals, put_witness

        root = Path(root)
        _need(os.environ["GITHUB_JOB"] == "producer")
        _need(root == Path.cwd() == Path(os.environ["GITHUB_WORKSPACE"]) and root == root.resolve())
        source_image = image.receipt(image_receipt, os.environ)
        source = {k: source_image[k] for k in ("source_revision", "source_fingerprint", "image_id")}
        binding = dict(run_owner=campaign.producer.run_owner(), source=source)
        campaign.guard.authorize(root, job="producer", source_api=source_api, **binding)
        image.owner_record(root, os.environ, create=False)
        state = safe_child(root, ".runtime")
        _directory(root)
        _directory(state)
        _tools(state)
        preparation = {}
        originals = {}
        witness_inputs = {}
        if isolation_pin is _UNSET:
            campaign.producer.require_unproposed(state)
        else:
            from scripts import m18_criteria

            plan = m18_criteria.bound_campaign(root, expected=criteria_pin, source=source)
            originals = _isolation_pins(root, state, pin=isolation_pin, **binding)
            m18_criteria.verify_campaign_producer(state, originals, plan)
            from scripts import ci_original_security as security

            files = security.preflight(
                root,
                state,
                isolation_pin=isolation_pin,
                security_pin=security_pin,
                run_owner=binding["run_owner"],
                source=source,
            )
            originals = _with_security_files(state, originals, files)
            from scripts import ci_original_statistical as statistical

            files = statistical.preflight(
                root,
                state,
                isolation_pin=isolation_pin,
                statistical_pin=statistical_pin,
                run_owner=binding["run_owner"],
                source=source,
                plan=plan,
            )
            require_fields(files, (_STATISTICAL_RECEIPT, "evidence/M08.json", "evidence/M09.json"))
            originals = _with_security_files(state, originals, files)
            _need(files[_STATISTICAL_RECEIPT] == statistical_pin)
            preparation["statistical_pin"] = statistical_pin
            preparation["isolation_pin"] = isolation_pin
            preparation["security_pin"] = security_pin
            preparation["decision_pin"] = decision_pin
            preparation["recovery_plan"] = plan
            calls = 0
            snapshot = None

            def on_originals(value):
                nonlocal calls, snapshot
                # Count attempts even if the caller catches a rejected delivery.
                calls += 1
                _need(calls == 1)
                checked = ci_tip_witness.validate_originals(value)
                _need(checked["schema_version"] == 3)
                _need(checked["decision_pin"] == decision_pin)
                _need(checked["isolation_pin"] == isolation_pin)
                _need(checked["criteria_sha256"] == criteria_pin)
                # The witness checks internal uniqueness. Also exclude preflight measurements.
                archives = {
                    checked["security_pin"],
                    checked["statistical_pin"],
                    checked["inventory_pin"],
                }
                measurement_pins = (isolation_pin, security_pin, statistical_pin, decision_pin)
                _need(archives.isdisjoint(measurement_pins))
                snapshot = checked

            preparation["on_originals"] = on_originals
        descriptor = journal._binding(descriptor, binding["run_owner"], source, trusted_public)[
            "journal"
        ]
        origin_release = _origin(origin_release, descriptor["release_id"], binding["run_owner"])
        _need(type(key) is bytes and len(key) == 32)
        signer = _signer(root, key_path)
        _need(
            signing.encode64(signing.load_key(signer).public_key().public_bytes_raw())
            == trusted_public
        )
        marker, cluster = _prepared(root, state, binding)
        _recheck(state, originals)
        params = dict(journal=descriptor, trusted_public=trusted_public, key=key, **binding)
        # Only this invocation may unwind the original SQL. A concurrent loser
        # must never stop the winner's container before its freeze claim exists.
        safe_child(state, "ci-original-publish-claim").mkdir(mode=0o700)
        try:
            if isolation_pin is not _UNSET:
                from scripts import ci_original_controller as controller
                from scripts import ci_original_decisions as decisions

                controller_inputs = dict(plan=plan, isolation_pin=isolation_pin, **binding)
                decision_inputs = dict(decision_pin=decision_pin, **controller_inputs)
                _need(controller.capture(root, state, **controller_inputs) is None)
                _need(decisions.verify(root, state, **decision_inputs) is None)
            append = journal.publisher(api, key_path=signer, **params)
            tip = last = None

            def checkpoint(value):
                nonlocal tip, last
                tip = append(value)
                last = canonical(value)

            # Recheck the local owner after the private release preflight.
            _need(canonical(campaign.storage_bootstrap.validate(state)) == canonical(marker))
            _need(canonical(_cluster(state, binding, marker)["cluster"]) == cluster)
            _recheck(state, originals)
            if isolation_pin is not _UNSET:
                from scripts import ci_original_custody as custody

                reads = scope.enter_context(custody.observe(state))
            public, storage = campaign.publish_original(
                root,
                state,
                source_api=source_api,
                api=api,
                key=key,
                checkpoint=checkpoint,
                **binding,
                **preparation,
            )
            if isolation_pin is not _UNSET:
                _need(calls == 1 and snapshot is not None)
            image.same(tip, dict(step=len(journal.STAGES)))
            recovered = journal.recover(api, expected_tip=tip.copy(), **params)
            _need(canonical(campaign.storage_bootstrap.validate(state)) == canonical(marker))
            closed = _confirmed(public, storage, last, tip, recovered)
            _need(
                len({origin_release["release_id"], descriptor["release_id"], storage["release_id"]})
                == 3
            )
            if isolation_pin is not _UNSET:
                from scripts import ci_original_inventory as inventory

                _need(snapshot["offline_pin"] == campaign.receipt.offline_pin(state))
                freeze = campaign.producer.transfer.RECEIPT
                _need(snapshot["freeze_pin"] == originals.get(freeze))
                _recheck(state, {freeze: snapshot["freeze_pin"]})
                _need(controller.verify(root, state, **controller_inputs) is None)
                _need(decisions.verify(root, state, **decision_inputs) is None)
                _need(
                    inventory.verify(
                        root,
                        state,
                        inventory_pin=snapshot["inventory_pin"],
                        offline_pin=snapshot["offline_pin"],
                        **controller_inputs,
                    )
                    is None
                )
                witness_inputs["originals"] = ci_tip_witness.validate_originals(snapshot)
            # copy_originals returns only after comparing every retained byte and
            # rechecking full membership in the independently pinned release.
            _need(
                copy_originals(api, release=origin_release, checkpoint=closed, key=key, **binding)
                is None
            )
            witness = ci_tip_witness.seal(
                tip,
                journal_release=descriptor,
                origin_release=origin_release,
                trusted_public=trusted_public,
                key=key,
                key_path=signer,
                **binding,
                **witness_inputs,
            )
            if isolation_pin is not _UNSET:
                from scripts import ci_original_copy

                # Authenticate the exact packet before signing a local inventory for it.
                end, verified = ci_tip_witness.open_record(
                    witness,
                    journal_release=descriptor,
                    origin_release=origin_release,
                    trusted_public=trusted_public,
                    key=key,
                    **binding,
                )
                final.same((end, verified), (tip, snapshot), "original-publish-terminal")
                proof = dict(packet=witness, originals=verified, trusted_public=trusted_public)
                custody.seal(state, reads, **proof, key_path=signer)
                # The read-set was observed over a long campaign. A signed list alone
                # cannot establish that all of its files are still present for export.
                files = custody.manifest(state, **proof)
                _need(ci_original_copy.verify(state, files) is None)
            put_witness(api, witness, release=origin_release, checkpoint=closed, **binding)
            _live(root, source_api, api, closed, public, key, binding)
            return public
        except BaseException as primary:
            _cleanup(state, binding, marker, cluster, primary)
            raise


def main(arguments=None):
    try:
        args = sys.argv[1:] if arguments is None else arguments
        env = os.environ
        preparation = {}
        if args == ["publish-isolated"]:
            preparation["isolation_pin"] = env.pop(_ISOLATION_ENV)
            preparation["criteria_pin"] = env.pop(_CRITERIA_ENV)
            preparation["security_pin"] = env.pop(_SECURITY_ENV)
            preparation["statistical_pin"] = env.pop(_STATISTICAL_ENV)
            preparation["decision_pin"] = env.pop(_DECISION_ENV)
            _check_isolated_pins(**preparation)
        else:
            _need(
                args == ["publish"]
                and env.keys().isdisjoint(
                    (_ISOLATION_ENV, _CRITERIA_ENV, _SECURITY_ENV, _STATISTICAL_ENV, _DECISION_ENV)
                )
            )
        _need("CANDIDATE_STORE_READ" not in env and env.get("GITHUB_JOB") == "producer")
        public_token, private_token = (
            env.pop("CANDIDATE_PUBLIC_TOKEN"),
            env.pop("CANDIDATE_STORE_WRITE"),
        )
        _need(public_token != private_token)
        public = publish(
            Path.cwd(),
            source_api=PublicClient(public_token),
            api=PrivateClient(private_token, write=True),
            key=signing.decode64(journal._public(env.pop("CANDIDATE_TRANSFER_KEY"))),
            image_receipt=decode(env.pop("SOURCE_IMAGE_RECEIPT").encode(), 4096),
            descriptor=decode(env.pop("CANDIDATE_JOURNAL_RELEASE").encode(), 4096),
            origin_release=decode(env.pop("CANDIDATE_ORIGIN_RELEASE").encode(), 4096),
            trusted_public=env.pop("CANDIDATE_JOURNAL_PUBLIC"),
            key_path=env.pop("CANDIDATE_JOURNAL_KEY_FILE"),
            **preparation,
        )
    except (Exception, KeyboardInterrupt, SystemExit):
        print("original_publish=refused")
        return 1
    print("original_publish=pass")
    print("producer_public=" + public)
    return 0


if __name__ == "__main__":
    sys.exit(main())
