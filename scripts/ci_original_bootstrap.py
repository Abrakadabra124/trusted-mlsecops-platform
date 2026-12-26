"""Prepare the original hosted producer's live SQL state for publish_original.

Run `python -B -m scripts.ci_original_bootstrap prepare` after image receipt.
Supply CANDIDATE_PUBLIC_TOKEN, CANDIDATE_TRUST_FILE and SOURCE_IMAGE_RECEIPT.
Only use prepare-isolated over the private CI pipe. Its stdout includes the
M05, M23, pre-proposal M08/M09 and joint M06/M10 pins for the same candidate.
In a separate publish or recovery step, prepend "$GITHUB_WORKSPACE/.runtime/bin"
to PATH. A CLI process cannot export its PATH to the next step.

If cluster cleanup is unconfirmed, retain .runtime on the same hosted producer.
After an M23 attempt, recovery must verify the generation witnesses newest
first. The original producer witness alone cannot certify their absence.
"""

import os
import subprocess
import sys
from contextlib import ExitStack, closing, contextmanager, nullcontext
from pathlib import Path

from mlsecops import bootstrap, controller_intake, key_files, storage, storage_pki
from mlsecops import storage_bootstrap as sql
from mlsecops.contracts import (
    Rejected,
    bounded_read,
    decode,
    digest,
    read_json,
    safe_child,
    write_json,
)
from mlsecops.security_events import hexadecimal
from scripts import ci_campaign_guard as guard
from scripts import ci_campaign_producer as producer
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_producer_cluster as cluster_owner
from scripts import ci_source_image_native as native
from scripts import install_ci_tools
from scripts import m17_recovery_native as recovery
from scripts import shared_serving_receipt as receipt
from scripts.ci_campaign_source import Client as PublicClient
from scripts.ci_serving_job import private_process

ERROR_CLASSES = (
    Rejected,
    subprocess.CalledProcessError,
    subprocess.TimeoutExpired,
    OSError,
    KeyboardInterrupt,
    SystemExit,
    RuntimeError,
    KeyError,
    ValueError,
    TypeError,
)


def _need(condition):
    if not condition:
        raise Rejected("original_bootstrap_refused")


def _distinct_pin(value, *previous):
    pin = hexadecimal(value)
    _need(pin not in previous)
    return pin


def _report(state, gate, source):
    report = read_json(safe_child(state, f"evidence/{gate}.json"))
    native.same(
        report,
        dict(
            gate=gate,
            profile="local-cpu",
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=source["source_revision"],
        ),
    )
    inputs = report["input_digests"]
    native.same(inputs, dict(source_fingerprint=source["source_fingerprint"]))
    if gate != "M02":
        native.same(inputs, dict(worker_image=source["image_id"]))
    return inputs


def _gate(root, state, gate, source, **inputs):
    output = safe_child(state, f"evidence/{gate}.json")
    subprocess.run(
        [
            sys.executable,
            "-B",
            "-W",
            "error",
            "-m",
            "mlsecops.acceptance",
            "--gate",
            gate,
            "--state",
            str(state),
            "--output",
            str(output),
        ],
        cwd=root,
        env=dict(os.environ, **inputs),
        check=True,
    )
    return _report(state, gate, source)


@contextmanager
def _controller_outputs(state):
    path = safe_child(state, intake.OUTPUTS)
    # Claim a private, single-link file before the controller opens it for append.
    with key_files.opened(path, create=True) as stream:
        original = os.fstat(stream.fileno())
    before = dict(os.environ)
    try:
        os.environ["GITHUB_OUTPUT"] = str(path)
        yield
    finally:
        os.environ.clear()
        os.environ.update(before)
    current = safe_child(state, intake.OUTPUTS).lstat()
    key_files.validate(current)
    _need(os.path.samestat(original, current))


def _evaluate(root, state, workspace, source, progress, *, with_isolation=False):
    inputs = safe_child(state, intake.INPUTS)
    write_json(inputs, dict(workspace=workspace))
    for gate in ("M01", "M02"):
        progress["stage"] = gate
        _gate(root, state, gate, source)
    progress["stage"] = "M21_start"
    with _controller_outputs(state) if with_isolation else nullcontext():
        start = controller_intake.begin(root, state)
        _need(start == digest(bounded_read(safe_child(state, controller_intake.START))))
        write_json(inputs, dict(workspace=workspace, start=start))
        progress["stage"] = "M07"
        evaluated = _gate(
            root,
            state,
            "M07",
            source,
            M21_START_SHA256=start,
            M07_FRESH_WORKSPACE_ID=workspace,
            R1_SCOPED_TRAINING="1",
        )
    # M07 itself runs M03 and trains the scoped candidate. Reconcile the original
    # controller capture with the demo that release_native will actually consume.
    progress["stage"] = "subject_readback"
    demo = read_json(safe_child(state, "storage-demo.json"))
    refs = dict(
        dataset_reference=demo["dataset"]["dataset_reference"],
        candidate_reference=demo["candidate"]["candidate_reference"],
        evaluation_reference=demo["evaluation_reference"],
    )
    native.same(_report(state, "M03", source), refs)
    native.same(evaluated, refs)
    captured = read_json(safe_child(state, controller_intake.CAPTURE))
    native.same(captured, dict(start=start))
    native.same(captured["subject"], refs)


def _bootstrap(root, *, source_api, trust_key_path, image_receipt, with_isolation):
    _need(os.environ.get("GITHUB_JOB") == "producer")
    _need(root == Path.cwd() == Path(os.environ["GITHUB_WORKSPACE"]) and root == root.resolve())
    image = native.receipt(image_receipt, os.environ)
    source = {k: image[k] for k in ("source_revision", "source_fingerprint", "image_id")}
    owner = producer.run_owner()

    def authorize():
        guard.authorize(root, job="producer", source_api=source_api, run_owner=owner, source=source)

    authorize()
    native.owner_record(root, os.environ, create=False)
    trust = Path(trust_key_path)
    _need(
        trust.is_absolute()
        and not trust.is_relative_to(root)
        and trust == trust.resolve(strict=True)
    )
    key_files.validate(trust.lstat())
    state = safe_child(root, ".runtime")
    _need(not state.exists() or not any(state.iterdir()))
    # The transfer left an empty .runtime. Claim this attempt outside it so
    # initialize can check the fresh directory and import the original trust key.
    temporary = native.owner_path(root, os.environ).parent
    claim = safe_child(temporary, f"original-bootstrap-{owner['run_id']}-{owner['run_attempt']}")
    claim.mkdir(mode=0o700, exist_ok=False)
    bootstrap.initialize(root, state, trust_key_path=trust)
    workspace = storage_pki.workspace_id(state)
    progress = dict(
        code="original_bootstrap_failed",
        stage="capacity",
        cluster_cleanup_unconfirmed=False,
        sql_cleanup_unconfirmed=False,
    )
    cluster_pending, sql_pending, security_pending = False, False, False
    marker = None
    try:
        capacity = read_json(safe_child(state, "inventory.json"))
        _need(
            capacity["docker_cpus"] >= 4
            and capacity["docker_memory_bytes"] >= 15 * 1024**3
            and capacity["disk_free_bytes"] >= 12 * 1024**3
        )
        progress["stage"] = "tools"
        install_ci_tools.main()
        os.environ["PATH"] = str(safe_child(state, "bin")) + os.pathsep + os.environ["PATH"]
        progress["stage"] = "cluster_start"
        cluster_pending = True
        cluster_owner.start(root, state)
        progress["stage"] = "sql_start"
        sql_pending = True
        ready = sql.bootstrap(state)
        marker = sql.validate(state)
        native.same(marker, dict(workspace_id=workspace))
        native.same(ready, dict(status="ready", container_id=marker["container_id"]))
        write_json(safe_child(state, "evidence/storage-bootstrap.json"), ready)
        _evaluate(root, state, workspace, source, progress, with_isolation=with_isolation)
        prepared = dict(state=state, run_owner=owner, source=source)
        if with_isolation:
            progress["stage"] = "M21"
            intake_pin = hexadecimal(intake.evaluate(root))
            progress["stage"] = "M06"
            from scripts import ci_original_repeat as repeat

            # Only the original M06 pin crosses the proposal boundary, in memory.
            repeat_pin = hexadecimal(repeat.measure(root, intake_pin=intake_pin))
            progress["stage"] = "M08_M09"
            from scripts import ci_statistical_campaign as statistical

            statistical_pin = hexadecimal(statistical.start(root, intake_pin=intake_pin))
            prepared["statistical_pin"] = statistical_pin

            # M05 freezes the only proposal and needs the original running cluster.
            progress["stage"] = "M05"
            isolation_pin = _distinct_pin(
                isolation.start(root, intake_pin=intake_pin), statistical_pin
            )
            prepared["isolation_pin"] = isolation_pin

            progress["stage"] = "M23"
            from scripts import ci_security_campaign as security
            from scripts import ci_security_clusters as security_clusters

            # M23 can replace the live cluster before it returns a receipt.
            security_pending = True
            pin = security.start(root, isolation_pin=isolation_pin, overlap=True)
            prepared["security_pin"] = _distinct_pin(pin, isolation_pin, statistical_pin)
            progress["stage"] = "security_cluster_cleanup"
            security_pending = False
            security_clusters.cleanup(root)
        progress["stage"] = "cluster_cleanup"
        cluster_pending = False  # A failed deletion acknowledgement goes to owned recovery.
        cluster_owner.cleanup(state)
        progress["stage"] = "source_readback"
        authorize()
        progress["stage"] = "sql_readback"
        _need(sql.validate(state) == marker)
        with storage.connect(safe_child(state, "storage-clients/publisher")) as connection:
            _need(connection.execute("SELECT current_user").fetchone() == ("ml_publisher",))
        if with_isolation:
            progress["stage"] = "isolation_resume"
            isolation.resume(
                root, state, pin=prepared["isolation_pin"], run_owner=owner, source=source
            )
            progress["stage"] = "M06_M10"
            from mlsecops import final_evidence as final
            from scripts import ci_decision_campaign as decisions

            # Both clusters are retired. Retain M06 and measure M10 once on live SQL.
            decision_pin = _distinct_pin(
                decisions.capture(root, isolation_pin=isolation_pin, repeat_pin=repeat_pin),
                isolation_pin,
                prepared["security_pin"],
                statistical_pin,
            )
            final.pinned(safe_child(state, decisions.RECEIPT), decision_pin)
            prepared["decision_pin"] = decision_pin
        else:
            producer.require_unproposed(state)
        return prepared
    except BaseException as primary:
        progress["cluster_cleanup_unconfirmed"] = progress["stage"] in (
            "security_cluster_cleanup",
            "cluster_cleanup",
        )
        if security_pending:
            try:
                security_clusters.cleanup(root)
            except BaseException:
                progress["cluster_cleanup_unconfirmed"] = True
        # The original owner independently verifies exact IDs, never a cluster name.
        if cluster_pending:
            try:
                cluster_owner.cleanup(state)
            except BaseException:
                progress["cluster_cleanup_unconfirmed"] = True
        if progress["cluster_cleanup_unconfirmed"]:
            primary.add_note("producer_cluster_cleanup_unconfirmed")
        if sql_pending:
            try:
                current = sql.validate(state)
                _need(
                    current["workspace_id"] == workspace and (marker is None or current == marker)
                )
                recovery.stop_owned(state)
                receipt.offline_pin(state)
            except BaseException:
                progress["sql_cleanup_unconfirmed"] = True
                primary.add_note("producer_sql_cleanup_unconfirmed")
        # Neither exception messages, custom class names nor arbitrary notes go on disk.
        try:
            _need(storage_pki.workspace_id(state) == workspace)
            progress["exception_class"] = next(
                (cls.__name__ for cls in ERROR_CLASSES if isinstance(primary, cls)), "OtherError"
            )
            write_json(
                safe_child(state, "evidence/original-bootstrap-error.private.json"), progress
            )
        except BaseException:
            primary.add_note("producer_private_diagnostic_unavailable")
        raise


def prepare(root, *, source_api, trust_key_path, image_receipt, with_isolation=False):
    """Return live SQL bindings and, in isolated mode, four original receipt pins."""
    _need(type(with_isolation) is bool)
    # Close the isolation scope normally: the trusted caller retains the original
    # exception and cleanup notes, while inherited environment and fds stay private.
    with closing(ExitStack()) as scope:
        scope.enter_context(private_process())
        try:
            prepared = _bootstrap(
                Path(root),
                source_api=source_api,
                trust_key_path=trust_key_path,
                image_receipt=image_receipt,
                with_isolation=with_isolation,
            )
            tool_path = os.environ["PATH"]
        except BaseException as primary:
            if with_isolation:
                # Preserve the campaign failure and its independent cleanup notes even
                # if restoring the outer private descriptors also fails.
                try:
                    scope.pop_all().close()
                except BaseException:
                    primary.add_note("producer_private_output_unconfirmed")
            raise
    # publish_original rechecks cluster cleanup with kind in this same process.
    os.environ["PATH"] = tool_path
    return prepared


def main(arguments=None):
    try:
        args = sys.argv[1:] if arguments is None else arguments
        _need(args in (["prepare"], ["prepare-isolated"]))
        isolated = args == ["prepare-isolated"]
        prepared = prepare(
            Path.cwd(),
            source_api=PublicClient(os.environ.pop("CANDIDATE_PUBLIC_TOKEN")),
            trust_key_path=os.environ.pop("CANDIDATE_TRUST_FILE"),
            image_receipt=decode(os.environ.pop("SOURCE_IMAGE_RECEIPT").encode(), limit=4096),
            with_isolation=isolated,
        )
        message = "original_bootstrap=pass"
        if isolated:
            isolation_pin = hexadecimal(prepared["isolation_pin"])
            security_pin = _distinct_pin(prepared["security_pin"], isolation_pin)
            statistical_pin = _distinct_pin(
                prepared["statistical_pin"], isolation_pin, security_pin
            )
            decision_pin = _distinct_pin(
                prepared["decision_pin"], isolation_pin, security_pin, statistical_pin
            )
            message += (
                f"\nisolation_pin={isolation_pin}\nsecurity_pin={security_pin}"
                f"\nstatistical_pin={statistical_pin}\ndecision_pin={decision_pin}"
            )
    except (Exception, KeyboardInterrupt, SystemExit):
        print("original_bootstrap=refused")
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
