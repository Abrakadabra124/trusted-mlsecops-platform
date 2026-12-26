"""Original producer M06 and independent, same-runner tracking recovery."""

import os
import socket
import stat
from contextlib import ExitStack, contextmanager
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, digest, safe_child
from mlsecops.security_events import hexadecimal
from scripts import ci_campaign_producer as producer
from scripts import ci_repeat_campaign as repeat
from scripts import ci_tracking_cleanup as tracking
from scripts import tracking_spike
from scripts.ci_serving_job import private_process


@contextmanager
def _on_exit(action, note):
    """An unsuccessful check is fatal. Keep the first failure if several checks fail."""
    try:
        yield
    except BaseException as primary:
        try:
            action()
        except BaseException:
            primary.add_note(note)
        raise
    else:
        action()


@contextmanager
def _private_folder(root):
    # Close normally so private_process doesn't replace the caller's primary error.
    scope = ExitStack()
    with _on_exit(scope.close, "tracking_private_output_unconfirmed"):
        scope.enter_context(private_process())
        producer.hosted()
        # tracking_spike.build resolves its Dockerfile relative to the working directory.
        final.need(
            root == Path.cwd() == Path(os.environ.get("GITHUB_WORKSPACE", ""))
            and root == root.resolve(strict=True)
            and os.environ.get("GITHUB_JOB") == "producer",
            "tracking-workspace",
        )
        yield safe_child(root, ".runtime/tracking-service")


def _run(root, operation, *args, **kwargs):
    # Never pass a changed search path or working directory to the next operation,
    # especially to recovery after an interrupted start or measurement.
    path = os.environ["PATH"]

    def restore():
        changed = os.environ.get("PATH") != path
        if changed:
            os.environ["PATH"] = path
        if Path.cwd() != root:
            os.chdir(root)
            changed = True
        final.need(not changed, "tracking-process-changed")

    with _on_exit(restore, "tracking_process_changed"):
        return operation(*args, **kwargs)


def _passed(result):
    final.need(
        isinstance(result, dict)
        and result.get("status") == "pass"
        and result.get("release_ready") is False,
        "tracking-status",
    )


@contextmanager
def _stop_after_attempt(root, folder):
    def cleanup():
        _passed(_run(root, tracking.cleanup, folder))

    def verify():
        # A partial journal can authorize an exact-ID stop but never a successful handoff.
        _passed(_run(root, tracking.verify_stopped, folder))
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 15445))

    with (
        _on_exit(verify, "tracking_shutdown_unconfirmed"),
        _on_exit(cleanup, "tracking_cleanup_unconfirmed"),
    ):
        yield


def measure(root, *, intake_pin):
    """Return only the original report pin, after stopping tracking and checking the port."""
    intake_pin = hexadecimal(intake_pin)
    with _private_folder(root) as folder:
        final.need(not folder.exists(), "tracking-already-started")
        _passed(_run(root, tracking_spike.build, root))
        # Arm both checks before start: a lost acknowledgement can leave live containers.
        with _stop_after_attempt(root, folder):
            _passed(_run(root, tracking.start, root, folder))
            pin = hexadecimal(_run(root, repeat.measure, root, intake_pin=intake_pin))
        final.pinned(safe_child(folder.parent, repeat.REPORT), pin)
        return pin


def recover(root) -> None:
    """Recheck an interrupted prepare on its original producer, without starting anything."""
    with _private_folder(root) as folder:
        try:
            info = folder.lstat()
        except FileNotFoundError:
            # Include stopped containers. An unjournaled ID is never a stop target.
            owner = tracking._owner(folder)
            label = tracking.ATTEMPT_LABEL + "=" + digest(canonical(owner))
            inventory = tracking.service.docker(
                ["ps", "--all", "--quiet", "--no-trunc", "--filter", "label=" + label]
            )
            final.need(inventory.stdout == b"" and not folder.exists(), "tracking-unregistered")
            return
        final.need(stat.S_ISDIR(info.st_mode), "tracking-folder")
        # Both operations reload the journal and verify ownership independently.
        with _stop_after_attempt(root, folder):
            pass
