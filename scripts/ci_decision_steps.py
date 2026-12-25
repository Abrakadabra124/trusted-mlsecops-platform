"""Hosted-only M06 / M08 / M09 / M10 / M19 / M23 entry points with fixed private logs and masked original pins."""

import os
import socket
import sys
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_decision_campaign as job
from scripts import ci_inventory_campaign as inventory
from scripts import ci_repeat_campaign as repeat
from scripts import ci_security_campaign as security
from scripts import ci_statistical_campaign as statistical
from scripts import ci_tracking_cleanup as tracking
from scripts.ci_consumer_native import failure_sites, private_output

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = (
    "start",
    "measure",
    "cleanup",
    "offline",
    "capture",
    "inventory",
    "statistical",
    "security",
    "retire",
)


def execute(root, action):
    producer.hosted()
    final.need(action in ACTIONS, "unknown-decision-action")
    state = root / ".runtime"
    env = os.environ
    original = env["GITHUB_OUTPUT"]
    pin = None
    try:
        env["GITHUB_OUTPUT"] = str(state / "evidence" / f"decision-{action}.private")
        with private_output(state, "decision-" + action):
            if action == "measure":
                pin = object_id(
                    repeat.measure(root, intake_pin=object_id(env["M21_ORIGINAL_RECEIPT"]))
                )
            elif action == "statistical":
                pin = object_id(
                    statistical.start(root, intake_pin=object_id(env["M21_ORIGINAL_RECEIPT"]))
                )
            elif action == "security":
                pin = object_id(
                    security.start(
                        root, isolation_pin=object_id(env["M05_ORIGINAL_RECEIPT"]), overlap=True
                    )
                )
            elif action == "retire":
                security.clusters.cleanup(root)
            elif action == "inventory":
                pin = object_id(
                    inventory.start(root, isolation_pin=object_id(env["M05_ORIGINAL_RECEIPT"]))
                )
            elif action == "capture":
                pin = object_id(
                    job.capture(
                        root,
                        isolation_pin=object_id(env["M05_ORIGINAL_RECEIPT"]),
                        repeat_pin=object_id(env["M06_ORIGINAL_REPORT"]),
                    )
                )
            else:
                folder = state / "tracking-service"
                if action == "start":
                    result = tracking.start(root, folder)
                elif action == "cleanup":
                    result = tracking.cleanup(folder)
                else:
                    result = tracking.verify_stopped(folder)
                final.subset(result, dict(status="pass", release_ready=False), "tracking-state")
                if action == "offline":
                    # M10 and M16 independently bind this same loopback port.
                    with socket.socket() as probe:
                        probe.bind(("127.0.0.1", 15445))
    finally:
        env["GITHUB_OUTPUT"] = original
    if pin is not None:
        print("::add-mask::" + pin, flush=True)
        with Path(original).open("a", encoding="utf-8") as output:
            print("pin=" + pin, file=output)


def _statistical_failure(error):
    gate = "pair"
    if type(error) is statistical.measurement.GateRejected:
        for label in ("M08", "M09"):
            if error.args == (label,):
                gate = label
        error = error.__cause__ or error
    category = "verification"
    if isinstance(error, final.Missing):
        category = "unavailable"
    elif isinstance(error, Rejected):
        category = "rejected"
    return dict(
        scope="statistical-diagnostic",
        stage=gate,
        cause=category,
        failure_sites=failure_sites(error),
        release_ready=False,
    )


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ACTIONS:
        return 1
    action = args[0]
    elapsed = {}
    try:
        if action == "security":
            with security.measurement.timing() as elapsed:
                execute(ROOT, action)
        else:
            execute(ROOT, action)
    except Exception as error:
        # Never serialize exception messages, environmental values, or private paths.
        print("decision_" + action + "=failed")
        if action == "statistical":
            details = _statistical_failure(error)
            print(canonical(details).decode())
            return 2 if details["cause"] == "unavailable" else 1
        if action in ("security", "capture", "inventory", "retire"):
            details = dict(
                scope="decision-diagnostic",
                stage=action,
                failure_sites=failure_sites(error),
                release_ready=False,
            )
            if action == "security":
                details["elapsed_seconds"] = elapsed
            print(canonical(details).decode())
        return 1
    if action == "security":
        row = dict(scope="security-timing-only", elapsed_seconds=elapsed, release_ready=False)
        print(canonical(row).decode())
    print("decision_" + action + "=pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
