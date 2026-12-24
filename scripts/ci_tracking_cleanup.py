"""One-shot hosted tracking bootstrap and exact-ID recovery, without release authority."""

import os
import re
import sys
from pathlib import Path

from mlsecops.ci_transfer import REPOSITORY
from mlsecops.contracts import (
    Rejected,
    canonical,
    digest,
    read_json,
    require_fields,
    safe_child,
    write_json,
)
from mlsecops.security_events import hexadecimal
from scripts import tracking_service as service

JOURNAL = "created.json"
ATTEMPT_LABEL = service.LABEL + ".attempt"
ROLES = ("pg", "server")


def _need(value):
    if not value:
        raise Rejected("ci_tracking_unverified")


def _require_pass(result):
    _need(
        isinstance(result, dict)
        and result.get("status") == "pass"
        and result.get("release_ready") is False
    )


def _owner(state):
    env = os.environ
    root = Path(env.get("GITHUB_WORKSPACE", ""))
    _need(
        sys.platform == "linux"
        and env.get("GITHUB_ACTIONS") == "true"
        and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and env.get("RUNNER_OS") == "Linux"
        and env.get("GITHUB_REPOSITORY") == REPOSITORY
        and root.is_absolute()
        and root == root.resolve()
        and state == safe_child(root, ".runtime/tracking-service")
    )
    run, attempt, job = (
        env.get(k, "") for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB")
    )
    _need(all(re.fullmatch(r"[1-9][0-9]*", v) for v in (run, attempt)))
    _need(re.fullmatch(r"[A-Za-z0-9_-]{1,100}", job))
    return dict(repository=REPOSITORY, run_id=run, run_attempt=attempt, job=job)


def _ids(spec, entries):
    _need(isinstance(entries, dict) and set(entries) in ({"pg"}, set(ROLES)))
    ids = {}
    for role, entry in entries.items():
        require_fields(entry, ("id", "image"))
        ids[role] = hexadecimal(entry["id"])
        _need(
            isinstance(entry["image"], str) and re.fullmatch(r"sha256:[a-f0-9]{64}", entry["image"])
        )
    _need(len(set(ids.values())) == len(ids))
    if "server" in entries:
        _need(entries["server"]["image"] == spec["image"])
    return ids


def _running(spec, owner, role, entry, row):
    _need(isinstance(row, dict) and isinstance(row.get("Config"), dict))
    _need(isinstance(row["Config"].get("Labels"), dict) and isinstance(row.get("State"), dict))
    service.owned(row, spec, "container")
    _need(row["Config"]["Labels"].get(ATTEMPT_LABEL) == digest(canonical(owner)))
    _need(row.get("Id") == entry["id"] and row.get("Name") == "/" + service.names(spec)[role])
    _need(row.get("Image") == row["Config"].get("Image") == entry["image"])
    running = row["State"].get("Running")
    _need(type(running) is bool)
    _need(row["State"].get("Status") in (("running",) if running else ("created", "exited")))
    return running


def start(root, state):
    """Claim a fresh directory and journal create responses before either first start."""
    owner = _owner(state)
    _need(root == state.parent.parent)
    try:
        state.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError:
        raise Rejected("ci_tracking_state_already_exists") from None
    containers = {}

    def register(spec, role, image, output):
        _need(isinstance(output, bytes) and output.isascii())
        entry = dict(id=output.removesuffix(b"\n").decode("ascii"), image=image)
        containers[role] = entry
        handle = _ids(spec, containers)[role]
        receipt = dict(
            owner=owner,
            identity=spec["identity"],
            config_digest=spec["config_digest"],
            containers=containers,
        )
        write_json(state / JOURNAL, receipt)
        _need(read_json(state / JOURNAL) == receipt)
        _need(not _running(spec, owner, role, entry, service.inspect("container", handle)))
        return handle

    result = service.up(
        root,
        state,
        15445,
        register=register,
        container_label=ATTEMPT_LABEL + "=" + digest(canonical(owner)),
    )
    _require_pass(result)
    spec, record, _, full = _load(state)
    _need(full is not None and record["containers"] == containers)
    _need(result.get("identity") == spec["identity"])
    return result


def _load(state):
    owner = _owner(state)
    record = read_json(state / JOURNAL)
    require_fields(record, ("owner", "identity", "config_digest", "containers"))
    _need(record["owner"] == owner)
    spec = read_json(state / "configuration.json")
    _need(isinstance(spec, dict) and spec.get("identity") == hexadecimal(record["identity"], 32))
    _need(spec.get("config_digest") == hexadecimal(record["config_digest"]))
    service.validate(state, spec, require_current_certificates=False)
    entries = record["containers"]
    ids = _ids(spec, entries)
    path = safe_child(state, "resources.json")
    full = None
    if path.exists():
        full = read_json(path)
        require_fields(
            full, "network edge pg_image server_image pg server data config artifacts".split()
        )
        _need(set(ids) == set(ROLES))
        for role in ROLES:
            _need(full[role] == ids[role] and full[role + "_image"] == entries[role]["image"])
    return spec, record, ids, full


def _verify(state, *, previous=None):
    spec, record, ids, full = current = _load(state)
    if previous is None:
        _need(full is not None)
    else:
        _need(current == previous)
    # Include stopped containers. An unjournaled create is never a stop target or a pass.
    label = ATTEMPT_LABEL + "=" + digest(canonical(record["owner"]))
    inventory = service.docker(
        ["ps", "--all", "--quiet", "--no-trunc", "--filter", "label=" + label]
    )
    _need(
        sorted(inventory.stdout.splitlines()) == sorted(handle.encode() for handle in ids.values())
    )
    observed = (
        service.verify(state, spec, require_current_certificates=False)
        if full is not None
        else {role: service.inspect("container", handle) for role, handle in ids.items()}
    )
    for role in ids:
        _need(not _running(spec, record["owner"], role, record["containers"][role], observed[role]))
    return dict(status="pass", release_ready=False)


def verify_stopped(state):
    """Re-read both complete service identities and states without stopping anything."""
    return _verify(state)


def cleanup(state):
    """Stop only verified IDs and re-observe even a partial bootstrap before reporting pass."""
    spec, record, ids, full = previous = _load(state)
    running = {}
    for role, handle in ids.items():
        row = service.inspect("container", handle)
        if _running(spec, record["owner"], role, record["containers"][role], row):
            running[role] = handle
    if full is not None:
        _require_pass(service.stop(state, expected_ids=ids))
    else:
        service.stop_registered(running)
    return _verify(state, previous=previous)
