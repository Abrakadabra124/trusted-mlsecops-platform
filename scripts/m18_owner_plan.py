"""Prepare the source-bound M18 plan. Only its external owner can pin it."""

import os
import re
import secrets
import stat
import sys
from pathlib import Path

from mlsecops import contracts
from mlsecops import final_evidence as final
from mlsecops.contracts import bounded_read, canonical, decode, digest, require_fields, safe_child
from mlsecops.signing import decode64
from mlsecops.storage import object_id
from scripts import m18_criteria as criteria

INPUT = "evidence/M18-scope.json"
OUTPUT = "evidence/M18-plan.json"
MANDATORY = {"wolfi/worker", "wolfi/storage", "wolfi/tracking"}


def _scope(root, scope):
    require_fields(scope, ("criteria_sha256", "reviewer_key", "modules", "image_packages"))
    final.need(len(decode64(scope["reviewer_key"])) == 32, "reviewer-key")
    modules = scope["modules"]
    final.need(
        isinstance(modules, list)
        and "mlsecops/final_evidence.py" in modules
        and all(
            isinstance(m, str) and re.fullmatch(r"(?:mlsecops|scripts)/(?:\w+/)*\w+\.py", m)
            for m in modules
        )
        and len(modules) == len(set(modules)),
        "plan-modules",
    )
    for name in modules:
        path = safe_child(root, name)
        # Coverage looks up exact strings even on case-insensitive filesystems.
        final.need(path.is_file() and path.resolve().as_posix() == path.as_posix(), "plan-source")
    packages = scope["image_packages"]
    final.need(isinstance(packages, dict) and MANDATORY <= packages.keys(), "plan-applications")
    for profile, items in packages.items():
        final.need(
            re.fullmatch(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", profile)
            and isinstance(items, list)
            and items
            and all(isinstance(p, str) and p and p == p.strip() and p.isprintable() for p in items)
            and len(set(items)) == len(items),
            "plan-packages",
        )


def _private_path(root, name):
    # Check from the checkout down before resolving a possible Windows junction.
    state = root / ".runtime"
    path = state / name
    for part in (state, path.parent, path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            break
        flags = getattr(info, "st_file_attributes", 0)
        final.need(not flags & stat.FILE_ATTRIBUTE_REPARSE_POINT, "plan-reparse")
        if part == path:
            final.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "plan-file")
        else:
            final.need(stat.S_ISDIR(info.st_mode), "plan-directory")
    return safe_child(root, ".runtime/" + name)


def compose(root):
    path = _private_path(root, INPUT)
    path.lstat()
    scope = decode(bounded_read(path, final.LIMIT))
    _scope(root, scope)
    built = criteria.build(root)
    final.same(digest(canonical(built)), object_id(scope.pop("criteria_sha256")), "plan-criteria")
    raw = canonical({**built, **scope}) + b"\n"
    final.need(len(raw) <= final.LIMIT, "plan-size")
    return raw


def _install(path, raw):
    """Link a complete private file without replacing any existing directory entry."""
    with contracts._parent(path, create=True) as (name, options):
        tmp = Path(name).with_name(".m18-" + secrets.token_hex(16))
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp, flags, 0o600, **options)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            parent = options.get("dir_fd")
            try:
                os.link(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
            except FileExistsError:
                # Only the full readback below can accept an existing plan.
                pass
        finally:
            os.unlink(tmp, **options)
        if options:
            os.fsync(options["dir_fd"])


def check(root, mode):
    final.need(mode in ("preview", "install", "verify"), "plan-mode")
    raw = compose(root)
    pin = digest(raw)
    if mode != "preview":
        approved = os.environ.get("M18_PLAN_SHA256")
        if not approved:
            raise final.Missing("owner-pin")
        final.same(pin, object_id(approved), "owner-pin")
        path = _private_path(root, OUTPUT)
        if mode == "install":
            _install(path, raw)
        final.need(
            final.pinned(path, approved) == raw and path.lstat().st_nlink == 1, "plan-readback"
        )
    return pin


def cli(args, *, root=criteria.ROOT):
    result = dict(scope="M18-plan-only", release_ready=False)
    try:
        final.need(len(args) == 1, "plan-args")
        pin = check(root, args[0])
    except (FileNotFoundError, final.Missing):
        result.update(status="inconclusive", reason="missing-input")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, SyntaxError):
        result.update(status="fail", reason="invalid-plan")
    else:
        result.update(status="pass", mode=args[0], plan_sha256=pin)
    print(canonical(result).decode())
    return {"pass": 0, "fail": 1, "inconclusive": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(cli(sys.argv[1:]))
