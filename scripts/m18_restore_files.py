"""Restore a pinned subset into a separate private tree. No completeness or release verdict."""

import stat
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import safe_child
from mlsecops.storage import object_id
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_owner_plan as owner
from scripts.m18_combined_retention import DRAFTS

NAMED = {
    *transfer.delivery.FILES,
    transfer.RECEIPT,
    owner.OUTPUT,
    *(f"evidence/{gate}.json" for gate in final.CHILDREN),
}


def _entries(manifest):
    final.need(type(manifest) is dict and manifest, "restore-manifest")
    entries = tuple(manifest.items())
    for name, pin in entries:
        final.need(type(name) is str and type(pin) is str, "restore-entry")
        cas = transfer.CAS + object_id(pin)
        final.need(name in NAMED or name in (cas, f"{DRAFTS}/{cas}"), "restore-name")
    return entries


def _check(info, *, leaf):
    flags = getattr(info, "st_file_attributes", 0)
    final.need(not flags & stat.FILE_ATTRIBUTE_REPARSE_POINT, "restore-reparse")
    if leaf:
        final.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "restore-file")
    else:
        final.need(stat.S_ISDIR(info.st_mode), "restore-parent")


def _path(root, name):
    # Inspect before safe_child resolves the root. Missing parents are created only by _install.
    path = root / name
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            break
        _check(info, leaf=part == path)
    checked = safe_child(root, name)
    # Path equality itself folds case on Windows, including for existing parent names.
    final.need(checked.resolve().as_posix() == checked.as_posix(), "restore-case")
    return checked


def _read(root, name, pin):
    path = _path(root, name)
    raw = final.pinned(path, pin, 64 * final.LIMIT)
    _check(path.lstat(), leaf=True)
    return raw


def install(stage, destination, manifest):
    """The caller owns both absolute, disjoint roots and controls concurrent writers."""
    entries = _entries(manifest)
    stage, destination = Path(stage), Path(destination)
    for name, pin in entries:
        _read(stage, name, pin)

    missing = []
    for name, pin in entries:
        try:
            _read(destination, name, pin)
        except final.Missing:
            missing.append((name, pin))

    # Never cache the batch. Recheck each source immediately before exclusive creation.
    for name, pin in missing:
        raw = _read(stage, name, pin)
        owner._install(_path(destination, name), raw)
        del raw

    # Include reused files and racing creates in the same final readback.
    for name, pin in entries:
        _read(destination, name, pin)
