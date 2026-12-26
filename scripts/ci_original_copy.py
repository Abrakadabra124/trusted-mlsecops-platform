"""Copy only caller-authenticated originals between private local state directories.

The caller authorizes the file roles and must exclude other writers to both trees
and their ancestors throughout verification or installation. Static link checks
and readback cannot protect against a concurrent namespace change.
"""

import os
import re
import stat
from pathlib import Path, PureWindowsPath

from mlsecops import final_evidence as final
from mlsecops.storage import object_id
from scripts import ci_recovery_bundle as bundle
from scripts import m18_owner_plan as owner
from scripts import m18_restore_files as restore


def _entries(manifest):
    final.need(type(manifest) is dict and manifest, "copy-manifest")
    entries = tuple(manifest.items())
    prefixes = {}
    for name, pin in entries:
        final.need(type(name) is str and type(pin) is str, "copy-entry")
        object_id(pin)
        # Check raw components before pathlib can collapse separators or dot segments.
        parts = name.split("/")
        for i, part in enumerate(parts, 1):
            final.need(
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", part)
                and not part.endswith(".")
                and not PureWindowsPath(part).is_reserved(),
                "copy-name",
            )
            # A prefix must have one spelling and one kind, even on a case-sensitive host.
            prefix = "/".join(parts[:i])
            entry = (prefix, i == len(parts))
            final.need(prefixes.setdefault(prefix.lower(), entry) == entry, "copy-alias")
    return entries


def _visible(info):
    final.need(
        not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_HIDDEN, "copy-hidden"
    )


def _exact(path):
    final.need(path.resolve().as_posix() == path.as_posix(), "copy-spelling")


def _root(value):
    final.need(isinstance(value, (str, Path)), "copy-root")
    path = Path(value)
    raw = os.fspath(value).replace(os.sep, "/")
    final.need(
        path.is_absolute()
        and not raw.startswith("//")
        and raw == path.as_posix()
        and all(
            not re.search(r'[\\:\x00-\x1f<>"|?*]', part)
            and not part.endswith((".", " "))
            and not PureWindowsPath(part).is_reserved()
            for part in path.parts[1:]
        ),
        "copy-root",
    )
    # Ancestors such as AppData can be hidden. Check every one for redirects
    # before resolving the spelling of the state directory itself.
    lineage = []
    try:
        for part in (*reversed(path.parents), path):
            info = part.lstat()
            restore._check(info, leaf=False)
            lineage.append((info.st_dev, info.st_ino))
    except FileNotFoundError:
        raise final.Missing("copy-root-missing") from None
    _visible(info)
    _exact(path)
    return path, lineage


def _path(root, name):
    path = root / name
    current = root
    for part in name.split("/"):
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            break
        restore._check(info, leaf=current == path)
        _visible(info)
    _exact(path)
    return path


def _read(root, name, pin):
    path = _path(root, name)
    limit = bundle.LIMIT if name == bundle.FILE else 64 * final.LIMIT
    raw = final.pinned(path, pin, limit)
    info = path.lstat()
    restore._check(info, leaf=True)
    _visible(info)
    return raw


def _verify(root, entries):
    for name, pin in entries:
        _read(root, name, pin)


def verify(state, manifest):
    """Require every listed original, without enumerating or modifying the state."""
    entries = _entries(manifest)
    root, _ = _root(state)
    _verify(root, entries)


def install(source, destination, manifest):
    """Resume a partial copy. A conflict stops the batch without replacing any file."""
    entries = _entries(manifest)
    source, left = _root(source)
    destination, right = _root(destination)
    final.need(left[-1] not in right and right[-1] not in left, "copy-overlap")

    _verify(source, entries)
    missing = []
    for name, pin in entries:
        try:
            _read(destination, name, pin)
        except final.Missing:
            missing.append((name, pin))

    # Retain at most one file. The exclusive link never replaces a competing entry.
    for name, pin in missing:
        raw = _read(source, name, pin)
        owner._install(_path(destination, name), raw)
        del raw

    # Matching bytes alone cannot establish that these are still the original roots.
    for root, lineage in ((destination, right), (source, left)):
        final.need(_root(root)[1] == lineage, "copy-root-changed")
        _verify(root, entries)
