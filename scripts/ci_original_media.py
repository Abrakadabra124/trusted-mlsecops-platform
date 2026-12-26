"""Offline export, restore and readback of original evidence under a signed v3 tip."""

import os
import stat
import sys
from itertools import combinations
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops import key_files, signing
from mlsecops.contracts import Rejected, canonical, decode, require_fields
from scripts import ci_campaign_journal as journal
from scripts import ci_operator_tip as operator
from scripts import ci_tip_witness as witness
from scripts import m18_primary_witness as primary
from scripts.ci_campaign_guard import COMMAND_FILES
from scripts.ci_primary_job import _directory
from scripts.ci_serving_job import private_process

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = (
    "CANDIDATE_TIP_CONFIG",
    "CANDIDATE_TIP_DIRECTORY",
    "CANDIDATE_TRANSFER_KEY",
    "CANDIDATE_ORIGINAL_MEDIA",
)


def _services():
    from scripts import ci_original_copy, ci_original_custody

    return ci_original_custody.manifest, ci_original_copy.install, ci_original_copy.verify


def _need(value):
    if not value:
        raise Rejected("original_media_refused")


def _offline():
    from scripts.ci_primary_draft import MANUAL_PINS

    _need(Path.cwd() == ROOT)
    _need((primary.FORBIDDEN | MANUAL_PINS).isdisjoint(os.environ))
    for name in map(str.upper, os.environ):
        _need(name != "CI" and not name.startswith(("CANDIDATE_", "RUNNER_", "ACTIONS_")))
        # private_process directs the runner's command files to the null device.
        _need(
            not name.startswith("GITHUB_")
            or (name in COMMAND_FILES and os.environ.get(name) == os.devnull)
        )
        _need("TOKEN" not in name and {"PIN", "PINS", "SHA256"}.isdisjoint(name.split("_")))


def _plain(path):
    # Never resolve a junction first. Check each existing component from the anchor down.
    _need(path.is_absolute() and not path.anchor.startswith(("\\", "//")))
    _need(all(p.casefold() not in ("..", ".git") and ":" not in p for p in path.parts[1:]))
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        _need(not stat.S_ISLNK(info.st_mode))
        _need(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return info.st_dev, info.st_ino


def _snapshot(config, folder, media):
    _offline()
    state = ROOT / ".runtime"
    for left, right in combinations((ROOT, config, folder, media), 2):
        _need(not left.is_relative_to(right) and not right.is_relative_to(left))
    identities = tuple(
        _plain(path) for path in (state, config, folder, folder / operator.FILE, media)
    )
    _need(len(set(identities)) == len(identities))
    for path in (config, folder, media):
        operator._outside(path)
    _directory(state)
    _directory(media, private=True)
    _need(not os.path.lexists(media / ".git"))
    return identities, key_files.read(config), operator._local(folder)


def _authenticate(snapshot, key):
    _, raw, packet = snapshot
    cfg = decode(raw, 4096)
    require_fields(cfg, operator.FIELDS)
    _, pins = witness.open_record(packet, key=key, **cfg)
    originals = witness.validate_originals(pins)
    _need(originals["schema_version"] == 3)
    return cfg["source"], dict(
        packet=packet, originals=originals, trusted_public=cfg["trusted_public"]
    )


def _clean(source):
    _offline()
    final.clean(ROOT, source["source_revision"], source["source_fingerprint"])


def _execute(mode, config, folder, key, media):
    state = ROOT / ".runtime"
    source = state if mode == "export" else media
    destination = state if mode == "restore" else media
    paths = config, folder, media
    before = _snapshot(*paths)
    binding, context = _authenticate(before, key)
    _clean(binding)
    _need(_snapshot(*paths) == before)
    signed = canonical(context["originals"])
    manifest, install, verify = _services()
    entries = manifest(source, **context)
    _need(type(entries) is dict and entries)
    expected = entries.copy()
    _need(verify(source, expected.copy()) is None)
    _need(canonical(context["originals"]) == signed and _snapshot(*paths) == before)
    if mode != "verify":
        _need(install(source, destination, expected.copy()) is None)

    # Reopen the exact packet, including its nonce, before trusting the destination.
    after = _snapshot(*paths)
    _need(after == before)
    source_binding, checked = _authenticate(after, key)
    _need(source_binding == binding and checked == context)
    _need(manifest(destination, **checked) == expected)
    _need(verify(destination, expected.copy()) is None)
    _clean(source_binding)
    _need(canonical(checked["originals"]) == signed and _snapshot(*paths) == before)


def main(arguments=None):
    try:
        config, folder, encoded, media = (os.environ.pop(name, None) for name in PRIVATE)
        args = sys.argv[1:] if arguments is None else arguments
        _need(len(args) == 1 and args[0] in ("export", "restore", "verify"))
        _need(all((config, folder, encoded, media)))
        _need(not any(name.upper().startswith("GITHUB_") for name in os.environ))
        _offline()
        with private_process():
            # Git must not refresh its index or fetch missing objects during final.clean.
            os.environ.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
            key = signing.decode64(journal._public(encoded))
            _execute(args[0], Path(config), Path(folder), key, Path(media))
    except (Exception, KeyboardInterrupt):
        print("original_media=refused")
        return 1
    print("original_media=pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
