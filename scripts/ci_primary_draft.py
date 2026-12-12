"""Reopen both signed receiver archives from one completed attempt. No write credentials."""

import os
import sys
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops import key_files, signing
from mlsecops.contracts import Rejected, canonical, decode, require_fields, safe_child
from scripts import ci_campaign_journal as journal
from scripts import ci_campaign_terminal as terminal
from scripts import ci_operator_tip as operator
from scripts import ci_origin_backup as backup
from scripts import ci_primary_carrier as carrier
from scripts import ci_terminal_primary as receivers
from scripts import m18_combined_retention as combined
from scripts.ci_asset_http import Client as PrivateClient
from scripts.ci_campaign_source import Client as PublicClient
from scripts.ci_serving_job import private_process

STORE = "m18-pair"
FIELDS = (*operator.FIELDS, "primary_release", "receiver_keys", "expected_jobs", "plan_sha256")
REQUIRED = {"contracts", "image", "producer", "shared", "serving", "image_cleanup"}


def _need(condition):
    if not condition:
        raise Rejected("parallel_draft_unconfirmed")


def _archive(root, role, view):
    """Keep separate, checked CAS inventories after both ephemeral imports close."""
    source, pin = view["archive"], view["index_pin"]
    run = view["owner"]["run_owner"]
    attempt = f"{run['run_id']}-{run['run_attempt']}"
    target = combined.serving.location(root, root / ".runtime" / STORE / attempt / role)
    if not target.exists():
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        frame = carrier.pack(root, source, role=role, index_pin=pin)
        carrier.unpack(root, target, frame, role=role, index_pin=pin)
    # Never fill a gap in an earlier export. Both ordinary semantic readers
    # require the complete exact file set, including all preimages.
    final.blob(target, pin, final.LIMIT)
    return target


def _join(root, views, plan_pin):
    require_fields(views, receivers.ROLES)
    options = {}
    for role, view in views.items():
        options[role + "_owner"] = view["owner"]
        options[role + "_index_pin"] = view["index_pin"]
        options[role + "_archive"] = _archive(root, role, view)
    # The ordinary assembler repeats both semantic checks against the durable copies.
    result = combined.assemble_draft(root, plan_pin=plan_pin, **options)
    final.subset(result, dict(status="inconclusive", release_ready=False), "parallel-draft-status")
    return result


def assemble(root, *, reader_api, source_api, key, tip_folder, config):
    """Check independent job IDs, journal witness and the pre-registered plan before joining."""
    cfg = decode(canonical(config), 4096)
    require_fields(cfg, FIELDS)
    run, source = cfg["run_owner"], cfg["source"]
    receivers.control.binding(run, source)
    sha = source["source_revision"]
    final.clean(root, sha, source["source_fingerprint"])
    plan = safe_child(root, ".runtime/evidence/M18-plan.json")
    plan_pin = cfg["plan_sha256"]
    final.pinned(plan, plan_pin)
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
    tip = operator.read_pin(tip_folder, key=key, **{k: cfg[k] for k in operator.FIELDS})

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
        return _join(root, views, plan_pin)


def main(arguments=None):
    try:
        _need((sys.argv[1:] if arguments is None else arguments) == ["assemble"])
        env = os.environ
        _need(not env.get("GITHUB_ACTIONS") and "CANDIDATE_STORE_WRITE" not in env)
        root = Path(__file__).resolve().parents[1]
        _need(root == Path.cwd())
        config = Path(env.pop("CANDIDATE_DRAFT_CONFIG"))
        operator._outside(config)
        record = decode(key_files.read(config), 4096)
        tip_folder = Path(env.pop("CANDIDATE_TIP_DIRECTORY"))
        key = signing.decode64(journal._public(env.pop("CANDIDATE_TRANSFER_KEY")))
        public = env.pop("CANDIDATE_PUBLIC_TOKEN")
        private = env.pop("CANDIDATE_STORE_READ")
        _need(public and private and public != private)
        with private_process():
            assemble(
                root,
                reader_api=PrivateClient(private, write=False),
                source_api=PublicClient(public),
                key=key,
                tip_folder=tip_folder,
                config=record,
            )
    except (Exception, KeyboardInterrupt):
        print("primary_draft=refused")
        return 1
    print("primary_draft=inconclusive")
    return 0


if __name__ == "__main__":
    sys.exit(main())
