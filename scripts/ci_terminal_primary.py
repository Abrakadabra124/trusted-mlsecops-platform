"""Independent historical primary replay for ci_campaign_terminal.cleanup."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy

from mlsecops.contracts import Rejected, canonical, digest, require_fields
from scripts import ci_campaign_control as control
from scripts import ci_campaign_journal as journal
from scripts import ci_private_assets as assets
from scripts.ci_source_image_native import same

ROLES = ("shared", "serving")


def _need(ok):
    if not ok:
        raise Rejected("terminal_primary_unconfirmed")


def pair_reader(root, *, api, release, key, receiver_keys, read_asset):
    """Bind an operator-pinned primary release and independent retained asset reader.

    receiver_keys maps each role to {job_id, public} from that exact job's
    independent output. read_asset(stem, max_size) reads the retained originals.
    """
    from scripts import ci_primary_handoff as primary
    from scripts import ci_primary_store as store

    require_fields(release, ("repository_id", "release_id", "name", "target_commitish"))
    release = release.copy()
    require_fields(receiver_keys, ROLES)
    keys = {}
    for role in ROLES:
        row = receiver_keys[role]
        require_fields(row, ("job_id", "public"))
        keys[role] = (assets._number(row["job_id"]), journal._public(row["public"]))
    _need(callable(read_asset))

    @contextmanager
    def restore(*, run_owner, source, checkpoint, terminal):
        jobs = terminal["jobs"]
        same(jobs.get("producer"), {"conclusion": "success"})
        job_ids = {assets._number(jobs["producer"]["id"])}
        public_keys = {journal._public(checkpoint["issuer"]["public"])}
        for role, (job_id, public) in keys.items():
            same(jobs.get(role), dict(id=job_id, conclusion="success"))
            _need(job_id not in job_ids and public not in public_keys)
            job_ids.add(job_id)
            public_keys.add(public)

        expected = run_owner | {"source_revision": source["source_revision"]}
        working = assets._receipt(checkpoint["storage"], expected)
        _need(release["release_id"] != working["release_id"])
        pins = working["assets"]
        require_fields(pins, assets.LIMITS)

        def retained(stem):
            pin = pins[stem]
            raw = read_asset(stem, pin["size"])
            assets._wire(stem, raw)
            _need(len(raw) == pin["size"] and digest(raw) == pin["sha256"])
            return raw

        context = dict(run_owner=run_owner, source=source)
        identity = control.retained_identity(
            retained(assets.CONTROL), checkpoint, key=key, **context
        )
        for stem in assets.PACKETS:
            retained(stem)
        with ExitStack() as stack:
            views = {}
            for role, (_, public) in keys.items():
                packet = store.get_unverified(api, release=release, role=role, **context)
                views[role] = stack.enter_context(
                    primary.restored(
                        root,
                        packet,
                        role=role,
                        key=key,
                        trusted_public=public,
                        owner=identity["owner"],
                        origin=identity["origin"],
                        **context,
                    )
                )
                del packet
                result = views[role]["result"]
                same(result, {"release_ready": False})
                # Only trust the original control record authenticated above, never a receiver.
                views[role]["producer_offline_pin"] = identity["origin"]["offline_pin"]
                if role == "serving":
                    same(result["receipt"]["reports"], identity["reports"])
            yield views

    return restore


def replayer(root, *, api, release, key, receiver_keys, read_asset):
    """Cleanup receives only a verification result after both temporary views close."""
    restore = pair_reader(
        root, api=api, release=release, key=key, receiver_keys=receiver_keys, read_asset=read_asset
    )

    def replay(*, run_owner, source, tip, checkpoint, terminal):
        context = dict(run_owner=run_owner, source=source, checkpoint=checkpoint, terminal=terminal)
        binding_pin = digest(canonical(dict(context, tip=tip)))
        with restore(**context):
            pass
        return dict(verified=True, binding_sha256=binding_pin, read_asset=read_asset)

    return replay


def cleanup_from_archives(
    root,
    *,
    source_api,
    reader_api,
    writer_api,
    run_owner,
    source,
    journal_release,
    origin_release,
    primary_release,
    journal_public,
    receiver_keys,
    key,
    expected_tip,
    expected_jobs,
):
    """Retire the working release using a separately verified journal and two private archives."""
    from scripts import ci_campaign_terminal as terminal
    from scripts import ci_origin_backup as backup

    archives = (journal_release, origin_release, primary_release)
    ids = set()
    for item in archives:
        require_fields(item, ("repository_id", "release_id", "name", "target_commitish"))
        _need(assets._number(item["repository_id"]) == assets.REPOSITORY_ID)
        ids.add(assets._number(item["release_id"]))
    _need(len(ids) == len(archives))
    _need(reader_api is not writer_api)
    receiver_keys = deepcopy(receiver_keys)
    journal_release, origin_release, primary_release = [dict(item) for item in archives]

    def recover(**expectations):
        return journal.recover(
            reader_api,
            journal=journal_release,
            trusted_public=journal_public,
            key=key,
            **expectations,
        )

    def replay(**binding):
        checkpoint = binding["checkpoint"]
        _need(checkpoint["storage"]["release_id"] not in ids)
        retained = backup.reader(
            reader_api,
            release=origin_release,
            checkpoint=checkpoint,
            run_owner=binding["run_owner"],
            source=binding["source"],
        )
        verify = replayer(
            root,
            api=reader_api,
            release=primary_release,
            key=key,
            receiver_keys=receiver_keys,
            read_asset=retained,
        )
        return verify(**binding)

    return terminal.cleanup(
        writer_api,
        source_api=source_api,
        run_owner=run_owner,
        source=source,
        expected_jobs=expected_jobs,
        expected_tip=expected_tip,
        read_journal=recover,
        replay_retained=replay,
    )
