"""Read a previously assembled v3 attempt without flattening role archives or keeping a dump."""

from contextlib import contextmanager

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, safe_child
from scripts import ci_original_review as review
from scripts import ci_primary_draft as draft
from scripts import m18_join_inputs as join


def _pair(state, owner):
    run = owner["run_owner"]
    attempt = f"{run['run_id']}-{run['run_attempt']}"
    try:
        folder = join._directory(join._directory(state, draft.STORE), attempt)
        return {role + "_archive": join._directory(folder, role) for role in ("serving", "shared")}
    except FileNotFoundError:
        raise final.Missing("primary-pair-missing") from None


def _options(root, state, args, originals, private, join_pin):
    plan_pin = args["plan_pin"]
    serving = args["serving_owner"]
    draft._witness_binding(root, originals)
    options = draft._producer_options(
        root,
        serving,
        plan_pin,
        stopped=originals["offline_pin"],
        security_pin=originals["security_pin"],
        statistical_pin=originals["statistical_pin"],
        isolation_pin=originals["isolation_pin"],
        decision_pin=originals["decision_pin"],
        inventory_pin=originals["inventory_pin"],
    )
    options.update(_pair(state, serving))
    for role in ("serving", "shared"):
        for field in ("_owner", "_index_pin"):
            options[role + field] = args[role + field]
    for role, gate in (("canary", "M16"), ("recovery", "M17")):
        reader = draft.bundle.READERS[gate]
        options[role + "_archive"] = join._directory(private, reader.STORE)
        options[role + "_pins"] = originals["recovery_pins"][gate]
    # The owner's complete join, the signed producer and both replayed role indices
    # must agree. Only the independent M22 input comes from m18-join-inputs.
    options.update(review.inputs(root, join_pin=join_pin, plan_pin=plan_pin, options=options))
    return dict(plan_pin=plan_pin, **options)


def _snapshot(options):
    return canonical({k: str(v) if k.endswith("_archive") else v for k, v in options.items()})


@contextmanager
def opened(root, *, plan_pin, join_pin):
    """Scope decryption to scratch replay. The caller installs only after successful exit."""
    from scripts.m18_primary_witness import opened as witness

    state, args = join.metadata(root / ".runtime", plan_pin=plan_pin, join_pin=join_pin)
    owner = args["serving_owner"]
    with witness(root, plan_pin=plan_pin, owner=owner) as (key, record):
        originals = draft.ci_tip_witness.validate_originals(record)
        final.need(originals["schema_version"] == 3, "primary-version")
        final.same(originals["freeze_pin"], owner["freeze_pin"], "primary-freeze")
        draft._witness_binding(root, originals)
        pair = _pair(state, owner)
        values, _ = draft.combined._frozen_values(root, pair["serving_archive"], owner)
        with draft.bundle.restored(
            root,
            owner=owner,
            values=values,
            pins=originals["recovery_pins"],
            key=key,
            bundle_pin=originals["bundle_pin"],
        ) as private:
            options = _options(root, state, args, originals, private, join_pin)
            before = _snapshot(options)
            yield options
            # Refuse to install even a valid scratch tree when a producer receipt,
            # private copy or the owner request changed while it was being rebuilt.
            final.need(before == _snapshot(options), "primary-mutated")
            after = _options(root, state, args, originals, private, join_pin)
            final.need(before == _snapshot(after), "primary-replaced")
            final.pinned(
                safe_child(state, draft.bundle.FILE), originals["bundle_pin"], draft.bundle.LIMIT
            )
