"""Construct a private M18 index. The owner supplies both authorizations out of band."""

import os
import sys

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, decode, digest, now, read_json, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import m18_criteria as criteria
from scripts import m18_index_inputs as inputs
from scripts import m18_owner_plan as owner


def _pin(name):
    value = os.environ.get(name)
    if not value:
        raise final.Missing("owner-input")
    return object_id(value)


def _plan(root, state, pin):
    # Compare against the inventory generated from the clean, approved source.
    # Never reconstruct cases or scope from the child's observed results.
    plan = decode(final.pinned(safe_child(state, owner.OUTPUT), pin))
    expected = criteria.build(root)
    fields = ("reviewer_key", "modules", "image_packages")
    require_fields(plan, (*expected, *fields))
    final.subset(plan, expected, "owner-criteria")
    owner._scope(
        root, dict(criteria_sha256=digest(canonical(expected)), **{k: plan[k] for k in fields})
    )
    return plan


def compose(root, *, state=None):
    draft_pin = _pin("M18_DRAFT_SHA256")
    plan_pin = _pin("M18_PLAN_SHA256")
    if state is None:
        state = safe_child(root, ".runtime")
    plan = _plan(root, state, plan_pin)
    index, proposal = inputs.read(state, draft_pin=draft_pin, plan_pin=plan_pin)
    raw = canonical(index) + b"\n"
    final.need(len(raw) <= final.LIMIT, "index-size")
    # The private draft is never passed to the acceptance dispatcher as authority.
    # Reuse its exact evidence checks without constructing a passing gate result.
    checked = dict(
        started_at=now(),
        source_revision=plan["source_revision"],
        policy_digest=digest(canonical(read_json(root / "policies/local-cpu.json"))),
        input_digests=dict(source_fingerprint=plan["source_fingerprint"]),
        artifact_hashes={},
        residual_risks=[],
        metrics={},
    )
    final._verify_materials(root, state, checked, index, digest(raw), plan, plan_pin)
    final.same(checked["input_digests"]["proposal_reference"], proposal, "draft-proposal")
    final.same(checked["metrics"]["verified_gates"], len(final.CHILDREN), "index-incomplete")
    final.pinned(safe_child(state, owner.OUTPUT), plan_pin)
    again, identity = inputs.read(state, draft_pin=draft_pin, plan_pin=plan_pin)
    final.same(identity, proposal, "draft-changed")
    final.need(canonical(again) + b"\n" == raw, "index-changed")
    return raw


def check(root, mode, *, restored=False, primary=False):
    final.need(mode in ("preview", "install", "verify"), "index-mode")
    final.need(
        type(restored) is bool and type(primary) is bool and not (restored and primary),
        "index-source",
    )
    approved = None if mode == "preview" else _pin("M18_INDEX_SHA256")
    state = None
    if restored or primary:
        from scripts.m18_owner_restore import checked_state

        state = checked_state(root, "verify", primary=primary)
        # A missing tree must never select compose's default .runtime.
        final.need(state, "index-restored-state")
    raw = compose(root, state=state)
    pin = digest(raw)
    if approved is not None:
        final.same(approved, pin, "index-authorization")
        path = safe_child(state or safe_child(root, ".runtime"), final.INDEX)
        if mode == "install":
            owner._install(path, raw)
        final.need(
            final.pinned(path, approved) == raw and path.lstat().st_nlink == 1, "index-readback"
        )
    return pin


def cli(args, *, root=criteria.ROOT):
    result = dict(scope="M18-index-only", release_ready=False, production_authorized=False)
    try:
        final.need(
            len(args) == 1 or (len(args) == 2 and args[1] in ("restored", "primary")), "index-args"
        )
        source = args[1] if len(args) == 2 else None
        pin = check(root, args[0], restored=source == "restored", primary=source == "primary")
    except (FileNotFoundError, final.Missing):
        result.update(status="inconclusive", reason="missing-input")
    except (
        ImportError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
        OverflowError,
        SyntaxError,
    ):
        result.update(status="fail", reason="invalid-evidence")
    else:
        result.update(status="pass", mode=args[0], index_sha256=pin)
    print(canonical(result).decode())
    return {"pass": 0, "fail": 1, "inconclusive": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(cli(sys.argv[1:]))
