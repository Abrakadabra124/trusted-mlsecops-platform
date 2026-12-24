"""Prepare one private, externally pinned join. Never install an index or issue a verdict."""

import sys

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, safe_child
from mlsecops.storage import object_id
from scripts import m18_combined_retention as combined
from scripts import m18_index_inputs as index
from scripts import m18_join_inputs as inputs
from scripts import m18_owner_index as owner
from scripts import m18_owner_plan as plan


def assemble(root):
    state = safe_child(root, ".runtime")
    pins = dict(join_pin=owner._pin("M18_JOIN_SHA256"), plan_pin=owner._pin("M18_PLAN_SHA256"))
    owner._plan(root, state, pins["plan_pin"])
    options = inputs.read(state, **pins)
    result = combined.assemble_draft(root, **options)
    final.subset(result, dict(status="inconclusive", release_ready=False), "join-status")
    pin = object_id(result["index_sha256"])
    # Read the output with the same format checks as the downstream index reader.
    # Neither source archive can lend a missing frozen receipt to the other.
    store = safe_child(state, combined.DRAFTS)
    draft = index._draft(store, pin, pins["plan_pin"])
    for role in ("serving", "shared"):
        source = options[role + "_owner"]
        final.same(draft["freeze_sha256"], source["freeze_pin"], "join-freeze")
        final.same(
            draft["proposal_reference"], source["expected"]["proposal_reference"], "join-proposal"
        )
        index._header(options[role + "_archive"], draft)
    # A private object left by a concurrent or interrupted write carries no authority.
    final.pinned(safe_child(state, plan.OUTPUT), pins["plan_pin"])
    inputs.read(state, **pins)
    return pin


def cli(args, *, root=owner.criteria.ROOT):
    result = dict(
        scope="M18-draft-only",
        release_ready=False,
        production_authorized=False,
        status="inconclusive",
    )
    try:
        final.need(args == ["assemble"], "join-args")
        pin = assemble(root)
    except (FileNotFoundError, final.Missing):
        result.update(reason="missing-input")
        code = 2
    except (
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
        code = 1
    else:
        result.update(draft_sha256=pin, reports=len(final.CHILDREN))
        code = 0
    print(canonical(result).decode())
    return code


if __name__ == "__main__":
    raise SystemExit(cli(sys.argv[1:]))
