"""Validate the private M18 join request. The assembler owns archive replay."""

import stat

from mlsecops import final_evidence as final
from mlsecops.contracts import decode, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import m18_combined_retention as combined

SINGLE = ("repeat", "promotion", "review")
GROUPS = {
    "adversarial": combined.adversarial.NAMES,
    "isolation": combined.isolation.GATES,
    "security": ("index", *combined.security.PIN_FIELDS),
    "intake": combined.intake.FIELDS,
    "inventory": combined.inventory.FIELDS,
    "canary": combined.canary.FIELDS,
    "recovery": combined.recovery.FIELDS,
}
ROLES = ("serving", "shared", *SINGLE, *GROUPS)
PINS = ("plan_pin", "serving_index_pin", "shared_index_pin", *(role + "_pin" for role in SINGLE))
FIELDS = ("schema_version", "serving_owner", "shared_owner", *PINS, *(r + "_pins" for r in GROUPS))


def _directory(parent, name):
    path = parent / name
    final.need(stat.S_ISDIR(path.lstat().st_mode) and not path.is_junction(), "join-directory")
    return safe_child(parent, name)


def pinned(state, join_pin):
    """Reopen the same fixed, single-link file on initial read and before publication."""
    object_id(join_pin)
    state = combined.serving.plain(state)
    final.need(stat.S_ISDIR(state.lstat().st_mode), "join-state")
    evidence = _directory(state, "evidence")
    path = evidence / "M18-join.json"
    info = path.lstat()
    final.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "join-file")
    return state, final.pinned(safe_child(evidence, path.name), join_pin)


def metadata(state, *, join_pin, plan_pin):
    """Validate the complete owner document without opening any role directory."""
    object_id(plan_pin)
    state, raw = pinned(state, join_pin)
    args = decode(raw, final.LIMIT)
    require_fields(args, FIELDS)
    final.same(args.pop("schema_version"), 1, "join-version")
    for key in PINS:
        object_id(args[key])
    final.same(args["plan_pin"], plan_pin, "join-plan")
    for role, fields in GROUPS.items():
        pins = args[role + "_pins"]
        require_fields(pins, fields)
        for pin in pins.values():
            object_id(pin)

    left, right = combined._owners(args["serving_owner"], args["shared_owner"])
    # A null freeze would let delivery.owner consult the process environment.
    require_fields(left["freeze"], combined.transfer.delivery.FILES)
    args["serving_owner"] = combined.serving.authority(**left)
    args["shared_owner"] = combined.shared.authority(**right)
    return state, args


def archives(state, roles):
    store = _directory(state, "m18-join-inputs")
    return {role + "_archive": _directory(store, role) for role in roles}


def read(state, *, join_pin, plan_pin):
    """Return every argument for combined.assemble_draft(root, **kwargs) except root."""
    state, args = metadata(state, join_pin=join_pin, plan_pin=plan_pin)
    return args | archives(state, ROLES)
