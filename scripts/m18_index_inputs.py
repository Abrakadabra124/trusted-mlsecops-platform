"""Read private M18 index inputs. The caller verifies the plan, proposal and evidence."""

import re
from pathlib import Path

from mlsecops import contracts
from mlsecops import final_evidence as final
from mlsecops import performance_delivery as delivery
from mlsecops.contracts import canonical, decode, require_fields, safe_child
from mlsecops.security_events import hexadecimal
from mlsecops.storage import object_id
from scripts.m18_combined_retention import DRAFTS

HEADER = ("schema_version", *delivery.SOURCE, "freeze", "policy_reference")
PRIVATE = dict(scope="M18-private-index-draft", status="inconclusive", release_ready=False)
GOVERNANCE = (
    *final.CARDS,
    *final.REVIEWS,
    "coverage",
    "image_audit",
    "runtime_before",
    "runtime_after",
    "review",
)


def _references(table, names):
    require_fields(table, names)
    for pin in table.values():
        object_id(pin)
    return table


def _governance(state):
    path = safe_child(state, "evidence/M18-governance.json")
    try:
        path.lstat()
    except FileNotFoundError:
        raise final.Missing("index-governance-missing") from None
    return _references(decode(contracts.bounded_read(path, final.LIMIT)), GOVERNANCE)


def _header(state, draft):
    hexadecimal(draft["source_revision"], 40)
    object_id(draft["source_fingerprint"])
    image = draft["image_id"]
    final.need(
        isinstance(image, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", image), "index-image"
    )
    _references(draft["freeze"], delivery.FILES)
    object_id(draft["policy_reference"])
    header = {key: draft[key] for key in HEADER}
    # The producer writes this exact versioned JSON line. No legacy version default.
    frozen = final.blob(state, object_id(draft["freeze_sha256"]), final.LIMIT)
    final.need(frozen == canonical(header) + b"\n", "index-freeze")
    return header


def _draft(store, draft_pin, plan_pin):
    object_id(draft_pin)
    object_id(plan_pin)
    raw = final.blob(store, draft_pin, final.LIMIT)
    draft = decode(raw)
    require_fields(
        draft,
        (*HEADER, *PRIVATE, "plan", "proposal_reference", "freeze_sha256", "reports", "retained"),
    )
    final.need(raw == canonical(draft) + b"\n", "index-draft-format")
    final.subset(draft, dict(schema_version=1, plan=plan_pin, **PRIVATE), "index-draft-header")
    object_id(draft["proposal_reference"])
    reports = draft["reports"]
    final.need(isinstance(reports, dict) and reports.keys() <= set(final.CHILDREN), "index-gates")
    for pin in reports.values():
        object_id(pin)
    if len(reports) != len(final.CHILDREN):
        raise final.Missing("index-reports-incomplete")
    _references(draft["retained"], ("M13", "M15"))
    return draft


def read(state, *, draft_pin, plan_pin):
    """Project the externally pinned draft without relying on its private receipt."""
    state = Path(state)
    draft = _draft(safe_child(state, DRAFTS), draft_pin, plan_pin)
    index = dict(
        **_header(state, draft),
        plan=plan_pin,
        reports=draft["reports"],
        retained=draft["retained"],
        governance=_governance(state),
    )
    return index, draft["proposal_reference"]
