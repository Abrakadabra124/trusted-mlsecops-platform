"""Capture M10 on the original, still-live M05 producer. Never issue a proposal."""

import os
from copy import deepcopy

from mlsecops import acceptance
from mlsecops import final_evidence as final
from mlsecops.contracts import bounded_read, decode, require_fields, safe_child
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import m18_decision_retention as retention
from scripts import m18_promotion_replay as replay
from scripts import promotion_gate_native as promotion

REPORT = "evidence/M10.json"
PRIMARY = "evidence/M10-promotion-primary.json"
STORE = "m18-M10-originals"
PROPOSAL = producer.transfer.delivery.PROPOSAL
PINS = {
    PROPOSAL: "M10_RELEASE_REPORT_SHA256",
    "storage-demo.json": "M10_STORAGE_DEMO_SHA256",
    "trusted-keys.json": "M10_KEYS_SHA256",
    "storage-trust.json": "M10_TRUST_SHA256",
}


def _measure(root, state, freeze):
    # These are hashes of the original files, including their terminating LF.
    final.need(not any(name in os.environ for name in PINS.values()), "promotion-inherited")
    try:
        os.environ.update({name: freeze[path] for path, name in PINS.items()})
        result = acceptance.report("M10", "local-cpu", root, state=state)
    finally:
        for name in PINS.values():
            os.environ.pop(name, None)
    final.subset(
        result,
        dict(
            gate="M10",
            scope=promotion.SCOPE,
            status="pass",
            exit_code=0,
            release_ready=False,
            source_dirty=False,
            source_revision=os.environ["GITHUB_SHA"],
        ),
        "promotion-result",
    )
    final.subset(
        result["metrics"],
        dict(actual_release_authorization="inconclusive", actual_sequence=0, controlled_sequence=1),
        "promotion-authorization",
    )
    final.same(
        result["artifact_hashes"]["actual_proposal_report"], freeze[PROPOSAL], "promotion-proposal"
    )
    return result


def capture(root, *, owner):
    """Return the original M10 report digest only after verified private retention."""
    producer.hosted()
    state = root / ".runtime"
    require_fields(owner, ("freeze_pin", "freeze", "expected", "run_owner"))
    owner = deepcopy(owner)
    freeze = owner["freeze"]
    require_fields(freeze, PINS)
    final.same(owner["run_owner"], producer.run_owner(), "promotion-attempt")
    final.same(owner["expected"]["source_revision"], os.environ["GITHUB_SHA"], "promotion-revision")
    final.need(
        not any(safe_child(state, name).exists() for name in (REPORT, PRIMARY, STORE)),
        "promotion-repeat",
    )
    # M05 is a cross-check only. All four inputs come from the caller's pinned freeze.
    isolation = decode(bounded_read(safe_child(state, "evidence/M05.json")))
    final.subset(
        isolation,
        dict(
            gate="M05",
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=os.environ["GITHUB_SHA"],
        ),
        "promotion-isolation",
    )
    final.same(isolation["input_digests"]["proposal_packet"], freeze[PROPOSAL], "promotion-M05")
    bridge._fresh(root, state, owner)
    result = _measure(root, state, freeze)
    values, _ = bridge._fresh(root, state, owner)
    keys = decode(final.pinned(safe_child(state, "trusted-keys.json"), freeze["trusted-keys.json"]))
    pin = producer.put(state, REPORT, result)
    replay.verify(state, values, freeze, keys, pin)
    archive = retention.capture(state, "M10", pin, values, freeze, keys)
    final.need(archive == safe_child(state, STORE), "promotion-archive")
    return pin
