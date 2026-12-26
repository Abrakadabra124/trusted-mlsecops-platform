"""Pre-measurement M18 case, artifact and rejection criteria. Never a release plan.

'export' prints the exact source-bound criteria for private plan preparation.
'inventory' pins only their digest. 'verify' compares producer and retained
reports after the existing semantic verification and verified cleanup.
"""

import os
import sys
from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import (
    Rejected,
    bounded_read,
    canonical,
    decode,
    digest,
    require_fields,
    safe_child,
)
from mlsecops.inventory import source_fingerprint
from mlsecops.storage import object_id
from scripts import ci_campaign_producer as producer
from scripts import ci_recovery_campaign as recovery
from scripts import m18_delivery_plan, m18_foundation_plan, m18_isolation_plan, m18_serving_plan

ROOT = Path(__file__).resolve().parents[1]
PRODUCER = ("M01", "M02", "M03", "M04", "M07", "M20")
ARCHIVED = (*recovery.combined.campaign.GATES, *recovery.READERS)


def merge(groups):
    cases, artifacts, rejections = {}, {}, {}
    for group in groups:
        require_fields(group["artifacts"], group["cases"])
        final.need(cases.keys().isdisjoint(group["cases"]), "criteria-collision")
        cases.update(group["cases"])
        artifacts.update(group["artifacts"])
        if "rejections" in group:
            final.need(not rejections, "criteria-repeated-rejections")
            rejections.update(group["rejections"])
    require_fields(cases, final.CHILDREN)
    require_fields(artifacts, final.CHILDREN)
    require_fields(rejections, ("M02", "M03"))
    for pin in (*cases.values(), *artifacts.values()):
        object_id(pin)
    return dict(cases=cases, artifacts=artifacts, rejections=rejections)


def build(root):
    revision = os.environ["GITHUB_SHA"]
    fingerprint = source_fingerprint(root)
    final.clean(root, revision, fingerprint)
    frozen = merge(
        module.inventory(root)
        for module in (m18_foundation_plan, m18_isolation_plan, m18_delivery_plan, m18_serving_plan)
    )
    final.clean(root, revision, fingerprint)
    return dict(
        schema_version=1, source_revision=revision, source_fingerprint=fingerprint, **frozen
    )


class Mismatch(Rejected):
    """Only emit a gate and a reason from the closed lists below."""


def compare(gate, report, plan):
    final.need(gate in final.CHILDREN, "unknown-criteria-gate")
    try:
        return _compare(gate, report, plan)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        allowed = {
            "criteria-" + name
            for name in (
                "header",
                "source",
                "count",
                "cases",
                "artifact-shape",
                "artifacts",
                "negative-outcomes",
            )
        }
        labels = {
            "dirty-or-authorized": "criteria-header",
            "skipped-metrics": "criteria-count",
            "case-count": "criteria-count",
        }
        reason = str(exc) if isinstance(exc, final.Invalid) else ""
        if reason not in allowed:
            reason = labels.get(reason, "report")
        raise Mismatch(gate + " " + reason) from None


def _compare(gate, report, plan):
    final.subset(
        report,
        dict(
            schema_version=1,
            gate=gate,
            status="pass",
            exit_code=0,
            source_dirty=False,
            source_revision=plan["source_revision"],
        ),
        "criteria-header",
    )
    final.subset(
        report["input_digests"],
        {"source_fingerprint": plan["source_fingerprint"]},
        "criteria-source",
    )
    names = final.check_cases(gate, report["cases"])
    final.check_completion(gate, report, len(names))
    if gate == "M02":
        # The intake wrapper records dataset size only. The ID pin fixes the case count.
        rows = decode(bounded_read(ROOT / "policies/local-cpu.json"))["rows"]
        final.same(report["metrics"], dict(rows=rows), "criteria-count")
    final.same(digest(canonical(sorted(names))), plan["cases"][gate], "criteria-cases")
    refs = report["artifact_hashes"]
    final.need(isinstance(refs, dict) and refs, "criteria-artifact-shape")
    final.same(digest(canonical(sorted(refs))), plan["artifacts"][gate], "criteria-artifacts")
    for pin in refs.values():
        object_id(pin)
    if gate in plan["rejections"]:
        final.same(
            {row["id"]: row["actual"] for row in report["cases"] if row["expected"] == "reject"},
            plan["rejections"][gate],
            "criteria-negative-outcomes",
        )
    return len(names)


def _campaign_source(source, plan):
    expected = {key: plan[key] for key in ("source_revision", "source_fingerprint")}
    final.subset(source, expected, "campaign-source")


def bound_campaign(root, *, expected, source):
    """Recompute independently of job materials, including inside private wrappers."""
    plan = build(root)
    final.same(digest(canonical(plan)), object_id(expected), "pre-run-criteria")
    _campaign_source(source, plan)
    return plan


def verify_campaign_producer(state, originals, plan):
    """Check original reports before the journal opens. Preserve pins from M05."""
    for gate in (*PRODUCER, "M05", "M21"):
        name = f"evidence/{gate}.json"
        raw = final.pinned(safe_child(state, name), originals.get(name), 16 * final.LIMIT)
        compare(gate, decode(raw), plan)


def verify_campaign_receiver(archive, arguments, plan, *, role, counts):
    """Check retained report bytes before sealing and on independent restoration."""
    from scripts import m18_serving_retention, m18_shared_retention

    final.need(role in ("shared", "serving"), "campaign-role")
    _campaign_source(arguments["expected"], plan)
    runtime = m18_shared_retention.GATES if role == "shared" else m18_serving_retention.GATES
    gates = runtime if role == "shared" else recovery.combined.campaign.GATES
    pins = arguments["report_pins"]
    require_fields(pins, gates)
    checked = {gate: compare(gate, decode(final.blob(archive, pins[gate])), plan) for gate in gates}
    final.same(counts, {gate: checked[gate] for gate in runtime}, "campaign-counts")
    return checked


def locations():
    return {
        **dict.fromkeys(recovery.combined.campaign.GATES, "ci-serving-native/retained"),
        **{gate: reader.STORE for gate, reader in recovery.READERS.items()},
    }


def verify(state, plan, *, expected, owner):
    final.same(digest(canonical(plan)), object_id(expected), "criteria-changed")
    receipt = decode(bounded_read(safe_child(state, recovery.RECEIPT)))
    final.subset(
        receipt,
        dict(schema_version=1, status="inconclusive", release_ready=False),
        "criteria-receipt",
    )
    final.same(receipt["serving_owner"]["run_owner"], owner, "criteria-owner")
    pins = receipt["reports"]
    require_fields(pins, ARCHIVED)
    counts = {}
    for gate in PRODUCER:
        raw = bounded_read(safe_child(state, f"evidence/{gate}.json"))
        if gate in pins:
            final.same(digest(raw), pins[gate], "criteria-original")
        counts[gate] = compare(gate, decode(raw), plan)
    for gate, folder in locations().items():
        raw = final.blob(safe_child(state, folder), pins[gate], final.LIMIT)
        counts[gate] = compare(gate, decode(raw), plan)
    return counts


def main(args):
    if args == ["check-campaign"]:
        final.need(os.environ["GITHUB_JOB"] in ("producer", "shared", "serving"), "campaign-job")
        expected = object_id(os.environ["M18_CRITERIA_SHA256"])
        final.same(digest(canonical(build(ROOT))), expected, "pre-run-criteria")
        print("campaign_criteria=pass")
        return
    final.need(args in (["inventory"], ["verify"], ["export"]), "criteria-mode")
    criteria = build(ROOT)
    if args == ["export"]:
        print(canonical(criteria).decode())
        return
    pin = digest(canonical(criteria))
    counts = {}
    if args == ["verify"]:
        counts = verify(
            ROOT / ".runtime",
            criteria,
            expected=os.environ["M18_CRITERIA_SHA256"],
            owner=producer.run_owner(),
        )
    elif output := os.environ.get("GITHUB_OUTPUT"):
        with Path(output).open("a", encoding="utf-8") as stream:
            print("criteria_sha256=" + pin, file=stream)
    print(
        canonical(
            dict(
                scope="M18-criteria-only",
                criteria_sha256=pin,
                planned=len(criteria["cases"]),
                checked=counts,
                release_ready=False,
            )
        ).decode()
    )


def cli():
    try:
        main(sys.argv[1:])
    except Mismatch as error:
        sys.exit("M18 criteria mismatch " + str(error))
    except (Rejected, OSError, KeyError, ValueError, TypeError, AttributeError):
        sys.exit("M18 criteria verification failed")


if __name__ == "__main__":
    cli()
