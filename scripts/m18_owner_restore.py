"""Rebuild a private M18 input tree from the original archives without release authority."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from mlsecops import final_evidence as final
from mlsecops.contracts import atomic_write, canonical, digest, now, require_fields, safe_child
from mlsecops.storage import object_id
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_combined_retention as combined
from scripts import m18_index_inputs as index
from scripts import m18_join_inputs as inputs
from scripts import m18_owner_index as owner
from scripts import m18_owner_plan as plan
from scripts import m18_promotion_replay as promotion
from scripts import m18_restore_files as files
from scripts import m18_restore_freeze as freeze

GROUPS = dict(
    serving=combined.campaign.GATES,
    shared=combined.shared.GATES,
    isolation=combined.isolation.GATES,
    adversarial=tuple(combined.adversarial.NAMES),
    repeat=("M06",),
    promotion=("M10",),
    canary=("M16",),
    recovery=("M17",),
    inventory=("M19",),
    intake=("M21",),
    review=("M22",),
    security=("M23",),
)
RECEIPT = "evidence/M18-restored.json"
LIMIT = 64 * final.LIMIT
MAX_BYTES = len(GROUPS) * combined.serving.TOTAL


class Writer:
    """One bounded scratch tree. Only the verifier's explicit reads are retained."""

    def __init__(self, state):
        self.state = state
        self.manifest = {}
        self.size = 0

    def put(self, name, raw):
        pin = digest(raw)
        if name in self.manifest:
            final.same(pin, self.manifest[name], "restore-conflict")
            return
        self.size += len(raw)
        final.need(0 < len(raw) <= LIMIT and self.size <= MAX_BYTES, "restore-size")
        atomic_write(safe_child(self.state, name), raw)
        self.manifest[name] = pin

    def reader(self, archive):
        def read(ref):
            # Always read this role, even for content which is already in the scratch tree.
            raw = final.blob(archive, object_id(ref), LIMIT)
            self.put(transfer.CAS + ref, raw)
            return raw

        return read


def _stage_role(writer, archive, gates, draft, approved, values, keys, latest):
    """Read all originals through this role even if another archive already supplied the bytes."""
    reports = {}
    read = writer.reader(archive)
    for gate in gates:
        pin = draft["reports"][gate]
        raw = final.blob(archive, pin)
        writer.put("evidence/" + gate + ".json", raw)
        report = final.published_report(writer.state, gate, pin)
        refs = final.check_gate(gate, report, values, latest, approved["cases"][gate])
        final.same(digest(canonical(sorted(refs))), approved["artifacts"][gate], "artifacts")
        for ref in set(refs.values()):
            read(ref)
        if gate == "M10":
            promotion.verify_primary(report, read, values, draft["freeze"], keys, latest)
        else:
            final.primary(gate, report, read, values)
        if gate == "M22":
            final.challenges(report, read, keys["approver"], approved["reviewer_key"])
        reports[gate] = report
    return reports


def _stage_reports(writer, options, draft, approved, values, keys):
    require_fields(GROUPS, inputs.ROLES)
    final.same(
        sorted(g for gates in GROUPS.values() for g in gates), sorted(final.CHILDREN), "roles"
    )
    latest = final.timestamp(now())
    reports = {}
    for role, gates in GROUPS.items():
        archive = options[role + "_archive"]
        reports.update(_stage_role(writer, archive, gates, draft, approved, values, keys, latest))
    final.retained(draft, reports, writer.reader(options["serving_archive"]), values)
    final.links(reports, draft["freeze"], lambda ref: final.blob(writer.state, ref, LIMIT), keys)


def _stage(root, state, writer, pins, *, primary_options=None):
    approved = owner._plan(root, state, pins["plan_pin"])
    options = inputs.read(state, **pins) if primary_options is None else primary_options
    store = safe_child(state, combined.DRAFTS)
    draft_pin = owner._pin("M18_DRAFT_SHA256")
    draft = index._draft(store, draft_pin, pins["plan_pin"])
    result = combined.assemble_draft(root, **options, expected_draft_pin=draft_pin)
    final.same(
        result,
        dict(status="inconclusive", release_ready=False, index_sha256=draft_pin),
        "restore-replay",
    )
    writer.put(plan.OUTPUT, final.pinned(safe_child(state, plan.OUTPUT), pins["plan_pin"]))
    writer.put(
        combined.DRAFTS + "/" + transfer.CAS + draft_pin, final.blob(store, draft_pin, final.LIMIT)
    )
    values, keys = freeze.stage(root, writer.state, options=options, draft=draft, put=writer.put)
    final.same(values["proposal_reference"], draft["proposal_reference"], "restore-proposal")
    _stage_reports(writer, options, draft, approved, values, keys)
    if primary_options is None:
        inputs.read(state, **pins)
    final.pinned(safe_child(state, plan.OUTPUT), pins["plan_pin"])
    final.clean(root, draft["source_revision"], draft["source_fingerprint"])
    return draft_pin


def checked_state(root, mode, *, primary=False):
    final.need(mode in ("restore", "verify"), "restore-mode")
    pins = dict(plan_pin=owner._pin("M18_PLAN_SHA256"), join_pin=owner._pin("M18_JOIN_SHA256"))
    state = combined.serving.plain(safe_child(root, ".runtime"))
    with TemporaryDirectory(dir=state, prefix="m18-") as folder:
        writer = Writer(Path(folder))
        if primary:
            import scripts.m18_primary_archives as primary_archives

            # Enter before _plan inspects Git. Keep the temporary originals alive through
            # replay, then require the provider's final recheck before touching the target.
            with primary_archives.opened(root, **pins) as options:
                final.subset(
                    options,
                    dict(plan_pin=pins["plan_pin"], producer_join_pin=pins["join_pin"]),
                    "restore-primary-pins",
                )
                pin = _stage(root, state, writer, pins, primary_options=options)
            source = dict(schema_version=2, origin="primary")
        else:
            pin = _stage(root, state, writer, pins)
            source = dict(schema_version=1)
        target = combined.serving.location(root, state / "m18-restored" / pin)
        receipt = files._path(target, RECEIPT)
        raw = (
            canonical(
                dict(
                    **source,
                    **pins,
                    draft_pin=pin,
                    files_sha256=digest(canonical(writer.manifest)),
                    files=len(writer.manifest),
                    release_ready=False,
                    production_authorized=False,
                )
            )
            + b"\n"
        )
        if mode == "restore":
            try:
                receipt.lstat()
            except FileNotFoundError:
                files.install(writer.state, target, writer.manifest)
                plan._install(receipt, raw)
        # A committed tree is immutable. Never fill a gap behind the receipt.
        files._read(target, RECEIPT, digest(raw))
        for name, expected in writer.manifest.items():
            files._read(target, name, expected)
        files._read(target, RECEIPT, digest(raw))
    return target


def cli(args, *, root=owner.criteria.ROOT):
    result = dict(
        scope="M18-restore-only",
        status="inconclusive",
        release_ready=False,
        production_authorized=False,
    )
    try:
        final.need(len(args) == 1 or (len(args) == 2 and args[1] == "primary"), "restore-args")
        checked_state(root, args[0], primary=len(args) == 2)
    except (FileNotFoundError, final.Missing):
        result.update(reason="missing-input")
        code = 2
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
        code = 1
    else:
        result.update(reports=len(final.CHILDREN))
        code = 0
    print(canonical(result).decode())
    return code


if __name__ == "__main__":
    raise SystemExit(cli(sys.argv[1:]))
