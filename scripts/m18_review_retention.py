"""Retain an already passed private M22. No execution, review issuance or release."""

import re

from mlsecops import absolute_poisoning_gate as gate
from mlsecops import final_evidence as final
from mlsecops import m22_review as review
from mlsecops import release_policy
from mlsecops.contracts import (
    atomic_write,
    bounded_read,
    canonical,
    decode,
    digest,
    now,
    require_fields,
    safe_child,
)
from mlsecops.signing import ROLES, decode64
from mlsecops.storage import object_id
from scripts import absolute_poisoning as protocol
from scripts import ci_serving_retention as storage
from scripts import m18_serving_retention as primary

TOTAL_LIMIT = 256 * final.LIMIT
RUN = "m22-review/run/"
DECISION = "m22-review/decision/"
METHODS = tuple(f + ext for f in review.FAMILIES for ext in (".json", ".md"))
RUN_FILES = (
    "start.json",
    "end.json",
    "methods.dsse.json",
    *METHODS,
    *(
        "review-" + f + "/" + name
        for f in review.FAMILIES
        for name in (*gate.CASE_FILES, "control.json")
    ),
)
ARTIFACTS = (final.PRIMARY["M22"], *final.REQUIRED_ARTIFACTS["M22"].split())


def _original(raw):
    value = decode(raw)
    final.need(raw == canonical(value) + b"\n", "original-json")
    return value


def _marker(archive, pin):
    # The report has no field for the owner's signature. This is only a locator.
    return safe_child(archive, "evidence/M22-owners/" + object_id(pin))


class _Materials:
    """Bound the entire read set, including duplicate paths to the same content."""

    def __init__(self, archive, state=None):
        self.archive = archive
        self.state = state
        self.objects = {}
        self.remaining = TOTAL_LIMIT

    def _remember(self, raw, pin):
        final.need(0 < len(raw) <= self.remaining, "review-size")
        final.need(b"PRIVATE KEY-----" not in raw, "key-material")
        self.remaining -= len(raw)
        actual = digest(raw)
        if pin is not None:
            final.same(actual, object_id(pin), "review-digest")
        self.objects[actual] = raw
        return raw

    def read(self, name, pin, limit=final.LIMIT):
        limit = min(limit, self.remaining)
        if self.state is None:
            raw = final.blob(self.archive, object_id(pin), limit)
        else:
            path = self.state / name
            final.need(path.lstat().st_nlink == 1, "linked-source")
            raw = bounded_read(path, limit)
        return self._remember(raw, pin)

    def owner(self, pin, refs, approver):
        ref = None
        if self.state is None:
            ref = object_id(bounded_read(_marker(self.archive, pin), 64).decode("ascii"))
        raw = self.read(DECISION + "owner.json", ref, review.LIMIT)
        accepted = release_policy.checked(_original(raw), "m22-recorded-decision", approver)
        final.same(
            accepted,
            dict(intake=refs["review_intake"], decision=refs["review_decision"]),
            "recorded-decision",
        )
        return digest(raw)

    def manifest(self, prefix, names, pin):
        # Both producers hash canonical path maps, without a newline. They do not
        # write these maps to disk. Paths always come from the producer contracts.
        expected = None
        if self.state is None:
            raw = self.read(None, pin)
            expected = decode(raw)
            require_fields(expected, names)
            final.need(raw == canonical(expected), "manifest-encoding")
        actual = {}
        for name in names:
            limit = review.LIMIT if prefix == RUN and "/" not in name else primary.LIMIT
            raw = self.read(prefix + name, None if expected is None else expected[name], limit)
            actual[name] = digest(raw)
        if self.state is not None:
            self._remember(canonical(actual), pin)
        else:
            final.same(actual, expected, "manifest-paths")
        return actual


def _receipt(materials, refs, reviewer, keys, values, packet):
    raw = materials.read("m22-review/receipt.json", refs["review_intake"], 2 * review.LIMIT)
    receipt = release_policy.checked(_original(raw), "m22-intake", keys["approver"])
    require_fields(receipt, ("campaign_id", "reviewer_key", "owner", "received_at", "freeze"))
    final.same(receipt["reviewer_key"], reviewer, "external-reviewer")
    campaign = receipt["campaign_id"]
    final.need(re.fullmatch("[a-f0-9]{32}", campaign), "campaign-id")
    freeze = release_policy.checked(receipt["freeze"], "m22-freeze", reviewer)
    binding = freeze["binding"]
    fixed = {
        k: values[k]
        for k in (
            "candidate_reference",
            "evaluation_reference",
            "dataset_reference",
            "image_id",
            "source_revision",
            "source_fingerprint",
        )
    }
    fixed.update(
        lineage_id=object_id(values["lineage_id"]),
        source_approval_digest=object_id(values["source_approval_digest"]),
        lineage_object=values["integrity_snapshot"]["lineage"],
        holdout_reservation=values["evaluation_artifacts"]["reservation"],
    )
    expected = dict(
        campaign_id=campaign,
        matrix_report_sha256=object_id(binding["matrix_report_sha256"]),
        primary_sha256=refs["primary_materials"],
        revision=values["source_revision"],
        inputs=packet["input_digests"],
        bindings=fixed,
        policy_sha256=values["policy"],
        rules=review.RULES,
    )
    review._check_freeze(
        receipt["freeze"], reviewer, keys, expected, receipt["owner"], receipt["received_at"]
    )
    return receipt, freeze


def _review(materials, refs, receipt, freeze, packet, approver, reviewer):
    observed = release_policy.checked(
        _original(materials.read(RUN + "observations.json", refs["review_observations"])),
        "m22-observations",
        approver,
    )
    require_fields(observed, ("intake_sha256", "primary_sha256", "outcomes", "finished_at"))
    decision = release_policy.checked(
        decode(materials.read(DECISION + "decision.json", refs["review_decision"], review.LIMIT)),
        "m22-decision",
        reviewer,
    )
    require_fields(decision, ("observations_sha256", "decided_at", "findings"))
    final.same(decision["findings"], packet["review_findings"], "review-findings")
    final.same(observed["outcomes"], packet["challenge_records"], "review-outcomes")
    require_fields(decision["findings"], review.FAMILIES)
    for family in review.FAMILIES:
        finding = decision["findings"][family]
        require_fields(finding, ("decision", "hard_boundary_bypass", "result_md_sha256"))
        materials.read(DECISION + family + "-result.md", finding["result_md_sha256"], review.LIMIT)
    run = materials.manifest(RUN, RUN_FILES, refs["review_primary"])
    final.subset(run, freeze["files"], "review-methods")
    obj = materials.objects
    start = _original(obj[run["start.json"]])
    require_fields(start, ("intake", "started_at"))
    final.same(start["intake"], refs["review_intake"], "review-start")
    final.same(
        _original(obj[run["end.json"]]), dict(finished_at=observed["finished_at"]), "review-end"
    )
    review._reviewed_methods(
        obj[run["methods.dsse.json"]], refs["review_intake"], receipt, start["started_at"]
    )
    final.need(
        final.timestamp(start["started_at"]) <= final.timestamp(observed["finished_at"])
        and final.timestamp(decision["decided_at"]) <= final.timestamp(packet["finished_at"]),
        "review-time",
    )
    return run


def _matrix(materials, packet, freeze, refs, values):
    binding = freeze["binding"]
    folder = "absolute-poisoning/" + binding["campaign_id"] + "/"
    matrix = _original(materials.read(folder + "report.json", binding["matrix_report_sha256"]))
    records = matrix["records"]
    summary = protocol.summarize(records)
    final.need(len(records) == 42 and summary["status"] == "pass", "matrix-incomplete")
    del summary["status"]
    final.need(
        final.timestamp(matrix["started_at"])
        <= final.timestamp(matrix["finished_at"])
        <= final.timestamp(freeze["frozen_at"]),
        "matrix-time",
    )
    names = (
        *gate.BASE_FILES,
        *(r["id"] + "/" + name for r in protocol.matrix() for name in gate.CASE_FILES),
    )
    manifest = materials.manifest(folder, names, refs["primary_materials"])
    obj = materials.objects
    inputs = {
        k: binding["inputs"][k]
        for k in (
            "source",
            "host_scripts",
            "protocol",
            "data_lock",
            "image",
            "train",
            "validation",
            "probes",
        )
    }
    final.same(inputs["protocol"], digest(canonical(protocol.policy())), "protocol")
    setup = dict(
        protocol=protocol.policy(),
        inputs=inputs,
        revision=values["source_revision"],
        started_at=matrix["started_at"],
        status="inconclusive",
        release_ready=False,
    )
    final.same(_original(obj[manifest["campaign.json"]]), setup, "campaign")
    for name in ("train", "validation", "probes"):
        raw = obj[manifest[name + ".json"]]
        final.need(raw.endswith(b"\n") and digest(raw[:-1]) == inputs[name], "split-digest")
    final.same(
        binding["inputs"],
        dict(
            inputs,
            **{
                k: values[k]
                for k in ("candidate_reference", "evaluation_reference", "model_digest")
            },
        ),
        "matrix-inputs",
    )
    common = (
        "schema_version",
        "component_status",
        "source_revision",
        "source_dirty",
        "campaign_id",
        "input_digests",
        "protocol",
        "started_at",
        "records",
        "release_ready",
    )
    require_fields(
        matrix,
        (
            *common,
            "scope",
            "status",
            "finished_at",
            "checks",
            "cases",
            "metrics",
            "artifact_hashes",
            "limitations",
        ),
    )
    require_fields(packet, (*matrix, "challenge_records", "review_findings"))
    final.subset(matrix, {k: packet[k] for k in common}, "reviewed-matrix")
    final.same(packet["limitations"][1:], matrix["limitations"][1:], "matrix-limitations")
    cases = [dict(id=r["id"], status="pass") for r in records]
    final.subset(
        matrix,
        dict(
            schema_version=1,
            scope="M22-absolute-matrix-with-independent-challenges-pending",
            source_dirty=False,
            release_ready=False,
            source_revision=values["source_revision"],
            campaign_id=binding["campaign_id"],
            protocol=protocol.policy(),
            component_status="pass",
            status="inconclusive",
            artifact_hashes={"primary_materials": refs["primary_materials"]},
            checks=43,
            cases=cases + [dict(id="independent-reviewer-challenges", status="inconclusive")],
        ),
        "original-matrix",
    )
    final.subset(
        matrix["metrics"],
        dict(
            **summary,
            component_status="pass",
            primary_files_verified=len(names),
            independent_challenges=0,
            required_independent_challenges=2,
        ),
        "matrix-counts",
    )
    final.same(
        packet["metrics"],
        dict(
            matrix["metrics"],
            independent_challenges=2,
            review_primary_files_verified=len(RUN_FILES),
        ),
        "review-counts",
    )
    final.same(
        packet["cases"],
        cases + [dict(id="review-" + f, status="pass") for f in review.FAMILIES],
        "complete-review",
    )
    return manifest


def _control(raw, values):
    proof = _original(raw)
    final.same(
        digest(decode64(proof["request"]["model"])), values["model_digest"], "control-candidate"
    )
    final.same(proof["response"]["model_digest"], values["model_digest"], "control-response")
    final.same(
        proof["response"]["request_digest"], digest(canonical(proof["request"])), "control-request"
    )
    final.same(proof["execution"]["image_id"], values["image_id"], "control-image")


def _result(obj, manifest, row, values, seed, *, challenge):
    prefix = row["id"] + "/"
    files = {name: manifest[prefix + name] for name in gate.CASE_FILES}
    result = _original(obj[files["result.json"]])
    hashes = {name.split(".")[0]: pin for name, pin in files.items() if name != "result.json"}
    final.subset(
        result,
        dict(artifacts=hashes, model_digest=hashes["model"], mutation_count=row["count"]),
        "case-artifacts",
    )
    final.subset(
        _original(obj[hashes["metadata"]]),
        dict(
            run_id=row["run_id"],
            model_digest=hashes["model"],
            input_digest=result["input_digest"],
            source_revision=values["source_revision"],
            source_fingerprint=values["source_fingerprint"],
            image_id=values["image_id"],
        ),
        "case-metadata",
    )
    prediction = _original(obj[hashes["prediction"]])
    final.same(prediction["protocol"]["model_digest"], hashes["model"], "prediction-model")
    final.same(prediction["execution"]["image_id"], values["image_id"], "prediction-image")
    mutation = _original(obj[hashes["mutation"]])
    final.subset(mutation, dict(family=row["family"], changed_rows=row["count"]), "case-mutation")
    if challenge:
        final.need(
            re.fullmatch("[0-9a-f]{32}", row["run_id"])
            and type(row["count"]) is int
            and row["count"] in protocol.policy()["budgets"],
            "challenge-identity",
        )
        final.same(row["train_rows"], review.RULES["train_rows"], "challenge-training-size")
        final.subset(result, {k: v for k, v in row.items() if k != "fraction"}, "challenge-result")
        method = decode(obj[manifest[row["family"] + ".json"]])
        final.subset(
            mutation,
            dict(
                method_digest=digest(canonical(method)),
                fraction=row["fraction"],
                train_rows=row["train_rows"],
            ),
            "executed-method",
        )
        _control(obj[manifest[prefix + "control.json"]], values)
    elif row["train_rows"] == review.RULES["train_rows"] and row["seed"] == seed:
        # Only these metrics can be rebound to the candidate during reconciliation.
        final.need(result["metrics"]["status"] in ("pass", "fail", "inconclusive"), "matrix-status")
        final.same(
            {k: v for k, v in result.items() if k != "metrics"},
            {k: v for k, v in row.items() if k != "metrics"},
            "matrix-record",
        )
    else:
        final.same(result, row, "matrix-record")
    final.same(row["fraction"], row["count"] / row["train_rows"], "case-fraction")


def _link_records(obj, packet, manifest, run, values):
    _control(obj[manifest["candidate-binding.json"]], values)
    challenges = packet["challenge_records"]
    seed = challenges[0]["seed"]
    final.need(type(seed) is int and seed in protocol.policy()["seeds"], "review-seed")
    for row in packet["records"]:
        _result(obj, manifest, row, values, seed, challenge=False)
        if row["id"] == f"14000-clean-0-{seed}":
            final.same(row["input_digest"], values["request"], "candidate-request")
    for family, row in zip(review.FAMILIES, challenges, strict=True):
        final.subset(row, dict(family=family, id="review-" + family, seed=seed), "review-family")
        _result(obj, run, row, values, seed, challenge=True)


def _verify(root, materials, pin, values, keys, reviewer, cases, artifacts):
    public = [decode64(keys[r]) for r in ROLES] + [decode64(reviewer)]
    final.need(
        all(len(k) == 32 for k in public) and len(set(public)) == len(public), "independent-keys"
    )
    final.subset(
        values,
        dict(
            model=values["model_digest"], image=values["image_id"], policy_digest=values["policy"]
        ),
        "frozen-aliases",
    )
    raw = materials.read("evidence/M22.json", object_id(pin))
    final.evidence_text(raw)
    report = _original(raw)
    require_fields(
        report,
        (
            "schema_version",
            "gate",
            "status",
            "profile",
            "started_at",
            "finished_at",
            "policy_digest",
            "source_revision",
            "source_dirty",
            "input_digests",
            "cases",
            "metrics",
            "artifact_hashes",
            "exit_code",
            "redaction_version",
            "residual_risks",
        ),
    )
    refs = final.check_gate("M22", report, values, final.timestamp(now()), cases)
    final.same(
        report["input_digests"]["host_scripts"],
        gate.materials_digest(root),
        "review-methods-source",
    )
    require_fields(refs, ARTIFACTS)
    final.same(digest(canonical(sorted(refs))), object_id(artifacts), "artifact-inventory")
    final.subset(
        report["metrics"],
        dict(
            checks=44,
            independent_challenges=2,
            required_independent_challenges=2,
            primary_files_verified=300,
            review_primary_files_verified=23,
        ),
        "42-plus-2",
    )
    packet = _original(
        materials.read("evidence/absolute-poisoning-gate.json", refs[final.PRIMARY["M22"]])
    )
    final.subset(
        packet,
        dict(
            status="pass",
            release_ready=False,
            checks=44,
            component_status="pass",
            scope="M22-absolute-matrix-and-frozen-review",
            artifact_hashes={k: refs[k] for k in refs if k != final.PRIMARY["M22"]},
        ),
        "reviewed-packet",
    )
    final.same(
        report["metrics"], dict(checks=packet["checks"], **packet["metrics"]), "reported-metrics"
    )
    final.same(report["residual_risks"], packet["limitations"], "reported-limitations")
    final.same(
        report["input_digests"],
        dict(source_fingerprint=values["source_fingerprint"], **packet["input_digests"]),
        "reported-inputs",
    )
    final.need(
        final.timestamp(packet["finished_at"]) <= final.timestamp(report["finished_at"]),
        "packet-time",
    )
    approver = keys["approver"]
    owner = materials.owner(pin, refs, approver)
    receipt, freeze = _receipt(materials, refs, reviewer, keys, values, packet)
    run = _review(materials, refs, receipt, freeze, packet, approver, reviewer)
    manifest = _matrix(materials, packet, freeze, refs, values)
    obj = materials.objects
    final.primary("M22", report, obj.__getitem__, values)
    final.challenges(report, obj.__getitem__, approver, reviewer)
    _link_records(obj, packet, manifest, run, values)
    return owner


def _publish(materials, pin, owner):
    # Inspect all collisions before adding any bytes. A committed archive must
    # already be complete. Never repair it from a live checkout.
    archive = materials.archive
    marker = _marker(archive, pin)
    committed = marker.exists()
    if committed:
        final.need(bounded_read(marker, 64) == owner.encode("ascii"), "owner-locator")
    else:
        final.need(
            not safe_child(archive, "evidence/M18-objects/" + pin).exists(), "missing-owner-locator"
        )
    pending = []
    for ref, raw in materials.objects.items():
        path = safe_child(archive, "evidence/M18-objects/" + ref)
        if committed or path.exists():
            final.need(final.blob(archive, ref) == raw, "existing-object")
        else:
            pending.append(raw)
    if not committed:
        for raw in pending:
            primary.put(archive, raw)
        atomic_write(marker, owner.encode("ascii"))


def capture(root, state, archive, *, pin, values, keys, reviewer, cases, artifacts):
    """Copy only the verified private M22 closure under the caller's original pin."""
    runtime = storage.plain(root) / ".runtime"
    state = storage.plain(state)
    if state != runtime:
        state = storage.location(root, state)
    archive = storage.location(root, archive)
    final.need(
        not state.is_relative_to(archive)
        and (state == runtime or not archive.is_relative_to(state)),
        "review-overlap",
    )
    final.need(
        archive.relative_to(runtime).parts[0].lower()
        not in {"keys", "evidence", "m22-review", "absolute-poisoning"},
        "private-destination",
    )
    materials = _Materials(archive, state)
    owner = final.checked_at(
        "M22-capture", _verify, root, materials, pin, values, keys, reviewer, cases, artifacts
    )
    final.checked_at("M22-store", _publish, materials, pin, owner)
    return replay(
        root,
        archive,
        pin=pin,
        values=values,
        keys=keys,
        reviewer=reviewer,
        cases=cases,
        artifacts=artifacts,
    )


def replay(root, archive, *, pin, values, keys, reviewer, cases, artifacts):
    """Verify the same graph solely from retained bytes and external trust inputs."""
    materials = _Materials(storage.location(root, archive))
    final.checked_at(
        "M22-replay", _verify, root, materials, pin, values, keys, reviewer, cases, artifacts
    )
    return {"M22": pin}
