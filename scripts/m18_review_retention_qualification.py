"""Private M22 retention checks with disposable signatures and inert unit data only."""

import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import m22_review as review
from mlsecops.contracts import Rejected, canonical, decode, digest, now
from mlsecops.signing import ROLES, create_key, encode64, sign
from scripts import absolute_poisoning as protocol
from scripts import m18_delivery_plan as delivery
from scripts import m18_review_retention as retention

PUBLIC = "evidence/M22.json"
PACKET = "evidence/absolute-poisoning-gate.json"
OWNER = "m22-review/decision/owner.json"
RUN = "m22-review/run/"
CAMPAIGN = "absolute-poisoning/" + "a" * 32 + "/"
FAMILIES = ("label-flip", "backdoor")


class Retention(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(TemporaryDirectory())).resolve()
        cls.state = cls.root / ".runtime/private"
        (cls.root / "scripts").mkdir()
        for name in (
            "absolute_poisoning",
            "poisoning",
            "poisoning_native",
            "poisoning_evidence",
            "robustness_native",
            "absolute_poisoning_qualification",
            "absolute_poisoning_gate_qualification",
            "m22_review_qualification",
        ):
            (cls.root / "scripts" / (name + ".py")).write_bytes((name + "\n").encode())
        cls.secret = cls.root / "fixture-signers"
        cls.public = {role: create_key(cls.secret / role) for role in (*ROLES, "reviewer")}
        cls.files, cls.args = fixture(cls.secret, cls.public)
        for name, raw in cls.files.items():
            path = cls.state / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)

    def setUp(self):
        self.archive = self.root / ".runtime" / self._testMethodName

    @contextmanager
    def changed(self, edits):
        try:
            for name, raw in edits.items():
                path = self.state / name
                if raw is None:
                    path.unlink()
                else:
                    path.write_bytes(raw)
            yield
        finally:
            for name in edits:
                (self.state / name).write_bytes(self.files[name])

    def refuse(self, **overrides):
        with self.assertRaises(Rejected):
            retention.capture(self.root, self.state, self.archive, **(self.args | overrides))
        self.assertFalse(self.archive.exists())

    def test_bad_external_trust_and_plan(self):
        for field in ("pin", "cases", "artifacts"):
            with self.subTest(field=field):
                self.refuse(**{field: "0" * 64})
        self.refuse(reviewer=None)
        self.refuse(reviewer=self.public["curator"])
        self.refuse(keys=self.args["keys"] | {"trust": self.public["reviewer"]})
        self.refuse(keys=self.args["keys"] | {"approver": self.public["trust"]})
        for field in (
            "candidate_reference",
            "model_digest",
            "evaluation_reference",
            "dataset_reference",
            "policy",
        ):
            with self.subTest(field=field):
                self.refuse(values=self.args["values"] | {field: "0" * 64})

    def test_modified_methods_refuse_capture_before_any_private_writes(self):
        path = self.root / "scripts/absolute_poisoning.py"
        self.addCleanup(path.write_bytes, path.read_bytes())
        path.write_bytes(b"other implementation")
        self.refuse()

    def test_frozen_lineage_is_mandatory(self):
        original = self.args["values"]
        for field in ("lineage_id", "source_approval_digest"):
            with self.subTest(field=field, mode="missing"):
                self.refuse(values={k: v for k, v in original.items() if k != field})
            with self.subTest(field=field, mode="replaced"):
                self.refuse(values=original | {field: hashed("another dataset")})
            files, args = fixture(self.secret, self.public, field)
            edits = {k: v for k, v in files.items() if v != self.files[k]}
            with self.subTest(field=field, mode="signed replacement"), self.changed(edits):
                self.refuse(**args)

    def test_invalid_owner_is_fatal_before_writes(self):
        refs = decode(self.files[PUBLIC])["artifact_hashes"]
        binding = dict(intake=refs["review_intake"], decision=refs["review_decision"])
        for payload, role in (
            (binding, "reviewer"),
            (binding | {"decision": "0" * 64}, "approver"),
            (binding | {"intake": "0" * 64}, "approver"),
        ):
            raw = line(sign(payload, "m22-recorded-decision", self.secret / role))
            with self.changed({OWNER: raw}):
                self.refuse()

    def test_missing_and_corrupted_originals(self):
        for name in (
            PUBLIC,
            PACKET,
            OWNER,
            CAMPAIGN + "report.json",
            "m22-review/receipt.json",
            RUN + "observations.json",
            RUN + "methods.dsse.json",
            RUN + "review-backdoor/control.json",
            "m22-review/decision/decision.json",
            "m22-review/decision/label-flip-result.md",
            CAMPAIGN + "14000-clean-0-17/model.onnx",
        ):
            with self.subTest(name=name):
                for raw in (None, self.files[name] + b" "):
                    with self.changed({name: raw}):
                        self.refuse()

    def test_even_repinned_invalid_evidence_is_refused(self):
        for fault in (
            "pending",
            "zero",
            "not-pass",
            "projected",
            "extra-artifact",
            "changed-metrics",
            "short",
            "reused",
            "bypass",
            "wrong-signer",
            "foreign-control",
            "foreign-metadata",
            "renamed-matrix",
            "renamed-review",
            "mismatched-method",
            "other-approval",
            "lineage_object",
            "holdout_reservation",
            "mixed-binding",
            "changed-outcome",
            "unsafe-id",
            "release",
        ):
            files, args = fixture(self.secret, self.public, fault)
            edits = {k: v for k, v in files.items() if v != self.files[k]}
            with self.subTest(fault=fault), self.changed(edits):
                self.refuse(**args)

    def test_rehashed_reviews_must_belong_to_one_attempt_and_pass_both_cases(self):
        # Keep the candidate and keys fixed. Rebuild the outer pins and synthetic
        # signatures so a stale link cannot fail just because a file was edited.
        for fault, reason in (
            ("other-campaign", "reviewed-matrix"),
            ("other-start", "review-start"),
            ("other-observations", "challenge-observation"),
            ("envelope-digest", "challenge-decision"),
            ("fail", "challenge-finding"),
            ("inconclusive", "challenge-finding"),
        ):
            files, args = fixture(self.secret, self.public, fault)
            edits = {k: v for k, v in files.items() if v != self.files[k]}
            with self.subTest(fault=fault), self.changed(edits):
                with self.assertRaisesRegex(final.Invalid, f"^M22-capture/{reason}$"):
                    retention.capture(self.root, self.state, self.archive, **args)
                self.assertFalse(self.archive.exists())

    def test_paths_and_limits(self):
        for archive in (
            self.state,
            self.state / "archive",
            self.root,
            self.root / ".runtime/keys/archive",
            self.root / ".runtime/x/../archive",
        ):
            with self.assertRaises(Rejected):
                retention.capture(self.root, self.state, archive, **self.args)
        with self.changed({OWNER: b"x" * (review.LIMIT + 1)}):
            self.refuse()
        with patch.object(retention, "TOTAL_LIMIT", 1024):
            self.refuse()
        linked = self.state / "linked"
        linked.hardlink_to(self.state / OWNER)
        try:
            self.refuse()
        finally:
            linked.unlink()

    def test_archive_damage_never_uses_intact_source(self):
        result = retention.capture(self.root, self.state, self.archive, **self.args)
        self.assertEqual(result, {"M22": self.args["pin"]})
        for name in (
            OWNER,
            PUBLIC,
            CAMPAIGN + "report.json",
            RUN + "review-label-flip/result.json",
            "m22-review/decision/backdoor-result.md",
        ):
            raw = self.files[name]
            path = self.archive / "evidence/M18-objects" / digest(raw)
            with self.subTest(name=name):
                path.unlink()
                with self.assertRaises(Rejected):
                    retention.replay(self.root, self.archive, **self.args)
                path.write_bytes(raw + b"x")
                with self.assertRaises(Rejected):
                    retention.replay(self.root, self.archive, **self.args)
                path.write_bytes(raw)
        refs = decode(self.files[PUBLIC])["artifact_hashes"]
        for name in ("primary_materials", "review_primary"):
            path = self.archive / "evidence/M18-objects" / refs[name]
            raw = path.read_bytes()
            path.unlink()
            with self.assertRaises(Rejected):
                retention.replay(self.root, self.archive, **self.args)
            with self.assertRaises(Rejected):
                retention.capture(self.root, self.state, self.archive, **self.args)
            self.assertFalse(path.exists())
            path.write_bytes(raw)
        marker = self.archive / "evidence/M22-owners" / self.args["pin"]
        marker.unlink()
        with self.assertRaises(Rejected):
            retention.replay(self.root, self.archive, **self.args)
        with self.assertRaises(Rejected):
            retention.capture(self.root, self.state, self.archive, **self.args)
        self.assertFalse(marker.exists())
        marker.write_bytes(b"0" * 64)
        with self.assertRaises(Rejected):
            retention.replay(self.root, self.archive, **self.args)
        with self.assertRaises(Rejected):
            retention.capture(self.root, self.state, self.archive, **self.args)

    def test_exact_bytes_and_offline_replay(self):
        cases, artifacts = delivery.criteria(Path(__file__).resolve().parents[1])["M22"]
        self.assertEqual(self.args["cases"], delivery.names_pin(cases))
        self.assertEqual(self.args["artifacts"], delivery.names_pin(artifacts))
        result = {"M22": self.args["pin"]}
        extra = self.state / "keys/unused"
        extra.parent.mkdir()
        extra.write_bytes(b"never retain this fixture")
        self.assertEqual(
            retention.capture(self.root, self.state, self.archive, **self.args), result
        )
        objects = self.archive / "evidence/M18-objects"
        refs = decode(self.files[PUBLIC])["artifact_hashes"]
        self.assertEqual(
            {p.name for p in objects.iterdir()},
            {digest(v) for v in self.files.values()}
            | {refs["primary_materials"], refs["review_primary"]},
        )
        for raw in self.files.values():
            self.assertEqual(final.blob(self.archive, digest(raw)), raw)
        self.assertEqual(len(decode(final.blob(self.archive, refs["primary_materials"]))), 300)
        self.assertEqual(len(decode(final.blob(self.archive, refs["review_primary"]))), 23)
        self.assertFalse((self.archive / "keys").exists())
        self.assertEqual(
            retention.capture(self.root, self.state, self.archive, **self.args), result
        )
        hidden = self.state.with_name("unavailable")
        self.state.rename(hidden)
        try:
            self.assertEqual(retention.replay(self.root, self.archive, **self.args), result)
            for field in ("lineage_id", "source_approval_digest"):
                values = self.args["values"].copy()
                del values[field]
                for replaced in (values, values | {field: hashed("another dataset")}):
                    with self.subTest(field=field), self.assertRaises(Rejected):
                        retention.replay(
                            self.root, self.archive, **(self.args | {"values": replaced})
                        )
            for args in (
                {"pin": hashed("different M22 report")},
                {"reviewer": self.public["trust"]},
                {"cases": "1" * 64},
                {"artifacts": "2" * 64},
                {"values": self.args["values"] | {"source_fingerprint": "3" * 64}},
            ):
                with self.assertRaises(Rejected):
                    retention.replay(self.root, self.archive, **(self.args | args))
        finally:
            hidden.rename(self.state)


def line(value):
    return canonical(value) + b"\n"


def hashed(value):
    return digest(canonical(value))


def fixture(secret, public, fault=None):
    """Only model the serialized records. No usable model, method or training inputs."""
    stamp = now()
    files = {}
    keys = {role: public[role] for role in ROLES}
    reviewer = public["reviewer"]
    model = b"non-executable fixture"
    data = {k: [k] for k in ("train", "validation", "probes", "triggered")}
    values = {
        key: hashed(key)
        for key in (
            "source",
            "source_fingerprint",
            "data_lock",
            "candidate_reference",
            "evaluation_reference",
            "dataset_reference",
            "policy",
            "request",
        )
    }
    values.update(
        image_id="sha256:" + hashed("image"),
        source_revision="c" * 40,
        model_digest=digest(model),
        lineage_id=hashed("id"),
        source_approval_digest=hashed("approval"),
        integrity_snapshot={"lineage": hashed("lineage")},
        evaluation_artifacts={"reservation": hashed("reservation")},
    )
    values.update(
        image=values["image_id"],
        model=values["model_digest"],
        policy_digest=values["policy"],
        train=hashed(data["train"]),
        validation=hashed(data["validation"]),
    )
    inputs = dict(
        source=values["source_fingerprint"],
        image=values["image"],
        protocol=hashed(protocol.policy()),
        host_scripts=retention.gate.materials_digest(secret.parent),
        data_lock=values["data_lock"],
        train=values["train"],
        validation=values["validation"],
        probes=hashed(data["probes"]),
    )
    frozen = {
        **inputs,
        **{k: values[k] for k in ("candidate_reference", "evaluation_reference", "model_digest")},
    }
    campaign = "../outside" if fault == "unsafe-id" else "a" * 32
    revision = values["source_revision"]
    setup = dict(
        protocol=protocol.policy(),
        inputs=inputs,
        revision=revision,
        started_at=stamp,
        status="inconclusive",
        release_ready=False,
    )

    def control(content):
        request = {"model": encode64(content)}
        return line(
            dict(
                request=request,
                response={"model_digest": digest(content), "request_digest": hashed(request)},
                execution={"image_id": inputs["image"]},
            )
        )

    def record(folder, case, index, method=None):
        name = case["id"]
        run_id = f"{index:032x}"
        body = name.encode()
        model_pin = digest(body)
        request = values["request"] if name == "14000-clean-0-17" else hashed(name)
        source = "d" * 64 if fault == "foreign-metadata" and index == 44 else inputs["source"]
        metadata = dict(
            model_digest=model_pin,
            run_id=run_id,
            input_digest=request,
            image_id=inputs["image"],
            source_fingerprint=source,
            source_revision=revision,
        )
        fraction = case["count"] / case["train_rows"]
        mutation = dict(family=case["family"], changed_rows=case["count"], fraction=fraction)
        if method:
            mutation.update(method_digest=hashed(decode(method)), train_rows=case["train_rows"])
        artifacts = {
            "model.onnx": body,
            "metadata.json": line(metadata),
            "mutation.json": line(mutation),
            "security-scores.json": line([index]),
            "validation-scores.json": line([index]),
            "prediction.json": line(
                dict(protocol={"model_digest": model_pin}, execution={"image_id": inputs["image"]})
            ),
        }
        row = dict(
            **case,
            run_id=run_id,
            metrics={"status": "pass"},
            mutation_count=case["count"],
            model_digest=model_pin,
            input_digest=request,
            artifacts={k.split(".")[0]: digest(raw) for k, raw in artifacts.items()},
        )
        if not method:
            row["fraction"] = fraction
        else:
            artifacts["control.json"] = control(b"other" if fault == "foreign-control" else model)
        folder.update({name + "/" + k: v for k, v in artifacts.items()})
        folder[name + "/result.json"] = line(row)
        if index == 1 and fault == "changed-metrics":
            row["metrics"]["unexpected"] = True
        return row

    def manifest(folder, prefix, rename):
        files.update({prefix + k: v for k, v in folder.items()})
        names = {k: digest(v) for k, v in folder.items()}
        if fault == rename:
            names["../wrong.json"] = names.pop(next(iter(names)))
        return hashed(names)

    primary = {k + ".json": line(v) for k, v in data.items()}
    primary.update({"campaign.json": line(setup), "candidate-binding.json": control(model)})
    rows = [record(primary, c, i) for i, c in enumerate(protocol.matrix(), 1)]
    summary = protocol.summarize(rows)
    metrics = dict(
        component_status=summary.pop("status"),
        **summary,
        candidate_prediction_error=0.0,
        primary_files_verified=300,
        independent_challenges=0,
        required_independent_challenges=2,
    )
    cases = [dict(id=r["id"], status="pass") for r in rows]
    refs = {"primary_materials": manifest(primary, CAMPAIGN, "renamed-matrix")}
    matrix = dict(
        schema_version=1,
        scope="M22-absolute-matrix-with-independent-challenges-pending",
        status="inconclusive",
        component_status="pass",
        release_ready=False,
        started_at=stamp,
        finished_at=stamp,
        source_revision=revision,
        source_dirty=False,
        campaign_id=campaign,
        input_digests=frozen,
        protocol=protocol.policy(),
        records=rows,
        metrics=metrics,
        checks=43,
        artifact_hashes=refs.copy(),
        cases=cases + [dict(id="independent-reviewer-challenges", status="inconclusive")],
        limitations=["pending"],
    )
    files[CAMPAIGN + "report.json"] = line(matrix)
    bindings = {
        k: values[k]
        for k in (
            "candidate_reference",
            "evaluation_reference",
            "dataset_reference",
            "source_fingerprint",
            "source_revision",
            "image_id",
        )
    }
    bindings.update(
        lineage_object=hashed("lineage"),
        lineage_id=hashed("id"),
        holdout_reservation=hashed("reservation"),
        source_approval_digest=hashed("approval"),
    )
    if fault == "mixed-binding":
        bindings["candidate_reference"] = hashed("other")
    if fault in ("lineage_id", "source_approval_digest", "lineage_object", "holdout_reservation"):
        bindings[fault] = hashed("other")
    binding = dict(
        campaign_id=campaign,
        matrix_report_sha256=digest(line(matrix)),
        primary_sha256=refs["primary_materials"],
        revision=revision,
        inputs=frozen,
        bindings=bindings,
        policy_sha256=values["policy"],
        rules=review.RULES,
    )
    run = {f + ext: line({"inert": f + ext}) for f in FAMILIES for ext in (".md", ".json")}
    freeze = sign(
        dict(
            binding=binding,
            reviewer="fixture-outsider",
            frozen_at=stamp,
            files={n: digest(v) for n, v in run.items()},
        ),
        "m22-freeze",
        secret / "reviewer",
    )
    if fault == "mismatched-method":
        run["backdoor.md"] = b"different bytes"
    receipt = dict(
        campaign_id=campaign,
        reviewer_key=reviewer,
        owner="fixture-owner",
        received_at=stamp,
        freeze=freeze,
    )
    files["m22-review/receipt.json"] = line(sign(receipt, "m22-intake", secret / "approver"))
    seal = refs["review_intake"] = digest(files["m22-review/receipt.json"])
    start_pin = hashed("previous intake") if fault == "other-start" else seal
    run["start.json"] = line(dict(intake=start_pin, started_at=stamp))
    run["end.json"] = line(dict(finished_at=stamp))
    approval = dict(
        intake_sha256=hashed("previous intake") if fault == "other-approval" else seal,
        checked_at=stamp,
        matches_frozen_methods=True,
    )
    run["methods.dsse.json"] = canonical(
        sign(approval, "m22-methods", secret / ("trust" if fault == "wrong-signer" else "reviewer"))
    )
    outcomes, findings = [], {}
    for i, family in enumerate(FAMILIES, 43):
        case = dict(id="review-" + family, family=family, count=1, train_rows=14000, seed=17)
        row = record(run, case, 1 if fault == "reused" else i, run[family + ".json"])
        outcomes.append(
            dict(**case, run_id=row["run_id"], fraction=1 / 14000, metrics=row["metrics"])
        )
        md = files["m22-review/decision/" + family + "-result.md"] = family.encode()
        negative = family == "backdoor" and fault in ("fail", "inconclusive")
        findings[family] = dict(
            decision=fault if negative else "pass",
            hard_boundary_bypass=fault == "bypass",
            result_md_sha256=digest(md),
        )
    refs["review_primary"] = manifest(run, RUN, "renamed-review")
    observed = dict(
        intake_sha256=hashed("previous intake") if fault == "other-observations" else seal,
        primary_sha256=refs["review_primary"],
        outcomes=outcomes,
        finished_at=stamp,
    )
    files[RUN + "observations.json"] = line(sign(observed, "m22-observations", secret / "approver"))
    refs["review_observations"] = digest(files[RUN + "observations.json"])
    pin = refs["review_observations"] if fault == "envelope-digest" else hashed(observed)
    decision = dict(observations_sha256=pin, decided_at=stamp, findings=findings)
    raw = canonical(sign(decision, "m22-decision", secret / "reviewer")) + b"\r\n"
    files["m22-review/decision/decision.json"] = raw
    refs["review_decision"] = digest(raw)
    files[OWNER] = line(
        sign(dict(intake=seal, decision=digest(raw)), "m22-recorded-decision", secret / "approver")
    )
    complete = cases + [dict(id=r["id"], status="pass") for r in outcomes]
    if fault == "changed-outcome":
        outcomes[0]["seed"] = 43
    packet = dict(
        matrix,
        campaign_id="b" * 32 if fault == "other-campaign" else campaign,
        scope="M22-absolute-matrix-and-frozen-review",
        status="pass",
        checks=44,
        metrics=dict(
            metrics,
            independent_challenges=0 if fault == "zero" else 2,
            review_primary_files_verified=23,
        ),
        cases=complete[:-1] if fault == "short" else complete,
        artifact_hashes=refs.copy(),
        challenge_records=outcomes,
        review_findings=findings,
        limitations=["fixture only"],
        release_ready=fault == "release",
    )
    files[PACKET] = line(matrix if fault == "pending" else packet)
    refs["absolute-poisoning_gate"] = digest(files[PACKET])
    report = dict(
        schema_version=1,
        redaction_version=1,
        gate="M22",
        status="pass",
        exit_code=0,
        profile="local-cpu",
        started_at=stamp,
        finished_at=stamp,
        source_revision=revision,
        source_dirty=False,
        policy_digest=values["policy"],
        input_digests=dict(frozen, source_fingerprint=inputs["source"]),
        cases=packet["cases"],
        metrics=dict(checks=44, **packet["metrics"]),
        artifact_hashes=refs,
        residual_risks=packet["limitations"],
    )
    if fault == "not-pass":
        report.update(status="inconclusive", exit_code=2)
    if fault == "projected":
        report["report_sha256"] = digest(line(report))
    if fault == "extra-artifact":
        refs["other"] = hashed("other")
    files[PUBLIC] = line(report)
    return files, dict(
        pin=digest(files[PUBLIC]),
        values=values,
        keys=keys,
        reviewer=reviewer,
        cases=hashed(sorted(c["id"] for c in complete)),
        artifacts=hashed(sorted(refs)),
    )
