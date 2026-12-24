"""Synthetic private M08/M09 objects and a mocked serving freeze. No measurements."""

import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, decode, digest, now
from scripts import ci_campaign_producer as producer
from scripts import ci_statistical_criteria as check
from scripts import m18_adversarial_retention as adversarial
from scripts import m18_combined_retention as combined
from scripts import m18_criteria as criteria
from scripts.m18_delivery_plan import names_pin

GATES = ("M08", "M09")
CASES = {"M08": ["control", "mutation"], "M09": ["format", "parity", "evasion"]}
MATERIALS = {"M08": {"report.json"}, "M09": {"probe.json"}}


def original(archive, gate, values, contracts):
    """Build a small, self-contained object graph without running the collector."""

    def put(document):
        return final.retain(archive, canonical(document) + b"\n")

    cases = [dict(id=name, status="pass") for name in CASES[gate]]
    campaign = dict(campaign_id=gate)
    if gate == "M09":
        campaign["artifact_hashes"] = {"probe.json": put({"synthetic": gate})}
    campaign_pin = put(campaign)
    manifest = campaign.get("artifact_hashes", {"report.json": campaign_pin})
    refs = {
        final.PRIMARY[gate]: put(dict(campaign_id=gate, status="pass", cases=cases)),
        "campaign": campaign_pin,
        "contracts": put(contracts),
        "primary_materials": put(manifest),
        "candidate_binding": put({"binding": gate}),
    }
    inputs = {k: values[k] for k in ("source_fingerprint", *final.BINDINGS[gate].split())}
    inputs.update({k: digest(k.encode()) for k in final.OTHER_INPUTS[gate].split()})
    report = dict(
        schema_version=1,
        gate=gate,
        profile="local-cpu",
        source_dirty=False,
        source_revision=values["source_revision"],
        policy_digest=values["policy"],
        redaction_version=1,
        status="pass",
        exit_code=0,
        started_at=now(),
        finished_at=now(),
        residual_risks=["Synthetic fixture only"],
        input_digests=inputs,
        cases=cases,
        metrics={"checks": len(cases)},
        artifact_hashes=refs,
    )
    return put(report)


class StatisticalCriteriaTests(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "socket.socket", "psycopg.connect"):
            self.enterContext(patch(target, side_effect=AssertionError(target)))
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.retained = self.state / "ci-serving-native/retained"
        self.retained.mkdir(parents=True)
        self.archive = self.state / "m18-adversarial-originals"
        run = dict(repository="test/project", producer_job="serving", run_id=45, run_attempt=1)
        self.enterContext(patch.object(producer, "run_owner", return_value=run.copy()))
        source = dict(source_revision="a" * 40, source_fingerprint=digest(b"source"))
        fields = {"policy", *combined.transfer.IDENTITY}
        for gate in GATES:
            fields.update(final.BINDINGS[gate].split())
        self.values = {k: digest(k.encode()) for k in fields}
        self.values.update(source, source=source["source_fingerprint"])
        self.values["model_sha256"] = self.values["model_digest"]
        self.values["image_id"] = "sha256:" + self.values["image"]
        self.owner = dict(
            freeze_pin=digest(b"freeze"),
            freeze={name: digest(name.encode()) for name in combined.transfer.delivery.FILES},
            expected={k: self.values[k] for k in combined.transfer.IDENTITY},
            run_owner=run,
        )
        self.read_files = combined.transfer.checked_files
        self.files = self.enterContext(
            patch.object(combined.transfer, "checked_files", return_value=({}, {}, {}))
        )
        self.enterContext(
            patch.object(combined.transfer.delivery, "frozen", return_value=(self.values, {}, {}))
        )
        self.frozen = self.enterContext(
            patch.object(combined, "_frozen_values", wraps=combined._frozen_values)
        )
        contracts = {"fixture.py": final.retain(self.archive, b"synthetic contract")}
        self.enterContext(patch.object(adversarial, "contract_manifest", return_value=contracts))
        self.enterContext(
            patch.object(adversarial, "case_inventory", side_effect=lambda root, g: CASES[g])
        )
        self.enterContext(
            patch.object(adversarial, "material_names", side_effect=MATERIALS.__getitem__)
        )
        artifacts = ("campaign", "contracts", "primary_materials", "candidate_binding")
        self.plan = dict(
            schema_version=1,
            **source,
            cases={g: names_pin(CASES[g]) for g in GATES},
            artifacts={g: names_pin((final.PRIMARY[g], *artifacts)) for g in GATES},
            rejections={},
        )
        self.expected = digest(canonical(self.plan))
        self.pins = {g: original(self.archive, g, self.values, contracts) for g in GATES}
        self.replay = self.enterContext(
            patch.object(adversarial, "replay", wraps=adversarial.replay)
        )
        self.compare = self.enterContext(patch.object(criteria, "compare", wraps=criteria.compare))

    def verify(self, **changes):
        args = dict(owner=self.owner, pins=self.pins, plan=self.plan, expected=self.expected)
        return check.verify(self.root, self.state, **(args | changes))

    def test_invalid_authority_or_incomplete_pair_stops_before_reading(self):
        for changes in (
            dict(expected="bad"),
            dict(expected=digest(canonical(self.plan) + b"\n")),
            dict(plan=[], expected=digest(canonical([]))),
            dict(owner=dict(self.owner, extra=True)),
            dict(owner={k: v for k, v in self.owner.items() if k != "freeze_pin"}),
            dict(pins=dict(self.pins, M22=digest(b"extra"))),
            dict(pins=dict(self.pins, M09=self.pins["M08"])),
        ):
            with self.subTest(change=next(iter(changes))), self.assertRaises(Rejected):
                self.verify(**changes)
        for gate in GATES:
            for pins in ({gate: self.pins[gate]}, self.pins | {gate: "x" * 64}):
                with self.subTest(gate=gate), self.assertRaises(Rejected):
                    self.verify(pins=pins)
        self.frozen.assert_not_called()
        self.replay.assert_not_called()

    def test_foreign_attempt_stops_before_reading(self):
        for key, value in (
            ("repository", "other/project"),
            ("producer_job", "other"),
            ("run_id", 46),
            ("run_attempt", 2),
            ("run_attempt", True),
        ):
            run = self.owner["run_owner"] | {key: value}
            with self.subTest(key=key, value=value), self.assertRaises(Rejected):
                self.verify(owner=dict(self.owner, run_owner=run))
        self.frozen.assert_not_called()

    def test_absent_foreign_or_overlapping_archives_stop_before_reading(self):
        missing = self.state / "absent"
        for retained, archive, reason in (
            (missing, self.archive, "statistical-archive"),
            (self.retained, missing, "statistical-archive"),
            (self.retained, self.retained, "statistical-overlap"),
            (self.retained, self.retained / "nested", "statistical-overlap"),
            (self.archive / "nested", self.archive, "statistical-overlap"),
        ):
            with (
                self.subTest(retained=retained, archive=archive),
                patch.object(combined.serving, "location", side_effect=[retained, archive]),
                self.assertRaisesRegex(Rejected, reason),
            ):
                self.verify()
        with self.assertRaisesRegex(Rejected, "destination-root"):
            check.verify(
                self.root,
                self.root,
                owner=self.owner,
                pins=self.pins,
                plan=self.plan,
                expected=self.expected,
            )
        self.frozen.assert_not_called()

    def test_missing_or_damaged_serving_freeze_blocks_both_replays(self):
        self.files.side_effect = self.read_files
        with self.assertRaises(final.Missing):
            self.verify()
        pin = final.retain(self.retained, b"freeze")
        (self.retained / combined.transfer.CAS / pin).write_bytes(b"changed")
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            self.verify()
        self.replay.assert_not_called()

    def test_serving_identity_must_match_the_owner_before_replay(self):
        for field in (
            "candidate_reference",
            "model_sha256",
            "source_revision",
            "source_fingerprint",
        ):
            expected = self.owner["expected"] | {field: "b" * len(self.values[field])}
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(Rejected, "combined-original-identity"),
            ):
                self.verify(owner=dict(self.owner, expected=expected))
        self.replay.assert_not_called()

    def test_repinned_plan_must_match_frozen_source_before_replay(self):
        for key, value in (
            ("schema_version", True),
            ("source_revision", "b" * 40),
            ("source_fingerprint", digest(b"foreign")),
        ):
            plan = self.plan | {key: value}
            with self.subTest(key=key), self.assertRaises(Rejected):
                self.verify(plan=plan, expected=digest(canonical(plan)))
        self.replay.assert_not_called()

    def test_foreign_candidate_or_nonpassing_report_blocks_all_comparisons(self):
        for gate, pin in self.pins.items():
            report = decode(final.blob(self.archive, pin))
            inputs = report["input_digests"]
            for change in (
                dict(input_digests=dict(inputs, candidate_reference=digest(b"other"))),
                dict(input_digests=dict(inputs, model_digest=digest(b"other"))),
                dict(input_digests=dict(inputs, candidate_training_input=digest(b"other"))),
                dict(input_digests=dict(inputs, evaluation_reference=digest(b"other"))),
                dict(metrics=dict(report["metrics"], skipped=1)),
                dict(source_revision="b" * 40),
                dict(status="fail", exit_code=1),
                dict(status="inconclusive", exit_code=2),
                dict(release_ready=True),
                dict(report_sha256=pin),
            ):
                new_pin = final.retain(self.archive, canonical(report | change))
                with (
                    self.subTest(gate=gate, change=next(iter(change))),
                    self.assertRaises(Rejected),
                ):
                    self.verify(pins=self.pins | {gate: new_pin})
        self.compare.assert_not_called()

    def test_valid_pins_cannot_be_swapped_between_gates(self):
        with self.assertRaisesRegex(Rejected, "header"):
            self.verify(pins=dict(M08=self.pins["M09"], M09=self.pins["M08"]))
        self.compare.assert_not_called()

    def test_missing_primary_cannot_be_supplied_by_serving(self):
        report = decode(final.blob(self.archive, self.pins["M09"]))
        pin = report["artifact_hashes"]["candidate_binding"]
        final.retain(self.retained, final.blob(self.archive, pin))
        path = self.archive / combined.transfer.CAS / pin
        path.unlink()
        with self.assertRaises(final.Missing):
            self.verify()
        self.assertFalse(path.exists())
        self.compare.assert_not_called()

    def test_each_inventory_is_checked_against_the_pinned_plan(self):
        for field in ("cases", "artifacts"):
            for gate in GATES:
                plan = self.plan | {field: self.plan[field] | {gate: digest(b"other")}}
                with (
                    self.subTest(field=field, gate=gate),
                    self.assertRaisesRegex(criteria.Mismatch, f"^{gate} criteria-{field}$"),
                ):
                    self.verify(plan=plan, expected=digest(canonical(plan)))

    def test_reopen_first_report_by_original_pin_after_second_replay(self):
        path = self.archive / combined.transfer.CAS / self.pins["M08"]
        original_bytes = path.read_bytes()
        final.retain(self.retained, original_bytes)

        def overwrite():
            path.write_bytes(b"altered")

        def replay(root, archive, values, gate, pin):
            result = self.replay(root, archive, values, gate, pin)
            if gate == "M09":
                tamper()
            return result

        with patch.object(adversarial, "replay", side_effect=replay):
            tamper = overwrite
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                self.verify()
            path.write_bytes(original_bytes)
            tamper = path.unlink
            with self.assertRaises(final.Missing):
                self.verify()
        self.compare.assert_not_called()

    def test_caller_changes_during_freeze_read_cannot_redirect_verification(self):
        args = decode(canonical(dict(owner=self.owner, pins=self.pins, plan=self.plan)))

        def read(root, archive, owner):
            args["owner"]["expected"].clear()
            args["pins"].clear()
            args["plan"]["cases"].clear()
            self.assertEqual(owner, self.owner)
            return self.values, {}

        self.frozen.side_effect = read
        self.assertEqual(self.verify(**args), {"M08": 2, "M09": 3})

    def test_originals_only_repeatable_without_writes_or_release(self):
        def snapshot():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        before = snapshot()
        inputs = canonical([self.owner, self.pins, self.plan])
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            counts = self.verify()
            self.assertEqual(counts, {"M08": 2, "M09": 3})
            self.frozen.assert_called_once_with(self.root, self.retained, self.owner)
            self.assertEqual(
                self.replay.call_args_list,
                [call(self.root, self.archive, self.values, g, self.pins[g]) for g in GATES],
            )
            self.assertEqual(
                self.compare.call_args_list,
                [call(g, decode(final.blob(self.archive, self.pins[g])), self.plan) for g in GATES],
            )
            self.assertEqual(self.verify(), counts)
        self.assertEqual(out.getvalue() + err.getvalue(), "")
        self.assertEqual(inputs, canonical([self.owner, self.pins, self.plan]))
        self.assertEqual(snapshot(), before)
