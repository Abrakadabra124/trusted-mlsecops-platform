"""Offline M18 pre-registration checks. No recommendation, reviewer or service is created."""

import copy
import io
import os
import runpy
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, digest, write_json
from scripts import m18_criteria as check

ROOT = Path(__file__).resolve().parents[1]
REV = "a" * 40
SOURCE = "b" * 64
RUN = dict(repository="synthetic", run_id=7, run_attempt=1, producer_job="consumer")


class CriteriaTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.plan = dict(
            schema_version=1,
            source_revision=REV,
            source_fingerprint=SOURCE,
            cases={},
            artifacts={},
            rejections={"M02": {}, "M03": {}},
        )
        self.reports = {}
        for gate in check.final.CHILDREN:
            case = dict(id=gate + "-case", status="pass", expected=True, actual=True)
            if gate in self.plan["rejections"]:
                case.update(expected="reject", actual="example_rejection")
                self.plan["rejections"][gate] = {case["id"]: case["actual"]}
            self.plan["cases"][gate] = digest(canonical([case["id"]]))
            self.plan["artifacts"][gate] = digest(canonical(["file"]))
            self.reports[gate] = dict(
                schema_version=1,
                status="pass",
                gate=gate,
                exit_code=0,
                source_revision=REV,
                source_dirty=False,
                input_digests={"source_fingerprint": SOURCE},
                artifact_hashes={"file": "c" * 64},
                cases=[case],
                metrics={"rows": 20000} if gate == "M02" else {"checks": 1},
            )
        pins = {}
        for gate in check.ARCHIVED:
            folder = self.state / check.locations()[gate]
            pins[gate] = check.final.retain(folder, canonical(self.reports[gate]) + b"\n")
        for gate in check.PRODUCER:
            write_json(self.state / f"evidence/{gate}.json", self.reports[gate])
        self.receipt = dict(
            schema_version=1,
            status="inconclusive",
            release_ready=False,
            reports=pins,
            serving_owner={"run_owner": RUN},
        )
        self.put()
        self.pin = digest(canonical(self.plan))

    def put(self):
        write_json(self.state / check.recovery.RECEIPT, self.receipt)

    def verify(self, **changes):
        options = dict(expected=self.pin, owner=RUN)
        return check.verify(self.state, self.plan, **(options | changes))

    def test_cross_attempt_missing_archive_and_changed_pin_are_refused(self):
        for changes in (dict(expected="f" * 64), dict(owner=dict(RUN, run_attempt=2))):
            with self.assertRaises(Rejected):
                self.verify(**changes)
        self.receipt["reports"]["M16"] = self.receipt["reports"]["M17"]
        self.put()
        with self.assertRaises(Rejected):
            self.verify()

    def test_m02_reports_rows_while_other_gates_report_check_counts(self):
        self.assertEqual(check.compare("M02", self.reports["M02"], self.plan), 1)
        for observed in (
            {"rows": 19999},
            {"checks": 1},
            {"rows": True},
            {"rows": 20000, "skipped": 1},
        ):
            with self.assertRaises(Rejected):
                check.compare("M02", self.reports["M02"] | dict(metrics=observed), self.plan)

    def test_serving_reports_reject_skips_and_release_ready_with_unchanged_checks(self):
        counters = ("skipped", "skipped_cases", "skipped_gates")
        for gate in ("M11", "M12", "M13", "M14", "M15"):
            metrics = self.reports[gate]["metrics"] | dict.fromkeys(counters, 0)
            report = self.reports[gate] | dict(
                metrics=metrics, release_ready=False, residual_risks=["PRIVATE synthetic detail"]
            )
            with self.subTest(gate=gate, field="zero_counts"):
                self.assertEqual(check.compare(gate, report, self.plan), 1)
            changes = {key: dict(metrics=metrics | {key: 1}) for key in counters}
            changes["missing"] = dict(metrics=None)
            changes["boolean"] = dict(metrics=metrics | {"skipped": False})
            changes["release_ready"] = dict(release_ready=True)
            for field, change in changes.items():
                with self.subTest(gate=gate, field=field):
                    with self.assertRaises(check.Mismatch) as exc:
                        check.compare(gate, report | change, self.plan)
                    reason = "criteria-header" if field == "release_ready" else "criteria-count"
                    self.assertEqual(str(exc.exception), f"{gate} {reason}")

    def test_modified_report_or_inventories_do_not_pass(self):
        for changes in (
            dict(cases=[]),
            dict(status="inconclusive"),
            dict(source_dirty=True),
            dict(exit_code=True),
            dict(source_revision="f" * 40),
            dict(input_digests={}),
            dict(artifact_hashes={"another": "d" * 64}),
            dict(artifact_hashes={"file": "invalid"}),
            dict(metrics={"checks": 2}),
        ):
            with self.subTest(fields=list(changes)), self.assertRaises(Rejected):
                check.compare("M04", self.reports["M04"] | changes, self.plan)
        report = copy.deepcopy(self.reports["M02"])
        report["cases"][0]["actual"] = "wrong_rejection"
        with self.assertRaises(Rejected):
            check.compare("M02", report, self.plan)
        other = copy.deepcopy(self.reports["M03"])
        other["artifact_hashes"]["file"] = "e" * 64
        write_json(self.state / "evidence/M03.json", other)
        with self.assertRaises(Rejected):
            self.verify()

    def test_cli_denial_contains_only_the_fixed_gate_and_reason(self):
        changed = self.reports["M04"] | dict(artifact_hashes={"PRIVATE": "c" * 64})
        write_json(self.state / "evidence/M04.json", changed)
        with (
            patch.object(sys, "argv", ["m18_criteria", "verify"]),
            patch.object(check, "main", side_effect=lambda args: self.verify()),
            self.assertRaises(SystemExit) as exc,
        ):
            check.cli()
        self.assertEqual(str(exc.exception), "M18 criteria mismatch M04 criteria-artifacts")
        changed["cases"] = []
        with self.assertRaisesRegex(Rejected, "^M04 report$"):
            check.compare("M04", changed, self.plan)

    def test_exact_originals_and_counts_without_promoting(self):
        counts = self.verify()
        self.assertEqual(counts, dict.fromkeys(set(check.PRODUCER) | set(check.ARCHIVED), 1))
        self.assertEqual(len(counts), 11)
        for field, value in (("release_ready", True), ("status", "pass")):
            with patch.dict(self.receipt, {field: value}), self.assertRaises(Rejected):
                self.put()
                self.verify()

    def test_missing_gate_or_duplicate_owner(self):
        with self.assertRaises(Rejected):
            check.merge([self.plan, self.plan])
        for field in ("cases", "artifacts"):
            partial = copy.deepcopy(self.plan)
            del partial[field]["M22"]
            with self.assertRaises(Rejected):
                check.merge([partial])
        del self.receipt["reports"]["M13"]
        self.put()
        with self.assertRaises(Rejected):
            self.verify()

    def test_cli_recomputes_digest_and_discloses_only_counts(self):
        output = self.state / "output"
        with (
            patch.dict(os.environ, GITHUB_OUTPUT=str(output), M18_CRITERIA_SHA256=self.pin),
            patch.object(check, "build", return_value=self.plan),
            patch.object(check.producer, "run_owner", return_value=RUN),
            patch.object(check, "ROOT", self.state.parent),
            patch.object(check, "verify", return_value={"M02": 1}) as verify,
        ):
            for mode in ("inventory", "verify"):
                with redirect_stdout(io.StringIO()) as stream:
                    check.main([mode])
                result = decode(stream.getvalue().encode())
                self.assertIs(result["release_ready"], False)
                self.assertEqual(result["criteria_sha256"], self.pin)
                self.assertNotIn("rejections", result)
                self.assertIn("checked", result)
            verify.assert_called_once()
            self.assertEqual(output.read_text().strip(), "criteria_sha256=" + self.pin)
            with redirect_stdout(io.StringIO()) as exported:
                check.main(["export"])
            self.assertEqual(decode(exported.getvalue().encode()), self.plan)
            os.environ.pop("GITHUB_OUTPUT")
            with redirect_stdout(io.StringIO()) as stream:
                check.main(["inventory"])
            self.assertEqual(decode(stream.getvalue().encode())["criteria_sha256"], self.pin)
            with (
                patch.object(sys, "argv", ["m18_criteria", "other"]),
                self.assertRaises(SystemExit),
            ):
                check.cli()

    def test_invalid_cli_mode_fails_closed_without_disclosing_arguments(self):
        with (
            patch.object(sys, "argv", ["m18_criteria", "PRIVATE"]),
            self.assertRaises(SystemExit) as exc,
        ):
            runpy.run_path(str(ROOT / "scripts/m18_criteria.py"), run_name="__main__")
        self.assertEqual(str(exc.exception), "M18 criteria verification failed")

    def test_inventory_is_registered_before_measurements_and_verified_after_both_cleanups(self):
        source = (ROOT / ".github/workflows/serving-consumer.yml").read_text(encoding="utf-8")
        phases = (
            "id: criteria",
            "-m scripts.m18_criteria inventory",
            "-m mlsecops bootstrap",
            "id: intake_start",
            "id: evaluated",
            "id: intake_complete",
            "pin = job.evaluate(root)",
            "id: stop_producer_cluster",
            "id: consumer_native",
            "id: stop_sql",
            "id: consumer_cleanup",
            "counts = job.finish(root, plan, expected=os.environ",
        )
        marks = [source.index(key) for key in phases]
        self.assertEqual(marks, sorted(marks))
        self.assertEqual(
            source.count("M18_CRITERIA_SHA256: ${{ steps.criteria.outputs.criteria_sha256 }}"), 2
        )
        self.assertIn("M21_ORIGINAL_RECEIPT: ${{ steps.intake_complete.outputs.receipt }}", source)
        self.assertIn("steps.intake_complete.outcome == 'success'", source)
        self.assertIn('job.criteria.compare("M21"', source)
        self.assertIn('print("::add-mask::" + pin)', source)
        self.assertIn("scripts.ci_intake_campaign_qualification", source)
        self.assertIn("steps.consumer_cleanup.outcome == 'success'", source)
        self.assertIn("steps.stop_sql.outcome == 'success'", source)
        self.assertNotIn("scripts.m18_criteria export", source)

    def test_campaign_preflight_binds_revision_and_digest_before_private_io(self):
        source = dict(source_revision=REV, source_fingerprint=SOURCE)
        output = self.state / "output"
        with (
            patch.object(check, "build", return_value=self.plan),
            patch.dict(
                os.environ,
                dict(GITHUB_OUTPUT=str(output), M18_CRITERIA_SHA256=self.pin),
                clear=True,
            ),
            redirect_stdout(io.StringIO()) as stream,
        ):
            for job in ("producer", "shared", "serving"):
                os.environ["GITHUB_JOB"] = job
                check.main(["check-campaign"])
            self.assertEqual(stream.getvalue(), "campaign_criteria=pass\n" * 3)
            self.assertEqual(
                check.bound_campaign(ROOT, expected=self.pin, source=source), self.plan
            )
            for field in source:
                with self.assertRaises(Rejected):
                    check.bound_campaign(ROOT, expected=self.pin, source=source | {field: "x"})
            for pin in ("c" * 64, "ABC", ""):
                os.environ["M18_CRITERIA_SHA256"] = pin
                with self.assertRaises(Rejected):
                    check.main(["check-campaign"])
            os.environ.update(M18_CRITERIA_SHA256=self.pin, GITHUB_JOB="other")
            with self.assertRaises(Rejected):
                check.main(["check-campaign"])
            self.assertFalse(output.exists())

    def test_campaign_producer_checks_every_original_and_binds_intake_bytes(self):
        paths = {}
        for gate in ("M01", "M02", "M03", "M04", "M05", "M07", "M20", "M21"):
            name = f"evidence/{gate}.json"
            write_json(self.state / name, self.reports[gate])
            paths[name] = digest((self.state / name).read_bytes())
        verify = check.verify_campaign_producer
        verify(self.state, paths, self.plan)
        for name in paths:
            with self.subTest(missing=name), self.assertRaises(Rejected):
                verify(self.state, {k: v for k, v in paths.items() if k != name}, self.plan)
            with self.subTest(name=name), self.assertRaises(Rejected):
                verify(self.state, paths | {name: "f" * 64}, self.plan)
            gate = Path(name).stem
            file = self.state / name
            saved = file.read_bytes()
            changed = copy.deepcopy(self.reports[gate])
            changed["cases"][0]["id"] += "-different"
            write_json(file, changed)
            with self.subTest(gate=gate), self.assertRaises(check.Mismatch):
                verify(self.state, paths | {name: digest(file.read_bytes())}, self.plan)
            file.write_bytes(saved)

    def test_campaign_receivers_check_role_source_and_exact_runtime_counts(self):
        verify = check.verify_campaign_receiver
        for role, measured, upstream in (
            ("shared", ("M11", "M12"), ()),
            ("serving", ("M13", "M14", "M15"), ("M02", "M03", "M07")),
        ):
            gates = (*upstream, *measured)
            pins = {
                gate: check.final.retain(self.state, canonical(self.reports[gate]))
                for gate in gates
            }
            source = dict(source_revision=REV, source_fingerprint=SOURCE)
            args = dict(report_pins=pins, expected=source)
            counts = dict.fromkeys(measured, 1)
            context = (self.state, args, self.plan)
            self.assertEqual(verify(*context, role=role, counts=counts), dict.fromkeys(gates, 1))
            for bad in (
                None,
                {},
                counts | {"M01": 1},
                counts | {measured[0]: True},
                counts | {measured[0]: 2},
            ):
                with self.assertRaises(Rejected):
                    verify(*context, role=role, counts=bad)
            for invalid in (
                dict(expected=source | dict(source_revision="b" * 40)),
                dict(report_pins={}),
                dict(report_pins=pins | {"M01": self.pin}),
            ):
                with self.assertRaises(Rejected):
                    verify(self.state, args | invalid, self.plan, role=role, counts=counts)
            for gate in gates:
                changed = self.reports[gate] | {"source_dirty": True}
                altered = pins | {gate: check.final.retain(self.state, canonical(changed))}
                with self.subTest(role=role, gate=gate), self.assertRaises(check.Mismatch):
                    verify(
                        self.state,
                        args | dict(report_pins=altered),
                        self.plan,
                        role=role,
                        counts=counts,
                    )
            with self.assertRaises(Rejected):
                verify(*context, role="producer", counts=counts)

    def test_actual_inventory_is_complete_and_independent_of_reports(self):
        with (
            patch.object(check.final, "clean") as clean,
            patch.object(check, "source_fingerprint", return_value=SOURCE),
            patch.object(check.final, "blob", side_effect=AssertionError),
            patch.dict(os.environ, GITHUB_SHA=REV),
        ):
            plan = check.build(ROOT)
        clean.assert_called_with(ROOT, REV, SOURCE)
        self.assertEqual(set(plan["cases"]), set(check.final.CHILDREN))
        self.assertEqual(set(plan["artifacts"]), set(check.final.CHILDREN))
        self.assertEqual({k: len(v) for k, v in plan["rejections"].items()}, {"M02": 18, "M03": 29})
        self.assertNotIn("reviewer_key", plan)
        self.assertNotIn("image_packages", plan)
        self.assertNotIn("modules", plan)
