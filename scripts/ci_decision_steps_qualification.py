"""Exercise only offline GitHub step boundaries, never the backing services."""

import io
import json
import os
import runpy
import subprocess
import sys
import unittest
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected
from scripts import ci_decision_steps as steps


class InventoryBoundary(unittest.TestCase):
    def test_m21_inventory_does_not_load_model_parsers_before_measurement(self):
        # A fresh process starts at the same import boundary as the hosted step.
        check = """
import sys
import unittest
from pathlib import Path
from scripts import ci_decision_steps, intake_contracts
from scripts.evaluation_contracts import case_ids

job = ci_decision_steps.statistical.measurement
contracts = job.controller_intake.component_cases()["contracts"]
for gate in job.GATES:
    job.adversarial.case_inventory(Path.cwd(), gate)
from mlsecops import poisoning_gate, robustness_gate
if {"onnx", "onnxruntime"}.intersection(sys.modules):
    raise SystemExit(2)
# Only the test harness may import the parser fixtures after the boundary check.
suite = unittest.defaultTestLoader.loadTestsFromNames(intake_contracts.MODULES)
if len(contracts) < 66 or suite.countTestCases() != len(contracts) or case_ids(suite) != contracts:
    raise SystemExit(3)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error", "-c", check],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(result.returncode, 0)


class Invocation(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.output = self.root / "github-output"
        self.enterContext(
            patch.dict(
                os.environ,
                GITHUB_OUTPUT=str(self.output),
                M21_ORIGINAL_RECEIPT="1" * 64,
                M05_ORIGINAL_RECEIPT="5" * 64,
                M06_ORIGINAL_REPORT="6" * 64,
            )
        )
        self.stub(steps, "ROOT", self.root)
        self.stub(steps, "private_output").return_value = nullcontext()
        self.hosted = self.stub(steps.producer, "hosted")
        self.measure = self.stub(steps.repeat, "measure")
        self.capture = self.stub(steps.job, "capture")
        self.start = self.stub(steps.tracking, "start")
        self.stop = self.stub(steps.tracking, "cleanup")
        self.verify = self.stub(steps.tracking, "verify_stopped")
        self.verify.return_value = dict(status="pass", release_ready=False)
        self.bind = self.stub(steps.socket, "socket").return_value.__enter__.return_value.bind
        self.measure.return_value = "6" * 64
        self.capture.return_value = "3" * 64
        self.start.return_value = self.stop.return_value = dict(status="pass", release_ready=False)

    def stub(self, module, name, *args):
        return self.enterContext(patch.object(module, name, *args))

    def call(self, action, code):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(steps.main([action]), code)
        self.assertNotIn("PRIVATE", output.getvalue())
        self.assertEqual(os.environ["GITHUB_OUTPUT"], str(self.output))
        return output.getvalue()

    def test_invalid_command_exits_before_environment_or_service_access(self):
        with (
            patch.object(sys, "argv", [steps.__file__, "invalid"]),
            self.assertRaises(SystemExit) as failure,
        ):
            runpy.run_path(steps.__file__, run_name="__main__")
        self.assertEqual(failure.exception.code, 1)
        self.hosted.assert_not_called()

    def test_invalid_action_or_runner_rejected_without_service_access(self):
        self.call("PRIVATE", 1)
        self.hosted.side_effect = Rejected("PRIVATE")
        self.call("start", 1)
        self.start.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_failure_or_non_digest_does_not_publish_any_output(self):
        self.measure.side_effect = RuntimeError("PRIVATE")
        self.call("measure", 1)
        self.capture.return_value = "PRIVATE\nreceipt=other"
        self.call("capture", 1)
        self.assertFalse(self.output.exists())

    def test_security_cleanup_runs_without_any_live_owner_pin(self):
        stop = self.stub(steps.security.clusters, "cleanup")
        run = self.stub(steps.security, "start")
        del os.environ["M05_ORIGINAL_RECEIPT"]
        self.call("security", 1)
        self.call("retire", 0)
        stop.assert_called_once_with(self.root)
        run.assert_not_called()
        stop.side_effect = Rejected("PRIVATE")
        self.call("retire", 1)
        self.assertFalse(self.output.exists())

    def test_post_proposal_failures_preserve_refusal_and_only_report_public_sites(self):
        calls = {
            "security": self.stub(steps.security, "start"),
            "capture": self.capture,
            "inventory": self.stub(steps.inventory, "start"),
            "retire": self.stub(steps.security.clusters, "cleanup"),
        }

        def refuse(*args, **kwargs):
            raise Rejected("PRIVATE\n::error::not-a-receipt")

        for action, mock in calls.items():
            mock.side_effect = refuse
            with self.subTest(action=action):
                first, second = self.call(action, 1).splitlines()
                self.assertEqual(first, "decision_" + action + "=failed")
                data = json.loads(second)
                sites = data.pop("failure_sites")
                if action == "security":
                    self.assertEqual(list(data.pop("elapsed_seconds")), ["total"])
                self.assertEqual(
                    data,
                    dict(scope="decision-diagnostic", stage=action, release_ready=False),
                )
                self.assertTrue(sites)
                self.assertNotIn("::error::", second)
                self.assertFalse(self.output.exists())

    def test_pending_proposal_reserve_and_expiry_are_distinct_refusals(self):
        from scripts import serving_retention as retention

        packet = dict(proposal_issued_at=100, captured_at=110, proposal_expires_at=1900)
        self.assertEqual(retention.window(packet, 1300), 1300)
        start = self.stub(steps.security, "start")
        locations = []
        for moment in (109, 1301, 1900):
            start.side_effect = lambda *args, clock=moment, **kwargs: retention.window(
                packet, clock
            )
            _, row = self.call("security", 1).splitlines()
            sites = json.loads(row)["failure_sites"]
            (site,) = [s for s in sites if s["source_file"] == "scripts/serving_retention.py"]
            locations.append(site["source_line"])
        self.assertEqual(len(set(locations)), 3)
        self.assertFalse(self.output.exists())

    def test_security_timing_is_bounded_private_and_reset_after_failure(self):
        measurement = steps.security.measurement
        start = self.stub(steps.security, "start")

        def refuse(*args, **kwargs):
            measurement.mark("handoff")
            measurement.mark("PRIVATE")
            raise Rejected("PRIVATE")

        start.side_effect = refuse
        with patch.object(measurement, "monotonic_ns") as clock:
            clock.side_effect = [0, 3_900_000_000, 6_000_000_000_000]
            _, row = self.call("security", 1).splitlines()
        self.assertEqual(json.loads(row)["elapsed_seconds"], {"handoff": 3, "total": 5400})
        self.assertFalse(self.output.exists())
        start.side_effect = None
        start.return_value = "c" * 64
        result = self.call("security", 0)
        row = next(json.loads(line) for line in result.splitlines() if line.startswith("{"))
        self.assertEqual(row["scope"], "security-timing-only")
        self.assertFalse(row["release_ready"])
        self.assertEqual(list(row["elapsed_seconds"]), ["total"])

    def test_security_measurement_exports_only_its_masked_receipt(self):
        run = self.stub(steps.security, "start")
        run.return_value = "c" * 64
        self.assertIn("::add-mask::" + "c" * 64, self.call("security", 0))
        run.assert_called_once_with(self.root, isolation_pin="5" * 64, overlap=True)
        self.assertEqual(self.output.read_text(encoding="utf-8").strip(), "pin=" + "c" * 64)

    def test_statistical_pair_never_exports_a_partial_or_malformed_receipt(self):
        collect = self.stub(steps.statistical, "start")
        collect.return_value = "private\\nextra=other"
        self.call("statistical", 1)
        self.assertFalse(self.output.exists())
        collect.return_value = "b" * 64
        self.assertIn("::add-mask::" + "b" * 64, self.call("statistical", 0))
        collect.assert_called_with(self.root, intake_pin="1" * 64)
        self.assertEqual(self.output.read_text(encoding="utf-8").strip(), "pin=" + "b" * 64)
        self.measure.assert_not_called()
        self.capture.assert_not_called()

    def test_statistical_refusal_reports_only_public_sites_and_fixed_labels(self):
        def refused(root, **kwargs):
            try:
                raise final.Missing("PRIVATE\n::error::leak")
            except Rejected as error:
                raise steps.statistical.measurement.GateRejected("M09") from error

        self.stub(steps.statistical, "start").side_effect = refused
        first, details = self.call("statistical", 2).splitlines()
        self.assertEqual(first, "decision_statistical=failed")
        item = json.loads(details)
        sites = item.pop("failure_sites")
        self.assertEqual(
            item,
            dict(
                scope="statistical-diagnostic",
                stage="M09",
                cause="unavailable",
                release_ready=False,
            ),
        )
        self.assertTrue(sites)
        for site in sites:
            self.assertEqual(set(site), {"source_file", "source_line", "exception"})
            self.assertEqual(site["source_file"], "scripts/ci_decision_steps_qualification.py")
            self.assertIs(type(site["source_line"]), int)
        self.assertFalse(self.output.exists())

    def test_rejected_measurement_keeps_its_location_without_logging_the_private_cause(self):
        acceptance = steps.statistical.measurement.acceptance
        state = self.root / ".runtime"
        state.mkdir()
        for name in ("workspace", "storage", "storage-demo", "storage-trust", "trusted-keys"):
            (state / (name + ".json")).write_bytes(b"{}")
        policy = self.root / "policies"
        policy.mkdir()
        (policy / "local-cpu.json").write_bytes(b'{"environment":"local-cpu"}')
        self.stub(acceptance, "command").return_value = "a" * 40
        self.stub(acceptance, "source_fingerprint").return_value = "b" * 64
        failure = Rejected("PRIVATE\\n::error::hidden")

        def refuse(*_):
            raise failure

        self.enterContext(patch("mlsecops.robustness_gate.qualify", new=refuse))
        original = acceptance.report("M09", "local-cpu", self.root)
        self.assertEqual((original["status"], original["exit_code"]), ("fail", 1))

        def invoke(root, **_):
            try:
                acceptance.report("M09", "local-cpu", root, raise_statistical_rejection=True)
            except Rejected as error:
                raise steps.statistical.measurement.GateRejected("M09") from error
            self.fail("original rejection lost")

        self.stub(steps.statistical, "start").side_effect = invoke
        result = json.loads(self.call("statistical", 1).splitlines()[-1])
        self.assertEqual((result["stage"], result["cause"]), ("M09", "rejected"))
        self.assertIn("mlsecops/acceptance.py", [s["source_file"] for s in result["failure_sites"]])
        self.assertNotIn("hidden", json.dumps(result))
        self.assertFalse(self.output.exists())

        for unavailable in (Rejected("required_tool_PRIVATE"), OSError("PRIVATE")):
            with patch("mlsecops.robustness_gate.qualify", side_effect=unavailable):
                item = acceptance.report(
                    "M09", "local-cpu", self.root, raise_statistical_rejection=True
                )
                self.assertEqual((item["status"], item["exit_code"]), ("inconclusive", 2))

    def test_pair_preflight_never_derives_stage_from_exception_message(self):
        rejected = steps.statistical.measurement.GateRejected
        for error, gate, cause in (
            (Rejected("M09"), "pair", "rejected"),
            (rejected("M08"), "M08", "rejected"),
            (rejected("PRIVATE"), "pair", "rejected"),
            (RuntimeError("PRIVATE"), "pair", "verification"),
        ):
            with self.subTest(gate=gate):
                report = steps._statistical_failure(error)
                self.assertEqual((report["stage"], report["cause"]), (gate, cause))
                self.assertNotIn("PRIVATE", json.dumps(report))
                self.assertFalse(report["release_ready"])

    def test_inventory_output_only_after_measurement_of_the_original(self):
        call = self.stub(steps.inventory, "start")
        call.side_effect = Rejected("PRIVATE")
        self.call("inventory", 1)
        self.assertFalse(self.output.exists())
        call.side_effect = None
        call.return_value = "a" * 64
        self.assertIn("::add-mask::" + "a" * 64, self.call("inventory", 0))
        call.assert_called_with(self.root, isolation_pin="5" * 64)
        self.assertEqual(self.output.read_text(encoding="utf-8").strip(), "pin=" + "a" * 64)
        self.measure.assert_not_called()
        self.capture.assert_not_called()

    def test_uncertain_stop_is_not_a_receipt(self):
        for result in (
            dict(status="inconclusive", release_ready=False),
            dict(status="pass", release_ready=True),
        ):
            self.stop.return_value = result
            self.call("cleanup", 1)
        self.assertFalse(self.output.exists())

    def test_independent_check_never_starts_or_stops_services(self):
        self.verify.return_value = dict(status="inconclusive", release_ready=False)
        self.call("offline", 1)
        self.bind.assert_not_called()
        self.verify.return_value["status"] = "pass"
        self.bind.side_effect = OSError("PRIVATE")
        self.call("offline", 1)
        self.bind.side_effect = None
        self.call("offline", 0)
        self.bind.assert_called_with(("127.0.0.1", 15445))
        self.stop.assert_not_called()
        self.start.assert_not_called()

    def test_each_step_exposes_only_its_masked_pin_or_completion(self):
        self.call("start", 0)
        self.start.assert_called_once_with(self.root, self.root / ".runtime" / "tracking-service")
        self.assertIn("::add-mask::" + "6" * 64, self.call("measure", 0))
        self.measure.assert_called_once_with(self.root, intake_pin="1" * 64)
        self.call("cleanup", 0)
        self.stop.assert_called_once_with(self.root / ".runtime" / "tracking-service")
        self.assertIn("::add-mask::" + "3" * 64, self.call("capture", 0))
        self.capture.assert_called_once_with(self.root, isolation_pin="5" * 64, repeat_pin="6" * 64)
        self.assertEqual(
            self.output.read_text(encoding="utf-8").splitlines(),
            ["pin=" + "6" * 64, "pin=" + "3" * 64],
        )

    def test_workflow_cannot_reuse_tracking_port_or_promote_after_failed_cleanup(self):
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/serving-consumer.yml"
        text = workflow.read_text(encoding="utf-8")
        phases = (
            "id: intake_complete",
            "scripts.tracking_spike build",
            "id: tracking_start",
            "scripts.ci_decision_steps start",
            "id: repeated",
            "scripts.ci_decision_steps measure",
            "id: stop_tracking",
            "scripts.ci_decision_steps cleanup",
            "id: tracking_offline",
            "scripts.ci_decision_steps offline",
            "id: statistical_originals",
            "scripts.ci_decision_steps statistical",
            "id: isolation",
            "id: security_original",
            "scripts.ci_decision_steps security",
            "id: retire_security",
            "scripts.ci_decision_steps retire",
            "id: stop_producer_cluster",
            "id: decisions",
            "scripts.ci_decision_steps capture",
            "id: inventory_original",
            "scripts.ci_decision_steps inventory",
            "id: consumer_native",
            "id: stop_sql",
            "id: consumer_cleanup",
            "isolation.finish(",
            "decisions.finish(",
            "inventory.finish(",
            "statistical.finish(",
            "security.finish(",
        )
        positions = [text.index(name) for name in phases]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("if: always() && steps.tracking_start.outcome != 'skipped'", text)
        self.assertIn("steps.stop_tracking.outcome == 'success'", text)
        self.assertIn("if: always() && steps.security_original.outcome != 'skipped'", text)
        self.assertIn("steps.retire_security.outcome == 'success'", text)
        self.assertIn("steps.security_original.outcome == 'success'", text)
        self.assertEqual(
            text.count("SECURITY_RECEIPT: ${{ steps.security_original.outputs.pin }}"), 1
        )
        self.assertIn("steps.decisions.outcome == 'success'", text)
        self.assertIn("steps.statistical_originals.outcome == 'success'", text)
        self.assertEqual(
            text.count("STATISTICAL_RECEIPT: ${{ steps.statistical_originals.outputs.pin }}"), 1
        )
        self.assertIn("steps.inventory_original.outcome == 'success'", text)
        self.assertEqual(
            text.count("INVENTORY_RECEIPT: ${{ steps.inventory_original.outputs.pin }}"), 1
        )
        self.assertIn("steps.tracking_offline.outcome == 'success'", text)
        self.assertEqual(text.count("scripts.ci_decision_steps offline"), 2)
        self.assertEqual(text.count("M06_ORIGINAL_REPORT: ${{ steps.repeated.outputs.pin }}"), 2)
        self.assertEqual(text.count("DECISION_RECEIPT: ${{ steps.decisions.outputs.pin }}"), 1)
