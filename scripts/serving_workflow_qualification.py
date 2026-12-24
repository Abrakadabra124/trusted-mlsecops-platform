"""Check the committed workflow phase order and frozen input boundaries."""

import re
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ".github/workflows/storage-recovery.yml"


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / WORKFLOW).read_text(encoding="utf-8")
        cls.steps = re.split(r"^      - ", cls.text, flags=re.M)[1:]

    def test_disposable_security_job_checks_both_preregistered_inventories(self):
        workflow = (ROOT / ".github/workflows/kubernetes-security-outage.yml").read_text(
            encoding="utf-8"
        )
        self.assertLess(workflow.index("id: security_plan"), workflow.index("id: sources"))
        for kind in ("cases", "artifacts"):
            variable = f"M23_{kind.upper()}_SHA256"
            self.assertIn(
                variable + ": ${{ steps.security_plan.outputs.expected_" + kind + "_sha256 }}",
                workflow,
            )
            self.assertIn(f"!= os.environ['{variable}']", workflow)
        self.assertIn("digest(canonical(sorted(result['artifact_hashes'])))", workflow)

    def test_default_complete_composition_preserves_one_proposal_producer(self):
        self.assertEqual(self.text.count("-m scripts.release_native --state .runtime"), 1)
        self.assertIn('test "$DELIVERY_SERVING_GATE" = M11-M12', self.text)
        self.assertIn("default: true", self.text)

    def test_trio_precedes_joint_actual_and_cluster_survives_until_controlled(self):
        ids = re.findall(r"^        id: (\S+)$", self.text, re.M)
        self.assertEqual(len(ids), len(set(ids)))
        ordered = (
            "source",
            "m18_freeze",
            "serving_retention",
            "full_intake",
            "m23_sources",
            "m23_inventory",
            "m23_outage",
            "m23_transition",
            "inventory_capture",
            "trio_m13",
            "privacy_to_load",
            "trio_m14",
            "load_to_monitoring",
            "trio_m15",
            "monitoring_to_joint",
            "joint_actual",
            "recovery",
            "stop_sql",
            "joint_controlled",
            "joint_gates",
            "stop_cluster",
            "joint_receipt",
            "m23_gate",
            "security_primary",
            "delivery",
            "trio_delivery",
            "serving_primary",
        )
        positions = [ids.index(i) for i in ordered]
        self.assertEqual(positions, sorted(positions))
        actual = self.text.index("        id: joint_actual")
        controlled = self.text.index("        id: joint_controlled")
        self.assertNotIn("serving-campaign-transition", self.text[actual:controlled])
        self.assertNotIn("kind delete", self.text[actual:controlled])
        for phase in ("M23", "M13", "M14", "M15", "M11-M12"):
            self.assertIn("-m scripts.serving_retention check " + phase, self.text)

    def test_raw_file_pins_offline_witness_and_m18_strict_gap_are_preserved(self):
        for gate in ("M14", "M15"):
            self.assertIn(gate + "_KEYS_SHA256: ${{ steps.source.outputs.keys_file }}", self.text)
        replay = next(s for s in self.steps if "id: trio_delivery\n" in s)
        self.assertIn("SOURCE_OFFLINE_SHA256: ${{ steps.stop_sql.outputs.source_state }}", replay)
        self.assertIn("PARENT_RECEIPT: ${{ steps.delivery.outputs.receipt }}", replay)
        self.assertNotIn("always()", replay)
        self.assertIn('test "$result" -eq 2', self.text)
        self.assertIn("set(CHILDREN) - set(gates)", self.text)
        self.assertIn('set(gates) | {"M13", "M14", "M15"}', self.text)
        self.assertIn("from scripts.m23_delivery import gates as intake_gates", self.text)
        self.assertIn("-m scripts.m23_delivery receipt | tee", self.text)

    def test_inline_python_and_action_script_compile_without_running_native_commands(self):
        action = (ROOT / ".github/actions/serving-campaign-transition/action.yml").read_text(
            encoding="utf-8"
        )
        canary = (ROOT / ".github/workflows/canary-traffic.yml").read_text(encoding="utf-8")
        for source in (self.text, action, canary):
            scripts = re.findall(r"<<'PY'\n(.*?)^\s*PY$", source, re.M | re.S)
            self.assertTrue(scripts)
            for script in scripts:
                compile(textwrap.dedent(script), "workflow-inline", "exec")
        self.assertIn('"M15": "M11-M12"', action)
        self.assertIn('phase == "M15" and not retention', action)
        self.assertEqual(action.count("preflight(root, state, retention"), 2)

    def test_recovery_preserves_cleanup_gate_and_independent_owner_pins(self):
        canary = (ROOT / ".github/workflows/canary-traffic.yml").read_text(encoding="utf-8")
        for text, producer in ((canary, "accepted"), (self.text, "delivery")):
            command = "-m scripts.m18_recovery_retention"
            order = [
                "id: m18_freeze",
                "id: recovery",
                "-m scripts.m17_recovery_native stop",
                "--gate M17 --output .runtime/evidence/M17.json",
                command,
            ]
            positions = [text.index(s) for s in order]
            self.assertEqual(positions, sorted(positions))
            self.assertEqual(text.count(command), 1)
            step = next(s for s in re.split(r"^      - ", text, flags=re.M) if command in s)
            for key, value in (
                ("M17_REPORT_SHA256", producer + ".outputs.recovery_report"),
                ("M17_PRIMARY_SHA256", "recovery.outputs.sha256"),
                ("M18_FREEZE_SHA256", "m18_freeze.outputs.sha256"),
            ):
                self.assertIn(key + ": ${{ steps." + value + " }}", step)
            for forbidden in ("secrets.", "if:", "continue-on-error", "upload-artifact"):
                self.assertNotIn(forbidden, step)

    def test_canary_archive_receives_only_producer_pins_after_cleanup_and_live_gate(self):
        canary = (ROOT / ".github/workflows/canary-traffic.yml").read_text(encoding="utf-8")
        for text, report, source, proposal, traffic, stopped in (
            (
                canary,
                "accepted.outputs.report",
                "proposal",
                "sha256",
                "traffic",
                "canary_cleanup_failed",
            ),
            (
                self.text,
                "delivery.outputs.canary_report",
                "source",
                "proposal",
                "canary",
                "id: stop_sql",
            ),
        ):
            with self.subTest(source=source):
                command = "-m scripts.m18_canary_retention"
                self.assertEqual(text.count(command), 1)
                gate = text.index("--gate M16 --output .runtime/evidence/M16.json")
                self.assertLess(text.index(stopped), gate)
                self.assertLess(gate, text.index(command))
                step = next(s for s in re.split(r"^      - ", text, flags=re.M) if command in s)
                self.assertNotIn("if:", step)
                self.assertNotIn("continue-on-error", step)
                self.assertNotIn("secrets.", step)
                for key, value in (
                    ("M16_REPORT_SHA256", report),
                    ("M16_DEMO_SHA256", source + ".outputs.demo"),
                    ("T19_PROPOSAL_SHA256", source + ".outputs." + proposal),
                    ("T19_PRIMARY_SHA256", traffic + ".outputs.sha256"),
                    ("T19_ROLLBACK_SHA256", "rollback.outputs.sha256"),
                ):
                    self.assertIn(key + ": ${{ steps." + value + " }}", step)

    def test_retained_isolation_and_authority_use_original_producer_pins(self):
        capture = next(s for s in self.steps if "scripts.m18_isolation_retention capture" in s)
        replay = next(s for s in self.steps if "scripts.m18_isolation_retention replay" in s)
        self.assertIn(
            "authority=$(sha256sum .runtime/evidence/M20.json",
            next(s for s in self.steps if "id: evaluated\n" in s),
        )
        self.assertGreater(self.text.index(capture), self.text.index("id: isolated\n"))
        self.assertLess(
            self.text.index(capture), self.text.index("Replace fenced training cluster")
        )
        self.assertGreater(self.text.index(replay), self.text.index("id: stop_cluster"))
        for step in (capture, replay):
            self.assertIn("M18_FREEZE_SHA256: ${{ steps.m18_freeze.outputs.sha256 }}", step)
            for g, source in (
                ("M01", "foundation.outputs.sha256"),
                ("M04", "evaluated.outputs.access"),
                ("M05", "isolated.outputs.sha256"),
                ("M20", "evaluated.outputs.authority"),
            ):
                self.assertIn(g + "_REPORT_SHA256: ${{ steps." + source + " }}", step)
        for name in ("isolation_primary", "stop_cluster", "stop_sql"):
            self.assertIn("steps." + name + ".outcome == 'success'", replay)

    def test_adversarial_retention_precedes_cluster_replacement_and_replay_requires_cleanup(self):
        capture = next(s for s in self.steps if "scripts.m18_delivery_freeze retain-m08-m09" in s)
        replay = next(s for s in self.steps if "scripts.m18_delivery_freeze replay-m08-m09" in s)
        self.assertLess(self.text.index(capture), self.text.index("id: m23_sources"))
        self.assertGreater(self.text.index(replay), self.text.index("id: stop_cluster"))
        for step in (capture, replay):
            for gate in ("M08", "M09"):
                self.assertIn(
                    gate + "_REPORT_SHA256: ${{ steps.adversarial.outputs." + gate.lower() + " }}",
                    step,
                )
        self.assertIn("steps.stop_sql.outcome == 'success'", replay)
        self.assertIn("steps.stop_cluster.outcome == 'success'", replay)

    def test_serving_primary_retention_and_replay_keep_independent_original_pins(self):
        capture = next(s for s in self.steps if "id: serving_primary\n" in s)
        replay = next(s for s in self.steps if "scripts.m18_serving_retention replay" in s)
        self.assertLess(self.text.index("id: trio_delivery"), self.text.index(capture))
        self.assertLess(self.text.index(capture), self.text.index(replay))
        self.assertIn(
            "M18_SERVING_PRIMARY_SHA256: ${{ steps.serving_primary.outputs.sha256 }}", replay
        )
        for step in (capture, replay):
            self.assertNotIn("always()", step)
            self.assertIn("M18_FREEZE_SHA256: ${{ steps.m18_freeze.outputs.sha256 }}", step)
            for gate in ("M13", "M14", "M15"):
                for kind in ("REPORT", "ADMISSION"):
                    self.assertIn(
                        gate
                        + "_"
                        + kind
                        + ": ${{ steps.trio_"
                        + gate.lower()
                        + ".outputs."
                        + kind.lower()
                        + " }}",
                        step,
                    )

    def test_intake_archive_uses_original_pins_and_requires_both_cleanups(self):
        capture = next(s for s in self.steps if "id: intake_primary\n" in s)
        replay = next(s for s in self.steps if "scripts.m18_delivery_freeze replay-m21" in s)
        self.assertIn("scripts.m18_delivery_freeze retain-m21", capture)
        self.assertLess(
            self.text.index("scripts.controller_intake check-substitution"),
            self.text.index(capture),
        )
        self.assertLess(
            self.text.index(capture), self.text.index("scripts.controller_serving_handoff")
        )
        for step in (capture, replay):
            for variable, previous in (
                ("M18_FREEZE", "m18_freeze.outputs.sha256"),
                ("M21_START", "intake_start.outputs.start"),
                ("M21_CAPTURE", "evaluated.outputs.capture"),
                ("M21_GATE", "full_intake.outputs.gate"),
            ):
                self.assertIn(variable + "_SHA256: ${{ steps." + previous + " }}", step)
        for name in ("intake_primary", "stop_sql", "stop_cluster"):
            self.assertIn("steps." + name + ".outcome == 'success'", replay)
            self.assertLess(self.text.index("id: " + name + "\n"), self.text.index(replay))

    def test_security_criteria_precede_measurements_and_retention_requires_verified_cleanup(self):
        plan = next(s for s in self.steps if "id: security_plan\n" in s)
        gate = next(s for s in self.steps if "id: m23_gate\n" in s)
        capture = next(s for s in self.steps if "id: security_primary\n" in s)
        replay = next(s for s in self.steps if "scripts.m18_security_driver replay" in s)
        self.assertLess(self.text.index(plan), self.text.index("id: cluster"))
        for name in (
            "m23_sources",
            "m23_inventory",
            "m23_outage",
            "m23_transition",
            "m23_offline",
            "stop_sql",
            "stop_cluster",
        ):
            self.assertIn("steps." + name + ".outcome == 'success'", gate)
        self.assertIn("steps.m23_gate.outcome == 'success'", capture)
        self.assertIn("steps.security_primary.outcome == 'success'", replay)
        for step in (capture, replay):
            self.assertIn(
                "M18_SECURITY_ARTIFACTS_SHA256: ${{ steps.security_plan.outputs.expected_artifacts_sha256 }}",
                step,
            )
            self.assertIn(
                "M18_SECURITY_CASES_SHA256: ${{ steps.security_plan.outputs.expected_cases_sha256 }}",
                step,
            )
            self.assertIn("M23_WORKSPACE_SHA256: ${{ steps.sql.outputs.workspace_file }}", step)
            self.assertIn("M23_RUN_ID: ${{ github.run_id }}", step)
            self.assertIn("M23_RUN_ATTEMPT: ${{ github.run_attempt }}", step)
        self.assertNotIn("continue-on-error:", self.text)


if __name__ == "__main__":
    unittest.main()
