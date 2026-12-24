"""Synthetic decisions and serving identity with offline M06 and M10 replay."""

import shutil
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import call, patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, decode, digest, now
from scripts import ci_campaign_producer as producer
from scripts import ci_decision_criteria as check
from scripts import m18_combined_retention as combined
from scripts import m18_criteria as criteria
from scripts import m18_decision_retention as decisions
from scripts import m18_delivery_plan, m18_foundation_plan, m18_isolation_plan, m18_serving_plan
from scripts import promotion_gate_qualification as promotion
from scripts import reproducibility_offline_qualification as repeats

ROOT = Path(__file__).resolve().parents[1]
REVISION = "a" * 40
GATES = ("M06", "M10")


def originals(state):
    """Use the six-run fixture and a separate in-memory promotion control, then drop both."""
    with ExitStack() as stack:
        fx = repeats.OfflineRepeat
        stack.callback(fx.doClassCleanups)
        with (
            patch("scripts.reproducibility_gate_qualification.command", return_value=REVISION),
            patch.object(repeats.native, "command", return_value=REVISION),
        ):
            fx.setUpClass()

        promotion.MatrixContracts.setUpClass()
        stack.callback(promotion.MatrixContracts.doClassCleanups)
        matrix = promotion.MatrixContracts()
        stack.callback(matrix.doCleanups)
        policy, proposal = {"test": "policy"}, {"test": "proposal"}
        keys = {"trust": "synthetic-root"}
        subject = digest(b"subject")
        start = int(final.timestamp(now()).timestamp())
        values = dict(
            fx.values,
            model_sha256=fx.values["model"],
            subject_sha256=subject,
            release_subject=subject,
            policy_reference=digest(canonical(policy)),
            promotion_policy=digest(b"promotion"),
            proposal_reference=digest(canonical(proposal)),
            proposal_issued_at=start - 60,
            proposal_expires_at=start + 600,
        )
        proposal_pin = final.retain(fx.state, canonical(proposal) + b"\n")
        freeze = {
            "evidence/release-native.json": proposal_pin,
            "storage-demo.json": values["frozen_demo"],
            "storage-trust.json": digest(b"trust"),
            "trusted-keys.json": digest(canonical(keys)),
        }
        packet, observations = matrix.promotion_evidence(values, keys, freeze, proposal, policy)
        report = dict(
            schema_version=1,
            gate="M10",
            profile="local-cpu",
            source_dirty=False,
            source_revision=REVISION,
            policy_digest=values["policy"],
            redaction_version=1,
            status="pass",
            exit_code=0,
            release_ready=False,
            started_at=now(),
            finished_at=now(),
            residual_risks=["Synthetic control only."],
            input_digests={
                k: values[k] for k in ("source_fingerprint", *final.BINDINGS["M10"].split())
            },
            artifact_hashes=dict(
                actual_proposal_report=proposal_pin,
                promotion_primary=final.retain(fx.state, canonical(packet) + b"\n"),
            ),
            **observations,
        )
        pins = dict(M06=fx.pin, M10=producer.put(fx.state, "evidence/M10.json", report))
        for gate, pin in pins.items():
            archive = decisions.capture(fx.state, gate, pin, values, freeze, keys)
            shutil.copytree(archive, state / archive.name)
        return pins, values, freeze, keys


class DecisionCriteriaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for target in ("subprocess.Popen", "socket.socket", "psycopg.connect"):
            cls.enterClassContext(patch(target, side_effect=AssertionError(target)))
        env = dict(
            GITHUB_REPOSITORY=producer.ci_transfer.REPOSITORY,
            GITHUB_JOB="serving",
            GITHUB_RUN_ID="45",
            GITHUB_RUN_ATTEMPT="1",
        )
        cls.enterClassContext(patch.object(producer, "os", SimpleNamespace(environ=env)))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory())).resolve()
        cls.state = cls.root / ".runtime"
        cls.retained = cls.state / "ci-serving-native/retained"
        cls.retained.mkdir(parents=True)
        cls.archives = {gate: cls.state / f"m18-{gate}-originals" for gate in GATES}
        modules = (m18_foundation_plan, m18_isolation_plan, m18_delivery_plan, m18_serving_plan)
        inventory = criteria.merge(module.inventory(ROOT) for module in modules)
        cls.plan = dict(
            schema_version=1,
            source_revision=REVISION,
            source_fingerprint=criteria.source_fingerprint(ROOT),
            **inventory,
        )
        cls.expected = digest(canonical(cls.plan))
        cls.pins, cls.values, freeze, cls.keys = originals(cls.state)
        cls.owner = dict(
            freeze=freeze,
            freeze_pin=digest(b"freeze"),
            expected={k: cls.values[k] for k in combined.transfer.IDENTITY},
            run_owner=producer.run_owner(),
        )

    def setUp(self):
        self.read_frozen = combined._frozen_values
        self.frozen = self.enterContext(
            patch.object(combined, "_frozen_values", return_value=(self.values, self.keys))
        )

    def verify(self, **changes):
        args = dict(owner=self.owner, pins=self.pins, plan=self.plan, expected=self.expected)
        return check.verify(self.root, self.state, **(args | changes))

    def test_unpinned_plan_foreign_attempt_and_wrong_inputs_stop_before_reading(self):
        run = self.owner["run_owner"]
        for pin in ("bad", digest(b"foreign"), digest(canonical(self.plan) + b"\n")):
            with self.subTest(pin=pin), self.assertRaises(Rejected):
                self.verify(expected=pin)
        for field, value in (
            ("repository", "other/project"),
            ("producer_job", "other"),
            ("run_id", 46),
            ("run_attempt", 2),
            ("run_attempt", True),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(Rejected):
                self.verify(owner=dict(self.owner, run_owner=run | {field: value}))
        for change in (
            dict(plan=[], expected=digest(canonical([]))),
            dict(owner=dict(self.owner, extra=1)),
            dict(owner={k: v for k, v in self.owner.items() if k != "freeze_pin"}),
            dict(pins={"M06": self.pins["M06"]}),
            dict(pins=dict(self.pins, M18=digest(b"extra"))),
            dict(pins=dict(self.pins, M10="bad")),
        ):
            with self.subTest(field=next(iter(change))), self.assertRaises(Rejected):
                self.verify(**change)
        self.frozen.assert_not_called()

    def test_unavailable_or_damaged_serving_freeze_stops_before_decision_replay(self):
        self.frozen.side_effect = self.read_frozen
        pin = self.owner["freeze_pin"]
        path = self.retained / combined.transfer.CAS / pin
        with patch.object(decisions, "replay") as replay:
            with self.assertRaises(final.Missing):
                self.verify()
            self.assertEqual(final.retain(self.retained, b"freeze"), pin)
            self.addCleanup(path.unlink)
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                self.verify()
            replay.assert_not_called()

    def test_repinned_plan_must_match_frozen_source_before_decision_replay(self):
        with patch.object(decisions, "replay") as replay:
            for field, value in (
                ("schema_version", True),
                ("source_revision", "b" * 40),
                ("source_fingerprint", digest(b"other source")),
            ):
                changed = self.plan | {field: value}
                with self.subTest(field=field), self.assertRaises(Rejected):
                    self.verify(plan=changed, expected=digest(canonical(changed)))
            replay.assert_not_called()

    def test_missing_or_overlapping_archives_rejected_before_reading(self):
        left, right = self.archives.values()
        for first, second, reason in (
            (left, left, "decision-overlap"),
            (left, left / "nested", "decision-overlap"),
            (right / "nested", right, "decision-overlap"),
            (self.retained, right, "decision-overlap"),
            (left, self.state / "absent", "decision-archive"),
        ):
            with (
                self.subTest(first=first.name, second=second.name),
                patch.object(
                    combined.serving, "location", side_effect=[self.retained, first, second]
                ),
                self.assertRaisesRegex(Rejected, reason),
            ):
                self.verify()
        self.frozen.assert_not_called()

    def test_replay_must_return_original_pin_and_each_inventory_must_match(self):
        with (
            patch.object(decisions, "replay", return_value=digest(b"other")),
            self.assertRaises(Rejected),
        ):
            self.verify()
        for field in ("cases", "artifacts"):
            for gate in GATES:
                changed = self.plan | {field: self.plan[field] | {gate: digest(b"other")}}
                with (
                    self.subTest(gate=gate, field=field),
                    self.assertRaisesRegex(criteria.Mismatch, f"^{gate} criteria-{field}$"),
                ):
                    self.verify(plan=changed, expected=digest(canonical(changed)))

    def test_missing_primary_cannot_use_identical_bytes_in_serving(self):
        archive = self.archives["M10"]
        pin = self.owner["freeze"]["evidence/release-native.json"]
        raw = final.blob(archive, pin)
        path = archive / combined.transfer.CAS / pin
        self.addCleanup(path.write_bytes, raw)
        final.retain(self.retained, raw)
        self.addCleanup((self.retained / combined.transfer.CAS / pin).unlink)
        path.unlink()
        with self.assertRaises(final.Missing):
            self.verify()
        self.assertFalse(path.exists())

    def test_repinned_reports_cannot_relax_thresholds_or_claim_release(self):
        for gate in GATES:
            archive = self.archives[gate]
            report = decode(final.blob(archive, self.pins[gate]))
            if gate == "M06":
                case = next(c for c in report["cases"] if c["id"] == "three-run-numeric-repeat")
                case["expected"]["probability_max"] = 1e-5
                reason = "numeric-thresholds"
            else:
                report["metrics"]["actual_release_authorization"] = "pass"
                reason = "promotion-metrics"
            pin = final.retain(archive, canonical(report) + b"\n")
            self.addCleanup((archive / combined.transfer.CAS / pin).unlink)
            with self.subTest(gate=gate), self.assertRaisesRegex(Rejected, reason):
                self.verify(pins=self.pins | {gate: pin})

    def test_caller_changes_during_archive_read_cannot_replace_original_inputs(self):
        args = decode(canonical(dict(owner=self.owner, plan=self.plan, pins=self.pins)))

        def read(root, archive, owner):
            args["owner"]["freeze"].clear()
            args["pins"].clear()
            args["plan"]["cases"].clear()
            return self.values, self.keys

        self.frozen.side_effect = read
        self.assertEqual(self.verify(**args), {"M06": 19, "M10": 19})

    def test_reopen_by_original_pin_after_replay(self):
        path = self.archives["M10"] / combined.transfer.CAS / self.pins["M10"]
        self.addCleanup(path.write_bytes, path.read_bytes())
        with patch.object(decisions, "replay", side_effect=lambda folder, gate, pin, *args: pin):
            path.write_bytes(final.blob(self.archives["M06"], self.pins["M06"]))
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                self.verify()
            path.unlink()
            with self.assertRaises(final.Missing):
                self.verify()

    def test_both_originals_replayed_silently_and_repeatably_without_release(self):
        def snapshot():
            return {p: digest(p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}

        before = snapshot()
        inputs = canonical([self.owner, self.pins, self.plan])
        with (
            redirect_stdout(StringIO()) as out,
            redirect_stderr(StringIO()) as err,
            patch.object(decisions, "replay", wraps=decisions.replay) as replay,
            patch.object(criteria, "compare", wraps=criteria.compare) as compare,
        ):
            self.assertEqual(self.verify(), {"M06": 19, "M10": 19})
            self.frozen.assert_called_once_with(self.root, self.retained, self.owner)
            self.assertEqual(
                replay.call_args_list,
                [
                    call(
                        self.archives[g],
                        g,
                        self.pins[g],
                        self.values,
                        self.owner["freeze"],
                        self.keys,
                    )
                    for g in GATES
                ],
            )
            self.assertEqual(compare.call_count, 2)
            for gate in GATES:
                report = decode(final.blob(self.archives[gate], self.pins[gate]))
                compare.assert_any_call(gate, report, self.plan)
            self.assertEqual(self.verify(), {"M06": 19, "M10": 19})
        self.assertEqual(out.getvalue() + err.getvalue(), "")
        self.assertEqual(inputs, canonical([self.owner, self.pins, self.plan]))
        self.assertEqual(snapshot(), before)
