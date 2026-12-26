"""Join disposable M22 test signatures and inert archive bytes, never release evidence.

AllReports stubs final.clean, transfer.checked_files, delivery.frozen, serving
and shared replay, security inventory/replay, adversarial.check and the primary
checks of isolation, decisions, canary, recovery, intake and inventory. It blocks
process, network, database and signing calls during the join. The real M22 replay
checks the signed archive. Negative tests guard _publish via reject_before_publication.

An entirely omitted review group permits a partial draft. Here a supplied M22
must be complete before the first draft write.
"""

import shutil
import unittest
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, digest, write_json
from scripts import m18_all_reports_qualification as reports
from scripts import m18_combined_retention as combined
from scripts import m18_review_retention_qualification as review


class ReviewJoin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Own the fixture lifetime without collecting the retention suite.
        class Signed(review.Retention):
            pass

        cls.addClassCleanup(Signed.doClassCleanups)
        Signed.setUpClass()
        cls.original = Signed
        cls.archive = Signed.root / ".runtime/review"
        combined.review.capture(Signed.root, Signed.state, cls.archive, **Signed.args)

    def setUp(self):
        fx = self.fx = reports.AllReports()
        self.addCleanup(fx.doCleanups)
        values = self.original.args["values"]
        # Defer the two fixture builders until the synthetic owners and reports
        # refer to the signed fixture's candidate. Never edit the signed inputs.
        with (
            patch.object(reports.criteria, "REV", values["source_revision"]),
            patch.object(reports.criteria, "SOURCE", values["source_fingerprint"]),
        ):
            with patch.object(fx, "base_archives"), patch.object(fx, "optional_archives"):
                fx.setUp()
            self.bind_candidate()
            fx.base_archives()
            fx.optional_archives()

    def bind_candidate(self):
        fx, args = self.fx, self.original.args
        self.other_reviewer = fx.plan["reviewer_key"]
        fx.values.update(args["values"])
        fx.values["model_sha256"] = fx.values["model_digest"]
        fx.keys.update(args["keys"])
        fx.owner["expected"] = {k: fx.values[k] for k in combined.transfer.IDENTITY}
        _, index, _ = combined.transfer.checked_files.return_value
        index.update(image_id=fx.values["image_id"], policy_reference=fx.values["policy"])
        raw = canonical(index) + b"\n"
        fx.owner["freeze_pin"] = final.retain(fx.archives["serving"], raw)
        final.retain(fx.archives["shared"], raw)
        for name, gates in reports.GROUPS.items():
            if name == "review":
                continue
            for gate in gates:
                report = fx.reports[gate]
                inputs = report["input_digests"]
                inputs.update({k: fx.values[k] for k in inputs.keys() & fx.values.keys()})
                fx.pins[gate] = final.retain(fx.archives[name], canonical(report) + b"\n")

        # Copy only method stubs and retained objects, no source state or signers.
        shutil.copytree(self.original.root / "scripts", fx.root / "scripts")
        fx.archives["review"] = shutil.copytree(self.archive, fx.state / "signed-review")
        self.objects = fx.archives["review"] / combined.transfer.CAS
        fx.pins["M22"] = args["pin"]
        fx.plan["reviewer_key"] = args["reviewer"]
        for name in ("cases", "artifacts"):
            fx.plan[name]["M22"] = args[name]
        fx.args["plan_pin"] = self.write_plan(fx.plan)

    def write_plan(self, plan):
        write_json(self.fx.plan_path, plan)
        return digest(self.fx.plan_path.read_bytes())

    def test_unsigned_inconclusive_report_cannot_stand_in_for_review(self):
        # Match the policy on AllReports' unsigned control to reach the status check.
        control = dict(self.fx.reports["M22"], policy_digest=self.fx.values["policy"])
        pin = final.retain(self.fx.archives["review"], canonical(control) + b"\n")
        self.fx.reject_before_publication(
            final.Missing, "^M22-replay/gate-inconclusive$", review_pin=pin
        )

    def test_partial_review_never_reaches_publication(self):
        for field in ("review_archive", "review_pin"):
            with self.subTest(field=field):
                self.fx.reject_before_publication(
                    final.Invalid, "^combined-partial-group$", **{field: None}
                )

    def test_missing_reviewer_in_repinned_plan_blocks_publication(self):
        plan = self.fx.plan.copy()
        del plan["reviewer_key"]
        self.fx.reject_before_publication(
            final.Invalid, "^combined-reviewer-required$", plan_pin=self.write_plan(plan)
        )

    def test_replaced_reviewer_in_repinned_plan_is_not_the_signer(self):
        plan = dict(self.fx.plan, reviewer_key=self.other_reviewer)
        self.fx.reject_before_publication(
            final.Invalid, "^M22-replay/external-reviewer$", plan_pin=self.write_plan(plan)
        )

    def test_reviewer_cannot_be_the_approver(self):
        plan = dict(self.fx.plan, reviewer_key=self.fx.keys["approver"])
        self.fx.reject_before_publication(
            final.Invalid, "^M22-replay/independent-keys$", plan_pin=self.write_plan(plan)
        )

    def test_other_approver_cannot_verify_the_archived_signatures(self):
        keys = self.fx.keys
        swapped = dict(keys, approver=keys["trust"], trust=keys["approver"])
        self.fx.frozen.return_value = self.fx.values, swapped, None
        self.fx.reject_before_publication(final.Invalid, "^M22-replay/invalid-material$")

    def test_repinned_plan_cannot_replace_either_review_inventory(self):
        for field, reason in (("cases", "case-inventory"), ("artifacts", "artifact-inventory")):
            with self.subTest(field=field):
                entries = self.fx.plan[field]
                plan = self.fx.plan | {field: dict(entries, M22=entries["M21"])}
                self.fx.reject_before_publication(
                    final.Invalid, f"^M22-replay/{reason}$", plan_pin=self.write_plan(plan)
                )

    def test_changed_m22_report_or_packet_behind_original_pin(self):
        for name in (review.PUBLIC, review.PACKET):
            with self.subTest(name=name):
                raw = self.original.files[name]
                path = self.objects / digest(raw)
                path.write_bytes(self.original.files[review.OWNER])
                try:
                    self.fx.reject_before_publication(final.Invalid, "^M22-replay/digest-mismatch$")
                finally:
                    path.write_bytes(raw)

    def test_missing_signed_approval_or_linked_object_has_no_fallback(self):
        for name in (
            review.OWNER,
            combined.review.DECISION + "decision.json",
            review.RUN + "methods.dsse.json",
            review.CAMPAIGN + "report.json",
        ):
            with self.subTest(name=name):
                raw = self.original.files[name]
                pin = final.retain(self.fx.archives["shared"], raw)
                path = self.objects / pin
                path.unlink()
                try:
                    self.fx.reject_before_publication(
                        final.Missing, "^M22-replay/material-missing$"
                    )
                    self.assertFalse(path.exists())
                finally:
                    path.write_bytes(raw)

    def test_signed_fixture_joins_all_22_reports_in_a_non_authorizing_draft(self):
        fx = self.fx
        result = combined.assemble_draft(
            fx.root, fx.archives["serving"], fx.archives["shared"], **fx.args
        )
        draft, receipt = fx.read_draft(result)
        self.assertIs(draft["release_ready"], False)
        self.assertEqual(len(draft["reports"]), 22)
        self.assertEqual(draft["reports"], fx.pins)
        original = digest(self.original.files[review.PUBLIC])
        self.assertEqual(draft["reports"]["M22"], original)
        self.assertEqual(receipt["review_reports"], {"M22": original})
        self.assertEqual(fx.assemble(expected_draft_pin=result["index_sha256"]), result)
