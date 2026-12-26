"""T21: exercise the private join, never M18 acceptance.

CriteriaTests supplies synthetic cases and reports. Archive indexes, signed freeze
verification, primary observations and the clean-source check are controlled.
The real join checks owners, plan, per-archive report bytes, draft and receipt.
M22 stays inconclusive with zero challenges. Only its routing is simulated in the
22-entry draft, and its ordinary reader must reject the same unsigned fixture.
"""

import unittest
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import signing
from mlsecops.contracts import Rejected, canonical, decode, digest, read_json, write_json
from scripts import ci_recovery_campaign_qualification as recovery_fixture
from scripts import m18_combined_retention as combined
from scripts import m18_criteria_qualification as criteria

# Keep the synthetic backup outside the checkout, including on long Windows paths.
ROOT = None
GROUPS = {
    "serving": ("M02", "M03", "M07", "M13", "M14", "M15"),
    "shared": ("M11", "M12"),
    "isolation": ("M01", "M04", "M05", "M20"),
    "adversarial": ("M08", "M09"),
    "repeat": ("M06",),
    "promotion": ("M10",),
    "canary": ("M16",),
    "recovery": ("M17",),
    "inventory": ("M19",),
    "intake": ("M21",),
    "review": ("M22",),
    "security": ("M23",),
}


def tags(names):
    return {name: digest(name.encode()) for name in names}


class AllReports(unittest.TestCase):
    def setUp(self):
        for target in (
            "subprocess.Popen",
            "socket.socket",
            "psycopg.connect",
            "mlsecops.signing.create_key",
            "mlsecops.signing.sign",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(target)))

        fx = criteria.CriteriaTests()
        self.addCleanup(fx.doCleanups)
        with patch.object(criteria, "tempfile") as temp:
            temp.TemporaryDirectory.return_value = TemporaryDirectory(dir=ROOT)
            fx.setUp()
        self.root = fx.state
        self.state = self.root / ".runtime"
        self.output = self.state / combined.DRAFTS
        self.plan = fx.plan
        self.plan["reviewer_key"] = signing.encode64(bytes(range(32)))
        self.plan_path = self.state / "evidence/M18-plan.json"
        write_json(self.plan_path, self.plan)
        self.args = dict(plan_pin=digest(self.plan_path.read_bytes()))

        delivery = combined.transfer.delivery
        source = dict(
            source_revision=criteria.REV,
            source_fingerprint=criteria.SOURCE,
            image_id="sha256:" + digest(b"image"),
        )
        expected = source | tags(delivery.IDENTITY)
        self.values = dict(
            expected,
            model=expected["model_sha256"],
            model_digest=expected["model_sha256"],
            release_subject=expected["subject_sha256"],
            image=source["image_id"],
            policy=digest(b"policy"),
            policy_digest=digest(b"policy"),
        )
        self.keys = {
            role: signing.encode64(bytes([i]) * 32) for i, role in enumerate(signing.ROLES, 1)
        }
        freeze = tags(delivery.FILES)
        index = dict(schema_version=1, **source, freeze=freeze, policy_reference=digest(b"policy"))
        self.reports = fx.reports
        for gate, report in self.reports.items():
            bindings = final.BINDINGS[gate].split()
            report["input_digests"].update(
                {k: self.values[k] for k in bindings if k in self.values}
            )
        # No decision, signature, or claim of any independent observation.
        self.reports["M22"].update(
            status="inconclusive",
            exit_code=2,
            profile="local-cpu",
            redaction_version=1,
            policy_digest=self.values["policy"],
            metrics=dict(checks=1, independent_challenges=0),
            started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:00+00:00",
            residual_risks=["Synthetic routing fixture only. No independent review."],
        )
        self.reports["M22"]["cases"][0].update(status="inconclusive", actual="not-run")
        self.archives = {name: self.state / name for name in GROUPS}
        self.pins = {
            gate: final.retain(self.archives[name], canonical(self.reports[gate]) + b"\n")
            for name, gates in GROUPS.items()
            for gate in gates
        }
        self.assertEqual(set(self.pins), set(final.CHILDREN))
        self.assertEqual(len(set(self.pins.values())), 22)
        six, pair = self.archives["serving"], self.archives["shared"]
        frozen = canonical(index) + b"\n"
        self.owner = dict(
            freeze=freeze,
            freeze_pin=final.retain(six, frozen),
            expected=expected,
            run_owner=dict(criteria.RUN, repository="example/platform"),
        )
        final.retain(pair, frozen)
        self.clean = self.stub(final, "clean")
        self.stub(combined.transfer, "checked_files", ({}, index, None))
        self.frozen = self.stub(delivery, "frozen", (self.values, self.keys, None))
        self.base_archives()
        self.optional_archives()

    def stub(self, module, name, result=None):
        return self.enterContext(patch.object(module, name, autospec=True, return_value=result))

    def group(self, name):
        return {gate: self.pins[gate] for gate in GROUPS[name]}

    def base_archives(self):
        expected = self.owner["expected"]
        proposal = expected["proposal_reference"]
        six, pair = self.group("serving"), self.group("shared")
        private = dict(classification=combined.transfer.CLASSIFICATION, release_ready=False)
        admissions = {
            g: final.retain(self.archives["serving"], g.encode()) for g in combined.primary.GATES
        }
        self.retained = {g: admissions[g] for g in ("M13", "M15")}
        storage = digest(b"storage")
        nodes = [
            dict(namespace=digest(bytes([i])), volume=digest(bytes([i + 3]))) for i in range(3)
        ]
        self.args.update(
            serving_owner=combined.serving.authority(
                **self.owner,
                report_pins=six,
                admission_pins=admissions,
                transitions=[
                    dict(before=nodes[i], after=nodes[i + 1], source_sql=storage) for i in range(2)
                ],
                consumer_storage_pin=storage,
            ),
            shared_owner=combined.shared.authority(
                **self.owner,
                report_pins=pair,
                actual_pin=digest(b"actual"),
                native_pin=digest(b"native"),
            ),
            **tags(("serving_index_pin", "shared_index_pin")),
        )
        self.stub(
            combined.serving,
            "replay",
            dict(
                **private,
                scope=combined.serving.SCOPE,
                receipt=dict(
                    **expected, source_files=self.owner["freeze"], reports=six, release_ready=False
                ),
                replay=dict(
                    scope=combined.primary.SCOPE,
                    source_revision=criteria.REV,
                    proposal_reference=proposal,
                    reports={g: six[g] for g in admissions},
                    retained=self.retained,
                    release_ready=False,
                ),
            ),
        )
        self.shared_reports = {g: dict(report_sha256=pin) for g, pin in pair.items()}
        self.stub(
            combined.shared,
            "replay",
            dict(
                **private,
                scope=combined.shared.SCOPE,
                receipt=dict(
                    actual_sha256=digest(b"actual"),
                    native_sha256=digest(b"native"),
                    proposal_packet=self.owner["freeze"][combined.transfer.delivery.PROPOSAL],
                    proposal_reference=proposal,
                    reports=self.shared_reports,
                    release_ready=False,
                ),
            ),
        )

    def optional_archives(self):
        self.external = {}
        for name, gates in GROUPS.items():
            if name in ("serving", "shared"):
                continue
            self.args[name + "_archive"] = self.archives[name]
            pins = self.group(name)
            if name == "security":
                pins = tags(("index", *combined.security.PIN_FIELDS))
                pins["proposal"] = self.owner["freeze"][combined.transfer.delivery.PROPOSAL]
                pins["report"] = self.pins["M23"]
            elif name in ("canary", "recovery", "intake", "inventory"):
                pins = tags(getattr(combined, name).FIELDS) | {"report": self.pins[gates[0]]}
            if name in ("repeat", "promotion", "review"):
                self.args[name + "_pin"] = self.pins[gates[0]]
            else:
                self.args[name + "_pins"] = pins
            self.external[name + "_reports"] = pins

        # Keep the report-to-gate projections in the production replay wrappers.
        self.isolation = self.stub(combined.isolation, "_verify")
        self.adversarial = self.stub(combined.adversarial, "check")
        self.decisions = self.stub(combined.decisions, "_verify")
        self.stub(combined.security, "case_inventory", self.plan["cases"]["M23"])
        self.security = self.stub(
            combined.security, "replay", dict(report_sha256=self.pins["M23"], release_ready=False)
        )
        self.readers = {
            name: self.stub(getattr(combined, name), "_verify", result)
            for name, result in (
                ("canary", {}),
                ("recovery", recovery_fixture.synthetic_backup(self.archives["recovery"], {})),
                ("intake", None),
                ("inventory", {}),
            )
        }

    def assemble(self, **changes):
        return combined.assemble_draft(
            self.root, self.archives["serving"], self.archives["shared"], **(self.args | changes)
        )

    def test_real_review_refuses_unsigned_inconclusive_fixture(self):
        with self.assertRaisesRegex(final.Missing, "M22-replay/gate-inconclusive"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_substituted_review_reference_disagrees_with_original_receipt(self):
        self.stub(combined.review, "replay", self.group("review"))
        with self.assertRaisesRegex(final.Invalid, "combined-review-receipt"):
            self.assemble(review_pin=self.pins["M21"])
        self.assertFalse(self.output.exists())

    def test_changed_review_bytes_behind_the_same_pin_are_refused(self):
        self.stub(combined.review, "replay", self.group("review"))
        path = self.archives["review"] / combined.transfer.CAS / self.pins["M22"]
        write_json(path, self.reports["M21"])
        with self.assertRaisesRegex(final.Invalid, "digest-mismatch"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_reader_cannot_authorize_release(self):
        self.security.return_value["release_ready"] = True
        with self.assertRaisesRegex(final.Invalid, "combined-security-receipt"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_each_missing_report_blocks_publication_even_with_a_copy_elsewhere(self):
        self.stub(combined.review, "replay", self.group("review"))
        for name, gates in GROUPS.items():
            for gate in gates:
                with self.subTest(gate=gate):
                    archive = self.archives[name]
                    pin = self.pins[gate]
                    raw = final.blob(archive, pin)
                    final.retain(self.state, raw)
                    (archive / combined.transfer.CAS / pin).unlink()
                    try:
                        with self.assertRaisesRegex(final.Missing, "material-missing"):
                            self.assemble()
                        self.assertFalse(self.output.exists())
                    finally:
                        final.retain(archive, raw)

    def test_repinned_shared_report_from_another_candidate_is_refused(self):
        report = self.reports["M12"]
        report["input_digests"]["candidate_reference"] = digest(b"another candidate")
        pin = final.retain(self.archives["shared"], canonical(report) + b"\n")
        self.args["shared_owner"]["report_pins"]["M12"] = pin
        self.shared_reports["M12"]["report_sha256"] = pin
        with self.assertRaisesRegex(final.Invalid, "campaign-inputs"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_repinned_inventory_with_skips_never_writes_a_draft(self):
        report = self.reports["M19"]
        report["metrics"]["skipped_gates"] = 1
        pin = final.retain(self.archives["inventory"], canonical(report) + b"\n")
        self.args["inventory_pins"]["report"] = pin
        with self.assertRaisesRegex(final.Invalid, "^skipped-metrics$"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_other_frozen_candidate_cannot_supply_optional_groups(self):
        other = dict(self.values, candidate_reference=digest(b"another candidate"))
        self.frozen.return_value = other, self.keys, None
        with self.assertRaisesRegex(final.Invalid, "combined-original-identity"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_rehashed_plan_cannot_replace_review_inventories(self):
        self.stub(combined.review, "replay", self.group("review"))
        for field in ("cases", "artifacts"):
            with self.subTest(field=field):
                changed = dict(self.plan[field], M22=digest(b"foreign inventory"))
                write_json(self.plan_path, self.plan | {field: changed})
                with self.assertRaisesRegex(final.Invalid, "combined-plan-" + field):
                    self.assemble(plan_pin=digest(self.plan_path.read_bytes()))
                self.assertFalse(self.output.exists())

    def read_draft(self, result):
        pin = result["index_sha256"]
        draft = decode(final.blob(self.output, pin))
        receipt = read_json(self.output / "receipts" / (pin + ".json"))
        for record in (result, draft, receipt):
            self.assertIs(record["release_ready"], False)
            self.assertEqual(record["status"], "inconclusive")
        self.assertEqual(draft["scope"], "M18-private-index-draft")
        self.assertEqual(draft["plan"], self.args["plan_pin"])
        self.assertEqual(draft["freeze_sha256"], self.owner["freeze_pin"])
        self.assertEqual(draft["proposal_reference"], self.values["proposal_reference"])
        self.assertEqual(draft["retained"], self.retained)
        self.assertFalse((self.state / final.INDEX).exists())
        return draft, receipt

    def test_omitted_review_leaves_exactly_the_other_21_reports(self):
        draft, receipt = self.read_draft(self.assemble(review_archive=None, review_pin=None))
        self.assertEqual(draft["reports"], {g: p for g, p in self.pins.items() if g != "M22"})
        self.assertNotIn("review_reports", receipt)

    def test_external_draft_replay_cannot_create_or_repair_the_private_draft(self):
        self.stub(combined.review, "replay", self.group("review"))
        with self.assertRaisesRegex(final.Invalid, "combined-draft-pin"):
            self.assemble(expected_draft_pin="f" * 64)
        self.assertFalse(self.output.exists())
        result = self.assemble()
        pin = result["index_sha256"]
        self.assertEqual(self.assemble(expected_draft_pin=pin), result)
        receipt = self.output / "receipts" / (pin + ".json")
        receipt.unlink()
        with self.assertRaises(final.Missing):
            self.assemble(expected_draft_pin=pin)
        self.assertFalse(receipt.exists())

    def test_changed_producer_receipt_blocks_draft_before_any_publication(self):
        from scripts.ci_original_security import ARCHIVE_RECEIPT

        self.stub(combined.review, "replay", self.group("review"))
        receipt = self.state / ARCHIVE_RECEIPT
        receipt.write_bytes(b"changed")
        self.reject_before_publication(
            final.Invalid, "digest-mismatch", producer_security_pin=digest(b"original")
        )

    def producer_receipts(self):
        from scripts.ci_original_security import ARCHIVE_RECEIPT
        from scripts.ci_original_statistical import RECEIPT

        self.stub(combined.review, "replay", self.group("review"))
        paths = {
            "producer_security_pin": self.state / ARCHIVE_RECEIPT,
            "producer_statistical_pin": self.state / RECEIPT,
        }
        for name, path in paths.items():
            path.write_bytes(name.encode())
        return paths, tags(paths)

    def reject_before_publication(self, error, reason, **options):
        with (
            patch.object(combined, "_publish", side_effect=AssertionError("premature publication")),
            self.assertRaisesRegex(error, reason),
        ):
            self.assemble(**options)
        self.assertFalse(self.output.exists())

    def controller_receipts(self):
        from scripts import ci_intake_campaign, ci_isolation_campaign

        _, options = self.producer_receipts()
        paths = {
            "isolation": self.state / ci_isolation_campaign.RECEIPT,
            "intake": self.state / ci_intake_campaign.RECEIPT,
        }
        write_json(paths["intake"], dict(report=self.pins["M21"]))
        intake_pin = digest(paths["intake"].read_bytes())
        write_json(paths["isolation"], dict(intake_pin=intake_pin))
        options["producer_controller_pins"] = dict(
            isolation=digest(paths["isolation"].read_bytes()), intake=intake_pin
        )
        return paths, options

    def decision_receipt(self, *, include_inventory=False):
        from scripts import ci_decision_campaign

        _, options = self.controller_receipts()
        del self.args["review_archive"], self.args["review_pin"]
        if not include_inventory:
            del self.args["inventory_archive"], self.args["inventory_pins"]
        path = self.state / ci_decision_campaign.RECEIPT
        write_json(path, dict(pins=self.group("repeat") | self.group("promotion")))
        options["producer_decision_pin"] = digest(path.read_bytes())
        return path, options

    def inventory_receipt(self):
        decision, options = self.decision_receipt(include_inventory=True)
        path = self.state / "evidence/ci-original-inventory-archive.private.json"
        write_json(path, dict(pins=self.args["inventory_pins"]))
        options["producer_inventory_pin"] = digest(path.read_bytes())
        return decision, path, options

    def join_inputs(self):
        _, inventory, options = self.inventory_receipt()
        self.args.update(review_archive=self.archives["review"], review_pin=self.pins["M22"])
        options["producer_join_pin"] = digest(b"join")
        try:
            import scripts.ci_original_review as ci_original_review
        except ModuleNotFoundError as error:
            # The reader can be integrated separately. Enforce its two-argument contract.
            self.assertEqual(error.name, "scripts.ci_original_review")
            ci_original_review = SimpleNamespace(recheck=lambda runtime, pin: None)
            self.enterContext(patch("scripts.ci_original_review", ci_original_review, create=True))
        return inventory, options, self.stub(ci_original_review, "recheck")

    def test_join_pin_is_validated_before_reading_inputs(self):
        _, options, recheck = self.join_inputs()
        with patch.object(combined, "_owners", side_effect=AssertionError("premature read")):
            for bad in (False, "", "a" * 63, "A" * 64, "../other"):
                with self.subTest(bad=bad):
                    self.reject_before_publication(
                        Rejected,
                        "storage_object_id_invalid",
                        **dict(options, producer_join_pin=bad),
                    )
        recheck.assert_not_called()

    def test_join_pin_requires_inventory_and_review_before_reading_inputs(self):
        _, options, recheck = self.join_inputs()
        with patch.object(final, "pinned", side_effect=AssertionError("premature read")):
            self.check_decision_dependencies(options)
            for missing, dependency in (
                (dict(producer_decision_pin=None), "inventory"),
                (dict(inventory_archive=None, inventory_pins=None), "inventory"),
                (dict(producer_inventory_pin=None), "join"),
                (dict(review_archive=None, review_pin=None), "join"),
            ):
                with self.subTest(missing=missing):
                    self.reject_before_publication(
                        final.Invalid,
                        "combined-missing-producer-" + dependency,
                        **(options | missing),
                    )
            for name in ("review_archive", "review_pin"):
                with self.subTest(missing=name):
                    self.reject_before_publication(
                        final.Invalid, "combined-partial-group", **options, **{name: None}
                    )
        combined.serving.replay.assert_not_called()
        recheck.assert_not_called()

    def test_join_loss_or_replacement_after_inventory_check_blocks_publication(self):
        inventory, options, recheck = self.join_inputs()
        pinned = final.pinned

        def change_join(path, *args, **kwargs):
            raw = pinned(path, *args, **kwargs)
            if path == inventory:
                recheck.side_effect = error(reason)
            return raw

        for error, reason in (
            (final.Missing, "material-missing"),
            (final.Invalid, "digest-mismatch"),
        ):
            with (
                self.subTest(reason=reason),
                patch.object(final, "pinned", side_effect=change_join),
            ):
                recheck.reset_mock()
                recheck.side_effect = None
                self.reject_before_publication(error, reason, **options)
                recheck.assert_called_once_with(self.state, options["producer_join_pin"])

    def test_join_recheck_must_return_none(self):
        _, options, recheck = self.join_inputs()
        for response in (False, True):
            with self.subTest(response=response):
                recheck.return_value = response
                self.reject_before_publication(final.Invalid, "combined-join-recheck", **options)

    def test_join_pin_requires_all_children_even_if_an_archive_projects_no_reports(self):
        _, options, _ = self.join_inputs()
        with patch.object(combined.inventory, "replay", autospec=True, return_value={}):
            self.reject_before_publication(Rejected, "unexpected_fields", **options)

    def test_join_pin_cannot_replace_the_pinned_review(self):
        _, options, recheck = self.join_inputs()
        self.reject_before_publication(
            final.Invalid, "combined-review-receipt", **options, review_pin=self.pins["M21"]
        )
        recheck.assert_not_called()

    def test_join_pin_preserves_the_private_22_report_draft_and_legacy_review(self):
        _, options, recheck = self.join_inputs()
        pin = options["producer_join_pin"]
        result = self.assemble(**options)
        recheck.assert_called_once_with(self.state, pin)
        combined.review.replay.assert_called_once()
        draft, receipt = self.read_draft(result)
        self.assertEqual(len(draft["reports"]), 22)
        self.assertEqual(draft["reports"], self.pins)
        self.assertEqual(receipt["review_reports"], self.group("review"))
        self.assertNotIn(pin.encode(), canonical([result, draft, receipt]))

        # Re-reading via review_pin alone must verify the same draft and receipt bytes.
        expected = result["index_sha256"]
        self.assertEqual(self.assemble(expected_draft_pin=expected), result)
        recheck.assert_called_once_with(self.state, pin)
        recheck.reset_mock()
        self.assertEqual(self.assemble(expected_draft_pin=expected, **options), result)
        recheck.assert_called_once_with(self.state, pin)

    def test_inventory_pin_is_validated_before_reading_inputs(self):
        _, _, options = self.inventory_receipt()
        with patch.object(final, "pinned", side_effect=AssertionError("premature read")):
            for bad in (False, "", "a" * 63, "A" * 64, "../other"):
                with self.subTest(bad=bad):
                    self.reject_before_publication(
                        Rejected,
                        "storage_object_id_invalid",
                        **dict(options, producer_inventory_pin=bad),
                    )
        combined.serving.replay.assert_not_called()

    def test_inventory_pin_requires_decision_and_complete_inventory_before_reading_inputs(self):
        _, _, options = self.inventory_receipt()
        with patch.object(final, "pinned", side_effect=AssertionError("premature read")):
            self.check_decision_dependencies(options)
            for missing in (
                dict(producer_decision_pin=None),
                dict(inventory_archive=None, inventory_pins=None),
            ):
                with self.subTest(missing=missing):
                    self.reject_before_publication(
                        final.Invalid, "combined-missing-producer-inventory", **(options | missing)
                    )
            for name in ("inventory_archive", "inventory_pins"):
                with self.subTest(missing=name):
                    self.reject_before_publication(
                        final.Invalid, "combined-partial-group", **options, **{name: None}
                    )
        combined.serving.replay.assert_not_called()

    def test_foreign_inventory_pin_blocks_first_write(self):
        _, _, options = self.inventory_receipt()
        self.reject_before_publication(
            final.Invalid,
            "digest-mismatch",
            **dict(options, producer_inventory_pin=digest(b"foreign inventory")),
        )

    def test_inventory_receipt_loss_during_replay_blocks_first_write(self):
        _, path, options = self.inventory_receipt()

        def remove(*args, **kwargs):
            path.unlink()
            return {}

        self.readers["inventory"].side_effect = remove
        self.reject_before_publication(final.Missing, "material-missing", **options)
        self.clean.assert_called_once()

    def test_inventory_receipt_replacement_after_decision_check_blocks_first_write(self):
        decision, path, options = self.inventory_receipt()
        pinned = final.pinned

        def replace(target, *args, **kwargs):
            raw = pinned(target, *args, **kwargs)
            if target == decision:
                path.write_bytes(b"changed")
            return raw

        with patch.object(final, "pinned", side_effect=replace):
            self.reject_before_publication(final.Invalid, "digest-mismatch", **options)

    def test_inventory_originals_preserve_exactly_21_reports_and_legacy_format(self):
        _, path, options = self.inventory_receipt()
        pin = options["producer_inventory_pin"]
        with patch.object(final, "pinned", wraps=final.pinned) as checked:
            result = self.assemble(**options)
        checked.assert_any_call(path, pin)
        self.readers["inventory"].assert_called_once()
        draft, receipt = self.read_draft(result)
        self.assertEqual(len(draft["reports"]), 21)
        self.assertEqual(draft["reports"], {g: p for g, p in self.pins.items() if g != "M22"})
        self.assertEqual(receipt["inventory_reports"], self.args["inventory_pins"])
        self.assertNotIn("review_reports", receipt)
        self.assertNotIn(pin.encode(), canonical([result, draft, receipt]))
        self.assertEqual(self.assemble(**options), result)
        self.assertEqual(self.assemble(expected_draft_pin=result["index_sha256"]), result)

    def test_decision_pin_is_validated_before_reading_inputs(self):
        _, options = self.decision_receipt()
        with patch.object(final, "pinned", side_effect=AssertionError("premature read")):
            for bad in (False, "", "a" * 63, "A" * 64, "../other"):
                with self.subTest(bad=bad):
                    self.reject_before_publication(
                        Rejected,
                        "storage_object_id_invalid",
                        **dict(options, producer_decision_pin=bad),
                    )
        combined.serving.replay.assert_not_called()

    def test_decision_pin_requires_controller_and_all_eight_groups_before_replay(self):
        _, options = self.decision_receipt()
        self.check_decision_dependencies(options)

    def check_decision_dependencies(self, options):
        for name in (
            "producer_controller_pins",
            "producer_security_pin",
            "producer_statistical_pin",
        ):
            with self.subTest(missing=name):
                self.reject_before_publication(
                    final.Invalid, "combined-missing-producer-", **(options | {name: None})
                )
        for name in (
            "security",
            "adversarial",
            "isolation",
            "intake",
            "canary",
            "recovery",
            "repeat",
            "promotion",
        ):
            with self.subTest(missing=name):
                suffix = "_pin" if name in ("repeat", "promotion") else "_pins"
                removed = {name + "_archive": None, name + suffix: None}
                self.reject_before_publication(
                    final.Invalid, "combined-missing-producer-", **options, **removed
                )
        for name in ("repeat_archive", "repeat_pin", "promotion_archive", "promotion_pin"):
            with self.subTest(missing=name):
                self.reject_before_publication(
                    final.Invalid, "combined-partial-group", **options, **{name: None}
                )
        combined.serving.replay.assert_not_called()

    def test_decision_receipt_loss_during_promotion_replay_blocks_first_write(self):
        path, options = self.decision_receipt()

        def remove(gate, *_):
            if gate == "M10":
                path.unlink()

        self.decisions.side_effect = remove
        self.reject_before_publication(final.Missing, "material-missing", **options)
        self.clean.assert_called_once()

    def test_decision_receipt_replacement_at_last_controller_check_blocks_first_write(self):
        from scripts import ci_original_controller

        path, options = self.decision_receipt()
        check = ci_original_controller.check_receipts

        def replace(state, pins):
            check(state, pins)
            path.write_bytes(b"changed")

        with patch.object(ci_original_controller, "check_receipts", side_effect=replace):
            self.reject_before_publication(final.Invalid, "digest-mismatch", **options)

    def test_decision_originals_preserve_exactly_20_reports_and_legacy_format(self):
        path, options = self.decision_receipt()
        pin = options["producer_decision_pin"]
        with patch.object(final, "pinned", wraps=final.pinned) as checked:
            result = self.assemble(**options)
        checked.assert_any_call(path, pin)
        self.assertCountEqual([c.args[0] for c in self.decisions.call_args_list], ("M06", "M10"))
        draft, receipt = self.read_draft(result)
        expected = {g: p for g, p in self.pins.items() if g not in ("M19", "M22")}
        self.assertEqual(len(draft["reports"]), 20)
        self.assertEqual(draft["reports"], expected)
        self.assertNotIn(pin.encode(), canonical([result, draft, receipt]))
        self.assertEqual(self.assemble(expected_draft_pin=result["index_sha256"]), result)

    def test_controller_pins_require_an_exact_valid_pair_before_replay(self):
        _, options = self.producer_receipts()
        pair = tags(("isolation", "intake"))
        partial = [{k: v} for k, v in pair.items()]
        for bad in ([], {}, *partial, dict(pair, extra=digest(b"x"))):
            with self.subTest(bad=bad):
                self.reject_before_publication(
                    Rejected, "unexpected_fields", **options, producer_controller_pins=bad
                )
        for name in pair:
            for bad in (None, "a" * 63, "A" * 64):
                with self.subTest(name=name, bad=bad):
                    self.reject_before_publication(
                        Rejected,
                        "storage_object_id_invalid",
                        **options,
                        producer_controller_pins=pair | {name: bad},
                    )
        combined.serving.replay.assert_not_called()

    def test_controller_pins_require_both_producer_pins_and_all_six_groups(self):
        _, options = self.controller_receipts()
        for name in ("producer_security_pin", "producer_statistical_pin"):
            with self.subTest(missing=name):
                self.reject_before_publication(
                    final.Invalid, "combined-missing-producer-", **(options | {name: None})
                )
        for name in ("security", "adversarial", "isolation", "intake", "canary", "recovery"):
            with self.subTest(missing=name):
                removed = {name + "_archive": None, name + "_pins": None}
                self.reject_before_publication(
                    final.Invalid, "combined-missing-producer-", **options, **removed
                )
        combined.serving.replay.assert_not_called()

    def test_controller_foreign_pins_block_first_write(self):
        _, options = self.controller_receipts()
        pair = options["producer_controller_pins"]
        for name, reason in (("isolation", "digest-mismatch"), ("intake", "controller-link")):
            with self.subTest(name=name):
                changed = dict(options, producer_controller_pins=pair | {name: digest(b"other")})
                self.reject_before_publication(final.Invalid, reason, **changed)

    def test_controller_matching_hashes_cannot_replace_the_m05_to_m21_link(self):
        paths, options = self.controller_receipts()
        write_json(paths["isolation"], dict(intake_pin=digest(b"another intake")))
        options["producer_controller_pins"]["isolation"] = digest(paths["isolation"].read_bytes())
        self.reject_before_publication(final.Invalid, "controller-link", **options)

    def test_controller_receipt_replacement_after_replay_blocks_first_write(self):
        paths, options = self.controller_receipts()
        for name, path in paths.items():
            with self.subTest(name=name):
                original = path.read_bytes()
                self.clean.side_effect = lambda *args, target=path: write_json(
                    target, dict(read_json(target), changed=True)
                )
                self.reject_before_publication(final.Invalid, "digest-mismatch", **options)
                path.write_bytes(original)

    def test_controller_caller_cannot_repin_a_replacement_during_replay(self):
        paths, options = self.controller_receipts()
        pair = options["producer_controller_pins"]

        def replace(*args):
            write_json(paths["intake"], dict(report=digest(b"other")))
            pair["intake"] = digest(paths["intake"].read_bytes())
            write_json(paths["isolation"], dict(intake_pin=pair["intake"]))
            pair["isolation"] = digest(paths["isolation"].read_bytes())

        self.isolation.side_effect = replace
        self.reject_before_publication(final.Invalid, "digest-mismatch", **options)
        self.isolation.assert_called_once()

    def test_controller_originals_preserve_the_exact_18_reports_and_legacy_format(self):
        from scripts import ci_original_controller

        _, options = self.controller_receipts()
        for name in ("repeat", "promotion", "inventory", "review"):
            del self.args[name + "_archive"]
            del self.args[name + ("_pins" if name == "inventory" else "_pin")]
        pair = options["producer_controller_pins"]
        with patch.object(
            ci_original_controller, "check_receipts", wraps=ci_original_controller.check_receipts
        ) as checked:
            result = self.assemble(**options)
        checked.assert_called_once_with(self.state, pair)
        self.assertIsNot(checked.call_args.args[1], pair)
        draft, receipt = self.read_draft(result)
        excluded = {"M06", "M10", "M19", "M22"}
        expected = {g: p for g, p in self.pins.items() if g not in excluded}
        self.assertEqual(draft["reports"], expected)
        for pin in pair.values():
            self.assertNotIn(pin.encode(), canonical([result, draft, receipt]))
        self.assertEqual(self.assemble(expected_draft_pin=result["index_sha256"]), result)

    def test_statistical_pin_requires_security_pin_and_both_archive_groups(self):
        _, pins = self.producer_receipts()
        for missing, changes in (
            ("security", dict(producer_security_pin=None)),
            ("security", dict(security_archive=None, security_pins=None)),
            ("statistical", dict(adversarial_archive=None, adversarial_pins=None)),
        ):
            with self.subTest(changes=changes):
                self.reject_before_publication(
                    final.Invalid, "combined-missing-producer-" + missing, **(pins | changes)
                )

    def test_each_producer_receipt_requires_a_valid_external_pin_and_original_file(self):
        paths, pins = self.producer_receipts()
        for name, path in paths.items():
            with self.subTest(name=name):
                self.reject_before_publication(
                    Rejected, "storage_object_id_invalid", **(pins | {name: ""})
                )
                self.reject_before_publication(
                    final.Invalid, "digest-mismatch", **(pins | {name: digest(b"foreign")})
                )
                path.unlink()
                self.reject_before_publication(final.Missing, "material-missing", **pins)
                path.write_bytes(name.encode())

    def test_replacement_of_either_producer_receipt_after_replay_blocks_first_write(self):
        paths, pins = self.producer_receipts()
        for name, path in paths.items():
            with self.subTest(name=name):
                self.clean.side_effect = lambda *args, target=path: target.write_bytes(b"changed")
                self.reject_before_publication(final.Invalid, "digest-mismatch", **pins)
                path.write_bytes(name.encode())

    def test_both_producer_pins_verify_originals_without_changing_the_draft_or_receipt(self):
        paths, pins = self.producer_receipts()
        with patch.object(final, "pinned", wraps=final.pinned) as checked:
            result = self.assemble(**pins)
        for name, path in paths.items():
            checked.assert_any_call(path, pins[name])
        draft, receipt = self.read_draft(result)
        self.assertEqual(draft["reports"], self.pins)
        for pin in pins.values():
            self.assertNotIn(pin.encode(), canonical([result, draft, receipt]))
        self.assertEqual(self.assemble(expected_draft_pin=result["index_sha256"]), result)

    def test_security_pin_alone_still_works_without_statistical_archive_or_receipt(self):
        paths, pins = self.producer_receipts()
        paths["producer_statistical_pin"].unlink()
        result = self.assemble(
            producer_security_pin=pins["producer_security_pin"],
            adversarial_archive=None,
            adversarial_pins=None,
        )
        draft, receipt = self.read_draft(result)
        self.assertEqual(draft["reports"]["M23"], self.pins["M23"])
        self.assertNotIn("adversarial_reports", receipt)

    def test_all_22_reports_survive_one_private_join(self):
        review = self.stub(combined.review, "replay", self.group("review"))
        result = self.assemble()
        draft, receipt = self.read_draft(result)
        self.assertEqual(draft["reports"], self.pins)
        self.assertEqual(
            receipt,
            dict(
                **result,
                serving_index_sha256=self.args["serving_index_pin"],
                shared_index_sha256=self.args["shared_index_pin"],
                plan_sha256=self.args["plan_pin"],
                **self.external,
            ),
        )
        review.assert_called_once_with(
            self.root,
            self.archives["review"],
            pin=self.pins["M22"],
            values=self.values,
            keys=self.keys,
            reviewer=self.plan["reviewer_key"],
            cases=self.plan["cases"]["M22"],
            artifacts=self.plan["artifacts"]["M22"],
        )
        self.clean.assert_called_once_with(self.root, criteria.REV, criteria.SOURCE)
        self.isolation.assert_called_once()
        self.security.assert_called_once()
        self.assertCountEqual([c.args[1] for c in self.adversarial.call_args_list], ("M08", "M09"))
        self.assertCountEqual([c.args[0] for c in self.decisions.call_args_list], ("M06", "M10"))
        for name, reader in self.readers.items():
            reader.assert_called_once()
            self.assertEqual(reader.call_args.kwargs["pins"], self.args[name + "_pins"])
            self.assertEqual(reader.call_args.kwargs["values"], self.values)
            for key in ("freeze", "run_owner"):
                self.assertEqual(reader.call_args.kwargs[key], self.owner[key])
