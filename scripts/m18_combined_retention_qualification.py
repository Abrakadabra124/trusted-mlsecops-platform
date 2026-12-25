"""Refusal first. Signed fixture, two private archives, no live infrastructure."""

import copy
import io
import shutil
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import intake_gate, signing
from mlsecops.contracts import (
    Rejected,
    atomic_write,
    bounded_read,
    canonical,
    decode,
    digest,
    write_json,
)
from scripts import ci_serving_retention as serving
from scripts import ci_serving_retention_qualification as six
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_adversarial_retention as adversarial
from scripts import m18_adversarial_retention_qualification as adversarial_fixtures
from scripts import m18_combined_retention as combined
from scripts import m18_security_retention_qualification as security_fixtures
from scripts import m18_shared_retention as shared
from scripts import m18_shared_retention_qualification as pair

ROOT = Path(__file__).resolve().parents[1]
COMMON = ("freeze_pin", "freeze", "expected", "run_owner")


class SecurityFragment(unittest.TestCase):
    """Use M23's own signed fixture. Its proposal differs from the serving fixture."""

    @classmethod
    def setUpClass(cls):
        security_fixtures.RetentionContract.setUpClass()
        cls.addClassCleanup(security_fixtures.RetentionContract.doClassCleanups)

    def test_external_index_owner_freeze_and_case_inventory_are_required(self):
        fx = security_fixtures.RetentionContract()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        pins = dict(fx.pins, index=fx.collect()["index_sha256"])
        archive = fx.state / combined.security.ARCHIVE
        owner = dict(
            freeze=fx.freeze.copy(),
            run_owner=dict(
                run_id=int(fx.owner["GITHUB_RUN_ID"]),
                run_attempt=int(fx.owner["GITHUB_RUN_ATTEMPT"]),
            ),
        )
        self.enterContext(
            patch.object(combined.security, "case_inventory", return_value=fx.expected_cases)
        )

        def replay(external=pins, source=owner, cases=fx.expected_cases):
            return combined._security_report(ROOT, archive, external, fx.values, source, cases)

        self.assertEqual(replay(), {"M23": pins["report"]})
        for name in owner["freeze"]:
            other = copy.deepcopy(owner)
            other["freeze"][name] = digest(b"other frozen file")
            with self.subTest(frozen=name), self.assertRaises(Rejected):
                replay(source=other)
        for key in pins:
            with self.subTest(key=key), self.assertRaises(Rejected):
                replay(external=pins | {key: digest(b"foreign")})
        for key in ("run_id", "run_attempt"):
            other = copy.deepcopy(owner)
            other["run_owner"][key] += 1
            with self.subTest(key=key), self.assertRaises(Rejected):
                replay(source=other)
        with self.assertRaises(Rejected):
            replay(cases=digest(b"foreign cases"))


class CombinedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        six.ServingExportTests.setUpClass()
        cls.addClassCleanup(six.ServingExportTests.doClassCleanups)
        fx = six.ServingExportTests()
        cls.addClassCleanup(fx.doCleanups)
        create_key, sign = signing.create_key, signing.sign
        fx.setUp()
        cls.root, cls.six = fx.root, fx.destination
        cls.frozen_values = copy.deepcopy(fx.fx.values)
        # Retain this controlled producer's signed denial and its separate successful
        # control before the fixture deletes the source. The performance fixture adds
        # a campaign id to the original proposal file when creating the freeze.
        cls.promotion_report = copy.deepcopy(fx.fx.reports["M10"])
        cls.promotion_packet = decode(
            final.blob(fx.state, cls.promotion_report["artifact_hashes"]["promotion_primary"])
        )
        cls.promotion_packet["input_files"] = copy.deepcopy(fx.owner["freeze"])
        cls.runtime = cls.root / ".runtime"
        cls.pair = cls.runtime / "shared-archive"
        cls.output = cls.runtime / "m18-combined-drafts"
        # The shared fixture records run 123456. Choose it before either export.
        fx.owner["run_owner"]["run_id"] = 123456
        cls.six_result = fx.retain()
        cls.plan_path, _ = fx.draft_plan()
        plan = decode(bounded_read(cls.plan_path))

        # Build a separate consumer from the very same signed closure. In particular,
        # the fixtures can use overlapping campaign paths without sharing mutable files.
        other = pair.SharedRetentionTests()
        other.fx, other.root, other.state = fx, cls.root, cls.runtime / "second-consumer"
        other.pins = copy.deepcopy({k: fx.owner[k] for k in COMMON})
        files, _, _ = transfer.checked_files(
            lambda name, limit: bounded_read(fx.state / name, limit),
            **{k: other.pins[k] for k in ("freeze_pin", "freeze", "expected")},
        )
        for name, raw in files.items():
            atomic_write(other.state / name, raw)
        for name in ("uv.lock", "pyproject.toml", ".python-version", "Dockerfile"):
            shutil.copyfile(ROOT / name, cls.root / name)
        for name in pair.method_maps(ROOT)[1]:
            if name != "data.lock":
                shutil.copyfile(ROOT / name, cls.root / name)
        for module in intake_gate.CONTRACT_FILES:
            name = Path("scripts") / (module + ".py")
            (cls.root / "scripts").mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, cls.root / name)
        # M11 measures all Python files. Prepare the complete fixture before sealing it.
        for gate in adversarial.NAMES:
            for name in adversarial.contract_manifest(ROOT, gate):
                rel = Path("scripts") / name if gate == "M08" else Path(name)
                target = cls.root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists():
                    shutil.copyfile(ROOT / rel, target)
        # Only the synthetic producer signs its original permit. The fixture blocks
        # key creation, signatures and subprocesses during all archival operations.
        with patch.object(signing, "create_key", create_key), patch.object(signing, "sign", sign):
            other.build()
        for gate in ("M11", "M12"):
            report = decode(bounded_read(other.state / f"evidence/{gate}.json"))
            plan["cases"][gate] = digest(canonical(sorted(c["id"] for c in report["cases"])))
            plan["artifacts"][gate] = digest(canonical(sorted(report["artifact_hashes"])))
        write_json(cls.plan_path, plan)
        cls.plan = bounded_read(cls.plan_path)
        pin = shared.retain(cls.root, other.state, cls.pair, **other.pins)
        cls.args = dict(
            serving_owner=fx.owner,
            shared_owner=other.pins,
            serving_index_pin=cls.six_result.pop("index_pin"),
            shared_index_pin=pin,
            plan_pin=digest(cls.plan),
        )
        shutil.rmtree(fx.state)
        shutil.rmtree(other.state)
        cls.pair_result = shared.replay(cls.root, cls.pair, index_pin=pin, **other.pins)
        cls.final_path = cls.runtime / final.INDEX
        cls.final_path.write_bytes(b"existing final M18")
        cls.previous = cls.runtime / serving.DRAFTS / "existing"
        atomic_write(cls.previous, b"existing six-gate draft")

    def setUp(self):
        self.addCleanup(self.plan_path.write_bytes, self.plan)
        self.addCleanup(self.cleanup_draft)

    def cleanup_draft(self):
        if self.output.exists():
            shutil.rmtree(self.output)
        self.assertEqual(self.final_path.read_bytes(), b"existing final M18")
        self.assertEqual(self.previous.read_bytes(), b"existing six-gate draft")
        self.assertFalse(list(self.runtime.glob("*-replay-*")))
        self.assertFalse(list(self.runtime.glob("serving-reader-*")))

    def assemble(self, **changes):
        return combined.assemble_draft(self.root, self.six, self.pair, **(self.args | changes))

    @contextmanager
    def replay_results(self):
        # Isolate the join from expensive archive I/O in mutation tests only.
        with (
            patch.object(serving, "replay", return_value=copy.deepcopy(self.six_result)) as left,
            patch.object(shared, "replay", return_value=copy.deepcopy(self.pair_result)) as right,
        ):
            yield left, right

    def test_reject_mixed_frozen_inputs_identity_and_run_before_replay(self):
        with self.replay_results() as (left, right):
            for field in COMMON:
                original = self.args["shared_owner"][field]
                for key in original if isinstance(original, dict) else [None]:
                    owner = copy.deepcopy(self.args["shared_owner"])
                    if key is None:
                        owner[field] = "f" * 64
                    else:
                        owner[field][key] = {
                            "repository": "example/other",
                            "producer_job": "other",
                            "run_id": 321,
                            "run_attempt": 2,
                            "source_revision": "e" * 40,
                            "image_id": "sha256:" + "e" * 64,
                        }.get(key, digest(b"foreign"))
                    with self.subTest(field=field, key=key), self.assertRaises(Rejected):
                        self.assemble(shared_owner=owner)
            left.assert_not_called()
            right.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_matching_invalid_owners_are_refused_before_plan_or_environment(self):
        left, right = self.args["serving_owner"], self.args["shared_owner"]
        run = left["run_owner"]
        with (
            patch.object(transfer.delivery, "os", None),
            patch.object(final, "pinned", side_effect=AssertionError("unexpected read")),
        ):
            for field, value in (
                ("freeze", None),
                ("run_owner", dict(run, run_attempt=True)),
                ("run_owner", dict(run, run_id=0)),
            ):
                with self.subTest(field=field, value=value), self.assertRaises(Rejected):
                    self.assemble(
                        serving_owner=left | {field: value}, shared_owner=right | {field: value}
                    )
        self.assertFalse(self.output.exists())

    def test_repinned_indexes_cannot_move_original_shared_observations_to_another_attempt(self):
        # Both external owners and both indexes agree. The original M11/M12 runner does not.
        args = copy.deepcopy(self.args)
        with TemporaryDirectory(dir=self.runtime) as tmp:
            for role, source in (("serving", self.six), ("shared", self.pair)):
                archive = shutil.copytree(source, Path(tmp) / role)
                args[role + "_archive"] = archive
                owner = args[role + "_owner"]
                owner["run_owner"]["run_attempt"] += 1
                key = role + "_index_pin"
                index = decode(final.blob(archive, args[key]))
                record = index["authority"] if role == "serving" else index
                record["run_owner"] = owner["run_owner"]
                (archive / transfer.CAS / args[key]).unlink()
                args[key] = final.retain(archive, canonical(index) + b"\n")
            with self.assertRaisesRegex(Rejected, "^shared-run-attempt$"):
                combined.assemble_draft(self.root, **args)
        self.assertFalse(self.output.exists())

    def test_original_indexes_and_external_owners_are_mandatory(self):
        for role, field in (("shared", "native_pin"), ("serving", "consumer_storage_pin")):
            key = role + "_owner"
            owner = copy.deepcopy(self.args[key])
            owner[field] = digest(b"foreign")
            with self.subTest(role=role), self.assertRaises(Rejected):
                self.assemble(**{key: owner})
            with self.assertRaises(Rejected):
                self.assemble(**{role + "_index_pin": digest(b"wrong index")})
        with self.assertRaises(Rejected):
            self.assemble(plan_pin=digest(b"wrong plan"))
        self.assertFalse(self.output.exists())

    def test_missing_original_preimages_cannot_fall_back_to_other_archive(self):
        for directory in (self.six, self.pair):
            # The signed proposal exists in both archives. Each must verify its own copy.
            pin = self.args["serving_owner"]["expected"]["proposal_reference"]
            path = directory / transfer.CAS / pin
            raw = bounded_read(path)
            try:
                path.unlink()
                with self.subTest(archive=directory.name), self.assertRaises((Rejected, OSError)):
                    self.assemble()
            finally:
                atomic_write(path, raw)
        self.assertFalse(self.output.exists())

    @contextmanager
    def _repinned_m12(self, **changes):
        with TemporaryDirectory(dir=self.runtime) as name:
            archive = shutil.copytree(self.pair, Path(name) / "copy")
            owner = copy.deepcopy(self.args["shared_owner"])
            old_index = self.args["shared_index_pin"]
            old_report = owner["report_pins"]["M12"]
            index = decode(final.blob(archive, old_index))
            report = decode(final.blob(archive, old_report))
            raw = canonical(report | changes) + b"\n"
            pin = final.retain(archive, raw)
            owner["report_pins"]["M12"] = pin
            index["report_pins"]["M12"] = pin
            index["files"]["evidence/M12.json"] = pin
            del index["objects"][old_report]
            index["objects"][pin] = len(raw)
            for ref in (old_index, old_report):
                (archive / transfer.CAS / ref).unlink()
            index_pin = final.retain(archive, canonical(index) + b"\n")
            args = self.args | dict(shared_owner=owner, shared_index_pin=index_pin)
            yield archive, args

    def test_repinned_m12_cannot_grant_release_authority(self):
        # A self-consistent set of hashes cannot change the allowed report mode.
        with self._repinned_m12(release_ready=True) as (archive, args):
            with (
                patch.object(serving, "replay", return_value=self.six_result),
                patch.object(shared, "replay", wraps=shared.replay) as reader,
                self.assertRaisesRegex(Rejected, "performance_delivery_binding"),
            ):
                combined.assemble_draft(self.root, self.six, archive, **args)
            reader.assert_called_once()
        self.assertFalse(self.output.exists())

    def test_repinned_m12_incomplete_metrics_block_draft(self):
        pin = self.args["shared_owner"]["report_pins"]["M12"]
        metrics = decode(final.blob(self.pair, pin))["metrics"]
        for field, value in (("checks", metrics["checks"] - 1), ("skipped_cases", 1)):
            with (
                self.subTest(metric=field),
                self._repinned_m12(metrics=metrics | {field: value}) as (archive, args),
            ):
                with self.assertRaises(Rejected) as refusal:
                    combined.assemble_draft(self.root, self.six, archive, **args)
                reason = "shared-retention-cases" if field == "checks" else "skipped-metrics"
                self.assertEqual(str(refusal.exception), reason)
        self.assertFalse(self.output.exists())

    def test_plan_covers_all_eight_gates_and_exact_negative_outcomes(self):
        with self.replay_results():
            for field, gates in (
                ("cases", ("M02", "M03", "M07", "M11", "M12", "M13", "M14", "M15")),
                ("artifacts", ("M07", "M11", "M12", "M15")),
                ("rejections", ("M02", "M03")),
            ):
                for gate in gates:
                    plan = decode(self.plan)
                    plan[field][gate] = digest(b"foreign inventory")
                    write_json(self.plan_path, plan)
                    with self.subTest(field=field, gate=gate), self.assertRaises(Rejected):
                        self.assemble(plan_pin=digest(bounded_read(self.plan_path)))
            plan = decode(self.plan)
            del plan["cases"]["M23"]
            write_json(self.plan_path, plan)
            with self.assertRaises(Rejected):
                self.assemble(plan_pin=digest(bounded_read(self.plan_path)))
        self.assertFalse(self.output.exists())

    def test_no_overlapping_archives_or_draft_destination(self):
        with self.replay_results() as (left, right):
            for a, b in (
                (self.six, self.six),
                (self.pair / "nested", self.pair),
                (self.output, self.pair),
                (self.six, self.output / "nested"),
                (self.six, self.root / "outside"),
                (self.runtime / ".." / ".runtime" / "alias", self.pair),
            ):
                with self.subTest(a=a.name, b=b.name), self.assertRaises(Rejected):
                    combined.assemble_draft(self.root, a, b, **self.args)
            left.assert_not_called()
            right.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_security_join_refuses_partial_or_overlapping_inputs_and_foreign_plan(self):
        owner = self.args["serving_owner"]
        pins = dict.fromkeys(("index", *combined.security.PIN_FIELDS), digest(b"foreign"))
        pins["proposal"] = owner["freeze"][transfer.delivery.PROPOSAL]
        archive = self.runtime / "security-archive"
        with self.replay_results() as (left, right):
            for path, refs in (
                (archive, None),
                (None, pins),
                (self.six, pins),
                (archive, {k: v for k, v in pins.items() if k != "workspace"}),
            ):
                with self.assertRaises(Rejected):
                    self.assemble(security_archive=path, security_pins=refs)
            left.assert_not_called()
            right.assert_not_called()
            with (
                patch.object(combined.security, "case_inventory", return_value=digest(b"other")),
                patch.object(combined.security, "replay", side_effect=AssertionError),
                self.assertRaises(Rejected),
            ):
                self.assemble(security_archive=archive, security_pins=pins)
        self.assertFalse(self.output.exists())

    def test_review_requires_disjoint_complete_pins_and_authenticated_plan(self):
        archive = self.runtime / "review-disjoint"
        pin = digest(b"untrusted-report")
        with self.replay_results() as (left, right):
            for path, ref in (
                (archive, None),
                (None, pin),
                (self.six, pin),
                (self.pair, pin),
                (archive, "not-a-pin"),
            ):
                with self.assertRaises(Rejected):
                    self.assemble(review_archive=path, review_pin=ref)
            left.assert_not_called()
            right.assert_not_called()
            plan = decode(self.plan)
            plan.pop("reviewer_key", None)
            write_json(self.plan_path, plan)
            with self.assertRaises(Rejected):
                self.assemble(
                    review_archive=archive,
                    review_pin=pin,
                    plan_pin=digest(bounded_read(self.plan_path)),
                )
        self.assertFalse(self.output.exists())

    def test_review_uses_original_candidate_reviewer_and_both_criteria(self):
        # Isolate wiring only. No decision is issued or accepted in this test.
        archive = self.runtime / "review-original"
        pin = digest(b"review-archive")
        plan = decode(self.plan)
        plan["reviewer_key"] = signing.encode64(bytes(range(32)))
        write_json(self.plan_path, plan)
        args = dict(
            review_archive=archive, review_pin=pin, plan_pin=digest(bounded_read(self.plan_path))
        )
        with (
            self.replay_results(),
            patch.object(
                combined.review, "replay", side_effect=Rejected("review-missing")
            ) as check,
        ):
            with self.assertRaisesRegex(Rejected, "review-missing"):
                self.assemble(**args)
            self.assertEqual(check.call_args.args, (self.root, archive.resolve()))
            named = check.call_args.kwargs
            self.assertEqual(named["reviewer"], plan["reviewer_key"])
            self.assertEqual(named["pin"], pin)
            self.assertEqual(named["cases"], plan["cases"]["M22"])
            self.assertEqual(named["artifacts"], plan["artifacts"]["M22"])
            self.assertEqual(
                named["values"]["candidate_reference"],
                self.args["serving_owner"]["expected"]["candidate_reference"],
            )
            self.assertIn("approver", named["keys"])
            for wrong in ({"M22": digest(b"foreign")}, {"M19": pin}, {}):
                check.side_effect = None
                check.return_value = wrong
                with self.assertRaisesRegex(Rejected, "combined-review-receipt"):
                    self.assemble(**args)
        self.assertFalse(self.output.exists())

    def test_recovery_requires_an_independent_archive_and_the_frozen_attempt(self):
        archive = self.runtime / "recovery-archive"
        pins = dict.fromkeys(("report", "recovery_packet"), digest(b"recovery"))
        with self.replay_results() as (left, right):
            for location, expected in (
                (archive, None),
                (None, pins),
                (self.six, pins),
                (self.pair, pins),
                (archive, {"report": pins["report"]}),
            ):
                with self.assertRaises(Rejected):
                    self.assemble(recovery_archive=location, recovery_pins=expected)
            left.assert_not_called()
            right.assert_not_called()
            with patch.object(
                combined.recovery, "replay", side_effect=Rejected("foreign-backup")
            ) as read:
                with self.assertRaisesRegex(Rejected, "foreign-backup"):
                    self.assemble(recovery_archive=archive, recovery_pins=pins)
                for key in ("run_owner", "freeze"):
                    self.assertEqual(read.call_args.kwargs[key], self.args["serving_owner"][key])
                self.assertEqual(read.call_args.kwargs["pins"], pins)
        self.assertFalse(self.output.exists())

    def test_canary_requires_external_pins_and_the_original_owner_before_join(self):
        archive = self.runtime / "canary-archive"
        pins = dict.fromkeys(("report", "traffic_packet", "rollback_packet"), digest(b"x"))
        with self.replay_results() as (left, right):
            for location, expected in (
                (archive, None),
                (None, pins),
                (self.six, pins),
                (self.pair, pins),
                (archive, {"report": pins["report"]}),
            ):
                with self.assertRaises(Rejected):
                    self.assemble(canary_archive=location, canary_pins=expected)
            left.assert_not_called()
            right.assert_not_called()
            with patch.object(
                combined.canary, "replay", side_effect=Rejected("foreign-rollback")
            ) as read:
                with self.assertRaisesRegex(Rejected, "foreign-rollback"):
                    self.assemble(canary_archive=archive, canary_pins=pins)
                for key in ("run_owner", "freeze"):
                    self.assertEqual(read.call_args.kwargs[key], self.args["serving_owner"][key])
                self.assertEqual(read.call_args.kwargs["pins"], pins)
        self.assertFalse(self.output.exists())

    def test_inventory_join_needs_private_originals_and_the_same_run(self):
        archive = self.runtime / "inventory-archive"
        pins = dict.fromkeys(
            ("report", "primary", "fleet_inputs", "workspace", "sql"), digest(b"foreign")
        )
        with self.replay_results() as (left, right):
            for path, refs in (
                (archive, None),
                (None, pins),
                (self.six, pins),
                (archive, {k: v for k, v in pins.items() if k != "sql"}),
            ):
                with self.assertRaises(Rejected):
                    self.assemble(inventory_archive=path, inventory_pins=refs)
            left.assert_not_called()
            right.assert_not_called()
            with patch.object(
                combined.inventory, "replay", side_effect=Rejected("wrong-owner")
            ) as read:
                with self.assertRaisesRegex(Rejected, "wrong-owner"):
                    self.assemble(inventory_archive=archive, inventory_pins=pins)
                self.assertEqual(
                    read.call_args.kwargs["run_owner"], self.args["serving_owner"]["run_owner"]
                )
                self.assertEqual(
                    read.call_args.kwargs["freeze"], self.args["serving_owner"]["freeze"]
                )
        self.assertFalse(self.output.exists())

    def test_no_inferred_owner_or_extra_gates(self):
        with self.replay_results() as (left, right):
            for role in ("serving_owner", "shared_owner"):
                owner = copy.deepcopy(self.args[role])
                owner["report_pins"]["M01"] = digest(b"unexpected")
                with self.assertRaises(Rejected):
                    self.assemble(**{role: owner})
                del owner["report_pins"]["M01"]
                del owner["run_owner"]
                with self.assertRaises(Rejected):
                    self.assemble(**{role: owner})
            left.assert_not_called()
            right.assert_not_called()

    def test_wrong_replay_receipts_cannot_supply_a_draft(self):
        for side, keys in (
            (0, ("release_ready",)),
            (1, ("classification",)),
            (0, ("receipt", "proposal_reference")),
            (0, ("receipt", "reports", "M02")),
            (0, ("replay", "reports", "M14")),
            (0, ("replay", "retained", "M13")),
            (0, ("replay", "retained", "M15")),
            (1, ("receipt", "release_ready")),
            (1, ("receipt", "actual_sha256")),
            (1, ("receipt", "native_sha256")),
            (1, ("receipt", "proposal_reference")),
            (1, ("receipt", "proposal_packet")),
            (1, ("receipt", "reports", "M11", "report_sha256")),
            (1, ("receipt", "reports", "M12", "report_sha256")),
        ):
            with self.subTest(keys=keys), self.replay_results() as calls:
                target = calls[side].return_value
                for key in keys[:-1]:
                    target = target[key]
                target[keys[-1]] = True if keys[-1] == "release_ready" else digest(b"other")
                with self.assertRaises(Rejected):
                    self.assemble()
        self.assertFalse(self.output.exists())

    def test_snapshot_and_source_or_plan_change_at_end(self):
        caller = copy.deepcopy(self.args["shared_owner"])

        def mutate(*args, **kwargs):
            caller["report_pins"].clear()
            self.plan_path.write_bytes(self.plan + b" ")
            return self.six_result

        with self.replay_results() as (left, right):
            left.side_effect = mutate
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                self.assemble(shared_owner=caller)
            self.assertEqual(
                right.call_args.kwargs["report_pins"], self.args["shared_owner"]["report_pins"]
            )
        self.plan_path.write_bytes(self.plan)
        with self.replay_results(), patch.object(final, "clean", side_effect=Rejected("changed")):
            with self.assertRaisesRegex(Rejected, "changed"):
                self.assemble()
        self.assertFalse(self.output.exists())

    def test_each_replay_failure_blocks_even_an_existing_draft(self):
        with self.replay_results():
            pinned = self.assemble()
        for index in (0, 1):
            with self.replay_results() as calls:
                calls[index].side_effect = Rejected("ordinary reader refused")
                with self.assertRaisesRegex(Rejected, "ordinary reader refused"):
                    self.assemble()
        final.blob(self.output, pinned["index_sha256"])

    def test_receipt_collision_and_corrupt_draft_are_never_repaired(self):
        with self.replay_results():
            pin = self.assemble()["index_sha256"]
            marker = self.output / "receipts" / (pin + ".json")
            original = bounded_read(marker)
            marker.write_bytes(b"foreign receipt")
            with self.assertRaises(Rejected):
                self.assemble()
            self.assertEqual(marker.read_bytes(), b"foreign receipt")
            marker.write_bytes(original)
            obj = self.output / transfer.CAS / pin
            obj.write_bytes(b"corrupt")
            with self.assertRaises(Rejected):
                self.assemble()
            self.assertEqual(obj.read_bytes(), b"corrupt")

    def _retained_pair(self):
        plan = decode(self.plan)
        archive = self.runtime / "adversarial-objects"
        self.addCleanup(shutil.rmtree, archive, True)
        fixture = adversarial_fixtures.AdversarialRetentionContracts()
        fixture.state = archive
        pins = {}
        for gate in adversarial.NAMES:
            values, report, pin = fixture.build(gate, self.frozen_values, root=self.root)
            adversarial.retain(self.root, archive, values, gate, pin)
            plan["cases"][gate] = digest(canonical(sorted(c["id"] for c in report["cases"])))
            plan["artifacts"][gate] = digest(canonical(sorted(report["artifact_hashes"])))
            pins[gate] = pin
        # The third source carries only immutable objects, no named evidence.
        for item in archive.iterdir():
            if item.name != "evidence":
                shutil.rmtree(item)
        for item in (archive / "evidence").iterdir():
            if item.name != "M18-objects":
                item.unlink()
        write_json(self.plan_path, plan)
        return dict(
            adversarial_archive=archive,
            adversarial_pins=pins,
            plan_pin=digest(bounded_read(self.plan_path)),
        )

    def test_ten_reports_replay_without_consumer_or_named_gate_files(self):
        args = self._retained_pair()
        pins = args["adversarial_pins"]
        result = self.assemble(**args)
        self.assertFalse(result["release_ready"])
        pin = result["index_sha256"]
        draft = decode(final.blob(self.output, pin))
        self.assertEqual(draft["status"], "inconclusive")
        self.assertEqual(
            draft["reports"],
            self.args["serving_owner"]["report_pins"]
            | self.args["shared_owner"]["report_pins"]
            | pins,
        )
        self.assertEqual(len(draft["reports"]), 10)
        receipt = decode(bounded_read(self.output / "receipts" / (pin + ".json")))
        self.assertEqual(receipt["adversarial_reports"], pins)
        with self.replay_results():
            self.assertEqual(result, self.assemble(**args))
            for field in ("cases", "artifacts"):
                changed = decode(bounded_read(self.plan_path))
                changed[field]["M08"] = digest(b"wrong")
                raw = bounded_read(self.plan_path)
                try:
                    write_json(self.plan_path, changed)
                    with self.assertRaises(Rejected):
                        self.assemble(**(args | {"plan_pin": digest(bounded_read(self.plan_path))}))
                finally:
                    self.plan_path.write_bytes(raw)
            (args["adversarial_archive"] / transfer.CAS / pins["M09"]).unlink()
            with self.assertRaises((Rejected, OSError)):
                self.assemble(**args)
        self.assertFalse(list(self.runtime.glob("m18-frozen-*")))

    def test_repinned_other_model_fails_before_publication(self):
        args = self._retained_pair()
        store = args["adversarial_archive"]
        pins = args["adversarial_pins"]
        report = decode(final.blob(store, pins["M08"]))
        report["input_digests"]["model_digest"] = digest(b"other model")
        pins["M08"] = final.retain(store, canonical(report) + b"\n")
        with self.replay_results(), self.assertRaisesRegex(Rejected, "candidate-inputs"):
            self.assemble(**args)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.runtime.glob("m18-frozen-*")))

    def test_missing_campaign_object_cannot_come_from_serving(self):
        args = self._retained_pair()
        store = args["adversarial_archive"]
        pin = args["adversarial_pins"]["M09"]
        report = decode(final.blob(store, pin))
        material = report["artifact_hashes"]["candidate_binding"]
        original = final.blob(store, material)
        # Even identical data present elsewhere cannot repair the third archive.
        with TemporaryDirectory(dir=self.runtime) as name:
            copy_of_six = shutil.copytree(self.six, Path(name) / "copy")
            self.assertEqual(final.retain(copy_of_six, original), material)
            (store / transfer.CAS / material).unlink()
            with self.replay_results(), self.assertRaises((Rejected, OSError)):
                combined.assemble_draft(self.root, copy_of_six, self.pair, **(self.args | args))
        self.assertFalse(self.output.exists())

    def test_optional_pair_is_all_or_nothing_and_disjoint(self):
        pins = {"M08": "a" * 64, "M09": "b" * 64}
        with self.replay_results() as (left, right):
            for archive, supplied in (
                (self.runtime / "third", None),
                (None, pins),
                (self.six / "nested", pins),
                (self.pair, pins),
                (self.output, pins),
                (self.runtime / "third", {"M08": pins["M08"]}),
                (self.runtime / "third", pins | {"M22": "c" * 64}),
                (self.runtime / "third", pins | {"M09": "invalid"}),
            ):
                with self.subTest(path=archive, supplied=supplied), self.assertRaises(Rejected):
                    self.assemble(adversarial_archive=archive, adversarial_pins=supplied)
            left.assert_not_called()
            right.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_roundtrip_replays_both_archives_after_consumer_deletion(self):
        def snapshot():
            return {
                p.relative_to(self.runtime): digest(bounded_read(p))
                for archive in (self.six, self.pair)
                for p in archive.rglob("*")
                if p.is_file()
            }

        before = snapshot()
        with (
            patch.object(serving, "replay", wraps=serving.replay) as left,
            patch.object(shared, "replay", wraps=shared.replay) as right,
            redirect_stdout(io.StringIO()) as stdout,
        ):
            result = self.assemble()
            self.assertEqual(self.assemble(), result)
            self.assertEqual((left.call_count, right.call_count), (2, 2))
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(snapshot(), before)
        self.assertEqual(set(result), {"index_sha256", "status", "release_ready"})
        self.assertEqual(result["status"], "inconclusive")
        self.assertIs(result["release_ready"], False)
        pin = result["index_sha256"]
        raw = final.blob(self.output, pin)
        draft = decode(raw)
        self.assertEqual(raw, canonical(draft) + b"\n")
        self.assertIs(draft["release_ready"], False)
        self.assertEqual(draft["status"], "inconclusive")
        self.assertEqual(draft["scope"], "M18-private-index-draft")
        self.assertEqual(draft["plan"], self.args["plan_pin"])
        self.assertEqual(draft["retained"], self.six_result["replay"]["retained"])
        self.assertEqual(set(draft["retained"]), {"M13", "M15"})
        owner = self.args["serving_owner"]
        self.assertEqual(draft["freeze_sha256"], owner["freeze_pin"])
        self.assertEqual(draft["proposal_reference"], owner["expected"]["proposal_reference"])
        self.assertEqual(
            draft["reports"], owner["report_pins"] | self.args["shared_owner"]["report_pins"]
        )
        self.assertEqual(
            set(draft["reports"]), {"M02", "M03", "M07", "M11", "M12", "M13", "M14", "M15"}
        )
        for gate, ref in draft["reports"].items():
            archive = self.pair if gate in ("M11", "M12") else self.six
            report = decode(final.blob(archive, ref))
            self.assertEqual(report["gate"], gate)
            for artifact in report["artifact_hashes"].values():
                final.blob(archive, artifact)
        marker = self.output / "receipts" / (pin + ".json")
        self.assertEqual(
            decode(bounded_read(marker)),
            dict(
                **result,
                plan_sha256=self.args["plan_pin"],
                serving_index_sha256=self.args["serving_index_pin"],
                shared_index_sha256=self.args["shared_index_pin"],
            ),
        )
        self.assertEqual(self.plan_path.read_bytes(), self.plan)
        self.assertEqual([p.name for p in (self.output / transfer.CAS).iterdir()], [pin])
