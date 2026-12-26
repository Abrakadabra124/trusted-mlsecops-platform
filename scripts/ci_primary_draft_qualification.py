"""Two private receiver packets, a pinned plan and read-only operator state."""

import io
import os
import runpy
import sys
import unittest
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from mlsecops import signing
from mlsecops.contracts import Rejected, canonical, decode, digest
from scripts import ci_campaign_handoff_qualification as campaign
from scripts import ci_campaign_journal_qualification as journal_fixture
from scripts import ci_campaign_terminal_qualification as terminal
from scripts import ci_terminal_primary_qualification as retained


class ParallelRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        retained.TerminalPrimaryTests.setUpClass()
        cls.addClassCleanup(retained.TerminalPrimaryTests.doClassCleanups)

    def setUp(self):
        from scripts import ci_primary_draft as draft

        self.draft = draft
        fx = self.fx = retained.TerminalPrimaryTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        root = self.root = fx.fx.root
        self.output = root / ".runtime" / draft.STORE
        self.addCleanup(self.check_temporary)
        jobs = fx.caller.rows[terminal.JOB_LIST]
        for number, name in enumerate(("contracts", "image", "image_cleanup", "access"), 20):
            jobs["jobs"].append(
                dict(
                    jobs["jobs"][0],
                    id=number,
                    name=name,
                    conclusion="skipped" if name == "access" else "success",
                )
            )
        jobs["total_count"] = len(jobs["jobs"])
        self.config = dict(
            **fx.binding,
            journal_release=journal_fixture.PIN.copy(),
            origin_release=dict(fx.release, release_id=702, name="ci-origin-123-1"),
            primary_release=fx.release.copy(),
            trusted_public=signing.encode64(b"p" * 32),
            receiver_keys=deepcopy(fx.keys),
            expected_jobs=[j["name"] for j in jobs["jobs"]],
            plan_sha256=digest(b"pre-registered"),
        )
        self.opts = dict(
            reader_api=fx.api,
            source_api=fx.caller.public_api,
            key=campaign.KEY,
            tip_folder=Path("outside"),
            config=self.config,
        )
        self.read_record = draft.operator.read_record
        self.tip = self.enterContext(
            patch.object(draft.operator, "read_record", return_value=(terminal.TIP, None))
        )
        self.journal = self.enterContext(
            patch.object(
                draft.journal,
                "recover",
                return_value=dict(complete=True, tip=terminal.TIP, checkpoint=fx.fx.journal[-1]),
            )
        )
        self.backup = self.enterContext(patch.object(draft.backup, "reader", return_value=fx.read))
        self.enterContext(patch.object(draft.final, "clean"))
        self.plan = root / ".runtime/evidence/M18-plan.json"
        self.plan.parent.mkdir(parents=True, exist_ok=True)
        self.plan.write_bytes(b"pre-registered")
        self.addCleanup(self.plan.unlink, missing_ok=True)
        self.assemble = self.enterContext(
            patch.object(
                draft.combined,
                "assemble_draft",
                return_value=dict(
                    index_sha256=digest(b"draft"), status="inconclusive", release_ready=False
                ),
            )
        )

    def check_temporary(self):
        self.assertFalse(list((self.root / ".runtime").glob("primary-restore-*")))
        self.assertFalse(self.fx.api.uploads)
        self.assertFalse(self.fx.caller.private.mutations)

    def refuse(self):
        with self.assertRaises(Rejected):
            self.draft.assemble(self.root, **self.opts)
        self.assemble.assert_not_called()

    def test_refuse_before_private_import(self):
        jobs = self.fx.caller.rows[terminal.JOB_LIST]["jobs"]
        for target, delta in (
            (self.config, dict(plan_sha256="0" * 64)),
            (self.config, dict(origin_release=self.config["primary_release"])),
            (self.config, dict(expected_jobs=["shared", "serving", "producer"])),
            (jobs[-2], dict(conclusion="failure")),
            (jobs[-1], dict(conclusion="success")),
            (jobs[1], dict(status="in_progress")),
            (self.fx.caller.rows[terminal.ATTEMPT], dict(conclusion="failure")),
            (self.config["run_owner"], dict(run_attempt=2)),
        ):
            with self.subTest(field=next(iter(delta))), patch.dict(target, delta):
                self.refuse()
        self.tip.assert_not_called()
        self.journal.assert_not_called()
        self.assertEqual(self.fx.api.calls, [])

    def test_no_draft_if_journal_or_receiver_changes(self):
        with patch.dict(self.journal.return_value, complete=False):
            self.refuse()
        working = self.fx.fx.journal[-1]["storage"]["release_id"]
        with patch.dict(self.config["primary_release"], release_id=working):
            self.refuse()
        with patch.dict(self.config["receiver_keys"]["serving"], job_id=11):
            self.refuse()
        self.fx.api.rows.pop()
        self.refuse()
        self.assertEqual(self.fx.replayed, ["shared"])
        self.assertFalse(self.output.exists())

    def test_public_job_or_plan_change_while_reading_blocks_draft(self):
        normal = self.opts["source_api"]
        for late in ("owner", "plan"):

            def during(method, path):
                result = normal(method, path)
                if self.fx.replayed and path == terminal.JOB_LIST:
                    if late == "owner":
                        result["jobs"][1]["id"] += 500
                    else:
                        self.plan.write_bytes(b"changed")
                return result

            with self.subTest(late=late), patch.dict(self.opts, source_api=during):
                self.fx.replayed.clear()
                self.refuse()
                self.assertEqual(self.fx.replayed, ["shared", "serving"])
                self.plan.write_bytes(b"pre-registered")
        self.assertFalse(self.output.exists())

    def test_verified_pair_forwards_both_recovery_observations_without_retry(self):
        pins = dict(
            M16=dict.fromkeys(self.draft.combined.canary.FIELDS, digest(b"traffic")),
            M17=dict.fromkeys(self.draft.combined.recovery.FIELDS, digest(b"backup")),
        )
        with (
            patch.object(self.draft, "_join", side_effect=Rejected("missing-backup")) as join,
            self.assertRaisesRegex(Rejected, "missing-backup"),
        ):
            self.draft.assemble(self.root, recovery_pins=pins, **self.opts)
        self.assertEqual(self.fx.replayed, ["shared", "serving"])
        join.assert_called_once()
        self.assertEqual(join.call_args.kwargs["recovery_pins"], pins)
        self.assertFalse(self.output.exists())

    def test_local_bundle_after_two_verified_receiver_views(self):
        pin = digest(b"pinned receipt")
        with self.assertRaises(Rejected):
            self.draft.assemble(self.root, recovery_pins={}, security_pin=pin, **self.opts)
        with self.assertRaises(Rejected):
            self.draft.assemble(
                self.root, bundle_pin=digest(b"copy"), security_pin=pin, **self.opts
            )
        self.tip.assert_not_called()
        with (
            patch.object(self.draft, "_from_bundle", side_effect=Rejected("local-refused")) as read,
            patch.object(self.draft, "_join") as join,
            self.assertRaisesRegex(Rejected, "local-refused"),
        ):
            self.draft.assemble(
                self.root,
                recovery_pins={},
                bundle_pin=digest(b"copy"),
                security_pin=pin,
                **self.opts,
            )
        self.assertEqual(self.fx.replayed, ["shared", "serving"])
        read.assert_called_once()
        self.assertEqual(read.call_args.kwargs["key"], campaign.KEY)
        self.assertEqual(read.call_args.kwargs["security_pin"], pin)
        join.assert_not_called()

    def _statistics_options(self):
        return dict(
            recovery_pins=dict(
                M16=dict(
                    report=digest(b"M16"),
                    traffic_packet=digest(b"traffic"),
                    rollback_packet=digest(b"rollback"),
                ),
                M17=dict(report=digest(b"M17"), recovery_packet=digest(b"recovery")),
            ),
            bundle_pin=digest(b"private-local"),
            security_pin=digest(b"producer-receipt"),
            statistical_pin=digest(b"statistical-receipt"),
        )

    def _check_statistics_forwarded(self, operation, recovery_arg):
        self.assertEqual(operation.call_count, 1)
        expected = self._statistics_options()
        expected[recovery_arg] = expected.pop("recovery_pins")
        for name, value in expected.items():
            self.assertTrue(operation.call_args.kwargs.get(name) == value, name)

    def test_statistics_requires_security_bundle_and_complete_recovery(self):
        options = self._statistics_options()
        pins = options["recovery_pins"]
        partial = pins | {"M17": dict(report=pins["M17"]["report"])}
        invalid = pins | {"M16": dict(pins["M16"], traffic_packet="")}
        with (
            patch.object(self.draft, "_from_bundle") as read,
            patch.object(self.draft, "_join") as join,
        ):
            for case, change in (
                ("empty", dict(statistical_pin="")),
                ("invalid", dict(statistical_pin="z" * 64)),
                ("same-as-security", dict(statistical_pin=options["security_pin"])),
                ("missing", dict(security_pin=None)),
                ("invalid", dict(security_pin="z" * 64)),
                ("missing", dict(bundle_pin=None)),
                ("invalid", dict(bundle_pin="z" * 64)),
                ("missing", dict(recovery_pins=None)),
                ("empty", dict(recovery_pins={})),
                ("missing-M17", dict(recovery_pins={"M16": pins["M16"]})),
                ("partial-M17", dict(recovery_pins=partial)),
                ("invalid-M16", dict(recovery_pins=invalid)),
            ):
                with self.subTest(field=next(iter(change)), case=case), self.assertRaises(Rejected):
                    self.draft.assemble(self.root, **self.opts, **(options | change))
            self.assertFalse(read.called or join.called or self.assemble.called)
        self.assertFalse(self.tip.called)
        self.assertFalse(self.output.exists())

    def test_statistics_bundle_refusal_never_retries_with_eleven(self):
        options = self._statistics_options()
        with (
            patch.object(self.draft, "_from_bundle", side_effect=Rejected("refused")) as read,
            patch.object(self.draft, "_join") as join,
            self.assertRaisesRegex(Rejected, "refused"),
        ):
            self.draft.assemble(self.root, **self.opts, **options)
        self.assertEqual(self.fx.replayed, ["shared", "serving"])
        self._check_statistics_forwarded(read, "pins")
        self.assertFalse(join.called or self.assemble.called)
        self.assertFalse(self.output.exists())

    def test_statistics_reaches_bundle_after_both_verified_views(self):
        draft = self.assemble.return_value
        with (
            patch.object(self.draft, "_from_bundle", return_value=draft) as read,
            patch.object(self.draft, "_join") as join,
        ):
            result = self.draft.assemble(self.root, **self.opts, **self._statistics_options())
        self.assertIs(result, draft)
        self.assertEqual(self.fx.replayed, ["shared", "serving"])
        self._check_statistics_forwarded(read, "pins")
        self.assertTrue(read.call_args.kwargs["key"] == campaign.KEY)
        self.assertFalse(join.called or self.assemble.called)

    def _recovery_env(self):
        return dict(
            M16_REPORT_SHA256=digest(b"M16"),
            T19_PRIMARY_SHA256=digest(b"traffic"),
            T19_ROLLBACK_SHA256=digest(b"rollback"),
            M17_REPORT_SHA256=digest(b"M17"),
            M17_PRIMARY_SHA256=digest(b"recovery"),
        )

    def _statistics_env(self):
        return dict(
            self._recovery_env(),
            CANDIDATE_RECOVERY_SHA256=digest(b"private-local"),
            CANDIDATE_SECURITY_ARCHIVE_SHA256=digest(b"producer-receipt"),
            CANDIDATE_STATISTICAL_ARCHIVE_SHA256=digest(b"statistical-receipt"),
        )

    def _command(self, override, args):
        env = dict(
            CANDIDATE_STORE_READ="reader",
            CANDIDATE_PUBLIC_TOKEN="public",
            CANDIDATE_TRANSFER_KEY=signing.encode64(campaign.KEY),
            CANDIDATE_DRAFT_CONFIG="config",
            CANDIDATE_TIP_DIRECTORY="witness",
        )

        stream = io.StringIO()
        errors = io.StringIO()
        with (
            patch.dict(os.environ, env | override, clear=True),
            redirect_stdout(stream),
            patch.object(sys, "stderr", errors),
            patch.object(self.draft.operator, "_outside"),
            patch.object(self.draft.key_files, "read", return_value=canonical(self.config)),
            patch.object(self.draft, "PublicClient"),
        ):
            code = self.draft.main(args)
        output = stream.getvalue()
        if output not in ("primary_draft=refused\n", "primary_draft=inconclusive\n"):
            self.fail("unexpected primary draft stdout")
        if errors.getvalue():
            self.fail("unexpected primary draft stderr")
        return code, output.strip()

    def test_witness_command_is_read_only_and_never_accepts_manual_hashes(self):
        args = ["assemble-from-witness"]
        with (
            patch.object(self.draft, "PrivateClient") as private,
            patch.object(self.draft, "assemble") as operation,
        ):
            for name, pin in self._statistics_env().items():
                for value in ("", pin):
                    with self.subTest(name=name, empty=not value):
                        self.assertEqual(
                            self._command({name: value}, args), (1, "primary_draft=refused")
                        )
            self.assertFalse(operation.called or private.called)
            self.assertEqual(self._command({}, args), (0, "primary_draft=inconclusive"))
            private.assert_called_once_with("reader", write=False)
            self.assertIs(operation.call_args.kwargs["from_witness"], True)
            for field in self._statistics_options():
                self.assertIsNone(operation.call_args.kwargs[field])

    def test_review_mode_requires_separate_join_and_plan_before_any_store_access(self):
        env = dict(
            M18_JOIN_SHA256=digest(b"owner-join"), M18_PLAN_SHA256=self.config["plan_sha256"]
        )
        args = ["assemble-with-review"]
        refused = (1, "primary_draft=refused")
        with (
            patch.object(self.draft, "PrivateClient") as private,
            patch.object(self.draft, "assemble") as op,
        ):
            for field in env:
                missing = env.copy()
                missing.pop(field)
                self.assertEqual(self._command(missing, args), refused)
                for bad in ("", "x" * 64):
                    self.assertEqual(self._command(env | {field: bad}, args), refused)
            for delta in (
                {"M18_PLAN_SHA256": digest(b"other plan")},
                {"M18_JOIN_SHA256": env["M18_PLAN_SHA256"]},
                {"CANDIDATE_REVIEW_PIN": ""},
                {"M22_REPORT_SHA256": digest(b"untrusted")},
                {"CANDIDATE_INVENTORY_PIN": digest(b"untrusted")},
                self._statistics_env(),
            ):
                with self.subTest(fields=tuple(delta)):
                    self.assertEqual(self._command(env | delta, args), refused)
            for mode in ("assemble-from-witness", "assemble"):
                for pin in ("", env["M18_JOIN_SHA256"]):
                    self.assertEqual(self._command({"M18_JOIN_SHA256": pin}, [mode]), refused)
            self.assertFalse(private.called or op.called)
            self.assertEqual(self._command(env, args), (0, "primary_draft=inconclusive"))
            private.assert_called_once_with("reader", write=False)
            self.assertTrue(op.call_args.kwargs["from_witness"])
            self.assertEqual(op.call_args.kwargs["join_pin"], env["M18_JOIN_SHA256"])

    def test_review_requires_complete_signed_v3_and_owner_plan(self):
        from scripts import m18_owner_index

        pin = digest(b"approved join")
        with patch.object(m18_owner_index, "_plan") as plan:
            for bad in ("", True, self.config["plan_sha256"]):
                with self.assertRaises(Rejected):
                    self.draft.assemble(self.root, from_witness=True, join_pin=bad, **self.opts)
            with self.assertRaises(Rejected):
                self.draft.assemble(self.root, join_pin=pin, **self.opts)
            plan.assert_not_called()
            for proof in (
                None,
                self._witness(),
                self._witness() | dict(schema_version=2, decision_pin=digest(b"decision")),
            ):
                self.tip.return_value = (terminal.TIP, proof)
                with self.assertRaises(Rejected):
                    self.draft.assemble(self.root, from_witness=True, join_pin=pin, **self.opts)
            self.journal.assert_not_called()
            self.assertFalse(self.fx.api.calls)
            plan.side_effect = Rejected("owner-plan")
            with self.assertRaisesRegex(Rejected, "owner-plan"):
                self.draft.assemble(self.root, from_witness=True, join_pin=pin, **self.opts)

    def test_review_forwards_only_external_join_and_signed_originals(self):
        from mlsecops.contracts import atomic_write
        from scripts import m18_owner_index

        join_pin = digest(b"approved join")
        proof = self._witness() | dict(
            schema_version=3, decision_pin=digest(b"decision"), inventory_pin=digest(b"M19")
        )
        path = self.root / ".runtime" / self.draft.security.ARCHIVE_RECEIPT
        self.addCleanup(path.unlink, missing_ok=True)
        fields = ("freeze_pin", "isolation_pin", "offline_pin", "criteria_sha256")
        atomic_write(path, canonical({k: proof[k] for k in fields}) + b"\n")
        proof["security_pin"] = digest(path.read_bytes())
        self.tip.return_value = (terminal.TIP, proof)
        with (
            patch.object(m18_owner_index, "_plan") as plan,
            patch.object(self.draft, "_from_bundle") as read,
        ):
            got = self.draft.assemble(self.root, from_witness=True, join_pin=join_pin, **self.opts)
            self.assertIs(got, read.return_value)
            self.assertEqual(self.fx.replayed, ["shared", "serving"])
            plan.assert_called_once_with(
                self.root, self.root / ".runtime", self.config["plan_sha256"]
            )
            self.assertEqual(read.call_args.kwargs["join_pin"], join_pin)
            self.assertEqual(read.call_args.kwargs["inventory_pin"], proof["inventory_pin"])
            self.assertEqual(read.call_args.kwargs["decision_pin"], proof["decision_pin"])
            with self.assertRaises(Rejected):
                self.draft._from_witness(
                    self.root,
                    {},
                    self.config["plan_sha256"],
                    key=campaign.KEY,
                    originals=self._witness(),
                    join_pin=join_pin,
                )
            self.assertEqual(read.call_count, 1)

    def test_signed_originals_require_the_explicit_mode_and_one_source(self):
        self.tip.return_value = (terminal.TIP, None)
        for field, value in self._statistics_options().items():
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.draft.assemble(self.root, from_witness=True, **self.opts, **{field: value})
        with self.assertRaises(Rejected):
            self.draft.assemble(self.root, from_witness=1, **self.opts)
        self.tip.assert_not_called()
        with self.assertRaises(Rejected):
            self.draft.assemble(self.root, from_witness=True, **self.opts)
        self.tip.return_value = (terminal.TIP, self._witness())
        for options in ({}, self._statistics_options()):
            with self.assertRaises(Rejected):
                self.draft.assemble(self.root, **self.opts, **options)
        self.journal.assert_not_called()
        self.assertFalse(self.output.exists())

    def _witness(self):
        return dict(
            schema_version=1,
            release_ready=False,
            freeze_pin=digest(b"frozen"),
            isolation_pin=digest(b"isolation"),
            criteria_sha256=digest(b"inventory"),
            offline_pin=digest(b"stopped"),
            **self._statistics_options(),
        )

    def test_witness_is_checked_again_after_both_receivers(self):
        before = self._witness()
        for change in (
            (terminal.TIP, None),
            (terminal.TIP, dict(before, bundle_pin=digest(b"other"))),
        ):
            self.fx.replayed.clear()
            self.tip.side_effect = [(terminal.TIP, before), change]
            with patch.object(self.draft, "_from_bundle") as read, self.assertRaises(Rejected):
                self.draft.assemble(self.root, from_witness=True, **self.opts)
            self.assertEqual(self.fx.replayed, ["shared", "serving"])
            read.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_witness_has_to_match_all_four_producer_bindings(self):
        proof = self._witness()
        fields = ("freeze_pin", "isolation_pin", "offline_pin", "criteria_sha256")
        path = self.root / ".runtime" / self.draft.security.ARCHIVE_RECEIPT
        path.parent.mkdir(parents=True, exist_ok=True)
        self.addCleanup(path.unlink, missing_ok=True)
        path.write_bytes(canonical({k: proof[k] for k in fields}) + b"\n")
        proof["security_pin"] = digest(path.read_bytes())
        with patch.object(self.draft, "_from_bundle") as read:
            for field in (*fields, "security_pin"):
                with self.subTest(field=field), self.assertRaises(Rejected):
                    self.draft._from_witness(
                        self.root,
                        {},
                        self.config["plan_sha256"],
                        key=campaign.KEY,
                        originals=proof | {field: digest(b"wrong")},
                    )
            read.assert_not_called()
            self.tip.return_value = (terminal.TIP, proof)
            result = self.draft.assemble(self.root, from_witness=True, **self.opts)
            self.assertIs(result, read.return_value)
            self.assertEqual(self.fx.replayed, ["shared", "serving"])
            self.assertEqual(read.call_count, 1)
            self.assertEqual(
                read.call_args.kwargs,
                dict(
                    key=campaign.KEY,
                    pins=proof["recovery_pins"],
                    **{
                        k: proof[k]
                        for k in ("bundle_pin", "security_pin", "statistical_pin", "isolation_pin")
                    },
                ),
            )
        self.assertFalse(self.output.exists())

    def test_inventory_cannot_be_supplied_by_the_operator(self):
        pin = digest(b"operator")
        for field in ("decision_pin", "inventory_pin"):
            for mode in (False, True):
                with self.subTest(field=field, witness=mode), self.assertRaises(TypeError):
                    self.draft.assemble(self.root, **self.opts, from_witness=mode, **{field: pin})
                config = self.config | {field: pin}
                with self.subTest(config=field, witness=mode), self.assertRaises(Rejected):
                    self.draft.assemble(
                        self.root, **(self.opts | dict(config=config)), from_witness=mode
                    )
        self.tip.assert_not_called()
        with (
            patch.object(self.draft, "PrivateClient") as private,
            patch.object(self.draft, "assemble") as operation,
        ):
            for mode, env in (
                ("assemble", {}),
                ("assemble-with-statistics", self._statistics_env()),
                ("assemble-from-witness", {}),
            ):
                for value in ("", pin):
                    with self.subTest(mode=mode, empty=not value):
                        self.assertEqual(
                            self._command(env | dict(CANDIDATE_INVENTORY_PIN=value), [mode]),
                            (1, "primary_draft=refused"),
                        )
            private.assert_not_called()
            operation.assert_not_called()

    def test_signed_v3_forwards_both_pins_and_rejects_downgrade_or_tampering(self):
        from tempfile import TemporaryDirectory

        from mlsecops.contracts import atomic_write

        parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        folder = parent / "tip"
        folder.mkdir(mode=0o700)
        self.opts["tip_folder"] = folder
        signer = parent / "synthetic.pem"
        self.config["trusted_public"] = signing.create_key(signer)
        proof = self._witness() | dict(
            schema_version=3, decision_pin=digest(b"decisions"), inventory_pin=digest(b"M19")
        )
        path = self.root / ".runtime" / self.draft.security.ARCHIVE_RECEIPT
        self.addCleanup(path.unlink, missing_ok=True)
        fields = ("freeze_pin", "isolation_pin", "offline_pin", "criteria_sha256")
        atomic_write(path, canonical({k: proof[k] for k in fields}) + b"\n")
        proof["security_pin"] = digest(path.read_bytes())
        context = {k: self.config[k] for k in self.draft.operator.FIELDS}
        raw = self.draft.ci_tip_witness.seal(
            terminal.TIP, originals=proof, key=campaign.KEY, key_path=signer, **context
        )
        tip = folder / self.draft.operator.FILE
        atomic_write(tip, raw, mode=0o600)
        self.tip.side_effect = self.read_record
        with patch.object(self.draft, "_from_bundle") as read:
            with self.assertRaises(Rejected):
                self.draft.assemble(self.root, **self.opts)
            read.assert_not_called()
            self.journal.assert_not_called()
            self.assertIs(
                self.draft.assemble(self.root, from_witness=True, **self.opts), read.return_value
            )
            self.assertEqual(self.fx.replayed, ["shared", "serving"])
            self.assertEqual(read.call_count, 1)
            for name in ("decision_pin", "inventory_pin"):
                self.assertEqual(read.call_args.kwargs[name], proof[name])
            atomic_write(tip, raw[:-1] + bytes([raw[-1] ^ 1]), mode=0o600)
            with self.assertRaises(Rejected):
                self.draft.assemble(self.root, from_witness=True, **self.opts)
            self.assertEqual(read.call_count, 1)

    def test_decision_and_inventory_pins_require_their_signed_version(self):
        proof = self._witness()
        fields = ("freeze_pin", "isolation_pin", "offline_pin", "criteria_sha256")
        path = self.root / ".runtime" / self.draft.security.ARCHIVE_RECEIPT
        path.parent.mkdir(parents=True, exist_ok=True)
        self.addCleanup(path.unlink, missing_ok=True)
        path.write_bytes(canonical({k: proof[k] for k in fields}) + b"\n")
        proof["security_pin"] = digest(path.read_bytes())
        pin = digest(b"decisions")
        inventory_pin = digest(b"M19")
        with patch.object(self.draft, "_from_bundle") as read:
            for change in (
                dict(schema_version=2),
                dict(decision_pin=pin),
                dict(schema_version=2, decision_pin=proof["bundle_pin"]),
                dict(inventory_pin=inventory_pin),
                dict(schema_version=2, decision_pin=pin, inventory_pin=inventory_pin),
                dict(schema_version=3, decision_pin=pin),
                dict(schema_version=3, inventory_pin=inventory_pin),
                dict(schema_version=3, decision_pin=pin, inventory_pin=pin),
                dict(schema_version=3, decision_pin=pin, inventory_pin=proof["security_pin"]),
            ):
                with self.subTest(fields=tuple(change)), self.assertRaises(Rejected):
                    self.draft._from_witness(
                        self.root,
                        {},
                        self.config["plan_sha256"],
                        key=campaign.KEY,
                        originals=proof | change,
                    )
            read.assert_not_called()
            self.tip.return_value = (terminal.TIP, dict(proof, schema_version=2, decision_pin=pin))
            self.assertIs(
                self.draft.assemble(self.root, from_witness=True, **self.opts), read.return_value
            )
            self.assertEqual(read.call_args.kwargs["decision_pin"], pin)
            self.assertNotIn("inventory_pin", read.call_args.kwargs)
        with (
            patch.object(self.draft, "PrivateClient") as private,
            patch.object(self.draft, "assemble") as operation,
        ):
            for value in ("", pin):
                for args in (["assemble"], ["assemble-from-witness"]):
                    self.assertEqual(
                        self._command({"CANDIDATE_DECISION_PIN": value}, args),
                        (1, "primary_draft=refused"),
                    )
            self.assertFalse(operation.called or private.called)

    def test_statistics_command_requires_eight_hashes_and_separate_receipts(self):
        env = self._statistics_env()
        args = ["assemble-with-statistics"]
        with (
            patch.object(self.draft, "PrivateClient") as private,
            patch.object(self.draft, "assemble") as operation,
        ):
            for field in env:
                for case, value in (("missing", None), ("empty", ""), ("invalid", "z" * 64)):
                    partial = env.copy()
                    if value is None:
                        del partial[field]
                    else:
                        partial[field] = value
                    with self.subTest(field=field, case=case):
                        self.assertEqual(self._command(partial, args), (1, "primary_draft=refused"))
            repeated = dict(
                env, CANDIDATE_STATISTICAL_ARCHIVE_SHA256=env["CANDIDATE_SECURITY_ARCHIVE_SHA256"]
            )
            self.assertEqual(self._command(repeated, args), (1, "primary_draft=refused"))
            self.assertFalse(operation.called)
            private.reset_mock()
            self.assertEqual(self._command(env, args), (0, "primary_draft=inconclusive"))
            private.assert_called_once_with("reader", write=False)
            self._check_statistics_forwarded(operation, "recovery_pins")

    def test_older_commands_refuse_statistical_environment_even_if_empty(self):
        env = self._statistics_env()
        recovery = self._recovery_env()
        bundle = recovery | {"CANDIDATE_RECOVERY_SHA256": env["CANDIDATE_RECOVERY_SHA256"]}
        field = "CANDIDATE_STATISTICAL_ARCHIVE_SHA256"
        with (
            patch.object(self.draft, "PrivateClient"),
            patch.object(self.draft, "assemble") as operation,
        ):
            for mode, valid in (
                ("assemble", {}),
                ("assemble-with-recovery", recovery),
                ("assemble-with-bundle", bundle),
                ("assemble-with-security", env),
            ):
                for value in (env[field], ""):
                    with self.subTest(mode=mode, empty=not value):
                        operation.reset_mock()
                        result = self._command(valid | {field: value}, [mode])
                        self.assertEqual(result, (1, "primary_draft=refused"))
                        self.assertFalse(operation.called)

    def test_statistics_command_refuses_without_retry_or_diagnostics(self):
        env = self._statistics_env()

        def fail(*args, **kwargs):
            print("private diagnostic")
            print("private error", file=sys.stderr)
            raise RuntimeError(kwargs["statistical_pin"])

        with (
            patch.object(self.draft, "PrivateClient"),
            patch.object(self.draft, "assemble", side_effect=fail) as operation,
        ):
            result = self._command(env, ["assemble-with-statistics"])
        self.assertEqual(result, (1, "primary_draft=refused"))
        self._check_statistics_forwarded(operation, "recovery_pins")

    def test_command_has_no_writer_or_public_receipt(self):
        command = self._command
        with (
            patch.object(self.draft, "PrivateClient") as private,
            patch.object(self.draft, "assemble") as operation,
        ):
            for change in (
                dict(CANDIDATE_STORE_WRITE=""),
                dict(GITHUB_ACTIONS="true"),
                dict(CANDIDATE_PUBLIC_TOKEN="reader"),
            ):
                self.assertEqual(command(change, ["assemble"]), (1, "primary_draft=refused"))
            self.assertEqual(command({}, ["publish"]), (1, "primary_draft=refused"))
            operation.assert_not_called()
            self.assertEqual(command({}, ["assemble"]), (0, "primary_draft=inconclusive"))
            private.assert_called_once_with("reader", write=False)
            self.assertIsNone(operation.call_args.kwargs.get("recovery_pins"))
            operation.reset_mock()
            pins = self._recovery_env()
            for field in pins:
                partial = pins.copy()
                del partial[field]
                self.assertEqual(
                    command(partial, ["assemble-with-recovery"]), (1, "primary_draft=refused")
                )
            operation.assert_not_called()
            self.assertEqual(
                command(pins, ["assemble-with-recovery"]), (0, "primary_draft=inconclusive")
            )
            self.assertEqual(
                operation.call_args.kwargs["recovery_pins"],
                dict(
                    M16=dict(
                        report=pins["M16_REPORT_SHA256"],
                        traffic_packet=pins["T19_PRIMARY_SHA256"],
                        rollback_packet=pins["T19_ROLLBACK_SHA256"],
                    ),
                    M17=dict(
                        report=pins["M17_REPORT_SHA256"], recovery_packet=pins["M17_PRIMARY_SHA256"]
                    ),
                ),
            )
            reference = digest(b"private-local")
            original = operation.call_args.kwargs["recovery_pins"]
            operation.reset_mock()
            self.assertEqual(command(pins, ["assemble-with-bundle"]), (1, "primary_draft=refused"))
            sealed = pins | dict(CANDIDATE_RECOVERY_SHA256=reference)
            for name in pins:
                self.assertEqual(
                    command(
                        {k: v for k, v in sealed.items() if k != name}, ["assemble-with-bundle"]
                    ),
                    (1, "primary_draft=refused"),
                )
            operation.assert_not_called()
            self.assertEqual(
                command(sealed, ["assemble-with-bundle"]), (0, "primary_draft=inconclusive")
            )
            self.assertEqual(operation.call_args.kwargs["bundle_pin"], reference)
            self.assertEqual(operation.call_args.kwargs["recovery_pins"], original)
            operation.reset_mock()
            extra = dict(CANDIDATE_SECURITY_ARCHIVE_SHA256=digest(b"producer-receipt"))
            for args, values in (
                (["assemble-with-security"], sealed),
                (["assemble-with-security"], pins | extra),
                (["assemble-with-security"], sealed | dict(CANDIDATE_SECURITY_ARCHIVE_SHA256="")),
                (["assemble-with-bundle"], sealed | extra),
                (["assemble"], extra),
            ):
                self.assertEqual(command(values, args), (1, "primary_draft=refused"))
            operation.assert_not_called()
            self.assertEqual(
                command(sealed | extra, ["assemble-with-security"]),
                (0, "primary_draft=inconclusive"),
            )
            self.assertEqual(
                operation.call_args.kwargs["security_pin"],
                extra["CANDIDATE_SECURITY_ARCHIVE_SHA256"],
            )
            operation.side_effect = RuntimeError("private diagnostic")
            self.assertEqual(command({}, ["assemble"]), (1, "primary_draft=refused"))


class OperatorCommand(unittest.TestCase):
    def test_module_refuses_an_unsupported_operation_without_credentials(self):
        from scripts import ci_primary_draft as draft

        output = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(sys, "argv", ["ci_primary_draft", "publish"]),
            redirect_stdout(output),
            self.assertRaises(SystemExit) as status,
        ):
            runpy.run_path(draft.__file__, run_name="__main__")
        self.assertEqual(status.exception.code, 1)
        self.assertEqual(output.getvalue(), "primary_draft=refused\n")


class RetainedIndex(unittest.TestCase):
    def setUp(self):
        from scripts import ci_primary_carrier_qualification as carrier
        from scripts import ci_primary_draft as draft

        self.draft = draft
        fx = self.fx = carrier.CarrierTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        self.attempt = fx.runtime / draft.STORE / "1-1"
        self.views = {}
        for role in draft.receivers.ROLES:
            pin, _ = fx.archive(role)
            self.views[role] = dict(archive=fx.source, index_pin=pin, owner=fx.authority(role))
        result = dict(status="inconclusive", release_ready=False)
        self.assemble = self.enterContext(
            patch.object(draft.combined, "assemble_draft", return_value=result)
        )

    def join(self):
        return self.draft._join(self.fx.root, self.views, self.fx.one)

    def refuse_without_repair(self):
        self.assemble.reset_mock()
        with patch.object(self.draft.carrier, "pack") as pack, self.assertRaises(Rejected):
            self.join()
        pack.assert_not_called()
        self.assemble.assert_not_called()

    def test_missing_role_cannot_be_recreated_from_another_import(self):
        self.join()
        for role in self.views:
            with self.subTest(role=role):
                lost = self.attempt / role
                saved = self.fx.runtime / role
                lost.rename(saved)
                self.refuse_without_repair()
                self.assertFalse(lost.exists())
                saved.rename(lost)

    def test_interrupted_first_import_blocks_retry_in_place(self):
        with patch.dict(self.views["serving"], index_pin=self.fx.one):
            with self.assertRaises(Rejected):
                self.join()
        self.assemble.assert_not_called()
        self.assertTrue((self.attempt / "shared").is_dir())
        self.refuse_without_repair()
        self.assertFalse((self.attempt / "serving").exists())

    def test_different_attempts_refused_before_export(self):
        self.views["serving"]["owner"]["run_owner"]["run_attempt"] += 1
        self.refuse_without_repair()
        self.assertFalse(self.attempt.parent.exists())

    def test_existing_missing_index_cannot_be_repaired_by_a_new_download(self):
        from scripts import frozen_candidate_transfer as transfer

        self.join()
        pin = self.views["shared"]["index_pin"]
        index = self.attempt / "shared" / transfer.CAS / pin
        index.unlink()
        self.refuse_without_repair()
        self.assertFalse(index.exists())


class RecoveryJoin(unittest.TestCase):
    """Synthetic archives. Control measurements and signatures, exercise the real join and CAS."""

    def setUp(self):
        from scripts import ci_primary_draft as draft

        self.draft = draft
        self.statistical_check = draft.combined.adversarial.check

    def prepare(self, fixture=None):
        from scripts import m18_all_reports_qualification as reports

        draft = self.draft
        fx = self.fx = fixture or reports.AllReports()
        self.addCleanup(fx.doCleanups)
        with patch.object(reports, "ROOT", None):
            fx.setUp()
        self.views = {}
        for role, reader in (
            ("shared", draft.combined.shared),
            ("serving", draft.combined.serving),
        ):
            owner = fx.args[role + "_owner"]
            source = fx.archives[role]
            objects = source / draft.combined.transfer.CAS
            index = dict(
                schema_version=1,
                scope=reader.SCOPE,
                classification=draft.combined.transfer.CLASSIFICATION,
                files={f"evidence/{g}.json": pin for g, pin in owner["report_pins"].items()},
                objects={p.name: p.stat().st_size for p in objects.iterdir()},
            )
            if role == "shared":
                index.update(owner)
            else:
                index.update(authority=owner, serving_pin=digest(b"controlled serving"))
            pin = draft.final.retain(source, canonical(index) + b"\n")
            self.views[role] = dict(owner=owner, index_pin=pin, archive=source)
        self.pins = {"M16": fx.args["canary_pins"], "M17": fx.args["recovery_pins"]}
        for role in ("canary", "recovery"):
            fx.archives[role].rename(fx.state / getattr(draft.combined, role).STORE)

    def join(self, pins):
        return self.draft._join(
            self.fx.root, self.views, self.fx.args["plan_pin"], recovery_pins=pins
        )

    def test_partial_recovery_never_falls_back_to_eight(self):
        self.prepare()
        for pins in (
            {},
            {"M16": self.pins["M16"]},
            {"M17": self.pins["M17"]},
            self.pins | {"M16": {"report": self.fx.pins["M16"]}},
            self.pins | {"M17": None},
            self.pins | {"M17": dict(self.pins["M17"], recovery_packet="invalid")},
        ):
            with self.subTest(gates=tuple(pins)), self.assertRaises(Rejected):
                self.join(pins)
        self.assertFalse(self.fx.output.exists())

    def test_inventory_requires_a_decision_before_claiming_the_pair(self):
        self.prepare()
        with self.assertRaises(Rejected):
            self.draft._join(
                self.fx.root,
                self.views,
                self.fx.args["plan_pin"],
                inventory_pin=digest(b"M19"),
            )
        self.assertFalse((self.fx.state / self.draft.STORE).exists())
        self.assertFalse(self.fx.output.exists())

    def test_local_copy_reopens_ten_after_both_originals_are_gone(self):
        self.prepare()
        self.exercise_bundle(secured=False)

    def test_security_archive_and_bundle_reopen_eleven_without_fallback(self):
        self.prepare()
        self.exercise_bundle(secured=True)

    def test_producer_statistics_require_two_originals_with_the_same_isolation(self):
        from scripts import ci_inventory_replay_qualification as fleet

        check = fleet.SignedEvidence()
        self.addCleanup(check.doCleanups)
        check.with_four_deployments(self.capture_inventory)

    def capture_inventory(self, root, *, owner, measured, plan):
        """Use the fleet's frozen candidate for all three versions of the same draft."""
        import shutil

        from scripts import m18_all_reports_qualification as reports

        draft = self.draft
        replay = draft.inventory.replay
        state = root / ".runtime"
        values, _ = replay._original(root, state, owner)
        pins = replay.capture(root, owner=owner, measured=measured)
        frozen = draft.final.pinned(state / draft.combined.transfer.RECEIPT, owner["freeze_pin"])

        class FleetReports(reports.AllReports):
            def stub(self, module, name, result=None):
                # The fleet controls the source check and supplies a real M19 verifier.
                if (module, name) in ((draft.final, "clean"), (replay.retention, "_verify")):
                    return getattr(module, name)
                return super().stub(module, name, result)

            def base_archives(self):
                self.owner = owner
                self.values.update(
                    values,
                    model=values["model_sha256"],
                    model_digest=values["model_sha256"],
                    release_subject=values["subject_sha256"],
                    image=values["image_id"],
                    policy_digest=values["policy"],
                )
                for field in ("cases", "artifacts"):
                    self.plan[field]["M19"] = plan[field]["M19"]
                for name, gates in reports.GROUPS.items():
                    if name == "inventory":
                        continue
                    if name in ("shared", "serving"):
                        draft.final.retain(self.archives[name], frozen)
                    for gate in gates:
                        report = self.reports[gate]
                        for key in report["input_digests"].keys() & self.values.keys():
                            report["input_digests"][key] = self.values[key]
                        self.pins[gate] = draft.final.retain(
                            self.archives[name], canonical(report) + b"\n"
                        )
                self.pins["M19"] = pins["report"]
                super().base_archives()

        fx = FleetReports()
        with (
            patch.object(reports.criteria, "REV", values["source_revision"]),
            patch.object(reports.criteria, "SOURCE", values["source_fingerprint"]),
        ):
            self.prepare(fx)
        shutil.copytree(root / "policies", fx.root / "policies")
        shutil.copytree(state / replay.retention.STORE, fx.state / replay.retention.STORE)
        fx.args["security_pins"]["workspace"] = pins["workspace"]
        fx.args["inventory_pins"] = pins
        self.exercise_bundle(secured=True, statistics=True)
        return pins

    def controller_receipts(self, owner):
        from scripts import ci_original_controller as controller

        fx = self.fx
        intake, isolation = controller.intake, controller.isolation
        for name, reader in (("intake", intake.retention), ("isolation", isolation.lab)):
            fx.archives[name] = fx.archives[name].rename(fx.state / reader.STORE)
        intake_pin = controller.producer.put(
            fx.state,
            intake.RECEIPT,
            dict(
                schema_version=1,
                run_owner=owner["run_owner"],
                source_revision=owner["expected"]["source_revision"],
                demo=owner["freeze"][intake.DEMO],
                controller_reports={g: fx.pins[g] for g in intake.AUTHORITY_FIELDS},
                pins=fx.args["intake_pins"],
                release_ready=False,
            ),
        )
        return controller.producer.put(
            fx.state,
            isolation.RECEIPT,
            dict(
                schema_version=1,
                owner={k: owner[k] for k in self.draft.combined.COMMON},
                reports=fx.group("isolation"),
                upstream={k: owner["report_pins"][k] for k in controller.producer.upstream.GATES},
                intake_pin=intake_pin,
                release_ready=False,
            ),
        )

    def decision_witness(self, owner, retained, read_record, complete):
        from scripts import ci_decision_campaign as decisions

        fx = self.fx
        pins = fx.group("repeat") | fx.group("promotion")
        paths = []
        for group, gate in (("repeat", "M06"), ("promotion", "M10")):
            folder = fx.archives[group].rename(fx.state / f"m18-{gate}-originals")
            paths.append(folder / self.draft.combined.transfer.CAS / pins[gate])
        record = dict(
            schema_version=1,
            run_owner=owner["run_owner"],
            isolation_pin=retained["isolation_pin"],
            freeze_pin=owner["freeze_pin"],
            pins=pins,
            release_ready=False,
        )
        name = decisions.RECEIPT
        for field in ("freeze_pin", "isolation_pin"):
            pin = decisions.producer.put(fx.state, name, record | {field: digest(b"other")})
            with self.subTest(wrong=field), self.assertRaises(Rejected):
                read_record(schema_version=2, decision_pin=pin)
        pin = decisions.producer.put(fx.state, name, record)
        v2 = dict(schema_version=2, decision_pin=pin)
        with self.assertRaises(Rejected):
            read_record(schema_version=3, decision_pin=pin, inventory_pin=digest(b"absent M19"))
        result = read_record(**v2)
        self.assertEqual(read_record(**v2), result)
        joined, _ = fx.read_draft(result)
        self.assertEqual(joined["reports"], complete["reports"] | pins)
        self.assertEqual(len(joined["reports"]), 20)
        self.inventory_witness(owner, retained, read_record, pin, result, joined["reports"])
        self.assertEqual(read_record(**v2), result)
        for source in (fx.state / name, *paths):
            original = source.read_bytes()
            source.unlink()
            with self.subTest(decision_missing=source.name), self.assertRaises(Rejected):
                read_record(**v2)
            self.assertFalse(source.exists())
            source.write_bytes(original)

    def review_join(self, read_record, v3, prior, options):
        """Exercise external owner pins and the exact draft set. Only M22 routing is simulated here."""
        from scripts import m18_join_inputs as inputs

        fx, draft = self.fx, self.draft
        parent = fx.state / "m18-join-inputs"
        parent.mkdir()
        archive = fx.archives["review"].rename(parent / "review")
        request = {
            k: options[k] for k in inputs.FIELDS if k not in ("review_pin", "schema_version")
        }
        request.update(schema_version=1, review_pin=fx.pins["M22"])
        path = fx.state / "evidence/M18-join.json"

        def write(value):
            path.write_bytes(canonical(value) + b"\n")
            return digest(path.read_bytes())

        # Wholly separate owner input. A re-pinned join must still match both receivers.
        with patch.object(draft.combined, "assemble_draft") as combine:
            foreign = write(request | dict(shared_index_pin=digest(b"other import")))
            with self.assertRaises(Rejected):
                read_record(join_pin=foreign, **v3)
            combine.assert_not_called()

        pin = write(request)
        with (
            patch.object(draft.combined, "assemble_draft", return_value=prior),
            self.assertRaisesRegex(Rejected, "parallel-draft-reports"),
        ):
            read_record(join_pin=pin, **v3)

        def change(*args, **kwargs):
            write(request | dict(review_pin=digest(b"replace")))
            return prior

        with (
            patch.object(draft.combined, "assemble_draft", side_effect=change),
            self.assertRaises(Rejected),
        ):
            read_record(join_pin=pin, **v3)
        self.assertEqual(write(request), pin)
        # This intentionally inconclusive report cannot pass the genuine M22 reader.
        with (
            patch.object(draft.combined, "_publish") as publish,
            self.assertRaises((Rejected, draft.final.Missing)),
        ):
            read_record(join_pin=pin, **v3)
        publish.assert_not_called()
        with patch.object(
            draft.combined.review, "replay", return_value=fx.group("review")
        ) as review:
            result = read_record(join_pin=pin, **v3)
        self.assertEqual(review.call_args.args[1], archive.resolve())
        self.assertEqual(review.call_args.kwargs["pin"], request["review_pin"])
        full, receipt = fx.read_draft(result)
        self.assertEqual(set(full["reports"]), set(draft.final.CHILDREN))
        self.assertEqual(len(full["reports"]), 22)
        self.assertEqual(full["reports"]["M22"], request["review_pin"])
        self.assertFalse(receipt["release_ready"])
        self.assertEqual(receipt["status"], "inconclusive")
        self.assertFalse(list(fx.state.glob(".originals-*")))
        self.assertFalse(list(fx.state.rglob("data.dump")))
        expected = dict(
            options,
            review_archive=archive.resolve(),
            review_pin=request["review_pin"],
            producer_join_pin=pin,
        )
        with self.subTest(consumer="primary"):
            self.reopen_primary(v3, pin, result, expected)
            self.assertEqual(fx.read_draft(result), (full, receipt))

    def reopen_primary(self, originals, join_pin, result, options):
        """Reopen the existing pair and encrypted backup without the receiver views."""
        fx, draft = self.fx, self.draft
        pins = dict(plan_pin=fx.args["plan_pin"], join_pin=join_pin)
        draft_pin = result["index_sha256"]
        store = fx.state / "m18-join-inputs"
        bundle = fx.state / draft.bundle.FILE

        @contextmanager
        def witnessed(root, *, plan_pin, owner):
            self.assertEqual(root.resolve(), fx.root.resolve())
            self.assertEqual(plan_pin, pins["plan_pin"])
            self.assertEqual(owner, options["serving_owner"])
            yield campaign.KEY, draft.ci_tip_witness.validate_originals(originals)

        def reread(args):
            return draft.combined.assemble_draft(fx.root, **args, expected_draft_pin=draft_pin)

        with (
            patch("scripts.m18_primary_witness.opened", side_effect=witnessed) as witness,
            patch.object(draft.combined.review, "replay", return_value=fx.group("review")),
        ):
            from scripts import m18_primary_archives as primary

            # A complete role under the legacy join path cannot replace a lost primary.
            for source, alternate in (
                (options["shared_archive"], store / "shared"),
                (options["serving_archive"], store / "serving"),
                (options["inventory_archive"], store / "inventory"),
                (bundle, store / bundle.name),
                (fx.output / "receipts" / f"{draft_pin}.json", store / "receipt.json"),
            ):
                with self.subTest(missing=source.name):
                    source.rename(alternate)
                    try:
                        with self.assertRaises(Rejected), primary.opened(fx.root, **pins) as args:
                            reread(args)
                        self.assertFalse(source.exists())
                        self.assertFalse(list(fx.state.glob(".originals-*")))
                        self.assertFalse(list(fx.state.rglob("data.dump")))
                    finally:
                        alternate.rename(source)

            wrong = dict(pins, join_pin=digest(b"other join"))
            with self.assertRaises(Rejected), primary.opened(fx.root, **wrong):
                self.fail("unverified join")

            # The two private paths expire at each exit. All other paths and pins must
            # match the original assembly, including every producer receipt and the join.
            from scripts import ci_original_custody as custody

            for attempt in range(2):
                witness.reset_mock()
                with (
                    custody.observe(fx.state.resolve()) as seen,
                    primary.opened(fx.root, **pins) as args,
                ):
                    private = args["recovery_archive"].parent
                    self.assertEqual(private.parent, fx.state.resolve())
                    self.assertTrue(private.name.startswith(".originals-"))
                    self.assertEqual(
                        args,
                        dict(
                            options,
                            canary_archive=private / draft.combined.canary.STORE,
                            recovery_archive=private / draft.combined.recovery.STORE,
                        ),
                    )
                    backup = fx.readers["recovery"].return_value[1]
                    dump = args["recovery_archive"] / "backups" / backup / "data.dump"
                    self.assertTrue(dump.is_file())
                    self.assertEqual(reread(args), result)
                witness.assert_called_once()
                self.assertFalse(private.exists())
                self.assertFalse(list(fx.state.rglob("data.dump")))
                self.assertEqual(digest(bundle.read_bytes()), originals["bundle_pin"])
                if attempt == 0:
                    self.roundtrip_originals(originals, seen)

    def roundtrip_originals(self, originals, seen):
        """Remove the seven stores, receipts and encrypted bundle before the second replay."""
        from tempfile import TemporaryDirectory

        from scripts import ci_original_copy as copy
        from scripts import ci_original_custody as custody

        state = self.fx.state.resolve()
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            private = root / "private"
            private.mkdir(mode=0o700)
            # This receiver must never create keys or sign. Cross-check which files
            # suffice for replay independently of the producer's signed transport test.
            self.assertEqual(set(seen), set(custody.STORES))
            self.assertTrue(all(seen.values()))
            receipts = custody.receipts.files(state, originals)
            manifest = {
                **receipts,
                custody.bundle.FILE: originals["bundle_pin"],
                **{
                    f"{store}/evidence/M18-objects/{ref}": ref
                    for store, refs in seen.items()
                    for ref in refs
                },
            }
            copy.install(state, private, manifest)
            self.assertEqual(custody.receipts.files(private, originals), receipts)
            self.assertEqual(
                {p.relative_to(private).as_posix() for p in private.rglob("*") if p.is_file()},
                set(manifest),
            )
            # Move originals out of reach, including unobserved objects. The operator
            # must be able to replay from the authenticated file list alone.
            previous = Path(self.enterContext(TemporaryDirectory(dir=state)))
            for name in (
                *custody.STORES,
                *receipts,
                custody.bundle.FILE,
            ):
                (state / name).rename(previous / Path(name).name)
            self.assertFalse(any((state / name).exists() for name in manifest))
            copy.install(private, state, manifest)
            self.assertEqual(custody.receipts.files(state, originals), receipts)

    def inventory_witness(self, owner, retained, read_record, decision_pin, v2, reports):
        fx, draft = self.fx, self.draft
        inventory = draft.inventory
        pins = fx.args["inventory_pins"]
        self.assertEqual(set(pins), {"report", "primary", "fleet_inputs", "workspace", "sql"})
        self.assertNotEqual(retained["criteria_sha256"], fx.args["plan_pin"])
        context = dict(
            schema_version=1,
            run_owner=owner["run_owner"],
            freeze_pin=owner["freeze_pin"],
            isolation_pin=retained["isolation_pin"],
            release_ready=False,
        )
        measured = {k: pins[k] for k in inventory.replay.MEASURED}
        measurement_pin = inventory.producer.put(
            fx.state, inventory.campaign.RECEIPT, dict(context, measured=measured)
        )
        record = dict(
            context,
            measurement_pin=measurement_pin,
            offline_pin=retained["offline_pin"],
            criteria_sha256=retained["criteria_sha256"],
            status="inconclusive",
            pins=pins,
            count=14,
        )

        def save(**changes):
            pin = inventory.producer.put(fx.state, inventory.RECEIPT, record | changes)
            return dict(schema_version=3, decision_pin=decision_pin, inventory_pin=pin)

        with patch.object(draft.combined, "assemble_draft") as combine:
            for change in (
                dict(criteria_sha256=fx.args["plan_pin"]),
                dict(offline_pin=digest(b"other stop")),
                dict(isolation_pin=digest(b"other isolation")),
                dict(freeze_pin=digest(b"other freeze")),
                dict(pins=dict(pins, primary=digest(b"other primary"))),
            ):
                with self.subTest(mismatch=next(iter(change))), self.assertRaises(Rejected):
                    read_record(**save(**change))
            v3 = save()
            security_path = fx.state / draft.security.ARCHIVE_RECEIPT
            original = security_path.read_bytes()
            security = decode(original)
            security["pins"]["workspace"] = digest(b"other workspace")
            security_path.write_bytes(canonical(security) + b"\n")
            with self.assertRaisesRegex(Rejected, "parallel-inventory-workspace"):
                read_record(**v3, security_pin=digest(security_path.read_bytes()))
            security_path.write_bytes(original)
            combine.assert_not_called()

        result = read_record(**v3)
        self.assertEqual(read_record(**v3), result)
        joined, receipt = fx.read_draft(result)
        self.assertEqual(joined["reports"], reports | {"M19": pins["report"]})
        self.assertEqual(set(joined["reports"]), set(draft.final.CHILDREN) - {"M22"})
        self.assertEqual(len(joined["reports"]), 21)
        self.assertEqual(receipt["inventory_reports"], pins)
        with (
            patch.object(draft.combined, "assemble_draft", return_value=v2) as combine,
            self.assertRaisesRegex(Rejected, "parallel-draft-reports"),
        ):
            read_record(**v3)
        self.assertEqual(combine.call_count, 1)
        self.assertEqual(combine.call_args.kwargs["producer_inventory_pin"], v3["inventory_pin"])
        self.review_join(read_record, retained | v3, result, combine.call_args.kwargs)

        path = fx.state / inventory.RECEIPT
        original = path.read_bytes()

        def change_after_replay(*args, **kwargs):
            path.write_bytes(original + b" ")
            return result

        with (
            patch.object(draft.combined, "assemble_draft", side_effect=change_after_replay),
            self.assertRaisesRegex(Rejected, "digest-mismatch"),
        ):
            read_record(**v3)
        path.write_bytes(original)
        archive = fx.state / draft.combined.inventory.STORE
        objects = archive / draft.combined.transfer.CAS
        report = decode(draft.final.blob(archive, pins["report"]))
        for source in (
            path,
            fx.state / inventory.campaign.RECEIPT,
            fx.state / draft.decisions.RECEIPT,
            archive,
            objects / pins["report"],
            objects / report["artifact_hashes"]["previous_fleet_journal"],
        ):
            lost = source.rename(fx.state / "missing-original")
            try:
                with self.subTest(lost=source.name), self.assertRaises(Rejected):
                    read_record(**v3)
                self.assertFalse(source.exists())
            finally:
                lost.rename(source)
        self.assertEqual(read_record(**v3), result)

    def exercise_bundle(self, *, secured, statistics=False):
        import shutil

        from scripts.ci_producer_cluster_qualification import OWNER

        fx = self.fx
        bundle = self.draft.bundle
        for view in self.views.values():
            view["owner"]["run_owner"] = fx.owner["run_owner"] if statistics else OWNER.copy()
        owner = self.views["serving"]["owner"]
        for gate, role in (("M16", "canary"), ("M17", "recovery")):
            pin = fx.pins[gate]
            folder = fx.state / bundle.READERS[gate].STORE
            contents = {pin: self.draft.final.blob(folder, pin)}
            reader = fx.readers[role]
            if gate == "M16":
                reader.return_value = contents
            else:
                reader.return_value = (contents, *reader.return_value[1:])
        copy_pin = bundle.seal(
            fx.root, fx.state, key=campaign.KEY, owner=owner, pins=self.pins, values=fx.values
        )
        for reader in bundle.READERS.values():
            shutil.rmtree(fx.state / reader.STORE)

        options = {}
        if statistics:
            from scripts import ci_original_statistical_qualification as original
            from scripts import m18_adversarial_retention_qualification as fixtures
            from scripts import m18_delivery_plan

            # Register actual M08/M09 inventories before creating either report.
            plan = m18_delivery_plan.inventory(fixtures.ROOT)
            for name in ("cases", "artifacts"):
                for gate in ("M08", "M09"):
                    fx.plan[name][gate] = plan[name][gate]
            fx.plan_path.write_bytes(canonical(fx.plan) + b"\n")
            fx.args["plan_pin"] = digest(fx.plan_path.read_bytes())
            for name, value in fixtures.fixture_values("M08", "M09").items():
                fx.values.setdefault(name, value)
            fx.values["source"] = fx.values["source_fingerprint"]
            fx.adversarial.side_effect = self.statistical_check
        if secured:
            from scripts import ci_original_security as producer

            for view in self.views.values():
                view["producer_offline_pin"] = digest(b"offline")
            criteria = {k: v for k, v in fx.plan.items() if k != "reviewer_key"}
            archive = fx.archives["security"].rename(
                fx.state / self.draft.combined.security.ARCHIVE
            )
            record = dict(
                schema_version=1,
                status="inconclusive",
                release_ready=False,
                run_owner=owner["run_owner"],
                freeze_pin=owner["freeze_pin"],
                isolation_pin=self.controller_receipts(owner) if statistics else digest(b"M05"),
                security_pin=digest(b"M23"),
                offline_pin=digest(b"offline"),
                criteria_sha256=digest(canonical(criteria)),
                count=len(fx.reports["M23"]["cases"]),
                pins=fx.args["security_pins"],
            )

            def store(**changes):
                path = fx.state / producer.ARCHIVE_RECEIPT
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(canonical(record | changes) + b"\n")
                options["security_pin"] = digest(path.read_bytes())

        def assemble():
            return self.draft._from_bundle(
                fx.root,
                self.views,
                fx.args["plan_pin"],
                key=campaign.KEY,
                pins=self.pins,
                bundle_pin=copy_pin,
                **options,
            )

        if statistics:
            from scripts import ci_original_statistical as statistical

            store()
            receipt = fx.state / statistical.RECEIPT
            proof_ref, campaigns = original.capture_pair(
                fx.root, owner, fx.values, criteria, isolation_pin=record["isolation_pin"]
            )
            stats = fx.state / statistical.archive.STORE
            proof = decode(self.draft.final.pinned(receipt, proof_ref["receipt_pin"]))
            group = proof["pins"]
            for gate, folder in statistical.archive.NAMES.items():
                shutil.rmtree(fx.state / folder)
                (fx.state / f"evidence/{gate}.json").unlink()

            def save_stats(**changes):
                receipt.write_bytes(canonical(proof | changes) + b"\n")
                options["statistical_pin"] = digest(receipt.read_bytes())

            other = digest(b"other")
            for change in (
                dict(isolation_pin=other),
                dict(freeze_pin=other),
                dict(criteria_sha256=other),
                dict(run_owner=dict(OWNER, run_attempt=2)),
                dict(status="pass"),
                dict(release_ready=True),
                dict(statistical_pin=record["security_pin"]),
                dict(statistical_pin=record["isolation_pin"]),
                dict(pins={"M09": group["M09"]}),
                dict(pins=dict(group, M08=group["M09"])),
                dict(pins=dict(group, M09=other)),
                dict(counts=dict(proof["counts"], M08=True)),
                dict(counts=dict(proof["counts"], M09=0)),
                dict(extra=other),
            ):
                save_stats(**change)
                with self.subTest(change=change), self.assertRaises(Rejected):
                    assemble()
            save_stats()
            with patch.dict(options, statistical_pin=other), self.assertRaises(Rejected):
                assemble()
            with patch.dict(options, security_pin=None), self.assertRaises(Rejected):
                assemble()
            receipt.write_bytes(canonical(proof))
            with (
                patch.dict(options, statistical_pin=digest(receipt.read_bytes())),
                self.assertRaises(Rejected),
            ):
                assemble()
            save_stats()
            self.assertFalse(fx.output.exists())
            self.assertFalse((fx.state / self.draft.STORE).exists())

            def change_statistics(*args, **kwargs):
                receipt.write_bytes(b"changed during replay")
                return fx.security.return_value

            with (
                patch.object(fx.security, "side_effect", change_statistics),
                self.assertRaises(Rejected),
            ):
                assemble()
            self.assertFalse(fx.output.exists())
            save_stats()
            self.assertEqual(options["statistical_pin"], proof_ref["receipt_pin"])
            for gate, pin in campaigns.items():
                material = stats / self.draft.combined.transfer.CAS / pin
                saved = material.read_bytes()
                material.unlink()
                with self.subTest(missing_material=gate), self.assertRaises(Rejected):
                    assemble()
                self.assertFalse(fx.output.exists())
                self.assertFalse(material.exists())
                material.write_bytes(saved)
        elif secured:
            other = digest(b"other")
            for change in (
                dict(freeze_pin=other),
                dict(run_owner=dict(OWNER, run_attempt=2)),
                dict(release_ready=True),
                dict(count=True),
                dict(count=0),
                dict(count=record["count"] + 1),
                dict(offline_pin=other),
                dict(security_pin=record["isolation_pin"]),
                dict(criteria_sha256=other),
                dict(pins=dict(record["pins"], proposal=other)),
                dict(pins=dict(record["pins"], index=None)),
                dict(extra=True),
            ):
                store(**change)
                with self.subTest(field=next(iter(change))), self.assertRaises(Rejected):
                    assemble()
            store()
            with (
                patch.dict(self.views["shared"], producer_offline_pin=other),
                self.assertRaises(Rejected),
            ):
                assemble()
            with patch.dict(options, security_pin=other), self.assertRaises(Rejected):
                assemble()
            self.assertFalse(fx.output.exists())
            self.assertFalse((fx.state / self.draft.STORE).exists())
            # A changed proof during the final archive replay must not issue even a draft.
            receipt_path = fx.state / producer.ARCHIVE_RECEIPT
            original = receipt_path.read_bytes()

            def change_proof(*args, **kwargs):
                receipt_path.write_bytes(original + b" ")
                return fx.security.return_value

            with (
                patch.object(fx.security, "side_effect", change_proof),
                self.assertRaises(Rejected),
            ):
                assemble()
            self.assertFalse(fx.output.exists())
            receipt_path.write_bytes(original)
        result = assemble()
        self.assertEqual(assemble(), result)
        joined, receipt = fx.read_draft(result)
        self.assertEqual(len(joined["reports"]), 10 + int(secured) + 2 * int(statistics))
        if statistics:
            from scripts.ci_tip_witness import validate_originals

            # Feed the same synthetic archives into the journal-backed path. All
            # twelve digests have to satisfy the real signed inventory schema.
            retained = validate_originals(
                dict(
                    schema_version=1,
                    release_ready=False,
                    freeze_pin=owner["freeze_pin"],
                    isolation_pin=record["isolation_pin"],
                    criteria_sha256=record["criteria_sha256"],
                    offline_pin=record["offline_pin"],
                    recovery_pins=self.pins,
                    bundle_pin=copy_pin,
                    **options,
                )
            )

            def read_record(*, join_pin=None, **updates):
                return self.draft._from_witness(
                    fx.root,
                    self.views,
                    fx.args["plan_pin"],
                    key=campaign.KEY,
                    originals=retained | updates,
                    join_pin=join_pin,
                )

            from scripts import ci_original_controller as controller

            witness_result = read_record()
            self.assertEqual(read_record(), witness_result)
            complete, _ = fx.read_draft(witness_result)
            self.assertEqual(
                complete["reports"], joined["reports"] | fx.group("isolation") | fx.group("intake")
            )
            self.assertEqual(len(complete["reports"]), 18)
            self.decision_witness(owner, retained, read_record, complete)
            self.assertEqual(read_record(), witness_result)
            for source in (
                fx.state / controller.isolation.RECEIPT,
                fx.state / controller.intake.RECEIPT,
                fx.archives["isolation"] / self.draft.combined.transfer.CAS / fx.pins["M05"],
                fx.archives["intake"] / self.draft.combined.transfer.CAS / fx.pins["M21"],
            ):
                original = source.read_bytes()
                source.unlink()
                with self.subTest(lost=source.name), self.assertRaises(Rejected):
                    read_record()
                self.assertFalse(source.exists())
                source.write_bytes(original)
            self.assertEqual(assemble(), result)
            for field in ("bundle_pin", "security_pin", "statistical_pin"):
                with self.subTest(replaced=field), self.assertRaises(Rejected):
                    read_record(**{field: digest(b"substituted")})
            self.assertEqual(receipt["adversarial_reports"], group)
            for gate, pin in group.items():
                self.assertEqual(joined["reports"][gate], pin)
                source = stats / self.draft.combined.transfer.CAS / pin
                original = source.read_bytes()
                source.unlink()
                with self.subTest(missing=gate), self.assertRaises(Rejected):
                    assemble()
                with self.subTest(witness_missing=gate), self.assertRaises(Rejected):
                    read_record()
                self.assertFalse(source.exists())
                source.write_bytes(original)
        if secured:
            self.assertEqual(joined["reports"]["M23"], fx.pins["M23"])
            report = archive / self.draft.combined.transfer.CAS / fx.pins["M23"]
            original = report.read_bytes()
            report.write_bytes(original + b" ")
            with self.assertRaises(Rejected):
                assemble()
            report.write_bytes(original)
        self.assertFalse(result["release_ready"])
        self.assertEqual(receipt["recovery_reports"], self.pins["M17"])
        self.assertFalse(list(fx.state.glob(".originals-*")))
        (fx.state / bundle.FILE).unlink()
        with self.assertRaises(Rejected):
            assemble()

    def test_local_copy_is_exclusive_and_refusal_precedes_pair_creation(self):
        self.prepare()
        fx = self.fx
        with patch.object(
            self.draft.bundle, "restored", side_effect=Rejected("untrusted-local")
        ) as reopened:
            with self.assertRaisesRegex(Rejected, "untrusted-local"):
                self.draft._from_bundle(
                    fx.root,
                    self.views,
                    fx.args["plan_pin"],
                    key=campaign.KEY,
                    pins=self.pins,
                    bundle_pin=digest(b"copy"),
                )
        self.assertEqual(reopened.call_args.kwargs["pins"], self.pins)
        self.assertFalse(fx.output.exists())
        self.assertFalse((fx.state / self.draft.STORE).exists())

    def test_foreign_recovery_and_substitution_of_a_previous_eight_are_rejected(self):
        self.prepare()
        fx = self.fx
        fx.readers["recovery"].side_effect = Rejected("foreign-attempt")
        with self.assertRaisesRegex(Rejected, "foreign-attempt"):
            self.join(self.pins)
        self.assertFalse(fx.output.exists())
        eight = self.draft._join(fx.root, self.views, fx.args["plan_pin"])
        with (
            patch.object(self.draft.combined, "assemble_draft", return_value=eight),
            self.assertRaisesRegex(Rejected, "parallel-draft-reports"),
        ):
            self.join(self.pins)

    def test_ten_reports_after_removing_both_sources_and_refusal_on_loss(self):
        import shutil

        self.prepare()
        fx = self.fx
        eight = self.draft._join(fx.root, self.views, fx.args["plan_pin"])
        original, _ = fx.read_draft(eight)
        self.assertEqual(set(original["reports"]), set(fx.group("serving") | fx.group("shared")))
        for view in self.views.values():
            shutil.rmtree(view["archive"])
        result = self.join(self.pins)
        self.assertEqual(self.join(self.pins), result)
        joined, receipt = fx.read_draft(result)
        self.assertEqual(
            joined["reports"], original["reports"] | fx.group("canary") | fx.group("recovery")
        )
        self.assertEqual(len(joined["reports"]), 10)
        for role in ("shared", "serving"):
            self.assertEqual(receipt[role + "_index_sha256"], self.views[role]["index_pin"])
        for role, gate in (("canary", "M16"), ("recovery", "M17")):
            self.assertEqual(receipt[role + "_reports"], self.pins[gate])
            call = fx.readers[role].call_args.kwargs
            self.assertEqual(call["run_owner"], fx.owner["run_owner"])
            self.assertEqual(call["freeze"], fx.owner["freeze"])
        self.assertEqual(fx.read_draft(eight)[0], original)
        recovery = fx.state / self.draft.combined.recovery.STORE
        missing = recovery / self.draft.combined.transfer.CAS / fx.pins["M17"]
        missing.unlink()
        with self.assertRaises(self.draft.final.Missing):
            self.join(self.pins)
        self.assertFalse(missing.exists())


class EncryptedPair(unittest.TestCase):
    """Actual signed model closure and receiver packets. Network and live services are fixtures."""

    def publish_originals(self, owner, binding, origin, reports, api, key):
        """Controlled synthetic upstream payloads, original signatures and journal checks."""
        import time
        from tempfile import TemporaryDirectory

        from mlsecops import ci_transfer
        from scripts import ci_campaign_control as control
        from scripts import ci_campaign_handoff as publication
        from scripts import ci_candidate_transfer as candidate
        from scripts import ci_operator_tip as operator
        from scripts import ci_origin_backup_qualification as originals
        from scripts import ci_private_assets_qualification as working
        from scripts import ci_tip_witness as witness

        run = binding["run_owner"]
        tag = f"ci-candidate-{run['run_id']}-{run['run_attempt']}"
        self.enterContext(patch.object(working, "TAG", tag))
        self.enterContext(patch.object(working, "REF", "refs/tags/" + tag))
        store = originals.PrivateStore()
        descriptor = originals.RELEASE | dict(name="ci-origin-123456-1")
        store.origin.update(name=descriptor["name"], tag_name=descriptor["name"])
        remote = journal_fixture.JournalAPI()
        parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        signer = parent / "journal.pem"
        trusted = signing.create_key(signer)
        pins = dict(
            **binding,
            trusted_public=trusted,
            origin_release=descriptor,
            journal_release=journal_fixture.PIN.copy(),
        )
        append = originals.journal.publisher(
            remote,
            key_path=signer,
            key=key,
            journal=pins["journal_release"],
            trusted_public=trusted,
            **binding,
        )
        packets = {}
        now = int(time.time())
        for name, phase in control.PHASES.items():
            raw = b"controlled-original" if name.startswith("candidate-") else name.encode()
            ctx = candidate._context(owner, phase, digest(raw), now - 1, now + 1600)
            envelope = ci_transfer.seal(raw, key=key, context=ctx)
            packets[name] = dict(
                context=ctx,
                envelope=envelope,
                ciphertext_sha256=digest(envelope),
                handling="private",
                release_ready=False,
            )
            if name.startswith("candidate-"):
                packets[name]["manifest_sha256"] = digest(raw)
        steps = []

        def record(value):
            steps.append((append(value), deepcopy(value)))

        publication.publish(
            store,
            owner=owner,
            origin=origin,
            reports=reports,
            packets=packets,
            key=key,
            checkpoint=record,
        )
        self.assertEqual(len(steps), 8)
        tip, closed = steps[-1]
        bound = dict(**binding, release=descriptor, checkpoint=closed)
        originals.backup.copy_originals(store, key=key, **bound)
        signed = witness.seal(tip, key=key, key_path=signer, **pins)
        originals.backup.put_witness(store, signed, **bound)

        # Expose only retained assets. No operation can read the working originals.
        class ReadOnly:
            def route(self, path):
                if path.startswith(originals.ASSETS):
                    identifier = int(path.removeprefix(originals.ASSETS))
                    if identifier in store.saved:
                        return store
                    if identifier in remote.data:
                        return remote
                    return api
                if path.startswith(originals.PATH):
                    return store
                if path.startswith(working.ROOT + "/releases/701"):
                    return api
                return remote

            def json(self, method, path):
                if method != "GET":
                    raise AssertionError("read only")
                return self.route(path).json(method, path)

            def download(self, path, limit):
                return self.route(path).download(path, limit)

        folder = parent / "tip"
        reader = ReadOnly()
        self.assertEqual(operator.capture(folder, api=reader, key=key, **pins), tip)
        return reader, folder, pins

    def encrypted_pair(self):
        import shutil

        from scripts import ci_primary_draft as draft
        from scripts import ci_primary_handoff as handoff
        from scripts import ci_primary_store_qualification as remote
        from scripts import m18_combined_retention_qualification as joint

        class Fixture(joint.CombinedTests):
            pass

        original = joint.six.ServingExportTests.setUp
        create, sign = signing.create_key, signing.sign

        def campaign_owner(fx):
            original(fx)
            fx.owner["run_owner"].update(
                repository=terminal.OWNER["repository"], producer_job="producer"
            )

        self.addCleanup(Fixture.doClassCleanups)
        with patch.object(joint.six.ServingExportTests, "setUp", campaign_owner):
            Fixture.setUpClass()
        fx = Fixture()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        root = fx.root
        serving = fx.args["serving_owner"]
        owner = {k: serving[k] for k in joint.COMMON}
        run = owner["run_owner"]
        source = {k: owner["expected"][k] for k in joint.transfer.delivery.SOURCE}
        origin = dict(workspace_id="a" * 32, container_id="c" * 64, offline_pin="e" * 64)
        binding = dict(run_owner=run, source=source)
        key = campaign.KEY
        api = remote.ReleaseAPI()
        primary = remote.RELEASE | dict(name="ci-primary-123456-1", release_id=701)
        api.release["id"] = 701
        api.next_id = 500
        self.enterContext(patch.object(remote, "PATH", remote.ROOT + "/releases/701"))
        api.release.update(name=primary["name"], tag_name=primary["name"])
        keys = {}
        with patch.object(signing, "create_key", create), patch.object(signing, "sign", sign):
            for job, (role, archive, replay) in enumerate(
                (("shared", fx.pair, fx.pair_result), ("serving", fx.six, fx.six_result)), 11
            ):
                args = fx.args[role + "_owner"]
                counts = {
                    g: len(decode(joint.final.blob(archive, args["report_pins"][g]))["cases"])
                    for g in handoff.GATES[role]
                }
                captured = dict(
                    destination=archive,
                    index_pin=fx.args[role + "_index_pin"],
                    arguments=args,
                    replay=replay,
                    release_ready=False,
                    origin=origin,
                    cleanup_owner=run | dict(producer_job=role),
                    cleanup=dict.fromkeys(handoff.CLEANUP[role], True),
                    consumer_offline=digest(role.encode()),
                    gate_counts=counts,
                )
                packet, public = handoff.seal(root, captured, role=role, key=key, **binding)
                api.install(role + ".bin", packet)
                keys[role] = dict(job_id=job, public=public)
                shutil.rmtree(archive)

        # Public job responses come only from the controlled network fixture.
        # The real terminal reader validates both signed carriers and their owner.
        caller = terminal.TerminalTests()
        caller.setUp()
        rows = caller.rows
        jobs = rows[terminal.JOB_LIST]
        for number, name in enumerate(("contracts", "image", "image_cleanup"), 20):
            jobs["jobs"].append(dict(jobs["jobs"][0], name=name, id=number))
        jobs["total_count"] = len(jobs["jobs"])
        sha = source["source_revision"]
        rows[terminal.BASE + "/commits/" + sha] = {"sha": sha}
        path = terminal.BASE + "/actions/runs/" + str(run["run_id"])
        for old, new in (
            (terminal.RUN, path),
            (terminal.ATTEMPT, path + "/attempts/1"),
            (terminal.JOB_LIST, path + "/attempts/1/jobs?per_page=100"),
        ):
            rows[new] = rows[old]
        for row in (rows[path], rows[path + "/attempts/1"], *jobs["jobs"]):
            row.update(head_sha=sha, conclusion="success")
            row["run_id" if "name" in row else "id"] = run["run_id"]

        reports = {g: serving["report_pins"][g] for g in ("M02", "M03", "M07")}
        with patch.object(signing, "create_key", create), patch.object(signing, "sign", sign):
            reader, folder, pins = self.publish_originals(owner, binding, origin, reports, api, key)
        config = dict(
            **pins,
            primary_release=primary,
            receiver_keys=keys,
            expected_jobs=[j["name"] for j in jobs["jobs"]],
            plan_sha256=fx.args["plan_pin"],
        )

        def assemble(*, recovery_pins=None):
            self.assertFalse(fx.pair.exists())
            self.assertFalse(fx.six.exists())
            return draft.assemble(
                root,
                reader_api=reader,
                source_api=caller.public_api,
                config=config,
                key=key,
                tip_folder=folder,
                recovery_pins=recovery_pins,
            )

        return fx, api, caller, assemble

    def test_eight_reports_survive_both_encrypted_transfers_and_directory_removal(self):
        from scripts import ci_primary_draft as draft
        from scripts import m18_combined_retention_qualification as joint

        fx, api, caller, assemble = self.encrypted_pair()
        with redirect_stdout(io.StringIO()) as output:
            pair = fx.runtime / draft.STORE / "123456-1"
            # A lone ciphertext must not create even the first retained role.
            with patch.object(api, "rows", api.rows[:1]), self.assertRaises(Rejected):
                assemble()
            self.assertFalse(pair.exists())
            self.assertFalse(fx.output.exists())
            self.assertFalse(list(fx.runtime.glob("primary-restore-*")))
            result = assemble()
            self.assertEqual((result["status"], result["release_ready"]), ("inconclusive", False))
            self.assertEqual(assemble(), result)
            self.assertFalse(list(fx.runtime.glob("primary-restore-*")))
            index = decode(joint.final.blob(fx.output, result["index_sha256"]))
            self.assertEqual(
                set(index["reports"]), {"M02", "M03", "M07", "M11", "M12", "M13", "M14", "M15"}
            )
            for name, pin in index["reports"].items():
                role = "shared" if name in ("M11", "M12") else "serving"
                archive = pair / role
                report = decode(joint.final.blob(archive, pin))
                self.assertEqual(report["gate"], name)
                for ref in report["artifact_hashes"].values():
                    joint.final.blob(archive, ref)
            # Neither a previous draft nor a complete remote pair can fill a local gap.
            missing = pair / "serving"
            saved = fx.runtime / "saved-serving"
            missing.rename(saved)
            with self.assertRaises(Rejected):
                assemble()
            self.assertFalse(missing.exists())
            self.assertFalse(list(fx.runtime.glob("primary-restore-*")))
            saved.rename(missing)
            damaged = pair / "shared" / joint.transfer.CAS / index["reports"]["M11"]
            damaged.unlink()
            with self.assertRaises(Rejected):
                assemble()
            self.assertFalse(damaged.exists())
            self.assertFalse(list(fx.runtime.glob("primary-restore-*")))
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(api.uploads, [])
        self.assertEqual(caller.private.mutations, [])

    def test_foreign_originals_refused_after_both_encrypted_transfers(self):
        """Three distinct candidates. Never relabel the packets to manufacture a ten-report pass."""
        import shutil
        from contextlib import ExitStack
        from tempfile import TemporaryDirectory

        from mlsecops import final_evidence as final
        from scripts import ci_primary_draft as draft
        from scripts.m18_canary_retention_qualification import OriginalCanary
        from scripts.m18_recovery_retention_qualification import Retention

        groups = (
            ("M16", draft.combined.canary, OriginalCanary),
            ("M17", draft.combined.recovery, Retention),
        )
        pins = {}
        # Close each producer and its controlled infrastructure before opening the next.
        with TemporaryDirectory() as staging:
            for gate, reader, fixture in groups:
                with ExitStack() as stack:
                    stack.callback(fixture.doClassCleanups)
                    fixture.setUpClass()
                    child = fixture()
                    stack.callback(child.doCleanups)
                    child.setUp()
                    result = child.result if gate == "M16" else child.capture()
                    source = child.folder if gate == "M16" else child.archive
                    pins[gate] = child.owner["pins"].copy()
                    self.assertEqual(result, {gate: pins[gate]["report"]})
                    shutil.copytree(source, Path(staging) / reader.STORE)
                    if gate == "M17":
                        # Check loss against its own owner so M16 cannot mask this refusal.
                        (source / draft.combined.transfer.CAS / pins[gate]["report"]).unlink()
                        with self.assertRaisesRegex(final.Missing, "material-missing"):
                            reader.replay(child.root, source, **child.owner)
                self.assertFalse(source.exists())

            fx, api, caller, assemble = self.encrypted_pair()
            for _, reader, _ in groups:
                shutil.copytree(Path(staging) / reader.STORE, fx.runtime / reader.STORE)

        for phase in ("import", "reread"):
            with self.subTest(phase=phase), self.assertRaisesRegex(final.Invalid, "^header$"):
                assemble(recovery_pins=pins)
            self.assertFalse(fx.output.exists())
        pair = fx.runtime / draft.STORE / "123456-1"
        for role in ("shared", "serving"):
            final.blob(pair / role, fx.args[role + "_index_pin"])
        # The combined replay stops at M16. Check M17 against the very same signed closure.
        owner = fx.args["serving_owner"]
        values, _ = draft.combined._frozen_values(fx.root, pair / "serving", owner)
        for gate, reader, _ in groups:
            report = decode(final.blob(fx.runtime / reader.STORE, pins[gate]["report"]))
            self.assertNotEqual(report["policy_digest"], values["policy"])
            self.assertNotEqual(
                report["input_digests"]["qualified_candidate_model"],
                values["qualified_candidate_model"],
            )
            with self.subTest(gate=gate), self.assertRaisesRegex(final.Invalid, "^header$"):
                reader.replay(
                    fx.root,
                    fx.runtime / reader.STORE,
                    pins=pins[gate],
                    values=values,
                    freeze=owner["freeze"],
                    run_owner=owner["run_owner"],
                )
        self.assertFalse(list(fx.runtime.glob("primary-restore-*")))
        self.assertEqual(api.uploads, [])
        self.assertEqual(caller.private.mutations, [])
