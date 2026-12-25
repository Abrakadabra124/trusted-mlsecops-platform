import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from mlsecops import signing
from mlsecops.contracts import Rejected, canonical, digest, read_json, write_json
from scripts import kube_promotion_native as target


class ActualStartupOrdering(unittest.TestCase):
    def test_existing_proposal_requires_owner_pin_and_never_issues_a_replacement(self):
        proposal = target.release_native.qualify.return_value
        raw = canonical(proposal) + b"\n"
        with patch.object(target, "bounded_read", return_value=raw):
            with self.assertRaisesRegex(Rejected, "proposal_pin"):
                target.actual(Path("root"), Path("state"), "image", proposal_pin="0" * 64)
            result = target.actual(
                Path("root"),
                Path("state"),
                "image",
                authority_root="authority",
                proposal_pin=digest(raw),
            )
        target.release_native.qualify.assert_not_called()
        self.assertEqual(result["proposal"], "proposal")

    def setUp(self):
        from scripts import kube_serving_start_native as serving_start

        self.order = []
        proposal = dict(
            campaign_id="campaign",
            proposal_reference="proposal",
            source={"image_id": "image"},
            policy_sha256="policy",
            model_sha256="model",
        )
        self.enterContext(patch.object(target.release_native, "qualify", return_value=proposal))
        self.enterContext(patch.object(target, "safe_child", return_value=Path("campaign")))
        self.enterContext(
            patch.object(
                target,
                "read_json",
                side_effect=lambda p: {
                    "storage-demo.json": {
                        "candidate": {"candidate_reference": "candidate"},
                        "evaluation_reference": "evaluation",
                    },
                    "trusted-keys.json": {"trust": "trust"},
                }.get(Path(p).name, {}),
            )
        )
        self.enterContext(
            patch.object(
                target.release_policy,
                "checked",
                return_value={"identities": {"publisher": {"public_key": "publisher"}}},
            )
        )
        self.enterContext(patch.object(target.release_bundle, "load", return_value={}))
        self.enterContext(patch.object(target.storage, "put", return_value="policy-reference"))
        self.enterContext(
            patch.object(
                target.controller_bootstrap, "bootstrap", return_value={"profile": "profile"}
            )
        )
        self.start = self.enterContext(
            patch.object(
                serving_start,
                "start",
                side_effect=lambda *a: (
                    self.order.append("HTTP-and-heartbeat") or {"release_ready": False}
                ),
            )
        )
        audit = Mock(audit_config="audit")
        self.enterContext(
            patch.object(target.security_event_audit_fixture, "live")
        ).__enter__.return_value = audit
        self.enterContext(patch.object(target, "host_configuration", return_value={}))

        def refuse(*args):
            self.order.append("parent-admission")
            raise Rejected("release_assurance_required")

        self.submit = self.enterContext(
            patch.object(target.promotion_controller, "submit", side_effect=refuse)
        )
        self.enterContext(
            patch.object(
                target,
                "stage",
                return_value={
                    "schema_version": 1,
                    "proposal_reference": "proposal",
                    "policy_reference": "policy-reference",
                    "assurance_reference": None,
                    "approval_reference": None,
                },
            )
        )
        self.enterContext(patch.object(target, "ledger", return_value="unchanged"))
        self.invoke = self.enterContext(
            patch.object(
                target.kube_promotion,
                "invoke",
                side_effect=lambda *a: self.order.append("job-admission") or {"status": "rejected"},
            )
        )

    def test_actual_owner_precedes_both_parent_and_kubernetes_admission(self):
        result = target.actual(Path("root"), Path("state"), "image", authority_root="authority")
        self.assertEqual(self.order, ["HTTP-and-heartbeat", "parent-admission", "job-admission"])
        self.assertFalse(result["serving_before_admission"]["release_ready"])
        self.assertEqual(self.start.call_args.args[2]["trust_root"], "authority")

    def test_failed_startup_prevents_both_admission_attempts(self):
        self.start.side_effect = Rejected("serving_start_heartbeat_deadline")
        with self.assertRaisesRegex(Rejected, "heartbeat_deadline"):
            target.actual(Path("root"), Path("state"), "image", authority_root="authority")
        self.submit.assert_not_called()
        self.invoke.assert_not_called()


class KubernetesPromotionNativeContracts(unittest.TestCase):
    def test_campaign_uses_existing_pinned_workspace_authority_without_generating_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            key = state / "keys/trust.pem"
            public = signing.create_key(key)
            write_json(state / "trusted-keys.json", {"trust": public})
            with patch.object(signing, "create_key", side_effect=AssertionError("implicit rekey")):
                self.assertEqual(target.campaign_authority(state), (key.resolve(), public))
                write_json(state / "trusted-keys.json", {"trust": "changed"})
                with self.assertRaisesRegex(Rejected, "campaign_authority_pin"):
                    target.campaign_authority(state)
                key.unlink()
                with self.assertRaises(Rejected):
                    target.campaign_authority(state)

    def test_campaign_bootstrap_orders_authority_before_audit_and_preserves_current_policy(self):
        order = []
        for existing in (False, True):
            order.clear()
            with (
                patch.object(target, "hosted"),
                patch.object(target, "campaign_authority", return_value=(Path("key"), "root")),
                patch.object(
                    target.trust_authority,
                    "install",
                    side_effect=lambda *a, **k: order.append("install"),
                ),
                patch.object(
                    target.trust_authority,
                    "current",
                    side_effect=lambda *a, **k: (None, {"envelope": {} if existing else None}),
                ),
                patch.object(
                    target.trust_authority,
                    "update",
                    side_effect=lambda *a, **k: order.append("seed"),
                ) as update,
                patch.object(target, "workspace_id", return_value="a" * 32),
                patch.object(
                    target, "initialize_audit", side_effect=lambda *a, **k: order.append("audit")
                ),
            ):
                self.assertEqual(
                    target.initialize_campaign("root", "state", "image"), (Path("key"), "root")
                )
                self.assertEqual(
                    order, ["install", "audit"] if existing else ["install", "seed", "audit"]
                )
                self.assertEqual(update.call_count, 0 if existing else 1)
        with (
            patch.object(target, "hosted", side_effect=Rejected("hosted_only")),
            patch.object(target, "campaign_authority") as authority,
            self.assertRaisesRegex(Rejected, "hosted_only"),
        ):
            target.initialize_campaign("root", "state", "image")
        authority.assert_not_called()

    def test_foreign_authority_stops_campaign_before_policy_or_audit_mutation(self):
        with (
            patch.object(target, "hosted"),
            patch.object(target, "campaign_authority", return_value=(Path("key"), "root")),
            patch.object(
                target.trust_authority,
                "install",
                side_effect=Rejected("trust_configuration_conflict"),
            ),
            patch.object(target.trust_authority, "update") as update,
            patch.object(target, "initialize_audit") as audit,
            self.assertRaisesRegex(Rejected, "trust_configuration_conflict"),
        ):
            target.initialize_campaign("root", "state", "image")
        update.assert_not_called()
        audit.assert_not_called()

    def package(self):
        return {
            "capsule": {
                "objects": {("candidates", digest(b"model")): b"model"},
                "envelope": {"capsule": 1},
            },
            "documents": {"model-card": b"description"},
            "envelope": {"release": 1},
        }

    @staticmethod
    def stage_values():
        return [
            b"model",
            canonical({"capsule": 1}),
            b"description",
            canonical({"release": 1}),
            canonical({"policy": 1}),
        ]

    @staticmethod
    def replies(values, start=1):
        return [f"{i}:{digest(value)}:{len(value)}" for i, value in enumerate(values, start)]

    def test_staging_retains_exact_references_and_requires_readback(self):
        values = self.stage_values() + [
            canonical({"assurance": 1}),
            canonical({"approval": 1}),
            b"report",
        ]
        # Exercise admin and its psql flags, stopping before any process or database.
        output = "\n".join(self.replies(values)) + "\n"
        with patch.object(
            target.kube_storage, "binary_command", return_value=output.encode()
        ) as run:
            request = target.stage(
                "state",
                self.package(),
                {"policy": 1},
                {"assurance": 1},
                {"approval": 1},
                {"M01": b"report"},
            )
        self.assertEqual(
            request,
            {
                "schema_version": 1,
                "proposal_reference": digest(values[3]),
                "policy_reference": digest(values[4]),
                "assurance_reference": digest(values[5]),
                "approval_reference": digest(values[6]),
            },
        )
        run.assert_called_once()
        (args,) = run.call_args.args
        self.assertIn("ON_ERROR_STOP=1", args)
        self.assertIn("-qAt", args)
        self.assertIn("-i", args)
        self.assertNotIn("INSERT", " ".join(args))
        self.assertEqual(run.call_args.kwargs["output_limit"], 65536)
        sql = run.call_args.kwargs["content"].decode("ascii")
        insert, reads = sql.split("ON CONFLICT DO NOTHING;\nCOMMIT;\n")
        self.assertTrue(
            insert.startswith("BEGIN;\nINSERT INTO ml.releases (sha256,payload) VALUES\n")
        )
        self.assertEqual(
            insert.split("VALUES\n")[1].strip().split(",\n"),
            [f"('{digest(v)}',decode('{v.hex()}','hex'))" for v in values],
        )
        self.assertEqual(
            reads.splitlines(),
            [
                f"SELECT '{i}:' || encode(sha256(payload),'hex') || ':' || octet_length(payload) "
                f"FROM ml.releases WHERE sha256='{digest(value)}';"
                for i, value in enumerate(values, 1)
            ],
        )

        with patch.object(
            target.kube_storage, "admin", return_value="\n".join(self.replies(values[:5]))
        ):
            request = target.stage("state", self.package(), {"policy": 1})
            self.assertIsNone(request["assurance_reference"])
            self.assertIsNone(request["approval_reference"])

    def test_staging_preserves_repeats_and_readback_on_conflict(self):
        repeated = b"'\x00\n\\;"
        reports = dict.fromkeys(range(100), repeated)
        values = self.stage_values() + list(reports.values())
        with patch.object(
            target.kube_storage, "admin", return_value="\n".join(self.replies(values))
        ) as admin:
            first = target.stage("state", self.package(), {"policy": 1}, reports=reports)
            retry = target.stage("state", self.package(), {"policy": 1}, reports=reports)
        self.assertEqual(retry, first)
        self.assertEqual(admin.call_count, 2)
        self.assertEqual(admin.call_args_list[0], admin.call_args_list[1])
        state, sql = admin.call_args.args
        self.assertEqual(state, "state")
        self.assertEqual(sql.count("ON CONFLICT DO NOTHING;"), 1)
        self.assertNotIn("RETURNING", sql)
        self.assertEqual(sql.count(f"decode('{repeated.hex()}','hex')"), 100)
        self.assertEqual(sql.count(f"WHERE sha256='{digest(repeated)}'"), 100)

    def test_every_staged_row_must_match_including_repeated_positions(self):
        reports = {"a": b"same", "b": b"same"}
        replies = self.replies(self.stage_values() + list(reports.values()))
        for i, row in enumerate(replies):
            before, after = replies[:i], replies[i + 1 :]
            position, sha, size = row.split(":")
            for replacement in (
                [],
                [row, row],
                [""],
                ["changed"],
                [f"{position}:{sha}:0"],
                [f"{position}:{digest(b'wrong')}:{size}"],
                [replies[i - 1]],
            ):
                reply = "\n".join(before + replacement + after)
                with (
                    self.subTest(index=i, replacement=replacement),
                    patch.object(target.kube_storage, "admin", return_value=reply),
                    self.assertRaisesRegex(Rejected, "stage_readback"),
                ):
                    target.stage("state", self.package(), {"policy": 1}, reports=reports)
        for i in (0, len(replies) - 2):
            swapped = replies.copy()
            swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
            with (
                patch.object(target.kube_storage, "admin", return_value="\n".join(swapped)),
                self.assertRaisesRegex(Rejected, "stage_readback"),
            ):
                target.stage("state", self.package(), {"policy": 1}, reports=reports)

    def test_row_bound_keeps_output_below_transport_limit_and_sequence_across_batches(self):
        limit = target._STAGE_BATCH_ROWS
        # 8 decimal digits each for position and byte count, two colons, SHA-256 and LF.
        self.assertLessEqual(limit * (8 + 8 + 2 + 64 + 1), 65536)
        base = self.stage_values()
        reports = dict.fromkeys(range(limit + 1 - len(base)), b"same")
        replies = self.replies(base + list(reports.values()))
        with patch.object(
            target.kube_storage, "admin", side_effect=["\n".join(replies[:-1]), replies[-1]]
        ) as admin:
            target.stage("state", self.package(), {"policy": 1}, reports=reports)
        self.assertEqual([c.args[1].count("SELECT ") for c in admin.call_args_list], [limit, 1])
        self.assertIn(f"SELECT '{limit + 1}:'", admin.call_args.args[1])

    def test_byte_boundary_and_single_large_object(self):
        base = self.stage_values()
        limit = sum(map(len, base))
        large = b"x" * (limit + 1)
        extra = [large, b"y", b"z" * (limit - 1)]
        lines = self.replies(base + extra)
        with (
            patch.object(target, "_STAGE_BATCH_BYTES", limit),
            patch.object(target, "MAX_BYTES", len(large)),
            patch.object(
                target.kube_storage,
                "admin",
                side_effect=["\n".join(lines[:-3]), lines[-3], "\n".join(lines[-2:])],
            ) as admin,
        ):
            target.stage("state", self.package(), {"policy": 1}, reports=dict(enumerate(extra)))
        self.assertEqual([c.args[1].count("SELECT ") for c in admin.call_args_list], [5, 1, 2])
        self.assertIn(large.hex(), admin.call_args_list[1].args[1])

    def test_failed_batch_does_not_continue_or_return_a_request(self):
        first = "\n".join(self.replies(self.stage_values()[:2]))
        for failure in (Rejected("backup_process_failed_or_warned"), "truncated", first):
            with (
                self.subTest(failure=failure),
                patch.object(target, "_STAGE_BATCH_ROWS", 2),
                patch.object(target.kube_storage, "admin", side_effect=[first, failure]) as admin,
                self.assertRaises(Rejected),
            ):
                target.stage("state", self.package(), {"policy": 1})
            self.assertEqual(admin.call_count, 2)

    def test_invalid_tail_or_aggregate_over_limit_rejects_before_first_batch(self):
        chunk = b"a" * (1024 * 1024)
        for reports in (dict.fromkeys(range(64), chunk), {0: chunk, 1: b""}):
            with (
                patch.object(target, "_STAGE_BATCH_ROWS", 1),
                patch.object(target.kube_storage, "admin") as admin,
                self.assertRaisesRegex(Rejected, "stage_limit"),
            ):
                target.stage("state", self.package(), {"policy": 1}, reports=reports)
            admin.assert_not_called()

    def test_oversized_or_invalid_content_never_starts_sql_writes(self):
        for content in (b"", "not-bytes"):
            package = self.package()
            package["documents"]["model-card"] = content
            with (
                patch.object(target.kube_storage, "admin") as execute,
                self.assertRaisesRegex(Rejected, "stage_limit"),
            ):
                target.stage("state", package, {"policy": 1})
            execute.assert_not_called()
        with (
            patch.object(target, "MAX_BYTES", 1),
            patch.object(target.kube_storage, "admin") as execute,
            self.assertRaisesRegex(Rejected, "stage_limit"),
        ):
            target.stage("state", self.package(), {"policy": 1})
        execute.assert_not_called()

    def test_hosted_guard_precedes_storage_access_and_failure_invalidates_old_report(self):
        with (
            patch.object(target, "hosted", side_effect=Rejected("hosted-only")),
            patch.object(target.storage_bootstrap, "validate") as validate,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(target.main(["--state", "private"]), 1)
            validate.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            output = state / "evidence/kubernetes-promotion.json"
            write_json(output, {"status": "pass"})

            def failed(*args):
                self.assertEqual(read_json(output)["status"], "inconclusive")
                raise Rejected("private configuration")

            with (
                patch.object(target, "hosted"),
                patch.object(target.storage_bootstrap, "validate"),
                patch.object(target, "qualify", side_effect=failed),
                redirect_stderr(io.StringIO()) as errors,
            ):
                self.assertEqual(target.main(["--state", directory]), 1)
            report = read_json(output)
            self.assertEqual((report["status"], report["release_ready"]), ("fail", False))
            from scripts.kube_privacy_diagnostic import validated

            self.assertIsNotNone(validated(report["diagnostics"]["runtime_failure"]))
            self.assertNotIn("private configuration", canonical(report).decode())
            self.assertEqual(errors.getvalue(), "kubernetes_promotion_native_rejected\n")
            with (
                patch.object(target, "hosted"),
                patch.object(target.storage_bootstrap, "validate"),
                patch.object(target, "qualify", return_value={"status": "pass"}),
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(target.main(["--state", directory]), 0)
            with (
                patch.object(target, "hosted"),
                patch.object(target.storage_bootstrap, "validate"),
                patch.object(target, "qualify", side_effect=KeyboardInterrupt()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(target.main(["--state", directory]), 130)
            self.assertEqual(read_json(output)["status"], "inconclusive")
            with (
                patch.object(target, "hosted"),
                patch.object(target.storage_bootstrap, "validate"),
                patch.object(target, "write_json", side_effect=OSError("private path")),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(target.main(["--state", directory]), 1)


if __name__ == "__main__":
    unittest.main()
