"""Post-cleanup M23 contracts on synthetic evidence. No native services."""

import os
import unittest
from pathlib import Path
from unittest.mock import patch

from mlsecops import acceptance, ci_transfer, security_gate
from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, decode, digest, read_json
from scripts import ci_campaign_producer as producer
from scripts import ci_security_replay as replay
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_security_driver as driver
from scripts import m18_security_retention as retention
from scripts import m23_delivery as delivery
from scripts import m23_delivery_qualification as fixtures

ROOT = Path(__file__).resolve().parents[1]
FIELDS = (
    "workspace",
    "sql",
    "sources",
    "inventory",
    "outage",
    "sources_delivery",
    "inventory_delivery",
    "outage_delivery",
    "transition",
)
OFFLINE = "5" * 64
OTHER = digest(b"other")
REPORT = "evidence/M23.json"


def owner_for(state, values, freeze, runner):
    source = {k: values[k] for k in transfer.delivery.SOURCE}
    receipt = dict(schema_version=1, **source, freeze=freeze, policy_reference="a" * 64)
    return dict(
        freeze=freeze,
        freeze_pin=producer.put(state, transfer.RECEIPT, receipt),
        expected={k: values[k] for k in transfer.IDENTITY},
        run_owner=dict(
            repository=ci_transfer.REPOSITORY,
            producer_job="producer",
            run_id=int(runner["GITHUB_RUN_ID"]),
            run_attempt=int(runner["GITHUB_RUN_ATTEMPT"]),
        ),
    )


def plan_for(source, cases, artifacts):
    return dict(
        schema_version=1,
        **source,
        cases={"M23": cases},
        artifacts={"M23": artifacts},
        rejections={},
    )


class Refusals(unittest.TestCase):
    def setUp(self):
        fx = self.fx = fixtures.DeliveryContracts()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        self.state = fx.state
        workspace = dict(schema_version=1, product="trusted-mlsecops", workspace_id="1" * 32)
        pin = producer.put(self.state, "workspace.json", workspace)
        fx.env["M23_SQL_SHA256"] = producer.put(
            self.state, "storage.json", dict(workspace_id="1" * 32, container_id="owned")
        )
        fx.make_receipt()
        (self.state / REPORT).unlink()
        self.measured = {"workspace": pin} | {
            key: fx.env["M23_" + key.upper() + "_SHA256"] for key in FIELDS[1:]
        }
        inputs = delivery.inputs(self.state, fx.env)
        freeze = inputs.pop("files")
        freeze.pop("storage.json")
        values = inputs | dict(
            subject_sha256=inputs["release_subject"],
            model=inputs["model_sha256"],
            policy=inputs["policy_digest"],
        )
        self.owner = owner_for(self.state, values, freeze, fx.env)
        self.enterContext(
            patch.dict(
                os.environ,
                GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
                GITHUB_JOB="producer",
                M23_SOURCES_SHA256="prior",
                M23_SQL_SHA256="",
            )
        )
        os.environ.pop("M23_OUTAGE_SHA256", None)
        self.enterContext(patch.object(producer, "hosted"))
        self.enterContext(patch.object(final, "clean"))
        self.enterContext(patch.object(final, "frozen", return_value=(values, {}, {})))
        cases = digest(canonical(["source-negative"]))
        self.enterContext(patch.object(retention, "case_inventory", return_value=cases))
        self.plan = plan_for(fx.source, cases, retention.artifact_inventory())
        self.expected = digest(canonical(self.plan))
        refs = dict.fromkeys(retention.ARTIFACTS, "1" * 64)
        refs.update(fx.report["artifact_hashes"])
        refs.update({"stage-" + k: self.measured[k] for k in delivery.STAGES})
        fx.report["artifact_hashes"] = refs
        self.gate = self.enterContext(patch.object(acceptance, "report", return_value=fx.report))
        self.driver = self.enterContext(patch.object(driver, "run", side_effect=self.run_driver))

    def finish(self, **changes):
        args = dict(
            owner=self.owner,
            measured=self.measured,
            offline_pin=OFFLINE,
            plan=self.plan,
            expected=self.expected,
        )
        return replay.finish(self.fx.root, **(args | changes))

    def run_driver(self, root, state, mode, **kwargs):
        self.assertEqual((root, state), (self.fx.root, self.state))
        self.assertEqual(kwargs["owner"], {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"})
        self.assertEqual(kwargs["freeze_pin"], self.owner["freeze_pin"])
        pins = kwargs["pins"]
        self.assertEqual(set(pins), set(retention.PIN_FIELDS))
        index = digest(b"index")
        if mode == "replay":
            self.assertEqual(kwargs["index_pin"], index)
        return dict(
            schema_version=1,
            scope=driver.SCOPE,
            expected_cases_sha256=self.plan["cases"]["M23"],
            expected_artifacts_sha256=self.plan["artifacts"]["M23"],
            frozen_inputs_sha256=self.owner["freeze_pin"],
            index_sha256=index,
            report_sha256=pins["report"],
            artifact_count=20,
            release_ready=False,
        )

    def test_every_pin_and_exact_input_shape_required(self):
        for key in FIELDS:
            with self.subTest(key=key), self.assertRaises(Rejected):
                self.finish(measured=self.measured | {key: OTHER})
        for bad in (
            self.measured | {"report": OTHER},
            {"sql": OTHER},
            self.measured | {"sql": "bad"},
        ):
            with self.assertRaises(Rejected):
                self.finish(measured=bad)
        self.gate.assert_not_called()
        self.driver.assert_not_called()

    def test_owner_candidate_and_freeze_cannot_be_replaced(self):
        for target, changes in (
            (self.owner["run_owner"], dict(run_attempt=3)),
            (self.owner["run_owner"], dict(producer_job="other")),
            (self.owner["expected"], dict(source_revision="b" * 40)),
            (self.owner["expected"], dict(candidate_reference=OTHER)),
            (self.owner["freeze"], {"trusted-keys.json": OTHER}),
            (self.owner, dict(freeze_pin=OTHER)),
        ):
            with self.subTest(field=next(iter(changes))), patch.dict(target, changes):
                with self.assertRaises(Rejected):
                    self.finish()
        self.gate.assert_not_called()

    def test_preapproved_plan_and_both_source_inventories_required(self):
        with self.assertRaises(Rejected):
            self.finish(expected=OTHER)
        for change in (
            dict(source_fingerprint=OTHER),
            dict(source_revision="b" * 40),
            dict(cases={"M23": OTHER}),
            dict(artifacts={"M23": OTHER}),
        ):
            plan = self.plan | change
            with self.subTest(field=next(iter(change))), self.assertRaises(Rejected):
                self.finish(plan=plan, expected=digest(canonical(plan)))
        self.gate.assert_not_called()
        self.driver.assert_not_called()

    def test_cleanup_and_offline_witness_cover_the_full_authority_swap(self):
        with self.assertRaises(Rejected):
            self.finish(offline_pin=OTHER)
        self.fx.cleanup_check.side_effect = Rejected("cluster remains")
        with self.assertRaises(Rejected):
            self.finish()
        self.gate.assert_not_called()
        self.fx.cleanup_check.side_effect = None
        self.fx.offline.side_effect = [OFFLINE, OTHER]
        with self.assertRaises(Rejected):
            self.finish()
        self.gate.assert_called_once()
        self.assertFalse((self.state / REPORT).exists())
        self.driver.assert_not_called()

    def test_interruption_restores_late_owner_and_all_overridden_variables(self):
        pins = {
            k: v
            for k, v in self.fx.env.items()
            if k.startswith("M23_") and k != "M23_REPORT_SHA256"
        }
        pins["SOURCE_OFFLINE_SHA256"] = OFFLINE
        before = {k: os.environ.get(k) for k in pins}

        def interrupt(*args, **kwargs):
            self.assertEqual({k: os.environ.get(k) for k in pins}, pins)
            for name in delivery.OWNER_FILES:
                self.assertEqual(
                    read_json(self.state / "kubernetes-security" / name), {"M23": name}
                )
            raise KeyboardInterrupt

        self.gate.side_effect = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.finish()
        self.assertEqual({k: os.environ.get(k) for k in pins}, before)
        for name in delivery.OWNER_FILES:
            self.assertEqual(read_json(self.state / "kubernetes-security" / name), {"late": name})
        self.driver.assert_not_called()

    def test_fail_inconclusive_or_unbound_gate_never_enters_archive(self):
        refs = self.fx.report["artifact_hashes"]
        for change in (
            dict(status="fail", exit_code=1),
            dict(status="inconclusive", exit_code=2),
            dict(exit_code=False),
            dict(release_ready=True),
            dict(source_dirty=True),
            dict(cases=[]),
            dict(artifact_hashes=refs | {"extra": OTHER}),
            dict(artifact_hashes=refs | {"stage-sources": OTHER}),
            dict(artifact_hashes=refs | {"candidate-outage-proposal_sha256": OTHER}),
        ):
            self.gate.return_value = self.fx.report | change
            with self.subTest(field=next(iter(change))), self.assertRaises(Rejected):
                self.finish()
            self.assertFalse((self.state / REPORT).exists())
        self.driver.assert_not_called()

    def test_unfinished_gate_preserves_reason_without_claiming_source_cleanliness(self):
        # acceptance.report does not set source_dirty when qualify raises.
        for status, code, error, reason in (
            ("inconclusive", 2, final.Missing, "gate-inconclusive"),
            ("fail", 1, final.Invalid, "gate-not-pass"),
        ):
            report = self.fx.report | dict(
                status=status, exit_code=code, cases=[], metrics={}, artifact_hashes={}
            )
            report.pop("source_dirty")
            self.gate.return_value = report
            with self.subTest(status=status), self.assertRaisesRegex(error, "^" + reason + "$"):
                self.finish()
            self.assertFalse((self.state / REPORT).exists())
        self.driver.assert_not_called()

    def test_success_still_requires_explicit_clean_source(self):
        report = self.fx.report.copy()
        report.pop("source_dirty")
        self.gate.return_value = report
        with self.assertRaisesRegex(Rejected, "^unexpected_fields$"):
            self.finish()
        self.assertFalse((self.state / REPORT).exists())
        self.driver.assert_not_called()

    def test_existing_report_or_archive_never_overwritten(self):
        for name in (REPORT, retention.ARCHIVE):
            path = self.state / name
            pin = producer.put(self.state, name, {"original": True})
            with self.assertRaises(Rejected):
                self.finish()
            self.assertEqual(digest(path.read_bytes()), pin)
            path.unlink()
        self.gate.assert_not_called()

    def test_successful_driver_summary_alone_is_not_archive_evidence(self):
        with self.assertRaises(final.Missing):
            self.finish()
        self.assertEqual(
            [call.args[2] for call in self.driver.call_args_list], ["capture", "replay"]
        )
        self.assertEqual(os.environ["M23_SOURCES_SHA256"], "prior")

    def test_changed_driver_pins_reject_before_opening_any_archive(self):
        for stage, change in (
            ("capture", dict(report_sha256=OTHER)),
            ("capture", dict(expected_cases_sha256=OTHER)),
            ("replay", dict(expected_artifacts_sha256=OTHER)),
            ("replay", dict(index_sha256=OTHER)),
            ("replay", dict(release_ready=True)),
        ):

            def changed(root, state, mode, **kwargs):
                result = self.run_driver(root, state, mode, **kwargs)
                return result | change if mode == stage else result

            self.driver.side_effect = changed
            with (
                self.subTest(stage=stage, field=next(iter(change))),
                self.assertRaises(final.Invalid),
            ):
                self.finish()
            (self.state / REPORT).unlink()


class ArchivedSecurity(unittest.TestCase):
    def test_ordinary_gate_and_both_driver_modes_use_one_original(self):
        self.exercise(isolated=False)

    def test_isolated_handoff_rejects_either_changed_archive_without_recapture(self):
        self.exercise(isolated=True)

    def exercise(self, *, isolated):
        from scripts import ci_original_security as security
        from scripts import m18_delivery_plan
        from scripts import m18_security_retention_qualification as fixtures
        from scripts import security_gate_sources_qualification as sources

        # Register both sets before touching any fixture output.
        registered = m18_delivery_plan.inventory(ROOT)
        cases, artifacts = (registered[key]["M23"] for key in ("cases", "artifacts"))
        src = sources.GateSources
        try:
            src.setUpClass()
            verified = retention.sources.replay(src.root, src.state, src.manifest)
        finally:
            src.doClassCleanups()

        cls = fixtures.RetentionContract
        self.addCleanup(cls.doClassCleanups)
        cls.setUpClass()
        fx = cls()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        # The source and candidate fixture families have different signed checkouts.
        # Use the source verifier's real case names with the retention fixture's hashes.
        fx.source_result["cases"] = verified["cases"]
        root = fx.state.parent
        self.assertFalse(root.samefile(ROOT))
        self.assertEqual(fx.state, root / "state")
        fx.state = fx.state.rename(root / ".runtime")
        state = fx.state
        (state / REPORT).unlink()
        for name in (*retention.candidate.inventory.METHODS, "policies/local-cpu.json"):
            target = root / name
            target.parent.mkdir(exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())

        values = fx.values
        values.update(
            subject_sha256=values["release_subject"],
            policy=digest(canonical(read_json(root / "policies/local-cpu.json"))),
        )
        demo = dict(
            candidate=dict(
                candidate_reference=values["candidate_reference"],
                metadata=dict(
                    **fx.source,
                    image_id=values["image_id"],
                    model_digest=values["model_sha256"],
                    policy_digest=values["policy"],
                ),
            ),
            evaluation_reference=values["evaluation_reference"],
        )
        freeze = {
            retention.candidate.PROPOSAL: fx.pins["proposal"],
            "storage-demo.json": fx.put("storage-demo.json", demo),
            "storage-trust.json": fx.put("storage-trust.json", {"fixture": "trust"}),
            "trusted-keys.json": fx.put("trusted-keys.json", {"fixture": "public"}),
        }
        owner = owner_for(state, values, freeze, fx.owner)
        measured = {k: fx.pins[k] for k in (*delivery.STAGES, "workspace")}
        measured["sql"] = fx.put("storage.json", dict(workspace_id="1" * 32))
        transition = read_json(state / retention.TRANSITION)
        transition["inputs"].update(
            files=freeze | {"storage.json": measured["sql"]}, policy_digest=values["policy"]
        )
        transition["transition"]["source_sql"] = measured["sql"]
        previous = None
        for stage in delivery.STAGES:
            link = delivery.delivery_record(
                stage, fx.owner, transition["inputs"], measured[stage], previous
            )
            previous = fx.put("evidence/M23-delivery-" + stage + ".json", link)
            measured[stage + "_delivery"] = previous
        transition["outage_delivery"] = previous
        measured["transition"] = fx.put(retention.TRANSITION, transition)
        for name in delivery.OWNER_FILES:
            fx.put("kubernetes-security/" + name, {"late": name})

        plan = plan_for(fx.source, cases, artifacts)
        env = dict(
            **fx.owner,
            GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
            GITHUB_JOB="producer",
            GITHUB_SHA=fx.source["source_revision"],
            M23_SQL_SHA256="old",
        )
        with (
            patch.dict(os.environ, env),
            patch.object(producer, "hosted"),
            patch.object(security_gate, "hosted"),
            patch.object(security_gate, "confirm_cleanup") as cleanup,
            patch.object(delivery.shared_serving_receipt, "offline_pin", return_value=OFFLINE),
            patch.object(retention, "case_inventory", return_value=cases),
            patch.object(retention.sources, "replay", return_value=fx.source_result),
            patch.object(final, "frozen", return_value=(values, {}, {})),
            patch.object(acceptance, "command", return_value=fx.source["source_revision"]),
            patch.object(
                acceptance, "source_fingerprint", return_value=fx.source["source_fingerprint"]
            ),
            patch.object(acceptance, "report", wraps=acceptance.report) as gate,
            patch.object(driver, "run", wraps=driver.run) as run,
        ):
            if isolated:
                isolation = digest(b"original-M05")
                handoff = producer.put(state, security.campaign.HANDOFF, dict(test=True))
                pin = producer.put(
                    state,
                    security.campaign.RECEIPT,
                    dict(
                        schema_version=1,
                        run_owner=owner["run_owner"],
                        isolation_pin=isolation,
                        freeze_pin=owner["freeze_pin"],
                        handoff_pin=handoff,
                        measured=measured,
                        release_ready=False,
                    ),
                )
                with (
                    patch.object(
                        security.campaign.isolation, "_read", return_value=dict(owner=owner)
                    ),
                    patch.object(security, "_retired"),
                ):
                    kw = dict(owner=owner, offline_pin=OFFLINE)
                    proof = security.finish(
                        root, state, plan=plan, isolation_pin=isolation, security_pin=pin, **kw
                    )
                    record = decode(
                        final.pinned(state / security.ARCHIVE_RECEIPT, proof["receipt_pin"])
                    )
                    result = {"M23": record["count"]}
                    security.recheck(root, state, proof=proof, **kw)
                    for base in (state, state / retention.ARCHIVE):
                        blob = base / "evidence/M18-objects" / record["pins"]["report"]
                        original = blob.read_bytes()
                        blob.write_bytes(original + b" ")
                        with self.assertRaises(Rejected):
                            security.recheck(root, state, proof=proof, **kw)
                        self.assertEqual(blob.read_bytes(), original + b" ")
                        blob.write_bytes(original)
                    self.assertEqual(
                        [c.args[2] for c in run.call_args_list], ["capture"] + ["replay"] * 4
                    )
                    for call in run.call_args_list[1:]:
                        self.assertEqual(call.kwargs["index_pin"], record["pins"]["index"])
            else:
                result = replay.finish(
                    root,
                    owner=owner,
                    measured=measured,
                    offline_pin=OFFLINE,
                    plan=plan,
                    expected=digest(canonical(plan)),
                )
                self.assertEqual(run.call_count, 2)
            gate.assert_called_once_with("M23", "local-cpu", root, state=state)
            self.assertEqual(os.environ["M23_SQL_SHA256"], "old")
            self.assertEqual(cleanup.call_count, 2)
        capture, replay_call = run.call_args_list[:2]
        self.assertEqual((capture.args[2], replay_call.args[2]), ("capture", "replay"))
        self.assertEqual(capture.kwargs["owner"], fx.owner)
        self.assertEqual(capture.kwargs["pins"], replay_call.kwargs["pins"])
        self.assertEqual(set(capture.kwargs["pins"]), set(retention.PIN_FIELDS))
        archive = state / retention.ARCHIVE
        index = decode(final.blob(archive, replay_call.kwargs["index_pin"]))
        self.assertEqual(index["pins"], capture.kwargs["pins"])
        original = (state / REPORT).read_bytes()
        self.assertEqual(final.blob(archive, index["pins"]["report"]), original)
        report = decode(original)
        self.assertEqual(len(report["artifact_hashes"]), 20)
        self.assertEqual(len(report["metrics"]["routes"]), 7)
        self.assertEqual(result, {"M23": len(report["cases"])})
        for name in delivery.OWNER_FILES:
            self.assertEqual(read_json(state / "kubernetes-security" / name), {"late": name})
