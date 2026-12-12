"""One signed candidate and controlled M21 records. No infrastructure or approval."""

import copy
import io
import os
import runpy
import shutil
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from mlsecops import controller_intake as source
from mlsecops import final_evidence as final
from mlsecops import intake_gate
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, now, write_json
from scripts import controller_intake as reader
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_decision_retention_qualification as decisions
from scripts import m18_delivery_freeze as driver
from scripts import m18_intake_retention as original


class IntakeArchives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(decisions.OriginalPromotion.doClassCleanups)
        decisions.OriginalPromotion.setUpClass()

    def setUp(self):
        fx = self.fx = decisions.OriginalPromotion()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        self.root, self.state = fx.root, fx.src
        self.archive = fx.src / original.STORE
        self.owner = fx.fx.args["serving_owner"]
        self.values = fx.fx.frozen_values
        self.demo = decode(final.blob(fx.fx.six, fx.freeze["storage-demo.json"]))

    def put(self, name, data):
        path = self.state / name
        write_json(path, data)
        return digest(bounded_read(path))

    def build(self, mutate=None, change_components=None):
        v = self.values
        freeze = self.fx.freeze
        run = self.owner["run_owner"]
        started = now()
        demo = self.demo
        positive = copy.deepcopy(demo["evaluation"])
        positive["holdout_access"]["slot"] += 1
        other = digest(b"other evaluation")
        self.assertEqual(self.put("storage-demo.json", demo), freeze["storage-demo.json"])
        begin = dict(
            started_at=started,
            owner=dict(
                revision=v["source_revision"],
                fingerprint=v["source_fingerprint"],
                run=str(run["run_id"]),
                attempt=str(run["run_attempt"]),
                keys=freeze["trusted-keys.json"],
            ),
        )
        start = self.put(source.START, begin)
        campaign = "d" * 32
        components = {}
        cases = []
        groups = dict(
            contracts=reader.case_ids(),
            native=reader.NATIVE_CASES,
            denials=reader.CHECK_IDS,
            kubernetes=reader.CASE_IDS | reader.HOST_CASES,
        )
        for name, ids in groups.items():
            items = [dict(id=i, status="pass") for i in sorted(ids)]
            components[name] = dict(status="pass", cases=items, checks=len(items))
            cases.extend(name + ":" + i for i in sorted(ids))
        cases += ["signed-materials-reconciliation", "scoped-controller-native-intake-matrix"]
        components["denials"]["input_digests"] = dict(
            original_evaluation=v["evaluation_reference"],
            original_candidate=v["candidate_reference"],
        )
        matrix = components["kubernetes"]
        matrix.update(
            controller=dict(pod_uid="scorer"),
            candidate_reference=v["candidate_reference"],
            model_digest=v["model"],
            denials=[dict(payload=dict(id=i)) for i in range(3)],
            positive=dict(evaluation_reference=other, evaluation=positive),
            persisted_readback_digest=digest(b"independent matrix readback"),
        )
        readback = dict(
            positive=demo["evaluation"],
            release_ready=False,
            model_digest=v["model"],
            controller=dict(pod_uid="promoter"),
            candidate_reference=v["candidate_reference"],
            denials=[item["payload"] for item in matrix["denials"]],
        )
        if mutate:
            mutate(matrix, readback)
        authority_file = self.state / source.PACKETS["authority"]
        if not authority_file.exists():
            self.put(source.PACKETS["authority"], dict(status="pass", fixture=True))
        authority = digest(bounded_read(authority_file))
        controller = dict(
            publisher=dict(result=demo["candidate"]),
            scorer=dict(
                result=dict(
                    evaluation=demo["evaluation"], evaluation_reference=v["evaluation_reference"]
                )
            ),
        )
        subject = dict(
            candidate_reference=v["candidate_reference"],
            evaluation_reference=v["evaluation_reference"],
            dataset_reference=v["dataset_reference"],
            metadata_sha256=digest(canonical(demo["candidate"]["metadata"])),
            evaluation_sha256=digest(canonical(demo["evaluation"])),
            authority_report=authority,
        )
        packets = dict(
            matrix=self.put(source.MATRIX, matrix),
            authority=authority,
            readback=self.put(source.PACKETS["readback"], readback),
            controller=self.put(source.PACKETS["controller"], controller),
        )
        capture = self.put(
            source.CAPTURE,
            dict(subject=subject, start=start, artifacts=packets, release_ready=False),
        )
        if change_components:
            change_components(components)
        refs = {
            name: self.put(f"intake-gate/{campaign}/evidence/M21-{name}.json", item)
            for name, item in components.items()
        }
        refs["controller_capture"] = capture
        inputs = {k: v[k] for k in ("source_fingerprint", *final.BINDINGS["M21"].split())}
        inputs.update(
            host_contracts=intake_gate.contract_source(self.root),
            kubernetes_candidate_reference=v["candidate_reference"],
        )
        primary = dict(
            schema_version=1,
            scope="M21-intake-acceptance",
            campaign_id=campaign,
            source_revision=v["source_revision"],
            source_dirty=False,
            status="pass",
            component_status="pass",
            release_ready=False,
            started_at=started,
            finished_at=now(),
            cases=[dict(id=i, status="pass", expected="pass", actual="pass") for i in cases],
            checks=len(cases),
            input_digests=inputs,
            artifact_hashes=refs,
            limitations=["Controlled offline fixture"],
            metrics=dict(
                native_cases=len(groups["native"]),
                sql_cases=len(groups["denials"]),
                quality_component=True,
            ),
        )
        pin = self.put("evidence/intake-gate.json", primary)
        report = dict(
            schema_version=1,
            profile="local-cpu",
            redaction_version=1,
            gate="M21",
            source_revision=v["source_revision"],
            policy_digest=v["policy"],
            started_at=started,
            finished_at=now(),
            status="pass",
            exit_code=0,
            source_dirty=False,
            residual_risks=primary["limitations"],
            cases=primary["cases"],
            metrics=dict(checks=len(cases), **primary["metrics"]),
            input_digests=inputs,
            artifact_hashes=refs | dict(intake_gate=pin),
        )
        self.report = report
        self.pins = dict(start=start, capture=capture, report=self.put("evidence/M21.json", report))
        self.kw = dict(pins=self.pins, values=v, freeze=freeze, run_owner=run)

    def test_signed_freeze_delivery_reopens_the_original_archive_without_producer_files(self):
        self.build()
        owner = self.owner
        named = {**owner["freeze"], transfer.RECEIPT: owner["freeze_pin"]}

        def read(name, limit):
            pin = name[len(transfer.CAS) :] if name.startswith(transfer.CAS) else named[name]
            return final.blob(self.fx.fx.six, pin, limit)

        files, _, _ = transfer.checked_files(
            read, **{k: owner[k] for k in ("freeze_pin", "freeze", "expected")}
        )
        for name, raw in files.items():
            path = self.state / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                self.assertEqual(bounded_read(path), raw)
            else:
                path.write_bytes(raw)
        run = owner["run_owner"]
        with patch.dict(
            os.environ, GITHUB_RUN_ID=str(run["run_id"]), GITHUB_RUN_ATTEMPT=str(run["run_attempt"])
        ):
            args = (self.root, self.state, owner["freeze_pin"])
            result = driver.replay(*args, intake_pins=self.pins, retain_intake_files=True)
            self.assertEqual(result["verified_source_reports"], {"M21": self.pins["report"]})
            (self.state / source.START).unlink()
            (self.state / source.CAPTURE).unlink()
            (self.state / "evidence/M21.json").unlink()
            shutil.rmtree(self.state / "intake-gate")
            self.assertEqual(driver.replay(*args, intake_pins=self.pins), result)
            with patch.dict(os.environ, GITHUB_RUN_ATTEMPT="8888"), self.assertRaises(Rejected):
                driver.replay(*args, intake_pins=self.pins)

    def test_controller_entry_point_dispatches_begin_without_opening_a_service(self):
        with patch("sys.argv", ["controller", "begin"]), patch.object(source, "begin") as begin:
            runpy.run_path(reader.__file__, run_name="__main__")
            begin.assert_called_once()

    def test_controller_cli_preserves_the_original_substitution_test(self):
        self.build()
        run = self.owner["run_owner"]
        env = dict(
            GITHUB_SHA=self.values["source_revision"],
            GITHUB_RUN_ID=str(run["run_id"]),
            GITHUB_RUN_ATTEMPT=str(run["run_attempt"]),
            M21_START_SHA256=self.pins["start"],
            M21_CAPTURE_SHA256=self.pins["capture"],
            M21_GATE_SHA256=self.pins["report"],
            M17_DEMO_SHA256=self.fx.freeze["storage-demo.json"],
        )
        # Point the CLI at a private test tree and refuse to start services.
        sandbox = self.state / "cli"
        shutil.copytree(self.state / "evidence", sandbox / ".runtime/evidence")
        shutil.copytree(self.state / "intake-gate", sandbox / ".runtime/intake-gate")
        shutil.copyfile(self.state / "storage-demo.json", sandbox / ".runtime/storage-demo.json")
        self.enterContext(
            patch.object(reader, "__file__", str(sandbox / "scripts/controller_intake.py"))
        )
        self.enterContext(patch.dict(os.environ, env))
        with patch("sys.argv", ["controller", "begin"]), patch.object(source, "begin") as begin:
            reader.main()
            begin.assert_called_once_with(sandbox.resolve(), sandbox.resolve() / ".runtime")
        for command, status in (("verify", "pass"), ("check-substitution", "rejected")):
            with patch("sys.argv", ["controller", command]), redirect_stdout(io.StringIO()) as out:
                reader.main()
            self.assertEqual(decode(out.getvalue().encode())["status"], status)
        for answer, reason in (
            (Rejected("wrong failure"), "wrong failure"),
            ({}, "M21_delivery_digest_substitution_accepted"),
        ):
            with (
                patch("sys.argv", ["controller", "check-substitution"]),
                patch.object(reader, "verify", side_effect=[{}, answer]),
                self.assertRaisesRegex(Rejected, reason),
            ):
                reader.main()

    def test_same_candidate_and_independent_matrix_match_both_primary_files(self):
        for change in (
            lambda reports: reports["denials"]["input_digests"].update(original_candidate="a" * 64),
            lambda reports: reports["kubernetes"].update(model_digest="b" * 64),
        ):
            self.build(change_components=change)
            with self.assertRaises(Rejected):
                original.capture(self.root, self.state, **self.kw)
            self.assertFalse(self.archive.exists())

    def test_sixteen_reports_after_deleting_named_inputs(self):
        args = self.fx.fifteen()
        self.build()
        run = self.owner["run_owner"]
        with patch.dict(
            os.environ, GITHUB_RUN_ID=str(run["run_id"]), GITHUB_RUN_ATTEMPT=str(run["run_attempt"])
        ):
            result = reader.verify(
                self.state,
                start_pin=self.pins["start"],
                capture_pin=self.pins["capture"],
                demo_pin=self.fx.freeze["storage-demo.json"],
                gate_pin=self.pins["report"],
                revision=self.values["source_revision"],
            )
        self.assertEqual(result["gate_sha256"], self.pins["report"])
        original.capture(self.root, self.state, **self.kw)
        fx = self.fx.fx
        plan = decode(bounded_read(fx.plan_path))
        plan["cases"]["M21"] = digest(canonical(sorted(c["id"] for c in self.report["cases"])))
        plan["artifacts"]["M21"] = digest(canonical(sorted(self.report["artifact_hashes"])))
        write_json(fx.plan_path, plan)
        args.update(
            plan_pin=digest(bounded_read(fx.plan_path)),
            intake_archive=self.archive,
            intake_pins=self.pins,
        )
        shutil.rmtree(self.state / "evidence")
        shutil.rmtree(self.state / "intake-gate")
        (self.state / "storage-demo.json").unlink()
        result = fx.assemble(**args)
        draft = decode(final.blob(fx.output, result["index_sha256"]))
        self.assertEqual(len(draft["reports"]), 16)
        self.assertEqual(draft["reports"]["M21"], self.pins["report"])
        self.assertEqual((draft["status"], draft["release_ready"]), ("inconclusive", False))
        with fx.replay_results():
            for change in (
                dict(intake_pins=None),
                dict(intake_archive=fx.six),
                dict(intake_archive=None),
            ):
                with self.assertRaises(Rejected):
                    fx.assemble(**(args | change))

    def test_no_fallback_with_wrong_owner_pin_or_missing_bytes(self):
        self.build()
        original.capture(self.root, self.state, **self.kw)
        for key in ("run_id", "run_attempt"):
            owner = self.kw["run_owner"]
            with self.assertRaises(Rejected):
                original.replay(
                    self.root,
                    self.archive,
                    **(self.kw | dict(run_owner=owner | {key: owner[key] + 1})),
                )
        for key in self.pins:
            with self.assertRaises(Rejected):
                original.replay(
                    self.root, self.archive, **(self.kw | dict(pins=self.pins | {key: "f" * 64}))
                )
        for ref in (
            *self.report["artifact_hashes"].values(),
            self.fx.freeze["storage-demo.json"],
            self.pins["start"],
        ):
            path = self.archive / "evidence/M18-objects" / ref
            raw = path.read_bytes()
            path.unlink()
            with self.assertRaises(Rejected):
                original.replay(self.root, self.archive, **self.kw)
            path.write_bytes(raw)

    def test_resealed_replacement_readback_never_accepted(self):
        for change in (
            lambda m, r: r.update(positive=m["positive"]["evaluation"]),
            lambda m, r: r.update(controller=m["controller"]),
            lambda m, r: m["positive"].update(
                evaluation_reference=self.values["evaluation_reference"]
            ),
            lambda m, r: m["cases"].pop(),
            lambda m, r: r.update(denials=[]),
        ):
            self.build(change)
            with self.assertRaises(Rejected):
                original.capture(self.root, self.state, **self.kw)
            self.assertFalse(self.archive.exists())
