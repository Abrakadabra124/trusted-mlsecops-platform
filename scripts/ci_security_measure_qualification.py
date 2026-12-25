"""Offline M23 producer qualification with synthetic files and no native operations."""

import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from mlsecops import ci_transfer, controller_intake
from mlsecops import security_gate_sources as gate
from mlsecops.contracts import Rejected, canonical, digest, now, read_json, write_json
from scripts import ci_intake_campaign as intake
from scripts import ci_security_measure as job


class SecurityMeasure(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.output = self.root / "forbidden-output"
        self.environment = dict(
            GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
            GITHUB_RUN_ID="52",
            GITHUB_RUN_ATTEMPT="3",
            GITHUB_JOB="producer",
            GITHUB_SHA="a" * 40,
            GITHUB_WORKSPACE=str(self.root),
            GITHUB_OUTPUT=str(self.output),
            CALLER_SETTING="keep",
        )
        self.enterContext(patch.object(os, "environ", self.environment.copy()))
        self.addCleanup(self.restored)
        self.runner = dict(GITHUB_RUN_ID="52", GITHUB_RUN_ATTEMPT="3")
        self.source = dict(source_revision="a" * 40, source_fingerprint="b" * 64)
        self.expected = dict(
            **self.source,
            image_id="sha256:" + "c" * 64,
            candidate_reference="d" * 64,
            evaluation_reference="e" * 64,
            model_sha256="1" * 64,
            subject_sha256="2" * 64,
            proposal_reference="3" * 64,
        )
        self.proposal = dict(
            source=self.source | dict(image_id=self.expected["image_id"]),
            proposal_reference=self.expected["proposal_reference"],
            model_sha256=self.expected["model_sha256"],
            subject_sha256=self.expected["subject_sha256"],
            status="pass",
            release_ready=False,
            source_dirty=False,
        )
        demo = dict(
            candidate=dict(
                candidate_reference=self.expected["candidate_reference"],
                metadata=self.proposal["source"]
                | dict(model_digest=self.expected["model_sha256"], policy_digest="4" * 64),
            ),
            evaluation_reference=self.expected["evaluation_reference"],
        )
        self.freeze = {
            job.PROPOSAL: self.put(job.PROPOSAL, self.proposal),
            "storage-demo.json": self.put("storage-demo.json", demo),
            "trusted-keys.json": self.put("trusted-keys.json", dict(public="fixture")),
            "storage-trust.json": self.put("storage-trust.json", dict(trust="fixture")),
        }
        self.owner = dict(
            freeze=self.freeze,
            freeze_pin=digest(b"freeze"),
            expected=self.expected,
            run_owner=job.producer.run_owner(),
        )
        self.workspace = "5" * 32
        self.sql = dict(workspace_id=self.workspace, container_id="6" * 64)
        self.workspace_pin = self.put(
            "workspace.json",
            dict(workspace_id=self.workspace, product="trusted-mlsecops", schema_version=1),
        )
        self.sql_pin = self.put("storage.json", self.sql)
        self.start = dict(
            workspace=self.workspace,
            container=self.sql["container_id"],
            revision=self.source["source_revision"],
            fingerprint=self.source["source_fingerprint"],
            run="52",
            attempt="3",
            keys=self.freeze["trusted-keys.json"],
        )
        self.bind()
        self.host = self.mock(job.producer, "hosted")
        self.fresh = self.mock(
            job.bridge, "_fresh", return_value=(self.expected | dict(policy="4" * 64), 1000)
        )
        self.mock(job.delivery.security_gate, "source_state", return_value=self.source)
        self.mock(job.delivery.security_gate, "materials", return_value={})
        self.live = self.mock(job.delivery, "capture", side_effect=self.capture)
        delete, bootstrap = Mock(), Mock()
        self.hooks = self.mock(job.clusters, "hooks", return_value=(delete, bootstrap))
        self.switch = Mock(side_effect=self.transition)

        def forward(root, state, env, **callbacks):
            self.hooks.assert_called_once_with(self.root, 2)
            self.assertEqual(callbacks, dict(delete=delete, bootstrap=bootstrap))
            return self.switch(root, state, env)

        self.mock(job.delivery, "transition", side_effect=forward)
        issue = self.mock(job.producer, "freeze_original", side_effect=AssertionError)
        self.addCleanup(issue.assert_not_called)
        self.paths = {"workspace": "workspace.json", "sql": "storage.json"}
        self.calls = []
        self.previous = None

    def mock(self, module, name, **kwargs):
        return self.enterContext(patch.object(module, name, **kwargs))

    def put(self, name, value):
        path = self.state / name
        write_json(path, value)
        return digest(path.read_bytes())

    def bind(self):
        start = self.put(controller_intake.START, dict(owner=self.start))
        self.put(intake.INPUTS, dict(workspace=self.workspace, start=start))

    def restored(self):
        self.assertEqual(dict(os.environ), self.environment)
        self.assertFalse(self.output.exists())

    def check_call(self, root, state, name, env):
        self.assertEqual((root, state), (self.root, self.state))
        self.assertNotIn("GITHUB_OUTPUT", env)
        self.assertNotIn("GITHUB_OUTPUT", os.environ)
        self.assertNotIn("CALLER_SETTING", os.environ)
        self.assertFalse(any(k.startswith("M19_") for k in os.environ))
        self.assertEqual(os.environ["M23_PROPOSAL_SHA256"], self.freeze[job.PROPOSAL])
        self.assertEqual(env["M23_WORKSPACE_SHA256"], self.workspace_pin)
        for key, path in job.delivery.FILES.items():
            self.assertEqual(env[key], digest((state / path).read_bytes()))
        for done in self.calls:
            for key in (done, done + "_delivery"):
                self.assertEqual(
                    env["M23_" + key.upper() + "_SHA256"],
                    digest((state / self.paths[key]).read_bytes()),
                )
        self.calls.append(name)
        print("private stage")
        print("private diagnostic", file=sys.stderr)

    def capture(self, root, state, stage, env):
        self.check_call(root, state, stage, env)
        self.paths[stage] = f"evidence/M23-{stage}.json"
        self.paths[stage + "_delivery"] = f"evidence/M23-delivery-{stage}.json"
        binding = {"proposal_sha256": self.freeze[job.PROPOSAL]} if stage == "outage" else {}
        pin = self.put(
            self.paths[stage],
            dict(
                schema_version=1,
                stage=stage,
                owner=self.runner,
                started_at=now(),
                finished_at=now(),
                source=self.source,
                methods=digest(canonical({})),
                binding=binding,
            ),
        )
        record = job.delivery.delivery_record(
            stage, self.runner, job.delivery.inputs(state, env), pin, self.previous
        )
        self.previous = self.put(self.paths[stage + "_delivery"], record)
        return dict(sha256=pin, delivery=self.previous)

    def transition(self, root, state, env):
        self.check_call(root, state, "transition", env)
        self.paths["transition"] = "evidence/M23-delivery-transition.json"
        record = dict(
            schema_version=1,
            inputs=job.delivery.inputs(state, env),
            outage_delivery=self.previous,
            owner_files={name: digest(name.encode()) for name in job.delivery.OWNER_FILES},
            transition=dict(
                before=dict(namespace="7" * 64, volume="8" * 64),
                after=dict(namespace="9" * 64, volume="a" * 64),
                source_sql=self.sql_pin,
            ),
        )
        return dict(sha256=self.put(self.paths["transition"], record))

    def measure(self):
        return job.measure(self.root, owner=self.owner)

    def reject(self, expected=()):
        with self.assertRaises(Rejected):
            self.measure()
        self.assertEqual(self.calls, list(expected))

    def test_host_attempt_revision_and_checkout_required(self):
        self.host.side_effect = Rejected("not-hosted")
        self.reject()
        self.host.side_effect = None
        for key, value in (
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_SHA", "0" * 40),
            ("GITHUB_WORKSPACE", str(self.state)),
            ("GITHUB_JOB", "other"),
        ):
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                self.reject()

    def test_inherited_inputs_are_refused(self):
        for key in ("M23_SQL_SHA256", "M23_WORKSPACE_SHA256", "M23_OUTAGE_DELIVERY_SHA256"):
            with self.subTest(key=key), patch.dict(os.environ, {key: ""}):
                self.reject()

    def test_foreign_owner_or_changed_files_prevent_capture(self):
        for name in self.freeze:
            with self.subTest(name=name), patch.dict(self.freeze, {name: "0" * 64}):
                self.reject()
        for name in (
            "candidate_reference",
            "evaluation_reference",
            "model_sha256",
            "subject_sha256",
            "proposal_reference",
        ):
            with self.subTest(name=name), patch.dict(self.expected, {name: "0" * 64}):
                self.reject()

    def test_foreign_controller_and_sql_block_original(self):
        for name in ("workspace", "container", "attempt", "keys", "fingerprint"):
            with self.subTest(name=name), patch.dict(self.start, {name: "foreign"}):
                self.bind()
                self.reject()
        self.bind()
        self.put("storage.json", self.sql | {"workspace_id": "0" * 32})
        self.reject()

    def test_stale_files_block_even_the_first_stage(self):
        for name in (
            "evidence/M23-outage.json",
            "evidence/M23-delivery-inventory.json",
            "evidence/M23-delivery-transition.json",
            "M23-retired-serving",
            "evidence/M23.json",
        ):
            with self.subTest(name=name):
                path = self.state / name
                path.write_bytes(b"old")
                self.reject()
                self.assertEqual(path.read_bytes(), b"old")
                path.unlink()

    def test_expired_original_stops_before_measurement_and_between_stages(self):
        scheduler = self.mock(gate, "parallel_observers", wraps=gate.parallel_observers)
        self.fresh.side_effect = Rejected("expired")
        self.reject()
        scheduler.assert_not_called()
        self.fresh.side_effect = [self.fresh.return_value, Rejected("expired")]
        self.reject(["sources"])
        # A later successful freshness check cannot reopen a consumed attempt.
        self.fresh.side_effect = None
        with self.assertRaisesRegex(Rejected, "^security-repeat$"):
            self.measure()
        scheduler.assert_called_once()
        self.live.assert_called_once()

    def watch_serving_preparation(self):
        parallel = gate.parallel_observers

        def after_claim(*args, **kwargs):
            self.fresh.assert_called_with(self.root, self.state, self.owner)
            self.assertTrue((self.state / job.CLAIM).is_dir())
            self.assertIs(gate._PREPARE_SERVING.get(), False)
            return parallel(*args, **kwargs)

        def fresh(root, state, owner):
            self.assertEqual(owner, self.owner)
            if self.live.called:
                self.assertIs(gate._PREPARE_SERVING.get(), False)
            return self.fresh.return_value

        self.fresh.side_effect = fresh
        return self.mock(gate, "parallel_observers", side_effect=after_claim)

    def test_serving_preparation_only_during_sources_capture(self):
        scheduler = self.watch_serving_preparation()
        check = self.check_call

        def check_mode(root, state, name, env):
            self.assertIs(gate._PREPARE_SERVING.get(), name == "sources", name)
            check(root, state, name, env)

        self.mock(self, "check_call", side_effect=check_mode)
        self.measure()
        self.assertIs(gate._PREPARE_SERVING.get(), False)
        self.assertEqual(self.calls, ["sources", "inventory", "outage", "transition"])
        scheduler.assert_called_once()

    def test_serving_preparation_rejection_resets_mode_and_consumes_claim(self):
        scheduler = self.watch_serving_preparation()
        with patch.dict(self.owner["run_owner"], run_attempt=4):
            self.reject()
        scheduler.assert_not_called()
        self.live.assert_not_called()
        self.assertFalse((self.state / job.CLAIM).exists())

        def refuse(root, state, stage, env):
            self.assertEqual(stage, "sources")
            self.assertIs(gate._PREPARE_SERVING.get(), True)
            raise Rejected("sources-refused")

        self.live.side_effect = refuse
        with self.assertRaisesRegex(Rejected, "^sources-refused$"):
            self.measure()
        self.assertIs(gate._PREPARE_SERVING.get(), False)
        self.assertTrue((self.state / job.CLAIM).is_dir())
        with self.assertRaisesRegex(Rejected, "^security-repeat$"):
            self.measure()
        self.assertIs(gate._PREPARE_SERVING.get(), False)
        scheduler.assert_called_once()
        self.live.assert_called_once()
        self.switch.assert_not_called()

    def schedule_swap(self, *, times=1):
        from contextlib import contextmanager

        from scripts.ci_campaign_guard import isolated_environment

        @contextmanager
        def scheduler(*, prepare_serving, before_prepare):
            self.assertIs(prepare_serving, True)
            self.assertTrue((self.state / job.CLAIM).is_dir())
            with isolated_environment():
                for _ in range(times):
                    self.assertIs(before_prepare(), True)
            yield

        self.mock(gate, "parallel_observers", side_effect=scheduler)

    def test_sources_cannot_skip_the_required_handoff_or_start_inventory(self):
        self.schedule_swap(times=0)
        with self.assertRaises(Rejected):
            job.measure(self.root, owner=self.owner, handoff=Mock())
        self.assertEqual(self.calls, ["sources"])
        self.switch.assert_not_called()

    def test_sources_cannot_repeat_or_recover_a_consumed_handoff(self):
        self.schedule_swap(times=2)
        replace = Mock(side_effect=lambda: self.put("evidence/controller-serving-handoff.json", {}))
        with self.assertRaises(Rejected):
            job.measure(self.root, owner=self.owner, handoff=replace)
        replace.assert_called_once()
        self.live.assert_not_called()
        self.switch.assert_not_called()

    def test_handoff_rechecks_the_workspace_before_preparing_any_service(self):
        self.schedule_swap()

        def corrupt():
            self.put("workspace.json", {"wrong": True})
            return self.put("evidence/controller-serving-handoff.json", {})

        with self.assertRaises(Rejected):
            job.measure(self.root, owner=self.owner, handoff=corrupt)
        self.live.assert_not_called()
        self.switch.assert_not_called()

    def test_measured_handoff_must_stay_pinned_until_transition(self):
        self.schedule_swap()
        path = "evidence/controller-serving-handoff.json"

        def capture(root, state, stage, env):
            result = self.capture(root, state, stage, env)
            if stage == "inventory":
                self.put(path, {"changed": True})
            return result

        self.live.side_effect = capture
        with self.assertRaises(Rejected):
            job.measure(self.root, owner=self.owner, handoff=lambda: self.put(path, {}))
        self.assertEqual(self.calls, ["sources", "inventory"])
        self.switch.assert_not_called()

    def test_measured_handoff_keeps_all_nine_pins_and_all_three_stages(self):
        self.schedule_swap()
        swap = Mock(side_effect=lambda: self.put("evidence/controller-serving-handoff.json", {}))
        result = job.measure(self.root, owner=self.owner, handoff=swap)
        self.assertEqual(len(result), 9)
        self.assertEqual(self.calls, ["sources", "inventory", "outage", "transition"])
        swap.assert_called_once()

    def test_scheduler_waits_for_verified_handoff_before_preparation(self):
        from concurrent.futures import Future

        order = []
        path = "evidence/controller-serving-handoff.json"

        def submit(fn, *args):
            # Complete synthetic futures without touching a cluster, SQL or the network.
            future = Future()
            if fn is gate._observation:
                order.append(args[0])
                future.set_result(canonical(dict(status="pass", release_ready=False)))
            else:
                self.assertIs(fn, job._prepare_serving)
                self.assertEqual(read_json(self.state / path), {"verified": True})
                order.append("prepare")
                future.set_result(True)
            return future

        def replacement():
            self.assertFalse(any(k.startswith("M23_") for k in os.environ))
            self.assertEqual(os.environ["GITHUB_OUTPUT"], os.devnull)
            order.append("replace")
            return self.put(path, dict(verified=True))

        def capture(root, state, stage, env):
            if stage == "sources":
                self.assertEqual(tuple(gate._collect()), tuple(gate._OBSERVERS))
            return self.capture(root, state, stage, env)

        pool = Mock()
        pool.submit.side_effect = submit
        self.mock(gate, "_worker", return_value=pool)
        self.mock(gate, "hosted")
        self.mock(gate, "_capacity", return_value=4)
        self.live.side_effect = capture
        result = job.measure(self.root, owner=self.owner, handoff=replacement)
        self.assertEqual(order, [*gate._OBSERVERS, "replace", "prepare"])
        self.assertEqual(set(result), set(self.paths))

    def test_interruption_is_quiet_and_no_second_attempt_is_allowed(self):
        def interrupted(*args):
            print("private")
            os.environ["M23_TRANSITION_SHA256"] = "unexpected"
            raise KeyboardInterrupt

        self.live.side_effect = interrupted
        with redirect_stdout(io.StringIO()) as out, self.assertRaises(KeyboardInterrupt):
            self.measure()
        self.assertEqual(out.getvalue(), "")
        self.restored()
        self.reject()
        self.live.assert_called_once()

    def test_changed_workspace_stops_before_inventory(self):
        def changed(*args):
            value = self.capture(*args)
            path = self.state / "workspace.json"
            path.write_bytes(path.read_bytes() + b" ")
            return value

        self.live.side_effect = changed
        self.reject(["sources"])

    def test_environment_substitution_cannot_be_hidden_by_the_next_stage(self):
        def changed(*args):
            result = self.capture(*args)
            os.environ["M23_SQL_SHA256"] = "0" * 64
            return result

        self.live.side_effect = changed
        self.reject(["sources"])

    def test_wrong_delivery_pin_stops_before_inventory(self):
        self.live.side_effect = lambda *args: self.capture(*args) | {"delivery": "0" * 64}
        self.reject(["sources"])

    def test_changed_stage_cannot_reach_outage(self):
        def changed(*args):
            value = self.capture(*args)
            if args[2] == "inventory":
                (self.state / self.paths["sources"]).write_bytes(b"{}")
            return value

        self.live.side_effect = changed
        self.reject(["sources", "inventory"])

    def test_resealed_outage_for_a_different_proposal_cannot_transition(self):
        def changed(*args):
            value = self.capture(*args)
            if args[2] == "outage":
                raw = self.paths["outage"]
                record = read_json(self.state / raw)
                record["binding"]["proposal_sha256"] = "0" * 64
                value["sha256"] = self.put(raw, record)
                link = self.paths["outage_delivery"]
                side = read_json(self.state / link)
                side["stage_sha256"] = value["sha256"]
                value["delivery"] = self.put(link, side)
            return value

        self.live.side_effect = changed
        self.reject(job.delivery.STAGES)

    def test_changed_sql_after_transition_cannot_return_pins(self):
        def changed(*args):
            value = self.transition(*args)
            path = self.state / "storage.json"
            path.write_bytes(path.read_bytes() + b" ")
            return value

        self.switch.side_effect = changed
        self.reject([*job.delivery.STAGES, "transition"])

    def test_transition_must_bind_the_original_sql(self):
        def changed(*args):
            self.transition(*args)
            path = self.paths["transition"]
            record = read_json(self.state / path)
            record["transition"]["source_sql"] = "0" * 64
            return {"sha256": self.put(path, record)}

        self.switch.side_effect = changed
        self.reject([*job.delivery.STAGES, "transition"])

    def test_authority_expiring_during_transition_cannot_return_pins(self):
        def expired(*args):
            result = self.transition(*args)
            self.fresh.side_effect = Rejected("expired")
            return result

        self.switch.side_effect = expired
        self.reject([*job.delivery.STAGES, "transition"])

    def test_transition_pin_must_match_saved_bytes(self):
        self.switch.side_effect = lambda *args: self.transition(*args) | {"sha256": "0" * 64}
        self.reject([*job.delivery.STAGES, "transition"])

    def check_timing(self, offsets):
        self.assertEqual(list(offsets), ["sources", "inventory", "outage", "transition", "total"])
        self.assertEqual(self.calls, list(offsets)[:-1])
        previous = 0
        for value in offsets.values():
            self.assertIs(type(value), int)
            self.assertLessEqual(previous, value)
            self.assertLessEqual(value, 5400)
            previous = value

    def test_timing_rejects_expiry_during_transition(self):
        def expired(*args):
            result = self.transition(*args)
            self.fresh.side_effect = Rejected("expired")
            return result

        self.switch.side_effect = expired
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(Rejected) as caught:
                with job.timing() as offsets:
                    self.measure()
        self.assertIs(type(caught.exception), Rejected)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.check_timing(offsets)

    def test_timing_success(self):
        with job.timing() as offsets:
            pins = self.measure()
        self.check_timing(offsets)
        self.assertEqual(set(pins), set(self.paths))

    def test_success_returns_only_nine_private_raw_pins_in_one_attempt(self):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            pins = self.measure()
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.assertEqual(self.calls, ["sources", "inventory", "outage", "transition"])
        self.assertEqual(
            set(pins),
            {
                "workspace",
                "sql",
                "sources",
                "inventory",
                "outage",
                "sources_delivery",
                "inventory_delivery",
                "outage_delivery",
                "transition",
            },
        )
        self.assertEqual(
            pins,
            {name: digest((self.state / path).read_bytes()) for name, path in self.paths.items()},
        )
        self.assertEqual((pins["workspace"], pins["sql"]), (self.workspace_pin, self.sql_pin))
        self.assertGreaterEqual(self.fresh.call_count, 2)
        self.restored()
        self.reject([*job.delivery.STAGES, "transition"])
        self.switch.assert_called_once()
