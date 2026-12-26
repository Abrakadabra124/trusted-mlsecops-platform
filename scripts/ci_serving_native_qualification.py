"""Orchestrate real driver code against strict local, non-infrastructure boundaries."""

import copy
import importlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from itertools import count
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops.contracts import Rejected, atomic_write, bounded_read, canonical, decode, digest
from scripts import ci_validation_transfer as validation
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_delivery_freeze, release_native
from scripts.ci_producer_cluster_qualification import OWNER, SOURCE

GATES = ("M13", "M14", "M15")
DIAGNOSTIC_STAGES = (*GATES, "restore", "restore_cleanup", "materialize", "cleanup")
ADMISSIONS = {
    "M13": "evidence/privacy-gate-private.json",
    "M14": "evidence/M14-frozen-private.json",
    "M15": "evidence/M15-frozen-private.json",
}
PIN_NAMES = (
    "M13_PROPOSAL_SHA256",
    "M13_DEMO_SHA256",
    "M14_PROPOSAL_SHA256",
    "M14_DEMO_SHA256",
    "M14_KEYS_SHA256",
    "M14_TRUST_SHA256",
    "M15_PROPOSAL_SHA256",
    "M15_DEMO_SHA256",
    "M15_KEYS_SHA256",
    "M15_TRUST_SHA256",
    "SERVING_RETENTION",
)
TO_MATERIALIZE = (
    "producer_cleanup",
    "isolation_resume",
    "seal",
    "recovery",
    "traffic",
    "rollback",
    "restore",
    "restore_cleanup",
    "restore_recheck",
    "M16_report_capture",
    "M17_report_capture",
    "producer_offline",
    "materialize",
)
TO_M13 = (
    *TO_MATERIALIZE,
    "upstream",
    "consumer_tls",
    "consumer_sql",
    "candidate_import",
    "validation_import",
    "retention_start",
    "consumer_cluster",
    "M13_check",
    "M13_fresh",
    "M13_report_start",
)
M14_TO_M15 = (
    "M14_check",
    "M14_fresh",
    "M14_report_start",
    "M14_report_end",
    "transition_M14",
    "M15_check",
    "M15_fresh",
)


class DriverTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(
            importlib.util.find_spec("scripts.ci_serving_native"), "driver missing"
        )
        self.m = importlib.import_module("scripts.ci_serving_native")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.producer = self.root / ".runtime"
        self.producer.mkdir()
        self.events, self.faults = [], {}
        self.state, self.attached, self.created = None, False, False
        self.cleaned = False
        self.cleanup_result = dict.fromkeys((*GATES, "SQL"), True)
        self.marker = dict(workspace_id="a" * 32, container_id="1" * 64, port=15439)
        self.consumer_marker = dict(workspace_id="b" * 32, container_id="2" * 64, port=15440)
        self.expected = {k: SOURCE.get(k, digest(k.encode())) for k in transfer.IDENTITY}
        self.values = self.expected | dict(integrity_snapshot={"manifest": "f" * 64})
        self.original = dict(status="pass", source=SOURCE, source_dirty=False)
        self.freeze = {}
        for name in transfer.delivery.FILES:
            raw = (
                canonical(self.original if name == transfer.delivery.PROPOSAL else {"name": name})
                + b"\n"
            )
            self.freeze[name] = digest(raw)
            if name != transfer.delivery.PROPOSAL:
                atomic_write(self.producer / name, raw)
        self.owner = dict(
            freeze_pin="e" * 64, freeze=self.freeze, expected=self.expected, run_owner=OWNER
        )
        self.upstream = {}
        self.upstream_bytes = {}
        for gate in ("M02", "M03", "M07"):
            raw = canonical(dict(gate=gate, status="pass", exit_code=0)) + b"\n"
            atomic_write(self.producer / f"evidence/{gate}.json", raw)
            self.upstream[gate] = digest(raw)
            self.upstream_bytes[gate] = raw
        self.envelopes = {
            name: dict(
                envelope=("PRIVATE-" + name).encode(),
                context={"phase": name + "M13"},
                ciphertext_sha256=digest(name.encode()),
                manifest_sha256="d" * 64,
            )
            for name in ("candidate", "upstream", "validation")
        }
        self.validation = canonical([{"original": "validation"}])
        self.key = b"K" * 32
        self.offline = "c" * 64
        self.retention_args = None
        self.gate_change = None
        self.gates_done = []
        self.enterContext(patch.dict(os.environ, {name: "previous-" + name for name in PIN_NAMES}))
        self.enterContext(
            patch.dict(os.environ, {"GITHUB_OUTPUT": str(self.root / "public-output")})
        )
        self.before_env = dict(os.environ)
        for target in ("subprocess.run", "subprocess.Popen", "socket.socket"):
            self.enterContext(patch(target, side_effect=AssertionError("no infrastructure")))
        self.mock(self.m.driver, "hosted", lambda: self.event("hosted"))
        self.mock(self.m.driver, "source", lambda root, image: self.source(root, image))
        self.mock(self.m.driver, "run_owner", lambda: OWNER.copy())
        self.mock(
            self.m.producer_cluster, "cleanup", lambda producer: self.event("producer_cleanup")
        )
        self.mock(self.m.storage_bootstrap, "validate", self.marker_for)
        self.mock(release_native, "qualify", self.proposal)
        self.mock(m18_delivery_freeze, "capture", self.freeze_capture)
        self.mock(transfer.delivery, "pinned", lambda *a: {"freeze": self.freeze})
        self.mock(transfer.delivery, "frozen", lambda *a: (self.values, {}, {}))
        self.enterContext(
            patch.object(
                self.m,
                "secrets",
                SimpleNamespace(
                    token_bytes=lambda size: self.key if size == 32 else self.fail("key length")
                ),
            )
        )
        self.mock(self.m.bridge, "seal", lambda *a, **kw: self.seal("candidate", *a, **kw))
        self.mock(self.m.upstream, "seal", lambda *a, **kw: self.seal("upstream", *a, **kw))
        self.mock(validation, "seal", lambda *a, **kw: self.seal("validation", *a, **kw))
        self.mock(
            validation,
            "_descriptor",
            lambda state, values: {"sha256": digest(self.validation)},
        )
        self.mock(validation, "retain", self.validation_retain)
        self.mock(self.m.storage, "get", self.validation_get)
        self.mock(self.m.bridge, "_fresh", self.fresh)
        self.mock(self.m.bridge, "_window", lambda context, values, now: self.event("window"))
        self.mock(
            self.m.m17_recovery_native,
            "stop_owned",
            lambda state: (
                self.event("producer_stop")
                if state == self.producer
                else self.fail("consumer stop bypasses lifecycle")
            ),
        )
        self.mock(self.m.shared_serving_receipt, "offline_pin", self.offline_pin)
        self.native_materialize = self.m.consumer_candidate_state.materialize
        self.mock(self.m.consumer_candidate_state, "materialize", self.materialize)
        self.mock(self.m.upstream, "materialize", self.attach)
        self.mock(self.m.storage_pki, "initialize", lambda state: self.event("tls"))
        self.mock(self.m.lifecycle.Lifecycle, "begin", self.begin)
        self.native_load = self.m.lifecycle.Lifecycle.load
        self.mock(self.m.lifecycle.Lifecycle, "load", self.load)
        self.mock(self.m.candidate_storage, "import_candidate", self.import_candidate)
        self.mock(self.m.validation_storage, "import_validation", self.import_validation)
        self.mock(self.m.serving_retention, "retain", self.retention_start)
        self.mock(self.m.serving_retention, "preflight", self.preflight)
        self.mock(self.m.acceptance, "report", self.gate)
        self.mock(self.m.exporter, "retain", self.export)
        self.mock(self.m.exporter, "replay", self.replay)

    def mock(self, obj, name, action):
        return self.enterContext(patch.object(obj, name, side_effect=action))

    def event(self, name):
        self.events.append(name)
        fault = self.faults.get(name)
        if fault:
            raise fault

    def source(self, root, image):
        self.assertEqual((root, image), (self.root, "trusted-mlsecops:dev"))
        self.event("source")
        return SOURCE.copy()

    def marker_for(self, state):
        self.event("target")
        return self.marker if state == self.producer else self.consumer_marker

    def proposal(self, root, producer, image):
        self.assertIn("producer_cleanup", self.events)
        self.assertEqual(self.events.count("proposal"), 0)
        self.event("proposal")
        return self.original

    def freeze_capture(self, root, state, freeze, revision):
        self.assertEqual(
            (state, freeze, revision), (self.producer, self.freeze, SOURCE["source_revision"])
        )
        self.event("freeze")
        return self.owner["freeze_pin"]

    def authority(self, args):
        self.assertEqual({k: args[k] for k in self.owner}, self.owner)

    def seal(self, name, root, state, *args, **kw):
        self.authority(kw)
        self.assertIs(kw["key"], self.key)
        self.assertEqual(kw["phase"], "M13")
        self.assertEqual(state, self.producer)
        self.assertNotIn("producer_stop", self.events)
        if name == "upstream":
            self.assertEqual(kw["reports"], self.upstream)
        if name == "validation":
            self.assertEqual(args, (b"retained-validation",))
        self.event("seal_" + name)
        return self.envelopes[name].copy()

    def validation_get(self, client, namespace, reference):
        self.assertEqual(
            (client, namespace, reference),
            (self.producer / "storage-clients/publisher", "validation", digest(self.validation)),
        )
        self.event("validation_get")
        return self.validation

    def validation_retain(self, root, state, raw, **kw):
        self.authority(kw)
        self.assertEqual(raw, self.validation)
        self.event("validation_retain")
        return b"retained-validation"

    def fresh(self, root, state, owner):
        self.assertEqual(owner, self.owner)
        self.event("fresh")
        return self.values, 1000

    def transport(self, name, raw, kw):
        self.authority(kw)
        expected = self.envelopes[name]
        self.assertIs(kw["key"], self.key)
        self.assertEqual(
            (raw, kw["phase"], kw["expected_context"], kw["ciphertext_pin"]),
            (expected["envelope"], "M13", expected["context"], expected["ciphertext_sha256"]),
        )

    @contextmanager
    def materialize(self, root, envelope, **kw):
        self.transport("candidate", envelope, kw)
        self.assertEqual(kw["manifest_pin"], self.envelopes["candidate"]["manifest_sha256"])
        self.assertEqual(kw["trust_key_path"], self.producer / "keys/trust.pem")
        self.assertIn("producer_stop", self.events)
        self.event("materialize")
        try:
            with tempfile.TemporaryDirectory(dir=self.root) as temporary:
                self.state = Path(temporary)
                yield self.state, dict(workspace_id="b" * 32)
        finally:
            self.event("context_exit")

    @contextmanager
    def attach(self, root, state, envelope, **kw):
        self.transport("upstream", envelope, kw)
        self.assertEqual(kw["workspace_id"], "b" * 32)
        self.assertEqual(kw["reports"], self.upstream)
        self.event("attach")
        self.attached = True
        try:
            for gate in self.upstream:
                atomic_write(
                    state / f"evidence/{gate}.json",
                    self.upstream_bytes[gate],
                )
            yield state, dict(reports=self.upstream)
        finally:
            self.attached = False
            self.event("attach_exit")

    def begin(self, producer, state, **kw):
        self.assertEqual(kw, dict(run_owner=OWNER, source=SOURCE))
        self.assertEqual((producer, state), (self.producer, self.state))
        self.assertIn("tls", self.events)
        self.event("begin")
        self.created = True
        return self

    def load(self, producer, **kw):
        self.assertEqual(kw, dict(run_owner=OWNER, source=SOURCE))
        self.event("load")
        if not self.created:
            raise Rejected("no witness")
        return self

    def bootstrap_sql(self, state):
        self.event("sql")
        atomic_write(state / "storage.json", canonical(self.consumer_marker) + b"\n")
        self.storage_pin = digest(bounded_read(state / "storage.json"))
        return self.storage_pin

    def import_candidate(self, root, state, **kw):
        self.authority(kw)
        self.assertEqual(
            (kw["expected_workspace_id"], kw["storage_pin"]), ("b" * 32, self.storage_pin)
        )
        self.assertFalse(self.gates_done)
        self.event("import_candidate")
        return dict(
            status="pass",
            proposal_reference=self.expected["proposal_reference"],
            workspace_id="b" * 32,
            storage_pin=self.storage_pin,
        )

    def import_validation(self, root, state, envelope, **kw):
        self.transport("validation", envelope, kw)
        self.assertEqual(
            (kw["expected_workspace_id"], kw["storage_pin"]), ("b" * 32, self.storage_pin)
        )
        self.assertFalse(self.gates_done)
        self.event("import_validation")
        return dict(
            status="pass",
            validation_sha256=digest(self.validation),
            workspace_id="b" * 32,
            storage_pin=self.storage_pin,
        )

    def retention_start(self, root, state, **kw):
        self.assertEqual(
            kw,
            dict(
                freeze_pin=self.owner["freeze_pin"],
                source_pin=self.storage_pin,
                pins=self.freeze,
                revision=SOURCE["source_revision"],
            ),
        )
        self.event("retention_start")
        return "a" * 64

    def start(self, state, pin):
        self.assertEqual(pin, self.storage_pin)
        self.assertIn("import_validation", self.events)
        self.event("start")

    def preflight(self, root, state, pin, revision, phase):
        self.assertEqual((pin, revision), ("a" * 64, SOURCE["source_revision"]))
        self.event("preflight_" + phase)

    def gate(self, gate, profile, root, *, state):
        self.assertEqual(self.events[-1], "preflight_" + gate)
        self.assertEqual(profile, "local-cpu")
        self.assertEqual(gate, GATES[len(self.gates_done)])
        for label, name in (
            ("PROPOSAL", transfer.delivery.PROPOSAL),
            ("DEMO", "storage-demo.json"),
        ):
            self.assertEqual(os.environ[gate + "_" + label + "_SHA256"], self.freeze[name])
        if gate != "M13":
            for label, name in (("KEYS", "trusted-keys.json"), ("TRUST", "storage-trust.json")):
                self.assertEqual(os.environ[gate + "_" + label + "_SHA256"], self.freeze[name])
        self.event(gate)
        self.assertTrue(self.attached)
        self.assertFalse(self.cleaned)
        self.gates_done.append(gate)
        atomic_write(state / ADMISSIONS[gate], canonical({"gate": gate}) + b"\n")
        print("PRIVATE-PYTHON", file=sys.stderr)
        os.write(1, b"PRIVATE-FD-OUT\n")
        os.write(2, b"PRIVATE-FD-ERR\n")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
            out.write("PRIVATE-OUTPUT\n")
        os.environ["NEW_GATE_PIN"] = "PRIVATE-ENV"
        report = dict(gate=gate, status="pass", exit_code=0, cases=[{"id": "ordinary"}])
        if self.gate_change:
            report.update(self.gate_change)
        return report

    def transition(self, state, phase, pin):
        self.assertEqual(pin, self.storage_pin)
        self.assertEqual(phase, self.gates_done[-1])
        self.assertFalse(self.cleaned)
        self.event("transition_" + phase)
        return dict(
            before={"phase": phase}, after={"phase": GATES[GATES.index(phase) + 1]}, source_sql=pin
        )

    def cleanup(self):
        self.event("cleanup")
        self.cleaned = True
        return self.cleanup_result.copy()

    def offline_pin(self, state):
        self.assertEqual(state, self.producer)
        self.event("offline")
        return self.offline

    def export(self, root, state, destination, **kw):
        self.authority(kw)
        self.assertTrue(self.attached and self.cleaned and state.exists())
        self.assertEqual(kw["consumer_storage_pin"], self.storage_pin)
        self.assertEqual(kw["report_pins"].keys(), {*self.upstream, *GATES})
        for gate, pin in kw["report_pins"].items():
            self.assertEqual(pin, digest(bounded_read(state / f"evidence/{gate}.json")))
        for gate, pin in kw["admission_pins"].items():
            self.assertEqual(pin, digest(bounded_read(state / ADMISSIONS[gate])))
        self.assertEqual([p["before"]["phase"] for p in kw["transitions"]], ["M13", "M14"])
        self.retention_args = copy.deepcopy(kw)
        self.event("export")
        return dict(index_pin="9" * 64, release_ready=False)

    def replay(self, root, destination, *, index_pin, **kw):
        self.assertFalse(self.attached or self.state.exists())
        self.assertEqual(index_pin, "9" * 64)
        self.assertEqual(kw, self.retention_args)
        self.event("replay")
        return dict(release_ready=False)

    def execute(self, **kw):
        result = self.m.execute(self.root, **kw)
        self.check_public(result)
        return result

    def check_public(self, result):
        self.assertEqual(dict(os.environ), self.before_env)
        fields = {"status", "stage", "gate_counts", "cleanup_counts"}
        if result["status"] == "fail" and result["stage"] in DIAGNOSTIC_STAGES:
            fields.add("failure_sites")
        self.assertEqual(set(result), fields)
        if "failure_sites" in result:
            sites = result["failure_sites"]
            self.assertIsInstance(sites, list)
            self.assertLessEqual(len(sites), 12)
            for site in sites:
                self.assertEqual(set(site), {"source_file", "source_line", "exception"})
                self.assertIsNotNone(self.m.driver.validated(site))
        public = canonical(result).decode()
        self.assertNotIn("PRIVATE", public)
        self.assertNotIn(self.root.as_posix(), public)
        self.assertFalse((self.root / "public-output").exists())

    def assert_location(self, result, module, statement):
        path = Path(module.__file__)
        lines = path.read_text(encoding="utf-8").splitlines()
        locations = [
            lines[site["source_line"] - 1].strip()
            for site in result["failure_sites"]
            if site["source_file"] == f"{path.parent.name}/{path.name}"
        ]
        self.assertIn(statement, locations)

    def timed_interruption(self, fault, stage, phases):
        campaign = self.m.recovery_campaign
        self.faults[fault] = KeyboardInterrupt("PRIVATE-interrupted")

        def fresh(root, state, owner):
            values, current = self.fresh(root, state, owner)
            clock = dict(proposal_issued_at=900, captured_at=901, proposal_expires_at=2700)
            return values, self.m.serving_retention.window(clock, current)

        def report(gate, profile, root, *, state):
            if gate in campaign.READERS:
                return dict(gate=gate, status="pass", exit_code=0, release_ready=False)
            return self.gate(gate, profile, root, state=state)

        for gate, reader in campaign.READERS.items():
            self.mock(reader, "capture", lambda *a, pins, g=gate, **kw: {g: pins["report"]})
        with (
            patch.dict(os.environ, M05_ORIGINAL_RECEIPT="4" * 64),
            patch.object(self.m.isolation_campaign, "resume", return_value=self.owner),
            patch.object(campaign.restore, "hosted"),
            patch.object(campaign.producer, "run_owner", return_value=OWNER),
            patch.object(campaign.rollout, "traffic", return_value={}),
            patch.object(campaign.rollout, "controlled_rollback", return_value={}),
            patch.object(campaign.restore, "capture", return_value={}),
            patch.object(campaign.restore, "stop"),
            patch.object(self.m.bridge, "_fresh", fresh),
            patch.object(self.m.acceptance, "report", report),
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            patch.object(self.m, "monotonic_ns", side_effect=count(98765432101234, 10**9)),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(self.m.main(["with-recovery", "with-isolation"]), 1)
        result = decode(out.getvalue().encode())
        self.check_public(result)
        self.assertEqual((result["status"], result["stage"]), ("fail", stage))
        self.assertIn(fault, self.events)
        self.assertEqual(len(err.getvalue().splitlines()), 1)
        row = decode(err.getvalue().encode())
        offsets = (*phases, "failure", "total")
        samples = {gate: 1700 for gate in GATES if gate + "_fresh" in offsets}
        if samples:
            self.assertEqual(row.pop("remaining_seconds"), samples)
        self.assertEqual(
            row,
            dict(
                scope="serving-timing-only",
                elapsed_seconds={name: i for i, name in enumerate(offsets, 1)},
                release_ready=False,
            ),
        )
        self.assertIs(row["release_ready"], False)
        self.assertTrue(all(type(s) is int for s in row["elapsed_seconds"].values()))
        return result

    def test_timing_interrupted_before_import(self):
        result = self.timed_interruption("materialize", "materialize", TO_MATERIALIZE)
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.assertNotIn("import_candidate", self.events)
        self.assertFalse(self.gates_done)

    def test_timing_interrupted_after_import_during_m13(self):
        result = self.timed_interruption("M13", "M13", TO_M13)
        self.assertIn("import_validation", self.events)
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))
        self.assertFalse(self.state.exists())
        self.assertFalse(self.gates_done)

    def test_timing_interrupted_after_m13(self):
        result = self.timed_interruption(
            "transition_M13", "transition_M13", (*TO_M13, "M13_report_end", "transition_M13")
        )
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))
        self.assertEqual(self.gates_done, ["M13"])
        self.assertNotIn("preflight_M14", self.events)

    def test_timing_interrupted_during_m15_has_no_report_end(self):
        result = self.timed_interruption(
            "M15",
            "M15",
            (*TO_M13, "M13_report_end", "transition_M13", *M14_TO_M15, "M15_report_start"),
        )
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))
        self.assertEqual(self.gates_done, ["M13", "M14"])
        self.assertFalse(self.state.exists())

    def test_timing_is_bounded_and_local_to_one_run(self):
        start = 12345678901234
        with (
            patch.object(
                self.m,
                "monotonic_ns",
                side_effect=[start, start - 1, start + 1999999999, start + 9999 * 10**9],
            ),
            self.m.timing() as offsets,
        ):
            self.m._mark("PRIVATE-stage")
            self.m._mark(["PRIVATE"])
            self.m._mark("seal")
            self.m._mark("recovery")
        self.m._mark("materialize")
        self.assertEqual(offsets, dict(seal=0, recovery=1, total=5400))

    def test_recovery_mode_pins_before_consumer_and_joins_after_export_replay(self):
        proof = {"M16": {"report": "6" * 64}, "M17": {"report": "7" * 64}}

        def capture(root, producer, owner, progress):
            self.assertEqual((root, producer, owner), (self.root, self.producer, self.owner))
            self.assertIn("seal_validation", self.events)
            self.assertNotIn("materialize", self.events)
            self.event("recovery")
            return proof

        def join(root, producer, owner, pins, destination, index, arguments, replay):
            self.assertEqual(self.events[-1], "replay")
            self.assertEqual(
                (root, producer, owner, pins), (self.root, self.producer, self.owner, proof)
            )
            self.assertEqual((index, arguments), ("9" * 64, self.retention_args))
            self.assertFalse(replay["release_ready"])
            self.event("joint")
            return {"M16": 8, "M17": 10, "original_reports": 8}

        with (
            patch.object(self.m.recovery_campaign, "capture", capture),
            patch.object(self.m.recovery_campaign, "join", join),
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(self.m.main(["with-recovery"]), 0)
        self.assertEqual(err.getvalue(), "")
        result = decode(out.getvalue().encode())
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 1))
        self.assertEqual(
            result["recovery"],
            dict(M16=8, M17=10, same_candidate=True, original_reports=8, release_ready=False),
        )
        self.assertEqual(self.events.count("proposal"), 1)
        self.assertEqual(self.events.count("joint"), 1)
        self.assertNotIn("PRIVATE", out.getvalue())

    def test_original_isolation_reuses_proposal_after_cleanup_and_never_falls_back(self):
        def resume(root, state, *, pin, run_owner, source):
            self.assertEqual((root, state), (self.root, self.producer))
            self.assertEqual((pin, run_owner, source), ("4" * 64, OWNER, SOURCE))
            self.assertEqual(self.events[-1], "producer_cleanup")
            self.event("resume")
            return self.owner

        with (
            patch.dict(os.environ, M05_ORIGINAL_RECEIPT="4" * 64),
            patch.object(self.m.isolation_campaign, "resume", resume),
            patch.object(self.m.recovery_campaign, "capture", side_effect=Rejected("private")),
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(self.m.main(["with-recovery", "with-isolation"]), 1)
        offsets = decode(err.getvalue().encode())["elapsed_seconds"]
        self.assertEqual(set(offsets), {*TO_MATERIALIZE[:4], "failure", "total"})
        self.check_public(decode(out.getvalue().encode()))
        self.assertEqual(self.events.count("resume"), 1)
        self.assertNotIn("proposal", self.events)
        self.assertIn("seal_validation", self.events)
        self.assertNotIn("materialize", self.events)
        self.assertNotIn("PRIVATE", out.getvalue())

    def test_missing_isolation_pin_never_issues_another_proposal(self):
        with patch.dict(os.environ):
            os.environ.pop("M05_ORIGINAL_RECEIPT", None)
            result = self.execute(with_recovery=True, with_isolation=True)
        self.assertEqual((result["status"], result["stage"]), ("fail", "isolation_resume"))
        self.assertNotIn("proposal", self.events)
        self.assertNotIn("materialize", self.events)

    def test_recovery_refusal_never_opens_consumer_or_claims_a_joint_result(self):
        with patch.object(self.m.recovery_campaign, "capture", side_effect=Rejected("private")):
            result = self.execute(with_recovery=True)
        self.assertEqual((result["status"], result["stage"]), ("fail", "seal"))
        self.assertNotIn("recovery", result)
        self.assertNotIn("materialize", self.events)
        self.assertIn("producer_stop", self.events)

    def recovery_refusal(self, stage):
        campaign = self.m.recovery_campaign
        with (
            patch.object(campaign.restore, "hosted"),
            patch.object(campaign.producer, "run_owner", return_value=OWNER),
            patch.object(campaign.rollout, "traffic", return_value={}),
            patch.object(campaign.rollout, "controlled_rollback", return_value={}),
            patch.object(campaign.restore, "stop", side_effect=OSError("PRIVATE-stop")) as stop,
        ):
            if stage == "restore":
                self.mock(campaign.restore, "inputs", Rejected("PRIVATE-restore"))
            else:
                self.enterContext(patch.object(campaign.restore, "capture", return_value={}))
            result = self.execute(with_recovery=True)
        stop.assert_called_once_with(self.producer)
        self.assertEqual((result["status"], result["stage"]), ("fail", stage))
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 0))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.assertNotIn("materialize", self.events)
        self.assertNotIn("begin", self.events)
        self.assertIn("load", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertIn("producer_stop", self.events)
        return result

    def test_restore_before_consumer_keeps_primary_site_when_stop_also_fails(self):
        result = self.recovery_refusal("restore")
        self.assert_location(result, self.m.m17_recovery_native, "owner = inputs(root, state)")

    def test_restore_cleanup_failure_before_consumer_has_its_own_site(self):
        result = self.recovery_refusal("restore_cleanup")
        self.assert_location(result, self.m.recovery_campaign, "restore.stop(state)")

    def test_no_joint_success_if_recovery_is_missing_after_consumer_exit(self):
        with (
            patch.object(self.m.recovery_campaign, "capture", return_value={}),
            patch.object(self.m.recovery_campaign, "join", side_effect=Rejected("missing")),
        ):
            result = self.execute(with_recovery=True)
        self.assertEqual((result["status"], result["stage"]), ("fail", "joint_replay"))
        self.assertIn("replay", self.events)
        self.assertNotIn("recovery", result)

    def test_gate_failure_stops_same_pipeline_and_preserves_stage_during_cleanup(self):
        self.gate_change = dict(status="pass", exit_code=1)
        result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "M13"))
        self.assertEqual(self.gates_done, ["M13"])
        self.assertTrue(self.cleaned)
        self.assertNotIn("export", self.events)

    def test_full_sequence_retains_before_exit_replays_after_and_imports_only_once(self):
        result = self.execute()
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 1))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))
        for name in (
            "proposal",
            "import_candidate",
            "import_validation",
            "transition_M13",
            "transition_M14",
        ):
            self.assertEqual(self.events.count(name), 1)
        for left, right in (
            ("producer_cleanup", "proposal"),
            ("seal_validation", "producer_stop"),
            ("cleanup", "export"),
            ("export", "attach_exit"),
            ("context_exit", "replay"),
        ):
            self.assertLess(self.events.index(left), self.events.index(right))

    def test_failures_at_every_boundary_never_advance_or_skip_outer_cleanup(self):
        for stage in (
            "seal_candidate",
            "seal_upstream",
            "validation_retain",
            "seal_validation",
            "materialize",
            "attach",
            "tls",
            "begin",
            "sql",
            "import_candidate",
            "import_validation",
            "retention_start",
            "start",
            "preflight_M13",
            "M13",
            "transition_M13",
            "preflight_M14",
            "M14",
            "transition_M14",
            "preflight_M15",
            "M15",
            "export",
            "attach_exit",
            "context_exit",
            "replay",
        ):
            with self.subTest(stage=stage):
                case = DriverTests(
                    "test_full_sequence_retains_before_exit_replays_after_and_imports_only_once"
                )
                case.setUp()
                try:
                    error = Rejected(f"PRIVATE-{stage} {case.root.as_posix()}")
                    error.add_note("PRIVATE-note")
                    case.faults[stage] = error
                    with patch.object(
                        case.m.driver, "failure_sites", wraps=case.m.driver.failure_sites
                    ) as sites:
                        result = case.execute()
                    self.assertEqual(result["status"], "fail")
                    if stage in GATES:
                        sites.assert_called_once_with(error)
                        self.assertEqual(result["stage"], stage)
                        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))
                        self.assertIn(
                            "scripts/ci_serving_native.py",
                            {site["source_file"] for site in result["failure_sites"]},
                        )
                    self.assertIn("load", case.events)
                    self.assertIn("producer_stop", case.events)
                    if case.created:
                        self.assertIn("cleanup", case.events)
                    self.assertEqual(case.events.count("proposal"), 1)
                finally:
                    case.doCleanups()

    def test_materialize_reports_original_envelope_refusal_before_missing_cleanup_witness(self):
        candidate = self.envelopes["candidate"]
        candidate["context"] = self.m.bridge._context(self.owner, "M13", "8" * 64, 1, 2)
        # The deliberately invalid envelope fails inside the real transfer reader.
        with (
            patch.object(self.m.consumer_candidate_state, "materialize", self.native_materialize),
            patch.object(self.m.lifecycle.Lifecycle, "load", self.native_load),
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(self.m.main([]), 1)
        self.assertEqual(err.getvalue(), "")
        result = decode(out.getvalue().encode())
        self.check_public(result)
        self.assertEqual((result["status"], result["stage"]), ("fail", "materialize"))
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 0))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.assertNotIn("begin", self.events)
        self.assertNotIn("attach", self.events)
        self.assertNotIn("ci_transfer_envelope", out.getvalue())
        self.assertNotIn("ci_serving_recovery.py", out.getvalue())
        self.assert_location(
            result, self.m.bridge.ci_transfer, 'raise Rejected("ci_transfer_envelope")'
        )

    def test_materialize_expired_transport_has_a_distinct_validated_site(self):
        transport = self.m.bridge.ci_transfer
        raw = b"PRIVATE-candidate"
        context = self.m.bridge._context(self.owner, "M13", digest(raw), 1000, 1100)
        envelope = transport.seal(raw, key=self.key, context=context, clock=lambda: 1000)
        self.envelopes["candidate"].update(
            context=context, envelope=envelope, ciphertext_sha256=digest(envelope)
        )
        with (
            patch.object(self.m.consumer_candidate_state, "materialize", self.native_materialize),
            patch.object(transport.time, "time_ns", return_value=1100 * 10**9),
        ):
            result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "materialize"))
        self.assert_location(result, transport, 'raise Rejected("ci_transfer_time")')
        self.assertNotIn(digest(envelope), canonical(result).decode())
        self.assertNotIn("begin", self.events)
        self.assertFalse(self.gates_done)

    def test_materialize_error_text_notes_and_untrusted_frames_remain_private(self):
        error = Rejected(f"PRIVATE-candidate {self.root.as_posix()}")
        error.add_note("PRIVATE-envelope")
        self.faults["materialize"] = error
        invalid = dict(source_file="PRIVATE-file", source_line=1, exception="other")
        with patch.object(
            self.m.driver.shared, "failure_report", return_value={"callers": [invalid]}
        ):
            result = self.execute()
        self.assertEqual(result["stage"], "materialize")
        self.assertEqual(result["failure_sites"], [])
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.assertFalse(self.gates_done)

    def test_gate_cli_limits_sites_and_preserves_partial_cleanup(self):
        frames = [
            dict(source_file="scripts/ci_serving_native.py", source_line=n, exception="other")
            for n in range(1, 17)
        ]
        error = Rejected(f"PRIVATE-message {self.root.as_posix()}")
        error.add_note("PRIVATE-note")
        self.faults["M15"] = error
        self.cleanup_result["SQL"] = False
        with (
            patch.object(self.m.driver.shared, "failure_report", return_value={"callers": frames}),
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(self.m.main([]), 1)
        public = out.getvalue()
        self.assertNotIn("PRIVATE", public)
        self.assertNotIn(self.root.as_posix(), public)
        result = decode(public.encode())
        self.assertEqual((result["status"], result["stage"]), ("fail", "M15"))
        self.assertEqual(result["failure_sites"], frames[-12:])
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=3))
        self.assertEqual(result["gate_counts"], dict(M13=1, M14=1, M15=0))
        self.assertNotIn("export", self.events)

    def test_untrusted_location_cannot_replace_gate_failure_or_cleanup(self):
        self.faults["M13"] = Rejected("PRIVATE-error")
        invalid = dict(source_file=self.root.as_posix(), source_line=1, exception="other")
        with patch.object(
            self.m.driver.shared, "failure_report", return_value={"callers": [invalid]}
        ):
            result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "M13"))
        self.assertEqual(result["failure_sites"], [])
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))

    def test_unknown_failure_stage_keeps_the_original_public_schema(self):
        def fail(root, producer, progress, **kwargs):
            progress["stage"] = "PRIVATE-stage"
            raise Rejected("PRIVATE-error")

        with patch.object(self.m, "run", fail):
            result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "preflight"))
        self.assertNotIn("failure_sites", result)

    def test_partial_cleanup_blocks_export_even_with_all_gates_pass(self):
        self.cleanup_result["M14"] = False
        result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "cleanup"))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=3))
        self.assert_location(result, self.m, "need(all(result.values()))")
        self.assertNotIn("export", self.events)

    def test_original_upstream_pins_not_refreshed_from_mutable_producer(self):
        def initialize(state):
            self.event("tls")
            atomic_write(self.producer / "evidence/M02.json", b"changed-after-seal")

        with patch.object(self.m.storage_pki, "initialize", initialize):
            result = self.execute()
        self.assertEqual(result["status"], "pass")
        self.assertEqual(
            {g: self.retention_args["report_pins"][g] for g in self.upstream}, self.upstream
        )

    def test_gate_failure_cleans_before_context_exit_then_outer_retry(self):
        self.faults["M14"] = Rejected("private-gate-failure")
        result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "M14"))
        self.assertLess(self.events.index("cleanup"), self.events.index("attach_exit"))
        self.assertGreater(self.events.count("cleanup"), 1)

    def test_stale_before_gate_does_not_renew_or_run_later_phase(self):
        self.faults["preflight_M14"] = Rejected("remaining=599")
        result = self.execute()
        self.assertEqual(result["status"], "fail")
        self.assertEqual(self.gates_done, ["M13"])
        self.assertEqual(self.events.count("proposal"), 1)

    def test_existing_proposal_refuses_before_new_authority(self):
        atomic_write(self.producer / transfer.delivery.PROPOSAL, b"original")
        result = self.execute()
        self.assertEqual(result["status"], "fail")
        self.assertNotIn("proposal", self.events)

    def test_wrong_new_sql_owner_or_port_prevents_all_imports(self):
        self.consumer_marker["container_id"] = self.marker["container_id"]
        result = self.execute()
        self.assertEqual(result["status"], "fail")
        self.assertNotIn("import_candidate", self.events)

    def test_private_output_environment_restored_and_no_memory_key_persisted(self):
        self.assertEqual(self.execute()["status"], "pass")
        raw = b"\n".join(p.read_bytes() for p in self.producer.rglob("*") if p.is_file())
        for value in (b"PRIVATE-PYTHON", b"PRIVATE-FD-OUT", b"PRIVATE-FD-ERR", b"PRIVATE-OUTPUT"):
            self.assertIn(value, raw)
        self.assertNotIn(self.key, raw)
        self.assertNotIn(b"PRIVATE-candidate", raw)

    def test_clean_source_failure_never_proposes_or_adopts_resources(self):
        self.faults["source"] = Rejected("dirty")
        result = self.execute()
        self.assertEqual(result["status"], "fail")
        self.assertNotIn("proposal", self.events)
        self.assertNotIn("begin", self.events)

    def test_cli_arguments_closed_and_stdout_contains_only_projection(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()) as err:
            code = self.m.main(["PRIVATE-invalid"])
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(code, 1)
        result = decode(out.getvalue().encode())
        self.assertEqual(result["stage"], "arguments")
        self.assertNotIn("PRIVATE", out.getvalue())

    def test_cleanup_cli_reloads_external_binding_after_view_deleted(self):
        self.assertEqual(self.execute()["status"], "pass")
        self.assertFalse(self.state.exists())
        before = self.events.count("proposal")
        with (
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            patch.object(sys, "argv", ["ci_serving_native", "cleanup"]),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            code = self.m.main()
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(code, 0)
        self.assertEqual(decode(out.getvalue().encode())["cleanup_counts"]["verified"], 4)
        self.assertEqual(before, self.events.count("proposal"))
        self.assertEqual(dict(os.environ), self.before_env)

    def test_cleanup_cli_without_lifecycle_reports_real_load_failure(self):
        with (
            patch.object(self.m.lifecycle.Lifecycle, "load", self.native_load),
            patch.object(self.m, "__file__", str(self.root / "scripts/ci_serving_native.py")),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(self.m.main(["cleanup"]), 1)
        result = decode(out.getvalue().encode())
        self.check_public(result)
        self.assertEqual((result["status"], result["stage"]), ("fail", "cleanup"))
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 0))
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=0))
        self.assert_location(result, self.m.lifecycle, "result._reload()")
        self.assertNotIn("begin", self.events)
        self.assertNotIn("proposal", self.events)

    def test_missing_cleanup_witness_and_changed_offline_owner_never_pass(self):
        result = self.execute(cleanup=True)
        self.assertEqual((result["status"], result["cleanup_counts"]["verified"]), ("fail", 0))
        self.assertNotIn("begin", self.events)
        self.assertEqual(self.execute()["status"], "pass")
        record = decode(bounded_read(self.producer / self.m.OFFLINE))
        record["run_owner"]["run_attempt"] += 1
        atomic_write(self.producer / self.m.OFFLINE, canonical(record))
        self.assertEqual(self.execute(cleanup=True)["status"], "fail")

    def test_cleanup_wrong_source_or_run_refused_by_durable_loader(self):
        self.assertEqual(self.execute()["status"], "pass")

        def foreign_load(producer, **kw):
            if kw != dict(source=SOURCE, run_owner=OWNER):
                raise Rejected("foreign durable owner")
            return self

        with patch.object(self.m.lifecycle.Lifecycle, "load", foreign_load):
            with patch.object(self.m.driver, "run_owner", return_value=OWNER | {"run_attempt": 99}):
                self.assertEqual(self.execute(cleanup=True)["status"], "fail")
            with patch.object(
                self.m.driver, "source", return_value=SOURCE | {"image_id": "sha256:" + "f" * 64}
            ):
                self.assertEqual(self.execute(cleanup=True)["status"], "fail")

    def execute_with_reserve(self, *, after_start, after_m13=600, after_m14=600):
        self.values.update(proposal_issued_at=900, captured_at=900, proposal_expires_at=2700)

        def fresh(root, state, owner):
            values, now = self.fresh(root, state, owner)
            if "start" in self.events:
                if "transition_M14" in self.events:
                    remaining = after_m14
                elif "transition_M13" in self.events:
                    remaining = after_m13
                else:
                    remaining = after_start
                now = values["proposal_expires_at"] - remaining
            with patch.object(self.m.serving_retention.time, "time", return_value=now):
                return values, self.m.serving_retention.window(values, None)

        with patch.object(self.m.bridge, "_fresh", fresh):
            result = self.execute()
        release_native.qualify.assert_called_once()
        proposal = transfer.delivery.PROPOSAL
        self.assertEqual(digest(bounded_read(self.producer / proposal)), self.freeze[proposal])
        self.assertEqual(result["cleanup_counts"], dict(required=4, verified=4))
        self.assertTrue(self.cleaned)
        self.assertFalse(self.state.exists())
        return result

    def assert_reserve_refusal(self, result, gate):
        self.assertEqual((result["status"], result["stage"]), ("fail", gate))
        self.assert_location(
            result, self.m.serving_retention, "delivery.require(expires - current >= minimum)"
        )
        self.m.exporter.retain.assert_not_called()
        self.m.exporter.replay.assert_not_called()

    def assert_m15_attempt(self, completed):
        self.assertEqual(self.gates_done, completed)
        self.assertEqual(self.m.acceptance.report.call_count, len(completed))
        for event in (
            "freeze",
            "import_candidate",
            "import_validation",
            "transition_M13",
            "transition_M14",
        ):
            self.assertEqual(self.events.count(event), 1, event)
        self.assertEqual(self.events[self.events.index("transition_M14") :].count("fresh"), 1)
        for gate in completed:
            report = dict(gate=gate, status="pass", exit_code=0, cases=[{"id": "ordinary"}])
            path = self.producer / self.m.DIRECTORY / f"{gate}.json"
            self.assertEqual(bounded_read(path), canonical(report) + b"\n")

    def test_actual_fractional_boundary_after_bootstrap_blocks_m13_without_renewal(self):
        with self.m.timing() as offsets:
            result = self.execute_with_reserve(after_start=599.99)
        self.assertEqual(offsets.remaining, dict(M13=599))
        self.assertIn("M13_check", offsets)
        self.assertIn("M13_fresh", offsets)
        self.assertNotIn("M13_report_start", offsets)
        self.assert_reserve_refusal(result, "M13")
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 0))
        self.assertFalse(self.gates_done)

    def test_599_seconds_before_m14_preserves_only_m13_without_renewal(self):
        with self.m.timing() as offsets:
            result = self.execute_with_reserve(after_start=600, after_m13=599)
        self.assertEqual(offsets.remaining, dict(M13=600, M14=599))
        self.assertEqual(
            list(offsets)[-9:],
            [
                "M13_check",
                "M13_fresh",
                "M13_report_start",
                "M13_report_end",
                "transition_M13",
                "M14_check",
                "M14_fresh",
                "failure",
                "total",
            ],
        )
        self.assert_reserve_refusal(result, "M14")
        self.assertEqual(result["gate_counts"], dict(M13=1, M14=0, M15=0))
        self.assertEqual(self.gates_done, ["M13"])
        self.assertNotIn("preflight_M14", self.events)
        self.assertNotIn("transition_M14", self.events)
        self.assertNotIn("preflight_M15", self.events)
        report = decode(bounded_read(self.producer / self.m.DIRECTORY / "M13.json"))
        self.assertEqual(
            report, dict(gate="M13", status="pass", exit_code=0, cases=[{"id": "ordinary"}])
        )

    def test_599_seconds_before_m15_preserves_m13_and_m14_without_renewal(self):
        with self.m.timing() as offsets:
            result = self.execute_with_reserve(after_start=601, after_m13=600, after_m14=599)
        self.assertEqual(offsets.remaining, dict(M13=601, M14=600, M15=599))
        self.assert_reserve_refusal(result, "M15")
        self.assertEqual(result["gate_counts"], dict(M13=1, M14=1, M15=0))
        self.assert_m15_attempt(["M13", "M14"])
        self.assertNotIn("preflight_M15", self.events)
        self.assertFalse((self.producer / self.m.DIRECTORY / "M15.json").exists())
        self.assertEqual(list(offsets)[-9:], [*M14_TO_M15, "failure", "total"])

    def test_exactly_600_seconds_before_m14_allows_remaining_gates(self):
        with self.m.timing() as offsets:
            result = self.execute_with_reserve(after_start=601, after_m13=600)
        self.assertEqual(
            list(offsets)[-10:],
            [*M14_TO_M15, "M15_report_start", "M15_report_end", "total"],
        )
        self.assertNotIn("failure", offsets)
        self.assertEqual((result["status"], result["stage"]), ("pass", "complete"))
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 1))
        self.assertEqual(self.gates_done, list(GATES))
        start = self.events.index("transition_M13")
        self.assertIn("fresh", self.events[start : self.events.index("preflight_M14")])

    def test_exactly_600_seconds_before_m15_allows_one_report_without_renewal(self):
        with self.m.timing() as offsets:
            result = self.execute_with_reserve(after_start=602, after_m13=601, after_m14=600)
        self.assertEqual(offsets.remaining, dict(M13=602, M14=601, M15=600))
        self.assertEqual((result["status"], result["stage"]), ("pass", "complete"))
        self.assertEqual(result["gate_counts"], dict.fromkeys(GATES, 1))
        self.assert_m15_attempt(list(GATES))
        self.assertEqual(list(offsets)[-3:], ["M15_report_start", "M15_report_end", "total"])
        self.assertNotIn("failure", offsets)
        start = self.events.index("transition_M14")
        self.assertIn("fresh", self.events[start : self.events.index("preflight_M15")])
        self.m.exporter.retain.assert_called_once()
        self.m.exporter.replay.assert_called_once()

    def test_primary_exception_survives_cleanup_and_offline_failures(self):
        primary = KeyboardInterrupt("PRIVATE-primary")
        self.faults.update(M14=primary, cleanup=OSError("PRIVATE-cleanup"))
        original_offline = self.offline_pin

        def offline(state):
            if "M14" in self.events:
                raise Rejected("PRIVATE-offline")
            return original_offline(state)

        progress = dict(stage="preflight", gate_counts={}, cleanup={})
        with (
            self.m.driver.private_output(self.producer, "test-error"),
            self.m.environment(self.producer),
        ):
            with patch.object(self.m.shared_serving_receipt, "offline_pin", offline):
                with self.assertRaises(KeyboardInterrupt) as raised:
                    self.m.run(self.root, self.producer, progress)
        self.assertIs(raised.exception, primary)
        self.assertIn("producer_offline_unverified", primary.__notes__)
        self.assertIn("serving_cleanup_unverified", primary.__notes__)
        self.assertEqual(progress["stage"], "M14")

    def test_public_status_stays_fail_when_private_output_exit_fails(self):
        original = self.m.driver.private_output

        @contextmanager
        def failing(producer, action):
            with original(producer, action):
                yield
                raise OSError("PRIVATE-flush")

        with patch.object(self.m.driver, "private_output", failing):
            result = self.execute()
        self.assertEqual((result["status"], result["stage"]), ("fail", "output"))
        self.assertTrue(self.cleaned)

    def test_module_entry_point_emits_closed_cleanup_result(self):
        self.assertEqual(self.execute()["status"], "pass")
        path = Path(self.m.__file__)
        out = io.StringIO()
        with redirect_stdout(out), patch.object(sys, "argv", [str(path), "cleanup"]):
            with self.assertRaises(SystemExit) as raised:
                exec(
                    compile(path.read_text(encoding="utf-8"), str(path), "exec"),
                    {
                        "__name__": "__main__",
                        "__file__": str(self.root / "scripts/ci_serving_native.py"),
                    },
                )
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(decode(out.getvalue().encode())["status"], "pass")

    def test_projection_never_serializes_unknown_fields_or_invalid_counts(self):
        result = self.m.projection(
            dict(
                stage="PRIVATE-stage",
                gate_counts={"M13": True, "M14": -1, "M15": "PRIVATE-count"},
                cleanup={"M13": "PRIVATE-owner"},
                extra="PRIVATE-payload",
            ),
            False,
        )
        self.assertEqual(
            result,
            dict(
                status="fail",
                stage="preflight",
                gate_counts=dict.fromkeys(GATES, 0),
                cleanup_counts=dict(required=4, verified=0),
            ),
        )


if __name__ == "__main__":
    unittest.main()
