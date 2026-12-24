"""One signed candidate, exact producer encodings, offline replay. No native calls."""

import copy
import os
import shutil
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import authority_qualification, isolation_gates
from mlsecops import final_evidence as final
from mlsecops.authority_probe import MUTATIONS
from mlsecops.boundary_probe_qualification import access_fixture
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, now, write_json
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_combined_retention_qualification as joint
from scripts import m18_isolation_retention as lab


def build(root, state, values, proposal):
    """Produce original named files under a separate consumer, using the native joins."""

    def save(name, value, *, line=True):
        path = state / "evidence" / (name + ".json")
        write_json(path, value)
        return digest(bounded_read(path) if line else canonical(value))

    def case(name):
        return dict(id=name, status="pass", expected=True, actual=True)

    def select(*keys):
        return {key: values[key] for key in keys}

    src = select("source_revision", "source_fingerprint", "image_id")
    binding = select("source_fingerprint", "image_id")
    subject = select(
        "dataset_reference", "candidate_reference", "evaluation_reference", "model_digest"
    )
    pins = {}
    stamp = now()

    def report(gate, name, packet, extra=None, metrics=None):
        packet.update(schema_version=1, status="pass", checks=len(packet["cases"]))
        refs = {**packet.get("artifact_hashes", {}), final.PRIMARY[gate]: save(name, packet)}
        report = dict(
            schema_version=1,
            gate=gate,
            profile="local-cpu",
            status="pass",
            source_dirty=False,
            source_revision=values["source_revision"],
            started_at=stamp,
            finished_at=stamp,
            input_digests=select("source_fingerprint", *final.BINDINGS[gate].split())
            | (extra or {}),
            policy_digest=values["policy"],
            cases=packet["cases"],
            artifact_hashes=refs,
            exit_code=0,
            redaction_version=1,
            residual_risks=["Controlled offline fixture"],
            metrics=dict(checks=packet["checks"], **(metrics or {})),
        )
        pins[gate] = save(gate, report)

    schedule = decode(bounded_read(root / "policies/m18-foundation-intake.json"))
    inventory = dict(**select("source_revision", "source_fingerprint"), source_dirty=False)
    foundation = dict(
        **src,
        cases=[case(n) for n in schedule["M01"]],
        inventory=inventory,
        materials={"synthetic": True},
        images={"worker": dict(image_id=src["image_id"])},
    )
    report(
        "M01",
        "foundation-qualification",
        foundation,
        {k: digest(canonical(foundation[k])) for k in ("inventory", "materials")},
    )
    components = {
        k: dict(status="pass", **binding, cases=[case(n) for n in sorted(names)])
        for k, names in isolation_gates.required_access_cases().items()
    }
    components["storage"].update(
        worker_image=src["image_id"], volume_uid="v", count=len(components["storage"]["cases"])
    )
    components["isolation"]["cluster"] = {"namespace_uid": "n"}
    components["access"].update(select("dataset_reference"), **access_fixture())
    components["controller"].update(**subject, policy_digest=values["policy_digest"])
    outputs = dict(
        status="pass",
        **binding,
        **subject,
        policy_digest=values["policy_digest"],
        cases=[
            dict(id=name + ":exact-rejection", status="pass", expected=reason, actual=reason)
            for name, reason in MUTATIONS.items()
        ],
        negative_batches=len(MUTATIONS),
    )
    protocol = dict(status="pass", **binding, cases=[case("protocol")])
    source = dict(
        isolation=components["isolation"],
        protocol=protocol,
        controller=components["controller"],
        outputs=outputs,
        access=components["access"],
    )
    for k, value in source.items():
        save("M20-" + k, value)
    cases, refs = authority_qualification.combine(
        source, binding | subject | select("policy_digest")
    )
    contracts = dict(status="pass", cases=[case("one")], checks=1)
    refs["contracts"] = save("M20-contracts", contracts)
    cases += [case("contracts:one"), *(case("gate:" + n) for n in lab.INTEGRATION)]
    counts = {k: len(v["cases"]) for k, v in source.items()} | dict(contracts=1, integration=21)
    authority = dict(
        **binding,
        **subject,
        policy_digest=values["policy_digest"],
        cases=cases,
        scope="M20-synthetic-local-worker-evaluator-authority",
        release_ready=False,
        artifact_hashes=refs,
        negative_native_batches=len(MUTATIONS),
        component_checks=counts,
    )
    report(
        "M20",
        "authority-qualification",
        authority,
        select("evaluation_reference"),
        dict(negative_native_batches=len(MUTATIONS), **counts),
    )
    access = dict(
        scope="M04-current-owned-lab-identity-and-access",
        **binding,
        **subject,
        cluster_namespace_uid="n",
        storage_volume_uid="v",
        cases=isolation_gates.reconcile_access(components, binding),
        artifact_hashes=dict(
            **{k: refs[k] for k in ("isolation", "access", "controller")},
            authority=digest(canonical(authority) + b"\n"),
            storage=save("kubernetes-storage-qualification", components["storage"]),
        ),
    )
    report("M04", "access-qualification", access)
    serve = dict(
        status="pass",
        release_ready=False,
        source=src,
        source_dirty=False,
        scope="actual-candidate-serving-qualification-not-release-approval",
        **select(
            "model_sha256",
            "subject_sha256",
            "proposal_reference",
            "candidate_reference",
            "evaluation_reference",
        ),
    )
    observation = dict(response_sha256=digest(b"response"), started_at=1.0, finished_at=2.0)
    faults = {}
    for mode in ("deadline", "oom"):
        probe = dict(
            condition="Failed",
            pod_uid=mode,
            observations=1,
            elapsed_seconds=3,
            reason="DeadlineExceeded" if mode == "deadline" else None,
            termination="OOMKilled" if mode == "oom" else None,
        )
        faults[mode] = dict(
            probe=probe,
            during=[dict(**observation, pod_uid=mode, running_after_response=True)],
            after=observation,
        )
    serving = dict(
        status="pass",
        model_sha256=values["model"],
        bundle_sha256=values["release_subject"],
        before=observation,
        response_sha256=observation["response_sha256"],
        faults=faults,
        serving_worker_unchanged=True,
    )
    training = dict(
        **binding,
        **select(
            "model_sha256",
            "candidate_reference",
            "evaluation_reference",
            "proposal_reference",
            "subject_sha256",
        ),
        proposal_packet=proposal,
        serving_under_fault=serving,
        cases=[
            *(case(n) for n in lab.TRAINING),
            *(dict(c, id="runtime:" + c["id"]) for c in components["isolation"]["cases"]),
        ],
        artifact_hashes=dict(
            serving_qualification=save("training-serving", serve, line=False),
            access=digest(canonical(access)),
            isolation=digest(canonical(components["isolation"])),
        ),
    )
    report("M05", "training-isolation", training, dict(proposal_packet=proposal))
    return pins


class IsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        joint.CombinedTests.setUpClass()
        cls.addClassCleanup(joint.CombinedTests.doClassCleanups)
        fx = joint.CombinedTests
        cls.root, cls.runtime = fx.root, fx.runtime
        cls.original = fx.args["serving_owner"]["freeze"]["evidence/release-native.json"]
        cls.values = fx.frozen_values
        cls.fx = fx

    def setUp(self):
        self.joint = self.fx()
        self.joint.setUp()
        self.addCleanup(self.joint.doCleanups)
        base = Path(self.enterContext(TemporaryDirectory(dir=self.runtime)))
        self.state, self.store = base / "source", base / "archive"
        self.pins = build(self.root, self.state, self.values, self.original)
        self.args = dict(values=self.values, proposal=self.original, pins=self.pins)

    def capture(self):
        return lab.capture(self.root, self.state, self.store, **self.args)

    def replay(self, **changes):
        return lab.replay(self.root, self.store, **(self.args | changes))

    def rewrite(self, name, mutate):
        path = self.state / "evidence" / (name + ".json")
        value = decode(bounded_read(path))
        mutate(value)
        write_json(path, value)
        pin = digest(bounded_read(path))
        if name in self.pins:
            self.pins[name] = pin
        return pin

    def test_driver_reopens_signed_proposal_with_only_objects_after_cleanup(self):
        owner = self.fx.args["serving_owner"]
        named = {**owner["freeze"], transfer.RECEIPT: owner["freeze_pin"]}

        def read(name, limit):
            pin = name[len(transfer.CAS) :] if name.startswith(transfer.CAS) else named[name]
            return final.blob(self.fx.six, pin, limit)

        files, _, _ = transfer.checked_files(
            read, **{k: owner[k] for k in ("freeze_pin", "freeze", "expected")}
        )
        for name, raw in files.items():
            path = self.runtime / name
            self.assertFalse(path.exists())
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            self.addCleanup(path.unlink)
        for path in (self.state / "evidence").iterdir():
            dest = self.runtime / "evidence" / path.name
            self.assertFalse(dest.exists())
            path.rename(dest)
        env = dict(
            M18_FREEZE_SHA256=owner["freeze_pin"],
            **{g + "_REPORT_SHA256": p for g, p in self.pins.items()},
        )
        with (
            patch.object(lab, "__file__", str(self.root / "scripts" / "driver.py")),
            patch.dict(os.environ, env),
            redirect_stdout(StringIO()) as out,
        ):
            with patch("sys.argv", ["driver", "capture"]):
                lab.main()
            self.addCleanup(shutil.rmtree, self.runtime / lab.STORE)
            for file in ("M01", "M04", "M05", "M20", "training-serving", "authority-qualification"):
                (self.runtime / "evidence" / (file + ".json")).unlink()
            with patch("sys.argv", ["driver", "replay"]):
                lab.main()
                with (
                    patch.dict(os.environ, M18_FREEZE_SHA256=digest(b"bad")),
                    self.assertRaises(SystemExit),
                ):
                    lab.main()
            with patch("sys.argv", ["driver", "publish"]), self.assertRaises(SystemExit):
                lab.main()
        self.assertEqual(
            out.getvalue().splitlines(),
            ["M18 isolation originals verified (4 reports, release_ready=false)"] * 2,
        )

    def test_denies_substitution_partial_and_overlap_before_writes(self):
        for bad in (
            dict(self.pins, M20="0" * 64),
            dict(self.pins, M18="0" * 64),
            {"M04": self.pins["M04"]},
        ):
            with self.assertRaises(Rejected):
                lab.capture(self.root, self.state, self.store, **(self.args | dict(pins=bad)))
        for bad in (self.state, self.state / "nested", self.state.parent, self.root / "outside"):
            with self.assertRaises(Rejected):
                lab.capture(self.root, self.state, bad, **self.args)
        for key in ("worker_image", "candidate_reference", "evaluation_reference", "model_digest"):
            with self.assertRaises(Rejected):
                lab.capture(
                    self.root,
                    self.state,
                    self.store,
                    **(self.args | dict(values=self.values | {key: digest(b"bad")})),
                )
        self.assertFalse(self.store.exists())

    def test_no_self_consistent_substitute_for_original_access(self):
        other = self.rewrite("access-qualification", lambda v: v.update(attempt_id="new"))
        self.rewrite("M04", lambda v: v["artifact_hashes"].update(isolation_qualification=other))
        with self.assertRaises(Rejected):
            self.capture()
        self.assertFalse(self.store.exists())

    def test_original_proposal_and_fault_observations_are_mandatory(self):
        for mutate in (
            lambda v: v.update(proposal_packet=digest(b"alternate")),
            lambda v: v["serving_under_fault"]["faults"]["oom"]["probe"].update(
                termination="Error"
            ),
            lambda v: v["serving_under_fault"]["faults"]["deadline"]["during"][0].update(
                running_after_response=False
            ),
            lambda v: v["serving_under_fault"]["faults"]["deadline"]["after"].update(
                response_sha256=digest(b"bad")
            ),
            lambda v: v["serving_under_fault"]["faults"]["deadline"]["probe"].update(
                elapsed_seconds=46
            ),
            lambda v: v["serving_under_fault"]["faults"]["oom"]["during"][0].update(
                pod_uid="other"
            ),
        ):
            self.pins.update(build(self.root, self.state, self.values, self.original))
            new = self.rewrite("training-isolation", mutate)
            self.rewrite("M05", lambda v: v["artifact_hashes"].update(isolation_qualification=new))
            with self.assertRaises(Rejected):
                self.capture()
            self.assertFalse(self.store.exists())

    def test_rehashed_missing_or_wrong_native_outcome_is_rejected(self):
        auth = decode(bounded_read(self.state / "evidence/authority-qualification.json"))
        report = decode(bounded_read(self.state / "evidence/M20.json"))

        def get(pin):
            name = next(k for k, v in report["artifact_hashes"].items() if v == pin)
            return bounded_read(self.state / "evidence" / lab.FILES["M20"][name])

        report["cases"].pop()
        auth["cases"].pop()
        auth["component_checks"]["integration"] -= 1
        report["metrics"]["integration"] -= 1
        with self.assertRaises(Rejected):
            lab._authority(report, auth, self.values, get)
        p = decode(bounded_read(self.state / "evidence/training-isolation.json"))
        p["cases"].pop()
        p["checks"] -= 1
        self.rewrite("training-isolation", lambda v: v.update(p))

        def change(report):
            report["cases"] = p["cases"]
            report["metrics"]["checks"] = p["checks"]
            report["artifact_hashes"]["isolation_qualification"] = digest(canonical(p) + b"\n")

        self.rewrite("M05", change)
        with self.assertRaises(Rejected):
            self.capture()

    def test_changed_authority_or_skipped_reports_refused(self):
        for gate in lab.GATES:
            self.pins.update(build(self.root, self.state, self.values, self.original))
            self.rewrite(gate, lambda v: v["metrics"].update(skipped=1))
            with self.assertRaises(Rejected):
                self.capture()
        self.pins.update(build(self.root, self.state, self.values, self.original))
        self.rewrite("M20-outputs", lambda v: v.update(status="fail"))
        with self.assertRaises(Rejected):
            self.capture()
        self.assertFalse(self.store.exists())

    def test_after_deletion_no_fallback_and_no_corruption_repair(self):
        self.assertEqual(self.capture(), self.pins)
        self.assertEqual(self.capture(), self.pins)
        path = self.store / "evidence/M18-objects" / self.pins["M20"]
        path.write_bytes(b"corrupt")
        with self.assertRaises(Rejected):
            self.capture()
        self.assertEqual(path.read_bytes(), b"corrupt")
        shutil.rmtree(self.state)
        with self.assertRaises(Rejected):
            self.replay()
        path.unlink()
        with self.assertRaises(Rejected):
            self.replay()

    def test_fourteen_original_reports_signed_closure_no_named_sources(self):
        adv = self.joint._retained_pair()
        plan = decode(bounded_read(self.fx.plan_path))
        for gate in self.pins:
            r = decode(bounded_read(self.state / "evidence" / (gate + ".json")))
            plan["cases"][gate] = digest(canonical(sorted(c["id"] for c in r["cases"])))
            plan["artifacts"][gate] = digest(canonical(sorted(r["artifact_hashes"])))
        write_json(self.fx.plan_path, plan)
        args = adv | dict(
            isolation_archive=self.store,
            isolation_pins=self.pins,
            plan_pin=digest(bounded_read(self.fx.plan_path)),
        )
        self.capture()
        shutil.rmtree(self.state)
        self.assertEqual(self.replay(), self.pins)
        with redirect_stdout(StringIO()) as out:
            result = self.joint.assemble(**args)
        self.assertEqual(out.getvalue(), "")
        self.assertFalse(result["release_ready"])
        draft = decode(final.blob(self.fx.output, result["index_sha256"]))
        self.assertEqual(len(draft["reports"]), 14)
        self.assertEqual(draft["status"], "inconclusive")
        for gate, pin in self.pins.items():
            self.assertEqual(draft["reports"][gate], pin)
        with self.joint.replay_results():
            for field in ("cases", "artifacts"):
                wrong = copy.deepcopy(plan)
                wrong[field]["M20"] = digest(b"wrong")
                write_json(self.fx.plan_path, wrong)
                with self.assertRaises(Rejected):
                    self.joint.assemble(
                        **(args | dict(plan_pin=digest(bounded_read(self.fx.plan_path))))
                    )
            write_json(self.fx.plan_path, plan)
            (self.store / "evidence/M18-objects" / self.pins["M05"]).unlink()
            with self.assertRaises(Rejected):
                self.joint.assemble(**args)

    def test_combined_requires_complete_separate_archive(self):
        with self.joint.replay_results() as (left, right):
            for d, p in (
                (None, self.pins),
                (self.store, None),
                (self.fx.six, self.pins),
                (self.store, {}),
            ):
                with self.assertRaises(Rejected):
                    self.joint.assemble(isolation_archive=d, isolation_pins=p)
            left.assert_not_called()
            right.assert_not_called()
