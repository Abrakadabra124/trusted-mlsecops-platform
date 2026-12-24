"""Controlled M19 producer boundaries. No cluster, database, model execution or services."""

import copy
import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import ci_transfer
from mlsecops.contracts import Rejected, bounded_read, canonical, digest, read_json, write_json
from scripts import ci_inventory_measure as job


class InventoryMeasure(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.output = self.root / "must-not-be-written"
        self.environment = dict(
            GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
            GITHUB_RUN_ID="52",
            GITHUB_RUN_ATTEMPT="3",
            GITHUB_JOB="producer",
            GITHUB_SHA="a" * 40,
            GITHUB_WORKSPACE=str(self.root),
            GITHUB_OUTPUT=str(self.output),
            TEST_CALLER_SETTING="preserve",
        )
        self.enterContext(patch.object(os, "environ", self.environment.copy()))
        self.addCleanup(self.check_restored)
        self.source = dict(
            source_revision=self.environment["GITHUB_SHA"],
            source_fingerprint="b" * 64,
            image_id="sha256:" + "c" * 64,
        )
        self.expected = self.source | {
            k: digest(k.encode())
            for k in (
                "candidate_reference",
                "evaluation_reference",
                "proposal_reference",
                "subject_sha256",
                "model_sha256",
            )
        }
        self.keys = dict(trust="test", approver="fixture")
        self.proposal = dict(
            source=self.source,
            model_sha256=self.expected["model_sha256"],
            proposal_reference=self.expected["proposal_reference"],
            release_ready=False,
        )
        self.freeze = {
            job.PROPOSAL: self.put(job.PROPOSAL, self.proposal),
            "storage-demo.json": self.put("storage-demo.json", dict(candidate="fixture")),
            "storage-trust.json": self.put("storage-trust.json", dict(curator="fixture")),
            "trusted-keys.json": self.put("trusted-keys.json", self.keys),
        }
        self.owner = dict(
            run_owner=job.producer.run_owner(),
            expected=self.expected,
            freeze=self.freeze,
            freeze_pin=digest(b"frozen"),
        )
        self.workspace = "d" * 32
        self.marker = dict(workspace_id=self.workspace, container_id="e" * 64)
        self.workspace_pin = self.put(
            "workspace.json",
            dict(schema_version=1, product="trusted-mlsecops", workspace_id=self.workspace),
        )
        self.sql_pin = self.put("storage.json", self.marker)
        self.start = dict(
            owner=dict(
                workspace=self.workspace,
                container=self.marker["container_id"],
                revision=self.source["source_revision"],
                fingerprint=self.source["source_fingerprint"],
                run="52",
                attempt="3",
                keys=self.freeze["trusted-keys.json"],
            )
        )
        self.bind_start()
        self.binding = dict(
            source={k: self.source[k] for k in ("source_revision", "source_fingerprint")},
            runner=dict(GITHUB_RUN_ID="52", GITHUB_RUN_ATTEMPT="3"),
            methods=digest(canonical({})),
            proposal_pin=self.freeze[job.PROPOSAL],
        )
        self.mock(job.producer, "hosted")
        self.mock(job.gate.canary_rollout_native, "hosted")
        self.mock(job.gate.canary_rollout_native, "capture_inputs", return_value=self.binding)
        self.mock(job.gate.storage_bootstrap, "validate", return_value=self.marker)
        self.fresh = self.mock(job.bridge, "_fresh", return_value=(self.expected, 1000))
        self.prepare = self.mock(job.materials, "existing", side_effect=self.existing)
        self.observe = self.mock(job.native, "capture", side_effect=self.capture)
        issue = self.mock(job.producer, "freeze_original", side_effect=AssertionError)
        self.addCleanup(issue.assert_not_called)

    def mock(self, module, name, **kwargs):
        return self.enterContext(patch.object(module, name, **kwargs))

    def put(self, path, value):
        write_json(self.state / path, value)
        return digest(bounded_read(self.state / path))

    def bind_start(self):
        pin = self.put(job.controller_intake.START, self.start)
        self.put(job.intake.INPUTS, dict(workspace=self.workspace, start=pin))

    def check_restored(self):
        self.assertEqual(dict(os.environ), self.environment)
        self.assertFalse(self.output.exists())

    def existing(self, root, state):
        self.assertEqual((root, state), (self.root, self.state))
        self.assertNotIn("GITHUB_OUTPUT", os.environ)
        self.assertNotIn("M19_FLEET_INPUTS_SHA256", os.environ)
        self.assertEqual(os.environ["M19_KEYS_SHA256"], digest(canonical(self.keys)))
        self.assertNotEqual(os.environ["M19_KEYS_SHA256"], self.freeze["trusted-keys.json"])
        _, _, files = job.gate.inputs(root, state)
        return dict(
            delivery=files["delivery"],
            reports=dict(current=self.proposal, previous={}, independent={}),
            qualification_root="fixture",
        )

    def capture(self, root, state, *, full):
        self.assertIs(full, True)
        self.assertNotIn("GITHUB_OUTPUT", os.environ)
        self.assertEqual(
            os.environ["M19_FLEET_INPUTS_SHA256"], digest(bounded_read(state / job.materials.FILE))
        )
        binding, marker, files = job.gate.inputs(root, state)
        self.assertEqual(read_json(state / job.materials.FILE)["delivery"], files["delivery"])
        campaign = "3" * 32
        return dict(
            schema_version=2,
            storage_sha256=digest(canonical(marker)),
            fleet=dict(
                campaign=campaign,
                owner=binding,
                deployments={name: {} for name in ("primary", "previous", "canary", "independent")},
            ),
            traffic=dict(
                campaign=campaign,
                candidate=self.expected.copy(),
                proposal_sha256=binding["proposal_pin"],
                source=binding["source"],
                runner=binding["runner"],
                methods=binding["methods"],
            ),
        )

    def measure(self):
        return job.measure(self.root, owner=self.owner)

    def test_inherited_pins_and_duplicate_files_prevent_preparation(self):
        for suffix in ("PRIMARY_SHA256", "WORKSPACE_ID", "FLEET_INPUTS_SHA256", "TRUST_SHA256"):
            key = "M19_" + suffix
            with self.subTest(key=key), patch.dict(os.environ, {key: ""}):
                with self.assertRaises(Rejected):
                    self.measure()
                self.assertEqual(os.environ[key], "")
        for name in (job.gate.PACKET, job.materials.FILE, "evidence/M19.json", job.CLAIM):
            with self.subTest(name=name):
                path = self.state / name
                path.write_bytes(b"already present")
                with self.assertRaises(Rejected):
                    self.measure()
                self.assertEqual(path.read_bytes(), b"already present")
                path.unlink()
        self.prepare.assert_not_called()

    def test_foreign_attempt_stale_revision_and_different_frozen_bytes(self):
        for change in (
            dict(run_owner=self.owner["run_owner"] | dict(run_attempt=4)),
            dict(expected=self.expected | dict(source_revision="0" * 40)),
            *(dict(freeze=self.freeze | {name: "0" * 64}) for name in self.freeze),
        ):
            with self.subTest(change=tuple(change)), self.assertRaises(Rejected):
                job.measure(self.root, owner=self.owner | change)
        self.prepare.assert_not_called()

    def test_workspace_and_sql_must_belong_to_the_original_controller(self):
        for field in (
            "workspace",
            "container",
            "revision",
            "fingerprint",
            "run",
            "attempt",
            "keys",
        ):
            with self.subTest(field=field), patch.dict(self.start["owner"], {field: "foreign"}):
                self.bind_start()
                with self.assertRaises(Rejected):
                    self.measure()
        self.bind_start()
        self.put("storage.json", self.marker | dict(workspace_id="f" * 32))
        with self.assertRaises(Rejected):
            self.measure()
        self.prepare.assert_not_called()

    def test_expired_at_entry_or_after_capture_never_writes_primary(self):
        self.fresh.side_effect = Rejected("expired")
        with self.assertRaisesRegex(Rejected, "expired"):
            self.measure()
        self.prepare.assert_not_called()
        self.fresh.side_effect = [(self.expected, 1000), Rejected("expired")]
        with self.assertRaisesRegex(Rejected, "expired"):
            self.measure()
        self.observe.assert_called_once()
        self.assertFalse((self.state / job.gate.PACKET).exists())

    def test_substituted_current_report_rejected_before_deployments(self):
        def changed(root, state):
            inputs = self.existing(root, state)
            inputs["reports"]["current"] = dict(model_sha256="0" * 64)
            return inputs

        self.prepare.side_effect = changed
        with self.assertRaises(Rejected):
            self.measure()
        self.observe.assert_not_called()
        self.assertFalse((self.state / job.materials.FILE).exists())

    def test_changed_original_before_deployment_prevents_capture(self):
        def altered(root, state):
            prepared = self.existing(root, state)
            path = state / "storage.json"
            path.write_bytes(path.read_bytes() + b"\n")
            return prepared

        self.prepare.side_effect = altered
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            self.measure()
        self.observe.assert_not_called()
        self.assertFalse((self.state / job.materials.FILE).exists())

    def test_interruption_is_quiet_restores_environment_and_blocks_retry(self):
        def interrupted(*args, **kwargs):
            print("private", flush=True)
            os.environ["M19_OTHER"] = "unexpected"
            raise KeyboardInterrupt

        self.observe.side_effect = interrupted
        with redirect_stdout(io.StringIO()) as out, self.assertRaises(KeyboardInterrupt):
            self.measure()
        self.assertEqual(out.getvalue(), "")
        self.check_restored()
        with self.assertRaises(Rejected):
            self.measure()
        self.prepare.assert_called_once()
        self.assertFalse((self.state / job.gate.PACKET).exists())

    def test_incomplete_or_foreign_deployment_records_are_not_published(self):
        for field in ("schema_version", "storage_sha256", "fleet", "owner", "roles", "candidate"):
            with self.subTest(field=field):

                def changed(*args, **kwargs):
                    record = copy.deepcopy(self.capture(*args, **kwargs))
                    if field == "schema_version":
                        record[field] = 1
                    elif field == "storage_sha256":
                        record[field] = "0" * 64
                    elif field == "fleet":
                        del record[field]
                    elif field == "owner":
                        record["fleet"]["owner"]["proposal_pin"] = "0" * 64
                    elif field == "roles":
                        del record["fleet"]["deployments"]["canary"]
                    else:
                        record["traffic"]["candidate"]["model_sha256"] = "0" * 64
                    return record

                self.observe.side_effect = changed
                with self.assertRaises(Rejected):
                    self.measure()
                self.assertFalse((self.state / job.gate.PACKET).exists())
                self.reset_synthetic_attempt()

    def reset_synthetic_attempt(self):
        (self.state / job.materials.FILE).unlink()
        (self.state / job.CLAIM).rmdir()

    def test_raw_markers_and_fleet_inputs_are_rechecked_after_capture(self):
        for name in ("workspace.json", "storage.json", job.materials.FILE, *self.freeze):
            with self.subTest(name=name):

                def changed(*args, **kwargs):
                    record = self.capture(*args, **kwargs)
                    path = self.state / name
                    path.write_bytes(path.read_bytes() + b" ")
                    return record

                self.observe.side_effect = changed
                with self.assertRaises(Rejected):
                    self.measure()
                self.assertFalse((self.state / job.gate.PACKET).exists())
                path = self.state / name
                path.write_bytes(path.read_bytes()[:-1])
                self.reset_synthetic_attempt()

    def test_four_actual_file_pins_only_and_no_output(self):
        before = copy.deepcopy(self.owner)
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            pins = self.measure()
        self.assertEqual(out.getvalue() + err.getvalue(), "")
        self.assertEqual(
            pins,
            dict(
                workspace=self.workspace_pin,
                sql=self.sql_pin,
                fleet_inputs=digest(bounded_read(self.state / job.materials.FILE)),
                primary=digest(bounded_read(self.state / job.gate.PACKET)),
            ),
        )
        self.assertNotEqual(pins["sql"], digest(canonical(self.marker)))
        self.assertEqual(self.owner, before)
        self.assertEqual(self.fresh.call_count, 2)
        self.assertFalse((self.state / "evidence/M19.json").exists())
        self.assertFalse(list(self.state.rglob("*.log")))
        with self.assertRaises(Rejected):
            self.measure()
        self.prepare.assert_called_once()
        self.observe.assert_called_once()
