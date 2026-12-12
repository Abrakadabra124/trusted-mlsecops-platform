"""Exercise the two producer checkpoints with a real tar and no daemon."""

import io
import os
import tarfile
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, digest
from scripts import local_path_candidate_delivery as delivery


class RecipeTests(unittest.TestCase):
    def test_only_december_branch_can_trigger_and_retain(self):
        branch = "qualify/r1-localpath-dec12"
        workflow = Path(delivery.WORKFLOW).read_text(encoding="utf-8")
        self.assertEqual(delivery.REF, "refs/heads/" + branch)
        self.assertIn(f"branches: [{branch}]", workflow)
        self.assertIn(f'"$GITHUB_REF" == {delivery.REF} && "$GITHUB_EVENT_NAME" == push', workflow)
        self.assertNotIn("qualify/r1-localpath-pvc", workflow)

    def test_clean_checkout_revision_and_committed_recipe_bytes(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        recipe = root / delivery.RECIPE
        recipe.parent.mkdir(parents=True)
        recipe.write_bytes(b"FROM scratch\n")
        self.enterContext(chdir(root))
        self.enterContext(patch.dict(os.environ, GITHUB_WORKSPACE=str(root)))
        sha = "e" * 40
        for head, status, blob in (
            (sha, "", b"FROM scratch\n"),
            ("d" * 40, "", b"FROM scratch\n"),
            (sha, "?? stray", b"FROM scratch\n"),
            (sha, "", b"FROM scratch\r\n"),
        ):
            with (
                self.subTest(head=head, status=status, blob=blob),
                patch.object(delivery, "command", side_effect=[str(root), head, status]),
                patch.object(delivery.subprocess, "check_output", return_value=blob) as cat,
            ):
                if head == sha and not status and blob == recipe.read_bytes():
                    self.assertEqual(delivery.checked_recipe(sha), digest(blob))
                    cat.assert_called_once_with(
                        ["git", "cat-file", "blob", sha + ":" + delivery.RECIPE], timeout=15
                    )
                else:
                    with self.assertRaises(Rejected):
                        delivery.checked_recipe(sha)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.run = self.root / "scan"
        self.run.mkdir()
        self.archive = self.run / "candidate.tar"
        config = canonical(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {},
                "rootfs": {"diff_ids": ["sha256:" + "a" * 64]},
            }
        )
        self.config = "sha256:" + digest(config)
        with tarfile.open(self.archive, "w") as tar:
            for name, data in (
                ("manifest.json", canonical([{"Config": "config.json"}])),
                ("config.json", config),
            ):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
        self.env = {
            "RUNNER_TEMP": str(self.root),
            "GITHUB_OUTPUT": str(self.root / "output"),
            "GITHUB_REPOSITORY": delivery.REPOSITORY,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REF": delivery.REF,
            "GITHUB_REPOSITORY_ID": str(delivery.REPO_ID),
            "GITHUB_WORKFLOW_REF": delivery.REPOSITORY
            + "/"
            + delivery.WORKFLOW
            + "@"
            + delivery.REF,
            "GITHUB_JOB": "qualify",
            "GITHUB_WORKSPACE": str(Path.cwd()),
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "LIVE_OUTCOME": "success",
            "CLEANUP_OUTCOME": "success",
        }
        self.enterContext(patch.dict(os.environ, self.env, clear=False))
        self.enterContext(patch.object(delivery.platform, "system", return_value="Linux"))
        self.enterContext(patch.object(delivery.platform, "machine", return_value="x86_64"))
        self.git = self.enterContext(
            patch.object(delivery, "checked_recipe", return_value="b" * 64)
        )
        self.enterContext(
            patch.object(
                delivery.audit,
                "inspect_image",
                return_value={
                    "Id": self.config,
                    "Os": "linux",
                    "Architecture": "amd64",
                    "Config": {},
                    "RootFS": {"Layers": ["sha256:" + "a" * 64]},
                },
            )
        )
        self.pin = (52_000_123, digest(b"controlled binary"))
        self.enterContext(patch.object(delivery, "BINARY_PIN", self.pin))
        self.report = {
            "status": "diagnostic-clear",
            "stock": {"config": delivery.STOCK[1]},
            "proposal": {"config": self.config},
            "binary_size": self.pin[0],
            "binary_sha256": self.pin[1],
            "stock_binary_sha256": delivery.STOCK_BINARY_SHA256,
        }
        self.live = {
            "schema_version": 1,
            "scope": "disposable-local-path-pvc",
            "status": "pass",
            "release_ready": False,
            "reason": None,
            "baseline_config_id": delivery.STOCK[1],
            "candidate_config_id": self.config,
            "restored_stock_config_id": delivery.STOCK[1],
            "candidate_runtime_digest": "sha256:" + "d" * 64,
            "deployment_uid": "b" * 36,
            "pvc_bound": True,
            "remount_verified": True,
            "pvc_deleted": True,
            "pv_deleted": True,
            "backing_directory_absent": True,
            "cleanup_verified": True,
        }
        self.raw = self.archive.read_bytes()
        self.archive_sha = digest(self.raw)

    def retain(self):
        return delivery.retain(self.run, self.report, self.archive_sha)

    def stage(self):
        self.retain()
        key, value = (self.root / "output").read_text().strip().split("=")
        self.assertEqual(key, "measurement_sha256")
        os.environ["MEASUREMENT_SHA256"] = value
        self.write_live(self.live)

    def write_live(self, live):
        raw = canonical(live) + b"\n"
        (self.root / "local-path-pvc.json").write_bytes(raw)
        os.environ["LIVE_REPORT_SHA256"] = digest(raw)

    def test_discovery_cannot_stage_or_seal_even_with_successful_reports(self):
        with (
            patch.object(delivery, "BINARY_PIN", None),
            self.assertRaisesRegex(Rejected, "binary_unreviewed"),
        ):
            self.retain()
        self.assertFalse((self.root / "local-path-measured").exists())
        self.assertFalse((self.root / "output").exists())
        self.stage()
        with (
            patch.object(delivery, "BINARY_PIN", None),
            self.assertRaisesRegex(Rejected, "binary_unreviewed"),
        ):
            delivery.prepare()
        self.assertFalse((self.root / "local-path-qualified").exists())

    def test_refuses_to_stage_without_clear_same_archive_and_hosted_run(self):
        for status in ("fail", "inconclusive"):
            with (
                self.subTest(status=status),
                patch.dict(self.report, status=status),
                self.assertRaises(Rejected),
            ):
                self.retain()
        for key, value in (
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REF", "refs/heads/qualify/r1-localpath-pvc"),
            ("GITHUB_REPOSITORY", "other/repo"),
            ("GITHUB_REF", "refs/heads/main"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, {key: value}),
                self.assertRaises(Rejected),
            ):
                self.retain()
        with self.assertRaises(Rejected):
            delivery.retain(self.run, self.report, "0" * 64)
        with patch.dict(self.report, binary_size=self.pin[0] - 1), self.assertRaises(Rejected):
            self.retain()
        with patch.dict(self.report, binary_sha256="1" * 64), self.assertRaises(Rejected):
            self.retain()
        with patch.dict(self.report, stock_binary_sha256="1" * 64), self.assertRaises(Rejected):
            self.retain()
        self.assertFalse((self.root / "local-path-measured").exists())

    def test_requires_live_report_and_separate_successful_cleanup(self):
        self.stage()
        for key, value in (
            ("CLEANUP_OUTCOME", "skipped"),
            ("LIVE_OUTCOME", "failure"),
            ("LIVE_REPORT_SHA256", "0" * 64),
            ("MEASUREMENT_SHA256", "f" * 64),
            ("GITHUB_SHA", "c" * 40),
            ("GITHUB_RUN_ID", "456"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, {key: value}),
                self.assertRaises(Rejected),
            ):
                delivery.prepare()
        for key, value in {
            "schema_version": True,
            "scope": "other",
            "status": "inconclusive",
            "reason": "fault",
            "release_ready": True,
            "baseline_config_id": self.config,
            "restored_stock_config_id": self.config,
            "candidate_config_id": delivery.STOCK[1],
            "candidate_runtime_digest": "tag",
            **dict.fromkeys(delivery.LIVE_CHECKS, 1),
        }.items():
            self.write_live({**self.live, key: value})
            with self.subTest(key=key), self.assertRaises(Rejected):
                delivery.prepare()
        self.assertFalse((self.root / "local-path-qualified").exists())

    def test_rechecks_retained_bytes_config_and_directory_members(self):
        self.stage()
        parent = self.root / "local-path-measured"
        path = parent / "candidate.tar"
        path.write_bytes(self.raw + b"trailing")
        with self.assertRaises(Rejected):
            delivery.prepare()
        path.write_bytes(self.raw[:-1] + b"X")
        with self.assertRaisesRegex(Rejected, "archive_digest"):
            delivery.prepare()
        path.write_bytes(self.raw)
        alias = self.root / "alias"
        alias.hardlink_to(path)
        with self.assertRaisesRegex(Rejected, "archive_file"):
            delivery.prepare()
        alias.unlink()
        with (
            patch.object(delivery.audit, "identity", return_value=delivery.STOCK[1]),
            self.assertRaises(Rejected),
        ):
            delivery.prepare()
        extra = parent / "kubeconfig"
        extra.touch()
        with self.assertRaises(Rejected):
            delivery.prepare()
        extra.unlink()
        (self.root / "local-path-qualified").mkdir()
        with self.assertRaises((OSError, Rejected)):
            delivery.prepare()
        self.assertEqual(list((self.root / "local-path-qualified").iterdir()), [])

    def test_refuses_unknown_measurement_fields_and_non_json_live_output(self):
        self.stage()
        live_path = self.root / "local-path-pvc.json"
        for raw in (b'{"status":"pass","status":"pass"}', b"X" * 8193):
            live_path.write_bytes(raw)
            with (
                patch.dict(os.environ, LIVE_REPORT_SHA256=digest(raw)),
                self.assertRaises(Rejected),
            ):
                delivery.prepare()
        self.write_live(self.live)
        path = self.root / "local-path-measured" / "measurement.json"
        raw = canonical({**decode(path.read_bytes()), "unexpected": "private"}) + b"\n"
        path.write_bytes(raw)
        with patch.dict(os.environ, MEASUREMENT_SHA256=digest(raw)), self.assertRaises(Rejected):
            delivery.prepare()
        self.assertFalse((self.root / "local-path-qualified").exists())

    def test_only_exact_original_archive_and_bounded_receipt(self):
        self.stage()
        with redirect_stdout(io.StringIO()):
            delivery.prepare()
        target = self.root / "local-path-qualified"
        self.assertEqual(
            sorted(p.name for p in target.iterdir()), ["candidate.tar", "receipt.json"]
        )
        self.assertEqual((target / "candidate.tar").read_bytes(), self.raw)
        receipt = decode((target / "receipt.json").read_bytes(), 8192)
        self.assertEqual(receipt["archive_sha256"], self.archive_sha)
        self.assertEqual(receipt["config_id"], self.config)
        self.assertEqual(receipt["stock_config_id"], delivery.STOCK[1])
        self.assertEqual(receipt["live_report_sha256"], os.environ["LIVE_REPORT_SHA256"])
        self.assertEqual(receipt["measurement_sha256"], os.environ["MEASUREMENT_SHA256"])
        self.assertEqual(receipt["recipe_sha256"], "b" * 64)
        self.assertEqual(receipt["candidate_runtime_digest"], self.live["candidate_runtime_digest"])
