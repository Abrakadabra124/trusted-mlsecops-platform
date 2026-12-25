"""Inert plans only. No reviewer role, signing access or running infrastructure."""

import io
import os
import runpy
import stat
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, write_json
from mlsecops.signing import encode64
from scripts import m18_owner_plan as plan


class OwnerPlan(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.scope = self.state / plan.INPUT
        self.destination = self.state / plan.OUTPUT
        self.module = "mlsecops/final_evidence.py"
        (self.root / "mlsecops").mkdir()
        (self.root / self.module).write_bytes(b"# placeholder\n")
        self.criteria = dict(
            schema_version=1,
            source_revision="1" * 40,
            source_fingerprint="2" * 64,
            cases={g: "3" * 64 for g in final.CHILDREN},
            artifacts={g: "4" * 64 for g in final.CHILDREN},
            rejections={"M02": {}, "M03": {}},
        )
        self.build = plan.criteria.build
        self.builder = self.enterContext(
            patch.object(plan.criteria, "build", return_value=self.criteria)
        )
        self.env = self.enterContext(
            patch.dict(os.environ, {"GITHUB_SHA": self.criteria["source_revision"]})
        )
        os.environ.pop("M18_PLAN_SHA256", None)
        self.body = dict(
            criteria_sha256=digest(canonical(self.criteria)),
            reviewer_key=encode64(bytes(range(32))),
            modules=[self.module],
            image_packages={"wolfi/" + n: ["example"] for n in ("worker", "storage", "tracking")},
        )
        self.raw = (
            canonical(
                {**self.criteria, **{k: v for k, v in self.body.items() if k != "criteria_sha256"}}
            )
            + b"\n"
        )
        self.pin = digest(self.raw)
        self.save()

    def save(self, **fields):
        write_json(self.scope, self.body | fields)

    def call(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = plan.cli(list(args), root=self.root)
        output = buf.getvalue()
        self.assertNotIn(self.body["reviewer_key"], output)
        self.assertNotIn("example", output)
        self.assertNotIn(str(self.root), output)
        result = decode(output.encode())
        self.assertIs(result["release_ready"], False)
        self.assertEqual(code, {"pass": 0, "fail": 1, "inconclusive": 2}[result["status"]])
        self.assertEqual(result["scope"], "M18-plan-only")
        return result

    def test_missing_permissions_and_mode_are_not_approval(self):
        for mode in ("install", "verify"):
            self.assertEqual(self.call(mode)["status"], "inconclusive")
        for args in ((), ("release",), ("preview", "inline-material")):
            self.assertEqual(self.call(*args)["status"], "fail")
        self.scope.unlink()
        self.assertEqual(self.call("preview")["status"], "inconclusive")
        self.assertFalse(self.destination.exists())

    def test_wrong_checkout_stops_all_modes_before_inventory(self):
        os.environ["M18_PLAN_SHA256"] = self.pin
        self.builder.side_effect = self.build
        with (
            patch.object(plan.criteria, "source_fingerprint", return_value="2" * 64),
            patch.object(final, "command", return_value="5" * 40) as git,
            patch.object(plan.criteria, "merge", side_effect=AssertionError),
        ):
            for mode in ("preview", "install", "verify"):
                with self.subTest(mode=mode):
                    self.assertEqual(self.call(mode)["status"], "fail")
                    git.assert_called_once_with(["git", "-C", str(self.root), "rev-parse", "HEAD"])
                    git.reset_mock()
                    self.assertFalse(self.destination.exists())

    def test_reparse_points_are_refused_before_read_or_install(self):
        os.environ["M18_PLAN_SHA256"] = self.pin
        self.destination.write_bytes(self.raw)
        original = Path.lstat

        def reparse(path):
            info = original(path)
            if path != selected:
                return info
            return SimpleNamespace(
                st_mode=info.st_mode,
                st_nlink=1,
                st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
            )

        for selected in (self.state, self.scope.parent, self.scope, self.destination):
            with (
                self.subTest(path=selected.name),
                patch.object(Path, "lstat", reparse),
                patch.object(plan, "bounded_read", wraps=bounded_read) as read,
                patch.object(plan, "_install", side_effect=AssertionError),
                patch.object(final, "pinned", side_effect=AssertionError),
            ):
                self.assertEqual(self.call("install")["status"], "fail")
                if selected != self.destination:
                    read.assert_not_called()
        self.assertEqual(self.destination.read_bytes(), self.raw)

    def test_second_name_for_private_input_or_output_is_refused(self):
        os.environ["M18_PLAN_SHA256"] = self.pin
        alias = self.root / "alias"
        os.link(self.scope, alias)
        self.assertEqual(self.call("install")["status"], "fail")
        self.assertFalse(self.destination.exists())
        alias.unlink()
        self.destination.write_bytes(self.raw)
        os.link(self.destination, alias)
        with patch.object(final, "pinned", side_effect=AssertionError):
            self.assertEqual(self.call("verify")["status"], "fail")

    def test_cli_rejects_unknown_action_without_echo(self):
        buf = io.StringIO()
        with (
            patch.object(sys, "argv", ["m18_owner_plan.py", "example"]),
            redirect_stdout(buf),
            self.assertRaises(SystemExit) as stopped,
        ):
            runpy.run_path(plan.__file__, run_name="__main__")
        self.assertEqual(stopped.exception.code, 1)
        self.assertNotIn("example", buf.getvalue())

    def test_both_parent_modes_and_exclusive_creation(self):
        for opts in ({}, {"dir_fd": 12}):
            with (
                patch.object(
                    plan.contracts, "_parent", return_value=nullcontext(("M18-plan.json", opts))
                ),
                patch.object(os, "open", return_value=9) as create,
                patch.object(os, "fdopen") as stream,
                patch.object(os, "link") as publish,
                patch.object(os, "unlink") as remove,
                patch.object(os, "fsync") as sync,
            ):
                stream.return_value.__enter__.return_value.fileno.return_value = 9
                plan._install(self.destination, self.raw)
            temporary, flags, mode = create.call_args.args
            self.assertTrue(flags & os.O_EXCL)
            self.assertEqual(mode, 0o600)
            self.assertEqual(create.call_args.kwargs, opts)
            self.assertEqual([item.args[0] for item in sync.call_args_list], [9, *opts.values()])
            publish.assert_called_once_with(
                temporary,
                "M18-plan.json",
                src_dir_fd=opts.get("dir_fd"),
                dst_dir_fd=opts.get("dir_fd"),
            )
            remove.assert_called_once_with(temporary, **opts)

    def test_invalid_inputs_do_not_create_or_export_material(self):
        os.environ["M18_PLAN_SHA256"] = self.pin
        for field, values in {
            "criteria_sha256": ["0" * 64, "bad"],
            "reviewer_key": ["not-base64!", encode64(b"short"), None],
            "modules": [
                [],
                ["../x"],
                [self.module, self.module],
                [self.module, "mlsecops/Final_Evidence.py"],
                [self.module, "scripts/not_present.py"],
                [self.module, "mlsecops/../mlsecops/final_evidence.py"],
                [self.module, "scripts\\bad.py"],
                None,
            ],
            "image_packages": [
                {},
                {"wolfi/worker": []},
                None,
                *[
                    {**self.body["image_packages"], "wolfi/tracking": v}
                    for v in ([], [""], ["a", "a"], [3], "nested")
                ],
                {**self.body["image_packages"], "../bad": ["example"]},
            ],
            "unexpected": [True],
        }.items():
            for value in values:
                self.save(**{field: value})
                with self.subTest(field=field), self.assertRaises(Rejected):
                    plan.compose(self.root)
                self.assertEqual(self.call("install")["status"], "fail")
                self.assertFalse(self.destination.exists())
        self.scope.write_bytes(b'{"modules":[], "modules":[]}')
        self.assertEqual(self.call("preview")["status"], "fail")

    def test_valid_pin_only_and_never_overwrite_or_repair(self):
        self.assertEqual(self.call("preview")["plan_sha256"], self.pin)
        self.assertFalse(self.destination.exists())
        os.environ["M18_PLAN_SHA256"] = self.body["criteria_sha256"]
        self.assertEqual(self.call("install")["status"], "fail")
        self.assertFalse(self.destination.exists())
        os.environ["M18_PLAN_SHA256"] = self.pin
        self.assertEqual(self.call("verify")["status"], "inconclusive")
        for mode in ("install", "install", "verify"):
            result = self.call(mode)
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["plan_sha256"], self.pin)
            self.assertEqual(bounded_read(self.destination), self.raw)
            self.assertEqual(
                final.external(self.state, plan.OUTPUT, "M18_PLAN_SHA256"),
                (decode(self.raw), self.pin),
            )
        for changed in (self.raw + b" ", b"partial"):
            self.destination.write_bytes(changed)
            for mode in ("install", "verify"):
                self.assertEqual(self.call(mode)["status"], "fail")
                self.assertEqual(bounded_read(self.destination), changed)

    def test_change_after_approval_cannot_reuse_plan(self):
        os.environ["M18_PLAN_SHA256"] = self.pin
        self.assertEqual(self.call("install")["status"], "pass")
        self.save(reviewer_key=encode64(bytes(range(32, 64))))
        self.assertEqual(self.call("verify")["status"], "fail")
        self.save()
        self.criteria["source_revision"] = "5" * 40
        self.assertEqual(self.call("verify")["status"], "fail")
        self.assertEqual(bounded_read(self.destination), self.raw)

    def test_no_public_errors_or_partial_write_treated_as_success(self):
        os.environ["M18_PLAN_SHA256"] = self.pin
        with patch.object(plan.os, "fsync", side_effect=OSError("example")):
            self.assertEqual(self.call("install")["status"], "fail")
        for error in (ValueError("example"), SyntaxError("example")):
            self.builder.side_effect = error
            self.assertEqual(self.call("preview")["status"], "fail")
