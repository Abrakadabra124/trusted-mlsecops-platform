"""Offline store preflight and campaign proof rejection. No live credentials."""

import io
import os
import runpy
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, call, patch

from mlsecops.contracts import Rejected
from scripts import ci_campaign_workflow_qualification as workflow
from scripts import ci_store_access as access
from scripts.ci_private_assets_qualification import StoreAPI


class StoreAccessTests(unittest.TestCase):
    def setUp(self):
        self.api = StoreAPI()

    def test_each_preflight_reads_the_private_repo_and_ref_without_mutation(self):
        for role in ("reader", "publisher"):
            self.assertIsNone(access.check(self.api, role))
        self.assertEqual(self.api.mutations, [])
        self.assertFalse(self.api.downloads)

    def test_unknown_role_or_repository_refuses_before_any_mutation(self):
        with self.assertRaises(Rejected):
            access.check(None, "admin")
        self.api.repo["private"] = False
        with self.assertRaises(Rejected):
            access.check(self.api, "publisher")
        self.assertEqual(self.api.mutations, [])

    def test_only_fine_grained_credentials_reach_the_designated_client(self):
        for value in ("", "example", "gho_example", "ghp_example", "ghs_example"):
            with (
                patch.dict(os.environ, {"CANDIDATE_ACCESS_TOKEN": value}, clear=True),
                patch.object(access, "Client") as client,
            ):
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(access.main(["reader"]), 1)
                client.assert_not_called()
                self.assertNotIn("CANDIDATE_ACCESS_TOKEN", os.environ)

    def test_cli_output_contains_only_public_status(self):
        for role, error, expected in (
            ("reader", False, 0),
            ("publisher", True, 1),
            ("other", False, 1),
        ):
            out = io.StringIO()
            with (
                patch.dict(
                    os.environ, {"CANDIDATE_ACCESS_TOKEN": "github_pat_public_fixture"}, clear=True
                ),
                patch.object(access, "Client", return_value=self.api),
                redirect_stdout(out),
                redirect_stderr(out),
            ):
                self.api.repo["private"] = not error
                self.assertEqual(access.main([role]), expected)
                self.assertNotIn("CANDIDATE_ACCESS_TOKEN", os.environ)
            self.assertEqual(
                out.getvalue().strip(),
                "private_access_readback=pass"
                if not expected
                else "private_access_readback=refused",
            )
        with patch.dict(os.environ, {}, clear=True), redirect_stdout(io.StringIO()):
            self.assertEqual(access.main([]), 1)

    def test_command_line_without_secret_refuses(self):
        out = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(sys, "argv", ["ci_store_access", "reader"]),
            patch.dict(sys.modules),
            redirect_stdout(out),
            self.assertRaises(SystemExit) as failure,
        ):
            sys.modules.pop("scripts.ci_store_access", None)
            runpy.run_module("scripts.ci_store_access", run_name="__main__")
        self.assertEqual(failure.exception.code, 1)
        self.assertEqual(out.getvalue().strip(), "private_access_readback=refused")


class StoreProofVersionTests(unittest.TestCase):
    def test_v4_refused_before_attempt_lookup(self):
        flow = workflow.FLOW.read_text(encoding="utf-8")
        step = workflow.step(
            workflow.job(flow, "contracts"),
            "Require a completed operator-pinned store privilege proof",
        )
        verify = workflow.definitions(step)["verify"]
        path = "repos/Abrakadabra124/trusted-mlsecops-platform/actions/runs/701"
        latest = call("GET", path)
        exact = call("GET", path + "/attempts/2")
        v3 = "d8c8878fec5b6124b178a45eb8afbb6be2a25b2c"
        v4 = "0f27ceffc18b654af583e72830247342854b1964"
        # All attempts fail. The second GET distinguishes version recognition from admission.
        for version, sha, expected in (
            (4, v4, [latest]),
            (3, v4, [latest]),
            (3, v3, [latest, exact]),
            (2, "883c2898e8ad8a94cb1478af8d9610786267f36b", [latest, exact]),
            (1, "b181c1f487d0390c57cbb1494339dea87866e090", [latest, exact]),
        ):
            with self.subTest(version=version, sha=sha):
                pin = dict(run_id=701, run_attempt=2, head_sha=sha)
                run = dict(
                    id=701,
                    run_attempt=2,
                    head_sha=sha,
                    head_branch=f"qualify/store-access-v{version}",
                    event="workflow_dispatch",
                    path=".github/workflows/candidate-cross-job.yml",
                    status="completed",
                    conclusion="failure",
                )
                api = Mock(return_value=run)
                with self.assertRaises(Rejected):
                    verify(api, pin)
                self.assertEqual(api.call_args_list, expected)
