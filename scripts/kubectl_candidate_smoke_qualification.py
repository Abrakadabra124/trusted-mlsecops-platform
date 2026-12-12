"""Offline contracts. Only the subprocess boundary is simulated for Kubernetes reads."""

import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mlsecops import cluster
from mlsecops.contracts import Rejected, canonical, digest, write_json
from scripts import kubectl_candidate_smoke as probe

VERSION = "v1.36.8"
REVISION = "1abd67dc4ffb0df7ceec088d2235ed34f0e2f398"
OFFICIAL = "ce77dd448bc306a1dee7b5913fa805b2dd1d6039340b8032b17be1b1c0c79f4d"
CANARY = "PRIVATE_CI_CANARY"
NS = ["get", "namespace", "ml-control", "-o", "json"]
SERVICE = ["get", "service", "kubernetes", "-n", "default", "-o", "json"]
SERVER = ["get", "--raw=/version"]
CLIENT = ["version", "--client", "-o", "json"]


class CandidateSmoke(unittest.TestCase):
    def setUp(self):
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.respond))
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.binary = self.state / "candidate"
        self.stock = self.state / "kubectl"
        self.stock.write_bytes(b"controlled stock")
        self.enterContext(patch.object(probe, "STOCK_SHA256", digest(self.stock.read_bytes())))
        self.which = self.enterContext(
            patch.object(probe.shutil, "which", return_value=str(self.stock))
        )
        self.content = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00" + bytes(64)
        self.binary.write_bytes(self.content)
        self.pins = dict(sha256=digest(self.content), version=VERSION, revision=REVISION)
        self.config = self.state / "kubeconfig"
        self.config.write_text(CANARY, encoding="utf-8")
        self.marker = dict(
            name=cluster.NAME,
            workspace_id="owned",
            server_version="v1.36.4",
            namespace_uid="22f8c7ff-0cd0-46d8-aa9c-cae6a85b95aa",
        )
        write_json(self.state / "workspace.json", {"workspace_id": "owned"})
        write_json(self.state / "cluster.json", self.marker)
        self.enterContext(
            patch.dict(
                os.environ,
                GITHUB_ACTIONS="true",
                RUNNER_ENVIRONMENT="github-hosted",
                RUNNER_OS="Linux",
                RUNNER_ARCH="X64",
                KUBECONFIG="foreign",
                GITHUB_TOKEN=CANARY,
            )
        )
        self.system = self.enterContext(
            patch.object(probe.platform, "system", return_value="Linux")
        )
        self.machine = self.enterContext(
            patch.object(probe.platform, "machine", return_value="x86_64")
        )
        self.release = self.enterContext(
            patch.object(probe.platform, "freedesktop_os_release", return_value={"ID": "ubuntu"})
        )
        self.uid = self.enterContext(patch.object(os, "geteuid", create=True, return_value=1001))
        self.client = dict(gitVersion=VERSION, gitCommit=REVISION, platform="linux/amd64")
        self.server = dict(gitVersion="v1.36.4", gitCommit="a" * 40)
        self.ns = dict(
            apiVersion="v1",
            kind="Namespace",
            metadata=dict(name="ml-control", uid=self.marker["namespace_uid"]),
        )
        self.svc = dict(
            apiVersion="v1",
            kind="Service",
            metadata=dict(
                namespace="default", name="kubernetes", uid="113ca673-a929-4632-80e9-46d5bf6efbdd"
            ),
            spec=dict(clusterIP="10.79.0.1"),
        )
        self.calls = []
        self.override = {}

    def check(self, **pins):
        return probe.smoke(self.state, self.binary, **(self.pins | pins))

    def respond(self, argv, **kwargs):
        exe, *args = argv
        stock = exe == "kubectl"
        self.assertEqual(args[:4], ["--kubeconfig", str(self.config), "--context", cluster.CONTEXT])
        self.assertRegex(args[4], r"^--request-timeout=[1-9]\d?s$")
        args = args[5:]
        self.calls.append((stock, args))
        self.assertTrue(kwargs["capture_output"])
        self.assertLessEqual(kwargs["timeout"], 60)
        if not stock:
            self.assertTrue(Path(exe).is_absolute())
            self.assertEqual(Path(exe).read_bytes(), self.content)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertFalse({"GITHUB_TOKEN", "KUBECONFIG", "PATH"} & kwargs["env"].keys())
        key = stock, tuple(args)
        if key in self.override:
            return self.override[key]
        if args == CLIENT:
            self.assertFalse(stock)
            data = {"clientVersion": self.client}
        elif args == SERVER:
            data = self.server
        elif args == NS:
            data = self.ns
        elif args == SERVICE:
            data = self.svc
        else:
            self.assertEqual(args[:2], ["get", "service"])
            self.assertEqual(args[3:], SERVICE[3:])
            self.assertRegex(args[2], r"^kubectl-smoke-[a-z0-9-]+$")
            error = f'Error from server (NotFound): services "{args[2]}" not found\n'
            return self.override.get(
                "missing", subprocess.CompletedProcess(argv, 1, b"", error.encode())
            )
        return subprocess.CompletedProcess(argv, 0, canonical(data | {"private": CANARY}), b"")

    def test_refuse_local_self_hosted_root_and_wrong_platform_before_access(self):
        for key, value in (("GITHUB_ACTIONS", "false"), ("RUNNER_ENVIRONMENT", "self-hosted")):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, {key: value}),
                self.assertRaises(Rejected),
            ):
                self.check()
        for mock, value in (
            (self.system, "Windows"),
            (self.machine, "aarch64"),
            (self.release, {"ID": "debian"}),
            (self.uid, 0),
        ):
            with (
                self.subTest(value=value),
                patch.object(mock, "return_value", value),
                self.assertRaises(Rejected),
            ):
                self.check()
        self.which.assert_not_called()
        self.run.assert_not_called()

    def test_wrong_bytes_invalid_pins_or_substituted_stock_never_run(self):
        for change in (
            dict(sha256=OFFICIAL),
            dict(sha256=""),
            dict(revision="bad"),
            dict(version=""),
        ):
            with self.subTest(change=change), self.assertRaises(Rejected):
                self.check(**change)
        self.which.return_value = str(self.binary)
        with self.assertRaises(Rejected):
            self.check()
        self.which.return_value = str(self.stock)
        self.binary.write_bytes(b"changed")
        with self.assertRaises(Rejected):
            self.check()
        self.run.assert_not_called()

    def test_unowned_or_replaced_cluster_and_missing_config_stop_candidate(self):
        write_json(self.state / "cluster.json", self.marker | {"workspace_id": "foreign"})
        with self.assertRaises(Rejected):
            self.check()
        self.run.assert_not_called()
        write_json(self.state / "cluster.json", self.marker | {"namespace_uid": "changed"})
        with self.assertRaises(Rejected):
            self.check()
        self.assertEqual(self.calls, [(True, NS)])
        self.config.unlink()
        with self.assertRaises(Rejected):
            self.check()
        self.assertEqual(self.calls, [(True, NS)])

    def test_client_identity_must_match_all_pins(self):
        for key, value in (
            ("gitVersion", "v1.36.4"),
            ("gitCommit", "b" * 40),
            ("platform", "linux/arm64"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(self.client, {key: value}),
                self.assertRaises(Rejected),
            ):
                self.check()

    def test_real_api_and_resource_identity_must_agree(self):
        for args, data in (
            (SERVER, self.server | {"gitVersion": "v1.36.5"}),
            (SERVER, self.server | {"gitCommit": "b" * 40}),
            (
                NS,
                self.ns | {"metadata": self.ns["metadata"] | {"uid": self.svc["metadata"]["uid"]}},
            ),
            (NS, self.ns | {"metadata": self.ns["metadata"] | {"name": "default"}}),
            (
                SERVICE,
                self.svc
                | {"metadata": self.svc["metadata"] | {"uid": self.marker["namespace_uid"]}},
            ),
            (SERVICE, self.svc | {"metadata": self.svc["metadata"] | {"namespace": "foreign"}}),
            (SERVICE, self.svc | {"spec": {"clusterIP": "10.79.0.2"}}),
        ):
            with self.subTest(args=args, data=data), self.assertRaises(Rejected):
                self.override = {
                    (False, tuple(args)): subprocess.CompletedProcess([], 0, canonical(data), b"")
                }
                self.check()
        self.override = {}
        for doc, key, value in (
            (self.server, "gitVersion", "v1.36.5"),
            (self.svc, "kind", "Secret"),
            (self.svc["spec"], "clusterIP", "None"),
            (self.svc["metadata"], "uid", ""),
        ):
            with self.subTest(key=key), patch.dict(doc, {key: value}), self.assertRaises(Rejected):
                self.check()

    def test_unrelated_failures_cannot_satisfy_missing_service(self):
        for code, error in (
            (0, b""),
            (1, b"Forbidden"),
            (1, b"timeout"),
            (1, b"NotFound"),
            (1, b'Error from server (NotFound): services "other" not found'),
            (2, b"NotFound"),
        ):
            with self.subTest(code=code, error=error), self.assertRaises(Rejected):
                self.override["missing"] = subprocess.CompletedProcess([], code, b"", error)
                self.check()

    def test_bad_output_timeouts_and_diagnostics_do_not_escape(self):
        log = io.StringIO()
        with redirect_stdout(log), redirect_stderr(log):
            for code, body in (
                (1, CANARY.encode()),
                (0, b"not JSON"),
                (0, b"null"),
                (0, b'{"a":1,"a":2}'),
                (0, b"{}"),
            ):
                self.override = {
                    (False, tuple(SERVICE)): subprocess.CompletedProcess(
                        [], code, body, CANARY.encode()
                    )
                }
                with self.subTest(body=body), self.assertRaises(Rejected) as caught:
                    self.check()
                self.assertNotIn(CANARY, str(caught.exception))
            for exc in (OSError(CANARY), subprocess.TimeoutExpired(CANARY, 1)):
                self.run.side_effect = exc
                with self.assertRaises(Rejected) as caught:
                    self.check()
                self.assertNotIn(CANARY, str(caught.exception))
        self.assertEqual(log.getvalue(), "")

    def test_read_only_probe_and_custom_build_have_only_public_evidence(self):
        for version in (VERSION, "lab-rebuild.7+custom"):
            self.calls.clear()
            self.client["gitVersion"] = version
            result = self.check(version=version)
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["sha256"], self.pins["sha256"])
            self.assertEqual(result["version"], version)
            self.assertEqual(result["revision"], REVISION)
            self.assertEqual(result["missing_service"], "NotFound")
            for private in (CANARY, str(self.state), "10.79.0.1", self.marker["namespace_uid"]):
                self.assertNotIn(private.encode(), canonical(result))
            self.assertEqual(self.calls[0], (True, NS))
            self.assertIn((False, CLIENT), self.calls)
            for stock in (True, False):
                for args in (SERVER, NS, SERVICE):
                    self.assertIn((stock, args), self.calls)
            self.assertTrue(
                any(not stock and "kubectl-smoke-" in " ".join(args) for stock, args in self.calls)
            )


if __name__ == "__main__":
    unittest.main()
