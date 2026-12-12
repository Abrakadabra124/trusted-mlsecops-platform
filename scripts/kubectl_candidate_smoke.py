"""Read-only comparison on the current job's already bootstrapped kind cluster."""

import os
import platform
import re
import shutil
import subprocess
import tempfile
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID, uuid4

from mlsecops import cluster
from mlsecops.contracts import Rejected, atomic_write, bounded_read, decode, digest
from scripts.install_ci_tools import TOOLS

STOCK_SHA256 = TOOLS["kubectl"][1]
LIMIT = 128 * 1024**2


def _require(condition, reason):
    if not condition:
        raise Rejected("kubectl_smoke_" + reason)


def _uid(obj, kind, name, namespace=None):
    meta = obj["metadata"]
    uid = meta["uid"]
    _require(
        obj["apiVersion"] == "v1"
        and obj["kind"] == kind
        and meta["name"] == name
        and meta.get("namespace") == namespace
        and isinstance(uid, str)
        and str(UUID(uid)) == uid,
        "resource_identity",
    )
    return uid


def _service(obj):
    uid = _uid(obj, "Service", "kubernetes", "default")
    address = obj["spec"]["clusterIP"]
    _require(isinstance(address, str) and str(IPv4Address(address)) == address, "cluster_ip")
    return uid, address


def _read(result):
    _require(result.returncode == 0, "request_failed")
    return decode(result.stdout, limit=1024**2)


def _compare(state, executable, marker, version, revision):
    config = (state / "kubeconfig").resolve(strict=True)

    def candidate(*args):
        return subprocess.run(
            [
                str(executable),
                "--kubeconfig",
                str(config),
                "--context",
                cluster.CONTEXT,
                "--request-timeout=10s",
                *args,
            ],
            env={"HOME": str(executable.parent), "KUBECTL_KUBERC": "false"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
            check=False,
        )

    # A combined 'version' also parses the rebuilt client's version as SemVer for skew.
    client = _read(candidate("version", "--client", "-o", "json"))["clientVersion"]
    _require(
        client["gitVersion"] == version
        and client["gitCommit"] == revision
        and client["platform"] == "linux/amd64",
        "client_identity",
    )
    api = ["get", "--raw=/version"]
    server = _read(cluster.kubectl(state, api))
    _require(
        re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[+-][A-Za-z0-9.+-]{1,64})?", server["gitVersion"])
        and server["gitVersion"] == marker["server_version"]
        and re.fullmatch(r"[a-f0-9]{40}", server["gitCommit"])
        and _read(candidate(*api)) == server,
        "server_identity",
    )
    # validate_cluster has already compared this UID with a live stock kubectl read.
    ns = _read(candidate("get", "namespace", "ml-control", "-o", "json"))
    _require(_uid(ns, "Namespace", "ml-control") == marker["namespace_uid"], "namespace_uid")
    options = ["-n", "default", "-o", "json"]
    service = ["get", "service", "kubernetes", *options]
    reference = _service(_read(cluster.kubectl(state, service)))
    _require(_service(_read(candidate(*service))) == reference, "service_mismatch")

    missing = "kubectl-smoke-" + uuid4().hex
    result = candidate("get", "service", missing, *options)
    expected = f'Error from server (NotFound): services "{missing}" not found'
    _require(
        result.returncode == 1 and not result.stdout and result.stderr.strip() == expected.encode(),
        "missing_service",
    )


def smoke(state: Path, binary: Path, *, sha256: str, version: str, revision: str) -> dict:
    """Require independent build pins. Raise Rejected before reporting any partial success."""
    try:
        _require(
            os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("RUNNER_ARCH") == "X64"
            and platform.system() == "Linux"
            and platform.machine() == "x86_64"
            and platform.freedesktop_os_release()["ID"] == "ubuntu"
            and os.geteuid() != 0,
            "runner",
        )
        _require(
            re.fullmatch(r"[a-f0-9]{40}", revision) and re.fullmatch(r"[!-~]{1,128}", version),
            "pins",
        )
        content = bounded_read(binary, LIMIT)
        _require(digest(content) == sha256 != STOCK_SHA256, "candidate_sha256")
        _require(
            content.startswith(b"\x7fELF\x02\x01\x01") and content[18:20] == b"\x3e\x00", "amd64"
        )
        stock = shutil.which("kubectl")
        _require(stock and digest(bounded_read(Path(stock), LIMIT)) == STOCK_SHA256, "stock_sha256")
        marker = cluster.validate_cluster(state)
        # Execute the verified bytes even if the caller's input pathname is replaced.
        with tempfile.TemporaryDirectory(prefix="kubectl-smoke-") as home:
            executable = Path(home) / "kubectl"
            atomic_write(executable, content, mode=0o500)
            _compare(state, executable, marker, version, revision)
    except Rejected:
        raise
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError, AttributeError):
        raise Rejected("kubectl_smoke_unavailable") from None
    return {
        "status": "pass",
        "sha256": sha256,
        "version": version,
        "revision": revision,
        "platform": "linux/amd64",
        "server_version": marker["server_version"],
        "namespace_uid_matches": True,
        "service_uid_matches": True,
        "cluster_ip_matches": True,
        "missing_service": "NotFound",
    }
