"""Verify the rolled-out CoreDNS and query kube-dns from the kind node network."""

import subprocess
import time
from ipaddress import IPv4Address
from pathlib import Path

from mlsecops.cluster import NODE, kubectl, validate_cluster
from mlsecops.contracts import Rejected, decode
from mlsecops.inventory import command
from scripts.image_audit_contract import (
    COREDNS_CONFIG,
    COREDNS_MANIFEST,
    COREDNS_REFERENCE,
    COREDNS_SPEC_IMAGE,
)

_DNS_NAME = "kubernetes.default.svc.cluster.local."


def _pinned_container(spec, image, policy):
    containers = [c for c in spec["containers"] if c["name"] == "coredns"]
    return (
        len(containers) == 1
        and containers[0].get("image") == image
        and (policy is None or containers[0].get("imagePullPolicy") == policy)
    )


def get(state, resource, *args, namespace="kube-system"):
    return decode(kubectl(state, ["get", resource, "-n", namespace, *args, "-o", "json"]).stdout)


def ready_replicas(state, image, policy=None):
    validate_cluster(state)
    kubectl(
        state,
        ["rollout", "status", "deployment/coredns", "-n", "kube-system", "--timeout=120s"],
        timeout=135,
    )
    deployment = get(state, "deployment/coredns")["spec"]
    replicas = deployment["replicas"]
    pods = [
        p
        for p in get(state, "pods", "-l", "k8s-app=kube-dns")["items"]
        if not p["metadata"].get("deletionTimestamp")
    ]
    if (
        type(replicas) is not int
        or replicas < 1
        or len(pods) != replicas
        or not _pinned_container(deployment["template"]["spec"], image, policy)
    ):
        raise Rejected("coredns_rollout_mismatch")
    result = []
    for pod in pods:
        spec, status = pod["spec"], pod["status"]
        running = [
            s
            for s in status["containerStatuses"]
            if s["name"] == "coredns"
            and s["ready"] is True
            and isinstance(s["state"].get("running"), dict)
        ]
        if (
            spec.get("nodeName") != NODE
            or status["phase"] != "Running"
            or not _pinned_container(spec, image, policy)
            or len(running) != 1
        ):
            raise Rejected("coredns_pod_mismatch")
        result.append((pod, running[0]))
    return result


def verify_upstream(status, live=None):
    image_id = status["imageID"].removeprefix("docker-pullable://")
    pinned = (COREDNS_MANIFEST, COREDNS_CONFIG, COREDNS_REFERENCE, COREDNS_SPEC_IMAGE)
    if image_id not in pinned:
        raise Rejected("coredns_image_id_mismatch")
    if live is not None:
        ref = live["imageRef"]
        if ref not in pinned and ref not in (COREDNS_CONFIG[7:], COREDNS_MANIFEST[7:]):
            raise Rejected("coredns_running_ref_mismatch")
        if live.get("imageId") not in (None, "", COREDNS_CONFIG):
            raise Rejected("coredns_running_config_mismatch")
        image_id = COREDNS_CONFIG
    cri = decode(command(["docker", "exec", NODE, "crictl", "inspecti", image_id]).encode())[
        "status"
    ]
    if (
        cri["id"] != COREDNS_CONFIG
        or not isinstance(cri["repoDigests"], list)
        or COREDNS_REFERENCE not in cri["repoDigests"]
    ):
        raise Rejected("coredns_runtime_identity_mismatch")


def _query_service(pid, server, expected):
    # Enter only the verified node's network namespace. dig runs from the runner.
    args = [
        "sudo",
        "-n",
        "nsenter",
        "--target",
        pid,
        "--net",
        "--",
        "dig",
        "-r",
        f"@{server}",
        _DNS_NAME,
        "A",
        "+short",
        "+time=3",
        "+tries=1",
    ]
    for attempt in range(1, 11):
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Rejected("coredns_dns_tool_unavailable") from error
        if result.returncode == 0:
            if result.stdout.strip() != str(expected):
                raise Rejected("coredns_service_answer_mismatch")
            return attempt
        # BIND dig exits with 9 when the server sent no reply.
        if result.returncode != 9:
            raise Rejected(f"coredns_dns_tool_exit_{result.returncode}")
        if attempt < 10:
            time.sleep(1)
    raise Rejected("coredns_dns_no_reply_after_10_attempts")


def service_answer(state):
    dns = get(state, "service/kube-dns")["spec"]
    if dns["selector"] != {"k8s-app": "kube-dns"}:
        raise Rejected("coredns_service_selector_mismatch")
    server = IPv4Address(dns["clusterIP"])
    expected = IPv4Address(
        get(state, "service/kubernetes", namespace="default")["spec"]["clusterIP"]
    )
    pid = command(["docker", "inspect", "--format", "{{.State.Pid}}", NODE])
    if not pid.isdecimal() or int(pid) <= 1:
        raise Rejected("coredns_node_pid_invalid")
    attempts = _query_service(pid, server, expected)
    return f"dns={server} {_DNS_NAME} A {expected} dns_attempts={attempts}"


def verify(state=Path(".runtime")):
    replicas = ready_replicas(state, COREDNS_SPEC_IMAGE)
    for _, status in replicas:
        verify_upstream(status)
    return f"coredns={COREDNS_SPEC_IMAGE} config={COREDNS_CONFIG} ready={len(replicas)} {service_answer(state)}"


if __name__ == "__main__":
    print(verify())
