"""Offline replay of only the Cilium package observation from CP2 run 51725386299."""

import sys
import unittest
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, require_fields
from scripts import image_cilium_agent_inventory as agent
from scripts.image_cilium_agent_fixture import observation

_SOURCE = {
    "run": 51725386299,
    "job": 159901684252,
    "source_revision": "60173d5ddae5188b4943a90877b7a46074b19ffd",
    "release_ready": False,
}
_LIMIT = 1024 * 1024


def verify(content: bytes) -> dict:
    projection = decode(content, limit=_LIMIT)
    require_fields(projection, {*_SOURCE, "observations"})
    if canonical({key: projection[key] for key in _SOURCE}) != canonical(_SOURCE):
        raise Rejected("cp2_source_mismatch")
    observations = projection["observations"]
    if not isinstance(observations, dict) or "cilium" not in observations:
        raise Rejected("missing_cilium_observation")

    # The projection has a config ID, not an independently observed registry reference.
    obs = observations["cilium"]
    mapping = agent.resolve(obs, agent.REFERENCE)
    if mapping is None:
        raise Rejected("cilium_config_mismatch")
    diagnostic = agent.diagnose(obs, agent.REFERENCE)
    gaps = mapping["uncovered_native_applications"]
    native = {item["binary_path"] for item in gaps}
    catalogued = {path for package in obs["packages"] for path in package["paths"]}
    if (
        diagnostic["independent_inventory_verified"] is not True
        or diagnostic["status"] != "inconclusive"
        or diagnostic["reason"] != "image_audit_cilium_agent_application_provenance_incomplete"
        or diagnostic["application_coverage_complete"] is not False
        or mapping["application_coverage_complete"] is not False
        or diagnostic["go_proof_digest"] != mapping["proof_digest"]
        or diagnostic["uncovered_native_applications"] != gaps
        or len(gaps) != 5
        or len(native) != 5
        or native & catalogued
    ):
        raise Rejected("cilium_inventory_scope_mismatch")
    return {
        "status": diagnostic["status"],
        "application_coverage_complete": diagnostic["application_coverage_complete"],
        "reason": diagnostic["reason"],
        "package_count": diagnostic["package_count"],
        "full_rows_sha256": mapping["full_rows_sha256"],
        "proof_digest": mapping["proof_digest"],
        "native_gaps": len(native),
    }


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.data = {**_SOURCE, "observations": {"cilium": observation()}}

    def test_order_only_difference_keeps_five_gaps(self):
        self.data["observations"]["cilium"]["packages"].reverse()
        result = verify(canonical(self.data))
        self.assertEqual(result["package_count"], 947)
        self.assertEqual(result["native_gaps"], 5)
        self.assertEqual(result["status"], "inconclusive")

    def test_changed_package_rejected_without_changing_count(self):
        self.data["observations"]["cilium"]["packages"][0]["version"] += ".changed"
        with self.assertRaisesRegex(Rejected, "image_audit_cilium_agent_inventory_mismatch"):
            verify(canonical(self.data))

    def test_foreign_config_is_not_a_match(self):
        self.data["observations"]["cilium"]["image_id"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(Rejected, "cilium_config_mismatch"):
            verify(canonical(self.data))

    def test_complete_coverage_claim_rejected(self):
        diagnostic = agent.diagnose(observation(), agent.REFERENCE)
        diagnostic["application_coverage_complete"] = True
        with (
            patch.object(agent, "diagnose", return_value=diagnostic),
            self.assertRaisesRegex(Rejected, "cilium_inventory_scope_mismatch"),
        ):
            verify(canonical(self.data))

    def test_wrong_source_or_scope_rejected(self):
        for change in (
            {"run": _SOURCE["run"] + 1},
            {"job": _SOURCE["job"] + 1},
            {"source_revision": "0" * 40},
            {"release_ready": 0},
            {"release_ready": True},
            {"observations": {"kind": {}}},
        ):
            with self.subTest(field=next(iter(change))), self.assertRaises(Rejected):
                verify(canonical({**self.data, **change}))


if __name__ == "__main__":
    if len(sys.argv) != 1 or sys.stdin.isatty():
        sys.exit("Expected a CP2 projection on stdin only")
    try:
        result = verify(sys.stdin.buffer.read(_LIMIT + 1))
    except Rejected as error:
        sys.exit(str(error))
    print(canonical(result).decode("ascii"))
