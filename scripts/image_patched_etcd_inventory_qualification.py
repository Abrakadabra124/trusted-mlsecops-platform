"""Reject rebinding or inventory drift for the published etcd image."""

import copy
import unittest
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, digest
from scripts import image_patched_etcd_inventory as registry
from scripts.image_audit_contract import observe_packages
from scripts.image_etcd_inventory_fixture import sbom as upstream_sbom

TEST_CONFIG = "sha256:" + "1" * 64
TEST_MANIFEST = "sha256:" + "2" * 64
TEST_REFERENCE = "ghcr.io/example/etcd@" + TEST_MANIFEST
TEST_PROOF = "5766b517b7bd95bc45ab4f2326380494534ebf32d6a28fcf4e1d20ce7af2e71a"
PREFIX = "go.etcd.io/etcd/"
VERSION = "v3.6.17"


def previous_sbom(config):
    # All eleven differences from the pristine fixture were checked independently
    # against BOTH buildinfo transcripts. Never use this fixture as registry proof.
    value = upstream_sbom()
    value["source"]["metadata"]["imageID"] = config
    for p in value["artifacts"]:
        if (
            p["name"] in {PREFIX + d + "/v3" for d in ("server", "etcdctl", "etcdutl")}
            and p["version"] == VERSION
        ):
            p["version"] = VERSION + "+dirty"
        for name, version in (("crypto", "v0.59.0"), ("sys", "v0.50.0"), ("text", "v0.44.0")):
            if p["name"] == "golang.org/x/" + name:
                p["version"] = version
    return value


def sbom(config):
    # Eight rows change from the previous build. etcdctl does not link x/crypto.
    value = previous_sbom(config)
    changes = {
        ("stdlib", "go1.26.11"): "go1.26.12",
        ("golang.org/x/net", "v0.62.0"): "v0.64.0",
        ("golang.org/x/crypto", "v0.59.0"): "v0.60.0",
    }
    for package in value["artifacts"]:
        key = package["name"], package["version"]
        if key in changes:
            package["version"] = changes[key]
    return value


class PatchedEtcdTests(unittest.TestCase):
    def test_reviewed_recipe_and_independent_static_proof(self):
        root = Path(__file__).resolve().parents[1]
        recipe = (root / "images/candidates/etcd/Dockerfile").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(digest(recipe), registry._RECIPE_SHA256)
        self.assertEqual(
            digest(canonical(registry._static_materials())), registry._STATIC_PROOF_SHA256
        )

    def published(self):
        self.enterContext(
            patch.multiple(
                registry,
                REFERENCE=TEST_REFERENCE,
                CONFIG=TEST_CONFIG,
                _MANIFEST=TEST_MANIFEST,
                _PUBLICATION_PROOF_SHA256=TEST_PROOF,
            )
        )
        return observe_packages(sbom(TEST_CONFIG), TEST_CONFIG)

    def test_published_proof_rejects_rebinding_even_to_well_formed_digests(self):
        reference = registry.REFERENCE.split("@")[0] + "@" + TEST_MANIFEST
        for change in (
            {"CONFIG": TEST_CONFIG},
            {"_MANIFEST": TEST_MANIFEST},
            {"REFERENCE": reference},
            {"REFERENCE": reference, "_MANIFEST": TEST_MANIFEST},
        ):
            with self.subTest(change=change), patch.multiple(registry, **change):
                with self.assertRaisesRegex(Rejected, "publication"):
                    registry.proof_digest()

    def test_previous_inventory_cannot_borrow_published_identity(self):
        self.assertEqual(
            registry.proof_digest(),
            "383e71a36f8e828e494850f7d7dfd9257491a9bdef61c8cff50a8eec714f2223",
        )
        observed = observe_packages(sbom(registry.CONFIG), registry.CONFIG)
        self.assertEqual(
            registry.resolve(observed, registry.REFERENCE)["image_config_id"], registry.CONFIG
        )
        previous = observe_packages(previous_sbom(registry.CONFIG), registry.CONFIG)
        with self.assertRaisesRegex(Rejected, "inventory_mismatch"):
            registry.resolve(previous, registry.REFERENCE)

    def test_pending_publication_cannot_authorize_any_entry_point(self):
        with patch.multiple(registry, REFERENCE=None, CONFIG=None, _MANIFEST=None):
            for fn, args in (
                (registry.proof_digest, ()),
                (registry.coordinates, ()),
                (registry.validate_coordinate, (PREFIX + "api/v3", VERSION)),
                (
                    registry.resolve,
                    (observe_packages(sbom(TEST_CONFIG), TEST_CONFIG), TEST_REFERENCE),
                ),
            ):
                with self.subTest(fn=fn.__name__), self.assertRaisesRegex(Rejected, "publication"):
                    fn(*args)

    def test_exact_projection_and_coordinates(self):
        o = self.published()
        before = copy.deepcopy(o)
        mapping = registry.resolve(o, TEST_REFERENCE)
        self.assertEqual(o, before)
        self.assertEqual(mapping["image_config_id"], TEST_CONFIG)
        self.assertEqual(
            mapping["full_rows_sha256"],
            "c861279a158ea8ad9c6ecb665326f06016313512ccac5ec349b57cbb12258dc3",
        )
        self.assertEqual(mapping["proof_digest"], registry.proof_digest())
        self.assertEqual(
            (o["package_count"], o["package_types"]), (154, {"go-module": 148, "deb": 6})
        )
        expected = tuple(
            sorted(
                (PREFIX + x, VERSION)
                for x in (
                    "api/v3",
                    "client/pkg/v3",
                    "client/v3",
                    "etcdctl/v3",
                    "etcdutl/v3",
                    "pkg/v3",
                    "server/v3",
                )
            )
        )
        self.assertEqual(registry.coordinates(), expected)
        self.assertEqual(mapping["coordinates"], [list(pair) for pair in expected])
        for module, version in expected:
            self.assertEqual(
                registry.validate_coordinate(module, version), f"pkg:golang/{module}@{version}"
            )
        for group, observed, count in (
            ("instances", "UNKNOWN", 13),
            ("main_modules", VERSION + "+dirty", 3),
        ):
            values = mapping[group]
            self.assertEqual(len(values), count)
            self.assertEqual({item["observed_version"] for item in values}, {observed})
            for item in values:
                self.assertIn((item["module"], item["version"]), expected)
                (row,) = [
                    p
                    for p in o["packages"]
                    if p["paths"] == [item["binary_path"]] and p["name"] == item["module"]
                ]
                self.assertEqual(row["version"], observed)
        self.assertFalse(
            {"coverage_profile", "sbom_validated", "decision", "status"} & mapping.keys()
        )

    def test_invalid_or_missing_config_fails_before_mapping(self):
        for value in (None, {}, {"image_id": 1}, {"image_id": "sha256:abc"}):
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "config_invalid"):
                registry.resolve(value, registry.REFERENCE)

    def test_pristine_and_foreign_not_interchangeable(self):
        o = self.published()
        self.assertIsNone(registry.resolve({**o, "image_id": "sha256:" + "9" * 64}, TEST_REFERENCE))
        for ref in (
            None,
            TEST_CONFIG,
            TEST_REFERENCE.replace("example", "another"),
            TEST_REFERENCE + ":tag",
        ):
            with self.subTest(ref=ref), self.assertRaises(Rejected):
                registry.resolve(o, ref)
        upstream = upstream_sbom()
        upstream["source"]["metadata"]["imageID"] = TEST_CONFIG
        with self.assertRaises(Rejected):
            registry.resolve(observe_packages(upstream, TEST_CONFIG), TEST_REFERENCE)
        for args in (
            (PREFIX + "server/v3", VERSION + "+dirty"),
            ("golang.org/x/crypto", "v0.59.0"),
            (PREFIX + "api/v3", "(devel)"),
            ([], VERSION),
        ):
            with self.subTest(args=args), self.assertRaises(Rejected):
                registry.validate_coordinate(*args)

    def test_every_row_and_location_is_bound(self):
        o = self.published()
        for i, original in enumerate(o["packages"]):
            for field, value in (
                ("version", "changed"),
                ("paths", original["paths"] + ["/usr/share/licenses/LICENSE"]),
                ("foundBy", "different"),
            ):
                packages = o["packages"].copy()
                packages[i] = {**original, field: value}
                with self.subTest(i=i, field=field), self.assertRaises(Rejected):
                    registry.resolve({**o, "packages": packages}, TEST_REFERENCE)
        packages = o["packages"].copy()
        packages[0] = packages[1]
        with self.assertRaises(Rejected):
            registry.resolve({**o, "packages": packages}, TEST_REFERENCE)

    def test_envelope_binding_and_fixed_source_proof(self):
        o = self.published()
        for change in (
            {"package_count": 154.0},
            {"package_types": {"go-module": 148, "deb": 6.0}},
            {"distro": {"id": "debian", "versionID": "13"}},
            {"scope": "etcd-supplemental"},
            {"status": "pass"},
            {"packages": o["packages"][:-1]},
            {"distro": None},
        ):
            with self.subTest(change=list(change)), self.assertRaises(Rejected):
                registry.resolve({**o, **change}, TEST_REFERENCE)
        with patch.object(registry, "_RECIPE_SHA256", "f" * 64):
            for fn, args in (
                (registry.proof_digest, ()),
                (registry.coordinates, ()),
                (registry.resolve, (o, TEST_REFERENCE)),
            ):
                with self.assertRaisesRegex(Rejected, "proof"):
                    fn(*args)


if __name__ == "__main__":
    unittest.main()
