import copy
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import psycopg

from mlsecops import release_bundle, serving_runtime, storage
from mlsecops.contracts import Rejected, canonical, decode, digest
from mlsecops.signing import sign, verify
from scripts import material_bundle_qualification as fixtures


def memory_release_objects(client, limits):
    return {ref: storage.get(client, "releases", ref) for ref in limits}


class ReleaseObjectReads(unittest.TestCase):
    def test_missing_extra_duplicate_or_corrupt_result_rejects_whole_read(self):
        first, second, extra = ((digest(raw), raw) for raw in (b"1", b"2", b"3"))
        limits = {first[0]: 1, second[0]: 1}
        with patch.object(storage, "connect") as connect:
            cursor = connect.return_value.__enter__.return_value.execute.return_value
            cursor.fetchall.return_value = [second, first]
            self.assertEqual(storage.get_release_objects("serving", limits), dict([first, second]))
            for rows, reason in (
                ([first], "storage_object_missing"),
                ([first, extra], "storage_object_set_invalid"),
                ([first, second, extra], "storage_object_set_invalid"),
                ([first, second, second], "storage_object_set_invalid"),
                ([first, (second[0], b"3")], "storage_object_integrity_failed"),
                ([first, (second[0], b"")], "storage_object_integrity_failed"),
                ([first, (second[0], b"22")], "release_storage_material_size"),
                ([first, (second[0], None)], "release_storage_material_size"),
            ):
                cursor.fetchall.return_value = rows
                with self.subTest(rows=rows), self.assertRaisesRegex(Rejected, reason):
                    storage.get_release_objects("serving", limits)
            cursor.fetchall.side_effect = psycopg.OperationalError("PRIVATE-SQL-DETAIL")
            with self.assertRaisesRegex(Rejected, "^storage_read_rejected:unavailable$"):
                storage.get_release_objects("serving", limits)

    def test_invalid_requests_are_rejected_before_connecting(self):
        ref = digest(b"1")
        with patch.object(storage, "connect") as connect:
            for limits in ({}, {"invalid": 1}, {ref: True}, {ref: 0}, {ref: storage.MAX_BYTES + 1}):
                with self.subTest(limits=limits), self.assertRaises(Rejected):
                    storage.get_release_objects("serving", limits)
            connect.assert_not_called()


class ReleaseBundleContracts(unittest.TestCase):
    @contextmanager
    def memory_storage(self, values, fail_at=None, wrong_receipt=False):
        writes = []

        def put(client, table, content):
            self.assertEqual((client, table), ("promoter", "releases"))
            writes.append(digest(content))
            if len(writes) == fail_at:
                raise OSError("controlled storage outage")
            values[digest(content)] = content
            return "0" * 64 if wrong_receipt else digest(content)

        def get(client, table, reference):
            self.assertIn(client, ("promoter", "serving"))
            self.assertEqual(table, "releases")
            if reference not in values:
                raise Rejected("storage_object_missing")
            content = values[reference]
            if digest(content) != reference:
                raise Rejected("storage_object_integrity_failed")
            return content

        with (
            patch.object(
                storage,
                "connection_parameters",
                side_effect=lambda client: {"user": "ml_" + client},
            ),
            patch.object(storage, "put", side_effect=put),
            patch.object(storage, "get", side_effect=get),
            patch.object(storage, "get_release_objects", side_effect=memory_release_objects),
        ):
            yield writes

    @classmethod
    def setUpClass(cls):
        fixtures.MaterialBundleContracts.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixtures.MaterialBundleContracts.tearDownClass()

    def setUp(self):
        self.materials = fixtures.MaterialBundleContracts()
        self.materials.setUp()
        self.lock = (Path(__file__).resolve().parents[1] / "uv.lock").read_bytes()
        fixture = self.materials.fixture
        fixture.lineage["inputs"]["uv.lock"] = {
            "sha256": digest(self.lock),
            "bytes": len(self.lock),
        }
        fixture.lineage_id = digest(canonical(fixture.lineage))
        fixture.statement.update(
            lineage_id=fixture.lineage_id,
            lineage_object=fixture.signed("lineage", fixture.lineage, "data-lineage", "curator"),
        )
        fixture.dataset_ref = fixture.signed(
            "manifests", fixture.statement, "stored-dataset", "curator"
        )
        fixture.record["dataset_reference"] = fixture.dataset_ref
        fixture.metadata["lineage_id"] = fixture.lineage_id
        fixture.bound.update(dataset_reference=fixture.dataset_ref, lineage_id=fixture.lineage_id)
        fixture.rebound_candidate()
        self.materials.context.update(
            candidate_reference=fixture.candidate_ref, evaluation_reference=fixture.evaluation_ref
        )
        self.capsule = self.materials.create()
        self.clock = int(time.time())
        self.attributes = {
            "release_id": "1" * 32,
            "sequence": 1,
            "owner": "platform-owner",
            "issued_at": self.clock,
            "expires_at": self.clock + 1800,
            "issuer": "lab-publisher",
        }
        self.arguments = {
            "context": self.materials.context,
            "publisher_public": self.materials.public,
            "expected_serving_image": fixture.expected["image_id"],
            "clock": self.clock,
        }

    def create(self):
        return release_bundle.create(
            self.capsule,
            self.lock,
            self.attributes,
            signing_key=self.materials.key,
            **self.arguments,
        )

    def check(self, package, **changes):
        return release_bundle.verify(package, **{**self.arguments, **changes})

    def test_complete_release_materials_are_bound_but_not_approved(self):
        package = self.create()
        result = self.check(package)
        self.assertEqual(result["model"], self.materials.fixture.model)
        self.assertEqual(result["subject_sha256"], digest(canonical(result["manifest"])))
        self.assertFalse(result["release_ready"])
        self.assertEqual(package, self.create())
        self.assertEqual(set(package["documents"]), set(release_bundle.DOCUMENTS))

    def test_runtime_pin_id_and_material_size_fail_closed(self):
        package = self.create()
        with self.assertRaisesRegex(Rejected, "runtime_pin"):
            self.check(package, expected_serving_image="latest")
        payload = verify(package["envelope"], "model-release", self.materials.public)
        invalid = copy.deepcopy(package)
        invalid["envelope"] = sign(
            {**payload, "release_id": "latest"}, "model-release", self.materials.key
        )
        with self.assertRaisesRegex(Rejected, "invalid_id"):
            self.check(invalid)
        for value in (b"", "not-bytes", b"x" * (1024 * 1024 + 1)):
            invalid = copy.deepcopy(package)
            invalid["documents"]["model-card"] = value
            with self.assertRaisesRegex(Rejected, "material_size"):
                self.check(invalid)

    def test_signed_runtime_profile_matches_one_cpu_one_gib_serving(self):
        package = self.create()
        profile = decode(package["documents"]["runtime-profile"])
        self.assertEqual((profile["cpu_millis"], profile["memory_mib"]), (1000, 1024))
        arguments = serving_runtime.create_arguments(profile["image"], "b" * 32)
        self.assertEqual(
            int(arguments[arguments.index("--cpus") + 1]) * 1000, profile["cpu_millis"]
        )
        self.assertEqual(arguments[arguments.index("--memory") + 1], "1g")
        self.assertEqual(arguments[arguments.index("--memory-swap") + 1], "1g")
        invalid = copy.deepcopy(package)
        invalid["documents"]["runtime-profile"] = canonical(
            {**profile, "cpu_millis": 2000, "memory_mib": 4096}
        )
        payload = verify(package["envelope"], "model-release", self.materials.public)
        payload["materials"]["runtime-profile"] = digest(invalid["documents"]["runtime-profile"])
        invalid["envelope"] = sign(payload, "model-release", self.materials.key)
        with self.assertRaisesRegex(Rejected, "release_material_semantics"):
            self.check(invalid)

    def test_proposal_publication_is_idempotent_and_serving_readback_matches(self):
        package = self.create()
        values = {}
        with self.memory_storage(values):
            reference = release_bundle.publish("promoter", package, **self.arguments)
            before = dict(values)
            materials = self.check(package)["manifest"]["materials"]
            self.assertTrue(set(materials.values()) <= set(values))
            self.assertEqual(
                release_bundle.publish("promoter", package, **self.arguments), reference
            )
            self.assertEqual(values, before)
            self.assertEqual(
                release_bundle.read("serving", reference, **self.arguments), self.check(package)
            )
            for client in ("publisher", "scorer", "serving"):
                with self.assertRaisesRegex(Rejected, "publisher_storage_identity"):
                    release_bundle.publish(client, package, **self.arguments)
            with self.assertRaisesRegex(Rejected, "reader_storage_identity"):
                release_bundle.read("publisher", reference, **self.arguments)

    def test_interrupted_publication_has_no_release_index_and_retry_is_safe(self):
        package = self.create()
        reference = digest(canonical(package["envelope"]))
        values = {}
        with self.memory_storage(values, fail_at=12), self.assertRaises(OSError):
            release_bundle.publish("promoter", package, **self.arguments)
        self.assertNotIn(reference, values)
        with self.memory_storage(values):
            self.assertEqual(
                release_bundle.publish("promoter", package, **self.arguments), reference
            )
            self.assertFalse(
                release_bundle.read("serving", reference, **self.arguments)["release_ready"]
            )

    def test_storage_missing_or_replaced_model_card_is_rejected(self):
        package = self.create()
        values = {}
        with self.memory_storage(values):
            reference = release_bundle.publish("promoter", package, **self.arguments)
            card = digest(package["documents"]["model-card"])
            del values[card]
            with self.assertRaisesRegex(Rejected, "object_missing"):
                release_bundle.read("serving", reference, **self.arguments)
            values[card] = b"swapped"
            with self.assertRaisesRegex(Rejected, "integrity_failed"):
                release_bundle.read("serving", reference, **self.arguments)

    def test_signed_document_digest_cannot_override_material_semantics(self):
        package = self.create()
        manifest = verify(package["envelope"], "model-release", self.materials.public)
        for name in ("model-card", "parameters", "runtime-profile"):
            content = canonical({"claimed": "pass"})
            altered = {
                **package,
                "documents": {**package["documents"], name: content},
                "envelope": sign(
                    {**manifest, "materials": {**manifest["materials"], name: digest(content)}},
                    "model-release",
                    self.materials.key,
                ),
            }
            with (
                self.subTest(document=name),
                self.assertRaisesRegex(Rejected, "material_semantics"),
            ):
                self.check(altered)

    def test_load_reads_two_indexes_then_one_batch_per_call(self):
        package = self.create()
        envelope = canonical(package["envelope"])
        capsule = canonical(package["capsule"]["envelope"])
        objects = {
            digest(raw): raw
            for raw in (*package["capsule"]["objects"].values(), *package["documents"].values())
        }
        self.assertEqual(len(objects), 18)
        for role in ("ml_promoter", "ml_serving"):
            with (
                self.subTest(role=role),
                patch.object(storage, "connection_parameters", return_value={"user": role}),
                patch.object(storage, "connect") as connect,
            ):
                conn = connect.return_value.__enter__.return_value
                cursor = conn.execute.return_value
                cursor.fetchone.side_effect = [(envelope,), (capsule,)]
                cursor.fetchall.return_value = list(reversed(objects.items()))
                loaded = release_bundle.load(
                    role, digest(envelope), publisher_public=self.materials.public
                )
                self.assertEqual(loaded, package)
                self.assertEqual(connect.call_count, 3)
                self.assertEqual(conn.execute.call_count, 3)
                self.assertTrue(all(c.args == (role,) for c in connect.call_args_list))
                ids, sizes = conn.execute.call_args.args[1]
                self.assertCountEqual(ids, objects.keys())
                limits = dict(zip(ids, sizes, strict=True))
                for (_, ref), content in package["capsule"]["objects"].items():
                    self.assertEqual(limits[ref], len(content))
                for content in package["documents"].values():
                    self.assertEqual(
                        limits[digest(content)], release_bundle.release_policy.MAX_DOCUMENT
                    )

    def test_load_checks_declared_size_before_retaining_all_sql_materials(self):
        package = self.create()
        manifest = self.check(package)["manifest"]
        values = {}
        with self.memory_storage(values):
            release_bundle.publish("promoter", package, **self.arguments)
            capsule = verify(
                package["capsule"]["envelope"], "candidate-materials", self.materials.public
            )
            capsule["objects"][0]["bytes"] += 1
            oversized = b"x" * (1024 * 1024 + 1)
            for field, content in (
                ("capsule", canonical(sign(capsule, "candidate-materials", self.materials.key))),
                ("model-card", oversized),
            ):
                reference = digest(content)
                values[reference] = content
                envelope = sign(
                    {**manifest, "materials": {**manifest["materials"], field: reference}},
                    "model-release",
                    self.materials.key,
                )
                outer = canonical(envelope)
                values[digest(outer)] = outer
                with (
                    self.subTest(field=field),
                    self.assertRaisesRegex(Rejected, "storage_material_size"),
                ):
                    release_bundle.load(
                        "serving", digest(outer), publisher_public=self.materials.public
                    )

    def test_storage_receipts_and_post_write_readback_cannot_be_trusted_blindly(self):
        package = self.create()
        with (
            self.memory_storage({}),
            patch.object(release_bundle, "read", return_value={}),
            self.assertRaisesRegex(Rejected, "readback_mismatch"),
        ):
            release_bundle.publish("promoter", package, **self.arguments)
        with (
            self.memory_storage({}),
            patch.object(release_bundle.material_bundle, "publish", return_value="0" * 64),
            patch.object(storage, "put", return_value="0" * 64),
            self.assertRaisesRegex(Rejected, "receipt_mismatch"),
        ):
            release_bundle.publish("promoter", package, **self.arguments)

    def test_signed_alias_swap_wrong_model_document_and_unknown_schema_rejected(self):
        package = self.create()
        for name in release_bundle.DOCUMENTS:
            invalid = copy.deepcopy(package)
            invalid["documents"][name] += b"changed"
            with self.subTest(name=name), self.assertRaises(Rejected):
                self.check(invalid)
        manifest = verify(package["envelope"], "model-release", self.materials.public)
        for field, value in (
            ("schema_version", True),
            ("environment", "production"),
            ("owner", "unknown"),
            ("sequence", 0),
            ("expires_at", self.clock),
            ("serving_image", "sha256:" + "0" * 64),
        ):
            invalid = copy.deepcopy(package)
            invalid["envelope"] = sign(
                {**manifest, field: value}, "model-release", self.materials.key
            )
            with self.subTest(field=field), self.assertRaises(Rejected):
                self.check(invalid)


if __name__ == "__main__":
    unittest.main()
