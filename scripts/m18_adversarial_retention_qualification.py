"""Content-retention contracts using simulated packets, never native attack evidence."""

import copy
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest, now, write_json
from scripts import m18_adversarial_retention as retention

ROOT = Path(__file__).resolve().parents[1]


def fixture_values(*gates):
    keys = ["policy", "source_fingerprint"]
    for gate in gates:
        keys.extend(final.BINDINGS[gate].split())
    return {key: digest(key.encode()) for key in keys} | {"source_revision": "a" * 40}


class AdversarialRetentionContracts(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory()))
        self.archive = self.state / "m18-adversarial-originals"

    def build(self, gate, frozen_values=None, root=ROOT, *, files=None):
        name = retention.NAMES[gate]
        self.campaign = self.state / name / ("c" * 32)
        names = retention.material_names(gate)
        self.campaign.mkdir(parents=True)
        native = {"campaign_id": "c" * 32, "artifact_hashes": {}}
        for filename in sorted(names - {"report.json"}):
            path = self.campaign / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((files or {}).get(filename, canonical({"fixture": filename}) + b"\n"))
            native["artifact_hashes"][filename] = digest(path.read_bytes())
        write_json(self.campaign / "report.json", native)
        write_json(self.state / f"evidence/{name}.json", native)
        manifest = {n: digest((self.campaign / n).read_bytes()) for n in names}
        binding = (files or {}).get(
            "candidate-binding.json",
            canonical({"fixture": "original worker prediction receipt"}) + b"\n",
        )
        (self.campaign / "candidate-binding.json").write_bytes(binding)
        contracts = retention.contract_manifest(root, gate)
        refs = {
            "campaign": digest(
                (self.campaign / "report.json").read_bytes() if gate == "M08" else canonical(native)
            ),
            "primary_materials": digest(canonical(manifest)),
            "contracts": digest(canonical(contracts)),
            "candidate_binding": digest(binding),
        }
        values = fixture_values(gate) if frozen_values is None else frozen_values
        inputs = {key: values[key] for key in ("source_fingerprint", *final.BINDINGS[gate].split())}
        if gate == "M08":
            inputs["source"] = values["source_fingerprint"]
        inputs.update({k: digest(k.encode()) for k in final.OTHER_INPUTS[gate].split()})
        cases = [{"id": k, "status": "pass"} for k in sorted(retention.case_inventory(root, gate))]
        packet = dict(
            status="pass",
            campaign_id="c" * 32,
            cases=cases,
            input_digests=inputs,
            artifact_hashes=refs,
        )
        primary = f"evidence/{name}-gate.json"
        write_json(self.state / primary, packet)
        refs = dict(refs, **{final.PRIMARY[gate]: digest((self.state / primary).read_bytes())})
        report = dict(
            schema_version=1,
            gate=gate,
            profile="local-cpu",
            source_revision=values["source_revision"],
            policy_digest=values["policy"],
            redaction_version=1,
            status="pass",
            exit_code=0,
            source_dirty=False,
            started_at=now(),
            finished_at=now(),
            residual_risks=["Simulated retention fixture only"],
            input_digests=inputs,
            cases=cases,
            metrics={"checks": len(cases)},
            artifact_hashes=refs,
        )
        path = self.state / f"evidence/{gate}.json"
        write_json(path, report)
        return values, report, digest(path.read_bytes())

    def test_explicit_archive_rejects_overlap_aliases_and_other_destinations(self):
        values, _, pin = self.build("M09")
        with patch.object(final, "retain") as store:
            for target in (
                self.state,
                self.state.parent,
                self.state / "evidence/M18-objects",
                self.campaign,
                self.state / "other",
                self.archive / "nested",
                self.state / "evidence" / ".." / self.archive.name,
            ):
                with self.subTest(target=target), self.assertRaises(Rejected):
                    retention.retain(ROOT, self.state, values, "M09", pin, archive=target)
            store.assert_not_called()
        self.assertFalse(self.archive.exists())

    def test_explicit_archive_rejects_linked_components_before_read_or_write(self):
        with (
            patch.object(final, "published_report") as read,
            patch.object(final, "retain") as store,
        ):
            for kind in ("is_symlink", "is_junction"):
                for link in (
                    self.state.parent,
                    self.state,
                    self.archive,
                    self.archive / "evidence",
                    self.archive / "evidence/M18-objects",
                ):
                    with (
                        self.subTest(kind=kind, link=link),
                        patch.object(Path, kind, autospec=True, side_effect=lambda p: p == link),
                        self.assertRaises(Rejected),
                    ):
                        retention.retain(
                            ROOT, self.state, {}, "M09", "a" * 64, archive=self.archive
                        )
            read.assert_not_called()
            store.assert_not_called()

    def test_explicit_archive_validates_originals_before_writing(self):
        values, _, pin = self.build("M09")
        with self.assertRaisesRegex(Rejected, "report-digest"):
            retention.retain(ROOT, self.state, values, "M09", "f" * 64, archive=self.archive)
        (self.campaign / "train.json").write_bytes(b"changed")
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            retention.retain(ROOT, self.state, values, "M09", pin, archive=self.archive)
        self.assertFalse(self.archive.exists())

    def test_explicit_replay_cannot_borrow_a_missing_object_from_state(self):
        values, report, pin = self.build("M09")
        retention.retain(ROOT, self.state, values, "M09", pin)
        binding = report["artifact_hashes"]["candidate_binding"]
        write = final.retain

        def drop_binding(destination, raw):
            return binding if digest(raw) == binding else write(destination, raw)

        with (
            patch.object(final, "retain", side_effect=drop_binding),
            self.assertRaises(final.Missing),
        ):
            retention.retain(ROOT, self.state, values, "M09", pin, archive=self.archive)
        self.assertEqual(final.blob(self.archive, pin), final.blob(self.state, pin))
        self.assertEqual(
            final.blob(self.state, binding), (self.campaign / "candidate-binding.json").read_bytes()
        )

    def test_one_private_archive_replays_both_originals_after_source_removal(self):
        values = fixture_values("M08", "M09")
        retained = {}
        for gate in ("M08", "M09"):
            _, report, pin = self.build(gate, values)
            path = self.state / f"evidence/{gate}.json"
            original = path.read_bytes()
            if gate == "M08":
                write_json(path, dict(report, report_sha256=pin))
            else:
                # An unprojected report must survive byte for byte, including whitespace.
                original += b"\n"
                path.write_bytes(original)
                pin = digest(original)
            published = path.read_bytes()
            with patch.object(retention, "replay", wraps=retention.replay) as replay:
                result = retention.retain(ROOT, self.state, values, gate, pin, archive=self.archive)
                replay.assert_called_once_with(ROOT, self.archive, values, gate, pin)
            self.assertEqual(path.read_bytes(), published)
            self.assertEqual(final.blob(self.archive, pin), original)
            train = (self.campaign / "train.json").read_bytes()
            self.assertEqual(final.blob(self.archive, digest(train)), train)
            retained[gate] = pin, result
            shutil.rmtree(self.campaign)

        self.assertFalse((self.state / "evidence/M18-objects").exists())
        shutil.rmtree(self.state / "evidence")
        for gate, (pin, result) in retained.items():
            with self.subTest(gate=gate):
                self.assertEqual(retention.replay(ROOT, self.archive, values, gate, pin), result)

    def test_native_size_inputs_survive_replay_without_raising_the_document_limit(self):
        # Use the locked 14k training rows and real request layout. No worker or model.
        profile, train, golden, _ = retention.robustness_native.materials(ROOT)
        request = dict(
            action="train",
            train=train,
            seed=profile["training_seed"],
            features=[row["features"] for row in golden],
        )
        files = {
            "train.json": canonical(train) + b"\n",
            "request-0.json": canonical(request) + b"\n",
            "candidate-binding.json": canonical({"fixture": [request]}) + b"\n",
        }
        self.assertTrue(all(len(raw) > final.LIMIT for raw in files.values()))
        values, _, pin = self.build("M09", files=files)
        with self.assertRaisesRegex(Rejected, "artifact_too_large"):
            final.pinned(self.campaign / "train.json", digest(files["train.json"]))
        expected = retention.retain(ROOT, self.state, values, "M09", pin)
        for name, raw in files.items():
            path = self.campaign / name
            path.write_bytes(raw[:-1] + b" ")
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                retention.retain(ROOT, self.state, values, "M09", pin)
            path.write_bytes(raw)
            self.assertEqual(final.blob(self.state, digest(raw)), raw)
        with (self.campaign / "train.json").open("wb") as stream:
            stream.truncate(16 * final.LIMIT + 1)
        with self.assertRaisesRegex(Rejected, "artifact_too_large"):
            retention.retain(ROOT, self.state, values, "M09", pin)
        shutil.rmtree(self.campaign)
        self.assertEqual(retention.replay(ROOT, self.state, values, "M09", pin), expected)

    def test_self_contained_report_replay_after_source_removal(self):
        for gate in retention.NAMES:
            with self.subTest(gate=gate):
                values, report, pin = self.build(gate)
                path = self.state / f"evidence/{gate}.json"
                if gate == "M08":
                    write_json(path, dict(report, report_sha256=pin))
                expected = retention.retain(ROOT, self.state, values, gate, pin)
                path.unlink()
                self.assertEqual(retention.replay(ROOT, self.state, values, gate, pin), expected)
                with self.assertRaises((Rejected, OSError)):
                    retention.replay(ROOT, self.state, values, gate, "a" * 64)
                with self.assertRaises(Rejected):
                    retention.replay(
                        ROOT, self.state, values | {"model_digest": "0" * 64}, gate, pin
                    )
                with self.assertRaises(Rejected):
                    retention.replay(ROOT, self.state, values, "M22", pin)
                (self.state / "evidence/M18-objects" / pin).write_bytes(b"corrupt")
                with self.assertRaises(Rejected):
                    retention.replay(ROOT, self.state, values, gate, pin)

    def test_missing_primary_fails_without_creating_an_archive(self):
        for gate in retention.NAMES:
            with self.subTest(gate=gate):
                values, _, pin = self.build(gate)
                (self.campaign / "train.json").unlink()
                with self.assertRaises((Rejected, OSError)):
                    retention.retain(ROOT, self.state, values, gate, pin)
                self.assertFalse((self.state / "evidence/M18-objects").exists())

    def test_byte_mutation_and_wrong_external_pin_are_rejected(self):
        for gate in retention.NAMES:
            with self.subTest(gate=gate):
                values, _, pin = self.build(gate)
                path = self.campaign / "train.json"
                path.write_bytes(path.read_bytes() + b"\n")
                with self.assertRaises(Rejected):
                    retention.retain(ROOT, self.state, values, gate, pin)
                with self.assertRaises(Rejected):
                    retention.retain(ROOT, self.state, values, gate, "f" * 64)

    def test_offline_replay_survives_deleted_originals_and_detects_archive_corruption(self):
        for gate in retention.NAMES:
            with self.subTest(gate=gate):
                values, report, pin = self.build(gate)
                result = retention.retain(ROOT, self.state, values, gate, pin)
                self.assertEqual(result["primary_files"], 251 if gate == "M08" else 28)
                shutil.rmtree(self.campaign)
                (self.state / f"evidence/{retention.NAMES[gate]}.json").unlink()
                (self.state / f"evidence/{retention.NAMES[gate]}-gate.json").unlink()
                self.assertEqual(retention.verify(ROOT, self.state, values, gate, pin), result)
                path = (
                    self.state
                    / "evidence/M18-objects"
                    / report["artifact_hashes"]["candidate_binding"]
                )
                path.write_bytes(b"changed")
                with self.assertRaises(Rejected):
                    retention.verify(ROOT, self.state, values, gate, pin)

    def test_resealed_different_candidate_and_incomplete_cases_fail(self):
        for gate in retention.NAMES:
            values, report, pin = self.build(gate)
            retention.retain(ROOT, self.state, values, gate, pin)
            for field in (
                "candidate_reference",
                "evaluation_reference",
                "model_digest",
                "candidate_training_input",
            ):
                with self.subTest(gate=gate, field=field):
                    changed = copy.deepcopy(report)
                    changed["input_digests"][field] = "f" * 64
                    path = self.state / f"evidence/{gate}.json"
                    write_json(path, changed)
                    with self.assertRaises(Rejected):
                        retention.verify(ROOT, self.state, values, gate, digest(path.read_bytes()))
            changed = copy.deepcopy(report)
            changed["cases"].pop()
            changed["metrics"]["checks"] -= 1
            write_json(path, changed)
            with self.assertRaises(Rejected):
                retention.verify(ROOT, self.state, values, gate, digest(path.read_bytes()))

    def test_resealed_missing_or_traversing_manifest_does_not_read_outside_campaign(self):
        values, report, _ = self.build("M09")
        path = self.state / "evidence/robustness.json"
        from mlsecops.contracts import read_json

        native = read_json(path)
        native["artifact_hashes"]["../outside.json"] = native["artifact_hashes"].pop("train.json")
        write_json(path, native)
        report["artifact_hashes"]["campaign"] = digest(canonical(native))
        report["artifact_hashes"]["primary_materials"] = digest(
            canonical(native["artifact_hashes"])
        )
        acceptance = self.state / "evidence/M09.json"
        write_json(acceptance, report)
        with self.assertRaises(Rejected):
            retention.retain(ROOT, self.state, values, "M09", digest(acceptance.read_bytes()))

    def test_contract_preimages_equal_existing_producer_digests(self):
        from mlsecops import poisoning_gate, robustness_gate

        for gate, producer in (("M08", poisoning_gate), ("M09", robustness_gate)):
            self.assertEqual(
                digest(canonical(retention.contract_manifest(ROOT, gate))),
                producer.contract_materials(ROOT),
            )


if __name__ == "__main__":
    unittest.main()
