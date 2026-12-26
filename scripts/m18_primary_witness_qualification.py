"""Offline synthetic checks for the M18 primary witness. No archive or release operations."""

import os
import unittest
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import DEFAULT, patch

from mlsecops import final_evidence as final
from mlsecops import signing
from mlsecops.contracts import Rejected, atomic_write, canonical, decode, digest
from scripts import ci_operator_tip as operator
from scripts import ci_primary_draft as draft
from scripts import ci_primary_store_qualification as primary
from scripts import ci_tip_witness_qualification as tips
from scripts import m18_join_inputs as inputs
from scripts import m18_join_inputs_qualification as join

TRANSFER = "CANDIDATE_TRANSFER_KEY"
CONFIG = "CANDIDATE_DRAFT_CONFIG"
FOLDER = "CANDIDATE_TIP_DIRECTORY"


class PrimaryWitness(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory())).resolve()
        # The stock signing fixture normally makes a child of cwd. Redirect only its sandbox.
        fx = self.fx = tips.TipWitnessTests()
        self.addCleanup(fx.doCleanups)
        with patch.object(tips, "TemporaryDirectory", return_value=TemporaryDirectory(dir=base)):
            fx.setUp()
        for target in ("PrivateClient", "PublicClient", "assemble", "private_process"):
            self.enterContext(patch.object(draft, target, side_effect=AssertionError(target)))
        self.root = base / "checkout"
        self.plan = self.root / ".runtime/evidence/M18-plan.json"
        atomic_write(self.plan, b"synthetic plan")
        self.pin = digest(self.plan.read_bytes())
        self.config = base / "draft.json"
        self.path = base / "retained" / operator.FILE
        self.path.parent.mkdir(mode=0o700)
        self.cfg = dict(
            **{field: deepcopy(fx.inputs[field]) for field in operator.FIELDS},
            primary_release=primary.RELEASE | dict(release_id=702),
            receiver_keys=dict(
                shared=dict(job_id=10, public=fx.other_public),
                serving=dict(job_id=11, public=signing.encode64(bytes(range(32)))),
            ),
            expected_jobs=[*sorted(draft.REQUIRED), "access"],
            plan_sha256=self.pin,
        )
        self.write_config(self.cfg)
        self.raw = fx.seal(originals=tips.ORIGINALS_V3)
        atomic_write(self.path, self.raw, mode=0o600)
        doc = join.document()
        common = dict(run_owner=self.cfg["run_owner"], freeze_pin=tips.ORIGINALS_V3["freeze_pin"])
        for role in ("serving_owner", "shared_owner"):
            doc[role].update(common)
            doc[role]["expected"].update(self.cfg["source"])
        state = self.root / ".runtime"
        with patch.object(inputs, "pinned", autospec=True, return_value=(state, canonical(doc))):
            _, args = inputs.metadata(state, join_pin=digest(b"synthetic join"), plan_pin=self.pin)
        self.owner = args["serving_owner"]
        self.private = {
            TRANSFER: signing.encode64(fx.key),
            CONFIG: str(self.config),
            FOLDER: str(self.path.parent),
        }
        self.keep = dict(
            GITHUB_SHA=self.cfg["source"]["source_revision"],
            M18_JOIN_SHA256=digest(b"synthetic join"),
            M18_PLAN_SHA256=self.pin,
            M18_DRAFT_SHA256=digest(b"synthetic draft"),
            M18_INDEX_SHA256=digest(b"synthetic index"),
        )
        self.enterContext(patch.object(os, "environ", self.keep | self.private))
        self.clean = self.enterContext(
            patch.object(final, "clean", autospec=True, side_effect=self.check_source)
        )
        self.real_read = operator.read_record
        self.read = self.enterContext(
            patch.object(operator, "read_record", wraps=self.real_read, spec_set=self.real_read)
        )

    def check_source(self, root, revision, fingerprint):
        self.assertTrue(self.private.keys().isdisjoint(os.environ))
        self.assertEqual(root, self.root)
        self.assertEqual(revision, self.fx.inputs["source"]["source_revision"])
        self.assertEqual(fingerprint, self.fx.inputs["source"]["source_fingerprint"])

    def write_config(self, cfg):
        atomic_write(self.config, canonical(cfg) + b"\n", mode=0o600)

    def opened(self, **changes):
        from scripts.m18_primary_witness import opened

        return opened(self.root, **(dict(plan_pin=self.pin, owner=self.owner) | changes))

    def refuse(self, **changes):
        with self.assertRaises(Rejected), self.opened(**changes):
            self.fail("an invalid input reached the consumer")
        self.assertTrue(self.private.keys().isdisjoint(os.environ))
        for name, value in self.keep.items():
            self.assertEqual(os.environ[name], value)

    @contextmanager
    def reject_change(self):
        # A refusal at entry must not pass a readback test.
        entered = False
        with self.assertRaises(Rejected), self.opened() as (_, originals):
            entered = True
            yield originals
        self.assertTrue(entered)

    def test_no_hosted_run_tokens_or_manual_pins_even_if_empty(self):
        for name in (
            "GITHUB_ACTIONS",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "CANDIDATE_ACCESS_TOKEN",
            "CANDIDATE_PUBLIC_TOKEN",
            "CANDIDATE_STORE_READ",
            "CANDIDATE_STORE_WRITE",
            "CANDIDATE_DECISION_PIN",
            "CANDIDATE_INVENTORY_PIN",
            "CANDIDATE_REVIEW_PIN",
            "M22_REPORT_SHA256",
            *sorted(draft.MANUAL_PINS),
        ):
            with self.subTest(name=name), patch.dict(os.environ, {name: ""}):
                self.refuse()
        self.clean.assert_not_called()
        self.read.assert_not_called()

    def test_pop_all_three_before_failure_or_subprocess(self):
        for name in self.private:
            for value in (None, "", "invalid"):
                with self.subTest(name=name, value=value), patch.dict(os.environ):
                    if value is None:
                        del os.environ[name]
                    else:
                        os.environ[name] = value
                    self.refuse()
        self.clean.assert_not_called()
        self.read.assert_not_called()

    def test_checkout_paths_are_not_external_inputs(self):
        for name, original in ((CONFIG, self.config), (FOLDER, self.path)):
            copy = self.root / name / original.name
            atomic_write(copy, original.read_bytes(), mode=0o600)
            with (
                self.subTest(name=name),
                patch.dict(os.environ, {name: str(copy if name == CONFIG else copy.parent)}),
            ):
                self.refuse()

    def test_exact_bounded_config(self):
        for name in draft.FIELDS:
            with self.subTest(missing=name), patch.dict(os.environ):
                self.write_config({k: v for k, v in self.cfg.items() if k != name})
                self.refuse()
        raw = canonical(self.cfg)
        for bad in (
            raw + b" " * 4096,
            b'{"source":null,' + raw[1:],
            canonical(self.cfg | {"extra": 1}),
        ):
            with self.subTest(size=len(bad)), patch.dict(os.environ):
                atomic_write(self.config, bad, mode=0o600)
                self.refuse()
        self.read.assert_not_called()

    def test_offline_release_job_and_receiver_constraints(self):
        release = self.cfg["primary_release"]
        keys = self.cfg["receiver_keys"]
        shared = keys["shared"]
        for delta in (
            dict(
                primary_release=release | dict(release_id=self.cfg["origin_release"]["release_id"])
            ),
            dict(primary_release=release | dict(release_id=True)),
            dict(primary_release=release | dict(repository_id=1)),
            dict(primary_release=release | dict(name="ci-primary-123-2")),
            dict(primary_release=release | dict(target_commitish="main")),
            dict(primary_release=release | dict(extra=True)),
            dict(expected_jobs=["producer", "serving", "shared"]),
            dict(expected_jobs=[*self.cfg["expected_jobs"], "producer"]),
            dict(receiver_keys=dict(shared=shared)),
            dict(receiver_keys=keys | dict(shared=shared | dict(extra=True))),
            dict(receiver_keys=keys | dict(shared=shared | dict(public="bad"))),
            dict(receiver_keys=keys | dict(shared=shared | dict(job_id=False))),
            dict(receiver_keys=keys | dict(shared=shared | dict(job_id=11))),
            dict(receiver_keys=keys | dict(shared=shared | dict(public=keys["serving"]["public"]))),
        ):
            with self.subTest(field=next(iter(delta))), patch.dict(os.environ):
                self.write_config(self.cfg | delta)
                self.refuse()

    def test_owner_and_external_plan_must_match(self):
        for field, value in (
            ("freeze_pin", digest(b"other freeze")),
            ("run_owner", self.owner["run_owner"] | dict(run_attempt=True)),
            ("run_owner", self.owner["run_owner"] | dict(run_id=124)),
            ("expected", self.owner["expected"] | dict(source_revision="f" * 40)),
            ("expected", self.owner["expected"] | dict(source_fingerprint=digest(b"foreign"))),
            ("expected", self.owner["expected"] | dict(image_id="sha256:" + digest(b"foreign"))),
        ):
            with self.subTest(field=field), patch.dict(os.environ):
                self.refuse(owner=self.owner | {field: value})
        with patch.dict(os.environ):
            self.refuse(plan_pin=digest(b"other plan"))
        self.plan.write_bytes(b"changed")
        self.refuse()

    def test_clean_checkout_required(self):
        self.clean.side_effect = Rejected("checkout-changed")
        self.refuse()

    def test_reject_legacy_and_incomplete_signed_sets(self):
        for originals in (None, tips.ORIGINALS, tips.ORIGINALS_V2):
            with self.subTest(legacy=originals is None), patch.dict(os.environ):
                self.path.write_bytes(self.fx.seal(originals=originals))
                self.refuse()

    def test_reject_corruption_foreign_signature_binding_and_wrong_transfer_key(self):
        for raw in (self.raw[:-1], self.raw + b"\0"):
            with patch.dict(os.environ):
                self.path.write_bytes(raw)
                self.refuse()
        self.path.write_bytes(self.raw)
        with patch.dict(os.environ, {TRANSFER: signing.encode64(bytes(32))}):
            self.refuse()
        for delta in (
            dict(trusted_public=self.fx.other_public),
            dict(journal_release=self.cfg["journal_release"] | dict(release_id=703)),
            dict(origin_release=self.cfg["origin_release"] | dict(release_id=703)),
        ):
            with self.subTest(field=next(iter(delta))), patch.dict(os.environ):
                self.write_config(self.cfg | delta)
                self.refuse()

    def test_transport_alone_does_not_authorize_the_record(self):
        offset = len(tips.MAGIC)
        signed = decode(
            self.fx.cipher.decrypt(
                self.raw[offset : offset + 12], self.raw[offset + 12 :], self.fx.aad
            )
        )
        signed["signatures"][0]["sig"] = signing.encode64(bytes(64))
        self.path.write_bytes(self.fx.wrap(canonical(signed)))
        self.refuse()

    def test_detect_config_byte_change_with_equivalent_json(self):
        with self.reject_change():
            self.config.write_bytes(canonical(self.cfg))

    def test_detect_resealed_identical_fields(self):
        other = self.fx.seal(originals=tips.ORIGINALS_V3)
        self.assertNotEqual(other, self.raw)
        with self.reject_change():
            self.path.write_bytes(other)

    def test_detect_different_parsed_tip_or_pins_even_with_same_bytes(self):
        for field in ("tip", "originals"):
            with self.subTest(field=field), patch.dict(os.environ):
                with self.reject_change():
                    tip = tips.TIP.copy()
                    originals = deepcopy(tips.ORIGINALS_V3)
                    if field == "tip":
                        tip["asset_id"] += 1
                    else:
                        originals["recovery_pins"]["M17"]["report"] = digest(b"changed")
                    self.read.return_value = (tip, originals)
                self.read.return_value = DEFAULT

    def test_detect_mutation_of_returned_nested_pins(self):
        with self.reject_change() as originals:
            originals["recovery_pins"]["M16"]["report"] = digest(b"changed")

    def test_detect_owner_change(self):
        with self.reject_change():
            self.owner["run_owner"]["run_attempt"] += 1

    def test_detect_plan_change(self):
        with self.reject_change():
            self.plan.write_bytes(b"changed")

    def test_consumer_refusal_propagates_without_readback(self):
        with self.assertRaisesRegex(Rejected, "consumer-failed"), self.opened():
            self.path.write_bytes(b"invalid")
            raise Rejected("consumer-failed")
        self.read.assert_called_once()
        self.assertEqual(os.environ, self.keep)

    def test_no_child_if_private_inputs_or_credentials_reappear(self):
        for name in (TRANSFER, "CANDIDATE_STORE_READ"):
            with self.subTest(name=name), patch.dict(os.environ):
                self.clean.reset_mock()
                with self.reject_change():
                    os.environ[name] = ""
                self.clean.assert_called_once()

    def replace_on_read(self, path, raw):
        def replace(*args, **kwargs):
            path.write_bytes(raw)
            return self.real_read(*args, **kwargs)

        self.read.side_effect = replace

    def test_record_swapped_between_byte_snapshot_and_signature_check(self):
        other = self.fx.seal(tips.TIP | dict(asset_id=1008), originals=tips.ORIGINALS_V3)
        self.replace_on_read(self.path, other)
        self.refuse()

    def test_byte_replacement_during_final_signature_check(self):
        other = self.fx.seal(originals=tips.ORIGINALS_V3)
        with self.reject_change():
            self.replace_on_read(self.path, other)

    def test_config_replacement_during_final_signature_check(self):
        with self.reject_change():
            self.replace_on_read(self.config, canonical(self.cfg))

    def test_changed_parsed_config_cannot_reuse_identical_bytes(self):
        from scripts import m18_primary_witness as witness

        def changed(raw, limit):
            cfg = decode(raw, limit)
            cfg["expected_jobs"].append("other")
            return cfg

        with patch.object(witness, "decode", autospec=True, side_effect=decode) as parser:
            with self.reject_change():
                parser.side_effect = changed

    def test_verified_v3_reopens_the_same_external_inputs_after_normal_exit(self):
        self.fx.signer.unlink()
        with self.opened() as (key, originals):
            self.assertTrue(key == self.fx.key)
            self.assertEqual(originals, tips.ORIGINALS_V3)
            self.assertEqual(os.environ, self.keep)
            self.read.assert_called_once_with(self.path.parent, **self.fx.inputs)
            self.clean.assert_called_once()
        self.assertEqual(self.read.call_count, 2)
        self.read.assert_called_with(self.path.parent, **self.fx.inputs)
        self.assertEqual(self.clean.call_count, 2)
        self.assertEqual(os.environ, self.keep)
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertEqual(self.config.read_bytes(), canonical(self.cfg) + b"\n")
        self.assertEqual(list(self.root.rglob("data.dump")), [])


if __name__ == "__main__":
    unittest.main()
