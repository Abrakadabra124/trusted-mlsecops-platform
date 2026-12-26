"""Offline qualification of the signed journal-tip.bin wire format."""

import secrets
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
from itertools import combinations, permutations
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mlsecops import signing
from mlsecops.contracts import Rejected, canonical, decode, digest
from scripts import ci_campaign_journal as journal
from scripts import ci_campaign_journal_qualification as fixture
from scripts import ci_tip_witness as witness

MAGIC = b"MLSTIP\x01"
KIND = "campaign-journal-tip"
TIP = dict(step=8, asset_id=1007, sha256="a" * 64)
ORIGIN = fixture.PIN | {"name": "ci-origin-123-1", "release_id": 701}
ORIGINALS = dict(
    schema_version=1,
    release_ready=False,
    freeze_pin="1" * 64,
    isolation_pin="2" * 64,
    criteria_sha256="3" * 64,
    offline_pin="4" * 64,
    recovery_pins={
        "M16": dict(report="5" * 64, traffic_packet="6" * 64, rollback_packet="7" * 64),
        "M17": dict(report="8" * 64, recovery_packet="9" * 64),
    },
    bundle_pin="b" * 64,
    security_pin=digest(b"security archive receipt"),
    statistical_pin=digest(b"statistical archive receipt"),
)
ORIGINALS_V2 = ORIGINALS | dict(schema_version=2, decision_pin=digest(b"decision archive receipt"))
ORIGINALS_V3 = ORIGINALS_V2 | dict(
    schema_version=3, inventory_pin=digest(b"inventory archive receipt")
)
RECORD_FIELDS = (
    {},
    {"originals": ORIGINALS},
    {"originals": ORIGINALS_V2},
    {"originals": ORIGINALS_V3},
)


class TipWitnessTests(unittest.TestCase):
    def setUp(self):
        for target in ("socket.getaddrinfo", "socket.socket.connect", "subprocess.Popen"):
            self.enterContext(patch(target, side_effect=AssertionError("offline test")))
        folder = Path(self.enterContext(TemporaryDirectory(dir=Path.cwd())))
        self.signer = folder / "journal.pem"
        self.public = signing.create_key(self.signer)
        self.other = folder / "other.pem"
        self.other_public = signing.create_key(self.other)
        self.key = secrets.token_bytes(32)
        self.inputs = dict(
            journal_release=fixture.PIN,
            origin_release=ORIGIN,
            run_owner=fixture.OWNER,
            source=fixture.SOURCE,
            trusted_public=self.public,
            key=self.key,
        )
        self.binding = dict(
            journal=fixture.PIN,
            origin=ORIGIN,
            run_owner=fixture.OWNER,
            source=fixture.SOURCE,
            trusted_public=self.public,
        )
        self.aad = MAGIC + canonical(self.binding)
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=MAGIC).derive(self.key)
        self.cipher = AESGCM(derived)

    def seal(self, tip=TIP, **changes):
        return witness.seal(tip, key_path=self.signer, **(self.inputs | changes))

    def read(self, raw, **changes):
        return witness.open_witness(raw, **(self.inputs | changes))

    def wrap(self, plain):
        nonce = secrets.token_bytes(12)
        return MAGIC + nonce + self.cipher.encrypt(nonce, plain, self.aad)

    def test_reject_malformed_originals_before_signing_and_after_verification(self):
        recovery = ORIGINALS["recovery_pins"]
        m16, m17 = recovery["M16"], recovery["M17"]
        cases = [
            False,
            [],
            {},
            ORIGINALS | {"schema_version": True},
            ORIGINALS | {"schema_version": 1.0},
            ORIGINALS | {"schema_version": 2},
            ORIGINALS | {"release_ready": 0},
            ORIGINALS | {"release_ready": True},
            ORIGINALS | {"extra": 1},
            ORIGINALS | {"statistical_pin": ORIGINALS["security_pin"]},
            ORIGINALS | {"bundle_pin": m16["report"]},
        ]
        for field, value in ORIGINALS.items():
            cases.append({k: v for k, v in ORIGINALS.items() if k != field})
            if type(value) is str:
                cases.append(ORIGINALS | {field: "A" * 64})
        for invalid in (None, 1, [], "a" * 63, "a" * 65, "g" * 64, "a" * 63 + "\n"):
            cases.append(ORIGINALS | {"freeze_pin": invalid})
        for invalid in (
            None,
            {"M16": m16},
            {"M17": m17},
            recovery | {"M18": {}},
            recovery | {"M16": None},
            recovery | {"M17": []},
            recovery | {"M16": m16 | {"extra": 1}},
            recovery | {"M17": m17 | {"extra": 1}},
            recovery | {"M16": m16 | {"traffic_packet": m16["rollback_packet"]}},
            recovery | {"M17": m17 | {"report": m16["report"]}},
        ):
            cases.append(ORIGINALS | {"recovery_pins": invalid})
        for gate, pins in recovery.items():
            for name in pins:
                missing = {k: v for k, v in pins.items() if k != name}
                for bad in (missing, pins | {name: "X" * 64}):
                    cases.append(ORIGINALS | {"recovery_pins": recovery | {gate: bad}})
        for index, invalid in enumerate(cases):
            with self.subTest(case=index):
                self.assert_originals_refused(invalid)

    def assert_originals_refused(self, invalid):
        with self.assertRaises(Rejected):
            witness.validate_originals(invalid)
        with patch.object(signing, "sign") as sign, self.assertRaises(Rejected):
            self.seal(originals=invalid)
        sign.assert_not_called()
        self.assert_record_refused(dict(binding=self.binding, tip=TIP, originals=invalid))

    def test_each_version_requires_its_own_exact_fields_and_integer_version(self):
        for originals in (ORIGINALS, ORIGINALS_V2, ORIGINALS_V3):
            expected = originals["schema_version"]
            wrong_types = (None, False, True, float(expected), str(expected), [], {})
            with self.subTest(schema=expected):
                for version in (0, 1, 2, 3, 4, *wrong_types):
                    if type(version) is int and version == expected:
                        continue
                    with self.subTest(version=version):
                        self.assert_originals_refused(originals | {"schema_version": version})
                self.check_exact_fields(originals)
        # An inventory receipt alone cannot replace the decision receipt in any schema.
        for version in (1, 2, 3):
            with self.subTest(inventory_only=version):
                self.assert_originals_refused(
                    ORIGINALS
                    | dict(schema_version=version, inventory_pin=ORIGINALS_V3["inventory_pin"])
                )

    def check_exact_fields(self, originals):
        for field in originals:
            with self.subTest(missing=field):
                self.assert_originals_refused({k: v for k, v in originals.items() if k != field})
        for ready in (None, True, 0, "false", [], {}):
            with self.subTest(release_ready=ready):
                self.assert_originals_refused(originals | {"release_ready": ready})
        self.assert_originals_refused(originals | {"extra": digest(b"extra")})
        recovery = originals["recovery_pins"]
        self.assert_originals_refused(originals | {"recovery_pins": recovery | {"M18": {}}})
        for gate, pins in recovery.items():
            with self.subTest(missing=gate):
                invalid = deepcopy(originals)
                del invalid["recovery_pins"][gate]
                self.assert_originals_refused(invalid)
            for field in pins:
                with self.subTest(gate=gate, missing=field):
                    invalid = deepcopy(originals)
                    del invalid["recovery_pins"][gate][field]
                    self.assert_originals_refused(invalid)
            invalid = deepcopy(originals)
            invalid["recovery_pins"][gate]["extra"] = digest(b"extra")
            self.assert_originals_refused(invalid)

    def test_each_version_rejects_invalid_pins_and_every_pair_of_duplicate_pins(self):
        for originals, count in ((ORIGINALS, 12), (ORIGINALS_V2, 13), (ORIGINALS_V3, 14)):
            with self.subTest(schema=originals["schema_version"]):
                self.check_pins(deepcopy(originals), count)

    def check_pins(self, originals, count):
        groups = {"originals": originals, **originals["recovery_pins"]}
        fields = [
            (group, name)
            for group, pins in groups.items()
            for name, value in pins.items()
            if type(value) is str
        ]
        self.assertEqual(len(fields), count)
        malformed = ("A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 63 + "\n")
        for group, name in fields:
            for bad in (None, False, True, 2, 3.0, [], {}, *malformed):
                with (
                    self.subTest(group=group, pin=name, invalid=bad),
                    patch.dict(groups[group], {name: bad}),
                ):
                    self.assert_originals_refused(originals)
        for left, right in combinations(fields, 2):
            group, name = left
            other, field = right
            with (
                self.subTest(left=left, right=right),
                patch.dict(groups[group], {name: groups[other][field]}),
            ):
                self.assert_originals_refused(originals)

    def assert_record_refused(self, record):
        signed = signing.sign(record, KIND, self.signer)
        raw = self.wrap(canonical(signed))
        with self.assertRaises(Rejected):
            witness.open_record(raw, **self.inputs)
        with self.assertRaises(Rejected):
            self.read(raw)

    def test_null_originals_and_record_extensions_are_not_legacy_records(self):
        with self.assertRaises(Rejected):
            witness.validate_originals(None)
        record = dict(binding=self.binding, tip=TIP, originals=ORIGINALS)
        self.assert_record_refused(record | {"originals": None})
        self.assert_record_refused(record | {"extra": True})
        self.assert_record_refused(dict(binding=self.binding, originals=ORIGINALS))
        self.assert_record_refused(dict(tip=TIP, originals=ORIGINALS))

    def test_version_and_inventory_pin_are_only_allowed_inside_originals(self):
        for fields in RECORD_FIELDS:
            record = dict(binding=self.binding, tip=TIP, **fields)
            for name in ("schema_version", "inventory_pin"):
                extra = {name: ORIGINALS_V3[name]}
                with self.subTest(
                    version=fields.get("originals", {}).get("schema_version"), field=name
                ):
                    self.assert_record_refused(record | extra)
                    self.assert_record_refused(record | {"tip": TIP | extra})
                    with self.assertRaises(Rejected):
                        self.seal(TIP | extra, **fields)

    def test_originals_cannot_be_replaced_added_or_stripped_by_the_transfer_key_holder(self):
        legacy = dict(binding=self.binding, tip=TIP)
        record = legacy | {"originals": ORIGINALS}
        changed = record | {"originals": ORIGINALS | {"security_pin": "c" * 64}}
        v2 = legacy | {"originals": ORIGINALS_V2}
        replaced = legacy | {"originals": ORIGINALS_V2 | {"decision_pin": digest(b"other")}}
        v3 = legacy | {"originals": ORIGINALS_V3}
        changed_inventory = v3 | {"originals": ORIGINALS_V3 | {"inventory_pin": digest(b"other")}}
        changed_decision = v3 | {"originals": ORIGINALS_V3 | {"decision_pin": digest(b"other")}}
        for before, after in (
            *permutations((legacy, record, v2, v3), 2),
            (record, changed),
            (v2, replaced),
            (v3, changed_inventory),
            (v3, changed_decision),
        ):
            signed = signing.sign(before, KIND, self.signer)
            altered = signed | {"payload": signing.encode64(canonical(after))}
            raw = self.wrap(canonical(altered))
            with self.assertRaises(Rejected):
                witness.open_record(raw, **self.inputs)
            with self.assertRaises(Rejected):
                self.read(raw)

    def test_originals_require_matching_signed_and_transport_bindings(self):
        foreign = ORIGIN | {"release_id": 777}
        for originals in (ORIGINALS, ORIGINALS_V2, ORIGINALS_V3):
            with self.subTest(version=originals["schema_version"]):
                record = dict(binding=self.binding, tip=TIP, originals=originals)
                self.assert_record_refused(record | {"binding": self.binding | {"origin": foreign}})
                raw = self.seal(originals=originals)
                with self.assertRaises(Rejected):
                    witness.open_record(raw, **(self.inputs | {"origin_release": foreign}))
                other_signed = signing.sign(record, KIND, self.other)
                with self.assertRaises(Rejected):
                    witness.open_record(self.wrap(canonical(other_signed)), **self.inputs)

    def test_validated_originals_are_an_independent_canonical_copy(self):
        for originals in (ORIGINALS, ORIGINALS_V2, ORIGINALS_V3):
            with self.subTest(version=originals["schema_version"]):
                source = dict(reversed(list(originals.items())))
                checked = witness.validate_originals(source)
                self.assertEqual(checked, originals)
                self.assertIsNot(checked, source)
                self.assertIsNot(checked["recovery_pins"], source["recovery_pins"])
                for gate in ("M16", "M17"):
                    self.assertIsNot(checked["recovery_pins"][gate], source["recovery_pins"][gate])
                self.assertEqual(list(checked), list(decode(canonical(originals))))

    def test_v2_round_trip_binds_decision_pin_without_public_output(self):
        self.check_round_trip(ORIGINALS_V2, ("decision_pin",))

    def test_v3_round_trip_binds_decision_and_inventory_pins_without_public_output(self):
        self.check_round_trip(ORIGINALS_V3, ("decision_pin", "inventory_pin"))

    def check_round_trip(self, originals, receipts):
        record = dict(binding=self.binding, tip=TIP, originals=originals)
        expected = canonical(signing.sign(record, KIND, self.signer))
        reordered = dict(reversed(list(originals.items())))
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            first = self.seal(originals=originals)
            second = self.seal(originals=reordered)
            self.assertNotEqual(first, second)
            self.signer.unlink()
            offset = len(MAGIC) + 12
            for raw in (first, second):
                self.assertTrue(raw.startswith(MAGIC))
                self.assertLessEqual(len(raw), 16384)
                for pin in receipts:
                    self.assertNotIn(originals[pin].encode(), raw)
                plain = self.cipher.decrypt(raw[len(MAGIC) : offset], raw[offset:], self.aad)
                self.assertEqual(plain, expected)
                tip, opened = witness.open_record(raw, **self.inputs)
                self.assertEqual((tip, opened), (TIP, originals))
                for pin in receipts:
                    del opened[pin]
                opened["recovery_pins"]["M17"].clear()
                with self.assertRaises(Rejected):
                    witness.open_record(raw, **(self.inputs | {"key": secrets.token_bytes(32)}))
                with self.assertRaises(Rejected):
                    self.read(raw, trusted_public=self.other_public)
                self.assertEqual(witness.open_record(raw, **self.inputs), (TIP, originals))
                self.assertEqual(self.read(raw), TIP)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))

    def test_legacy_signed_bytes_and_new_record_round_trip_without_private_key(self):
        legacy = dict(binding=self.binding, tip=TIP)
        legacy_plain = canonical(signing.sign(legacy, KIND, self.signer))
        current = legacy | {"originals": ORIGINALS}
        current_plain = canonical(signing.sign(current, KIND, self.signer))
        cases = (
            (self.wrap(legacy_plain), legacy_plain, None),
            (self.seal(), legacy_plain, None),
            (self.seal(originals=None), legacy_plain, None),
            (self.seal(originals=ORIGINALS), current_plain, ORIGINALS),
        )
        self.signer.unlink()
        offset = len(MAGIC) + 12
        for raw, expected, originals in cases:
            self.assertTrue(raw.startswith(MAGIC))
            self.assertLessEqual(len(raw), 16384)
            plain = self.cipher.decrypt(raw[len(MAGIC) : offset], raw[offset:], self.aad)
            self.assertEqual(plain, expected)
            self.assertEqual(witness.open_record(raw, **self.inputs), (TIP, originals))
            self.assertEqual(self.read(raw), TIP)

    def test_actual_publisher_tip_survives_without_the_signer(self):
        remote = fixture.JournalAPI()
        params = dict(
            journal=fixture.PIN,
            run_owner=fixture.OWNER,
            source=fixture.SOURCE,
            trusted_public=self.public,
            key=self.key,
        )
        append = journal.publisher(remote, key_path=self.signer, **params)
        tips = [append(row) for row in fixture.workflow_checkpoints(self.other_public)]
        raw = self.seal(tips[-1])
        self.assertNotEqual(raw, self.seal(tips[-1]))
        self.signer.unlink()
        tip = self.read(raw)
        self.assertEqual(tip, dict(step=8, asset_id=1007, sha256=digest(remote.data[1007])))
        self.assertTrue(journal.recover(remote, expected_tip=tip, **params)["complete"])
        self.assertNotIn(tip["sha256"].encode(), raw)
        with self.assertRaises(Rejected):
            self.seal(tips[-2])

    def test_wire_format_signature_and_key_domains(self):
        raw = self.seal()
        self.assertTrue(raw.startswith(MAGIC))
        self.assertLessEqual(len(raw), 16384)
        offset = len(MAGIC) + 12
        nonce, ciphertext = raw[len(MAGIC) : offset], raw[offset:]
        with self.assertRaises(InvalidTag):
            journal._cipher(self.key).decrypt(nonce, ciphertext, self.aad)
        plain = self.cipher.decrypt(nonce, ciphertext, self.aad)
        signed = decode(plain)
        self.assertEqual(plain, canonical(signed))
        record = dict(binding=self.binding, tip=TIP)
        self.assertEqual(signing.verify(signed, KIND, self.public), record)
        self.assertEqual(signing.decode64(signed["payload"]), canonical(record))
        with self.assertRaises(Rejected):
            signing.verify(signed, journal.KIND, self.public)

    def test_only_exact_full_tip_is_accepted_on_either_side(self):
        for bad in (
            None,
            TIP | {"step": 7},
            TIP | {"step": 8.0},
            TIP | {"asset_id": True},
            TIP | {"asset_id": 0},
            TIP | {"asset_id": 2**53},
            TIP | {"sha256": "A" * 64},
            TIP | {"sha256": "a" * 63},
            TIP | {"extra": 1},
            {"step": 8, "sha256": TIP["sha256"]},
        ):
            with self.subTest(tip=bad):
                with self.assertRaises(Rejected):
                    self.seal(bad)
                signed = signing.sign(dict(binding=self.binding, tip=bad), KIND, self.signer)
                with self.assertRaises(Rejected):
                    self.read(self.wrap(canonical(signed)))

    def test_invalid_descriptors_owner_and_keys_are_refused_even_at_seal(self):
        for changes in (
            dict(origin_release=ORIGIN | {"release_id": fixture.PIN["release_id"]}),
            dict(origin_release=ORIGIN | {"repository_id": 1}),
            dict(origin_release=ORIGIN | {"release_id": True}),
            dict(origin_release=ORIGIN | {"name": "ci-origin-123-2"}),
            dict(origin_release=ORIGIN | {"target_commitish": "main"}),
            dict(origin_release=ORIGIN | {"extra": 1}),
            dict(journal_release=ORIGIN, origin_release=fixture.PIN),
            dict(journal_release=fixture.PIN | {"repository_id": 1}),
            dict(run_owner=fixture.OWNER | {"producer_job": "shared"}),
            dict(source=fixture.SOURCE | {"source_revision": "main"}),
            dict(trusted_public=self.other_public),
            dict(trusted_public="?"),
            dict(key=self.key[:-1]),
            dict(key=bytearray(self.key)),
        ):
            with self.subTest(fields=tuple(changes)), self.assertRaises(Rejected):
                self.seal(**changes)

    def test_reader_requires_independent_pins_for_the_same_attempt(self):
        raw = self.seal()
        for changes in (
            dict(journal_release=fixture.PIN | {"name": "ci-journal-other"}),
            dict(journal_release=fixture.PIN | {"release_id": 777}),
            dict(journal_release=fixture.PIN | {"target_commitish": "7" * 40}),
            dict(origin_release=ORIGIN | {"release_id": 777}),
            dict(origin_release=ORIGIN | {"target_commitish": "7" * 40}),
            dict(
                run_owner=fixture.OWNER | {"run_attempt": 2},
                origin_release=ORIGIN | {"name": "ci-origin-123-2"},
            ),
            dict(
                run_owner=fixture.OWNER | {"run_id": 124},
                origin_release=ORIGIN | {"name": "ci-origin-124-1"},
            ),
            dict(source=fixture.SOURCE | {"source_revision": "7" * 40}),
            dict(source=fixture.SOURCE | {"source_fingerprint": "7" * 64}),
            dict(source=fixture.SOURCE | {"image_id": "sha256:" + "7" * 64}),
            dict(run_owner=fixture.OWNER | {"producer_job": "serving"}),
            dict(trusted_public=self.other_public),
            dict(key=secrets.token_bytes(32)),
        ):
            with self.subTest(fields=tuple(changes)), self.assertRaises(Rejected):
                self.read(raw, **changes)

    def test_tampering_truncation_and_size_limits(self):
        raw = self.seal()
        for bad in (
            None,
            bytearray(raw),
            b"",
            MAGIC + bytes(28),
            journal.MAGIC + raw[len(MAGIC) :],
            MAGIC + bytes([raw[len(MAGIC)] ^ 1]) + raw[len(MAGIC) + 1 :],
            raw[:-1],
            raw[:-1] + bytes([raw[-1] ^ 1]),
            raw + b"\x00",
            MAGIC.ljust(16385, b"x"),
        ):
            with self.assertRaises(Rejected):
                self.read(bad)
        with patch.object(witness, "LIMIT", len(raw) - 1), self.assertRaises(Rejected):
            self.seal()

    def test_transfer_key_cannot_authorize_altered_or_foreign_signed_material(self):
        record = dict(binding=self.binding, tip=TIP)
        signed = signing.sign(record, KIND, self.signer)
        changed = record | {"tip": TIP | {"asset_id": 1008}}
        for envelope in (
            signed | {"payload": signing.encode64(canonical(changed))},
            signing.sign(record, KIND, self.other),
            signing.sign(record, journal.KIND, self.signer),
            signing.sign(record | {"unknown": 1}, KIND, self.signer),
            signing.sign(
                record | {"binding": self.binding | {"origin": fixture.PIN}}, KIND, self.signer
            ),
            signed | {"extra": True},
        ):
            with self.assertRaises(Rejected):
                self.read(self.wrap(canonical(envelope)))

    def test_reject_noncanonical_signed_and_encrypted_json(self):
        for fields in RECORD_FIELDS:
            with self.subTest(version=fields.get("originals", {}).get("schema_version")):
                self.check_noncanonical(dict(binding=self.binding, tip=TIP, **fields))

    def check_noncanonical(self, record):
        signed = signing.sign(record, KIND, self.signer)
        private = signing.load_key(self.signer)
        payload = canonical(record)
        member = b'"release_ready":false' if "originals" in record else b'"step":8'
        if "inventory_pin" in record.get("originals", {}):
            member = b'"inventory_pin":' + canonical(record["originals"]["inventory_pin"])
        elif "decision_pin" in record.get("originals", {}):
            member = b'"decision_pin":' + canonical(record["originals"]["decision_pin"])
        duplicate = payload.replace(member, member + b"," + member)
        self.assertNotEqual(duplicate, payload)
        for noncanonical in (payload + b" ", duplicate):
            signature = private.sign(signing.pae(signed["payloadType"], noncanonical))
            altered = signed | {
                "payload": signing.encode64(noncanonical),
                "signatures": [signed["signatures"][0] | {"sig": signing.encode64(signature)}],
            }
            with self.assertRaises(Rejected):
                self.read(self.wrap(canonical(altered)))
        # A 64-byte Ed25519 signature has four unused bits before its final "==".
        signature_text = signed["signatures"][0]["sig"]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        alternate = alphabet[alphabet.index(signature_text[-3]) + 1]
        alias = signature_text[:-3] + alternate + "=="
        self.assertEqual(signing.decode64(alias), signing.decode64(signature_text))
        aliased = signed | {"signatures": [signed["signatures"][0] | {"sig": alias}]}
        for plain in (canonical(signed) + b"\n", canonical(aliased)):
            with self.assertRaises(Rejected):
                self.read(self.wrap(plain))


if __name__ == "__main__":
    unittest.main()
