"""Synthetic join metadata only. No archive bytes, attestations or replay."""

import stat
import unittest
from inspect import Parameter, signature
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import m18_combined_retention as combined
from scripts import m18_join_inputs as inputs
from scripts.m18_all_reports_qualification import GROUPS, tags

STATE = Path(__file__).resolve().parents[1] / ".synthetic-join" / ".runtime"
JOIN = STATE / "evidence/M18-join.json"
STORE = STATE / "m18-join-inputs"
PLAN = digest(b"synthetic plan")
ASSEMBLE = signature(combined.assemble_draft)


def document():
    delivery = combined.transfer.delivery
    common = dict(
        freeze_pin=digest(b"freeze"),
        freeze=tags(delivery.FILES),
        expected=dict(
            source_revision="a" * 40,
            source_fingerprint=digest(b"source"),
            image_id="sha256:" + digest(b"image"),
            **tags(delivery.IDENTITY),
        ),
        run_owner=dict(repository="example/test", run_id=10, run_attempt=1, producer_job="test"),
    )
    storage = digest(b"storage")
    nodes = [dict(namespace=digest(bytes([i])), volume=digest(bytes([i + 3]))) for i in range(3)]
    return dict(
        schema_version=1,
        plan_pin=PLAN,
        serving_owner=dict(
            **common,
            report_pins=tags(GROUPS["serving"]),
            admission_pins=tags(("M13", "M14", "M15")),
            transitions=[
                dict(before=nodes[i], after=nodes[i + 1], source_sql=storage) for i in range(2)
            ],
            consumer_storage_pin=storage,
        ),
        shared_owner=dict(
            **common,
            report_pins=tags(GROUPS["shared"]),
            **tags(("actual_pin", "native_pin")),
        ),
        **tags(
            ("serving_index_pin", "shared_index_pin", "repeat_pin", "promotion_pin", "review_pin")
        ),
        isolation_pins=tags(GROUPS["isolation"]),
        adversarial_pins=tags(GROUPS["adversarial"]),
        security_pins=tags(("index", *combined.security.PIN_FIELDS)),
        intake_pins=tags(combined.intake.FIELDS),
        inventory_pins=tags(combined.inventory.FIELDS),
        canary_pins=tags(combined.canary.FIELDS),
        recovery_pins=tags(combined.recovery.FIELDS),
    )


class JoinInputs(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "socket.socket", "psycopg.connect"):
            self.enterContext(patch(target, side_effect=AssertionError(target)))
        self.doc = document()
        self.dirs = {STATE, JOIN.parent, STORE, *(STORE / name for name in GROUPS)}
        self.entries = dict.fromkeys(self.dirs, stat.S_IFDIR)
        self.entries[JOIN] = stat.S_IFREG
        self.links = 1
        self.junctions = set()

        def lstat(path):
            if path not in self.entries:
                raise FileNotFoundError
            return SimpleNamespace(st_mode=self.entries[path], st_nlink=self.links)

        def read_bytes(path, limit):
            self.assertEqual((path, limit), (JOIN, final.LIMIT))
            return self.raw

        self.enterContext(patch.object(Path, "lstat", lstat))
        self.enterContext(patch.object(Path, "is_junction", lambda p: p in self.junctions))
        self.enterContext(
            patch.object(Path, "is_symlink", lambda p: self.entries.get(p) == stat.S_IFLNK)
        )
        self.enterContext(patch.object(final, "bounded_read", read_bytes))
        self.pinned = self.enterContext(patch.object(final, "pinned", wraps=final.pinned))
        self.enterContext(patch.object(combined.transfer.delivery, "os", SimpleNamespace()))
        self.enterContext(patch.object(combined, "assemble_draft", side_effect=AssertionError))

    def read(self, doc, **changes):
        self.raw = doc if isinstance(doc, bytes) else canonical(doc) + b"\n"
        pins = dict(join_pin=digest(self.raw), plan_pin=PLAN)
        return inputs.read(STATE, **(pins | changes))

    def reject(self, doc, **changes):
        with self.assertRaises(Rejected) as raised:
            self.read(doc, **changes)
        self.assertNotIsInstance(raised.exception, final.Missing)

    def test_external_hashes_precede_any_input(self):
        self.entries.clear()
        for key in ("join_pin", "plan_pin"):
            for bad in (None, 1, "A" * 64, "a" * 63, PLAN + "\n", "../other"):
                with self.subTest(key=key, bad=bad):
                    self.reject(self.doc, **{key: bad})
        self.pinned.assert_not_called()

    def test_changed_bytes_or_foreign_plan_even_before_archives_exist(self):
        del self.entries[STORE]
        self.reject(self.doc, join_pin=digest(canonical(self.doc)))
        self.reject(self.doc, plan_pin=digest(b"foreign"))
        self.reject(dict(self.doc, plan_pin=digest(b"foreign")))

    def test_malformed_json_duplicate_keys_and_strict_version(self):
        for bad in (b"{", b"\xff", b'{"schema_version":1,' + canonical(self.doc)[1:], []):
            self.reject(bad)
        for version in (True, 1.0, "1", 2, None):
            self.reject(dict(self.doc, schema_version=version))

    def test_flat_exact_fields_no_archive_or_root_override(self):
        for name in self.doc:
            with self.subTest(name=name):
                self.reject({k: v for k, v in self.doc.items() if k != name})
                self.reject(self.doc | {name: None})
        for name in (
            "root",
            "extra",
            "join_pin",
            "expected_draft_pin",
            "producer_security_pin",
            "producer_statistical_pin",
            "producer_controller_pins",
            "producer_decision_pin",
            "producer_inventory_pin",
            "producer_join_pin",
            *(r + "_archive" for r in GROUPS),
        ):
            with self.subTest(name=name):
                self.reject(self.doc | {name: "../elsewhere"})
        self.reject(dict(schema_version=1, kwargs=self.doc))

    def test_join_document_cannot_supply_the_operators_producer_receipts(self):
        pins = tags(
            (
                "producer_security_pin",
                "producer_statistical_pin",
                "producer_decision_pin",
                "producer_inventory_pin",
                "producer_join_pin",
            )
        )
        pins["producer_controller_pins"] = tags(("isolation", "intake"))
        self.reject(self.doc | pins)
        for name, pin in pins.items():
            with self.subTest(name=name):
                self.reject(self.doc | {name: pin})
                for group, fields in self.doc.items():
                    if group.endswith(("_pins", "_owner")):
                        self.reject(self.doc | {group: fields | {name: pin}})

    def test_every_group_requires_exact_pins(self):
        for name, value in self.doc.items():
            if name.endswith("_pin"):
                with self.subTest(name=name):
                    self.reject(self.doc | {name: "A" * 64})
            if name.endswith("_pins"):
                with self.subTest(name=name):
                    self.reject(self.doc | {name: list(value)})
                    self.reject(self.doc | {name: dict(value, extra=PLAN)})
                for key in value:
                    with self.subTest(name=name, key=key):
                        partial = value.copy()
                        del partial[key]
                        self.reject(self.doc | {name: partial})
                        self.reject(self.doc | {name: value | {key: "../bad"}})

    def test_owners_match_and_each_satisfies_its_own_contract(self):
        left = self.doc["serving_owner"]
        right = self.doc["shared_owner"]
        self.reject(dict(self.doc, shared_owner=dict(right, freeze_pin=PLAN)))
        for name, owner in (("serving_owner", left), ("shared_owner", right)):
            for field in owner:
                with self.subTest(owner=name, field=field):
                    self.reject(self.doc | {name: owner | {field: None}})
            for gate in owner["report_pins"]:
                reports = owner["report_pins"] | {gate: "Z" * 64}
                self.reject(self.doc | {name: dict(owner, report_pins=reports)})
        for field, value in (
            ("freeze", None),
            ("expected", dict(left["expected"], source_revision="bad")),
            ("run_owner", dict(left["run_owner"], run_attempt=True)),
        ):
            self.reject(
                dict(
                    self.doc,
                    serving_owner=left | {field: value},
                    shared_owner=right | {field: value},
                )
            )

    def test_missing_file_or_any_directory_is_incomplete(self):
        for path in tuple(self.entries):
            with self.subTest(path=path):
                mode = self.entries.pop(path)
                with self.assertRaises((FileNotFoundError, final.Missing)):
                    self.read(self.doc)
                self.entries[path] = mode

    def test_links_and_wrong_types_are_invalid(self):
        for path in self.dirs | {JOIN}:
            with self.subTest(path=path):
                original = self.entries[path]
                self.entries[path] = stat.S_IFLNK
                self.reject(self.doc)
                self.entries[path] = stat.S_IFDIR if path == JOIN else stat.S_IFREG
                self.reject(self.doc)
                self.entries[path] = original
        for path in self.dirs | {STATE.parent}:
            with self.subTest(junction=path):
                self.junctions = {path}
                self.reject(self.doc)
        self.junctions.clear()
        self.links = 2
        self.reject(self.doc)

    def test_complete_kwargs_match_the_assembler_without_running_it(self):
        result = self.read(self.doc)
        self.pinned.assert_called_once_with(JOIN, digest(self.raw))
        expected = {k: v for k, v in self.doc.items() if k != "schema_version"}
        expected.update({role + "_archive": STORE / role for role in GROUPS})
        self.assertEqual(result, expected)
        producers = tags(("producer_security_pin", "producer_statistical_pin"))
        external = {
            "expected_draft_pin",
            "producer_controller_pins",
            "producer_decision_pin",
            "producer_inventory_pin",
            "producer_join_pin",
            *producers,
        }
        self.assertEqual(set(ASSEMBLE.parameters), {"root", *result, *external})
        for name in external:
            self.assertNotIn(name, result)
            self.assertIs(ASSEMBLE.parameters[name].kind, Parameter.KEYWORD_ONLY)
            self.assertIsNone(ASSEMBLE.parameters[name].default)
        ASSEMBLE.bind(STATE.parent, **result)
        ASSEMBLE.bind(STATE.parent, **result, producer_security_pin=digest(b"private proof"))
        ASSEMBLE.bind(STATE.parent, **result, **producers)
        producers["producer_controller_pins"] = tags(("isolation", "intake"))
        ASSEMBLE.bind(STATE.parent, **result, **producers)
        producers["producer_decision_pin"] = digest(b"decision")
        ASSEMBLE.bind(STATE.parent, **result, **producers)
        producers["producer_inventory_pin"] = digest(b"inventory")
        ASSEMBLE.bind(STATE.parent, **result, **producers)
        producers["producer_join_pin"] = digest(self.raw)
        ASSEMBLE.bind(STATE.parent, **result, **producers)
