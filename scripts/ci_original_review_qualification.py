"""Only synthetic join metadata and an empty review directory. No archive replay."""

import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, digest
from scripts import ci_original_review as review
from scripts import m18_join_inputs_qualification as fixture


def options(root):
    data = fixture.document()
    for key in ("schema_version", "plan_pin", "review_pin"):
        del data[key]
    for role in fixture.GROUPS:
        if role != "review":
            data[role + "_archive"] = root / ".runtime" / role
    producers = ("security", "statistical", "decision", "inventory")
    data.update(fixture.tags(f"producer_{p}_pin" for p in producers))
    data["producer_controller_pins"] = fixture.tags(("isolation", "intake"))
    return data


class ReviewInputs(unittest.TestCase):
    def setUp(self):
        for target in (
            "subprocess.Popen",
            "socket.socket",
            "psycopg.connect",
            "scripts.m18_combined_retention.assemble_draft",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(target)))
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / ".runtime"
        self.path = self.state / "evidence/M18-join.json"
        self.path.parent.mkdir(parents=True)
        self.archive = self.state / "m18-join-inputs/review"
        self.archive.mkdir(parents=True)
        self.options = options(self.root)
        self.doc = fixture.document()
        self.pin = self.write(self.doc)

    def write(self, doc):
        raw = canonical(doc) + b"\n"
        self.path.write_bytes(raw)
        return digest(raw)

    def read(self, **changes):
        args = dict(join_pin=self.pin, plan_pin=fixture.PLAN, options=self.options)
        return review.inputs(self.root, **(args | changes))

    def reject_join(self, doc, reason=""):
        pin = self.write(doc)
        with self.assertRaisesRegex(Rejected, reason) as raised:
            self.read(join_pin=pin)
        self.assertNotIsInstance(raised.exception, final.Missing)

    def test_exact_bytes_plan_version_and_complete_join(self):
        for key in ("join_pin", "plan_pin"):
            for bad in (None, "A" * 64, digest(b"other")):
                with self.subTest(key=key, bad=bad), self.assertRaises(Rejected):
                    self.read(**{key: bad})
        for field in self.doc:
            with self.subTest(field=field):
                self.reject_join({k: v for k, v in self.doc.items() if k != field})
        self.reject_join(dict(self.doc, schema_version=True))
        self.reject_join(dict(self.doc, review_pin=None))
        self.reject_join(dict(self.doc, review_archive="other"))
        self.reject_join(dict(self.doc, producer_inventory_pin=fixture.PLAN))
        self.reject_join(dict(self.doc, plan_pin=self.pin), "join-plan")

    def test_rehashed_foreign_attempt_or_frozen_context_even_if_both_owners_agree(self):
        replacements = dict(
            run_id=11,
            run_attempt=2,
            repository="other/test",
            producer_job="other",
            source_revision="b" * 40,
            image_id="sha256:" + fixture.PLAN,
        )
        for group in ("run_owner", "expected", "freeze"):
            for key in self.doc["serving_owner"][group]:
                with self.subTest(group=group, key=key):
                    doc = fixture.document()
                    for role in ("serving_owner", "shared_owner"):
                        doc[role][group][key] = replacements.get(key, fixture.PLAN)
                    self.reject_join(doc, "review-context")
        doc = fixture.document()
        doc["serving_owner"]["freeze_pin"] = doc["shared_owner"]["freeze_pin"] = fixture.PLAN
        self.reject_join(doc, "review-context")

    def test_each_owner_and_ordered_transitions(self):
        for role in ("serving_owner", "shared_owner"):
            for key, value in self.doc[role].items():
                if key in ("run_owner", "expected", "freeze", "freeze_pin"):
                    continue
                with self.subTest(role=role, key=key):
                    doc = fixture.document()
                    if key == "transitions":
                        doc[role][key].reverse()
                    elif isinstance(value, dict):
                        doc[role][key] = dict.fromkeys(value, fixture.PLAN)
                    else:
                        doc[role][key] = fixture.PLAN
                    self.reject_join(doc)

    def test_canonical_context_before_review_access(self):
        self.archive.rename(self.archive.with_name("other"))
        self.options["serving_owner"]["transitions"].reverse()
        with self.assertRaisesRegex(Rejected, "review-context"):
            self.read()
        # True == 1 in Python. The canonical run context must still differ.
        self.options = options(self.root)
        self.options["shared_owner"]["run_owner"]["run_attempt"] = True
        with self.assertRaisesRegex(Rejected, "review-context"):
            self.read()

    def test_rehashed_indexes_and_every_group_member(self):
        for name, value in self.doc.items():
            if name.endswith("_pin") and name not in ("review_pin", "plan_pin"):
                with self.subTest(name=name):
                    self.reject_join(self.doc | {name: fixture.PLAN}, "review-context")
            if name.endswith("_pins"):
                for key in value:
                    with self.subTest(name=name, key=key):
                        changed = value | {key: fixture.PLAN}
                        self.reject_join(self.doc | {name: changed}, "review-context")

    def test_no_partial_predecessor_or_preloaded_review(self):
        for key in self.options:
            partial = self.options.copy()
            del partial[key]
            for bad in (partial, self.options | {key: None}):
                with self.subTest(key=key), self.assertRaises(Rejected):
                    self.read(options=bad)
        injected = dict(
            review_pin=self.doc["review_pin"],
            review_archive=self.archive,
            review_extra=None,
            producer_join_pin=self.pin,
            plan_pin=fixture.PLAN,
            schema_version=1,
            producer_inventory_pin="invalid",
            producer_decision_pin="invalid",
            producer_controller_pins=dict(isolation=fixture.PLAN),
        )
        for key, value in injected.items():
            with self.subTest(key=key), self.assertRaises(Rejected):
                self.read(options=self.options | {key: value})

    def test_links_rejected_on_both_reads(self):
        pin = self.read()["producer_join_pin"]
        for kind in ("is_symlink", "is_junction"):
            paths = [self.root, self.state, self.path.parent, self.archive.parent, self.archive]
            if kind == "is_symlink":
                paths.append(self.path)
            for path in paths:
                with (
                    self.subTest(kind=kind, path=path),
                    patch.object(Path, kind, lambda p: p == path),
                ):
                    with self.assertRaises(Rejected):
                        self.read()
                    if path not in (self.archive, self.archive.parent):
                        with self.assertRaises(Rejected):
                            review.recheck(self.state, pin)
        (self.root / "alias").hardlink_to(self.path)
        with self.assertRaises(Rejected):
            self.read()
        with self.assertRaises(Rejected):
            review.recheck(self.state, pin)

    def test_missing_review_and_lost_or_changed_join_no_fallback(self):
        pin = self.read()["producer_join_pin"]
        self.archive.rename(self.archive.with_name("other"))
        with self.assertRaises(FileNotFoundError):
            self.read()
        self.path.write_bytes(canonical(self.doc))
        with self.assertRaisesRegex(Rejected, "digest-mismatch"):
            review.recheck(self.state, pin)
        self.path.rename(self.path.with_suffix(".bak"))
        with self.assertRaises((FileNotFoundError, final.Missing)):
            review.recheck(self.state, pin)

    def test_only_review_from_external_join_without_copying_other_roles(self):
        before = deepcopy(self.options)
        external = digest(b"other review")
        pin = self.write(dict(self.doc, review_pin=external))
        result = self.read(join_pin=pin)
        self.assertEqual(
            result, dict(review_pin=external, review_archive=self.archive, producer_join_pin=pin)
        )
        self.assertEqual(self.options, before)
        self.assertIsNone(review.recheck(self.state, result["producer_join_pin"]))
        self.assertEqual(list(self.archive.parent.iterdir()), [self.archive])
        self.assertFalse(list(self.archive.iterdir()))
