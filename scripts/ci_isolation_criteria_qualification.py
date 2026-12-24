"""Offline isolation replay against pinned M18 criteria, with synthetic producer files."""

import unittest
from contextlib import redirect_stderr, redirect_stdout
from functools import partial
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, decode, digest, read_json, write_json
from scripts import ci_isolation_criteria as check
from scripts import m18_criteria as criteria
from scripts import m18_delivery_plan, m18_foundation_plan, m18_isolation_plan, m18_serving_plan
from scripts import m18_isolation_retention as isolation
from scripts import m18_isolation_retention_qualification as fixture

ROOT = Path(__file__).resolve().parents[1]


def grouped(rows):
    groups = {}
    for row in rows:
        group, name = row.split(":", 1)
        groups.setdefault(group, set()).add(name)
    return groups


def full_authority(path, packet, *, groups):
    """Expand only the fixture's abbreviated M20 components before it pins their bytes."""

    def case(name):
        return dict(id=name, expected=True, actual=True, status="pass")

    kind = path.stem.removeprefix("M20-")
    if kind in ("protocol", "outputs", "contracts"):
        # Preserve the exact rejection reasons already supplied by the fixture.
        original = {row["id"]: row for row in packet["cases"]}
        packet["cases"] = [original.get(n, case(n)) for n in sorted(groups[kind])]
        if kind == "contracts":
            packet["checks"] = len(packet["cases"])
    elif kind == "authority-qualification":
        rows = packet["cases"]
        index = next(i for i, row in enumerate(rows) if row["id"] == "contracts:one")
        rows[index : index + 1] = [case("contracts:" + n) for n in sorted(groups["contracts"])]
        packet["checks"] = len(rows)
        packet["component_checks"]["contracts"] = len(groups["contracts"])
    elif kind == "M20":
        packet["metrics"]["contracts"] = len(groups["contracts"])
    write_json(path, packet)


class IsolationCriteriaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for target in ("subprocess.Popen", "socket.socket"):
            cls.enterClassContext(patch(target, side_effect=AssertionError(target)))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory())).resolve()
        policy = "policies/m18-foundation-intake.json"
        write_json(cls.root / policy, read_json(ROOT / policy))
        cls.archive = cls.root / ".runtime" / "archive"
        source = dict(source_revision="a" * 40, source_fingerprint=digest(b"source"))
        image = "sha256:" + digest(b"image")
        model, subject, policy_pin = digest(b"model"), digest(b"subject"), digest(b"policy")
        cls.values = dict(
            **source,
            worker_image=image,
            image_id=image,
            dataset_reference=digest(b"dataset"),
            candidate_reference=digest(b"candidate"),
            evaluation_reference=digest(b"evaluation"),
            proposal_reference=digest(b"proposal"),
            model=model,
            model_digest=model,
            model_sha256=model,
            subject_sha256=subject,
            release_subject=subject,
            policy=policy_pin,
            policy_digest=policy_pin,
        )
        cls.proposal = digest(b"original proposal packet")
        modules = (m18_foundation_plan, m18_isolation_plan, m18_delivery_plan, m18_serving_plan)
        inventory = criteria.merge(module.inventory(ROOT) for module in modules)
        cls.plan = dict(schema_version=1, **source, **inventory)
        cls.expected = digest(canonical(cls.plan))
        names = m18_isolation_plan.names(ROOT)["cases"]
        cls.access = grouped(names["M04"])
        cls.archive.parent.mkdir()
        cls.args = cls.retain(cls.archive, partial(full_authority, groups=grouped(names["M20"])))
        cls.pins = cls.args["pins"]

    @classmethod
    def retain(cls, archive, writer=write_json):
        with TemporaryDirectory(dir=archive.parent) as tmp:
            state = Path(tmp)
            # Supply synthetic rows only during construction. Capture and replay run unpatched.
            with (
                patch.object(
                    fixture.isolation_gates, "required_access_cases", return_value=cls.access
                ),
                patch.object(fixture, "write_json", writer),
            ):
                pins = fixture.build(cls.root, state, cls.values, cls.proposal)
            args = dict(pins=pins, values=cls.values, proposal=cls.proposal)
            isolation.capture(cls.root, state, archive, **args)
        return args

    def verify(self, **changes):
        args = self.args | dict(plan=self.plan, expected=self.expected)
        return check.verify(self.root, self.archive, **(args | changes))

    def test_wrong_digest_schema_or_source_stops_before_replay(self):
        with patch.object(isolation, "replay") as replay:
            for pin in ("bad", digest(b"wrong"), digest(canonical(self.plan) + b"\n")):
                with self.subTest(pin=pin), self.assertRaises(Rejected):
                    self.verify(expected=pin)
            for key, value in (
                ("schema_version", True),
                ("source_revision", "b" * 40),
                ("source_fingerprint", digest(b"other")),
            ):
                changed = self.plan | {key: value}
                with self.subTest(key=key), self.assertRaises(Rejected):
                    self.verify(plan=changed, expected=digest(canonical(changed)))
            replay.assert_not_called()

    def test_replay_rejects_foreign_proposal_candidate_and_report_set(self):
        for changes in (
            dict(proposal=digest(b"foreign")),
            dict(values=self.values | dict(candidate_reference=digest(b"other"))),
            dict(pins={"M05": self.pins["M05"]}),
            dict(pins=self.pins | dict(M18=digest(b"extra"))),
            dict(pins=self.pins | dict(M05=self.pins["M04"])),
        ):
            with self.subTest(field=next(iter(changes))), self.assertRaises(Rejected):
                self.verify(**changes)
        with (
            patch.object(isolation, "replay", return_value=self.pins | dict(M05=digest(b"other"))),
            self.assertRaises(Rejected),
        ):
            self.verify()

    def test_each_gate_requires_exact_case_and_artifact_inventories(self):
        for field in ("cases", "artifacts"):
            for gate in isolation.GATES:
                changed = self.plan | {field: self.plan[field] | {gate: digest(b"wrong")}}
                with (
                    self.subTest(field=field, gate=gate),
                    self.assertRaisesRegex(criteria.Mismatch, f"^{gate} criteria-{field}$"),
                ):
                    self.verify(plan=changed, expected=digest(canonical(changed)))

    def test_reduced_authority_fixture_cannot_pass_full_plan(self):
        archive = self.archive.parent / "reduced"
        args = self.retain(archive)
        with self.assertRaisesRegex(criteria.Mismatch, "^M20 criteria-cases$"):
            check.verify(self.root, archive, plan=self.plan, expected=self.expected, **args)

    def test_missing_or_changed_object_after_replay_has_no_fallback(self):
        path = self.archive / "evidence/M18-objects" / self.pins["M05"]
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        with patch.object(isolation, "replay", return_value=self.pins):
            path.write_bytes(final.blob(self.archive, self.pins["M01"]))
            with self.assertRaisesRegex(Rejected, "digest-mismatch"):
                self.verify()
            path.unlink()
            with self.assertRaises(final.Missing):
                self.verify()
            self.assertFalse(path.exists())

    def test_originals_only_repeatable_without_changes_or_output(self):
        def snapshot():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        before = snapshot()
        arguments = canonical([self.args, self.plan])
        with (
            redirect_stdout(StringIO()) as out,
            redirect_stderr(StringIO()) as err,
            patch.object(isolation, "replay", wraps=isolation.replay) as replay,
            patch.object(criteria, "compare", wraps=criteria.compare) as compare,
        ):
            counts = self.verify()
            replay.assert_called_once_with(self.root, self.archive, **self.args)
            self.assertEqual(counts, {"M01": 10, "M04": 764, "M05": 58, "M20": 725})
            self.assertEqual(compare.call_count, 4)
            for gate, pin in self.pins.items():
                compare.assert_any_call(gate, decode(final.blob(self.archive, pin)), self.plan)
            self.assertEqual(self.verify(), counts)
        self.assertEqual(out.getvalue() + err.getvalue(), "")
        self.assertEqual(arguments, canonical([self.args, self.plan]))
        self.assertEqual(snapshot(), before)
