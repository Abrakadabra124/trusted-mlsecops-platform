"""Offline M19 archive replay against the pre-measurement M18 delivery criteria."""

import os
import shutil
import unittest
from pathlib import Path
from tempfile import gettempdir
from unittest.mock import patch

from mlsecops import final_evidence as final
from mlsecops import storage_bootstrap
from mlsecops.contracts import decode, digest, write_json
from scripts import inventory_fleet_evidence_qualification as fleet
from scripts import m18_criteria, m18_delivery_plan
from scripts import m18_inventory_retention as retention

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("primary", "canary", "previous", "independent")


def archive_owner(state, delivered, marker, freeze, runner):
    def store(name, value):
        path = state / name
        write_json(path, value)
        return digest(path.read_bytes())

    workspace = dict(
        product="trusted-mlsecops", schema_version=1, workspace_id=marker["workspace_id"]
    )
    refs = delivered["artifact_hashes"]
    return dict(
        pins=dict(
            report=store("evidence/M19.json", delivered),
            primary=refs["primary"],
            fleet_inputs=refs["fleet_inputs"],
            workspace=store("workspace.json", workspace),
            sql=store("storage.json", marker),
        ),
        values=dict(**delivered["input_digests"], policy=delivered["policy_digest"]),
        freeze=freeze,
        run_owner=dict(run_id=runner["GITHUB_RUN_ID"], run_attempt=runner["GITHUB_RUN_ATTEMPT"]),
    )


class ArchivedJournals(unittest.TestCase):
    def test_each_corrupt_journal_blocks_replay_after_source_removal(self):
        criteria = m18_delivery_plan.inventory(ROOT)

        class Fixture(fleet.FourDeployments):
            pass

        self.addCleanup(Fixture.doClassCleanups)
        Fixture.setUpClass()
        fx = Fixture()
        self.addCleanup(fx.doCleanups)
        self.assertEqual(fx.root.resolve().parent, Path(gettempdir()).resolve())
        self.assertFalse(fx.root.samefile(ROOT))
        self.assertEqual(fx.state.resolve(), fx.root.resolve() / ".runtime")
        plan = dict(**criteria, **fx.owner["source"], rejections={})

        # Reuse the signed delivery setup while its in-memory transports are active.
        # Replace only the fixture's archive checks, leaving capture and replay intact.
        def qualify(delivered, marker, freeze):
            owner = archive_owner(fx.state, delivered, marker, freeze, fx.owner["runner"])
            with (
                patch.dict(os.environ, {}, clear=True),
                patch.object(retention, "materials", return_value={"fixture": "e" * 64}),
                patch.object(storage_bootstrap, "inspect", side_effect=AssertionError),
                patch.object(storage_bootstrap, "validate", side_effect=AssertionError),
            ):
                retention.capture(fx.root, fx.state, **owner)
                archive = (fx.state / retention.STORE).rename(fx.root / retention.STORE)
                shutil.rmtree(fx.state)
                try:
                    self.assertFalse(fx.state.exists())
                    self.check_journals(fx.root, archive, owner, plan)
                    self.assertFalse(fx.state.exists())
                finally:
                    # The fixture restores its input file on exit, after all replays.
                    (fx.state / retention.FILE).parent.mkdir(parents=True, exist_ok=True)

        with patch.object(fx, "check_archived_delivery", side_effect=qualify) as check:
            fx.test_normal_post_cleanup_gate_accepts_only_the_pinned_full_capture()
        check.assert_called_once()

    def check_journals(self, root, archive, owner, plan):
        expected = {"M19": owner["pins"]["report"]}
        self.assertEqual(retention.replay(root, archive, **owner), expected)
        report = decode(final.blob(archive, expected["M19"]))
        self.assertEqual(m18_criteria.compare("M19", report, plan), 14)
        self.assertIs(report["release_ready"], False)
        refs = report["artifact_hashes"]
        self.assertEqual(len(refs), 24)
        journals = {role: refs[role + "_fleet_journal"] for role in ROLES}
        self.assertEqual(len(set(journals.values())), 4)

        for role, pin in journals.items():
            with self.subTest(role=role):
                path = archive / "evidence/M18-objects" / pin
                raw = final.blob(archive, pin)
                damaged = bytearray(raw)
                damaged[-1] ^= 1
                try:
                    path.write_bytes(damaged)
                    with self.assertRaisesRegex(final.Invalid, "^digest-mismatch$"):
                        retention.replay(root, archive, **owner)
                    self.assertEqual(digest(path.read_bytes()), digest(damaged))
                finally:
                    path.write_bytes(raw)
                self.assertEqual(retention.replay(root, archive, **owner), expected)
