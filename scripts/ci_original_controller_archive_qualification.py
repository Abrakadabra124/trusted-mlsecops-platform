"""One synthetic freeze, two real controller archives. No hosted job or live services."""

import os
import shutil
import unittest
from functools import partial
from unittest.mock import patch

from mlsecops import ci_transfer, intake_gate
from mlsecops import final_evidence as final
from mlsecops.contracts import digest, read_json
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_isolation_criteria_qualification as rows
from scripts import ci_original_controller as controller
from scripts import m18_criteria as criteria
from scripts import m18_delivery_plan, m18_foundation_plan, m18_isolation_plan, m18_serving_plan
from scripts import m18_intake_retention as retention
from scripts import m18_intake_retention_qualification as archives
from scripts import m18_isolation_retention as lab
from scripts import m18_isolation_retention_qualification as fixtures


class ControllerArchives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        modules = (m18_foundation_plan, m18_isolation_plan, m18_delivery_plan, m18_serving_plan)
        cls.inventory = criteria.merge(module.inventory(criteria.ROOT) for module in modules)
        cls.names = m18_isolation_plan.names(criteria.ROOT)["cases"]
        cls.addClassCleanup(archives.IntakeArchives.doClassCleanups)
        archives.IntakeArchives.setUpClass()

    def setUp(self):
        fx = archives.IntakeArchives()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        # Give each test its own producer root, separate from the shared signed fixture.
        self.root = fx.state.resolve()
        self.state = self.root / ".runtime"
        self.archive = self.state / retention.STORE
        contracts = (f"scripts/{module}.py" for module in intake_gate.CONTRACT_FILES)
        for name in ("policies/m18-foundation-intake.json", *contracts):
            target = self.root / name
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(fx.root / name, target)
        fx.root, fx.state = self.root, self.state
        run = fx.owner["run_owner"]
        source = {k: fx.values[k] for k in producer.transfer.delivery.SOURCE}
        self.enterContext(
            patch.dict(
                os.environ,
                GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
                GITHUB_RUN_ID=str(run["run_id"]),
                GITHUB_RUN_ATTEMPT=str(run["run_attempt"]),
                GITHUB_JOB="producer",
                GITHUB_SHA=source["source_revision"],
            )
        )
        self.owner = {k: fx.owner[k] for k in ("freeze", "freeze_pin", "expected")}
        self.owner["run_owner"] = producer.run_owner()
        plan = dict(
            schema_version=1,
            source_revision=source["source_revision"],
            source_fingerprint=source["source_fingerprint"],
            **self.inventory,
        )
        reports = self.prepare_archives(fx)
        self.args = dict(
            run_owner=self.owner["run_owner"],
            source=source,
            plan=plan,
            isolation_pin=self.write_receipts(fx, reports),
        )
        self.enterContext(patch.object(producer, "hosted"))
        self.fresh = self.enterContext(patch.object(bridge, "_fresh", return_value=(fx.values, 0)))

    def snapshot(self):
        return {p: digest(p.read_bytes()) for p in self.state.rglob("*") if p.is_file()}

    def prepare_archives(self, fx):
        # Expand the short isolation fixture before hashing it. No reader is patched.
        proposal = self.owner["freeze"][isolation.PROPOSAL]
        writer = partial(rows.full_authority, groups=rows.grouped(self.names["M20"]))
        with (
            patch.object(
                fixtures.isolation_gates,
                "required_access_cases",
                return_value=rows.grouped(self.names["M04"]),
            ),
            patch.object(fixtures, "write_json", writer),
        ):
            reports = fixtures.build(self.root, self.state, fx.values, proposal)
        # M21 adopts the same authority-qualification.json as M04 and M20.
        fx.build()
        self.named = self.snapshot()
        self.packet = read_json(self.state / intake.source.CAPTURE)
        lab.capture(
            self.root,
            self.state,
            self.state / lab.STORE,
            pins=reports,
            values=fx.values,
            proposal=proposal,
        )
        return reports

    def write_receipts(self, fx, reports):
        owner = self.owner
        linked = intake._controller_reports(self.state, self.packet, fx.demo)
        self.assertEqual(linked, {g: reports[g] for g in intake.AUTHORITY_FIELDS})
        intake_pin = producer.put(
            self.state,
            intake.RECEIPT,
            dict(
                schema_version=1,
                run_owner=owner["run_owner"],
                source_revision=fx.values["source_revision"],
                demo=owner["freeze"][intake.DEMO],
                pins=fx.pins,
                controller_reports=linked,
                release_ready=False,
            ),
        )
        return producer.put(
            self.state,
            isolation.RECEIPT,
            dict(
                schema_version=1,
                owner=owner,
                reports=reports,
                upstream={g: fx.owner["report_pins"][g] for g in producer.upstream.GATES},
                intake_pin=intake_pin,
                release_ready=False,
            ),
        )

    def capture(self):
        self.assertFalse(self.archive.exists())
        self.assertIsNone(controller.capture(self.root, self.state, **self.args))
        self.fresh.assert_called_with(self.root, self.state, self.owner)
        self.fresh.reset_mock()
        report = self.state / intake.REPORT
        self.assertEqual(final.blob(self.archive, self.named[report]), report.read_bytes())

    def assert_missing_without_repair(self, archive, pin):
        path = archive / producer.transfer.CAS / pin
        path.unlink()
        before = self.snapshot()
        with self.assertRaisesRegex(final.Missing, "^material-missing$"):
            controller.verify(self.root, self.state, **self.args)
        self.assertFalse(path.exists())
        self.assertEqual(self.snapshot(), before)

    def test_missing_archived_readback_is_not_repaired_from_named_source(self):
        self.capture()
        pin = self.packet["artifacts"]["readback"]
        original = self.state / intake.source.PACKETS["readback"]
        self.assertEqual(final.blob(self.archive, pin), original.read_bytes())
        self.assert_missing_without_repair(self.archive, pin)
        self.assertTrue(original.is_file())

    def check_shared_authority_after_cleanup(self, damaged):
        self.capture()
        # Only files present before either archive or receipt was written are removed.
        for path in self.named:
            path.unlink()
        before = self.snapshot()
        self.assertIsNone(controller.verify(self.root, self.state, **self.args))
        self.fresh.assert_called_with(self.root, self.state, self.owner)
        self.assertEqual(self.snapshot(), before)

        pin = self.packet["artifacts"]["authority"]
        self.assertEqual(final.blob(self.archive, pin), final.blob(self.state / lab.STORE, pin))
        self.assert_missing_without_repair(damaged, pin)

    def test_replay_after_cleanup_cannot_borrow_authority_from_isolation(self):
        self.check_shared_authority_after_cleanup(self.archive)

    def test_replay_after_cleanup_cannot_borrow_authority_from_intake(self):
        self.check_shared_authority_after_cleanup(self.state / lab.STORE)
