"""Publisher contract on a synthetic prepared workspace and in-memory journal."""

import io
import os
import runpy
import stat
import sys
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import ANY, DEFAULT, Mock, call, patch

from mlsecops import signing
from mlsecops.contracts import Rejected, atomic_write, canonical, digest, write_json
from scripts import ci_campaign_control_qualification as control
from scripts import ci_campaign_journal_qualification as journal
from scripts import ci_campaign_producer as producer
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_operator_tip as operator_tip
from scripts import ci_origin_backup as origin_backup
from scripts import ci_origin_backup_qualification as origins
from scripts import ci_original_controller as controller
from scripts import ci_original_custody as custody
from scripts import ci_original_decisions as decisions
from scripts import ci_original_inventory as inventory
from scripts import ci_original_publish as cli
from scripts import ci_private_assets_qualification as working
from scripts import ci_tip_witness as tip_witness
from scripts import m18_criteria
from scripts import m18_intake_retention_qualification as fixtures

CRITERIA = digest(b"synthetic M18 inventory")
DECISION = digest(b"synthetic M06/M10 receipt")
INVENTORY = digest(b"synthetic M19 measurement")
INVENTORY_ARCHIVE = digest(b"synthetic M19 archive receipt")
SECURITY = digest(b"synthetic M23 receipt")
SECURITY_ARCHIVE = digest(b"synthetic M23 archive receipt")
STATISTICAL_ARCHIVE = digest(b"synthetic M08/M09 archive receipt")
STATISTICAL_RECEIPT = "evidence/ci-original-statistical.private.json"
STATISTICAL_RECORD = dict(receipt="M08/M09")
STATISTICAL = digest(canonical(STATISTICAL_RECORD) + b"\n")
M08 = "evidence/M08.json"
M09 = "evidence/M09.json"
SECURITY_FILE = "evidence/security-input.json"
M02 = "evidence/M02.json"
ORIGIN = journal.PIN | {"release_id": 701, "name": "ci-origin-31-2"}


def recovery_proof():
    return dict(
        recovery_pins=dict(
            M16=dict(
                report=digest(b"M16 report"),
                traffic_packet=digest(b"M16 traffic"),
                rollback_packet=digest(b"M16 rollback"),
            ),
            M17=dict(report=digest(b"M17 report"), recovery_packet=digest(b"M17 recovery")),
        ),
        bundle_pin=digest(b"M16/M17 encrypted bundle"),
    )


class PrivateAPI:
    """Separate working and journal releases on one synthetic private API."""

    def __init__(self):
        self.working = working.StoreAPI()
        self.journal = journal.JournalAPI()
        self.working.sibling = [self.journal.release]

    def backend(self, path):
        if (
            "/releases/700" in path
            or "/releases/assets/" in path
            and int(path.rsplit("/", 1)[-1]) in self.journal.data
        ):
            return self.journal
        return self.working

    def json(self, method, path, **kwargs):
        return self.backend(path).json(method, path, **kwargs)

    def upload(self, path, name, data):
        return self.backend(path).upload(path, name, data)

    def download(self, path, limit):
        return self.backend(path).download(path, limit)


class PublisherTests(unittest.TestCase):
    def setUp(self):
        # A missed fixture must fail closed before any host command or network I/O.
        for target in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect"):
            blocked = self.enterContext(patch(target, side_effect=AssertionError(target)))
            self.addCleanup(blocked.assert_not_called)
        fx = self.fx = control.CampaignControlTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        self.temp = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.temp / "repo"
        state = self.state = self.root / ".runtime"
        tools = state / "bin"
        tools.mkdir(parents=True, mode=0o700)
        for name in cli.install_ci_tools.TOOLS:
            path = tools / name
            path.write_bytes(b"fixture")
            path.chmod(0o755)
        self.enterContext(chdir(self.root))
        private = self.temp / "signer"
        private.mkdir(mode=0o700)
        self.signer = private / "fixture.pem"
        self.public = signing.create_key(self.signer)
        self.image = dict(
            fx.source,
            schema_version=1,
            archive_sha256="0" * 64,
            tar_sha256="1" * 64,
            archive_bytes=100,
            tar_bytes=200,
        )
        self.env = dict(
            GITHUB_JOB="producer",
            GITHUB_WORKSPACE=str(self.root),
            RUNNER_TEMP=str(self.temp),
            GITHUB_REPOSITORY=fx.run["repository"],
            GITHUB_RUN_ID="31",
            GITHUB_RUN_ATTEMPT="2",
            GITHUB_SHA=fx.source["source_revision"],
            PATH=os.defpath,
            CANDIDATE_PUBLIC_TOKEN="public-test",
            CANDIDATE_STORE_WRITE="private-test",
            CANDIDATE_TRANSFER_KEY=signing.encode64(control.KEY),
            SOURCE_IMAGE_RECEIPT=canonical(self.image).decode(),
            CANDIDATE_JOURNAL_RELEASE=canonical(journal.PIN).decode(),
            CANDIDATE_ORIGIN_RELEASE=canonical(ORIGIN).decode(),
            CANDIDATE_JOURNAL_PUBLIC=self.public,
            CANDIDATE_JOURNAL_KEY_FILE=str(self.signer),
            GITHUB_OUTPUT="invalid-public-output",
        )
        self.enterContext(patch.dict(os.environ, self.env, clear=True))
        cli.image.owner_record(self.root, os.environ, create=True)
        marker = self.marker = dict(
            workspace_id=fx.origin["workspace_id"], container_id=fx.origin["container_id"]
        )
        current = self.current = dict(
            workspace=marker["workspace_id"],
            container=marker["container_id"],
            revision=fx.source["source_revision"],
            fingerprint=fx.source["source_fingerprint"],
            run="31",
            attempt="2",
            keys="9" * 64,
        )
        self.enterContext(patch.object(cli.controller_intake, "owner", return_value=current))
        write_json(state / cli.controller_intake.START, dict(owner=current))
        start = digest((state / cli.controller_intake.START).read_bytes())
        write_json(
            state / "evidence/ci-producer-inputs.json",
            dict(workspace=marker["workspace_id"], start=start),
        )
        write_json(
            state / "evidence/storage-bootstrap.json",
            dict(status="ready", container_id=marker["container_id"]),
        )
        refs = {k: k for k in ("dataset_reference", "candidate_reference", "evaluation_reference")}
        write_json(
            state / cli.controller_intake.CAPTURE,
            dict(subject=refs, start=start, release_ready=False),
        )
        write_json(
            state / "storage-demo.json",
            dict(
                candidate={"candidate_reference": refs["candidate_reference"]},
                dataset={"dataset_reference": refs["dataset_reference"]},
                evaluation_reference=refs["evaluation_reference"],
            ),
        )
        cluster = cli.campaign.cluster_owner
        location = state / cluster.WITNESS
        write_json(
            location / "workspace.json",
            dict(product="trusted-mlsecops", schema_version=1, workspace_id=marker["workspace_id"]),
        )
        self.witness_path = location / cluster.recovery.RECORD
        self.witness = dict(
            workspace_id=marker["workspace_id"],
            run_owner=fx.run,
            source=fx.source,
            baseline_empty=True,
            sql=None,
            cluster=dict(observed=True, containers={"old": "original"}),
            cleanup=dict(sql=True, cluster=True),
        )
        write_json(self.witness_path, self.witness)
        self.api = PrivateAPI()
        self.plan = {k: fx.source[k] for k in ("source_revision", "source_fingerprint")}
        self.criteria_pin = digest(canonical(self.plan))
        self.bound = self.enterContext(
            patch.object(m18_criteria, "bound_campaign", return_value=self.plan)
        )
        self.verify = self.enterContext(patch.object(m18_criteria, "verify_campaign_producer"))
        self.controller_capture = self.enterContext(
            patch.object(controller, "capture", autospec=True, return_value=None)
        )
        self.controller_verify = self.enterContext(
            patch.object(controller, "verify", autospec=True, return_value=None)
        )
        self.decisions = self.enterContext(
            patch.object(decisions, "verify", autospec=True, return_value=None)
        )
        self.inventory_start = self.enterContext(
            patch.object(inventory, "start", autospec=True, return_value=INVENTORY)
        )
        self.inventory_finish = self.enterContext(
            patch.object(
                inventory,
                "finish",
                autospec=True,
                return_value=dict(receipt_pin=INVENTORY_ARCHIVE, plan=self.plan),
            )
        )
        self.inventory_recheck = self.enterContext(
            patch.object(inventory, "recheck", autospec=True, return_value=None)
        )
        self.inventory_verify = self.enterContext(
            patch.object(inventory, "verify", autospec=True, return_value=None)
        )

        # The role verifiers above are fixtures. Simulate their bounded CAS reads
        # while still exercising the real producer inventory, signing and readback.
        self.fixture_receipt = "evidence/fixture-archive.private.json"
        receipt_bytes = canonical({"synthetic": True}) + b"\n"
        # These producer mocks have no original measurement receipts. Exercise the
        # actual file checks here, and the full seven-file chain in MediaRoundTrip.
        self.enterContext(
            patch.object(
                custody.receipts,
                "files",
                return_value={self.fixture_receipt: digest(receipt_bytes)},
            )
        )

        def verified_reads(root, state, **kwargs):
            atomic_write(state / self.fixture_receipt, receipt_bytes)
            atomic_write(state / custody.bundle.FILE, b"M16/M17 encrypted bundle")
            for name in custody.STORES:
                archive = state / name
                ref = custody.final.retain(archive, name.encode())
                custody.final.blob(archive, ref)
            return DEFAULT

        self.inventory_verify.side_effect = verified_reads
        self.copies = {}
        self.copy = Mock(side_effect=self.copy_originals)
        self.witness_bytes = None

        def put_witness(api, raw, *, release, checkpoint, run_owner, source):
            self.assertEqual(set(self.copies), set(cli.store.LIMITS))
            self.assertIs(api, self.api)
            self.assertEqual((release, run_owner, source), (ORIGIN, fx.run, fx.source))
            self.assertEqual(checkpoint["storage"]["release_id"], self.api.working.release["id"])
            self.witness_bytes = raw

        self.put_witness = Mock(side_effect=put_witness)
        self.archive = SimpleNamespace(copy_originals=self.copy, put_witness=self.put_witness)
        self.enterContext(patch.dict(sys.modules, {"scripts.ci_origin_backup": self.archive}))
        self.public_api = Mock()
        self.enterContext(patch.object(working, "TAG", "ci-candidate-31-2"))
        self.enterContext(patch.object(working, "REF", "refs/tags/ci-candidate-31-2"))
        self.authorize = self.enterContext(patch.object(cli.campaign.guard, "authorize"))
        self.validate = self.enterContext(
            patch.object(cli.campaign.storage_bootstrap, "validate", return_value=marker)
        )
        self.enterContext(
            patch.object(
                cli.campaign.storage_bootstrap, "inspect", return_value={"State": {"Running": True}}
            )
        )
        self.cluster = self.enterContext(patch.object(cluster, "cleanup"))
        self.stop = self.enterContext(patch.object(cli.campaign.recovery, "stop_owned"))
        self.offline = self.enterContext(
            patch.object(cli.campaign.receipt, "offline_pin", return_value=fx.origin["offline_pin"])
        )
        self.prepare = self.enterContext(
            patch.object(cli.campaign.producer, "prepare", side_effect=self.prepared)
        )
        self.fresh = self.enterContext(
            patch.object(
                cli.campaign.bridge,
                "_fresh",
                return_value=(
                    dict(
                        proposal_issued_at=control.NOW - 10,
                        captured_at=control.NOW - 10,
                        proposal_expires_at=control.NOW + 1600,
                    ),
                    control.NOW,
                ),
            )
        )

    def copy_originals(self, api, *, release, checkpoint, run_owner, source, key):
        self.assertEqual(
            (api, release, run_owner, source, key),
            (self.api, ORIGIN, self.fx.run, self.fx.source, control.KEY),
        )
        self.assertEqual(len(api.journal.uploads), 8)
        pins = checkpoint["storage"]["assets"]
        self.assertEqual(set(pins), set(cli.store.LIMITS))
        for stem, pin in pins.items():
            self.assertNotIn(stem, self.copies)
            self.copies[stem] = cli.store._read(api, stem, pin)
            self.assertEqual(digest(self.copies[stem]), pin["sha256"])

    def prepared(self, root, state, *, key):
        self.assertEqual((root, state, key), (self.root, self.state, control.KEY))
        self.assertEqual(os.environ["PATH"].split(os.pathsep)[0], str(state / "bin"))
        self.assertFalse(any(k.startswith("CANDIDATE_") for k in os.environ))
        self.assertEqual(os.environ["GITHUB_OUTPUT"], os.devnull)
        self.cluster.assert_called_once_with(state)
        self.assertFalse(self.api.working.mutations or self.api.journal.uploads)
        print("private synthetic observation")
        os.write(2, b"private child diagnostic\n")
        return dict(owner=self.fx.owner, reports=self.fx.reports, sealed=self.fx.packets)

    def publish(self, **changes):
        args = dict(
            api=self.api,
            source_api=self.public_api,
            key=control.KEY,
            image_receipt=self.image,
            key_path=self.signer,
            trusted_public=self.public,
            descriptor=journal.PIN,
            origin_release=ORIGIN,
        )
        return cli.publish(self.root, **(args | changes))

    def publish_isolated(self, pin):
        return self.publish(
            isolation_pin=pin,
            criteria_pin=self.criteria_pin,
            security_pin=SECURITY,
            statistical_pin=STATISTICAL,
            decision_pin=DECISION,
        )

    def invoke(self, action="publish"):
        with (
            patch.object(cli, "PrivateClient", return_value=self.api) as writer,
            patch.object(cli, "PublicClient", return_value=self.public_api) as public,
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            code = cli.main([action])
        public.assert_called_once_with("public-test")
        writer.assert_called_once_with("private-test", write=True)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(os.environ["PATH"], os.defpath)
        return code, out.getvalue().splitlines()

    def test_ordinary_publish_refuses_decision_environment(self):
        with patch.object(cli, "private_process", side_effect=AssertionError) as private:
            for value in ("", DECISION):
                with (
                    patch.dict(os.environ, CANDIDATE_DECISION_PIN=value),
                    self.assertRaises(Rejected),
                ):
                    self.publish()
            private.assert_not_called()
        self.prepare.assert_not_called()
        self.decisions.assert_not_called()

    def test_explicit_pin_never_falls_back_to_ordinary_preparation(self):
        with (
            patch.object(cli, "private_process") as private,
            patch.object(cli.journal, "publisher") as writer,
            patch.object(isolation, "resume") as resume,
        ):
            pins = dict(
                isolation_pin="a" * 64,
                criteria_pin=CRITERIA,
                security_pin=SECURITY,
                statistical_pin=STATISTICAL,
                decision_pin=DECISION,
            )
            for changes in (
                dict(decision_pin=DECISION),
                dict(decision_pin=None),
                dict(statistical_pin=STATISTICAL),
                dict(statistical_pin=None),
                *({k: v for k, v in pins.items() if k != missing} for missing in pins),
                *(pins | {a: pins[b]} for a, b in combinations(pins, 2)),
                dict(isolation_pin="a" * 64),
                dict(criteria_pin=CRITERIA),
                dict(security_pin=SECURITY),
                dict(security_pin=None),
                dict(isolation_pin="a" * 64, criteria_pin=CRITERIA),
                dict(isolation_pin="a" * 64, security_pin=SECURITY),
                dict(criteria_pin=CRITERIA, security_pin=SECURITY),
                dict(isolation_pin=SECURITY, criteria_pin=CRITERIA, security_pin=SECURITY),
                dict(isolation_pin=None),
                dict(criteria_pin=None),
                dict(isolation_pin=None, criteria_pin=None),
            ):
                with self.subTest(fields=list(changes)), self.assertRaises(Rejected):
                    self.publish(**changes)
            for value in (
                None,
                False,
                1,
                b"a" * 64,
                "",
                "a" * 63,
                "a" * 65,
                "A" * 64,
                "g" * 64,
                "a" * 64 + "\n",
            ):
                for field in pins:
                    with self.subTest(field=field, value=value), self.assertRaises(Rejected):
                        self.publish(**(pins | {field: value}))
            private.assert_not_called()
            resume.assert_not_called()
            writer.assert_not_called()
        self.prepare.assert_not_called()
        self.decisions.assert_not_called()
        self.stop.assert_not_called()
        self.cluster.assert_not_called()

    def test_cli_refuses_implicit_missing_or_invalid_pin_and_extra_arguments(self):
        both = dict(CANDIDATE_ISOLATION_PIN="a" * 64, M18_CRITERIA_SHA256=CRITERIA)
        previous = dict(both, CANDIDATE_SECURITY_PIN=SECURITY)
        measurements = dict(previous, CANDIDATE_STATISTICAL_PIN=STATISTICAL)
        pins = dict(measurements, CANDIDATE_DECISION_PIN=DECISION)
        for args, changes in (
            (["publish"], dict(CANDIDATE_DECISION_PIN=DECISION)),
            (["publish"], dict(CANDIDATE_DECISION_PIN="")),
            (["publish-isolated"], measurements),
            *(
                (["publish-isolated"], dict(pins, CANDIDATE_DECISION_PIN=value))
                for value in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, DECISION + "\n")
            ),
            *((["publish-isolated"], pins | {a: pins[b]}) for a, b in combinations(pins, 2)),
            (["publish"], dict(CANDIDATE_STATISTICAL_PIN=STATISTICAL)),
            (["publish"], dict(CANDIDATE_STATISTICAL_PIN="")),
            (["publish-isolated"], previous),
            (["publish-isolated"], dict(both, CANDIDATE_STATISTICAL_PIN=STATISTICAL)),
            *(
                (["publish-isolated"], dict(pins, CANDIDATE_STATISTICAL_PIN=value))
                for value in (
                    "",
                    "a" * 63,
                    "a" * 65,
                    "A" * 64,
                    "g" * 64,
                    STATISTICAL + "\n",
                    SECURITY,
                    "a" * 64,
                )
            ),
            (["publish"], dict(CANDIDATE_SECURITY_PIN=SECURITY)),
            (["publish"], dict(CANDIDATE_SECURITY_PIN="")),
            (["publish-isolated"], both),
            (["publish-isolated"], dict(pins, CANDIDATE_SECURITY_PIN="a" * 64)),
            (
                ["publish-isolated"],
                dict(CANDIDATE_SECURITY_PIN=SECURITY, M18_CRITERIA_SHA256=CRITERIA),
            ),
            (
                ["publish-isolated"],
                dict(CANDIDATE_SECURITY_PIN=SECURITY, CANDIDATE_ISOLATION_PIN="a" * 64),
            ),
            *(
                (["publish-isolated"], dict(pins, CANDIDATE_SECURITY_PIN=value))
                for value in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, SECURITY + "\n")
            ),
            (["publish"], dict(M18_CRITERIA_SHA256=CRITERIA)),
            (["publish"], dict(M18_CRITERIA_SHA256="")),
            (["publish"], both),
            (["publish"], dict(CANDIDATE_ISOLATION_PIN="a" * 64)),
            (["publish"], dict(CANDIDATE_ISOLATION_PIN="")),
            (["publish-isolated"], {}),
            (["publish-isolated"], dict(M05_ORIGINAL_RECEIPT="a" * 64)),
            (["publish-isolated"], dict(CANDIDATE_ISOLATION_PIN="a" * 64)),
            (["publish-isolated"], dict(M18_CRITERIA_SHA256=CRITERIA)),
            (["publish-isolated"], dict(pins, CANDIDATE_ISOLATION_PIN="")),
            (["publish-isolated"], dict(pins, CANDIDATE_ISOLATION_PIN="A" * 64)),
            *(
                (["publish-isolated"], dict(pins, M18_CRITERIA_SHA256=value))
                for value in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, CRITERIA + "\n")
            ),
            (["publish-isolated", "a" * 64], pins),
        ):
            with (
                self.subTest(args=args, fields=list(changes)),
                patch.dict(os.environ, changes),
                patch.object(cli, "publish") as publish,
                patch.object(cli, "PrivateClient") as writer,
                patch.object(cli, "PublicClient") as reader,
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(cli.main(args), 1)
                self.assertEqual(
                    (out.getvalue(), err.getvalue()), ("original_publish=refused\n", "")
                )
                publish.assert_not_called()
                writer.assert_not_called()
                reader.assert_not_called()
                if args == ["publish"]:
                    for name, value in changes.items():
                        self.assertEqual(os.environ[name], value)

    def isolation(self):
        """Real controller records and receipt readers, synthetic freeze and packet export."""
        from scripts import ci_original_security as security

        state, owner = self.state, self.fx.owner
        expected, freeze = owner["expected"], owner["freeze"]
        policy = {"environment": "local-cpu"}
        write_json(self.root / "policies/local-cpu.json", policy)
        values = dict(
            **expected,
            worker_image=expected["image_id"],
            dataset_reference=digest(b"dataset"),
            model=expected["model_sha256"],
            policy=digest(canonical(policy)),
            trust=digest(b"trust"),
            data_lock=digest(b"lock"),
        )
        metadata = dict(
            **self.fx.source, model_digest=values["model"], policy_digest=values["policy"]
        )
        candidate = expected["candidate_reference"]
        fixture = fixtures.IntakeArchives()
        fixture.root, fixture.state = Path(__file__).resolve().parents[1], state
        fixture.owner, fixture.values = owner, values
        fixture.demo = dict(
            candidate=dict(candidate_reference=candidate, metadata=metadata),
            dataset=dict(dataset_reference=values["dataset_reference"]),
            evaluation_reference=expected["evaluation_reference"],
            evaluation=dict(candidate_reference=candidate, holdout_access=dict(slot=1)),
        )
        freeze[intake.DEMO] = fixture.put(intake.DEMO, fixture.demo)
        self.current["keys"] = fixture.put("trusted-keys.json", dict(fixture=True))
        freeze["trusted-keys.json"] = self.current["keys"]
        freeze["storage-trust.json"] = fixture.put("storage-trust.json", dict(fixture="trust"))
        freeze[isolation.PROPOSAL] = fixture.put(isolation.PROPOSAL, dict(campaign_id="e" * 32))
        owner["freeze_pin"] = fixture.put(
            producer.transfer.RECEIPT, dict(schema_version=1, freeze=freeze, **self.fx.source)
        )
        fixture.fx = SimpleNamespace(freeze=freeze)

        def put(name, packet):
            if name == intake.source.START:
                packet["owner"] = self.current.copy()
            return producer.put(state, name, packet)

        with patch.object(fixture, "put", side_effect=put):
            fixture.build()
        put(intake.INPUTS, dict(start=fixture.pins["start"], workspace=self.current["workspace"]))
        reports = {g: put(f"evidence/{g}.json", dict(gate=g)) for g in ("M01", "M04", "M20")}
        self.intake = dict(
            schema_version=1,
            run_owner=self.fx.run,
            source_revision=expected["source_revision"],
            demo=freeze[intake.DEMO],
            pins=fixture.pins,
            controller_reports={g: reports[g] for g in intake.AUTHORITY_FIELDS},
            release_ready=False,
        )
        reports["M05"] = put(
            isolation.REPORT,
            dict(
                gate="M05",
                profile="local-cpu",
                status="pass",
                exit_code=0,
                source_dirty=False,
                source_revision=expected["source_revision"],
                policy_digest=values["policy"],
                input_digests=dict(**values, proposal_packet=freeze[isolation.PROPOSAL]),
                cases=[dict(id="synthetic", status="pass", expected=True, actual=True)],
            ),
        )
        upstream = {g: put(f"evidence/{g}.json", dict(gate=g)) for g in ("M02", "M03", "M07")}
        self.fx.reports.update(upstream)
        self.receipt = dict(
            schema_version=1,
            owner=owner,
            intake_pin=put(intake.RECEIPT, self.intake),
            reports=reports,
            upstream=upstream,
            release_ready=False,
        )
        (state / producer.CLAIM).mkdir()
        self.enterContext(patch.object(producer, "_sole_proposal"))
        self.enterContext(patch.object(producer, "hosted"))
        self.enterContext(patch.object(producer, "source", return_value=self.fx.source))
        self.enterContext(patch.object(producer, "_check_packets"))
        self.enterContext(
            patch.object(
                producer, "_pack", side_effect=lambda r, s, o, k: self.prepared(r, s, key=k)
            )
        )
        self.isolated = self.enterContext(
            patch.object(producer, "prepare_from_isolation", wraps=producer.prepare_from_isolation)
        )
        campaign = cli.campaign
        self.capture = self.enterContext(
            patch.object(
                campaign, "capture_recovery", create=True, return_value=digest(b"M16/M17 receipt")
            )
        )
        self.verify_recovery = self.enterContext(
            patch.object(
                campaign, "verify_recovery", side_effect=[recovery_proof(), recovery_proof()]
            )
        )
        self.handoff = self.enterContext(
            patch.object(campaign.handoff, "publish", wraps=campaign.handoff.publish)
        )
        self.security_files = {
            SECURITY_FILE: put(SECURITY_FILE, dict(source="synthetic")),
            "security-receipt.json": put("security-receipt.json", dict(receipt="synthetic")),
        }
        self.preflight = self.enterContext(
            patch.object(security, "preflight", return_value=self.security_files)
        )
        self.finish = self.enterContext(
            patch.object(
                security, "finish", return_value=dict(plan=self.plan, receipt_pin=SECURITY_ARCHIVE)
            )
        )
        self.recheck = self.enterContext(patch.object(security, "recheck", return_value=None))
        self.statistical_files = {
            STATISTICAL_RECEIPT: put(STATISTICAL_RECEIPT, STATISTICAL_RECORD),
            M08: put(M08, dict(gate="M08")),
            M09: put(M09, dict(gate="M09")),
        }
        from scripts import ci_original_statistical as statistical

        self.statistical_capture = self.enterContext(
            patch.object(
                statistical,
                "capture",
                autospec=True,
                return_value=dict(plan=self.plan, receipt_pin=STATISTICAL_ARCHIVE),
            )
        )
        self.statistical_read = self.enterContext(
            patch.object(statistical, "recheck", autospec=True)
        )
        self.statistical = self.enterContext(
            patch.object(
                statistical, "preflight", autospec=True, return_value=self.statistical_files
            )
        )
        self.addCleanup(self.prepare.assert_not_called)
        return put(isolation.RECEIPT, self.receipt)

    def isolated_env(self, pin):
        os.environ.update(
            CANDIDATE_ISOLATION_PIN=pin,
            M18_CRITERIA_SHA256=self.criteria_pin,
            CANDIDATE_SECURITY_PIN=SECURITY,
            CANDIDATE_STATISTICAL_PIN=STATISTICAL,
            CANDIDATE_DECISION_PIN=DECISION,
        )

    def assert_no_inventory(self):
        self.inventory_start.assert_not_called()
        self.inventory_finish.assert_not_called()
        self.inventory_recheck.assert_not_called()
        self.inventory_verify.assert_not_called()

    def refuse_before_store(self, pin):
        with (
            patch.object(cli.journal, "publisher") as writer,
            patch.object(self.api, "backend") as store,
            self.assertRaises(Rejected),
        ):
            self.publish_isolated(pin)
        store.assert_not_called()
        writer.assert_not_called()
        self.controller_capture.assert_not_called()
        self.controller_verify.assert_not_called()
        self.decisions.assert_not_called()
        self.assert_no_inventory()
        self.assertFalse((self.state / "ci-original-publish-claim").exists())
        self.isolated.assert_not_called()
        self.finish.assert_not_called()
        self.recheck.assert_not_called()
        self.capture.assert_not_called()
        self.verify_recovery.assert_not_called()
        self.handoff.assert_not_called()
        self.stop.assert_not_called()
        self.cluster.assert_not_called()

    def assert_criteria_checked(self, pin):
        self.bound.assert_called_once_with(
            self.root, expected=self.criteria_pin, source=self.fx.source
        )
        owner = self.fx.owner
        reports = self.receipt["reports"] | self.receipt["upstream"]
        originals = {
            **owner["freeze"],
            producer.transfer.RECEIPT: owner["freeze_pin"],
            isolation.RECEIPT: pin,
            intake.RECEIPT: self.receipt["intake_pin"],
            intake.source.START: self.intake["pins"]["start"],
            intake.source.CAPTURE: self.intake["pins"]["capture"],
            intake.REPORT: self.intake["pins"]["report"],
            **{f"evidence/{gate}.json": value for gate, value in reports.items()},
        }
        self.verify.assert_called_once_with(self.state, originals, self.plan)
        self.assertIs(self.verify.call_args.args[2], self.plan)

    def test_unbound_criteria_refuse_before_journal_or_store(self):
        pin = self.isolation()
        self.bound.side_effect = Rejected("wrong source or criteria")
        with patch.object(cli.journal, "_binding") as binding:
            self.refuse_before_store(pin)
        binding.assert_not_called()
        self.bound.assert_called_once_with(
            self.root, expected=self.criteria_pin, source=self.fx.source
        )
        self.verify.assert_not_called()

    def test_mismatched_originals_refuse_before_journal_or_store(self):
        pin = self.isolation()
        self.verify.side_effect = Rejected("criteria mismatch")
        with patch.object(cli.journal, "_binding") as binding:
            self.refuse_before_store(pin)
        binding.assert_not_called()
        self.assert_criteria_checked(pin)
        self.preflight.assert_not_called()

    def test_security_preflight_failure_is_private_and_precedes_claim(self):
        pin = self.isolation()
        self.isolated_env(pin)
        self.preflight.side_effect = Rejected(SECURITY)
        with patch.object(self.api, "backend") as store:
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.assert_criteria_checked(pin)
        self.preflight.assert_called_once_with(
            self.root,
            self.state,
            isolation_pin=pin,
            security_pin=SECURITY,
            run_owner=self.fx.run,
            source=self.fx.source,
        )
        self.statistical.assert_not_called()
        self.validate.assert_not_called()
        store.assert_not_called()
        self.assertFalse((self.state / "ci-original-publish-claim").exists())
        self.stop.assert_not_called()
        self.cluster.assert_not_called()

    def test_security_preflight_requires_new_disjoint_pinned_files(self):
        pin = self.isolation()
        original = self.receipt["upstream"]["M02"]
        private_pin = self.security_files[SECURITY_FILE]
        for files in (
            None,
            [],
            {},
            [(SECURITY_FILE, private_pin)],
            {M02: original},
            {M02: SECURITY},
            {"evidence/./M02.json": original},
            self.security_files | {"./" + SECURITY_FILE: private_pin},
            {None: private_pin},
            {"": private_pin},
            {".": private_pin},
            {"../escape": private_pin},
            {str(self.state / SECURITY_FILE): private_pin},
            {SECURITY_FILE: None},
            {SECURITY_FILE: "a" * 63},
            {SECURITY_FILE: "a" * 64},
            {"missing.json": private_pin},
        ):
            with self.subTest(files=files):
                self.preflight.return_value = files
                self.refuse_before_store(pin)

    def assert_statistical_checked(self, pin):
        self.statistical.assert_called_once_with(
            self.root,
            self.state,
            isolation_pin=pin,
            statistical_pin=STATISTICAL,
            run_owner=self.fx.run,
            source=self.fx.source,
            plan=self.plan,
        )
        self.assertIs(self.statistical.call_args.kwargs["plan"], self.plan)

    def test_statistical_preflight_refusal_is_private_and_precedes_claim(self):
        pin = self.isolation()
        self.isolated_env(pin)
        self.statistical.side_effect = Rejected(STATISTICAL)
        with (
            patch.object(self.api, "backend") as store,
            patch.object(cli.journal, "_binding") as binding,
        ):
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.assert_criteria_checked(pin)
        self.preflight.assert_called_once()
        self.assert_statistical_checked(pin)
        self.assertNotIn("CANDIDATE_STATISTICAL_PIN", os.environ)
        binding.assert_not_called()
        self.validate.assert_not_called()
        store.assert_not_called()
        self.assertFalse((self.state / "ci-original-publish-claim").exists())
        self.cluster.assert_not_called()
        self.stop.assert_not_called()

    def test_statistical_preflight_requires_exact_disjoint_files(self):
        pin = self.isolation()
        files = self.statistical_files
        for invalid in (
            None,
            list(files),
            {},
            *({k: v for k, v in files.items() if k != missing} for missing in files),
            files | {"evidence/extra.json": producer.put(self.state, "evidence/extra.json", {})},
            {
                STATISTICAL_RECEIPT: STATISTICAL,
                M08: files[M08],
                M02: self.receipt["upstream"]["M02"],
            },
            files | {M08: "A" * 64},
            files | {M09: None},
        ):
            with self.subTest(files=invalid), patch.object(cli.journal, "_binding") as binding:
                self.statistical.return_value = invalid
                self.refuse_before_store(pin)
                binding.assert_not_called()
        self.statistical.return_value = files
        self.security_files[M09] = files[M09]
        with patch.object(cli.journal, "_binding") as binding:
            self.refuse_before_store(pin)
            binding.assert_not_called()

    def test_statistical_preflight_rejects_mismatched_bytes_before_journal(self):
        pin = self.isolation()
        for name in self.statistical_files:
            with self.subTest(name=name):
                self.statistical.return_value = self.statistical_files | {name: "0" * 64}
                self.refuse_before_store(pin)

    def test_statistical_preflight_cannot_repin_a_replaced_receipt(self):
        pin = self.isolation()
        self.statistical_files[STATISTICAL_RECEIPT] = producer.put(
            self.state, STATISTICAL_RECEIPT, dict(receipt="different attempt")
        )
        with patch.object(cli.journal, "_binding") as binding:
            self.refuse_before_store(pin)
        self.assert_statistical_checked(pin)
        binding.assert_not_called()

    def test_prepared_readback_cannot_substitute_statistical_receipt(self):
        self.refuse_prepared_substitution(STATISTICAL_RECEIPT)

    def test_prepared_readback_cannot_substitute_m08(self):
        self.refuse_prepared_substitution(M08)

    def test_journal_preflight_cannot_substitute_m09(self):
        self.refuse_journal_substitution(M09)

    def test_prepared_readback_cannot_substitute_security_inputs(self):
        self.refuse_prepared_substitution(SECURITY_FILE)

    def test_journal_preflight_cannot_substitute_security_receipt(self):
        self.refuse_journal_substitution("security-receipt.json")

    def test_missing_or_replaced_m02_pin_refused_before_journal(self):
        self.isolation()
        del self.receipt["upstream"]["M02"]
        for upstream in (self.receipt["upstream"], self.receipt["upstream"] | {"M02": "0" * 64}):
            with (
                self.subTest(fields=list(upstream)),
                patch.object(cli.journal, "_binding") as binding,
            ):
                pin = producer.put(
                    self.state, isolation.RECEIPT, self.receipt | dict(upstream=upstream)
                )
                self.refuse_before_store(pin)
                binding.assert_not_called()
                self.verify.assert_not_called()

    def test_criteria_cannot_overwrite_a_frozen_pin(self):
        self.isolation()
        self.fx.owner["freeze"][M02] = "0" * 64
        pin = producer.put(self.state, isolation.RECEIPT, self.receipt)
        self.refuse_before_store(pin)
        self.verify.assert_not_called()

    def test_cli_criteria_mismatch_does_not_disclose_the_pin(self):
        pin = self.isolation()
        self.isolated_env(pin)
        self.verify.side_effect = Rejected(self.criteria_pin)
        with patch.object(self.api, "backend") as store:
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.assert_criteria_checked(pin)
        store.assert_not_called()
        self.isolated.assert_not_called()

    def test_foreign_or_modified_m05_cannot_open_even_the_private_journal(self):
        pin = self.isolation()
        self.refuse_before_store("0" * 64)
        owner = self.fx.owner
        with patch.object(isolation, "resume", return_value=owner | dict(freeze_pin="0" * 64)):
            self.refuse_before_store(pin)
        with patch.object(self.fresh, "side_effect", Rejected("expired freeze")):
            self.refuse_before_store(pin)
        for changes in (
            dict(owner=owner | dict(run_owner=self.fx.run | dict(run_attempt=1))),
            dict(owner=owner | dict(run_owner=self.fx.run | dict(producer_job="consumer"))),
            dict(owner=owner | dict(expected=owner["expected"] | dict(source_revision="a" * 40))),
            dict(intake_pin="e" * 64),
            dict(release_ready=True),
            dict(reports=self.receipt["reports"] | dict(M05="f" * 64)),
        ):
            with self.subTest(field=next(iter(changes))):
                updated = producer.put(self.state, isolation.RECEIPT, self.receipt | changes)
                self.refuse_before_store(updated)
        self.refuse_before_store(pin)

    def test_pinned_m21_must_match_attempt_revision_freeze_and_controller(self):
        self.isolation()
        for changes in (
            dict(schema_version=True),
            dict(pins=None),
            dict(run_owner=self.fx.run | dict(run_id=32)),
            dict(source_revision="c" * 40),
            dict(demo="d" * 64),
            dict(controller_reports=self.intake["controller_reports"] | dict(M20="0" * 64)),
            dict(release_ready=True),
            *(
                dict(pins=self.intake["pins"] | {k: "0" * 64})
                for k in ("start", "capture", "report")
            ),
        ):
            with self.subTest(field=next(iter(changes))):
                intake_pin = producer.put(self.state, intake.RECEIPT, self.intake | changes)
                receipt = self.receipt | dict(intake_pin=intake_pin)
                self.refuse_before_store(producer.put(self.state, isolation.RECEIPT, receipt))

    def test_live_file_substitution_even_with_unchanged_subject_is_refused(self):
        pin = self.isolation()
        for name in (
            isolation.RECEIPT,
            isolation.REPORT,
            intake.RECEIPT,
            intake.REPORT,
            intake.source.START,
            intake.source.CAPTURE,
            intake.DEMO,
            producer.transfer.RECEIPT,
            isolation.PROPOSAL,
            "trusted-keys.json",
            "storage-trust.json",
            "evidence/M04.json",
            "evidence/M07.json",
        ):
            path = self.state / name
            raw = path.read_bytes()
            with self.subTest(name=name):
                try:
                    path.write_bytes(raw + b" ")
                    self.refuse_before_store(pin)
                finally:
                    path.write_bytes(raw)

    def test_isolation_requires_full_prepared_state_after_resume(self):
        pin = self.isolation()
        resume = isolation.resume

        def changed(*args, **kwargs):
            owner = resume(*args, **kwargs)
            write_json(
                self.witness_path, self.witness | dict(cleanup=dict(sql=True, cluster=False))
            )
            return owner

        with patch.object(isolation, "resume", side_effect=changed) as check:
            self.refuse_before_store(pin)
        check.assert_called_once_with(
            self.root, self.state, pin=pin, run_owner=self.fx.run, source=self.fx.source
        )

    def test_prepared_readback_cannot_switch_to_an_unpinned_capture(self):
        self.refuse_prepared_substitution(intake.source.CAPTURE)

    def test_prepared_readback_cannot_substitute_m02_before_journal(self):
        self.refuse_prepared_substitution(M02)

    def refuse_prepared_substitution(self, name):
        pin = self.isolation()
        path = self.state / name

        def replace_original(state):
            path.write_bytes(path.read_bytes() + b" ")
            return self.marker

        self.validate.side_effect = replace_original
        self.refuse_before_store(pin)
        self.validate.assert_called_once_with(self.state)
        self.assert_criteria_checked(pin)

    def test_journal_preflight_cannot_substitute_the_controller_before_export(self):
        self.refuse_journal_substitution(intake.source.CAPTURE)

    def test_journal_preflight_cannot_substitute_m02_before_export(self):
        self.refuse_journal_substitution(M02)

    def refuse_journal_substitution(self, name):
        pin = self.isolation()
        open_journal = cli.journal.publisher
        path = self.state / name
        original = path.read_bytes()

        def replace_original(*args, **kwargs):
            append = open_journal(*args, **kwargs)
            path.write_bytes(original + b" ")
            return append

        with patch.object(cli.journal, "publisher", replace_original), self.assertRaises(Rejected):
            self.publish_isolated(pin)
        self.assert_criteria_checked(pin)
        self.assertEqual(path.read_bytes(), original + b" ")
        self.isolated.assert_not_called()
        self.assertFalse(self.api.working.mutations or self.api.journal.uploads)
        self.cluster.assert_called_once_with(self.state)
        self.stop.assert_called_once_with(self.state)
        path.write_bytes(original)
        with self.assertRaises(FileExistsError):
            self.publish_isolated(pin)
        self.stop.assert_called_once()

    def test_spent_isolation_without_a_publisher_claim_refuses_before_store(self):
        pin = self.isolation()
        (self.state / producer.ISOLATION_CLAIM).mkdir()
        self.refuse_before_store(pin)

    def assert_controller_call(self, operation, pin):
        operation.assert_called_once_with(
            self.root,
            self.state,
            run_owner=self.fx.run,
            source=self.fx.source,
            plan=self.plan,
            isolation_pin=pin,
        )
        self.assertIs(operation.call_args.kwargs["plan"], self.plan)

    def assert_decisions(self, pin, count):
        expected = call(
            self.root,
            self.state,
            run_owner=self.fx.run,
            source=self.fx.source,
            plan=self.plan,
            isolation_pin=pin,
            decision_pin=DECISION,
        )
        self.assertEqual(self.decisions.call_args_list, [expected] * count)
        for check in self.decisions.call_args_list:
            for field in ("run_owner", "source", "plan"):
                self.assertIs(check.kwargs[field], self.controller_capture.call_args.kwargs[field])

    def assert_inventory_verified(self, pin, receipt=INVENTORY_ARCHIVE):
        self.inventory_verify.assert_called_once_with(
            self.root,
            self.state,
            run_owner=self.fx.run,
            source=self.fx.source,
            plan=self.plan,
            isolation_pin=pin,
            inventory_pin=receipt,
            offline_pin=self.fx.origin["offline_pin"],
        )
        for field in ("run_owner", "source", "plan"):
            self.assertIs(
                self.inventory_verify.call_args.kwargs[field],
                self.controller_verify.call_args.kwargs[field],
            )

    def refuse_after_claim(self, *, decision_checks=0):
        pin = self.isolation()
        self.isolated_env(pin)
        with (
            patch.object(cli.journal, "publisher", wraps=cli.journal.publisher) as writer,
            patch.object(self.api, "backend", wraps=self.api.backend) as store,
        ):
            code, lines = self.invoke("publish-isolated")
        self.assertEqual(code, 1)
        self.assertEqual(lines, ["original_publish=refused"])
        self.assertNotIn("CANDIDATE_DECISION_PIN", os.environ)
        self.assertTrue((self.state / "ci-original-publish-claim").is_dir())
        with self.assertRaises(FileExistsError):
            self.publish_isolated(pin)
        self.assert_controller_call(self.controller_capture, pin)
        self.assert_decisions(pin, decision_checks)
        self.controller_verify.assert_not_called()
        self.assert_no_inventory()
        writer.assert_not_called()
        store.assert_not_called()
        self.isolated.assert_not_called()
        self.handoff.assert_not_called()
        self.copy.assert_not_called()
        self.put_witness.assert_not_called()
        self.cluster.assert_called_once_with(self.state)
        self.stop.assert_called_once_with(self.state)
        self.offline.assert_called_once_with(self.state)

    def test_controller_capture_refusal_consumes_claim_before_journal(self):
        self.controller_capture.side_effect = Rejected("private controller capture failure")
        self.refuse_after_claim()

    def test_controller_capture_rejects_false(self):
        self.controller_capture.return_value = False
        self.refuse_after_claim()

    def test_controller_capture_rejects_true(self):
        self.controller_capture.return_value = True
        self.refuse_after_claim()

    def test_decision_refusal_consumes_claim_before_journal(self):
        self.decisions.side_effect = Rejected(DECISION)
        self.refuse_after_claim(decision_checks=1)

    def test_first_decision_check_rejects_false(self):
        self.decisions.return_value = False
        self.refuse_after_claim(decision_checks=1)

    def test_first_decision_check_rejects_true(self):
        self.decisions.return_value = True
        self.refuse_after_claim(decision_checks=1)

    def refuse_after_readback(self, *, decision_checks=1, inventory_checked=False):
        pin = self.isolation()
        self.isolated_env(pin)
        with (
            patch.object(cli.journal, "recover", wraps=cli.journal.recover) as recover,
            patch.object(
                tip_witness, "validate_originals", wraps=tip_witness.validate_originals
            ) as validate,
            patch.object(tip_witness, "seal", wraps=tip_witness.seal) as seal,
        ):
            code, lines = self.invoke("publish-isolated")
        self.assertEqual(code, 1)
        self.assertEqual(lines, ["original_publish=refused"])
        self.assertNotIn("CANDIDATE_DECISION_PIN", os.environ)
        self.assert_controller_call(self.controller_capture, pin)
        self.assert_controller_call(self.controller_verify, pin)
        self.assert_decisions(pin, decision_checks)
        if inventory_checked:
            self.assert_inventory_verified(pin)
        else:
            self.inventory_verify.assert_not_called()
        self.assertTrue(validate.called)
        for check in validate.call_args_list:
            self.assertEqual(check.args[0], self.expected_originals(pin))
        self.handoff.assert_called_once()
        self.assertEqual(len(self.api.working.contents), 5)
        self.assertEqual(len(self.api.journal.uploads), 8)
        recover.assert_called_once()
        self.copy.assert_not_called()
        seal.assert_not_called()
        self.put_witness.assert_not_called()
        self.assertEqual(self.cluster.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.stop.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.offline.call_args_list, [call(self.state)] * 4)

    def test_controller_verify_refusal_withholds_backup_witness_and_key(self):
        self.controller_verify.side_effect = Rejected("private controller readback failure")
        self.refuse_after_readback()

    def test_controller_verify_rejects_false(self):
        self.controller_verify.return_value = False
        self.refuse_after_readback()

    def test_controller_verify_rejects_true(self):
        self.controller_verify.return_value = True
        self.refuse_after_readback()

    def test_decision_recheck_refusal_withholds_backup_witness_and_key(self):
        self.decisions.side_effect = [None, Rejected(DECISION)]
        self.refuse_after_readback(decision_checks=2)

    def test_second_decision_check_rejects_false(self):
        self.decisions.side_effect = [None, False]
        self.refuse_after_readback(decision_checks=2)

    def test_second_decision_check_rejects_true(self):
        self.decisions.side_effect = [None, True]
        self.refuse_after_readback(decision_checks=2)

    def test_inventory_verify_refusal_withholds_backup_witness_and_key(self):
        self.inventory_verify.side_effect = Rejected(INVENTORY_ARCHIVE)
        self.refuse_after_readback(decision_checks=2, inventory_checked=True)

    def test_inventory_verify_rejects_false(self):
        self.inventory_verify.return_value = False
        self.refuse_after_readback(decision_checks=2, inventory_checked=True)

    def test_inventory_verify_rejects_true(self):
        self.inventory_verify.return_value = True
        self.refuse_after_readback(decision_checks=2, inventory_checked=True)

    def test_replaced_inventory_is_checked_before_backup_and_consumes_claim(self):
        pin = self.isolation()
        other = digest(b"other inventory receipt")
        failure = Rejected("unbound inventory")
        self.inventory_verify.side_effect = failure

        def replace(callback, value):
            callback(value | dict(inventory_pin=other))

        with (
            self.intercept_originals(replace),
            patch.object(tip_witness, "seal") as seal,
            self.assertRaises(Rejected) as caught,
        ):
            self.publish_isolated(pin)
        self.assertIs(caught.exception, failure)
        self.assert_decisions(pin, 2)
        self.assert_inventory_verified(pin, other)
        self.copy.assert_not_called()
        seal.assert_not_called()
        self.put_witness.assert_not_called()
        self.assertTrue((self.state / "ci-original-publish-claim").is_dir())
        with self.assertRaises(Rejected):
            self.publish_isolated(pin)
        self.inventory_start.assert_called_once()
        self.assertEqual(self.cluster.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.stop.call_args_list, [call(self.state)] * 2)

    def test_controller_capture_and_verify_bracket_the_isolated_handoff(self):
        pin = self.isolation()
        order = Mock()
        recheck = cli._recheck

        def capture(*args, **kwargs):
            self.assertTrue((self.state / "ci-original-publish-claim").is_dir())

        def deliver(callback, value):
            self.assertEqual(value, self.expected_originals(pin))
            callback(value)
            order.delivered()

        validate = tip_witness.validate_originals

        def check_snapshot(value):
            self.assertEqual(value, self.expected_originals(pin))
            if self.inventory_verify.called and not self.copy.called:
                order.revalidated()
            return validate(value)

        def check_files(state, originals):
            recheck(state, originals)
            if originals == {producer.transfer.RECEIPT: self.fx.owner["freeze_pin"]}:
                order.freeze_checked()

        self.controller_capture.side_effect = capture
        with (
            patch.object(cli.journal, "publisher", wraps=cli.journal.publisher) as writer,
            self.intercept_originals(deliver),
            patch.object(tip_witness, "validate_originals", side_effect=check_snapshot),
            patch.object(tip_witness, "seal", wraps=tip_witness.seal) as seal,
            patch.object(cli, "_recheck", side_effect=check_files),
        ):
            order.attach_mock(self.controller_capture, "capture")
            order.attach_mock(self.decisions, "decisions")
            order.attach_mock(writer, "journal")
            order.attach_mock(self.controller_verify, "verify")
            order.attach_mock(self.inventory_verify, "inventory")
            order.attach_mock(self.copy, "copy")
            order.attach_mock(seal, "seal")
            self.publish_isolated(pin)
        self.assertEqual(
            [name for name, _, _ in order.method_calls],
            [
                "capture",
                "decisions",
                "journal",
                "delivered",
                "freeze_checked",
                "verify",
                "decisions",
                "inventory",
                "revalidated",
                "copy",
                "seal",
            ],
        )
        self.assert_controller_call(self.controller_capture, pin)
        self.assert_controller_call(self.controller_verify, pin)
        self.assert_decisions(pin, 2)
        self.assert_inventory_verified(pin)
        self.assertEqual(seal.call_args.kwargs["originals"], self.expected_originals(pin))
        for field in ("run_owner", "source"):
            self.assertIs(
                self.controller_verify.call_args.kwargs[field],
                self.controller_capture.call_args.kwargs[field],
            )

    def assert_no_handoff(self, stops):
        self.handoff.assert_not_called()
        self.assertFalse(self.api.working.mutations or self.api.journal.uploads)
        self.assertEqual(self.cluster.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.stop.call_args_list, [call(self.state)] * stops)
        self.assertEqual(self.offline.call_args_list, [call(self.state)] * stops)
        self.assertTrue((self.state / producer.ISOLATION_CLAIM).is_dir())
        self.inventory_verify.assert_not_called()
        self.copy.assert_not_called()
        self.put_witness.assert_not_called()

    def test_foreign_export_owner_refuses_before_recovery_capture(self):
        pin = self.isolation()
        # Only the synthetic export changes. The resumed M05 owner on disk stays intact.
        self.fx.owner["run_owner"] = self.fx.run | dict(run_attempt=3)
        with self.assertRaisesRegex(Rejected, "campaign_frozen_identity"):
            self.publish_isolated(pin)
        self.capture.assert_not_called()
        self.verify_recovery.assert_not_called()
        self.assert_no_handoff(stops=1)

    def test_inventory_start_failure_cleans_up_without_handoff(self):
        pin = self.isolation()
        failure = Rejected("private inventory measurement failure")
        self.inventory_start.side_effect = failure
        with self.assertRaises(Rejected) as caught:
            self.publish_isolated(pin)
        self.assertIs(caught.exception, failure)
        self.inventory_start.assert_called_once_with(self.root, isolation_pin=pin)
        self.capture.assert_not_called()
        self.inventory_finish.assert_not_called()
        self.inventory_recheck.assert_not_called()
        self.assert_no_handoff(stops=1)

    def test_recovery_capture_failure_cleans_up_without_handoff(self):
        pin = self.isolation()
        failure = Rejected("private capture failure")
        self.capture.side_effect = failure
        with self.assertRaises(Rejected) as caught:
            self.publish_isolated(pin)
        self.assertIs(caught.exception, failure)
        self.capture.assert_called_once()
        self.verify_recovery.assert_not_called()
        self.assert_no_handoff(stops=1)

    def test_recovery_verification_failure_cleans_up_without_handoff(self):
        pin = self.isolation()
        failure = Rejected("private verification failure")
        self.verify_recovery.side_effect = failure
        with self.assertRaises(Rejected) as caught:
            self.publish_isolated(pin)
        self.assertIs(caught.exception, failure)
        self.capture.assert_called_once()
        self.verify_recovery.assert_called_once()
        self.finish.assert_not_called()
        self.assert_no_handoff(stops=2)

    def test_security_finish_failure_cleans_up_without_handoff(self):
        pin = self.isolation()
        self.isolated_env(pin)
        self.finish.side_effect = Rejected(SECURITY)
        self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.verify_recovery.assert_called_once()
        self.finish.assert_called_once()
        self.recheck.assert_not_called()
        self.assert_no_handoff(stops=2)

    def test_inventory_finish_failure_cleans_up_without_handoff(self):
        self.isolated_env(self.isolation())
        self.inventory_finish.side_effect = Rejected(INVENTORY)
        self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.inventory_start.assert_called_once()
        self.inventory_finish.assert_called_once()
        self.inventory_recheck.assert_not_called()
        self.assert_no_handoff(stops=2)

    def refuse_inventory_proof(self, proof):
        pin = self.isolation()
        self.inventory_finish.return_value = proof
        with self.assertRaises(Rejected):
            self.publish_isolated(pin)
        self.inventory_start.assert_called_once_with(self.root, isolation_pin=pin)
        self.inventory_finish.assert_called_once()
        self.inventory_recheck.assert_not_called()
        self.assert_no_handoff(stops=2)

    def test_missing_inventory_receipt_cleans_up_without_handoff(self):
        self.refuse_inventory_proof(dict(plan=self.plan))

    def test_inventory_measurement_as_receipt_cleans_up_without_handoff(self):
        self.refuse_inventory_proof(dict(plan=self.plan, receipt_pin=INVENTORY))

    def test_inventory_recheck_failure_after_handoff_withholds_tip_and_key(self):
        self.isolated_env(self.isolation())
        self.inventory_recheck.side_effect = Rejected(INVENTORY_ARCHIVE)
        self.assert_withheld_after_handoff()
        self.inventory_finish.assert_called_once()
        self.inventory_recheck.assert_called_once()
        self.inventory_verify.assert_not_called()

    def test_recovery_recheck_failure_after_handoff_withholds_tip_and_key(self):
        pin = self.isolation()
        self.isolated_env(pin)
        self.verify_recovery.side_effect = [recovery_proof(), Rejected("private readback failure")]
        self.assert_withheld_after_handoff()
        self.finish.assert_called_once()
        self.recheck.assert_not_called()

    def test_security_recheck_failure_after_handoff_withholds_tip_and_key(self):
        self.isolated_env(self.isolation())
        self.recheck.side_effect = Rejected(SECURITY)
        self.assert_withheld_after_handoff()
        self.finish.assert_called_once()
        self.recheck.assert_called_once()

    def expected_originals(self, pin):
        return dict(
            schema_version=3,
            release_ready=False,
            freeze_pin=self.fx.owner["freeze_pin"],
            isolation_pin=pin,
            criteria_sha256=self.criteria_pin,
            offline_pin=self.fx.origin["offline_pin"],
            security_pin=SECURITY_ARCHIVE,
            statistical_pin=STATISTICAL_ARCHIVE,
            decision_pin=DECISION,
            inventory_pin=INVENTORY_ARCHIVE,
            **recovery_proof(),
        )

    def intercept_originals(self, deliver):
        # Keep the real handoff and closed journal, varying only the final callback.
        publish = cli.campaign.publish_original

        def intercept(*args, on_originals, **kwargs):
            def forward(value):
                deliver(on_originals, value)

            return publish(*args, on_originals=forward, **kwargs)

        return patch.object(cli.campaign, "publish_original", side_effect=intercept)

    def refuse_originals(self, deliver):
        pin = self.isolation()
        send = Mock(side_effect=deliver)
        with (
            self.intercept_originals(send),
            patch.object(tip_witness, "seal", wraps=tip_witness.seal) as seal,
            self.assertRaises(Rejected),
        ):
            self.publish_isolated(pin)
        send.assert_called_once()
        self.assert_controller_call(self.controller_capture, pin)
        self.assert_decisions(pin, 1)
        self.controller_verify.assert_not_called()
        self.inventory_verify.assert_not_called()
        self.assertEqual(len(self.api.journal.uploads), 8)
        self.copy.assert_not_called()
        seal.assert_not_called()
        self.put_witness.assert_not_called()
        self.assertEqual(self.cluster.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.stop.call_args_list, [call(self.state)] * 2)

    def test_missing_originals_withhold_backup_and_key(self):
        self.refuse_originals(lambda callback, value: None)

    def refuse_downgrade(self, version):
        def downgrade(callback, value):
            supplied = value | dict(schema_version=version)
            del supplied["inventory_pin"]
            if version == 1:
                del supplied["decision_pin"]
            # The legacy format is valid for readers, never for this callback.
            tip_witness.validate_originals(supplied)
            with self.assertRaises(Rejected):
                callback(supplied)

        self.refuse_originals(downgrade)

    def test_callback_cannot_supply_v1_even_if_it_catches_refusal(self):
        self.refuse_downgrade(1)

    def test_callback_cannot_supply_v2_even_if_it_catches_refusal(self):
        self.refuse_downgrade(2)

    def refuse_substitution(self, **changes):
        def replace(callback, value):
            supplied = value | changes
            tip_witness.validate_originals(supplied)
            with self.assertRaises(Rejected):
                callback(supplied)

        self.refuse_originals(replace)

    def test_callback_cannot_replace_verified_decision(self):
        self.refuse_substitution(decision_pin=digest(b"another decision"))

    def test_inventory_cannot_reuse_security_measurement(self):
        self.refuse_substitution(inventory_pin=SECURITY)

    def test_inventory_cannot_reuse_statistical_measurement(self):
        self.refuse_substitution(inventory_pin=STATISTICAL)

    def test_inventory_cannot_reuse_decision(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(inventory_pin=DECISION)))

    def test_inventory_cannot_reuse_recovery_packet(self):
        def reuse(callback, value):
            callback(value | dict(inventory_pin=value["recovery_pins"]["M17"]["recovery_packet"]))

        self.refuse_originals(reuse)

    def refuse_missing_receipt(self, name):
        def omit(callback, value):
            del value[name]
            with self.assertRaises(Rejected):
                callback(value)

        self.refuse_originals(omit)

    def test_v3_requires_inventory_receipt(self):
        self.refuse_missing_receipt("inventory_pin")

    def test_v3_requires_decision_receipt(self):
        self.refuse_missing_receipt("decision_pin")

    def test_callback_cannot_claim_release_ready(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(release_ready=True)))

    def test_callback_cannot_reuse_decision_pin_for_an_archive(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(security_pin=DECISION)))

    def test_callback_cannot_reuse_decision_pin_for_a_recovery_packet(self):
        def reuse(callback, value):
            value["recovery_pins"]["M16"]["rollback_packet"] = DECISION
            with self.assertRaises(Rejected):
                callback(value)

        self.refuse_originals(reuse)

    def test_v3_revalidation_refusal_withholds_backup_witness_and_key(self):
        pin = self.isolation()
        self.isolated_env(pin)
        validate = tip_witness.validate_originals

        def refuse_revalidation(value):
            if self.inventory_verify.called:
                raise Rejected(INVENTORY_ARCHIVE)
            return validate(value)

        with (
            patch.object(
                tip_witness, "validate_originals", side_effect=refuse_revalidation
            ) as check,
            patch.object(tip_witness, "seal") as seal,
        ):
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.assert_decisions(pin, 2)
        self.assert_controller_call(self.controller_verify, pin)
        self.assert_inventory_verified(pin)
        check.assert_called_with(self.expected_originals(pin))
        self.copy.assert_not_called()
        seal.assert_not_called()
        self.put_witness.assert_not_called()
        self.assertEqual(self.cluster.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.stop.call_args_list, [call(self.state)] * 2)

    def test_repeated_originals_cannot_be_accepted_even_if_caller_catches_refusal(self):
        def repeat(callback, value):
            callback(value)
            with self.assertRaises(Rejected):
                callback(value)

        self.refuse_originals(repeat)

    def test_wrong_decision_consumes_callback_even_before_a_valid_delivery(self):
        def retry(callback, value):
            with self.assertRaises(Rejected):
                callback(value | dict(decision_pin=digest(b"another decision")))
            with self.assertRaises(Rejected):
                callback(value)

        self.refuse_originals(retry)

    def test_incomplete_originals_refused_during_callback(self):
        def incomplete(callback, value):
            del value["recovery_pins"]["M16"]["rollback_packet"]
            with self.assertRaises(Rejected):
                callback(value)

        self.refuse_originals(incomplete)

    def test_originals_require_trusted_isolation(self):
        other = digest(b"other isolation")
        self.refuse_originals(lambda send, proof: send(proof | dict(isolation_pin=other)))

    def test_originals_require_trusted_criteria(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(criteria_sha256=CRITERIA)))

    def test_originals_require_original_m05_freeze(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(freeze_pin=digest(b"other"))))

    def test_missing_m05_freeze_pin_withholds_backup_even_with_intact_file(self):
        read_pins = cli._isolation_pins

        def omit_freeze(*args, **kwargs):
            pins = read_pins(*args, **kwargs)
            del pins[producer.transfer.RECEIPT]
            return pins

        with patch.object(cli, "_isolation_pins", side_effect=omit_freeze):
            self.refuse_originals(lambda send, proof: send(proof))
        self.assertEqual(
            digest((self.state / producer.transfer.RECEIPT).read_bytes()),
            self.fx.owner["freeze_pin"],
        )

    def test_replaced_freeze_after_callback_withholds_backup_and_key(self):
        def replace(callback, value):
            callback(value)
            (self.state / producer.transfer.RECEIPT).write_bytes(b"replaced")

        self.refuse_originals(replace)

    def test_originals_require_stopped_source_after_handoff(self):
        def changed(callback, value):
            callback(value)
            self.offline.return_value = digest(b"another source shutdown")

        self.refuse_originals(changed)

    def test_originals_cannot_reuse_m23_measurement_pin(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(security_pin=SECURITY)))

    def test_originals_cannot_reuse_statistical_measurement_pin(self):
        self.refuse_originals(lambda send, proof: send(proof | dict(statistical_pin=STATISTICAL)))

    def assert_withheld_after_handoff(self):
        with (
            patch.object(cli.journal, "recover", wraps=cli.journal.recover) as recover,
            patch.object(tip_witness, "seal", wraps=tip_witness.seal) as seal,
        ):
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.capture.assert_called_once()
        self.assertEqual(self.verify_recovery.call_count, 2)
        self.handoff.assert_called_once()
        self.assertEqual(len(self.api.working.contents), 5)
        self.assertEqual(len(self.api.journal.uploads), 8)
        recover.assert_not_called()
        self.copy.assert_not_called()
        seal.assert_not_called()
        self.put_witness.assert_not_called()
        self.assertEqual(self.cluster.call_args_list, [call(self.state)] * 2)
        self.assertEqual(self.stop.call_args_list, [call(self.state)] * 2)

    def test_isolation_shutdown_failure_consumes_claim_without_handoff(self):
        pin = self.isolation()
        self.stop.side_effect = Rejected("shutdown")
        with self.assertRaisesRegex(Rejected, "shutdown") as caught:
            self.publish_isolated(pin)
        self.assertEqual(caught.exception.__notes__, ["producer_sql_cleanup_unconfirmed"])
        self.capture.assert_called_once()
        self.verify_recovery.assert_not_called()
        self.handoff.assert_not_called()
        self.assertEqual(self.cluster.call_count, 2)
        self.assertFalse(self.api.working.mutations or self.api.journal.uploads)
        with self.assertRaises(Rejected):
            self.publish_isolated(pin)
        self.isolated.assert_called_once()
        self.assertEqual(self.stop.call_count, 2)

    def test_refused_export_does_not_retry_or_disclose_the_pin(self):
        pin = self.isolation()
        self.isolated_env(pin)
        with patch.object(isolation, "resume", side_effect=[self.fx.owner, Rejected(pin)]):
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        self.isolated.assert_called_once_with(
            self.root, self.state, key=control.KEY, isolation_pin=pin
        )
        self.assertFalse(self.api.working.mutations or self.api.journal.uploads)
        self.capture.assert_not_called()
        self.verify_recovery.assert_not_called()
        self.handoff.assert_not_called()
        self.stop.assert_called_once_with(self.state)
        self.copy.assert_not_called()

    def assert_recovery_sequence(self, pin, order):
        self.assertEqual(
            [name for name, _, _ in order.method_calls],
            [
                "bound",
                "criteria",
                "preflight",
                "statistical",
                "prepare",
                "inventory_start",
                "capture",
                "stop",
                "offline",
                "verify",
                "inventory_finish",
                "finish",
                "handoff",
                "offline",
                "verify",
                "recheck",
                "inventory_recheck",
                "offline",
                "inventory_verify",
                "witness",
            ],
        )
        inputs = dict(owner=self.fx.owner, plan=self.plan, isolation_pin=pin)
        self.capture.assert_called_once_with(self.root, self.state, key=control.KEY, **inputs)
        self.assertIs(self.capture.call_args.kwargs["plan"], self.plan)
        check = call(
            self.root,
            self.state,
            **inputs,
            receipt_pin=self.capture.return_value,
            offline_pin=self.fx.origin["offline_pin"],
        )
        self.assertEqual(self.verify_recovery.call_args_list, [check, check])
        self.finish.assert_called_once_with(
            self.root,
            self.state,
            **inputs,
            security_pin=SECURITY,
            offline_pin=self.fx.origin["offline_pin"],
        )
        self.recheck.assert_called_once_with(
            self.root,
            self.state,
            owner=self.fx.owner,
            proof=self.finish.return_value,
            offline_pin=self.fx.origin["offline_pin"],
        )
        self.inventory_start.assert_called_once_with(self.root, isolation_pin=pin)
        self.inventory_finish.assert_called_once_with(
            self.root,
            self.state,
            **inputs,
            measurement_pin=INVENTORY,
            offline_pin=self.fx.origin["offline_pin"],
        )
        self.inventory_recheck.assert_called_once_with(
            self.root,
            self.state,
            owner=self.fx.owner,
            proof=self.inventory_finish.return_value,
            offline_pin=self.fx.origin["offline_pin"],
        )
        self.assert_inventory_verified(pin)
        for verification in self.verify_recovery.call_args_list:
            self.assertIs(verification.kwargs["plan"], self.plan)

    def refuse_after_inventory(self, damage):
        self.isolated_env(self.isolation())
        original = custody.seal

        def replace(state, reads, **kwargs):
            original(state, reads, **kwargs)
            damage(state, reads)

        with patch.object(custody, "seal", side_effect=replace) as seal:
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        seal.assert_called_once()
        self.assertEqual(len(self.copies), 5)
        self.put_witness.assert_not_called()
        self.assertIsNone(self.witness_bytes)

    def test_original_loss_after_inventory_stops_before_journal_tip(self):
        def remove(state, reads):
            name = custody.STORES[-1]
            (ref,) = reads[name]
            (state / name / "evidence/M18-objects" / ref).unlink()

        self.refuse_after_inventory(remove)

    def test_modified_bundle_after_inventory_stops_before_journal_tip(self):
        self.refuse_after_inventory(
            lambda state, _: (state / custody.bundle.FILE).write_bytes(b"changed")
        )

    def test_modified_receipt_after_inventory_stops_before_journal_tip(self):
        self.refuse_after_inventory(
            lambda state, _: (state / self.fixture_receipt).write_bytes(b"changed")
        )

    def test_substituted_local_inventory_stops_before_journal_tip(self):
        self.refuse_after_inventory(lambda state, _: (state / custody.FILE).write_bytes(b"{}"))

    def test_transport_key_cannot_make_an_invalid_journal_tip_publishable(self):
        self.isolated_env(self.isolation())
        with patch.object(tip_witness, "seal", return_value=b"wrong tip") as seal:
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        seal.assert_called_once()
        self.put_witness.assert_not_called()
        self.assertFalse((self.state / custody.FILE).exists())

    def test_valid_signature_over_another_journal_tip_is_not_publishable(self):
        self.isolated_env(self.isolation())
        seal = tip_witness.seal

        def replace(tip, **inputs):
            return seal(tip | dict(sha256=digest(b"foreign terminal checkpoint")), **inputs)

        with patch.object(tip_witness, "seal", side_effect=replace) as called:
            self.assertEqual(self.invoke("publish-isolated"), (1, ["original_publish=refused"]))
        called.assert_called_once()
        self.put_witness.assert_not_called()
        self.assertFalse((self.state / custody.FILE).exists())

    def test_isolated_cli_consumes_external_pin_once_and_closes_journal(self):
        pin = self.isolation()
        self.isolated_env(pin)
        private = cli.private_process

        def enter():
            self.assertNotIn("CANDIDATE_DECISION_PIN", os.environ)
            self.assertNotIn("CANDIDATE_STATISTICAL_PIN", os.environ)
            self.assertNotIn("CANDIDATE_SECURITY_PIN", os.environ)
            self.assertNotIn("CANDIDATE_ISOLATION_PIN", os.environ)
            self.assertNotIn("M18_CRITERIA_SHA256", os.environ)
            return private()

        order = Mock()
        for name, step in (
            ("bound", self.bound),
            ("criteria", self.verify),
            ("preflight", self.preflight),
            ("statistical", self.statistical),
            ("prepare", self.isolated),
            ("inventory_start", self.inventory_start),
            ("capture", self.capture),
            ("stop", self.stop),
            ("offline", self.offline),
            ("verify", self.verify_recovery),
            ("inventory_finish", self.inventory_finish),
            ("finish", self.finish),
            ("handoff", self.handoff),
            ("recheck", self.recheck),
            ("inventory_recheck", self.inventory_recheck),
            ("inventory_verify", self.inventory_verify),
            ("witness", self.put_witness),
        ):
            order.attach_mock(step, name)
        with (
            patch.object(cli, "private_process", side_effect=enter),
            patch.object(
                cli.campaign, "publish_original", wraps=cli.campaign.publish_original
            ) as publish,
        ):
            code, lines = self.invoke("publish-isolated")
        publish.assert_called_once_with(
            self.root,
            self.state,
            source_api=self.public_api,
            api=self.api,
            key=control.KEY,
            checkpoint=ANY,
            on_originals=ANY,
            run_owner=self.fx.run,
            source=self.fx.source,
            isolation_pin=pin,
            recovery_plan=self.plan,
            security_pin=SECURITY,
            statistical_pin=STATISTICAL,
            decision_pin=DECISION,
        )
        self.assertIs(publish.call_args.kwargs["recovery_plan"], self.plan)
        self.assertTrue(callable(publish.call_args.kwargs["checkpoint"]))
        self.assertTrue(callable(publish.call_args.kwargs["on_originals"]))
        self.assertEqual(code, 0)
        self.assert_decisions(pin, 2)
        self.assert_statistical_checked(pin)
        self.statistical_capture.assert_called_once()
        self.assertEqual(self.statistical_capture.call_args.kwargs["statistical_pin"], STATISTICAL)
        self.assertEqual(self.statistical_read.call_count, 2)
        for check in self.statistical_read.call_args_list:
            self.assertIs(check.kwargs["proof"], self.statistical_capture.return_value)
        self.assert_recovery_sequence(pin, order)
        self.assertEqual(len(lines), 2)
        public = cli.journal._public(lines[1].removeprefix("producer_public="))
        self.assertEqual(lines, ["original_publish=pass", "producer_public=" + public])
        self.assertNotIn(pin, "".join(lines))
        self.assertNotIn(self.criteria_pin, "".join(lines))
        self.assertNotIn("CANDIDATE_SECURITY_PIN", os.environ)
        self.assertNotIn("CANDIDATE_STATISTICAL_PIN", os.environ)
        self.assertNotIn("CANDIDATE_DECISION_PIN", os.environ)
        for value in (
            DECISION,
            INVENTORY,
            INVENTORY_ARCHIVE,
            STATISTICAL,
            *self.statistical_files,
            *self.statistical_files.values(),
            SECURITY,
            *self.security_files,
            *self.security_files.values(),
            SECURITY_ARCHIVE,
            STATISTICAL_ARCHIVE,
        ):
            self.assertNotIn(value, "".join(lines))
        self.assertNotIn("CANDIDATE_ISOLATION_PIN", os.environ)
        self.assertNotIn("M18_CRITERIA_SHA256", os.environ)
        self.assert_criteria_checked(pin)
        self.assertEqual(len(self.api.journal.uploads), 8)
        self.assertEqual(len(self.copies), 5)
        record = cli.campaign.control.read(
            self.copies[cli.store.CONTROL],
            trusted_public=public,
            key=control.KEY,
            run_owner=self.fx.run,
            source=self.fx.source,
        )
        self.assertEqual(record["reports"], self.fx.reports)
        for name, packet in self.fx.packets.items():
            self.assertEqual(cli.campaign.control.attach(record, name, self.copies[name]), packet)
        self.put_witness.assert_called_once()
        local = (self.state / custody.FILE).read_bytes()
        record = signing.verify(custody.decode(local), custody.KIND, self.public)
        self.assertEqual(record["packet_sha256"], digest(self.witness_bytes))
        self.assertEqual(record["archives"], {n: [digest(n.encode())] for n in custody.STORES})
        self.assertFalse(record["release_ready"])
        self.isolated.assert_called_once_with(
            self.root, self.state, key=control.KEY, isolation_pin=pin
        )
        self.stop.assert_called_once_with(self.state)
        self.assertEqual(self.offline.call_args_list, [call(self.state)] * 3)
        with self.assertRaises(Rejected):
            self.publish()
        with self.assertRaises(Rejected):
            self.publish_isolated(pin)
        self.cluster.assert_called_once_with(self.state)
        self.stop.assert_called_once()
        self.isolated.assert_called_once()

    def test_detached_originals_survive_loss_of_producer_and_journal(self):
        pin = self.isolation()
        expected = self.expected_originals(pin)
        self.isolated_env(pin)
        os.environ["CANDIDATE_ORIGIN_RELEASE"] = canonical(origins.RELEASE).decode()
        store = self.api.working = origins.PrivateStore()
        store.sibling = [self.api.journal.release, store.origin]

        def mutate(callback, value):
            self.assertEqual(value, self.expected_originals(pin))
            callback(value)
            value["decision_pin"] = digest(b"changed decision")
            value["inventory_pin"] = digest(b"changed inventory")
            value["security_pin"] = digest(b"changed archive")
            value["recovery_pins"]["M17"]["report"] = digest(b"changed report")

        with (
            patch.dict(sys.modules, {"scripts.ci_origin_backup": origin_backup}),
            self.intercept_originals(mutate),
        ):
            code, lines = self.invoke("publish-isolated")
        self.assertEqual(code, 0)
        self.assert_inventory_verified(pin)
        public = cli.journal._public(lines[1].removeprefix("producer_public="))
        self.assertEqual(lines, ["original_publish=pass", "producer_public=" + public])
        self.assertEqual(len(store.rows), 6)
        self.assertEqual(store.writes[-1], "journal-tip.bin")
        tip = dict(step=8, asset_id=1007, sha256=digest(self.api.journal.data[1007]))
        binding = dict(run_owner=self.fx.run, source=self.fx.source)
        context = dict(
            journal_release=journal.PIN,
            origin_release=origins.RELEASE,
            trusted_public=self.public,
            key=control.KEY,
            **binding,
        )
        # Drop the temporary producer, signer, working assets and journal data.
        self.doCleanups()
        self.assertFalse(self.temp.exists())
        store.release = store.tag = None
        store.contents.clear()
        store.assets.clear()
        self.api.journal.data.clear()
        raw = origin_backup.get_witness(self.api, release=origins.RELEASE, **binding)
        store.saved.clear()
        self.assertEqual(tip_witness.open_record(raw, **context), (tip, expected))
        self.assertEqual(tip_witness.open_witness(raw, **context), tip)
        pins = [v for v in expected.values() if isinstance(v, str)]
        for group in expected["recovery_pins"].values():
            pins.extend(group.values())
        self.assertEqual(len(pins), 14)
        self.assertEqual(len(set(pins)), 14)
        for value in pins:
            self.assertNotIn(value, "".join(lines))
            self.assertNotIn(value.encode(), raw)
            self.assertNotIn(bytes.fromhex(value), raw)

    def test_cli_real_five_assets_eight_checkpoints_and_closed_readback(self):
        with (
            patch.object(cli.journal, "recover", wraps=cli.journal.recover) as recovered,
            patch.object(
                cli.campaign, "publish_original", wraps=cli.campaign.publish_original
            ) as publish,
            patch.object(tip_witness, "seal", wraps=tip_witness.seal) as seal,
        ):
            code, lines = self.invoke()
        self.assertEqual(code, 0)
        self.assertNotIn("on_originals", publish.call_args.kwargs)
        self.assertNotIn("decision_pin", publish.call_args.kwargs)
        self.assertNotIn("inventory_pin", publish.call_args.kwargs)
        self.assert_no_inventory()
        self.assertNotIn("originals", seal.call_args.kwargs)
        self.assertEqual(len(lines), 2)
        public = cli.journal._public(lines[1].removeprefix("producer_public="))
        self.assertEqual(lines, ["original_publish=pass", "producer_public=" + public])
        self.bound.assert_not_called()
        self.verify.assert_not_called()
        self.controller_capture.assert_not_called()
        self.controller_verify.assert_not_called()
        self.decisions.assert_not_called()
        self.assertEqual(len(self.api.working.contents), 5)
        self.assertEqual(len(self.api.journal.uploads), 8)
        self.assertEqual(len(self.copies), 5)
        self.copy.assert_called_once()
        # Five working readbacks, five backup sources, one final live control.
        self.assertEqual(len(self.api.working.downloads), 11)
        self.assertEqual(self.api.working.downloads[-1], (104, len(self.copies[cli.store.CONTROL])))
        tip = recovered.call_args.kwargs["expected_tip"]
        from scripts.ci_tip_witness import open_witness

        archived = open_witness(
            self.witness_bytes,
            journal_release=journal.PIN,
            origin_release=ORIGIN,
            trusted_public=self.public,
            key=control.KEY,
            run_owner=self.fx.run,
            source=self.fx.source,
        )
        self.assertEqual(archived, tip)
        self.assertEqual(
            tip, dict(step=8, asset_id=1007, sha256=digest(self.api.journal.data[1007]))
        )
        self.assertEqual(
            self.authorize.call_args_list[0].kwargs,
            dict(
                source_api=self.public_api,
                job="producer",
                run_owner=self.fx.run,
                source=self.fx.source,
            ),
        )
        with self.assertRaises(FileExistsError):
            self.publish()
        self.prepare.assert_called_once()
        self.cluster.assert_called_once()
        self.stop.assert_called_once()
        self.copy.assert_called_once()

    def test_operator_retains_actual_producer_tip_after_runner_loss(self):
        self.api.working = origins.PrivateStore()
        self.api.working.sibling = [self.api.journal.release, self.api.working.origin]
        with patch.dict(sys.modules, {"scripts.ci_origin_backup": origin_backup}):
            self.publish(origin_release=origins.RELEASE)
        self.assertEqual(len(self.api.working.rows), 6)
        expected = dict(step=8, asset_id=1007, sha256=digest(self.api.journal.data[1007]))
        self.signer.unlink()
        self.api.working.release = self.api.working.tag = None
        self.api.working.contents.clear()
        self.api.working.assets.clear()
        folder = self.temp / "pinned"
        ctx = dict(
            journal_release=journal.PIN,
            origin_release=origins.RELEASE,
            trusted_public=self.public,
            key=control.KEY,
            run_owner=self.fx.run,
            source=self.fx.source,
        )
        self.assertEqual(operator_tip.capture(folder, api=self.api, **ctx), expected)
        self.api.working.saved.clear()
        self.api.journal.data.clear()
        self.assertEqual(operator_tip.read_pin(folder, **ctx), expected)

    def test_final_tip_is_archived_before_a_public_key_can_be_released(self):
        self.put_witness.side_effect = OSError("private details")
        self.assertEqual(self.invoke(), (1, ["original_publish=refused"]))
        self.put_witness.assert_called_once()
        self.assertEqual(len(self.copies), 5)

    def test_late_publish_error_is_preserved_even_with_all_eight_checkpoints(self):
        original = Rejected("private late window refusal")
        self.fresh.side_effect = original
        with patch.object(cli.journal, "recover") as recover, self.assertRaises(Rejected) as caught:
            self.publish()
        self.assertIs(caught.exception, original)
        self.assertEqual(len(self.api.journal.uploads), 8)
        recover.assert_not_called()
        self.copy.assert_not_called()
        self.assertEqual(self.cluster.call_count, 2)
        self.assertEqual(self.stop.call_count, 2)
        self.assertEqual(self.offline.call_count, 3)

    def test_cli_readback_failure_releases_no_key_or_private_diagnostics(self):
        with patch.object(
            cli.journal, "recover", side_effect=RuntimeError("private journal details")
        ):
            self.assertEqual(self.invoke(), (1, ["original_publish=refused"]))
        self.assertEqual(len(self.api.journal.uploads), 8)
        self.assertEqual(self.stop.call_count, 2)

    def test_foreign_owner_after_failure_is_never_cleaned_by_name(self):
        def changed(*args, **kwargs):
            write_json(self.witness_path, self.witness | {"source": {}})
            self.validate.return_value = self.marker | {"container_id": "0" * 64}
            raise KeyboardInterrupt()

        self.prepare.side_effect = changed
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.publish()
        self.assertEqual(
            caught.exception.__notes__,
            ["producer_cluster_cleanup_unconfirmed", "producer_sql_cleanup_unconfirmed"],
        )
        self.cluster.assert_called_once()
        self.stop.assert_not_called()
        self.assertEqual(self.api.journal.uploads, [])

    def test_malformed_inputs_and_foreign_workspace_fail_before_claim_or_mutation(self):
        for changes in (
            dict(key=b"x"),
            dict(trusted_public=signing.encode64(bytes(32))),
            dict(descriptor=journal.PIN | {"name": "foreign"}),
            dict(origin_release=ORIGIN | {"release_id": journal.PIN["release_id"]}),
            dict(origin_release=ORIGIN | {"name": "ci-origin-31-1"}),
            dict(key_path=self.root / "private.pem"),
            dict(image_receipt=self.image | {"source_revision": "0" * 40}),
        ):
            with self.subTest(fields=list(changes)), self.assertRaises((ValueError, OSError)):
                self.publish(**changes)
        self.validate.return_value = self.marker | {"container_id": "0" * 64}
        with self.assertRaises(Rejected):
            self.publish()
        self.prepare.assert_not_called()
        self.cluster.assert_not_called()
        self.stop.assert_not_called()
        self.assertFalse(self.api.working.mutations or self.api.journal.uploads)
        self.assertFalse((self.state / "ci-original-publish-claim").exists())

    def test_unexpected_tool_cannot_shadow_host_commands(self):
        (self.state / "bin/git").touch()
        with self.assertRaises(Rejected):
            self.publish()
        self.prepare.assert_not_called()
        self.assertFalse(self.api.journal.uploads)

    def test_alias_of_working_release_is_rejected_before_backup(self):
        with self.assertRaises(Rejected):
            self.publish(origin_release=ORIGIN | {"release_id": 71})
        self.assertEqual(len(self.api.journal.uploads), 8)
        self.copy.assert_not_called()

    def test_backup_readback_refusal_withholds_key(self):
        self.copy.side_effect = Rejected("private retained byte mismatch")
        self.assertEqual(self.invoke(), (1, ["original_publish=refused"]))
        self.assertEqual(len(self.api.working.downloads), 5)
        self.assertEqual(self.stop.call_count, 2)

    def advance_after_copy(self, seconds):
        def slow_copy(*args, **kwargs):
            self.copy_originals(*args, **kwargs)
            self.enterContext(patch("time.time", return_value=control.NOW + seconds))
            self.enterContext(patch("time.time_ns", return_value=(control.NOW + seconds) * 10**9))

        self.copy.side_effect = slow_copy

    def test_closed_historical_journal_cannot_admit_expired_live_control(self):
        self.advance_after_copy(1600)
        with self.assertRaisesRegex(Rejected, "ci_transfer_time"):
            self.publish()
        self.assertEqual(len(self.copies), 5)
        self.assertEqual(len(self.api.working.downloads), 11)

    def test_last_packet_has_only_599_seconds_after_backup(self):
        packet = self.fx.packets["validation-serving"]
        packet["context"].update(issued_at=control.NOW - 300, expires_at=control.NOW + 1500)
        packet["envelope"] = control.ci_transfer.seal(
            b"private controlled plaintext: validation-serving",
            key=control.KEY,
            context=packet["context"],
        )
        packet["ciphertext_sha256"] = digest(packet["envelope"])
        self.fresh.return_value[0].update(
            proposal_issued_at=control.NOW - 301, captured_at=control.NOW - 301
        )
        self.advance_after_copy(901)
        self.assertEqual(self.invoke(), (1, ["original_publish=refused"]))
        self.assertEqual(len(self.api.working.downloads), 11)

    def test_exactly_600_seconds_after_readback_is_sufficient(self):
        self.advance_after_copy(1000)
        self.assertEqual(self.invoke()[0], 0)
        self.assertEqual(len(self.api.working.downloads), 11)

    def test_run_superseded_during_copy_cannot_expose_producer_key(self):
        def authorize(*args, **kwargs):
            if self.copies:
                self.assertEqual(len(self.api.working.downloads), 11)
                raise Rejected("run superseded")

        self.authorize.side_effect = authorize
        self.assertEqual(self.invoke(), (1, ["original_publish=refused"]))
        self.assertEqual(len(self.copies), 5)

    def test_reconciliation_rejects_changed_tip_checkpoint_returned_receipt_or_issuer(self):
        closed = journal.workflow_checkpoints(self.public)[-1]
        tip = dict(step=8, asset_id=1007, sha256="a" * 64)
        result = dict(complete=True, tip=tip, checkpoint=closed)
        args = dict(
            public=self.public,
            storage=closed["storage"],
            last=canonical(closed),
            tip=tip,
            recovered=result,
        )
        self.assertEqual(cli._confirmed(**args), closed)
        for changes in (
            dict(recovered=result | {"complete": 1}),
            dict(recovered=result | {"tip": tip | {"asset_id": 1008}}),
            dict(recovered=result | {"checkpoint": closed | {"extra": True}}),
            dict(storage=closed["storage"] | {"repository_id": True}),
            dict(public=signing.encode64(bytes(32))),
        ):
            with self.subTest(field=next(iter(changes))), self.assertRaises(Rejected):
                cli._confirmed(**(args | changes))

    def test_public_admission_and_prior_proposal_refuse_before_private_release(self):
        with (
            patch.object(self.authorize, "side_effect", Rejected("not admitted")),
            self.assertRaises(Rejected),
        ):
            self.publish()
        (self.state / cli.campaign.producer.CLAIM).mkdir()
        with self.assertRaises(Rejected):
            self.publish()
        self.cluster.assert_not_called()
        self.prepare.assert_not_called()
        self.assertFalse(self.api.journal.uploads or self.api.working.mutations)

    def test_foreign_controller_start_blocks_original_freeze(self):
        write_json(self.state / cli.controller_intake.START, {"owner": {"container": "foreign"}})
        with self.assertRaises(Rejected):
            self.publish()
        self.prepare.assert_not_called()
        self.stop.assert_not_called()

    def test_malformed_cli_environment_is_quiet_before_preparation(self):
        for changes in (
            dict(CANDIDATE_PUBLIC_TOKEN=""),
            dict(CANDIDATE_STORE_READ="extra"),
            dict(CANDIDATE_TRANSFER_KEY="***"),
            dict(SOURCE_IMAGE_RECEIPT="{}"),
            dict(CANDIDATE_JOURNAL_RELEASE="[]"),
            dict(GITHUB_JOB="serving"),
        ):
            with (
                self.subTest(field=next(iter(changes))),
                patch.dict(os.environ, changes),
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(cli.main(["publish"]), 1)
                self.assertEqual(
                    (out.getvalue(), err.getvalue()), ("original_publish=refused\n", "")
                )
        self.prepare.assert_not_called()

    def test_invalid_command_has_only_fixed_refusal(self):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["prepare"]), 1)
        self.assertEqual((out.getvalue(), err.getvalue()), ("original_publish=refused\n", ""))

    def test_module_entry_point_requires_explicit_publish(self):
        with (
            patch.object(sys, "argv", [cli.__file__]),
            redirect_stdout(io.StringIO()) as out,
            self.assertRaises(SystemExit) as exit_status,
        ):
            runpy.run_path(cli.__file__, run_name="__main__")
        self.assertEqual(
            (exit_status.exception.code, out.getvalue()), (1, "original_publish=refused\n")
        )

    def test_portable_checks_reject_extra_tool_and_in_checkout_signer_without_posix_metadata(self):
        tool_dir = self.state / "bin"
        platform = SimpleNamespace(
            name="nt", access=os.access, X_OK=os.X_OK, environ=os.environ, pathsep=os.pathsep
        )
        with patch.object(cli, "os", platform):
            self.assertEqual(cli._signer(self.root, self.signer), self.signer)
            cli._tools(self.state)
            self.assertEqual(os.environ["PATH"].split(os.pathsep)[0], str(tool_dir))
            unexpected = tool_dir / "unexpected"
            unexpected.touch()
            with self.assertRaises(Rejected):
                cli._tools(self.state)
            with self.assertRaises(Rejected):
                cli._signer(self.root, unexpected)

    def test_signer_ancestry_and_tool_permissions_with_posix_metadata(self):
        # Exercise the hosted permission policy even on a Windows development host.
        with patch.object(cli, "os", wraps=os) as host:
            uid = getattr(os, "geteuid", lambda: 0)()
            host.name, host.geteuid, host.pathsep = "posix", lambda: uid, os.pathsep
            host.environ = os.environ
            signer = Mock()
            signer.is_absolute.return_value = True
            signer.resolve.return_value = signer
            signer.is_relative_to.return_value = False
            signer.lstat.return_value = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_uid=uid
            )
            signer.parent.lstat.return_value = SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o700, st_uid=uid
            )
            ancestor = Mock()
            signer.parent.parents = (ancestor,)
            with patch.object(cli, "Path", return_value=signer):
                for owner, mode in ((uid, 0o755), (0, 0o1777)):
                    ancestor.stat.return_value = SimpleNamespace(st_uid=owner, st_mode=mode)
                    self.assertIs(cli._signer(self.root, self.signer), signer)
                for owner, mode in ((uid, 0o777), (uid + 1, 0o755)):
                    ancestor.stat.return_value = SimpleNamespace(st_uid=owner, st_mode=mode)
                    with self.assertRaises(Rejected):
                        cli._signer(self.root, self.signer)
            folder = Mock()
            folder.lstat.return_value = signer.parent.lstat.return_value
            files = []
            for name in cli.install_ci_tools.TOOLS:
                file = Mock()
                file.name = name
                file.lstat.return_value = SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o755, st_uid=uid, st_nlink=1
                )
                files.append(file)
            folder.iterdir.return_value = files
            host.access.return_value = True
            with patch.object(cli, "safe_child", return_value=folder):
                cli._tools(self.state)
                files[0].lstat.return_value.st_mode |= 0o020
                with self.assertRaises(Rejected):
                    cli._tools(self.state)
