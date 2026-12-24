"""Synthetic M06 startup interruptions and ownership checks. No live service calls."""

import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops.ci_transfer import REPOSITORY
from mlsecops.contracts import Rejected, canonical, digest, read_json, write_json
from scripts import ci_tracking_cleanup as subject
from scripts import tracking_service as service

IDS = {"pg": "1" * 64, "server": "2" * 64}
IMAGES = {"pg": "sha256:" + "3" * 64, "server": "sha256:" + "4" * 64}
STOP = ["stop", "--time", "20"]
PASS = {"status": "pass", "release_ready": False}


class TrackingCleanupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd()))).resolve()
        self.state = self.root / ".runtime/tracking-service"
        self.journal = self.state / subject.JOURNAL
        self.full = self.state / "resources.json"
        self.env = dict(
            GITHUB_ACTIONS="true",
            RUNNER_ENVIRONMENT="github-hosted",
            RUNNER_OS="Linux",
            GITHUB_REPOSITORY=REPOSITORY,
            GITHUB_WORKSPACE=str(self.root),
            GITHUB_JOB="serving",
            GITHUB_RUN_ID="42",
            GITHUB_RUN_ATTEMPT="1",
        )
        self.enterContext(patch.object(subject.os, "environ", self.env))
        self.enterContext(patch.object(sys, "platform", "linux"))
        self.spec = dict(
            schema_version=1,
            identity="a" * 32,
            image=IMAGES["server"],
            postgres_image=service.PG_IMAGE,
            port=15445,
            files={},
        )
        self.spec["config_digest"] = digest(canonical(self.spec))
        self.names = service.names(self.spec)
        self.rows = {}
        self.commands = []
        self.bad_create = self.failed_stop = None
        self.interrupt_connect = False
        self.enterContext(patch("subprocess.run", side_effect=AssertionError("external command")))
        self.enterContext(patch.object(service.socket, "socket"))
        self.enterContext(patch.object(service, "inspect_image", return_value=self.spec["image"]))
        self.enterContext(patch.object(service, "initialize", side_effect=self.initialize))
        self.enterContext(patch.object(service, "inspect", side_effect=self.inspect))
        self.enterContext(patch.object(service, "docker", side_effect=self.docker))
        self.enterContext(
            patch.object(service, "configuration", return_value=dict(postgres={}, server={}))
        )
        for name in ("seed_volume", "admin", "wait_postgres", "wait_https"):
            self.enterContext(patch.object(service, name))
        self.stop = self.enterContext(patch.object(service, "stop", wraps=service.stop))

    def initialize(self, state, image, port):
        self.assertEqual((state, image, port), (self.state, IMAGES["server"], 15445))
        write_json(state / "configuration.json", self.spec)
        return self.spec

    def inspect(self, kind, name, required=True):
        if kind == "image":
            return dict(Id=IMAGES["pg"], Os="linux", Architecture="amd64")
        if not required:
            return None
        labels = {
            service.LABEL: self.spec["identity"],
            service.CONFIG_LABEL: self.spec["config_digest"],
        }
        if kind == "network":
            return dict(
                Id=name, Internal=name == self.names["network"], Driver="bridge", Labels=labels
            )
        if kind == "volume":
            return dict(CreatedAt=name, Driver="local", Labels=labels)
        self.assertEqual(kind, "container")
        for role, row in self.rows.items():
            if name in (IDS[role], self.names[role]):
                return deepcopy(row)
        raise Rejected("missing_container")

    def create(self, args):
        role = next(k for k in IDS if self.names[k] == args[2])
        labels = dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg == "--label")
        ports = {} if role == "pg" else {"5000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "15445"}]}
        self.rows[role] = dict(
            Name="/" + self.names[role],
            Id=IDS[role],
            Image=IMAGES[role],
            Config=dict(Labels=labels, Image=IMAGES[role], User=args[args.index("--user") + 1]),
            State=dict(Running=False, Status="created"),
            HostConfig=dict(
                ReadonlyRootfs=True,
                Privileged=False,
                CapAdd=None,
                CapDrop=["ALL"],
                SecurityOpt=["no-new-privileges"],
                Memory=int(args[args.index("--memory") + 1]),
                MemorySwap=int(args[args.index("--memory-swap") + 1]),
                PidsLimit=int(args[args.index("--pids-limit") + 1]),
                NanoCpus=1_000_000_000,
                PortBindings=ports,
            ),
            Mounts=[
                dict(Type="volume", Name=n, Destination=d, RW=rw)
                for n, d, rw in service.mounts(self.spec, role)
            ],
            NetworkSettings=dict(
                Networks={self.names["network" if role == "pg" else "edge"]: {}}, Ports=ports
            ),
        )
        return SimpleNamespace(
            stdout=self.bad_create if self.bad_create is not None else (IDS[role] + "\n").encode()
        )

    def docker(self, args, **kwargs):
        self.commands.append(args)
        if args[0] == "create":
            return self.create(args)
        if args[:2] == ["network", "connect"]:
            if self.interrupt_connect:
                raise Rejected("connect")
            self.rows["server"]["NetworkSettings"]["Networks"][self.names["network"]] = {}
        elif args[0] == "start":
            role = next(k for k in IDS if args[1] in (self.names[k], IDS[k]))
            if args[1] == IDS[role]:
                self.assertEqual(read_json(self.journal)["containers"][role]["id"], args[1])
                self.assertEqual(self.full.exists(), role == "server")
            self.rows[role]["State"].update(Running=True, Status="running")
        elif args[0] == "stop":
            self.assertEqual(args[:-1], STOP)
            role = next(k for k in IDS if args[-1] == IDS[k])
            if self.failed_stop == role:
                raise Rejected("stop_failed")
            self.rows[role]["State"].update(Running=False, Status="exited")
        elif args[0] == "ps":
            self.assertEqual(args[:5], ["ps", "--all", "--quiet", "--no-trunc", "--filter"])
            key, value = args[5].removeprefix("label=").split("=", 1)
            matches = [
                row["Id"] for row in self.rows.values() if row["Config"]["Labels"].get(key) == value
            ]
            return SimpleNamespace(stdout="\n".join(matches).encode())
        else:
            self.assertIn(args[0], ("network", "volume", "run"))
        return SimpleNamespace(stdout=b"")

    def partial(self, *, server=False):
        self.interrupt_connect = server
        service.wait_postgres.side_effect = None if server else Rejected("pg_wait")
        with self.assertRaisesRegex(Rejected, "connect" if server else "pg_wait"):
            subject.start(self.root, self.state)
        self.assertFalse(self.full.exists())
        self.commands.clear()

    def stops(self):
        return [args[-1] for args in self.commands if args[0] == "stop"]

    def test_reject_non_hosted_invalid_attempt_and_different_path_before_up(self):
        with patch.object(service, "up") as up:
            for key, value in (
                ("GITHUB_ACTIONS", "false"),
                ("RUNNER_ENVIRONMENT", "self-hosted"),
                ("RUNNER_OS", "Windows"),
                ("GITHUB_REPOSITORY", "foreign/repo"),
                ("GITHUB_JOB", ""),
                ("GITHUB_RUN_ID", "01"),
                ("GITHUB_RUN_ATTEMPT", "0"),
                ("GITHUB_WORKSPACE", ""),
            ):
                with self.subTest(key=key), patch.dict(self.env, {key: value}):
                    with self.assertRaises(Rejected):
                        subject.start(self.root, self.state)
            with patch.object(sys, "platform", "win32"), self.assertRaises(Rejected):
                subject.start(self.root, self.state)
            for root, state in (
                (self.root.parent, self.state),
                (self.root, self.root / "tracking-service"),
            ):
                with self.assertRaises(Rejected):
                    subject.start(root, state)
            up.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_no_receipt_no_claim_or_discovery_by_name(self):
        for check in (subject.cleanup, subject.verify_stopped):
            with self.assertRaises(Rejected):
                check(self.state)
        self.assertFalse(self.commands)
        service.inspect.assert_not_called()
        self.stop.assert_not_called()

    def test_invalid_create_stdout_never_starts(self):
        self.bad_create = b"abcd\n"
        with self.assertRaises(Rejected):
            subject.start(self.root, self.state)
        self.assertFalse(self.journal.exists())
        self.assertFalse(any(a[0] == "start" for a in self.commands))
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)

    def test_unusable_pg_image_cannot_leave_an_unrecoverable_start(self):
        with patch.dict(IMAGES, pg="unversioned"), self.assertRaises(Rejected):
            subject.start(self.root, self.state)
        self.assertFalse(any(a[0] == "start" for a in self.commands))

    def test_duplicate_server_id_never_overwrites_registered_pg(self):
        service.wait_postgres.side_effect = lambda _: setattr(
            self, "bad_create", IDS["pg"].encode()
        )
        with self.assertRaises(Rejected):
            subject.start(self.root, self.state)
        self.assertEqual(set(read_json(self.journal)["containers"]), {"pg"})
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.assertEqual(self.stops(), [IDS["pg"]])

    def test_failed_journal_readback_blocks_first_start(self):
        with patch.object(subject, "write_json"), self.assertRaises(Rejected):
            subject.start(self.root, self.state)
        self.assertFalse(any(a[0] == "start" for a in self.commands))

    def test_attempt_and_workspace_cannot_be_reused(self):
        self.partial()
        with self.assertRaises(Rejected):
            subject.start(self.root, self.state)
        for key, value in (
            ("GITHUB_JOB", "producer"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_RUN_ID", "43"),
            ("GITHUB_WORKSPACE", str(self.root.parent)),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(self.env, {key: value}),
                self.assertRaises(Rejected),
            ):
                subject.cleanup(self.state)
        self.assertFalse(self.stops())

    def test_rewritten_journal_cannot_claim_another_attempt(self):
        subject.start(self.root, self.state)
        self.env["GITHUB_RUN_ATTEMPT"] = "2"
        record = read_json(self.journal)
        record["owner"]["run_attempt"] = "2"
        write_json(self.journal, record)
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.stop.assert_not_called()
        self.assertFalse(self.stops())

    def test_partial_refuses_foreign_or_ambiguous_observations(self):
        self.partial()
        original = self.rows["pg"]
        for change in (
            lambda row: row.update(Id="f" * 64),
            lambda row: row.update(Name="/foreign"),
            lambda row: row.update(Image=IMAGES["server"]),
            lambda row: row["Config"].update(Image=IMAGES["server"]),
            lambda row: row["Config"]["Labels"].pop(service.LABEL),
            lambda row: row["Config"]["Labels"].pop(service.CONFIG_LABEL),
            lambda row: row["Config"]["Labels"].pop(subject.ATTEMPT_LABEL),
            lambda row: row["State"].update(Running=0),
            lambda row: row["State"].pop("Running"),
            lambda row: row.pop("State"),
            lambda row: row["Config"].update(Labels=None),
        ):
            self.rows["pg"] = deepcopy(original)
            change(self.rows["pg"])
            with self.assertRaises(Rejected):
                subject.cleanup(self.state)
        self.rows.clear()
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.assertFalse(self.stops())

    def test_bad_partial_journal_cannot_authorize_stop(self):
        self.partial(server=True)
        original = read_json(self.journal)
        for change in (
            lambda record: record.update(containers={}),
            lambda record: record["containers"].pop("pg"),
            lambda record: record["containers"].update(other={}),
            lambda record: record["containers"]["pg"].update(id="1" * 12),
            lambda record: record["containers"]["pg"].update(id=IDS["server"]),
            lambda record: record["containers"]["pg"].update(image="unknown"),
            lambda record: record["containers"]["server"].update(image=IMAGES["pg"]),
            lambda record: record.update(config_digest="b" * 64),
            lambda record: record.update(identity="c" * 32),
        ):
            mutated = deepcopy(original)
            change(mutated)
            write_json(self.journal, mutated)
            with self.assertRaises(Rejected):
                subject.cleanup(self.state)
        self.assertFalse(self.stops())

    def test_no_downgrade_for_invalid_full_or_unregistered_local_service(self):
        subject.start(self.root, self.state)
        original = read_json(self.full)
        for receipt in (
            {},
            original | dict(pg=IDS["server"]),
            original | dict(server_image=IMAGES["pg"]),
        ):
            write_json(self.full, receipt)
            with self.assertRaises(Rejected):
                subject.cleanup(self.state)
        write_json(self.full, original)
        self.journal.unlink()
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.stop.assert_not_called()
        self.assertFalse(self.stops())

    def test_unknown_extra_container_never_targeted_or_counted_as_success(self):
        self.partial(server=True)
        journal = read_json(self.journal)
        del journal["containers"]["server"]
        write_json(self.journal, journal)
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.assertEqual(self.stops(), [IDS["pg"]])

    def test_full_receipt_changed_inside_stop_cannot_redirect_command(self):
        subject.start(self.root, self.state)
        original = service.verify

        def race(*args, **kwargs):
            observed = original(*args, **kwargs)
            observed["server"]["Id"] = "f" * 64
            return observed

        with patch.object(service, "verify", side_effect=race), self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.assertFalse(self.stops())

    def test_full_server_stop_error_still_attempts_pg_without_success(self):
        subject.start(self.root, self.state)
        self.failed_stop = "server"
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.stop.assert_called_once()
        self.assertEqual(self.stops(), [IDS["server"], IDS["pg"]])
        self.assertFalse(self.rows["pg"]["State"]["Running"])

    def test_partial_server_stop_error_still_attempts_pg_without_success(self):
        self.partial(server=True)
        self.rows["server"]["State"].update(Running=True, Status="running")
        self.failed_stop = "server"
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.stop.assert_not_called()
        self.assertEqual(self.stops(), [IDS["server"], IDS["pg"]])

    def test_stop_status_and_live_state_both_required(self):
        subject.start(self.root, self.state)
        for result in (None, PASS | dict(status="fail"), PASS | dict(release_ready=True), PASS):
            with patch.object(service, "stop", return_value=result), self.assertRaises(Rejected):
                subject.cleanup(self.state)
        with self.assertRaises(Rejected):
            subject.verify_stopped(self.state)
        self.assertFalse(self.stops())

    def test_still_running_after_partial_stop_is_not_success(self):
        self.partial()

        def ignore_stop(args):
            if args[0] != "stop":
                return self.docker(args)

        with patch.object(service, "docker", side_effect=ignore_stop), self.assertRaises(Rejected):
            subject.cleanup(self.state)

    def test_pg_only_registered_before_start_and_idempotent_cleanup(self):
        self.partial()
        self.assertEqual(subject.cleanup(self.state), PASS)
        self.assertEqual(subject.cleanup(self.state), PASS)
        self.assertEqual(self.stops(), [IDS["pg"]])
        self.stop.assert_not_called()
        with self.assertRaises(Rejected):
            subject.verify_stopped(self.state)

    def test_server_registered_before_connect_only_running_pg_stopped(self):
        self.partial(server=True)
        self.assertEqual(set(read_json(self.journal)["containers"]), set(IDS))
        self.assertEqual(subject.cleanup(self.state), PASS)
        self.assertEqual(self.stops(), [IDS["pg"]])
        self.stop.assert_not_called()

    def test_full_cleanup_and_independent_readback(self):
        result = subject.start(self.root, self.state)
        self.assertEqual(result["status"], "pass")
        self.assertIs(result["release_ready"], False)
        self.assertEqual(result["endpoint"], "https://127.0.0.1:15445")
        self.assertEqual([a[1] for a in self.commands if a[0] == "start"], list(IDS.values()))
        self.assertEqual(subject.cleanup(self.state), PASS)
        self.assertEqual(self.stops(), [IDS["server"], IDS["pg"]])
        self.commands.clear()
        self.assertEqual(subject.verify_stopped(self.state), PASS)
        for role in IDS:
            row = self.rows[role]
            row["State"].update(Running=True, Status="running")
            with self.assertRaises(Rejected):
                subject.verify_stopped(self.state)
            row["State"].update(Running=False, Status="exited")
        self.rows["pg"]["Config"]["Labels"].pop(subject.ATTEMPT_LABEL)
        with self.assertRaises(Rejected):
            subject.verify_stopped(self.state)
        self.assertTrue(all(a[0] == "ps" for a in self.commands))
        self.stop.assert_called_once()

    def test_local_contract_and_repeat_up_preserved(self):
        with patch.object(sys, "platform", "win32"), patch.dict(self.env, clear=True):
            for _ in range(2):
                self.assertEqual(service.up(self.root, self.state, 15445)["status"], "pass")
                self.assertEqual(service.stop(self.state)["status"], "pass")
            self.failed_stop = "server"
            with self.assertRaises(Rejected):
                service.stop(self.state)
        self.assertEqual(self.stops(), [IDS["server"], IDS["pg"]] * 2 + [IDS["server"]])
        self.assertEqual(
            [a[1] for a in self.commands if a[0] == "start"], [self.names[k] for k in IDS] * 2
        )
        self.assertFalse(self.journal.exists())
        for row in self.rows.values():
            self.assertNotIn(subject.ATTEMPT_LABEL, row["Config"]["Labels"])

    def test_local_cli_still_uses_plain_service_calls(self):
        state = Path(service.__file__).resolve().parents[1] / ".runtime/tracking-service"
        root = state.parent.parent
        for action, arguments in (("up", (root, state, 15445)), ("stop", (state,))):
            with (
                patch.object(sys, "argv", ["tracking_service", action]),
                patch.object(service, action, return_value=PASS) as command,
                patch("builtins.print") as output,
            ):
                self.assertEqual(service.main(), 0)
                command.assert_called_once_with(*arguments)
                output.assert_called_once_with(canonical(PASS).decode())
        self.assertFalse(self.commands)

    def test_invalid_binary_create_result_is_rejected(self):
        self.bad_create = b"\xff"
        with self.assertRaises(Rejected):
            subject.start(self.root, self.state)
        self.assertFalse(any(a[0] == "start" for a in self.commands))

    def test_up_without_complete_registration_cannot_report_success(self):
        with patch.object(service, "up", return_value=PASS), self.assertRaises(Rejected):
            subject.start(self.root, self.state)

    def test_failed_second_write_preserves_pg_but_inventory_remains_unverified(self):
        def first_only(path, value):
            if "server" in value["containers"]:
                raise Rejected("interrupted_write")
            write_json(path, value)

        with (
            patch.object(subject, "write_json", side_effect=first_only),
            self.assertRaisesRegex(Rejected, "interrupted_write"),
        ):
            subject.start(self.root, self.state)
        self.assertEqual([a[1] for a in self.commands if a[0] == "start"], [IDS["pg"]])
        self.assertEqual(set(read_json(self.journal)["containers"]), {"pg"})
        with self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.assertEqual(self.stops(), [IDS["pg"]])

    def test_failed_inventory_and_unknown_state_never_confirm_shutdown(self):
        subject.start(self.root, self.state)
        self.assertEqual(subject.cleanup(self.state), PASS)
        self.commands.clear()
        with (
            patch.object(service, "docker", side_effect=Rejected("unknown")),
            self.assertRaises(Rejected),
        ):
            subject.verify_stopped(self.state)
        self.rows["server"]["State"].update(Status="restarting")
        with self.assertRaises(Rejected):
            subject.verify_stopped(self.state)
        self.assertFalse(self.stops())

    def test_post_stop_receipt_loss_does_not_downgrade_to_partial(self):
        subject.start(self.root, self.state)

        def delete_receipt(*args, **kwargs):
            result = self.stop(*args, **kwargs)
            self.full.unlink()
            return result

        with patch.object(service, "stop", side_effect=delete_receipt), self.assertRaises(Rejected):
            subject.cleanup(self.state)
        self.assertEqual(self.stops(), [IDS["server"], IDS["pg"]])

    def test_m06_ordinary_up_preserves_hosted_registration(self):
        subject.start(self.root, self.state)
        initial = [read_json(path) for path in (self.full, self.journal)]
        with self.assertRaises(Rejected):
            service.up(self.root, self.state, 15445, register=lambda *args: None)
        self.assertEqual(service.up(self.root, self.state, 15445)["status"], "pass")
        self.assertEqual(initial, [read_json(path) for path in (self.full, self.journal)])
        self.assertEqual(subject.cleanup(self.state), PASS)
        self.assertEqual(subject.verify_stopped(self.state), PASS)
        self.assertEqual(self.stops(), [IDS["server"], IDS["pg"]])
