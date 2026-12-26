"""Offline entry and failure contracts for the manual hosted campaign."""

import io
import os
import re
import textwrap
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from mlsecops.contracts import Rejected, write_json

ROOT = Path(__file__).resolve().parents[1]
FLOW = ROOT / ".github/workflows/candidate-cross-job.yml"
ACTION = ROOT / ".github/actions/campaign-image-receive/action.yml"
JOBS = ("image", "producer", "shared", "serving", "image_cleanup")
PREPARE = "scripts.ci_original_bootstrap prepare-isolated"
ISSUE = "scripts.ci_original_publish publish-isolated"
CAPTURE = "scripts.ci_primary_job capture"
PUBLISH = "scripts.ci_primary_job publish"
CRITERIA = "fedcba9876543210" * 4
PIN = "0123456789abcdef" * 4
SECURITY_PIN = "bca9876543210fed" * 4
STATISTICAL_PIN = "a13579bf02468cde" * 4
DECISION_PIN = "dcba9876543210fe" * 4
PINS = (PIN, SECURITY_PIN, STATISTICAL_PIN, DECISION_PIN)
PIN_FIELDS = ("isolation_pin", "security_pin", "statistical_pin", "decision_pin")
BOOTSTRAP = (
    f"original_bootstrap=pass\nisolation_pin={PIN}\nsecurity_pin={SECURITY_PIN}\n"
    f"statistical_pin={STATISTICAL_PIN}\ndecision_pin={DECISION_PIN}\n"
)


def job(text, name):
    match = re.search(rf"^  {name}:\n(.+?)(?=^  \w+:|\Z)", text, re.M | re.S)
    if not match:
        raise AssertionError(f"Missing job {name}")
    return match[1]


def step(text, title):
    return text.split("      - name: " + title + "\n", 1)[1].split("\n      - ", 1)[0]


def embedded(block):
    script = block.split("<<'PY'", 1)[1].split("\n          PY", 1)[0]
    return textwrap.dedent(script)


def definitions(block):
    """Run the workflow's own embedded definitions, omitting its invocation."""
    source = embedded(block).split("\ntry:\n", 1)[0]
    scope = {}
    exec(compile(source, str(FLOW), "exec"), scope)
    return scope


class CampaignWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.flow = FLOW.read_text(encoding="utf-8")

    def test_operator_draft_checked_offline_only(self):
        contracts = job(self.flow, "contracts")
        self.assertIn('"ci_primary_draft"', contracts)
        self.assertNotIn("-m scripts.ci_primary_draft", self.flow)
        self.assertNotIn("CANDIDATE_DRAFT_CONFIG", self.flow)

    def test_dispatch_graph_and_closed_permissions(self):
        self.assertIn("          - run-original-campaign\n", self.flow)
        image = job(self.flow, "image")
        condition = next(line for line in image.splitlines() if "if: &campaign" in line)
        for guard in (
            "github.ref_protected",
            "github.event_name == 'workflow_dispatch'",
            "inputs.operation == 'run-original-campaign'",
            "github.repository == 'Abrakadabra124/trusted-mlsecops-platform'",
            "github.repository_id == '1407811916'",
            "!github.event.repository.private",
            "!github.event.repository.fork",
            "github.ref == 'refs/heads/qualify/candidate-cross-job'",
        ):
            self.assertIn(guard, condition)
            self.assertIn(guard, job(self.flow, "image_cleanup"))
        self.assertIn("needs: contracts", image)
        for name in ("producer", "shared", "serving"):
            body = job(self.flow, name)
            self.assertIn("if: *campaign", body)
            self.assertIn("environment: candidate-store-write", body)
            self.assertIn(
                "needs: " + ("image" if name == "producer" else "[image, producer]"), body
            )
            self.assertIn("permissions: *campaign_read", body)
        cleanup = job(self.flow, "image_cleanup")
        self.assertIn("needs: [image, producer, shared, serving]", cleanup)
        self.assertIn("always() && needs.image.result != 'skipped'", cleanup)
        self.assertIn("actions: write", cleanup)
        self.assertEqual(self.flow.count("actions: write"), 1)
        self.assertIn("needs: probe_upload", job(self.flow, "probe_reader"))
        self.assertIn("candidate-store-read", job(self.flow, "probe_reader"))
        self.assertNotIn("run-original-campaign", job(self.flow, "probe_upload"))

    def test_artifact_paths_order_and_action_pins(self):
        action = ACTION.read_text(encoding="utf-8")
        positions = [
            action.index(term)
            for term in (
                "ci_campaign_image precheck",
                "actions/download-artifact@",
                "ci_campaign_image receive",
                "ci_campaign_image local-cleanup",
            )
        ]
        self.assertEqual(positions, sorted(positions))
        reference = (ROOT / ".github/workflows/source-image-transfer.yml").read_text()
        upload = re.compile(
            r"uses: actions/upload-artifact@[^\n]+(?:\n        with:)(?:\n          [^\n]+)+"
        )
        self.assertEqual(upload.findall(self.flow), upload.findall(reference))
        self.assertIn("artifact-ids: " + "$" + "{{ inputs.artifact }}", action)
        self.assertIn("path: .runtime/source-image", action)
        for use in re.findall(r"uses: (\S+)", self.flow + action):
            if not use.startswith("./"):
                self.assertRegex(use, r"^[\w/-]+@[a-f0-9]{40}$")
        for forbidden in (
            "actions/cache",
            "upload-pages",
            "ci_campaign_terminal cleanup",
            "secrets: inherit",
        ):
            self.assertNotIn(forbidden, self.flow + action)

    def test_public_criteria_pinned_before_build_and_checked_before_receiving(self):
        image = job(self.flow, "image")
        self.assertIn(
            "    outputs:\n      criteria_sha256: ${{ steps.criteria.outputs.criteria_sha256 }}\n",
            image,
        )
        self.assertRegex(
            image,
            r"      - &campaign_sync\n        run: uv sync [^\n]+\n"
            r"      - name: [^\n]+\n        id: criteria\n"
            r"        run: \.venv/bin/python -B -W error -m scripts\.m18_criteria inventory\n"
            r"      - name: [^\n]+\n        id: build\n",
        )
        producer, shared = job(self.flow, "producer"), job(self.flow, "shared")
        route = "          M18_CRITERIA_SHA256: ${{ needs.image.outputs.criteria_sha256 }}\n"
        start = "      - *campaign_checkout\n      - *campaign_uv\n      - *campaign_sync\n"
        self.assertIn(
            f"    steps:\n{start}      - &check_criteria\n"
            "        name: Check the public M18 criteria\n"
            f"        env:\n{route}"
            "        run: .venv/bin/python -B -W error -m scripts.m18_criteria check-campaign\n"
            "      - &receive_image\n",
            producer,
        )
        self.assertIn(
            f"    steps: &receiver_steps\n{start}      - *check_criteria\n      - *receive_image\n",
            shared,
        )
        self.assertIn("    steps: *receiver_steps\n", job(self.flow, "serving"))
        for body, title, command in (
            (producer, "Publish the original producer", ISSUE),
            (shared, "Capture original receiver evidence", CAPTURE),
            (shared, "Publish verified receiver evidence", PUBLISH),
        ):
            block = step(body, title)
            self.assertIn("          CAMPAIGN_COMMAND: " + command + "\n" + route, block)
            self.assertIn("        run: *native_command", block)
        self.assertEqual(self.flow.count("M18_CRITERIA_SHA256:"), 4)
        self.assertEqual(self.flow.count("scripts.m18_criteria "), 2)

    def test_secret_and_key_routing(self):
        producer = job(self.flow, "producer")
        shared = job(self.flow, "shared")
        self.assertIn("steps: *receiver_steps", job(self.flow, "serving"))
        capture = step(shared, "Capture original receiver evidence")
        publish = step(shared, "Publish verified receiver evidence")
        for body, own, other in ((capture, "READ", "WRITE"), (publish, "WRITE", "READ")):
            self.assertIn(
                "CANDIDATE_STORE_" + own + ": " + "$" + "{{ secrets.CANDIDATE_STORE_" + own + " }}",
                body,
            )
            self.assertNotIn("CANDIDATE_STORE_" + other, body)
        self.assertIn("needs.producer.outputs.producer_public", capture)
        self.assertIn("steps.capture.outputs.receiver_public", publish)
        self.assertNotIn(
            "CANDIDATE_STORE_", step(producer, "Prepare the original producer").split("run:")[0]
        )
        self.assertIn("CANDIDATE_STORE_WRITE:", step(producer, "Publish the original producer"))
        self.assertIn("steps.issue.outputs.producer_public", producer)
        for role in ("shared", "serving"):
            self.assertIn("steps.capture.outputs.receiver_public", job(self.flow, role))
        for name in ("image", "image_cleanup"):
            self.assertNotIn("secrets.", job(self.flow, name))
        for name in JOBS:
            self.assertNotIn("continue-on-error", job(self.flow, name))

    def test_only_issue_receives_the_private_step_output(self):
        producer = job(self.flow, "producer")
        prepare = step(producer, "Prepare the original producer")
        issue = step(producer, "Publish the original producer")
        self.assertIn("id: prepare\n", prepare)
        self.assertIn("id: issue\n", issue)
        self.assertIn("CAMPAIGN_COMMAND: " + PREPARE + "\n", prepare)
        self.assertIn("CAMPAIGN_COMMAND: " + ISSUE + "\n", issue)
        self.assertIn("run: *native_command", issue)
        outside = self.flow.replace(prepare, "").replace(issue, "").lower()
        for field in PIN_FIELDS:
            ref = "$" + "{{ steps.prepare.outputs." + field + " }}"
            self.assertIn(f"          CANDIDATE_{field.upper()}: {ref}\n", issue)
            self.assertEqual(issue.lower().count(field), 2)
            self.assertNotIn(field, prepare.split("run:", 1)[0].lower())
            self.assertNotIn(field, outside)
        self.assertEqual(self.flow.lower().count("steps.prepare.outputs"), len(PIN_FIELDS))
        self.assertNotRegex(producer.lower(), r"\bsteps\s*(?:\[|\.\s*\*|\))")
        self.assertNotIn("$", prepare.split("run: &native_command", 1)[1])
        self.assertEqual(
            producer.split("    outputs:\n")[1].split("    steps:\n")[0],
            "      producer_public: " + "$" + "{{ steps.issue.outputs.producer_public }}\n",
        )

    def test_output_parser_requires_exact_success_single_canonical_key(self):
        scope = definitions(step(job(self.flow, "producer"), "Prepare the original producer"))
        key = "A" * 43 + "="
        valid = b"original_publish=pass\nproducer_public=" + key.encode() + b"\n"
        self.assertEqual(scope["public_output"](valid, "original_publish", "producer_public"), key)
        for bad in (
            valid + b"\n",
            b"debug\n" + valid,
            valid.rstrip(),
            valid.replace(b"pass", b"fail"),
            valid.replace(b"producer_public", b"other"),
            valid + f"decision_pin={DECISION_PIN}\n".encode(),
            valid + f"statistical_pin={STATISTICAL_PIN}\n".encode(),
            valid + f"security_pin={SECURITY_PIN}\n".encode(),
            valid + f"isolation_pin={PIN}\n".encode(),
            valid.replace(b"AA=", b"AB="),
        ):
            with self.subTest(bad=bad), self.assertRaises(Exception):
                scope["public_output"](bad, "original_publish", "producer_public")

    def test_protected_preflight_sees_only_pat_presence_and_cleanup_is_owned(self):
        producer = job(self.flow, "producer")
        preflight = step(producer, "Validate private configuration")
        for key in ("CANDIDATE_STORE_READ", "CANDIDATE_STORE_WRITE"):
            self.assertEqual(preflight.count(key), 1)
            self.assertIn("secrets." + key + " != ''", preflight)
        self.assertIn('("READER_PRESENT", "WRITER_PRESENT", "TRUST_PRESENT")', preflight)
        self.assertLess(
            producer.index("Validate private configuration"), producer.index("id: prepare")
        )
        clean = producer.split("      - &clean_keys\n", 1)[1]
        self.assertIn("always() && steps.keys.outcome == 'success'", clean)
        self.assertIn("stat -c '%d:%i' -- \"$dir\"", clean)
        self.assertIn('rmdir -- "$dir"', clean)
        self.assertIn('! -e "$dir" && ! -L "$dir"', clean)
        self.assertNotIn("rm -r", clean)
        self.assertIn("- *clean_keys", job(self.flow, "shared"))
        self.assertIn("ci_producer_cluster cleanup", producer)
        for name in JOBS:
            self.assertNotIn("ci_origin_backup cleanup", job(self.flow, name))

    def test_interrupted_prepare_recovers_tracking_before_cluster_cleanup(self):
        producer = job(self.flow, "producer")
        title = "Recover owned tracking service after interrupted preparation"
        cluster = "Recover the recorded producer cluster after interrupted preparation"
        self.assertEqual(self.flow.count("ci_original_repeat.recover("), 1)
        self.assertLess(producer.index("id: issue\n"), producer.index(title))
        block = step(producer, title)
        self.assertIn(f"      - name: {title}\n{block}\n      - name: {cluster}\n", producer)
        guard, run = textwrap.dedent(block).splitlines()
        self.assertEqual(
            guard,
            "if: always() && (steps.prepare.outcome == 'failure' "
            "|| steps.prepare.outcome == 'cancelled')",
        )
        prefix, code, suffix = run.split("'")
        self.assertEqual(prefix, "run: .venv/bin/python -B -W error -c ")
        self.assertEqual(suffix, " >/dev/null 2>&1")
        self.assertEqual(
            code,
            "from pathlib import Path; from scripts import ci_original_repeat; "
            "ci_original_repeat.recover(Path.cwd())",
        )
        with patch("scripts.ci_original_repeat", create=True) as repeat:
            exec(code, {})
            repeat.recover.assert_called_once_with(Path.cwd())
            repeat.recover.side_effect = Rejected("tracking_unconfirmed")
            with self.assertRaisesRegex(Rejected, "tracking_unconfirmed"):
                exec(code, {})
            self.assertEqual(repeat.recover.call_count, 2)

    def test_interrupted_prepare_requires_security_cleanup_before_producer_cleanup(self):
        producer = job(self.flow, "producer")
        recovery = step(
            producer, "Recover the recorded producer cluster after interrupted preparation"
        )
        lines = textwrap.dedent(recovery).splitlines()
        self.assertEqual(len(lines), 5)
        self.assertEqual(
            lines[:3],
            [
                "if: always() && (steps.prepare.outcome == 'failure' || steps.prepare.outcome == 'cancelled')",
                "run: |",
                '  export PATH="$GITHUB_WORKSPACE/.runtime/bin:$PATH"',
            ],
        )
        python = "  .venv/bin/python -B -W error"
        self.assertEqual(
            lines[4], python + " -m scripts.ci_producer_cluster cleanup >/dev/null 2>&1"
        )
        prefix, code, suffix = lines[3].split("'")
        self.assertEqual(prefix, python + " -c ")
        self.assertEqual(suffix, " >/dev/null 2>&1 || exit 1")
        self.assertEqual(
            code,
            "from pathlib import Path; from scripts import ci_security_clusters; "
            "ci_security_clusters.cleanup(Path.cwd())",
        )
        self.assertEqual(self.flow.count("ci_security_clusters.cleanup("), 1)
        with patch("scripts.ci_security_clusters", create=True) as clusters:
            clusters.cleanup.side_effect = Rejected("foreign_generation")
            with self.assertRaisesRegex(Rejected, "foreign_generation"):
                exec(code, {})
            clusters.cleanup.assert_called_once_with(Path.cwd())
            clusters.reset_mock(side_effect=True)
            exec(code, {})
            clusters.cleanup.assert_called_once_with(Path.cwd())

    def test_stale_and_foreign_descriptors_refuse_before_prepare(self):
        producer = job(self.flow, "producer")
        self.assertLess(
            producer.index("Validate private configuration"), producer.index("id: prepare")
        )
        check = definitions(step(producer, "Validate private configuration"))["descriptors"]
        base = dict(repository_id=1465012664, target_commitish="d" * 40)
        rows = [
            base | dict(release_id=i, name=n)
            for i, n in enumerate(("ci-journal-test", "ci-primary-101-2", "ci-origin-101-2"), 1)
        ]
        check(*rows, 101, 2)
        for index, override in (
            (0, {"name": "ci-other"}),
            (0, {"target_commitish": "main"}),
            (1, {"name": "ci-primary-101-1"}),
            (2, {"name": "ci-origin-102-2"}),
            (2, {"repository_id": 1407811916}),
            (2, {"release_id": 2}),
            (1, {"release_id": True}),
            (0, {"extra": "private"}),
        ):
            changed = [row.copy() for row in rows]
            changed[index].update(override)
            with self.subTest(index=index, override=override), self.assertRaises(Exception):
                check(*changed, 101, 2)

    def test_privilege_proof_requires_exact_attempt_and_each_measured_job(self):
        block = step(
            job(self.flow, "contracts"), "Require a completed operator-pinned store privilege proof"
        )
        verify = definitions(block)["verify"]
        pin = dict(run_id=123, run_attempt=2, head_sha="a" * 40)
        repo = dict(
            id=1407811916,
            full_name="Abrakadabra124/trusted-mlsecops-platform",
            private=False,
            fork=False,
        )
        base = dict(
            head_sha=pin["head_sha"], run_attempt=2, status="completed", conclusion="success"
        )
        run = base | dict(
            id=123,
            repository=repo,
            head_repository=repo,
            event="workflow_dispatch",
            head_branch="qualify/store-access-v1",
            path=".github/workflows/candidate-cross-job.yml",
        )
        jobs = [
            base | dict(run_id=123, id=i, name=name)
            for i, name in enumerate(
                ("contracts", "probe_upload", "probe_reader", "probe_cleanup"), 1
            )
        ]
        root = "repos/" + repo["full_name"] + "/actions/runs/123"
        routes = {
            root: run,
            root + "/attempts/2": run.copy(),
            root + "/attempts/2/jobs?per_page=100": dict(total_count=4, jobs=jobs),
        }

        def api(method, path):
            self.assertEqual(method, "GET")
            return routes[path]

        verify(api, pin)
        with patch.dict(run, head_branch="qualify/store-access-v2"):
            with self.assertRaises(Exception):
                verify(api, pin)
            with patch.dict(routes[root + "/attempts/2"], head_branch="qualify/store-access-v2"):
                verify(api, pin)
        # A third proof is valid only for the separately reviewed and locked commit.
        exact_sha = "d8c8878fec5b6124b178a45eb8afbb6be2a25b2c"
        with ExitStack() as stack:
            for row in (run, routes[root + "/attempts/2"]):
                stack.enter_context(patch.dict(row, head_branch="qualify/store-access-v3"))
            with self.assertRaises(Exception):
                verify(api, pin)
            for row in (pin, run, routes[root + "/attempts/2"], *jobs):
                stack.enter_context(patch.dict(row, head_sha=exact_sha))
            verify(api, pin)
            with patch.dict(jobs[2], conclusion="skipped"), self.assertRaises(Exception):
                verify(api, pin)
        for row, changes in (
            (run, {"run_attempt": 3}),
            (run, {"head_branch": "main"}),
            (run, {"event": "push"}),
            (repo, {"fork": True}),
            (routes[root + "/attempts/2"], {"head_sha": "b" * 40}),
            (jobs[3], {"conclusion": "cancelled"}),
            (jobs[2], {"conclusion": "skipped"}),
            (jobs[2], {"conclusion": "failure"}),
            (jobs[1], {"conclusion": "failure"}),
            (jobs[2], {"name": "probe_upload"}),
            (jobs[2], {"name": "other"}),
            (jobs[0], {"run_attempt": 1}),
            (routes[root + "/attempts/2/jobs?per_page=100"], {"total_count": 5}),
        ):
            with (
                self.subTest(changes=changes),
                patch.dict(row, changes),
                self.assertRaises(Exception),
            ):
                verify(api, pin)

    def command_fixture(self):
        block = step(job(self.flow, "producer"), "Prepare the original producer")
        scope = definitions(block)
        temp = Path(self.enterContext(TemporaryDirectory())).resolve()
        folder = temp / "campaign-keys"
        folder.mkdir(mode=0o700)
        checkout = temp / "repo"
        checkout.mkdir()
        self.enterContext(patch.object(Path, "cwd", return_value=checkout))
        info = folder.stat()
        folder.with_suffix(".owner").write_text(f"{info.st_dev}:{info.st_ino}\n")
        output = temp / "out"
        output.touch()
        original_lstat = Path.lstat

        def mode(path):
            st = original_lstat(path)
            if os.name == "nt" and (path == folder or path.parent == folder):
                parts = list(st)
                parts[0] = (st.st_mode & ~0o777) | (0o700 if path == folder else 0o600)
                return os.stat_result(parts)
            return st

        self.enterContext(patch.object(Path, "lstat", mode))
        self.enterContext(patch.object(os, "geteuid", return_value=info.st_uid, create=True))
        inputs = (
            "CANDIDATE_PUBLIC_TOKEN CANDIDATE_STORE_READ CANDIDATE_STORE_WRITE CANDIDATE_TRANSFER_KEY "
            "CANDIDATE_RECEIVER_PUBLIC CANDIDATE_PRODUCER_PUBLIC SOURCE_IMAGE_RECEIPT "
            "CANDIDATE_PRIMARY_RELEASE CANDIDATE_ORIGIN_RELEASE CANDIDATE_JOURNAL_PUBLIC CANDIDATE_JOURNAL_RELEASE"
        )
        env = dict.fromkeys(inputs.split(), "fixture")
        env.update(
            RUNNER_TEMP=str(temp),
            PATH="fixture-tools",
            PRIVATE_OTHER="unused",
            CANDIDATE_ISOLATION_PIN="f" * 64,
            CANDIDATE_SECURITY_PIN="e" * 64,
            CANDIDATE_STATISTICAL_PIN="d" * 64,
            CANDIDATE_DECISION_PIN="c" * 64,
            M18_CRITERIA_SHA256=CRITERIA,
            M18_CRITERIA_SHA256_EXTRA="a" * 64,
            CANDIDATE_TRUST_PEM="fixture-pem",
            CANDIDATE_JOURNAL_SIGNER_PEM="fixture-pem",
            GITHUB_OUTPUT=str(output),
        )
        self.wrapper = compile(embedded(block), str(FLOW), "exec")
        return scope, folder, output, env

    def refused_command(self, scope, env, response, *, launched, side_effect=None):
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(
                scope["subprocess"],
                "run",
                return_value=SimpleNamespace(stdout=response),
                side_effect=side_effect,
            ) as child,
            redirect_stdout(io.StringIO()) as logged,
            redirect_stderr(io.StringIO()) as errors,
            self.assertRaises(SystemExit) as refusal,
        ):
            exec(self.wrapper, {})
        self.assertEqual(refusal.exception.code, "campaign_command=refused")
        self.assertEqual(child.call_count, int(launched))
        self.assertEqual((logged.getvalue(), errors.getvalue()), ("", ""))

    def test_prepare_rejects_missing_invalid_or_reused_pins(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = PREPARE
        valid = BOOTSTRAP.encode()
        for field, pin in zip(PIN_FIELDS, PINS, strict=True):
            line = f"{field}={pin}\n".encode()
            raw = pin.encode()
            for value in (
                b"",
                *(other.encode() for other in PINS if other != pin),
                raw.upper(),
                raw[:-1],
                raw + b"0",
                b"g" * 64,
                b"\xff" * 64,
                b"\nother=1",
                None,
            ):
                bad = valid.replace(line, b"") if value is None else valid.replace(raw, value)
                with self.subTest(field=field, value=value):
                    self.refused_command(scope, env, bad, launched=True)
                    self.assertEqual(output.read_bytes(), b"")
                    self.assertEqual(list(folder.iterdir()), [])

    def test_prepare_rejects_noncanonical_or_extra_output_without_masking(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = PREPARE
        env.pop("M18_CRITERIA_SHA256")
        valid = BOOTSTRAP.encode()
        header, isolation, security, statistical, decision = valid.splitlines(keepends=True)
        for bad in (
            header,
            header + security,
            header + security + isolation,
            header + isolation + isolation + security,
            header + security + statistical,
            header + isolation + statistical,
            header + security + isolation + statistical,
            header + isolation + statistical + security,
            header + isolation + isolation + security + statistical,
            header + security + isolation + statistical + decision,
            header + isolation + statistical + security + decision,
            header + isolation + security + decision + statistical,
            valid + security,
            valid + statistical,
            valid + decision,
            valid.replace(b"decision_pin", b"statistical_pin"),
            valid.replace(b"decision_pin", b"other"),
            valid.replace(b"statistical_pin", b"security_pin"),
            valid.replace(b"statistical_pin", b"other"),
            valid.replace(b"security_pin", b"other"),
            valid.replace(b"pass", b"fail"),
            valid.replace(b"isolation_pin", b"other"),
            valid.replace(b"\n", b"\r\n"),
            valid.rstrip(),
            valid + b"\n",
            b"debug\n" + valid,
            valid + b"::add-mask::untrusted\n",
            valid + valid,
            valid[:-2] + b"g\n",
            valid[:-2] + b"\xff\n",
            header + isolation,
            header + isolation + security,
        ):
            with self.subTest(bad=bad):
                self.refused_command(scope, env, bad, launched=True)
                self.assertEqual(output.read_bytes(), b"")
                self.assertEqual(list(folder.iterdir()), [])

    def test_any_mask_failure_leaves_all_pins_unwritten(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = PREPARE
        masks = [call("::add-mask::" + value, flush=True) for value in PINS]
        for index in range(len(masks)):
            with self.subTest(index=index):
                effects = [None] * index + [OSError("mask failed")]
                with patch("builtins.print", side_effect=effects) as printed:
                    self.refused_command(scope, env, BOOTSTRAP.encode(), launched=True)
                self.assertEqual(printed.call_args_list, masks[: index + 1])
                self.assertEqual(output.read_bytes(), b"")
                self.assertEqual(list(folder.iterdir()), [])

    def test_issue_rejects_missing_or_invalid_pin_and_no_legacy_fallback(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = ISSUE
        names = tuple("CANDIDATE_" + field.upper() for field in PIN_FIELDS)
        for name in names:
            for value in (
                None,
                "",
                CRITERIA,
                *(env[other] for other in names if other != name),
                PIN.upper(),
                PIN[:-1],
                PIN + "0",
                PIN + "\n",
                "x" * 64,
                PIN + "\nother=1",
            ):
                changed = env.copy()
                changed.pop(name)
                if value is not None:
                    changed[name] = value
                with (
                    self.subTest(name=name, value=value),
                    patch.object(scope["key_files"], "opened") as opened,
                ):
                    self.refused_command(scope, changed, b"", launched=False)
                    opened.assert_not_called()
        for old in ("scripts.ci_original_bootstrap prepare", "scripts.ci_original_publish publish"):
            with self.subTest(old=old):
                self.refused_command(scope, env | dict(CAMPAIGN_COMMAND=old), b"", launched=False)
        self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(output.read_bytes(), b"")

    def test_issue_refuses_echoed_pins_without_public_output(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = ISSUE
        public = "original_publish=pass\nproducer_public=" + "A" * 43 + "=\n"
        for field in PIN_FIELDS:
            leaked = field + "=" + env["CANDIDATE_" + field.upper()] + "\n"
            for response in (leaked + public, public + leaked):
                with self.subTest(field=field, prefix=response.startswith(leaked)):
                    self.refused_command(scope, env, response.encode(), launched=True)
                    self.assertEqual(output.read_bytes(), b"")
                    self.assertEqual(list(folder.iterdir()), [])

    def test_invalid_criteria_refuse_each_command_before_key_or_child(self):
        scope, folder, output, env = self.command_fixture()
        env.pop("M18_CRITERIA_SHA256")
        invalid = (
            None,
            "",
            CRITERIA.upper(),
            CRITERIA[:-1],
            CRITERIA + "0",
            "g" * 64,
            CRITERIA + "\n",
            CRITERIA + "\nother=1",
        )
        for command in (ISSUE, CAPTURE, PUBLISH):
            for value in invalid:
                changed = env | dict(CAMPAIGN_COMMAND=command)
                if value is not None:
                    changed["M18_CRITERIA_SHA256"] = value
                with (
                    self.subTest(command=command, value=value),
                    patch.object(scope["key_files"], "opened") as opened,
                ):
                    self.refused_command(scope, changed, b"", launched=False)
                    opened.assert_not_called()
        self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(output.read_bytes(), b"")

    def test_prepare_refuses_checkout_output_and_cleans_up_on_key_failure(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = PREPARE
        wrong = Path.cwd() / "out"
        wrong.touch()
        self.refused_command(
            scope, env | dict(GITHUB_OUTPUT=str(wrong)), BOOTSTRAP.encode(), launched=False
        )
        self.assertEqual(wrong.read_bytes(), b"")
        env.pop("CANDIDATE_TRUST_PEM")
        self.refused_command(scope, env, b"", launched=False)
        self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(output.read_bytes(), b"")

    def test_prepare_rejects_replaced_step_output_before_disclosing_the_pin(self):
        scope, folder, output, env = self.command_fixture()
        env["CAMPAIGN_COMMAND"] = PREPARE
        original = output.with_suffix(".original")

        def replace_channel(*args, **kwargs):
            output.rename(original)
            output.touch()
            return SimpleNamespace(stdout=BOOTSTRAP.encode())

        self.refused_command(scope, env, b"", launched=True, side_effect=replace_channel)
        self.assertEqual((original.read_bytes(), output.read_bytes()), (b"", b""))
        self.assertEqual(list(folder.iterdir()), [])

    def test_actual_command_boundary_and_key_removal(self):
        scope, folder, output, base = self.command_fixture()
        producer = dict(
            GITHUB_ACTIONS="true",
            RUNNER_ENVIRONMENT="github-hosted",
            RUNNER_OS="Linux",
            GITHUB_WORKSPACE=str(Path.cwd()),
            GITHUB_REPOSITORY="fixture/repo",
            GITHUB_RUN_ID="123",
            GITHUB_RUN_ATTEMPT="2",
            GITHUB_JOB="producer",
            GITHUB_SHA="a" * 40,
            SOURCE_IMAGE_RECEIPT=base["SOURCE_IMAGE_RECEIPT"],
        )
        # M06 and M10 derive these from the intake receipt and the original freeze.
        inherited = (
            "M06_DEMO_SHA256",
            "M10_RELEASE_REPORT_SHA256",
            "M10_STORAGE_DEMO_SHA256",
            "M10_KEYS_SHA256",
            "M10_TRUST_SHA256",
        )
        base.update(dict.fromkeys(inherited, "b" * 64))
        public = "A" * 43 + "="
        tests = (
            (PREPARE, BOOTSTRAP, "CANDIDATE_TRUST_FILE", None),
            (
                ISSUE,
                "original_publish=pass\nproducer_public=" + public + "\n",
                "CANDIDATE_JOURNAL_KEY_FILE",
                "WRITE",
            ),
            (
                CAPTURE,
                "primary_capture=pass\nreceiver_public=" + public + "\n",
                "CANDIDATE_TRUST_FILE",
                "READ",
            ),
            (PUBLISH, "primary_publish=pass\n", None, "WRITE"),
        )
        for command, status, keyfile, role in tests:
            env = base | dict(CAMPAIGN_COMMAND=command)
            if command in (PREPARE, ISSUE):
                env.update(producer)
            if command == ISSUE:
                self.assertEqual(
                    output.read_text(),
                    f"isolation_pin={PIN}\nsecurity_pin={SECURITY_PIN}\n"
                    f"statistical_pin={STATISTICAL_PIN}\ndecision_pin={DECISION_PIN}\n",
                )
                for line in output.read_text().splitlines():
                    name, value = line.split("=")
                    env["CANDIDATE_" + name.upper()] = value

            def run(args, *, env, stdout, stderr, check):
                self.assertEqual(args[1:], ["-B", "-W", "error", "-m", *command.split()])
                self.assertTrue(check)
                self.assertEqual(stderr, scope["subprocess"].DEVNULL)
                self.assertEqual(stdout, scope["subprocess"].PIPE)
                if command in (PREPARE, ISSUE):
                    self.assertEqual({name: env[name] for name in producer}, producer)
                self.assertTrue(env.keys().isdisjoint(inherited))
                for name in scope["COMMAND_FILES"]:
                    self.assertEqual(env[name], os.devnull)
                self.assertEqual(
                    {k: v for k, v in env.items() if k.endswith("_PIN")},
                    {
                        "CANDIDATE_ISOLATION_PIN": PIN,
                        "CANDIDATE_SECURITY_PIN": SECURITY_PIN,
                        "CANDIDATE_STATISTICAL_PIN": STATISTICAL_PIN,
                        "CANDIDATE_DECISION_PIN": DECISION_PIN,
                    }
                    if command == ISSUE
                    else {},
                )
                self.assertEqual(
                    {k: v for k, v in env.items() if k.startswith("M18_")},
                    {} if command == PREPARE else {"M18_CRITERIA_SHA256": CRITERIA},
                )
                self.assertNotIn("PRIVATE_OTHER", env)
                self.assertFalse(any(k.endswith("_PEM") for k in env))
                self.assertEqual(
                    {k for k in env if k.startswith("CANDIDATE_STORE_")},
                    {"CANDIDATE_STORE_" + role} if role else set(),
                )
                if keyfile:
                    self.assertEqual(Path(env[keyfile]).read_bytes(), b"fixture-pem")
                    self.assertEqual(Path(env[keyfile]).parent, folder)
                return SimpleNamespace(stdout=status.encode())

            with (
                self.subTest(command=command),
                patch.dict(os.environ, env, clear=True),
                patch.object(scope["subprocess"], "run", run),
                redirect_stdout(io.StringIO()) as logged,
                redirect_stderr(io.StringIO()) as errors,
                patch("builtins.print", wraps=print) as printed,
            ):
                exec(self.wrapper, {})
                self.assertEqual(errors.getvalue(), "")
                self.assertEqual(list(folder.iterdir()), [])
                if command == PREPARE:
                    self.assertEqual(
                        printed.call_args_list[: len(PINS)],
                        [call("::add-mask::" + value, flush=True) for value in PINS],
                    )
                    self.assertEqual(
                        logged.getvalue(),
                        f"::add-mask::{PIN}\n::add-mask::{SECURITY_PIN}\n"
                        f"::add-mask::{STATISTICAL_PIN}\n::add-mask::{DECISION_PIN}\n"
                        "original_bootstrap=pass\n",
                    )
                else:
                    for value in PINS:
                        self.assertNotIn(value, logged.getvalue())
                    self.assertCountEqual(logged.getvalue().splitlines(), status.splitlines())
            if keyfile:
                self.refused_command(scope, env, b"", launched=True, side_effect=KeyboardInterrupt)
                self.assertEqual(list(folder.iterdir()), [])
                with (
                    patch.dict(os.environ, env, clear=True),
                    patch.object(scope["subprocess"], "run", side_effect=RuntimeError),
                    self.assertRaises(RuntimeError),
                ):
                    scope["invoke"]()
                self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(
            output.read_text().splitlines(),
            [
                "isolation_pin=" + PIN,
                "security_pin=" + SECURITY_PIN,
                "statistical_pin=" + STATISTICAL_PIN,
                "decision_pin=" + DECISION_PIN,
                "producer_public=" + public,
                "receiver_public=" + public,
            ],
        )

    def test_sql_stop_validates_original_owner_even_if_publish_never_started(self):
        producer = job(self.flow, "producer")
        block = step(
            producer, "Stop and verify the owned producer SQL independently of publication"
        )
        self.assertIn("always() && (steps.prepare.outcome", block)
        self.assertNotIn("steps.issue", block)
        scope = definitions(block)
        state = Path(self.enterContext(TemporaryDirectory())).resolve()
        marker = dict(workspace_id="workspace", container_id="container", port=15439)
        source = dict(
            source_revision="a" * 40, source_fingerprint="b" * 64, image_id="sha256:" + "c" * 64
        )
        owner = dict(repository="public", run_id=17, run_attempt=2, producer_job="producer")
        record = dict(
            workspace_id="workspace",
            run_owner=owner.copy(),
            baseline_empty=True,
            sql=None,
            source=source,
        )
        for module, method, value in (
            ("image", "owner_record", "observed"),
            ("image", "receipt", source),
            ("ci_campaign_producer", "run_owner", owner),
            ("storage_pki", "workspace_id", "workspace"),
            ("storage_bootstrap", "validate", marker),
        ):
            self.enterContext(patch.object(scope[module], method, return_value=value))
        self.enterContext(
            patch.object(
                scope["ci_producer_cluster"].recovery,
                "Recovery",
                return_value=SimpleNamespace(record=record),
            )
        )
        stop = Mock()
        offline = Mock()
        self.enterContext(patch.object(scope["m17_recovery_native"], "stop_owned", stop))
        self.enterContext(patch.object(scope["shared_serving_receipt"], "offline_pin", offline))
        with self.assertRaises(Rejected):
            scope["stop"](state, "{}", True)
        stop.assert_not_called()
        scope["stop"](state, "{}", False)
        stop.assert_called_once_with(state / ".runtime")
        offline.assert_called_once_with(state / ".runtime")
        for row, mutation in (
            (record, {"source": {}}),
            (record, {"workspace_id": "foreign"}),
            (record["run_owner"], {"run_attempt": 1}),
            (marker, {"workspace_id": "foreign"}),
            (marker, {"port": 15440}),
        ):
            with patch.dict(row, mutation), self.assertRaises(Exception):
                scope["stop"](state, "{}", False)
        stop.assert_called_once()
        ready = state / ".runtime/evidence/storage-bootstrap.json"
        write_json(ready, dict(status="ready", container_id="foreign"))
        with self.assertRaises(Rejected):
            scope["stop"](state, "{}", True)
        stop.assert_called_once()
        write_json(ready, dict(status="ready", container_id=marker["container_id"]))
        with patch.object(scope["ci_producer_recovery"], "stop_target") as target:
            scope["stop"](state, "{}", True)
            target.assert_called_once_with(state / ".runtime", marker)
            target.side_effect = Rejected("recovery_target")
            with self.assertRaisesRegex(Rejected, "recovery_target"):
                scope["stop"](state, "{}", True)
        self.assertEqual(stop.call_count, 3)
        self.assertEqual(offline.call_count, 3)
