"""Offline replay of the kind package observation, never a coverage decision."""

import io
import re
import sys
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, digest, read_json
from scripts import image_node_kubectl_inventory as kubectl
from scripts import image_node_openssl as node
from scripts.image_audit_contract import exact_observation_matches

REVISION = "60173d5ddae5188b4943a90877b7a46074b19ffd"
RUN = 51725386299
JOB = 159901684252
IDENTITY = ("observed_reference", "runtime_image_id", "image_config_id", "image_id")


def report_node(report):
    if (
        report.get("scope") != "observed-runtime-image-audit-only"
        or report.get("status") != "fail"
        or report.get("source_dirty") is not False
        or {"observations", "run", "job"}.intersection(report)
        or not isinstance(report.get("components"), list)
    ):
        raise Rejected("report_scope")

    matches = []
    names = set()
    for item in report["components"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or item["name"] in names
        ):
            raise Rejected("component_identity")
        names.add(item["name"])
        roles = item.get("host_roles", [])
        observed = item.get("package_observation", {})
        if not isinstance(roles, list) or not isinstance(observed, dict):
            raise Rejected("component_identity")
        if (
            "kind-node" in roles
            or observed.get("image_id") == node.CONFIG
            or any(item.get(k) == node.CONFIG for k in IDENTITY)
        ):
            matches.append(item)
    if len(matches) != 1:
        raise Rejected("node_ambiguous_or_missing")
    item = matches[0]
    if (
        not re.fullmatch(r"runtime-[0-9]{3}", item["name"])
        or item.get("role") != "system"
        or item.get("host_roles") != ["kind-node"]
        or any(item.get(k) != node.CONFIG for k in IDENTITY)
        or item.get("coverage_profile") != "unapproved-system"
        or item.get("diagnostic_only") is not True
        or item.get("package_binding_validated") is not True
        or item.get("scan_executed") is not True
        or item.get("sbom_validated") is not False
        or item.get("reason") != "image_audit_runtime_application_coverage_unapproved"
        or "local_alias" in item
        or "containerd_export" in item
    ):
        raise Rejected("node_identity")
    return item.get("package_observation")


def qualify(mode, data):
    if (
        not isinstance(data, dict)
        or data.get("source_revision") != REVISION
        or data.get("release_ready") is not False
    ):
        raise Rejected("source_identity")
    if mode == "projection":
        if (
            data.keys() != {"run", "job", "source_revision", "release_ready", "observations"}
            or type(data["run"]) is not int
            or data["run"] != RUN
            or type(data["job"]) is not int
            or data["job"] != JOB
            or not isinstance(data["observations"], dict)
        ):
            raise Rejected("projection_identity")
        observed = data["observations"].get("kind")
    elif mode == "report":
        observed = report_node(data)
    else:
        raise Rejected("input_mode")

    if (
        not isinstance(observed, dict)
        or observed.get("image_id") != node.CONFIG
        or not exact_observation_matches(observed, 878, node.OBSERVATION)
    ):
        raise Rejected("node_inventory")

    # Only aggregate paths after the full observation has matched the repository pin.
    rows = observed["packages"]
    cli = sorted((r for r in rows if kubectl.BINARY in r["paths"]), key=canonical)
    cli_sha = digest(canonical(cli))
    if len(cli) != kubectl.COUNT or cli_sha != kubectl.ROWS_SHA:
        raise Rejected("kubectl_inventory")
    go = [r["paths"] for r in rows if r["type"] == "go-module"]
    deb = sum(r["type"] == "deb" for r in rows)
    if len(go) != 718 or deb != 160 or any(len(paths) != 1 for paths in go):
        raise Rejected("package_partition")
    by_path = Counter(path for (path,) in go)
    if by_path.pop(kubectl.BINARY, 0) != len(cli) or by_path.total() != 636:
        raise Rejected("go_partition")
    return dict(
        scope="kind-observation-only",
        release_ready=False,
        observation_rows=len(rows),
        observation_sha256=node.OBSERVATION,
        kubectl_rows=len(cli),
        kubectl_rows_sha256=cli_sha,
        other_go_by_path=dict(by_path),
        other_go_rows=by_path.total(),
        debian_rows=deb,
    )


def main(args):
    if len(args) != 2 or args[0] not in ("projection", "report"):
        print("usage: projection|report FILE.json", file=sys.stderr)
        return 2
    mode, filename = args
    path = Path(filename)
    try:
        if (
            path.suffix.lower() != ".json"
            or ".." in path.parts
            or path.drive.startswith("\\")
            or filename.startswith(("//", "\\\\"))
            or (path.drive and not path.is_absolute())
            or ":" in filename.removeprefix(path.drive)
            or path.is_reserved()
        ):
            raise Rejected("input_path")
        result = qualify(mode, read_json(path))
    except Rejected as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("input_unavailable", file=sys.stderr)
        return 2
    print(canonical(result).decode("ascii"))
    return 0


class ObservationTests(unittest.TestCase):
    def setUp(self):
        cli = [kubectl.row(f"example.org/m{i}", "v1") for i in range(82)]
        other = dict(type="go-module", paths=["/bin/example"], version="v1")
        deb = dict(type="deb", paths=["/a", "/b"], version="1")
        rows = cli + [other] * 636 + [deb] * 160
        self.obs = dict(image_id=node.CONFIG, packages=rows, package_count=878)
        ordered = dict(self.obs, packages=sorted(rows, key=canonical))
        self.enterContext(patch.object(node, "OBSERVATION", digest(canonical(ordered))))
        self.enterContext(
            patch.object(kubectl, "ROWS_SHA", digest(canonical(sorted(cli, key=canonical))))
        )
        common = dict(source_revision=REVISION, release_ready=False)
        self.projection = dict(**common, run=RUN, job=JOB, observations={"kind": self.obs})
        self.component = dict(
            **dict.fromkeys(IDENTITY, node.CONFIG),
            role="system",
            name="runtime-007",
            host_roles=["kind-node"],
            coverage_profile="unapproved-system",
            diagnostic_only=True,
            scan_executed=True,
            package_binding_validated=True,
            sbom_validated=False,
            reason="image_audit_runtime_application_coverage_unapproved",
            package_observation=self.obs,
        )
        self.report = dict(
            **common,
            source_dirty=False,
            scope="observed-runtime-image-audit-only",
            status="fail",
            components=[dict(name="worker"), self.component],
        )

    def test_projection_binding(self):
        with self.assertRaises(Rejected):
            qualify("other", self.projection)
        for change in (
            dict(job=JOB + 1),
            dict(run=RUN + 1),
            dict(run=float(RUN)),
            dict(source_revision=REVISION[:7]),
            dict(release_ready=0),
            dict(observations=None),
            dict(observations={"cilium": self.obs}),
            dict(components=[]),
        ):
            with self.subTest(keys=list(change)), self.assertRaises(Rejected):
                qualify("projection", self.projection | change)

    def test_report_binding(self):
        for change in (
            dict(scope="node-candidate-diagnostics-only"),
            dict(status="pass"),
            dict(source_dirty=True),
            dict(job=JOB),
            dict(source_revision="0" * 40),
            dict(release_ready=True),
            dict(components=[]),
            dict(components=[self.component] * 2),
            dict(components=[self.component, dict(name="runtime-007")]),
            dict(components=[self.component, dict(name="other", image_id=node.CONFIG)]),
        ):
            with self.subTest(keys=list(change)), self.assertRaises(Rejected):
                qualify("report", self.report | change)
        for key, value in (
            ("name", "system"),
            ("role", "worker"),
            ("reason", "other"),
            ("package_binding_validated", False),
            ("host_roles", []),
            ("host_roles", "kind-node"),
            ("local_alias", None),
            ("containerd_export", {}),
            ("sbom_validated", True),
            ("diagnostic_only", 1),
            ("coverage_profile", "worker"),
            ("scan_executed", False),
            *((k, "other") for k in IDENTITY),
        ):
            with self.subTest(field=key), self.assertRaises(Rejected):
                qualify("report", self.report | {"components": [self.component | {key: value}]})

    def test_moved_modified_missing_or_duplicate(self):
        rows = self.obs["packages"]
        for changed in (
            rows[1:],
            rows + rows[:1],
            [rows[1], *rows[1:]],
            [rows[0] | {"paths": ["/moved"]}, *rows[1:]],
            [*rows[:-1], rows[-1] | {"version": "2"}],
        ):
            self.obs["packages"] = changed
            with self.assertRaises(Rejected):
                qualify("projection", self.projection)
        self.obs["packages"] = rows
        self.obs["package_count"] = 879
        with self.assertRaises(Rejected):
            qualify("projection", self.projection)

    def test_ambiguous_go_paths_even_with_matching_observation(self):
        rows = self.obs["packages"]
        rows[82] = rows[82] | {"paths": ["/one", "/two"]}
        ordered = dict(self.obs, packages=sorted(rows, key=canonical))
        with (
            patch.object(node, "OBSERVATION", digest(canonical(ordered))),
            self.assertRaisesRegex(Rejected, "package_partition"),
        ):
            qualify("projection", self.projection)

    def test_independent_kubectl_pin(self):
        with patch.object(kubectl, "ROWS_SHA", "0" * 64), self.assertRaises(Rejected):
            qualify("projection", self.projection)

    def test_both_sources_preserve_multiplicity(self):
        result = qualify("projection", self.projection)
        self.obs["packages"].reverse()
        self.assertEqual(result, qualify("report", self.report))
        self.assertEqual(result["other_go_by_path"], {"/bin/example": 636})
        self.assertEqual((result["kubectl_rows"], result["debian_rows"]), (82, 160))
        self.assertIs(result["release_ready"], False)

    def test_cli_report_and_projection(self):
        for mode, data in (("report", self.report), ("projection", self.projection)):
            with (
                self.subTest(mode=mode),
                patch("mlsecops.contracts.bounded_read", return_value=canonical(data)),
                redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(main([mode, "input.json"]), 0)
                self.assertEqual(decode(output.getvalue()), qualify(mode, data))

    def test_cli_rejects_without_echoing_input(self):
        for args, raw in (
            ([], b""),
            (["other", "private.json"], b""),
            (["report", "../private.json"], b""),
            (["report", "private.json"], b'{"private":0,"private":1}'),
            (["projection", "private.json"], canonical(self.projection | {"job": 0})),
            (["projection", "private.json"], OSError("private")),
        ):
            with (
                self.subTest(mode=args[:1]),
                patch("mlsecops.contracts.bounded_read", side_effect=[raw]) as reader,
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()) as error,
            ):
                self.assertEqual(main(args), 2)
                if not raw:
                    reader.assert_not_called()
                self.assertEqual(output.getvalue(), "")
                self.assertNotIn("private", error.getvalue())


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
