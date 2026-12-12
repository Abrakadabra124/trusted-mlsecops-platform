"""Rebuild one diagnostic kubectl client from verified upstream inputs on hosted Linux."""

import json
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from mlsecops.contracts import Rejected, canonical, digest
from scripts import kubectl_pair as pair
from scripts.image_node_kubectl_inventory import need

GO = "go1.26.12"
ARCHIVE = "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
TREE = "ac98e4815e400ebed9aefe6a4acbf16f00c1a4e5"
LOCK = "d4a9b86ce9e5da58981a0a2f002396d40a7a5f7bc316166051bfca88e316faef"
VERSION = pair.VERSION + "+r1.1"


def verify_lock(rows):
    need(digest(canonical(rows)) == LOCK, "module_lock")
    return rows


def lock():
    return verify_lock(json.loads(Path(__file__).with_suffix(".lock.json").read_bytes()))


def check_download(row, actual):
    want = dict(Path=row["name"], Version=row["version"], Sum=row["h1"], GoModSum=row["mod_h1"])
    need(all(actual.get(k) == v for k, v in want.items()) and "Error" not in actual, "module_sum")


def replace_line(content, row, *, required):
    name = row["name"]
    pattern = rf"(?m)^(?P<prefix>(?:# |\t)?{re.escape(name)} ){re.escape(row['old'])}(?=\s|$)"
    content, n = re.subn(pattern, lambda m: m["prefix"] + row["version"], content)
    need(n == 1 or (not required and not n), "module_declaration")
    return content


def expected(stock, rows):
    versions = stock.copy()
    for r in rows:
        k = r["name"]
        if k in versions:
            need(versions[k] == r["old"], "module_base")
            versions[k] = r["version"]
    need(
        versions["stdlib"] == pair.TOOLCHAIN and versions["k8s.io/kubernetes"] == pair.VERSION,
        "release_base",
    )
    versions.update({"stdlib": GO, "k8s.io/kubernetes": pair.VERSION + "+dirty"})
    return versions


def match_binary(actual, pin):
    need(
        actual == pin and isinstance(pin, str) and re.fullmatch("[0-9a-f]{64}", pin), "rebuild_pin"
    )


def execute(args, work, env):
    result = subprocess.run(
        args, cwd=work, env=env, capture_output=True, timeout=600, stdin=subprocess.DEVNULL
    )
    if result.returncode:
        # Keep all tool output private. A failure is always blocking.
        raise Rejected(
            "kubectl_" + Path(args[0]).name + "_" + args[1].replace(" ", "_") + "_failed"
        )
    return result.stdout.decode().strip()


def vendor(source, row, archive):
    """Replace the entire selected dependency, preserving all other vendored packages."""
    name = row["name"]
    path = source / "vendor" / name
    need(
        path.is_dir()
        and not path.is_symlink()
        and path.resolve().is_relative_to(source / "vendor"),
        "vendor_path",
    )
    # Only an isolated clone in the current runner's fresh TemporaryDirectory is edited.
    prefix = name + "@" + row["version"] + "/"
    with zipfile.ZipFile(archive) as z:
        members = z.namelist()
        need(
            len(set(members)) == len(members)
            and prefix + "go.mod" in members
            and all(n.startswith(prefix) and ".." not in n.split("/") for n in members),
            "module_zip",
        )
        extracted = path.parent / ("incoming-" + path.name)
        extracted.mkdir()
        for member in members:
            rel = member.removeprefix(prefix)
            if rel in ("go.mod", "go.sum") or member.endswith("/"):
                continue
            dst = extracted / rel
            need(dst.resolve().is_relative_to(extracted), "module_path")
            dst.parent.mkdir(parents=True, exist_ok=True)
            with dst.open("xb") as out:
                out.write(z.read(member))
    shutil.rmtree(path)
    extracted.rename(path)


def prepare(work, report):
    report["stage"] = "compiler"
    bundle = work / "go.tgz"
    pair.fetch(f"https://go.dev/dl/{GO}.linux-amd64.tar.gz", bundle, ARCHIVE)
    with tarfile.open(bundle, "r:gz") as t:
        t.extractall(work, filter="data")
    env = dict(
        PATH=str(work / "go/bin") + ":/usr/bin:/bin",
        HOME=str(work),
        GOENV="off",
        GOTOOLCHAIN="local",
        GOOS="linux",
        GOARCH="amd64",
        CGO_ENABLED="0",
        GOAMD64="v1",
        GOWORK="off",
        GOPROXY="https://proxy.golang.org",
        GOSUMDB="sum.golang.org",
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_NOSYSTEM="1",
        GOMODCACHE=str(work / "modules"),
        GOCACHE=str(work / "cache"),
    )
    need(execute(["go", "version"], work, env) == "go version " + GO + " linux/amd64", "compiler")
    report["stage"] = "source"
    source = work / "kubernetes"
    execute(
        [
            "git",
            "clone",
            "--quiet",
            "--depth=1",
            "--branch",
            pair.VERSION,
            "https://github.com/kubernetes/kubernetes.git",
            str(source),
        ],
        work,
        env,
    )
    need(
        execute(["git", "rev-parse", "HEAD"], source, env) == pair.REVISION
        and execute(["git", "rev-parse", "HEAD^{tree}"], source, env) == TREE
        and not execute(["git", "status", "--porcelain"], source, env),
        "git_tree",
    )
    report["stage"] = "vendor"
    manifests = [
        source / "go.mod",
        source / "vendor/modules.txt",
        *sorted(source.glob("staging/src/k8s.io/*/go.mod")),
    ]
    for row in lock():
        name = row["name"]
        report["stage"] = "verify-" + name.split("/")[-1]
        download = json.loads(
            execute(["go", "mod", "download", "-json", name + "@" + row["version"]], work, env)
        )
        check_download(row, download)
        archive = Path(download["Zip"])
        need(pair.audit.file_hash(archive) == row["zip_sha256"], "module_archive")
        vendor(source, row, archive)
        for i, p in enumerate(manifests):
            text = p.read_text()
            updated = replace_line(text, row, required=i < 2)
            if text != updated:
                p.write_text(updated)
    env.update(GOWORK=str(source / "go.work"), GOPROXY="off")
    return source, env


def build(work, report):
    source, env = prepare(work, report)
    report["stage"] = "patched-tree"
    execute(["git", "add", "-f", "--", "go.mod", "staging/src", "vendor"], source, env)
    tree = execute(["git", "write-tree"], source, env)
    need(re.fullmatch("[a-f0-9]{40}", tree) and tree != TREE, "patched_tree")
    report.update(patched_tree=tree, stage="build")
    opts = " ".join(
        "-X " + pkg + "." + key + "=" + value
        for pkg in ["k8s.io/client-go/pkg/version", "k8s.io/component-base/version"]
        for key, value in dict(
            gitVersion=VERSION,
            gitCommit=pair.REVISION,
            gitTreeState="dirty",
            gitMajor="1",
            gitMinor="36",
            buildDate="2026-12-08T22:09:26Z",
        ).items()
    )
    out = work / "rebuilt/input/usr/bin/kubectl"
    out.parent.mkdir(parents=True)
    execute(
        [
            "go",
            "build",
            "-mod=vendor",
            "-buildvcs=true",
            "-trimpath",
            "-tags=selinux,notest,grpcnotrace",
            "-ldflags",
            "-s -w " + opts,
            "-o",
            str(out),
            "./cmd/kubectl",
        ],
        source,
        env,
    )
    report.update(stage="build-info", binary_sha256=pair.audit.file_hash(out))
    need(
        execute(["git", "write-tree"], source, env) == tree
        and not execute(["git", "diff", "--name-only"], source, env),
        "source_changed",
    )
    release = work / "official"
    pair.fetch(
        f"https://dl.k8s.io/release/{pair.VERSION}/bin/linux/amd64/kubectl", release, pair.ELF
    )
    upstream = pair.candidate_info(release)
    versions = expected(upstream, lock())
    rows_sha = digest(
        canonical(sorted((pair.inv.row(k, v) for k, v in versions.items()), key=canonical))
    )
    text = execute(["go", "version", "-m", str(out)], source, env)
    report.update(rows_sha256=rows_sha, buildinfo_sha256=digest(text.partition("\n")[2].encode()))
    observed = pair.inv.verify_build(
        text, GO, pair.VERSION + "+dirty", pair.REVISION, rows_sha, patched=True
    )
    need(observed == versions, "rebuilt_inventory")
    return out, versions


# Prior isolated hosted build 49010874298, not an acceptance decision.
REBUILD = {
    "binary_sha256": "2bf0a2490a27e72319d016699a148ec7f7e9cfc37505165cc2f7319fbfc146f3",
    "buildinfo_sha256": "511d650ded86e48ce46e762e9640c2e909efb6348baff8c63b824746e244a185",
    "patched_tree": "9338eaab34b9cd12e1b41917ecca5f2176d5a673",
    "rows_sha256": "d8e2a234fc2ba27d9d65604c0d1ef2d34f48413a1698c62710a0721d91bcad8a",
}


def pinned(report):
    need(all(report.get(k) == v for k, v in REBUILD.items()), "rebuild_mismatch")


def qualify(work, report):
    from scripts.kubectl_candidate_smoke import smoke

    out, versions = build(work, report)
    pinned(report)
    measurements = work / "measurements"
    measurements.mkdir(mode=0o700)
    pair.qualify(measurements, report)
    report["upstream_smoke"] = report.pop("smoke")
    report.update(stage="rebuilt-scan", status="inconclusive")
    cache, db, snapshot = measurements / "cache", report["database"], report["database_files"]
    match_binary(pair.audit.file_hash(out), REBUILD["binary_sha256"])
    result = pair.measure(
        work / "rebuilt", cache, db, snapshot, versions, report["rows_sha256"], pair.STAGED
    )
    report["rebuilt"] = result
    # Go marks the reviewed dependency patch as +dirty. Scan the upstream root
    # separately as well. Keep both sets of observations and fail on either.
    extra = work / "root-scan"
    receipts = pair.scans._scan_coordinates(
        extra,
        cache,
        db,
        snapshot,
        (("k8s.io/kubernetes", pair.VERSION),),
        ("pkg:golang/k8s.io/kubernetes@" + pair.VERSION,),
    )
    (root,) = pair.scans._read_receipts(extra, receipts, db)
    report["upstream_root"] = root
    need(
        root["module"] == "k8s.io/kubernetes"
        and root["version"] == pair.VERSION
        and pair.audit.snapshot(cache) == snapshot,
        "rebuilt_database",
    )
    report["stage"] = "rebuilt-api"
    report["smoke"] = smoke(
        Path(".runtime").resolve(),
        out,
        sha256=REBUILD["binary_sha256"],
        version=VERSION,
        revision=pair.REVISION,
    )
    match_binary(pair.audit.file_hash(out), REBUILD["binary_sha256"])
    if root["status"] == "fail" or result["status"] == "fail":
        status = "fail"
    elif root["status"] == "pass" and result["status"] == "diagnostic-clear":
        status = "diagnostic-clear"
    else:
        status = "inconclusive"
    report.update(stage="complete", status=status)


def main():
    if not (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and platform.system() == "Linux"
        and platform.machine() == "x86_64"
        and os.geteuid() != 0
    ):
        raise SystemExit("GitHub-hosted Linux x86_64 required")
    report = dict(
        stage="init",
        status="inconclusive",
        release_ready=False,
        kubernetes_revision=pair.REVISION,
        source_tree=TREE,
        go_sha256=ARCHIVE,
        lock_sha256=LOCK,
        scope="kubectl-rebuild-comparison",
        source_revision=pair.command(["git", "rev-parse", "HEAD"]),
        stock_sha256=pair.inv.ELF_SHA,
        candidate_sha256=pair.ELF,
        source_sha256=pair.SOURCE,
    )
    try:
        with tempfile.TemporaryDirectory(
            prefix="client-build-", dir=os.environ["RUNNER_TEMP"]
        ) as path:
            work = Path(path)
            qualify(work, report)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        Rejected,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
        tarfile.TarError,
    ) as error:
        report.update(
            status="inconclusive",
            reason=str(error) if isinstance(error, Rejected) else type(error).__name__,
        )
    pair.inv.emit(report)
    return int(report["status"] != "diagnostic-clear")


if __name__ == "__main__":
    raise SystemExit(main())
