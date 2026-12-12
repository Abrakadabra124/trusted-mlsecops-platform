"""Compare the release clients using identical scanner bytes, separately from node acceptance."""

import os
import platform
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from mlsecops.contracts import Rejected, canonical, digest
from mlsecops.inventory import command
from scripts import image_audit as audit
from scripts import image_kubernetes_scans as scans
from scripts import image_node_kubectl_inventory as inv
from scripts import image_node_kubectl_scan as scan
from scripts.image_audit_contract import GO_CONTROLS, database, go_detection_control
from scripts.image_local_path_pair import scanner_database
from scripts.image_node_kubectl_inventory import need

VERSION = "v1.36.8"
REVISION = "1abd67dc4ffb0df7ceec088d2235ed34f0e2f398"
STAGED = "v0.36.8"
TOOLCHAIN = "go1.26.11"
ELF = "ce77dd448bc306a1dee7b5913fa805b2dd1d6039340b8032b17be1b1c0c79f4d"
ROWS = "a6b0ababc14e3c8f511388f4023bf692135df4e48e0b9d291bc91ceaa90969c4"
SOURCE = "646ef8f04df47aeee2af5dac3167dbae6d632ae900dbc10bd7980da93f599f7f"
ZIP_DIGESTS = {
    "k8s.io/api": "bcb8c3bd024cb367f65fc8ce459f0459244410457f028468ab737ada5d0a5e2d",
    "k8s.io/apimachinery": "5a3abd99a9ce3148ea2478fecd9c98a81daf513496aaf81861cae7840660a0d1",
    "k8s.io/cli-runtime": "6db8eb3d904fd741444c033042029b93c0d82d449ac3c70d1fc58fe970cf649d",
    "k8s.io/client-go": "b3fb428a3b04710dfff926b1f3f74c53a492c7e0c354fb678aac2db76b8ea06e",
    "k8s.io/component-base": "a1ca2ca22ab62c7bda14a61a0def0fad00836a2e9974cd76ccc9ba160d0c793b",
    "k8s.io/component-helpers": "2fb98ec99c6b9e5ef00d3e5b4afa3f28ad345a77e705f42a159fa72949c8bd02",
    "k8s.io/kubectl": "03538880e998263586a6a42299ac6c30912054573df3899956ac0c7e7a6c1aa3",
    "k8s.io/metrics": "331405d4dfbe093a0c91c5b19e53e0dafa1f90bea6ba1abdf47d767ffe24440e",
    "k8s.io/streaming": "cbc702768b8b3af4ab362fdf35181417af2f6a64b432870bbd2b546c93f8283f",
}
# Git archive expands version placeholders. Compare the original Git blobs in these two paths.
ORIGINAL = {
    "k8s.io/client-go/pkg/version/base.go": "ddf0ca8367cdc3bcede2dd2bf7452652c5858d19c3122745fb0e655a365d7504",
    "k8s.io/component-base/version/base.go": "325d57999ae3c613d47d67fd5a13e48492dc0e023651016699b029f6de81f9b5",
}


def fetch(url, target, sha):
    inv.download(url, target, 128 * 1024**2)
    need(audit.file_hash(target) == sha, "download_digest")


def compare_sources(staging, published):
    need(staging and staging == published, "staging_source_mismatch")
    return {"files": len(staging), "go_inventory_sha256": digest(canonical(staging))}


def source_evidence(run):
    need(tuple(ZIP_DIGESTS) == inv.MODULES, "module_set")
    archive = run / "kubernetes.tgz"
    fetch("https://codeload.github.com/kubernetes/kubernetes/tar.gz/" + REVISION, archive, SOURCE)
    staging = {name: {} for name in inv.MODULES}
    prefix = f"kubernetes-{REVISION}/staging/src/k8s.io/"
    with tarfile.open(archive, "r|gz") as src:
        for member in src:
            if member.name.startswith(prefix) and member.name.endswith(".go") and member.isfile():
                name, path = member.name[len(prefix) :].split("/", 1)
                module = "k8s.io/" + name
                if module in staging:
                    need(path not in staging[module], "duplicate_source_path")
                    staging[module][path] = digest(src.extractfile(member).read())
    for name, sha in ORIGINAL.items():
        path = run / name.replace("/", "-")
        fetch(
            f"https://raw.githubusercontent.com/kubernetes/kubernetes/{REVISION}/staging/src/{name}",
            path,
            sha,
        )
        module, file = name.split("/", 2)[1:]
        files = staging["k8s.io/" + module]
        need(file in files, "version_file_absent")
        files[file] = sha
    checked = {}
    for module, sha in ZIP_DIGESTS.items():
        archive = run / (module.split("/")[1] + ".zip")
        fetch(f"https://proxy.golang.org/{module}/@v/{STAGED}.zip", archive, sha)
        prefix = module + "@" + STAGED + "/"
        with zipfile.ZipFile(archive) as src:
            names = src.namelist()
            need(
                len(set(names)) == len(names) and all(n.startswith(prefix) for n in names),
                "published_paths",
            )
            files = {n[len(prefix) :]: digest(src.read(n)) for n in names if n.endswith(".go")}
            checked[module] = {**compare_sources(staging[module], files), "zip_sha256": sha}
    return checked


def candidate_info(binary):
    need(audit.file_hash(binary) == ELF, "candidate_digest")
    return inv.verify_build(
        command(["go", "version", "-m", str(binary)]), TOOLCHAIN, VERSION, REVISION, ROWS
    )


def control_database(run, cache):
    controls = {}
    db = None
    for kind, (package, version) in GO_CONTROLS.items():
        purl = f"pkg:golang/{package}@{version}"
        code, path = scan.scanner(
            run,
            "control-" + kind,
            audit.GRYPE_IMAGE,
            [purl, "--fail-on", "high", "-o", "json"],
            [(cache, "/cache", False)],
        )
        raw = scan.raw_report(path)
        go_detection_control(raw, code, kind)
        current = database(raw, datetime.now(UTC))
        need(
            raw["source"] == {"type": "purl", "target": purl} and db in (None, current),
            "control_database",
        )
        db = current
        controls[kind] = {
            "purl": purl,
            "report_sha256": audit.file_hash(path),
            "matches": len(raw["matches"]),
        }
    return db, controls


def decision(counts, results, version=STAGED):
    need(
        [(r["module"], r["version"]) for r in results] == [(name, version) for name in inv.MODULES],
        "incomplete_coordinates",
    )
    if counts.get("High") or counts.get("Critical") or any(r["status"] == "fail" for r in results):
        return "fail"
    if counts.get("Unknown") or any(r["status"] != "pass" for r in results):
        return "inconclusive"
    return "diagnostic-clear"


def measure(directory, cache, db, snapshot, versions, inventory_sha, staged):
    path = directory / "input"
    code, sbom = scan.scanner(
        directory,
        "sbom",
        audit.SYFT_IMAGE,
        ["dir:/input", "--override-default-catalogers", inv.CATALOGER, "-o", "syft-json"],
        [(path, "/input", False)],
    )
    need(code == 0, "syft_failed")
    by_id = inv.verify_sbom(scan.raw_report(sbom), versions, inventory_sha)
    sbom_sha = audit.file_hash(sbom)
    code, out = scan.scanner(
        directory,
        "primary",
        audit.GRYPE_IMAGE,
        ["sbom:/input/sbom.json", "--fail-on", "high", "-o", "json"],
        [(cache, "/cache", False), (sbom, "/input/sbom.json", False)],
    )
    need(audit.file_hash(sbom) == sbom_sha, "sbom_changed")
    raw = scan.raw_report(out)
    counts = scan.assess_original(raw, code, by_id, db)
    coordinates = tuple((m, staged) for m in inv.MODULES)
    purls = tuple(f"pkg:golang/{m}@{v}" for m, v in coordinates)
    work = directory / "supplemental"
    receipts = scans._scan_coordinates(work, cache, db, snapshot, coordinates, purls)
    results = scans._read_receipts(work, receipts, db)
    return dict(
        status=decision(counts, results, staged),
        versions=versions,
        rows_sha256=inventory_sha,
        original_severities=counts,
        original_matches=raw["matches"],
        supplemental=results,
        primary_sha256=audit.file_hash(out),
        sbom_sha256=sbom_sha,
    )


def qualify(run, report):
    report["stage"] = "verify-staging"
    report["sources"] = source_evidence(run)
    report["stage"] = "verify-elf"
    clients = {}
    for role, url, sha in (
        ("stock", inv.URL, inv.ELF_SHA),
        ("candidate", f"https://dl.k8s.io/release/{VERSION}/bin/linux/amd64/kubectl", ELF),
    ):
        binary = run / role / "input" / inv.BINARY.lstrip("/")
        binary.parent.mkdir(parents=True)
        fetch(url, binary, sha)
        clients[role] = binary
    stock = inv.build_info(command(["go", "version", "-m", str(clients["stock"])]))
    need(inv.coordinates() == inv.MODULES, "stock_staging")
    candidate = candidate_info(clients["candidate"])
    report["stage"] = "scanner-controls"
    cache, snapshot = scanner_database(run)
    scans.confirm_absent(run / "db-update.cid")
    db, controls = control_database(run, cache)
    report.update(
        database=db,
        database_files=snapshot,
        controls=controls,
        syft=audit.SYFT_IMAGE,
        grype=audit.GRYPE_IMAGE,
    )
    report["stage"] = "baseline"
    report["stock"] = measure(run / "stock", cache, db, snapshot, stock, inv.ROWS_SHA, "v0.36.4")
    report["stage"] = "candidate"
    report["candidate"] = measure(run / "candidate", cache, db, snapshot, candidate, ROWS, STAGED)
    need(snapshot == audit.snapshot(cache), "comparison_db_changed")
    inv.check_elf(clients["stock"])
    need(candidate_info(clients["candidate"]) == candidate, "changed_candidate")
    report["stage"] = "cluster-readback"
    from scripts.kubectl_candidate_smoke import smoke

    clients["candidate"].chmod(0o500)
    report["smoke"] = smoke(
        Path(".runtime").resolve(),
        clients["candidate"],
        sha256=ELF,
        version=VERSION,
        revision=REVISION,
    )
    need(audit.file_hash(clients["candidate"]) == ELF, "changed_candidate")
    report.update(stage="complete", status=report["candidate"]["status"])


def main():
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or platform.system() != "Linux"
        or platform.machine() != "x86_64"
    ):
        raise SystemExit("GitHub-hosted Linux x86_64 required")
    report = dict(
        status="inconclusive",
        release_ready=False,
        scope="kubectl-client-pair",
        source_revision=command(["git", "rev-parse", "HEAD"]),
        stock_sha256=inv.ELF_SHA,
        candidate_sha256=ELF,
        kubernetes_revision=REVISION,
        source_sha256=SOURCE,
    )
    try:
        with tempfile.TemporaryDirectory(
            prefix="client-pair-", dir=os.environ["RUNNER_TEMP"]
        ) as path:
            qualify(Path(path), report)
    except (
        Rejected,
        OSError,
        KeyError,
        ValueError,
        TypeError,
        tarfile.TarError,
        zipfile.BadZipFile,
    ) as exc:
        report.update(
            status="inconclusive",
            reason=str(exc) if isinstance(exc, Rejected) else "kubectl_unavailable",
        )
    inv.emit(report)
    return int(report["status"] != "diagnostic-clear")


if __name__ == "__main__":
    raise SystemExit(main())
