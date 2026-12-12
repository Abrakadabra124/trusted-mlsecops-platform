"""Check the frozen etcd scans and reviewed hashes before executing candidate code."""

import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mlsecops.contracts import Rejected

COMMANDS = ("etcd", "etcdctl", "etcdutl")

# Two independent builds in 49011958352 agreed before any candidate execution.
# Both archives and all three extracted ELFs passed the scanner controls.
REVIEWED_SHA256: dict[str, str] = {
    "etcd": "af11d4536508636625e96b55b21bac91c8c2980fc4c44ea3c2c22082ebb27cc7",
    "etcdctl": "79b4e81be5adffa66654c2ad9cfba8cae52c0f0fad1d9aa11ce278fad9e59609",
    "etcdutl": "fc6cc57d1df1e1b37d010c357e537d02bbfe5c58f5d6c44bb0afbe5d786db87d",
}


def verify_binaries(work):
    if set(REVIEWED_SHA256) != set(COMMANDS):
        raise Rejected("unreviewed_etcd_binaries")
    for build in ("first", "second"):
        for name in COMMANDS:
            path = work / build / name
            if path.is_symlink() or not path.is_file():
                raise Rejected("missing_etcd_binary")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != REVIEWED_SHA256[name]:
                    raise Rejected("etcd_binary_hash_mismatch")


def check(ok, message):
    if not ok:
        raise Rejected(message)


def paths(packages, module, version):
    rows = [p for p in packages if p["type"] == "go-module" and p["name"] == module]
    check(
        all(p["locations"] and p["version"] == version for p in rows),
        f"unexpected {module} version",
    )
    return {loc["path"] for p in rows for loc in p["locations"]}


def verify_scans(scans):
    def load(name):
        return json.loads((scans / name).read_bytes())

    all_paths = {"/usr/local/bin/" + name for name in COMMANDS}
    linked = {"etcd", "etcdutl"}
    expected_paths = {"/usr/local/bin/" + name for name in linked}
    advisory = "GO-2026-5932"
    database = None
    for item in ("baseline", "candidate", *COMMANDS):
        sbom = load(f"{item}.sbom.json")
        report = load(f"{item}.grype.json")
        packages = sbom["artifacts"]
        check(packages and sbom["descriptor"]["version"] == "1.54.1", f"{item}: Syft inventory")
        check(report["descriptor"]["version"] == "0.120.1", f"{item}: Grype version")
        db = report["descriptor"]["db"]["status"]
        age = datetime.now(UTC) - datetime.fromisoformat(db["built"].replace("Z", "+00:00"))
        check(
            db["valid"] is True
            and not db.get("error")
            and timedelta() <= age <= timedelta(hours=120),
            f"{item}: unusable DB",
        )
        fingerprint = (db["schemaVersion"], db["built"])
        if database is None:
            database = fingerprint
        check(database == fingerprint, f"{item}: DB changed")
        check(
            not report.get("ignoredMatches") and not report.get("alertsByPackage"),
            f"{item}: incomplete scan",
        )
        by_id = {p["id"]: p for p in packages}
        target_paths = set()
        for match in report["matches"]:
            art = match["artifact"]
            package = by_id[art["id"]]
            check(
                all(art[k] == package[k] for k in ("type", "name", "version")),
                f"{item}: SBOM mismatch",
            )
            vuln = match["vulnerability"]
            ids = {vuln["id"], *(v["id"] for v in match.get("relatedVulnerabilities", []))}
            if advisory in ids:
                check(
                    item == "baseline" and art["name"] == "golang.org/x/crypto",
                    f"{item}: {advisory}",
                )
                target_paths.update(loc["path"] for loc in package["locations"])
            if item != "baseline":
                check(
                    vuln["severity"] in {"Negligible", "Low", "Medium"},
                    f"{item}: {vuln['id']} {vuln['severity']}",
                )
        baseline = item == "baseline"
        stdlib = paths(packages, "stdlib", "go1.26.11" if baseline else "go1.26.12")
        net = paths(packages, "golang.org/x/net", "v0.62.0" if baseline else "v0.64.0")
        crypto = paths(packages, "golang.org/x/crypto", "v0.58.0" if baseline else "v0.60.0")
        check(
            not any(p["name"].startswith("golang.org/x/crypto/openpgp") for p in packages),
            f"{item}: separate OpenPGP module",
        )
        if item in {"baseline", "candidate"}:
            image_id = (scans / f"{item}.id").read_text().strip()
            check(
                sbom["source"]["metadata"]["imageID"]
                == report["source"]["target"]["imageID"]
                == image_id,
                f"{item}: scanned image differs",
            )
            check(crypto == expected_paths and net == stdlib == all_paths, f"{item}: ELF coverage")
            if item == "baseline":
                check(
                    target_paths == expected_paths,
                    "baseline did not reproduce both original findings",
                )
        else:
            check(
                sbom["source"]["type"] == "file"
                and net
                and net == stdlib
                and crypto == (net if item in linked else set()),
                f"{item}: extracted ELF coverage",
            )


if __name__ == "__main__":
    work = Path(os.environ["RUNNER_TEMP"]) / "etcd-qualification"
    try:
        verify_scans(work / "scans")
        print("Baseline, candidate and extracted ELF scan gates passed.", flush=True)
        verify_binaries(work)
    except Rejected as error:
        raise SystemExit(str(error)) from error
