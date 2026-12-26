"""Read two stock kind ELF files from the already cached image. Diagnostic only."""

import os
import platform
import re
import tarfile
import tempfile
import zlib
from pathlib import Path, PurePosixPath

from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest
from scripts import image_audit as audit
from scripts import image_node_kubectl_inventory as kubectl
from scripts import image_node_openssl as node
from scripts import image_node_runc as runc
from scripts.image_audit_publication import render

# Stock v1.4.3 from docs/operations/r1-kind-provenance.md, run 51732398576.
STOCK_RUNC_REVISION = "bb14dabeb7185bb72c8c86735d090dcb20f36587"
KUBEADM = "usr/bin/kubeadm"
# Expected main path, module, version, Go toolchain, rows including stdlib and Git revision.
TARGETS = {
    runc.PATH: (runc.MODULE, runc.MODULE, "v1.4.3", "go1.26.7", 25, STOCK_RUNC_REVISION),
    KUBEADM: (
        "k8s.io/kubernetes/cmd/kubeadm",
        "k8s.io/kubernetes",
        "v1.36.4",
        "go1.26.5",
        96,
        kubectl.REVISION,
    ),
}
PARENTS = {p for name in TARGETS for p in PurePosixPath(name).parents}
FILE_LIMIT = 128 * 1024**2
INFO_LIMIT = 128 * 1024
ARCHIVE_LIMIT = 4 * 1024**3
MODULE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:/[A-Za-z0-9_~+-][A-Za-z0-9_.~+-]*)+")
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+incompatible)?|\(devel\)")


def need(ok, reason):
    if not ok:
        raise Rejected("node_go_" + reason)


def read_layer(layer, files, directories):
    # Refuse ambiguous changes to this small subtree. Never unpack a tar pathname.
    seen = set()
    with tarfile.open(fileobj=layer, mode="r|", bufsize=1024**2) as tar:
        for index, member in enumerate(tar):
            path = PurePosixPath(member.name)
            need(
                index < 200000
                and not path.is_absolute()
                and ".." not in path.parts
                and "\\" not in member.name,
                "layer_path",
            )
            if path.name.startswith(".wh."):
                removed = path.parent / path.name[4:]
                need(
                    removed not in PARENTS
                    and str(removed) not in TARGETS
                    and not (path.name == ".wh..wh..opq" and path.parent in PARENTS),
                    "whiteout",
                )
            if path not in PARENTS and str(path) not in TARGETS:
                continue
            need(path not in seen and not member.linkname, "ambiguous_path")
            seen.add(path)
            if path in PARENTS:
                need(member.isdir(), "parent")
                directories.add(path)
                continue
            need(member.name.removeprefix("./") == str(path), "file_path")
            need(
                member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                and not member.issparse()
                and 64 <= member.size <= FILE_LIMIT
                and member.mode & 0o111
                and not member.mode & 0o6000,
                "file_type",
            )
            with tar.extractfile(member) as stream:
                data = stream.read(member.size + 1)
            need(
                len(data) == member.size
                and data[:7] == b"\x7fELF\x02\x01\x01"
                and data[16:18] in (b"\x02\x00", b"\x03\x00")
                and data[18:20] == b"\x3e\x00",
                "elf",
            )
            files[str(path)] = data


def check_image(details):
    need(
        details["Id"] == node.CONFIG
        and details["Os"] == "linux"
        and details["Architecture"] == "amd64"
        and details["RootFS"]["Layers"] == list(node.LAYERS),
        "identity",
    )


def read_archive(path, details):
    check_image(details)
    need(
        not path.is_symlink()
        and path.is_file()
        and path.stat().st_size <= ARCHIVE_LIMIT
        and audit.identity(path, details) == node.CONFIG,
        "archive",
    )
    files, directories = {}, set()
    with tarfile.open(path, "r:") as archive:
        with archive.extractfile("manifest.json") as source:
            (manifest,) = decode(source.read(1024**2 + 1), 1024**2)
        names = manifest["Layers"]
        need(type(names) is list and len(names) == len(node.LAYERS), "layer_count")
        for name, diff in zip(names, node.LAYERS, strict=True):
            need(
                isinstance(name, str)
                and not PurePosixPath(name).is_absolute()
                and ".." not in PurePosixPath(name).parts
                and "\\" not in name,
                "layer_name",
            )
            entry = archive.getmember(name)
            need(
                entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                and not entry.issparse()
                and 0 < entry.size <= ARCHIVE_LIMIT,
                "layer_type",
            )
            with node.verified_layer(archive, name, diff) as layer:
                read_layer(layer, files, directories)
    need(
        files.keys() == TARGETS.keys() and PARENTS - {PurePosixPath(".")} <= directories,
        "incomplete",
    )
    return files


def build_info(name, path, raw):
    # Never publish a command transcript, host filename, build flag or environment value.
    root, module, version, go, count, expected_revision = TARGETS[name]
    lines = raw.decode("utf-8").splitlines()
    need(lines and lines[0] == f"{path}: {go}" and len(raw) <= INFO_LIMIT, "toolchain")
    paths, mains, settings, modules = [], [], {}, {"stdlib": go}
    for line in lines[1:]:
        match line.lstrip().split("\t"):
            case ["path", value]:
                paths.append(value)
            case [("mod" | "dep") as kind, key, value, *check]:
                need(
                    key not in modules
                    and len(key) <= 200
                    and MODULE.fullmatch(key)
                    and len(value) <= 96
                    and VERSION.fullmatch(value)
                    and len(check) <= 1,
                    "module",
                )
                modules[key] = value
                if kind == "mod":
                    mains.append((key, value))
            case ["build", setting]:
                k, sep, v = setting.partition("=")
                need(sep and k and k not in settings, "setting")
                settings[k] = v
            case _:
                # Do not silently drop replacements, including local paths.
                raise Rejected("node_go_unsupported_record")
    revision = settings.get("vcs.revision", "")
    modified = settings.get("vcs.modified")
    need(
        paths == [root]
        and mains == [(module, version)]
        and len(modules) == count
        and settings.get("GOARCH") == "amd64"
        and settings.get("GOOS") == "linux"
        and settings.get("vcs") == "git"
        and revision == expected_revision
        and modified == "false",
        "build_identity",
    )
    rows = [[key, modules[key]] for key in sorted(modules)]
    return dict(
        revision=revision,
        vcs_modified=modified == "true",
        main_module=module,
        buildinfo_sha256=digest(raw.partition(b"\n")[2]),
        modules=rows,
        modules_sha256=digest(canonical(rows)),
    )


def collect(run):
    # Re-check both already pulled references. Inspect and save never pull or start a node.
    for reference in (node.IMAGES["baseline"], node.AMD64):
        details = audit.inspect_image(reference)
        check_image(details)
    archive = run / "stock.tar"
    need(
        audit.execute(
            ["docker", "image", "save", node.CONFIG], archive, 420, output_limit=ARCHIVE_LIMIT
        )
        == 0,
        "save",
    )
    files = read_archive(archive, details)
    records = {}
    for name, data in files.items():
        binary = run / PurePosixPath(name).name
        with binary.open("xb") as dest:
            dest.write(data)
        output = binary.with_suffix(".txt")
        need(
            audit.execute(["go", "version", "-m", str(binary)], output, 30, output_limit=INFO_LIMIT)
            == 0,
            "go",
        )
        need(bounded_read(binary, FILE_LIMIT) == data, "changed")
        info = build_info(name, binary, bounded_read(output, INFO_LIMIT))
        records["/" + name] = dict(elf_sha256=digest(data), **info)
    return dict(
        scope="stock-node-runc-kubeadm-diagnostic",
        status="inconclusive",
        diagnostic_only=True,
        release_ready=False,
        node_profile="unapproved-system",
        node_config=node.CONFIG,
        node_index=node.IMAGES["baseline"],
        node_manifest=node.AMD64,
        diff_ids=list(node.LAYERS),
        files=records,
    )


def main():
    if not (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("GITHUB_REPOSITORY") == "Abrakadabra124/trusted-mlsecops-platform"
        and platform.system() == "Linux"
        and platform.machine() == "x86_64"
    ):
        raise SystemExit("GitHub-hosted Linux x86_64 required")
    try:
        with tempfile.TemporaryDirectory(prefix="kind-go-", dir=os.environ["RUNNER_TEMP"]) as tmp:
            report = collect(Path(tmp))
        text = render(report)
        need(len(text) <= 64 * 1024 and canonical(decode(text)) == canonical(report), "report")
    except (
        OSError,
        EOFError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        tarfile.TarError,
        zlib.error,
    ) as error:
        reason = "unavailable"
        if isinstance(error, Rejected) and re.fullmatch(r"node_go_[a-z_]{1,32}", str(error)):
            reason = str(error)
        print(f"kind_go_evidence_error={reason} status=inconclusive release_ready=false")
        return 1
    print(text, flush=True)
    print("kind_go_evidence_sha256=" + digest(canonical(report)), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
