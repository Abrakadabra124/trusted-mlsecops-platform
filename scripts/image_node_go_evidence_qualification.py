"""Synthetic Docker archives and Go transcripts. No external commands."""

import gzip
import io
import os
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mlsecops.contracts import Rejected, canonical, decode, digest
from scripts import image_node_go_evidence as evidence

RUNC = "usr/local/sbin/runc"
ADM = "usr/bin/kubeadm"
RUNC_REVISION = "bb14dabeb7185bb72c8c86735d090dcb20f36587"
ADM_REVISION = "bb826b1d48562f110659e64e8ec444327433db95"
ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00" + bytes(44)
PARENTS = ["usr", "usr/bin", "usr/local", "usr/local/sbin"]


def pack(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, data in entries:
            if isinstance(data, tarfile.TarInfo):
                archive.addfile(data)
                continue
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755
            if data is None:
                entry.type = tarfile.DIRTYPE
                data = b""
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


def transcript(path):
    if path.name == "runc":
        root = module = "github.com/opencontainers/runc"
        version, go, revision, count = "v1.4.3", "go1.26.7", RUNC_REVISION, 25
    else:
        root = "k8s.io/kubernetes/cmd/kubeadm"
        module = "k8s.io/kubernetes"
        version, go, revision, count = "v1.36.4", "go1.26.5", ADM_REVISION, 96
    lines = [
        f"{path}: {go}",
        f"\tpath\t{root}",
        f"\tmod\t{module}\t{version}\t",
        "\tdep\tk8s.io/example\t(devel)\t",
        *(f"\tdep\texample.org/m{i}\tv0.0.1" for i in range(count - 3)),
        "\tbuild\tGOOS=linux",
        "\tbuild\tGOARCH=amd64",
        "\tbuild\tvcs=git",
        "\tbuild\tvcs.revision=" + revision,
        "\tbuild\tvcs.modified=false",
        "\tbuild\t-ldflags=/private/build/root",
    ]
    return ("\n".join(lines) + "\n").encode()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name)
        self.path = self.run_dir / "fixture.tar"
        self.first = [(name, None) for name in PARENTS] + [
            ("opt/other", b"private unrelated file"),
            (RUNC, ELF + b"runc"),
        ]
        self.last = [(ADM, ELF + b"kubeadm")]
        self.inspect = self.enterContext(patch.object(evidence.audit, "inspect_image"))
        self.execute = self.enterContext(
            patch.object(evidence.audit, "execute", side_effect=self.fake)
        )

    def archive(self, first=None, last=None, *, corrupt=False, duplicate=False, swap=False):
        layers = [
            pack(self.first if first is None else first),
            pack(self.last if last is None else last),
        ]
        ids = tuple("sha256:" + digest(layer) for layer in layers)
        config = canonical(
            dict(
                os="linux",
                architecture="amd64",
                rootfs=dict(type="layers", diff_ids=ids),
                config={},
            )
        )
        cid = "sha256:" + digest(config)
        self.enterContext(patch.object(evidence.node, "CONFIG", cid))
        self.enterContext(patch.object(evidence.node, "LAYERS", ids))
        self.details = dict(
            Id=cid, Os="linux", Architecture="amd64", RootFS={"Layers": list(ids)}, Config={}
        )
        self.inspect.return_value = self.details
        names = ["first.tar", "second.tar.gz"]
        manifest = canonical([dict(Config="config.json", Layers=names[::-1] if swap else names)])
        members = [
            ("manifest.json", manifest),
            ("config.json", config),
            (names[0], layers[0]),
            (names[1], gzip.compress(layers[1] + (b"x" if corrupt else b""))),
        ]
        if duplicate:
            members.append(members[0])
        self.path.write_bytes(pack(members))

    def fake(self, args, output, timeout, *, output_limit):
        if args[:3] == ["docker", "image", "save"]:
            self.assertEqual(args[3:], [self.details["Id"]])
            output.write_bytes(self.path.read_bytes())
        else:
            self.assertEqual(args[:-1], ["go", "version", "-m"])
            path = Path(args[-1])
            self.assertIn(path.name, {"runc", "kubeadm"})
            self.assertEqual(path.read_bytes(), ELF + path.name.encode())
            output.write_bytes(transcript(path))
        return 0

    def test_pinned_archive_and_redacted_diagnostic(self):
        self.archive()
        result = evidence.collect(self.run_dir)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIs(result["release_ready"], False)
        self.assertIs(result["diagnostic_only"], True)
        self.assertEqual(result["node_profile"], "unapproved-system")
        self.assertEqual(set(result["files"]), {"/" + ADM, "/" + RUNC})
        for name, count, revision in ((RUNC, 25, RUNC_REVISION), (ADM, 96, ADM_REVISION)):
            info = result["files"]["/" + name]
            self.assertEqual(info["revision"], revision)
            self.assertIs(info["vcs_modified"], False)
            self.assertEqual(info["elf_sha256"], digest(ELF + Path(name).name.encode()))
            self.assertEqual(len(info["modules"]), count)
            self.assertEqual(info["modules_sha256"], digest(canonical(info["modules"])))
            self.assertIn(["k8s.io/example", "(devel)"], info["modules"])
        self.assertNotIn(b"private", canonical(result))
        self.assertNotIn(self.run_dir.name.encode(), canonical(result))
        self.assertEqual(self.execute.call_count, 3)

    def test_reject_before_save(self):
        self.archive()
        for bad in (dict(Id="wrong"), dict(RootFS={"Layers": []}), dict(Architecture="arm64")):
            self.inspect.return_value = self.details | bad
            with self.assertRaises(Rejected):
                evidence.collect(self.run_dir)
        self.execute.assert_not_called()

    def test_archive_identity_layers_and_ambiguity(self):
        for change in (dict(corrupt=True), dict(duplicate=True), dict(swap=True)):
            self.archive(**change)
            with self.assertRaises(Rejected):
                evidence.read_archive(self.path, self.details)
        self.archive()
        with (
            patch.object(evidence.node, "CONFIG", "sha256:" + "0" * 64),
            self.assertRaises(Rejected),
        ):
            evidence.read_archive(self.path, self.details)

    def test_no_links_whiteouts_escape_ambiguous_or_wrong_files(self):
        hardlink = tarfile.TarInfo(ADM)
        hardlink.type, hardlink.linkname = tarfile.LNKTYPE, RUNC
        link = tarfile.TarInfo(RUNC)
        link.type, link.linkname = tarfile.SYMTYPE, "elsewhere"
        parent = tarfile.TarInfo("usr/bin")
        parent.type, parent.linkname = tarfile.SYMTYPE, "another"
        for last in (
            [],
            self.last * 2,
            [("usr//bin/kubeadm", ELF)],
            [(ADM, b"bogus")],
            [(ADM, ELF[:18] + b"xx" + ELF[20:])],
            [("usr/bin/../bin/kubeadm", ELF)],
            [(ADM, ELF), ("./" + ADM, ELF)],
            [(ADM, hardlink)],
            [*self.last, (RUNC, link)],
            [*self.last, ("usr/bin", parent)],
            [*self.last, ("usr/local/sbin/.wh.runc", b"")],
            [*self.last, ("usr/local/.wh..wh..opq", b"")],
        ):
            self.archive(last=last)
            with self.subTest(n=len(last)), self.assertRaises(Rejected):
                evidence.read_archive(self.path, self.details)
        self.archive()
        with patch.object(evidence, "FILE_LIMIT", 64), self.assertRaises(Rejected):
            evidence.read_archive(self.path, self.details)

    def test_reject_wrong_runc_build_identity(self):
        path = self.run_dir / "runc"
        raw = transcript(path)
        revision = RUNC_REVISION.encode()
        for old, new in (
            (revision, evidence.runc.REVISION.encode()),
            (revision, revision + b" "),
            (b"vcs.modified=false", b"vcs.modified=true"),
            (b"vcs.modified=false", b"vcs.modified=false "),
        ):
            with (
                self.subTest(new=new),
                self.assertRaisesRegex(Rejected, "^node_go_build_identity$"),
            ):
                evidence.build_info(RUNC, path, raw.replace(old, new, 1))

    def test_reject_wrong_or_unprintable_build_info(self):
        path = self.run_dir / "kubeadm"
        raw = transcript(path)
        for old, new in (
            (b"go1.26.5", b"go1.26.6"),
            (b"v1.36.4", b"v1.36.8"),
            (b"cmd/kubeadm", b"cmd/kubectl"),
            (b"GOARCH=amd64", b"GOARCH=arm64"),
            (b"GOOS=linux", b"GOOS=linux\n\tbuild\tGOOS=linux"),
            (ADM_REVISION.encode(), b"a" * 40),
            (b"vcs.modified=false", b"vcs.modified=true"),
            (b"m1\t", b"m0\t"),
            (b"example.org/m0", b"/private/build"),
            (b"v0.0.1", b"/private/version"),
            (b"dep\texample.org/m0", b"=>\t/private/replacement"),
            (b"\tdep\texample.org/m0\tv0.0.1\n", b""),
        ):
            with self.subTest(old=old), self.assertRaises(Rejected):
                evidence.build_info(ADM, path, raw.replace(old, new, 1))
        path = self.run_dir / "runc"
        for old, new in (
            (b"v1.4.3", b"v1.4.4"),
            (b"go1.26.7", b"go1.26.11"),
            (RUNC_REVISION.encode(), b"bad"),
        ):
            with self.assertRaises(Rejected):
                evidence.build_info(RUNC, path, transcript(path).replace(old, new))

    def hosted(self):
        env = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": "Abrakadabra124/trusted-mlsecops-platform",
            "RUNNER_TEMP": str(self.run_dir),
        }
        self.enterContext(patch.object(evidence.os, "environ", env))
        self.enterContext(patch.object(evidence.platform, "system", return_value="Linux"))
        self.enterContext(patch.object(evidence.platform, "machine", return_value="x86_64"))

    def test_refuse_local_before_inspect(self):
        with patch.object(os, "environ", {}), self.assertRaises(SystemExit):
            evidence.main()
        self.inspect.assert_not_called()
        self.execute.assert_not_called()

    def test_public_roundtrip_and_cleanup(self):
        self.archive()
        self.hosted()
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(evidence.main(), 0)
        report, marker = output.getvalue().rstrip().rsplit("\n", 1)
        self.assertEqual(marker, "kind_go_evidence_sha256=" + digest(canonical(decode(report))))
        self.assertNotIn("private", report)
        self.assertNotIn(self.run_dir.name, report)
        self.assertEqual(list(self.run_dir.iterdir()), [self.path])

    def test_no_partial_output_after_failure(self):
        self.archive()
        self.hosted()

        def error_on_second_file(args, output, timeout, **kwargs):
            if args[-1].endswith("kubeadm"):
                raise OSError("/private/runner/path")
            return self.fake(args, output, timeout, **kwargs)

        self.execute.side_effect = error_on_second_file
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(evidence.main(), 1)
        self.assertNotIn("private", output.getvalue())
        self.assertNotIn("elf_sha256", output.getvalue())
        self.assertIn("inconclusive", output.getvalue())
        self.assertEqual(list(self.run_dir.iterdir()), [self.path])

    def test_changed_binary_rejected_and_output_bounded(self):
        self.archive()
        self.hosted()

        def changed(args, output, timeout, **kwargs):
            code = self.fake(args, output, timeout, **kwargs)
            if args[0] == "go":
                Path(args[-1]).write_bytes(b"changed")
            return code

        with (
            patch.object(evidence, "render", return_value="private" * 20000),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(evidence.main(), 1)
            self.assertNotIn("private", output.getvalue())
        self.execute.side_effect = changed
        with self.assertRaisesRegex(Rejected, "changed"):
            evidence.collect(self.run_dir)

    def test_upper_regular_file_supersedes_lower(self):
        self.archive(first=[*self.first, (ADM, ELF + b"old")])
        files = evidence.read_archive(self.path, self.details)
        self.assertEqual(files[ADM], ELF + b"kubeadm")

    def test_archive_metadata_and_parents(self):
        self.archive(first=[item for item in self.first if item[0] != "usr/bin"])
        with self.assertRaises(Rejected):
            evidence.read_archive(self.path, self.details)
        self.archive()
        with patch.object(evidence, "ARCHIVE_LIMIT", 123), self.assertRaises(Rejected):
            evidence.read_archive(self.path, self.details)
        with (
            patch.object(evidence.audit, "execute", return_value=1),
            self.assertRaisesRegex(Rejected, "save"),
        ):
            evidence.collect(self.run_dir)
