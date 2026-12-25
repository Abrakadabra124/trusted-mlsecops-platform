"""Sample CPython cache headers after uv sync --locked --no-build --compile-bytecode.

Set SOURCE_DATE_EPOCH=1 during sync. This probe checks the resulting files.
The source hash is an invalidation check. It does not authenticate the code payload.
"""

import sys
import sysconfig
import tomllib
from importlib import metadata, util
from pathlib import Path

LOCK = Path(__file__).resolve().parents[1] / "uv.lock"
SAMPLES = {
    "numpy": "numpy",
    "scikit-learn": "sklearn",
    "onnx": "onnx",
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
}


def _cache_issue(source: Path) -> str | None:
    if not source.is_file():
        return "missing_source"
    cache = Path(util.cache_from_source(str(source)))
    if not cache.is_file():
        return "missing_cache"
    with cache.open("rb", buffering=0) as stream:
        header = stream.read(16)
    if len(header) != 16 or cache.stat().st_size <= 16:
        return "truncated"
    if header[:4] != util.MAGIC_NUMBER:
        return "magic"
    if int.from_bytes(header[4:8], "little") != 3:
        return "flags"
    if header[8:] != util.source_hash(source.read_bytes()):
        return "stale"
    return None


def _qualification_issue() -> str | None:
    if sys.implementation.name != "cpython":
        return "unsupported_runtime"
    with LOCK.open("rb") as stream:
        packages = tomllib.load(stream)["package"]
    paths = {sysconfig.get_path("purelib"), sysconfig.get_path("platlib")}
    for name, module in SAMPLES.items():
        versions = [p["version"] for p in packages if p["name"] == name]
        if len(versions) != 1:
            return f"{name}_lock"
        installed = list(metadata.distributions(name=name, path=paths))
        if len(installed) != 1:
            return f"{name}_distribution"
        dist = installed[0]
        info = dist.metadata
        if info["Name"].lower().replace("_", "-") != name or info["Version"] != versions[0]:
            return f"{name}_metadata"
        source = Path(dist.locate_file(f"{module}/__init__.py"))
        if issue := _cache_issue(source):
            return f"{name}_{issue}"
    return None


def main() -> int:
    try:
        issue = _qualification_issue()
    except Exception:
        # Parser and filesystem errors can include raw input and local paths.
        issue = "unreadable_input"
    if issue:
        print(f"checked_hash_headers=fail reason={issue}")
        return 1
    print(f"checked_hash_headers=pass samples={len(SAMPLES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
else:
    import py_compile
    import unittest
    from contextlib import redirect_stdout
    from io import StringIO
    from tempfile import TemporaryDirectory
    from unittest.mock import patch

    def _compile(source, mode=py_compile.PycInvalidationMode.CHECKED_HASH):
        py_compile.compile(source, doraise=True, invalidation_mode=mode)

    class BytecodeQualification(unittest.TestCase):
        def setUp(self):
            self.enterContext(patch.object(sys, "pycache_prefix", None))
            self.site = Path(self.enterContext(TemporaryDirectory()))
            self.source = self.site / "sample.py"
            self.source.write_bytes(b'raise RuntimeError("never execute")\r\n')
            self.cache = Path(util.cache_from_source(str(self.source)))

        def test_missing_cache_is_not_created(self):
            self.assertEqual(_cache_issue(self.source), "missing_cache")
            self.assertFalse(self.cache.exists())

        def test_timestamp_and_unchecked_hash(self):
            modes = py_compile.PycInvalidationMode
            for mode in (modes.TIMESTAMP, modes.UNCHECKED_HASH):
                with self.subTest(mode=mode):
                    _compile(self.source, mode)
                    self.assertEqual(_cache_issue(self.source), "flags")

        def test_checked_hash_then_stale(self):
            _compile(self.source)
            self.assertIsNone(_cache_issue(self.source))
            self.source.write_bytes(self.source.read_bytes().replace(b"never", b"later"))
            self.assertEqual(_cache_issue(self.source), "stale")

        def test_wrong_magic_unknown_flags_and_truncation(self):
            _compile(self.source)
            data = self.cache.read_bytes()
            for damaged, issue in (
                (b"BAD!" + data[4:], "magic"),
                (data[:4] + b"\x03\x01\x00\x00" + data[8:], "flags"),
                (data[:15], "truncated"),
                (data[:16], "truncated"),
            ):
                with self.subTest(issue=issue):
                    self.cache.write_bytes(damaged)
                    self.assertEqual(_cache_issue(self.source), issue)

        def run_cli(self):
            with redirect_stdout(StringIO()) as output:
                code = main()
            return code, output.getvalue().strip()

        def test_locked_installation_and_wrong_version(self):
            self.enterContext(patch.object(sysconfig, "get_path", return_value=str(self.site)))
            with LOCK.open("rb") as stream:
                versions = {p["name"]: p["version"] for p in tomllib.load(stream)["package"]}
            for name, module in SAMPLES.items():
                version = versions[name]
                info = self.site / f"{name.replace('-', '_')}-{version}.dist-info" / "METADATA"
                info.parent.mkdir()
                info.write_text(f"Name: {name}\nVersion: {version}\n", encoding="utf-8")
                source = self.site / module / "__init__.py"
                source.parent.mkdir()
                source.write_bytes(self.source.read_bytes())
                _compile(source)
            self.assertEqual(self.run_cli(), (0, "checked_hash_headers=pass samples=5"))
            info = next(self.site.glob("uvicorn-*.dist-info/METADATA"))
            info.write_text("Name: uvicorn\nVersion: wrong\n", encoding="utf-8")
            self.assertEqual(
                self.run_cli(), (1, "checked_hash_headers=fail reason=uvicorn_metadata")
            )

        def test_read_error_is_redacted(self):
            with patch.object(Path, "open", side_effect=OSError("private path")):
                self.assertEqual(
                    self.run_cli(), (1, "checked_hash_headers=fail reason=unreadable_input")
                )
