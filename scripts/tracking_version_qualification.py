"""Check tracking pins and both version guards without importing the image runtime."""

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRACKING = ROOT / "images/tracking"


class TrackingVersionTests(unittest.TestCase):
    def setUp(self):
        source = (TRACKING / "requirements.in").read_text(encoding="utf-8")
        pins = re.findall(r"^mlflow\[auth\]==(\d+\.\d+\.\d+)$", source, re.MULTILINE)
        self.assertEqual(len(pins), 1)
        self.version = pins[0]

    def test_auth_pin_includes_cp2_fix(self):
        self.assertGreaterEqual(tuple(map(int, self.version.split("."))), (3, 18, 0))

    def test_hashed_lock_matches_auth_pin(self):
        lock = (TRACKING / "requirements.lock").read_text(encoding="utf-8")
        entries = lock.replace("\\\n", "").splitlines()
        for package in ("mlflow", "mlflow-skinny", "mlflow-tracing"):
            with self.subTest(package=package):
                matches = [line.split() for line in entries if line.startswith(package + "==")]
                self.assertEqual(len(matches), 1)
                pin, *hashes = matches[0]
                self.assertEqual(pin, f"{package}=={self.version}")
                self.assertTrue(hashes)
                for value in hashes:
                    self.assertRegex(value, r"^--hash=sha256:[0-9a-f]{64}$")

    def test_servers_disable_unneeded_job_execution(self):
        for file in ("probe.py", "server.py"):
            with self.subTest(file=file):
                tree = ast.parse((TRACKING / file).read_text(encoding="utf-8"))
                values = [
                    ast.literal_eval(value)
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Dict)
                    for key, value in zip(node.keys, node.values, strict=True)
                    if isinstance(key, ast.Constant)
                    and key.value == "MLFLOW_SERVER_ENABLE_JOB_EXECUTION"
                ]
                self.assertEqual(values, ["false"])

    def test_probe_and_host_require_exact_version(self):
        for path, field in (
            (TRACKING / "probe.py", "mlflow.__version__"),
            (ROOT / "scripts/tracking_spike.py", "report.get('version')"),
        ):
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                checks = [
                    ast.unparse(node)
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Compare) and ast.unparse(node.left) == field
                ]
                self.assertEqual(checks, [f"{field} != {self.version!r}"])


if __name__ == "__main__":
    unittest.main()
