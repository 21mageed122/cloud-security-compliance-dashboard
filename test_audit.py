import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from audit import assess, compare, load_snapshot
from import_evidence import convert

ROOT = Path(__file__).resolve().parent


class AssessmentTests(unittest.TestCase):
    def test_import(self):
        self.assertEqual(convert(ROOT / "exports/manifest.json"), json.loads((ROOT / "current.json").read_text()))

    def test_gate_and_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            cmd = [sys.executable, str(ROOT / "audit.py"), str(ROOT / "baseline.json"),
                   str(ROOT / "current.json"), "--out", directory, "--fail-on-regression"]
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 1)
            rows = json.loads((Path(directory) / "findings.json").read_text())
            self.assertEqual(sorted(r["current"] for r in rows), ["fail"] + ["pass"]*5 + ["unknown"])
            self.assertIn("remediated", [r["change"] for r in rows])
            self.assertTrue((Path(directory) / "index.html").is_file())
            cmd[2] = cmd[3]
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def test_inventory_loss(self):
        old = assess(load_snapshot(ROOT / "baseline.json"))
        self.assertEqual({r["change"] for r in compare(old, {})}, {"removed"})
        self.assertEqual({r["change"] for r in compare({}, old)}, {"added"})

    def test_type_confusion(self):
        data = {("aws.s3","scope","id"): {"block_public_acls":1}}
        self.assertTrue(all(r["status"] == "unknown" for r in assess(data).values()))
