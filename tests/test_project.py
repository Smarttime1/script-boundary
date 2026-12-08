import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import run
from product import PRODUCT

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / PRODUCT["example"]


def cli(*args):
    return subprocess.run([sys.executable, str(ROOT / "run.py"), *args], cwd=ROOT,
                          text=True, encoding="utf-8", capture_output=True, timeout=8,
                          env={**os.environ, "PYTHONUTF8": "1"})


class TestProject(unittest.TestCase):
    def test_audit_matches_expected_signal(self):
        answer = cli("audit", str(EX), "--json")
        self.assertEqual(answer.returncode, 0, answer.stderr)
        report = json.loads(answer.stdout)
        self.assertEqual(run.severity(report), PRODUCT["target"])
        self.assertEqual(report["product"], PRODUCT["name"])

    def test_works_with_network_disabled(self):
        with patch("socket.socket", side_effect=AssertionError("Unexpected network use")):
            report = run.inspect_file(str(EX))
        self.assertEqual(run.severity(report), PRODUCT["target"])

    def test_identical_inputs_have_no_regression(self):
        answer = cli("compare", str(EX), str(EX), "--json", "--fail-on", "low")
        self.assertEqual(answer.returncode, 0, answer.stderr)
        comparison = json.loads(answer.stdout)
        self.assertEqual((comparison["added"], comparison["removed"]), ([], []))
        self.assertGreaterEqual(comparison["unchanged"], 1)

    def test_delta_counts_repeated_findings(self):
        old = {"findings": [{"severity": "low", "message": "removed"}]}
        new = {"findings": [{"severity": "high", "message": "added"}] * 2}
        answer = run.compare(old, new)
        self.assertEqual(answer["added"][0]["count"], 2)
        self.assertEqual(answer["removed"][0]["message"], "removed")

    def test_mission_feedback_pass_and_fail(self):
        self.assertEqual(cli("mission", "--guess", PRODUCT["target"]).returncode, 0)
        self.assertEqual(cli("mission", "--guess", "none").returncode, 4)

    def test_invalid_input_and_safe_export(self):
        self.assertEqual(cli("audit", "https://example.invalid/").returncode, 3)
        value = run.review_html({"summary": "<test>", "findings": []})
        self.assertNotIn("<test>", value)
        self.assertIn("&lt;test&gt;", value)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "report.html")
            self.assertEqual(cli("audit", str(EX), "--report", str(path)).returncode, 0)
            before = path.read_bytes()
            self.assertEqual(cli("audit", str(EX), "--report", str(path)).returncode, 3)
            self.assertEqual(before, path.read_bytes())
