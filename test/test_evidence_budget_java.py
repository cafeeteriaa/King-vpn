"""Runs the Java EVIDENCE stage budget check when a JDK is present; skipped otherwise.

Covers per-candidate EVIDENCE accounting, fail-closed BUDGET_EXHAUSTED, no caching of exhausted runs and cancellation.
It compiles only the pure-Java sources, never Android code.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ANDROID_MARKERS = ("import android.", "import androidx.")


def pure_sources():
    src = os.path.join(ROOT, "android_src")
    out = []
    for name in sorted(os.listdir(src)):
        if not name.endswith(".java") or name == "KingSingBoxCoreAdapter.java":
            continue
        with open(os.path.join(src, name), encoding="utf-8") as fh:
            text = fh.read()
        if not any(marker in text for marker in ANDROID_MARKERS):
            out.append(os.path.join(src, name))
    return out


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK not available")
class EvidenceBudgetJavaTest(unittest.TestCase):
    def test_evidence_expiry_check_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            check = os.path.join(ROOT, "tools", "java_test", "KingEvidenceExpiryCheck.java")
            compile_run = subprocess.run(
                ["javac", "-Xlint:none", "-d", tmp] + pure_sources() + [check],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr[-3000:])
            run = subprocess.run(
                ["java", "-cp", tmp, "com.kingvpn.king_vpn.KingEvidenceExpiryCheck"],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-3000:])
            self.assertRegex(run.stdout, re.compile(r"OK KingEvidenceExpiryCheck \\d+ checks"))

    def test_evidence_budget_check_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            check = os.path.join(ROOT, "tools", "java_test", "KingEvidenceBudgetCheck.java")
            compile_run = subprocess.run(
                ["javac", "-Xlint:none", "-d", tmp] + pure_sources() + [check],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr[-2000:])
            run = subprocess.run(
                ["java", "-cp", tmp, "com.kingvpn.king_vpn.KingEvidenceBudgetCheck"],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-2000:])
            self.assertRegex(run.stdout, re.compile(r"OK KingEvidenceBudgetCheck \d+ checks"))


if __name__ == "__main__":
    unittest.main()
