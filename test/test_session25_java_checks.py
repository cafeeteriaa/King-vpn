"""Session 25 JVM checks: live measurement runner (real local sockets) and expired-evidence rules.

Compiles the pure-Java sources (no Android imports) together with each check and runs it. Skipped when no JDK is present.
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
class Session25JavaChecksTest(unittest.TestCase):
    def _run_check(self, name, pattern):
        with tempfile.TemporaryDirectory() as tmp:
            check = os.path.join(ROOT, "tools", "java_test", name + ".java")
            compile_run = subprocess.run(
                ["javac", "-encoding", "UTF-8", "-Xlint:none", "-d", tmp] + pure_sources() + [check],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr[-2000:])
            run = subprocess.run(
                ["java", "-cp", tmp, "com.kingvpn.king_vpn." + name],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-2000:])
            self.assertRegex(run.stdout, re.compile(pattern))

    def test_live_measurement_check_passes(self):
        self._run_check("KingLiveMeasurementCheck", r"OK KingLiveMeasurementCheck \d+ checks")

    def test_evidence_expiry_check_passes(self):
        self._run_check("KingEvidenceExpiryCheck", r"OK KingEvidenceExpiryCheck \d+ checks")


if __name__ == "__main__":
    unittest.main()
