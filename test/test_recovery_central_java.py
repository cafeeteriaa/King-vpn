"""Runs the Java central-recovery check when a JDK is present (CI sets one up); skipped otherwise.

The check covers single recovery ownership, the authenticated fail-closed checkpoint, the stage budget on the
pipeline and gate, concurrency and storage failure. It compiles only the pure-Java sources, never Android code.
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
class RecoveryCentralJavaTest(unittest.TestCase):
    def test_central_recovery_check_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            check = os.path.join(ROOT, "tools", "java_test", "KingRecoveryCentralCheck.java")
            compile_run = subprocess.run(
                ["javac", "-Xlint:none", "-d", tmp] + pure_sources() + [check],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr[-2000:])
            run = subprocess.run(
                ["java", "-cp", tmp, "com.kingvpn.king_vpn.KingRecoveryCentralCheck"],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-2000:])
            self.assertRegex(run.stdout, re.compile(r"OK KingRecoveryCentralCheck \d+ checks"))


if __name__ == "__main__":
    unittest.main()
