"""Compile and run the live transport measurement harness on the JDK."""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ANDROID = os.path.join(ROOT, "android_src")
HARNESS = os.path.join(ROOT, "tools", "java_test", "KingLiveMeasurementCheck")


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK unavailable")
class LiveMeasurementJavaTest(unittest.TestCase):
    def test_live_measurement_contract(self):
        sources = []
        for name in sorted(os.listdir(ANDROID)):
            if not name.endswith(".java") or name == "KingSingBoxCoreAdapter.java":
                continue
            path = os.path.join(ANDROID, name)
            with open(path, encoding="utf-8") as source:
                content = source.read()
            if "import android." not in content and "import androidx." not in content:
                sources.append(path)
        sources.append(HARNESS + ".java")
        with tempfile.TemporaryDirectory() as tmp:
            build = subprocess.run(
                ["javac", "--add-modules", "jdk.httpserver", "-Xlint:none", "-d", tmp, *sources],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                ["java", "--add-modules", "jdk.httpserver", "-cp", tmp,
                 "com.kingvpn.king_vpn.KingLiveMeasurementCheck"],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("OK KingLiveMeasurementCheck", run.stdout)


if __name__ == "__main__":
    unittest.main()
