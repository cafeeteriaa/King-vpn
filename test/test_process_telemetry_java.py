"""Compile and run the pure-Java procfs telemetry sampler contract tests."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ProcessTelemetryJavaTest(unittest.TestCase):
    def test_process_telemetry_contract(self):
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK is unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "classes"
            out.mkdir()
            build = subprocess.run(
                [javac, "-nowarn", "-d", str(out),
                 str(ROOT / "android_src/KingProcStats.java"),
                 str(ROOT / "android_src/KingProcessTelemetry.java"),
                 str(ROOT / "tools/java_test/KingProcessTelemetryCheck.java")],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                [java, "-cp", str(out), "com.kingvpn.king_vpn.KingProcessTelemetryCheck"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("KingProcessTelemetryCheck OK: 10 checks", run.stdout)


if __name__ == "__main__":
    unittest.main()
