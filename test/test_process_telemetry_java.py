"""JVM regression tests for process CPU/RSS/thread/FD telemetry."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_ASSERTIONS = 14


class ProcessTelemetryJvmTest(unittest.TestCase):
    def test_process_telemetry_contract(self):
        self.assertTrue(shutil.which("javac") and shutil.which("java"),
                        "JDK (javac/java) is required to run process telemetry tests")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "classes"
            build = subprocess.run(
                ["javac", "-nowarn", "-d", str(out),
                 str(ROOT / "android_src/KingProcStats.java"),
                 str(ROOT / "android_src/KingProcessTelemetry.java"),
                 str(ROOT / "tools/java_test/KingProcessTelemetryCheck.java")],
                capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                ["java", "-cp", str(out), "com.kingvpn.king_vpn.KingProcessTelemetryCheck"],
                capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            match = re.search(r"KingProcessTelemetryCheck: (\\d+) assertions passed", run.stdout)
            self.assertIsNotNone(match, run.stdout)
            self.assertGreaterEqual(int(match.group(1)), BASELINE_ASSERTIONS)


if __name__ == "__main__":
    unittest.main()
