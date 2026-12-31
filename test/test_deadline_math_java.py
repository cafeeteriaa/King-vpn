"""Compile and run overflow-boundary checks for retry/backoff deadline arithmetic."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DeadlineMathJvmTest(unittest.TestCase):
    def test_deadline_math_retry_and_backoff_boundaries(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "classes"
            sources = [
                ROOT / "android_src/KingDeadlineMath.java",
                ROOT / "android_src/KingTunReleaseRetry.java",
                ROOT / "android_src/KingStartBackoff.java",
                ROOT / "tools/java_test/KingDeadlineMathCheck.java",
            ]
            build = subprocess.run(
                ["javac", "-nowarn", "-d", str(out), *map(str, sources)],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                ["java", "-cp", str(out), "com.kingvpn.king_vpn.KingDeadlineMathCheck"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("assertions passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
