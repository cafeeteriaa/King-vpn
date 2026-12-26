"""Compile and run KingTunGenerationCheck: TUN/native ownership generations (JVM, no Android).

A missing JDK is a FAILURE here, not a skip: a skipped test must never be reported as passed.
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_ASSERTIONS = 120


class TunGenerationJvmTest(unittest.TestCase):
    def test_tun_generation_contract(self):
        self.assertTrue(shutil.which("javac") and shutil.which("java"),
                        "JDK (javac/java) is required to run the generation harness")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "classes"
            build = subprocess.run(
                ["javac", "-nowarn", "-d", str(out),
                 str(ROOT / "android_src/KingStartBackoff.java"),
                 str(ROOT / "android_src/KingDeadlineMath.java"),
                 str(ROOT / "android_src/KingTunReleaseRetry.java"),
                 str(ROOT / "android_src/KingTunGenerationLedger.java"),
                 str(ROOT / "tools/java_test/KingTunGenerationCheck.java"),
                 str(ROOT / "tools/java_test/KingTunReleaseRetryCheck.java")],
                capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                ["java", "-cp", str(out), "com.kingvpn.king_vpn.KingTunGenerationCheck"],
                capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            m = re.search(r"KingTunGenerationCheck: (\d+) assertions passed", run.stdout)
            self.assertIsNotNone(m, run.stdout)
            self.assertGreaterEqual(int(m.group(1)), BASELINE_ASSERTIONS)

            retry = subprocess.run(
                ["java", "-cp", str(out), "com.kingvpn.king_vpn.KingTunReleaseRetryCheck"],
                capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            self.assertEqual(retry.returncode, 0, retry.stdout + retry.stderr)
            retry_match = re.search(r"KingTunReleaseRetryCheck: ([0-9]+) assertions passed", retry.stdout)
            self.assertIsNotNone(retry_match, retry.stdout)
            self.assertGreaterEqual(int(retry_match.group(1)), 30)


if __name__ == "__main__":
    unittest.main()
