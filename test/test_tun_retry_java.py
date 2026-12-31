"""Compile and run KingTunReleaseRetryCheck: contract for the TUN release retry owner."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SERVICE_SOURCE = ROOT / "android_src/KingVpnService.java"


class TunRetryJvmTest(unittest.TestCase):
    def test_service_retry_task_ids_never_wrap(self):
        source = SERVICE_SOURCE.read_text(encoding="utf-8")
        guard = "if (tunRetryScheduleSeq == Long.MAX_VALUE) return false;"
        increment = "final long scheduleId = ++tunRetryScheduleSeq;"
        self.assertIn(guard, source)
        self.assertLess(source.index(guard), source.index(increment))

    def test_tun_release_retry_contract(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "classes"
            build = subprocess.run(
                ["javac", "-nowarn", "-d", str(out),
                 str(ROOT / "android_src/KingStartBackoff.java"),
                 str(ROOT / "android_src/KingDeadlineMath.java"),
                 str(ROOT / "android_src/KingTunReleaseRetry.java"),
                 str(ROOT / "tools/java_test/KingTunReleaseRetryCheck.java")],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(["java", "-cp", str(out), "com.kingvpn.king_vpn.KingTunReleaseRetryCheck"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("assertions passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
