"""Compile and run the pure process-scoped TUN ownership ledger contracts."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [
    ROOT / "android_src" / "KingTunGenerationLedger.java",
    ROOT / "tools" / "java_test" / "KingTunGenerationLedgerCheck.java",
]


class TunGenerationLedgerContractTest(unittest.TestCase):
    def test_ownership_lifecycle_orphan_recovery_and_concurrent_claims(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as out:
            build = subprocess.run(
                ["javac", "-Xlint:all", "-d", out] + [str(path) for path in SOURCES],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                ["java", "-cp", out, "com.kingvpn.king_vpn.KingTunGenerationLedgerCheck"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("OK KingTunGenerationLedgerCheck", run.stdout)


if __name__ == "__main__":
    unittest.main()
