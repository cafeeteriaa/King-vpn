"""Compiles and runs the pure lifecycle state-machine checks with the JDK's javac."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [
    ROOT / "android_src" / "KingCoreLifecycle.java",
    ROOT / "android_src" / "KingStartBackoff.java",
    ROOT / "android_src" / "KingDeadlineMath.java",
    ROOT / "tools" / "java_test" / "KingCoreLifecycleCheck.java",
    ROOT / "tools" / "java_test" / "KingLifecycleRaceCheck.java",
]


class CoreLifecycleContractTest(unittest.TestCase):
    def test_lifecycle_state_machine_checks_pass(self):
        java = shutil.which("java")
        if java is None:
            self.skipTest("java runtime not installed")
        modules = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
        if "jdk.compiler" not in modules.stdout:
            self.skipTest("jdk.compiler module not available")
        with tempfile.TemporaryDirectory() as out:
            build = subprocess.run(
                [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out]
                + [str(p) for p in SOURCES],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingCoreLifecycleCheck"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("KingCoreLifecycleCheck OK", run.stdout)
            race = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingLifecycleRaceCheck"],
                                   capture_output=True, text=True, timeout=90)
            self.assertEqual(race.returncode, 0, race.stdout + race.stderr)
            self.assertIn("OK KingLifecycleRaceCheck", race.stdout)


if __name__ == "__main__":
    unittest.main()
