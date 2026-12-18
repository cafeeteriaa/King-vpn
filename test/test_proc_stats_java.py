"""Compile and run KingProcStatsCheck: contract for /proc CPU and RAM parsing."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ProcStatsJvmTest(unittest.TestCase):
    def test_proc_stats_parsing_contract(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "classes"
            build = subprocess.run(
                ["javac", "-nowarn", "-d", str(out),
                 str(ROOT / "android_src/KingProcStats.java"),
                 str(ROOT / "android_src/KingProcessTelemetry.java"),
                 str(ROOT / "tools/java_test/KingProcStatsCheck.java")],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(["java", "-cp", str(out), "com.kingvpn.king_vpn.KingProcStatsCheck"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("assertions passed", run.stdout)


    def test_process_telemetry_is_connected_to_native_watchdog_and_channel(self):
        service = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")
        activity = (ROOT / "android_src/MainActivity.kt").read_text(encoding="utf-8")
        dart = (ROOT / "lib/own_vpn.dart").read_text(encoding="utf-8")
        self.assertIn("sampleProcessResources();", service)
        self.assertIn("getResourceSnapshot()", service)
        snapshot_start = service.index("public Map<String, Object> getResourceSnapshot()")
        snapshot_end = service.index("\n    }", snapshot_start)
        self.assertIn("sampleProcessResources();", service[snapshot_start:snapshot_end])
        self.assertIn('"resources" ->', activity)
        self.assertIn("ownVpnResourceSnapshot()", dart)
        self.assertIn("invokeMapMethod<Object?, Object?>('resources')", dart)
        self.assertIn("KingAndroidProcReader.INSTANCE", service)
        self.assertIn("socketFdCount", service)
        self.assertIn("appStorageAvailableBytes", service)


if __name__ == "__main__":
    unittest.main()
