"""Packaging and watchdog integration contracts for native Xray process telemetry."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PREPARE = (ROOT / "prepare_android.py").read_text(encoding="utf-8")
SERVICE = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")


class ProcessTelemetryAndroidIntegration(unittest.TestCase):
    def test_android_build_copies_every_telemetry_source(self):
        for source in (
            "KingProcStats.java",
            "KingProcessTelemetry.java",
            "KingAndroidProcReader.java",
        ):
            with self.subTest(source=source):
                self.assertIn(
                    f"shutil.copy('android_src/{source}', ja)",
                    PREPARE,
                    f"{source} must be copied into the generated Android host",
                )

    def test_watchdog_samples_resources_before_health_decision(self):
        start = SERVICE.index("private void checkOnce()")
        end = SERVICE.index("\n    private void rescheduleNormal()", start)
        watchdog = SERVICE[start:end]
        self.assertIn("sampleProcessResources();", watchdog)
        self.assertLess(
            watchdog.index("sampleProcessResources();"),
            watchdog.index("core.isRunning()"),
        )

    def test_diagnostic_snapshot_exposes_all_native_resource_counters(self):
        start = SERVICE.index("public Map<String, Object> getResourceSnapshot()")
        end = SERVICE.index("\n    }", start)
        snapshot = SERVICE[start:end]
        for field in (
            '"cpuPercent"',
            '"rssKb"',
            '"threadCount"',
            '"openFdCount"',
            '"socketFdCount"',
            '"appStorageTotalBytes"',
            '"appStorageAvailableBytes"',
        ):
            with self.subTest(field=field):
                self.assertIn(field, snapshot)


if __name__ == "__main__":
    unittest.main()
