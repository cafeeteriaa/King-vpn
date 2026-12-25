"""Source contract for fresh native CPU/RSS telemetry reaching diagnostics."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAIN = (ROOT / "lib/main.dart").read_text(encoding="utf-8")
OWN = (ROOT / "lib/own_vpn.dart").read_text(encoding="utf-8")
SERVICE = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")


class NativeResourceTelemetryWiring(unittest.TestCase):
    def test_native_snapshot_is_sampled_on_request_and_exposed_in_diagnostics(self):
        start = SERVICE.index("public Map<String, Object> getResourceSnapshot()")
        end = SERVICE.index("\n    }", start)
        self.assertIn("sampleProcessResources();", SERVICE[start:end])
        self.assertIn("await _refreshOwnNativeResourceSnapshot();", MAIN)
        self.assertIn("ownVpnResourceSnapshot()", MAIN)
        self.assertIn("nativeResourceLine", MAIN)
        self.assertIn("cpuPercent", MAIN)
        self.assertIn('"ramRssKb"', SERVICE)
        self.assertIn('"ramRssValid"', SERVICE)
        self.assertIn("_nativeResourceSnapshot['ramRssKb']", MAIN)
        self.assertIn("_nativeResourceSnapshot['ramRssValid']", MAIN)
        self.assertIn("rssKb", MAIN)
        self.assertIn("threadCount", MAIN)
        self.assertIn("openFdCount", MAIN)
        self.assertIn('"threadCount"', SERVICE)
        self.assertIn('"openFdCount"', SERVICE)
        self.assertIn('"socketFdCount"', SERVICE)
        self.assertIn('"appStorageAvailableBytes"', SERVICE)
        self.assertIn("Debug.getNativeHeapAllocatedSize()", SERVICE)
        self.assertIn("Debug.getNativeHeapSize()", SERVICE)
        self.assertIn("Debug.getNativeHeapFreeSize()", SERVICE)
        self.assertIn('out.put("nativeHeapValid"', SERVICE)
        self.assertIn("KingAndroidProcReader.INSTANCE", SERVICE)
        android_reader = (ROOT / "android_src/KingAndroidProcReader.java").read_text(encoding="utf-8")
        self.assertIn("Os.readlink(path)", android_reader)
        self.assertIn("OsConstants.ENOENT", android_reader)
        self.assertIn("OsConstants.EBADF", android_reader)

    def test_native_path_remains_opt_in_and_does_not_replace_cpu_governor(self):
        self.assertIn("const bool kOwnVpnService = false;", OWN)
        self.assertIn("final raw = await File('/proc/self/stat').readAsString();", MAIN)
        self.assertIn("_kProcTicksPerSecondAssumed", MAIN)
        self.assertIn("if (!kOwnVpnService || _nativeResourceSnapshotBusy) return;", MAIN)


if __name__ == "__main__":
    unittest.main()
