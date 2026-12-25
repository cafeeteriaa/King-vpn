"""Contract tests for Xray runtime diagnostics exposed alongside native resource telemetry."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = (ROOT / "android_src/KingXrayCoreAdapter.java").read_text(encoding="utf-8")
SERVICE = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")


class XrayRuntimeDiagnosticsWiring(unittest.TestCase):
    def test_adapter_exposes_immutable_runtime_snapshot(self):
        for field in ("coreId", "lifecycleState", "listenerBound", "pendingNativeOps",
                      "workersStarted", "restartFailures", "diagnostic"):
            self.assertIn('out.put("' + field + '"', ADAPTER)
        self.assertIn("Collections.unmodifiableMap(out)", ADAPTER)
        self.assertIn("boolean listenerBound()", ADAPTER)

    def test_service_exposes_xray_snapshot_without_changing_lifecycle(self):
        self.assertIn('out.put("xrayRuntime", xrayCore.runtimeSnapshot())', SERVICE)
        self.assertIn("private final KingXrayCoreAdapter xrayCore", SERVICE)
        self.assertIn("public Map<String, Object> getResourceSnapshot()", SERVICE)


if __name__ == "__main__":
    unittest.main()
