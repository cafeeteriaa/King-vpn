"""Source-contract tests for the Xray NAT/DPI production pipeline bridge.

These tests verify the production call path is present and that the bridge
is fail-preserving for transports outside the pipeline's declared support.
They do not claim Dart execution or native Xray runtime verification.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
NAT = (ROOT / "lib" / "nat_ultra.dart").read_text(encoding="utf-8")
MAIN = (ROOT / "lib" / "main.dart").read_text(encoding="utf-8")


class XrayTransportPipelineProductionWiring(unittest.TestCase):
    def test_pipeline_is_imported_into_main_library(self):
        self.assertIn("import 'king_transport_compatibility_pipeline.dart'", MAIN)

    def test_live_nat_profile_path_invokes_pipeline(self):
        start = NAT.index("String _natApplyRuntimeTransformationProfile(")
        end = NAT.index("String _natCfgRaw(", start)
        body = NAT[start:end]
        self.assertIn("KingTransportCompatibilityPipeline.run(", body)
        self.assertIn("outboundTag: tag", body)
        self.assertIn("pipelineResult['status'] == KingTransportCompatibilityPipeline.applied", body)
        self.assertIn("pipelineProfile['tls']", body)
        self.assertIn("pipelineProfile['dns']", body)
        self.assertIn("pipelineProfile['routing']", body)

    def test_legacy_transports_are_not_rejected_by_the_bridge(self):
        start = NAT.index("String _natApplyRuntimeTransformationProfile(")
        end = NAT.index("String _natCfgRaw(", start)
        body = NAT[start:end]
        self.assertIn("'tcp': 'tcpSettings'", body)
        self.assertIn("'ws': 'wsSettings'", body)
        self.assertIn("'grpc': 'grpcSettings'", body)
        self.assertIn("'httpupgrade': 'httpupgradeSettings'", body)
        self.assertIn("'xhttp': 'xhttpSettings'", body)
        self.assertIn("'splithttp': 'splithttpSettings'", body)
        self.assertIn("if (proxy != null && sectionName != null", body)
        self.assertIn("otherwise leaves the already-validated legacy result untouched", body)
        self.assertIn("dnsServers == null", body)
        self.assertIn("dnsServers.every((item) => item is String || item is Map)", body)
        self.assertIn("Forward both string and object-form Xray nameservers", body)
        self.assertIn("REALITY remains in", body)

    def test_nat_variant_builder_reaches_the_wired_profile_pipeline(self):
        start = NAT.index("String _natCfgRaw(")
        end = NAT.index("// V13/V16", start)
        body = NAT[start:end]
        self.assertIn("buildCoreConfig(_natLinkFor(s, v, reuse: reuse))", body)
        self.assertIn("KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v)", body)
        self.assertIn("KingConfigForgeryEngine.applyProfile(config, server, variant)", NAT)
        self.assertIn("_natApplyRuntimeTransformationProfile(adapted, server, variant)", NAT)

    def test_android_adapter_passes_session_json_unchanged_to_native_manager(self):
        adapter = (ROOT / "android_src" / "KingXrayCoreAdapter.java").read_text(encoding="utf-8")
        harness = (ROOT / "tools" / "java_test" / "KingXrayCoreAdapterCheck.java").read_text(encoding="utf-8")
        self.assertIn("config.V2RAY_FULL_JSON_CONFIG = session.config", adapter)
        self.assertIn("manager.startCore(config, tunFd)", adapter)
        self.assertIn("session.config.equals(manager.lastConfig.V2RAY_FULL_JSON_CONFIG)", harness)

    def test_pipeline_failure_preserves_primary_engine_result(self):
        start = NAT.index("String _natApplyRuntimeTransformationProfile(")
        end = NAT.index("String _natCfgRaw(", start)
        body = NAT[start:end]
        self.assertIn("final pipelineResult = KingTransportCompatibilityPipeline.run(", body)
        self.assertIn("if (pipelineResult['status'] ==", body)
        self.assertIn("A secondary compatibility gate must never discard the last known-good", body)
        self.assertIn("return KingXrayConfigCompatibilityEngine.isCompatible(encoded)", body)


if __name__ == "__main__":
    unittest.main()
