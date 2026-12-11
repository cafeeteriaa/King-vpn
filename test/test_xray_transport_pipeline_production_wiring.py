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
        self.assertNotIn("pipelineProfile['routing']", body)
        self.assertIn("primary Xray profile engine", body)
        self.assertIn("primary Xray profile engine above", body)

        self.assertNotIn("pipelineProfile['tls']", body)
        self.assertNotIn("pipelineProfile['dns']", body)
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
        self.assertNotIn("pipelineProfile['dns']", body)
        self.assertNotIn("pipelineProfile['routing']", body)
        self.assertIn("forwarding unchanged root", body)
        self.assertIn("REALITY remains in", body)

    def test_nat_variant_builder_reaches_the_wired_profile_pipeline(self):
        start = NAT.index("String _natCfgRaw(")
        end = NAT.index("// V13/V16", start)
        body = NAT[start:end]
        self.assertIn("buildCoreConfig(_natLinkFor(s, v, reuse: reuse))", body)
        self.assertIn("KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v)", body)
        self.assertIn("KingConfigForgeryEngine.applyProfile(config, server, variant)", NAT)
        self.assertIn("_natApplyRuntimeTransformationProfile(adapted, server, variant)", NAT)

    def test_tls_ech_and_reality_profiles_keep_protocol_native_ownership(self):
        builder_start = NAT.index("KingConfigTransformationProfile _natRuntimeTransformationProfile(")
        builder_end = NAT.index("String _natApplyRuntimeTransformationProfile(", builder_start)
        builder = NAT[builder_start:builder_end]
        self.assertIn("echConfigList: spec.echConfigList", builder)
        self.assertIn("serverIsRealityProfile = server.reality", builder)
        self.assertIn("serverIsRealityProfile ? null : spec.fp", builder)
        self.assertIn("if (serverIsRealityProfile && spec.sni != null)", builder)
        self.assertIn("if (serverIsRealityProfile && spec.pbk != null)", builder)
        self.assertIn("if (serverIsRealityProfile && spec.sid != null)", builder)
        self.assertIn("if (serverIsRealityProfile && spec.spx != null)", builder)
        self.assertIn("realityParameters: realityParameters", builder)

        bridge_start = NAT.index("String _natApplyRuntimeTransformationProfile(")
        bridge_end = NAT.index("String _natCfgRaw(", bridge_start)
        bridge = NAT[bridge_start:bridge_end]
        self.assertIn("<String>['echConfigList']", bridge)
        self.assertIn("<String>['realityParameters']", bridge)
        self.assertIn("REALITY remains in", bridge)
        self.assertNotIn("pipelineProfile['tls']", bridge)
        self.assertIn("validated and composed transactionally", bridge)
        self.assertNotIn("pipelineProfile['tls']", body)
        self.assertNotIn("pipelineProfile['dns']", body)

    def test_reality_profile_ownership_uses_selected_serialized_outbound(self):
        builder_start = NAT.index("KingConfigTransformationProfile _natRuntimeTransformationProfile(")
        builder_end = NAT.index("String _natApplyRuntimeTransformationProfile(", builder_start)
        builder = NAT[builder_start:builder_end]
        self.assertIn("bool? realityProfile", builder)
        self.assertIn("final serverIsRealityProfile = realityProfile ?? server.reality", builder)

        apply_start = NAT.index("String _natApplyRuntimeTransformationProfile(")
        apply_end = NAT.index("String _natCfgRaw(", apply_start)
        apply = NAT[apply_start:apply_end]
        self.assertIn("final selectedProxy = _natProxyOut(decodedValue)", apply)
        self.assertIn("final selectedStream = selectedProxy?['streamSettings']", apply)
        self.assertIn("selectedStream['security']?.toString().toLowerCase() == 'reality'", apply)
        self.assertIn("realityProfile: server.reality || configUsesReality", apply)
        self.assertLess(apply.index("final configUsesReality"), apply.index("_natRuntimeTransformationProfile("))

    def test_secondary_tls_gate_preserves_primary_xray_options(self):
        pipeline = (ROOT / "lib" / "king_transport_compatibility_pipeline.dart").read_text(encoding="utf-8")
        self.assertIn("'preferServerCipherSuites', 'disableSNI'", pipeline)
        self.assertIn("static bool _validEchConfigList(String value)", pipeline)
        ech_start = pipeline.index("static bool _validEchConfigList(String value)")
        ech_end = pipeline.index("static bool _validTls(Map tls)", ech_start)
        self.assertIn("return true;", pipeline[ech_start:ech_end])
        self.assertIn("final ech = tls['echConfigList']", pipeline)
        self.assertIn("max != '1.3'", pipeline)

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
