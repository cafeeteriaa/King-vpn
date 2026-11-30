import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOTS = (ROOT / "lib", ROOT / "android_src")
REMOVED_ENGINE_TYPES = (
    "KingNatSubsystemEngine",
    "KingAdaptivePerformanceEngine",
    "KingZeroLeakSecurityEngine",
    "KingAutoSwitchCoordinator",
    "KingNetworkEngineCatalog",
)


class KingUnifiedEngineArchitectureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {
            path: path.read_text(encoding="utf-8")
            for root in SOURCE_ROOTS
            if root.exists()
            for path in root.rglob("*")
            if path.is_file() and path.suffix in {".dart", ".java", ".kt", ".rs"}
        }
        cls.all_source = "\n".join(cls.sources.values())

    def test_exactly_one_top_level_lifecycle_owner_is_declared(self):
        engine_file = (ROOT / "lib" / "king_universal_engine.dart").read_text(encoding="utf-8")
        self.assertRegex(engine_file, r"class\s+KingUniversalEngine\s*\{")
        self.assertRegex(engine_file, r"static const String id = 'king_universal';")
        self.assertRegex(engine_file, r"static const int engineCount = 1;")
        self.assertNotIn("class KingNetworkEngineCatalog", self.all_source)

    def test_removed_independent_engine_types_do_not_return_to_runtime_sources(self):
        for legacy_type in REMOVED_ENGINE_TYPES:
            with self.subTest(legacy_type=legacy_type):
                self.assertNotRegex(
                    self.all_source,
                    rf"\bclass\s+{re.escape(legacy_type)}\b",
                )

    def test_net_melli_and_cross_cutting_functions_are_capabilities(self):
        scanner = (ROOT / "lib" / "king_national_scanner.dart").read_text(encoding="utf-8")
        capabilities = (ROOT / "lib" / "king_capabilities.dart").read_text(encoding="utf-8")
        self.assertIn("class KingNetMelliCapabilityRuntime", scanner)
        self.assertIn("KingUniversalEngine.runCapabilityFlight", scanner)
        self.assertIn("class KingAdaptivePerformanceCapability", capabilities)
        self.assertIn("class KingZeroLeakSecurityCapability", capabilities)
        self.assertNotIn("class KingNatSubsystemEngine", scanner)

    def test_connection_and_cancellation_paths_use_universal_generations(self):
        main = (ROOT / "lib" / "main.dart").read_text(encoding="utf-8")
        self.assertIn("KingUniversalEngine.beginRun()", main)
        self.assertIn("KingUniversalEngine.ensureRun()", main)
        self.assertIn("KingUniversalEngine.cancelRun()", main)
        self.assertIn("KingUniversalEngine.isCurrent(universalRun)", main)

    def test_real_xray_vpn_start_and_disconnect_are_owned_by_universal_engine(self):
        main = (ROOT / "lib" / "main.dart").read_text(encoding="utf-8")
        start = main.index("Future<bool> _start(Server s")
        end = main.index("Future<bool> _startLocked(", start)
        wrapper = main[start:end]
        self.assertIn("KingUniversalEngine.beginRun()", wrapper)
        self.assertIn("KingUniversalEngine.connectProtocolAdapters(", wrapper)
        self.assertIn("replaceActive: true", wrapper)
        self.assertIn("if (proxyOnly || proxyMode || !wantVpn)", wrapper)
        self.assertIn("class _XrayLifecycleAdapter implements KingConnectionAdapter", main)

        disconnect_start = main.index("Future<void> disconnect({bool keepPilot = false})")
        disconnect_end = main.index("// switch to the next best standby server", disconnect_start)
        disconnect = main[disconnect_start:disconnect_end]
        self.assertIn("KingUniversalEngine.disconnectProtocolAdapter()", disconnect)
        self.assertIn("await _stopV2();", disconnect)

    def test_protocol_adapters_do_not_create_independent_lifecycle_owners(self):
        engine = (ROOT / "lib" / "king_universal_engine.dart").read_text(encoding="utf-8")
        self.assertIn("connectProtocolAdapters", engine)
        self.assertIn("verifyTraffic", engine)
        self.assertIn("disconnectProtocolAdapter", engine)
        self.assertIn("recoverProtocolAdapterFromTrafficFailure", engine)
        adapters = (ROOT / "lib" / "king_protocol_adapters.dart").read_text(encoding="utf-8")
        # Formatting is not an architectural contract. Normalize whitespace
        # while preserving exact checks for lifecycle ownership and readiness.
        normalized_adapters = re.sub(r"\\s+", "", adapters)
        self.assertIn("'lifecycleOwner':'king_universal'", normalized_adapters)
        self.assertIn("'independentEngineCount':0", normalized_adapters)
        self.assertIn("id:KingProtocolAdapterId.xray", normalized_adapters)
        self.assertIn("readiness:KingAdapterReadiness.integrated", normalized_adapters)
        self.assertIn("selectable:true", normalized_adapters)
        self.assertNotIn("legacyImportOnly", adapters)
        self.assertNotIn("openVpn", adapters)
        protocol_sources = (ROOT / "lib" / "king_protocol_sources.dart").read_text(encoding="utf-8")
        self.assertNotIn("openVpn", protocol_sources)
        self.assertNotIn("openVpnOvpn", protocol_sources)
        self.assertNotIn("openVpnProfile", protocol_sources)


    def test_removed_openvpn_has_no_executable_source_residue(self):
        source_roots = [ROOT / "lib", ROOT / "android_src"]
        guarded_files = [
            ROOT / "prepare_android.py",
            ROOT / "patch_plugin.py",
            ROOT / ".github" / "workflows" / "build.yml",
        ]
        for source_root in source_roots:
            for path in source_root.rglob("*"):
                if not path.is_file() or path.suffix.lower() not in {
                    ".dart", ".java", ".kt", ".gradle", ".kts", ".xml", ".py"
                }:
                    continue
                self.assertNotIn("openvpn", path.name.lower(), str(path))
                self.assertNotIn("openvpn", path.read_text(encoding="utf-8").lower(), str(path))
        for path in guarded_files:
            if path.exists():
                self.assertNotIn("openvpn", path.read_text(encoding="utf-8").lower(), str(path))


if __name__ == "__main__":
    unittest.main()
