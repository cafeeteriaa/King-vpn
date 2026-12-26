import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CoreRuntimeIdentityRegression(unittest.TestCase):

    def test_all_seven_requested_full_vpn_core_ids_are_registered(self):
        service = (ROOT / "android_src" / "KingVpnService.java").read_text(encoding="utf-8")
        registry = (ROOT / "android_src" / "KingCoreAdapterRegistry.java").read_text(encoding="utf-8")
        expected = (
            'coreRegistry.register(xrayCore)',
            'coreRegistry.register(amneziaWgCore)',
            'coreRegistry.register(leafCore)',
            'coreRegistry.register(singBoxCore)',
            'coreRegistry.register(hysteria2Core)',
            'coreRegistry.register(shadowsocksCore)',
            'coreRegistry.register(wireGuardCore)',
        )
        for registration in expected:
            self.assertIn(registration, service)
        self.assertIn('core runtime unavailable', registry)
        # Behavioural equivalent: each identity is defined once in the shared contract, and
        # the adapter that is registered for it reports that same identity.
        contract = (ROOT / "android_src" / "KingCoreIds.java").read_text(encoding="utf-8")
        for core_id in ('xray', 'amneziawg', 'nthlink', 'sing_box', 'hysteria2', 'shadowsocks', 'wireguard'):
            self.assertIn(f'"{core_id}"', contract)
        self.assertIn('"amneziawg"', (ROOT / "android_src" / "KingAmneziaWgCoreAdapter.java").read_text(encoding="utf-8"))
        self.assertIn('"nthlink"', (ROOT / "android_src" / "KingLeafCoreAdapter.java").read_text(encoding="utf-8"))
        self.assertIn('"xray"', (ROOT / "android_src" / "KingXrayCoreAdapter.java").read_text(encoding="utf-8"))
        for core_id in ('"sing_box"', '"hysteria2"', '"shadowsocks"', '"wireguard"'):
            self.assertIn(core_id, service)
    def test_legacy_core_ids_are_migrated_before_failover(self):
        # Behavioural replacement of the former literal `case "leaf": ...` guard.
        # KingVpnService.Srv now delegates to KingCoreIds.normalize (checked below); the
        # alias table itself is executed and verified by the Java checker.
        service = (ROOT / "android_src" / "KingVpnService.java").read_text(encoding="utf-8")
        self.assertIn("this.coreId = KingCoreIds.normalize(coreId);", service)
        self.assertNotIn("requestedCore = \"nthlink\"", service)
        import subprocess, shutil, tempfile
        java = shutil.which("java")
        if java is None:
            self.skipTest("java runtime not installed")
        with tempfile.TemporaryDirectory() as out:
            sources = [
                ROOT / "android_src" / "KingCoreIds.java",
                ROOT / "android_src" / "KingCoreAdapter.java",
                ROOT / "android_src" / "KingCoreSession.java",
                ROOT / "android_src" / "KingCoreAdapterRegistry.java",
                ROOT / "tools" / "java_test" / "KingCoreIdsCheck.java",
            ]
            build = subprocess.run([java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-d", out]
                                   + [str(p) for p in sources], capture_output=True, text=True, timeout=240)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingCoreIdsCheck"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_json_core_detection_prefers_singbox_outbounds_before_leaf_ini(self):
        own_vpn = (ROOT / "lib" / "own_vpn.dart").read_text(encoding="utf-8")
        self.assertLess(own_vpn.index("final outbounds = decoded['outbounds']"),
                        own_vpn.index("final inbounds = decoded['inbounds']"))
        self.assertIn("return 'nthlink';", own_vpn)
        self.assertIn(r"S[1-4]|H[1-4]|I[1-5]", own_vpn)

    def test_leaf_retains_tun_until_native_shutdown_and_reclaims_stale_fd(self):
        leaf = (ROOT / "android_src" / "KingLeafCoreAdapter.java").read_text(encoding="utf-8")
        self.assertIn("runtimeThread.isAlive() || KingLeafNative.isRunning(RUNTIME_ID)", leaf)
        self.assertIn("closeOwnedTun();", leaf)
        self.assertIn("thread.isAlive() || KingLeafNative.isRunning(RUNTIME_ID)", leaf)
        self.assertIn("Leaf runtime has not confirmed shutdown; retaining TUN descriptor", leaf)
        self.assertIn("Leaf runtime state is uncertain; retaining TUN descriptor", leaf)

    def test_leaf_start_failure_checks_native_state_before_releasing_tun(self):
        leaf = (ROOT / "android_src" / "KingLeafCoreAdapter.java").read_text(encoding="utf-8")
        failure_path = leaf[leaf.index('Log.e(TAG, "Leaf start failed", error);'):]
        self.assertIn("KingLeafNative.isRunning(RUNTIME_ID)", failure_path)
        self.assertIn("nativeMayStillBeRunning = true", failure_path)
        self.assertIn("(failedThread != null && failedThread.isAlive()) || nativeMayStillBeRunning", failure_path)
        self.assertIn("try { stop(); } catch (Throwable stopError)", failure_path)
        self.assertIn("KingLeafNative.setVpnService(null);", failure_path)

    def test_registered_runtime_ids_match_catalog_ids(self):
        service = (ROOT / "android_src" / "KingVpnService.java").read_text(encoding="utf-8")
        singbox = (ROOT / "android_src" / "KingSingBoxCoreAdapter.java").read_text(encoding="utf-8")
        leaf = (ROOT / "android_src" / "KingLeafCoreAdapter.java").read_text(encoding="utf-8")
        catalog = (ROOT / "lib" / "king_network_engines.dart").read_text(encoding="utf-8")
        self.assertIn('new KingSingBoxCoreAdapter("sing_box", singBoxRuntime)', service)
        self.assertIn('return coreId;', singbox)
        self.assertIn("id: 'sing_box'", catalog)
        self.assertIn('return "nthlink";', leaf)
        self.assertIn('if (!"nthlink".equals(session.coreId))', leaf)
        self.assertIn("id: 'nthlink'", catalog)
        own_vpn = (ROOT / "lib" / "own_vpn.dart").read_text(encoding="utf-8")
        self.assertIn("return 'nthlink';", own_vpn)
        main = (ROOT / "lib" / "main.dart").read_text(encoding="utf-8")
        self.assertIn("'coreId': ownVpnDetectCoreId(backupConfig)", main)
        native_service = (ROOT / "android_src" / "KingVpnService.java").read_text(encoding="utf-8")
        self.assertIn('parseBackups(intent.getStringExtra(EXTRA_BACKUPS), first.coreId)', native_service)
        self.assertIn('o.optString("coreId", "")', native_service)
        self.assertIn('backupCoreId = defaultCoreId;', native_service)
        self.assertIn("return 'nthlink';", own_vpn)
        leaf_build = (ROOT / "tools" / "build_leaf_android.sh").read_text(encoding="utf-8")
        self.assertIn("(unsafe { JNIEnv::from_raw(env_raw) })", leaf_build)
        self.assertNotIn("let Ok(mut env) = unsafe { JNIEnv::from_raw(env_raw) } else", leaf_build)


    def test_primary_resource_provenance_is_forwarded_without_changing_defaults(self):
        own_vpn = (ROOT / "lib" / "own_vpn.dart").read_text(encoding="utf-8")
        self.assertIn("String sourceKind = 'ONLINE'", own_vpn)
        self.assertIn("String sourceId = 'start-payload'", own_vpn)
        self.assertIn("'sourceKind': sourceKind", own_vpn)
        self.assertIn("'sourceId': sourceId", own_vpn)
