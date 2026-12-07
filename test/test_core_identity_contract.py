"""Cross-language parity guards for the seven core identities.

Checks that the Dart profile detector, the Java canonical contract and the Android
adapter registration agree. The Java regression checks are compiled with the JDK's
own javac module and run; if no JDK is present the test is skipped with a reason.
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE_IDS = ROOT / "android_src" / "KingCoreIds.java"
SERVICE = ROOT / "android_src" / "KingVpnService.java"
OWN_VPN = ROOT / "lib" / "own_vpn.dart"
JAVA_TEST_SRC = [
    ROOT / "android_src" / "KingCoreIds.java",
    ROOT / "android_src" / "KingCoreAdapter.java",
    ROOT / "android_src" / "KingCoreSession.java",
    ROOT / "android_src" / "KingCoreAdapterRegistry.java",
    ROOT / "tools" / "java_test" / "KingCoreIdsCheck.java",
]


def _canonical_from_java():
    text = CORE_IDS.read_text(encoding="utf-8")
    block = re.search(r"CANONICAL = .*?asList\((.*?)\)\)\);", text, re.S).group(1)
    names = re.findall(r"\b([A-Z_0-9]+)\b", block)
    values = {}
    for name in names:
        m = re.search(rf'{name}\s*=\s*"([^"]+)"', text)
        if m:
            values[name] = m.group(1)
    return {values[n] for n in names if n in values}


def _alias_pairs_from_java():
    """(alias, canonical) pairs read from KingCoreIds.java, resolving named constants."""
    text = CORE_IDS.read_text(encoding="utf-8")
    pairs = re.findall(r'aliases\.put\(\s*("[^"]+"|[A-Z_0-9]+)\s*,\s*([A-Z_0-9]+)\s*\)', text)
    resolved = []
    for alias, const in pairs:
        alias_value = alias.strip('"') if alias.startswith('"') else _java_const_value(text, alias)
        resolved.append((alias_value, _java_const_value(text, const)))
    return resolved


def _java_const_value(text, name):
    m = re.search(rf'public static final String {name}\s*=\s*"([^"]+)"', text)
    if not m:
        raise KeyError(name)
    return m.group(1)


class CoreIdentityContractTest(unittest.TestCase):
    def test_java_canonical_set_has_exactly_seven_identities(self):
        canonical = _canonical_from_java()
        self.assertEqual(len(canonical), 7, canonical)
        self.assertEqual(canonical, {"xray", "sing_box", "amneziawg", "nthlink",
                                     "hysteria2", "shadowsocks", "wireguard"})

    def test_dart_detector_only_returns_canonical_identities(self):
        dart = OWN_VPN.read_text(encoding="utf-8")
        start = dart.index("String ownVpnDetectCoreId")
        end = dart.index("\n}\n", start)
        body = dart[start:end]
        returned = set(re.findall(r"return\s+'([a-z0-9_]+)'", body))
        returned |= set(re.findall(r"=>\s*'([a-z0-9_]+)'", body))
        self.assertTrue(returned, "detector returns no identities")
        self.assertLessEqual(returned, _canonical_from_java(), returned - _canonical_from_java())

    def test_service_alias_switch_matches_contract_aliases(self):
        """Service must route every core name through the shared contract (behaviour checked in Java)."""
        service = SERVICE.read_text(encoding="utf-8")
        self.assertIn("this.coreId = KingCoreIds.normalize(coreId);", service)
        self.assertTrue(_alias_pairs_from_java(), "contract aliases not parsed")

    def test_service_registers_every_canonical_adapter(self):
        service = SERVICE.read_text(encoding="utf-8")
        body = service[service.index("private KingCoreAdapter registerXrayCore()"):]
        body = body[: body.index("}\n", body.index("return coreRegistry.require"))]
        for needle in ("xrayCore", "amneziaWgCore", "leafCore", "singBoxCore",
                       "hysteria2Core", "shadowsocksCore", "wireGuardCore"):
            self.assertIn(f"coreRegistry.register({needle})", body)
        for ident in ("sing_box", "hysteria2", "shadowsocks", "wireguard"):
            self.assertIn(f'"{ident}"', service)
        self.assertIn('new KingLeafCoreAdapter(this)', service)
        self.assertIn('"nthlink"', (ROOT / "android_src" / "KingLeafCoreAdapter.java").read_text(encoding="utf-8"))
        self.assertIn('"amneziawg"', (ROOT / "android_src" / "KingAmneziaWgCoreAdapter.java").read_text(encoding="utf-8"))
        self.assertIn('"xray"', (ROOT / "android_src" / "KingXrayCoreAdapter.java").read_text(encoding="utf-8"))

    def test_java_identity_regression_checks_pass(self):
        java = shutil.which("java")
        if java is None:
            self.skipTest("java runtime not installed")
        check = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
        if "jdk.compiler" not in check.stdout:
            self.skipTest("jdk.compiler module not available")
        with tempfile.TemporaryDirectory() as out:
            compile_run = subprocess.run(
                [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-d", out]
                + [str(p) for p in JAVA_TEST_SRC],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr)
            run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingCoreIdsCheck"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("KingCoreIdsCheck OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
