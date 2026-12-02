import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SingBoxPlatformIteratorRegression(unittest.TestCase):
    def test_wireguard_interface_dns_is_preserved_in_singbox_runtime(self):
        runtime = (ROOT / "android_src" / "KingSingBoxCoreRuntime.kt").read_text(encoding="utf-8")
        self.assertIn("buildWireGuardConfig(raw)", runtime)
        self.assertIn("interfaceDns = clean.substring(split + 1)", runtime)
        self.assertIn('.put("type", "udp")', runtime)
        self.assertIn('.put("detour", "proxy")', runtime)
        self.assertIn('.put("tag", "king-bootstrap")', runtime)
        self.assertIn("val peerValues = mutableListOf<MutableMap<String, String>>()", runtime)
        self.assertIn("peerValues.forEachIndexed", runtime)
        self.assertIn('.put("peers", peers)', runtime)
        self.assertIn('.put("persistent_keepalive_interval", keepalive)', runtime)

    def test_string_iterator_reports_the_real_collection_length(self):
        source = (ROOT / "android_src" / "KingSingBoxPlatformInterface.kt").read_text(encoding="utf-8")
        self.assertIn("private class KingStringArray(private val values: List<String>)", source)
        self.assertIn("override fun len(): Int = values.size", source)
        self.assertNotIn("override fun len(): Int = 0", source)
