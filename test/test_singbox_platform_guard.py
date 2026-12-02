import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SingBoxPlatformIteratorRegression(unittest.TestCase):

    def test_uri_query_decoder_preserves_literal_plus_in_credentials(self):
        runtime = (ROOT / "android_src" / "KingSingBoxCoreRuntime.kt").read_text(encoding="utf-8")
        self.assertIn('URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())', runtime)

    def test_base64_decoding_supports_the_minimum_android_api(self):
        runtime = (ROOT / "android_src" / "KingSingBoxCoreRuntime.kt").read_text(encoding="utf-8")
        self.assertIn("import android.util.Base64", runtime)
        self.assertNotIn("import java.util.Base64", runtime)
        self.assertIn("Base64.decode(value.trim(), Base64.DEFAULT)", runtime)

    def test_hysteria2_uri_preserves_port_hopping_and_transport_options(self):
        runtime = (ROOT / "android_src" / "KingSingBoxCoreRuntime.kt").read_text(encoding="utf-8")
        self.assertIn('query["mport"] ?: query["server_ports"]', runtime)
        self.assertIn('.put("server_ports", JSONArray(it))', runtime)
        self.assertIn('query["hopInterval"] ?: query["hop_interval"]', runtime)
        self.assertIn('query["up_mbps"] ?: query["upmbps"] ?: query["upMbps"]', runtime)
        self.assertIn('query["down_mbps"] ?: query["downmbps"] ?: query["downMbps"]', runtime)
        self.assertIn('.put("disable_chrome_parrot", it.isTruthy())', runtime)
        self.assertIn("Hysteria 2 obfs requires both type and password", runtime)
        self.assertIn("Unsupported Hysteria 2 obfs type", runtime)
        self.assertIn("Hysteria 2 up_mbps is invalid", runtime)
        self.assertIn("Hysteria 2 network is invalid", runtime)
        self.assertIn('tls.put("certificate_public_key_sha256", JSONArray().put(pin))', runtime)
        self.assertIn("Hysteria 2 pinSHA256 must decode to 32 bytes", runtime)
        self.assertIn('query["hopIntervalMax"] ?: query["hop_interval_max"]', runtime)
        self.assertIn('obfs.put("min_packet_size", parsed)', runtime)
        self.assertIn('obfs.put("max_packet_size", parsed)', runtime)
        self.assertIn("Hysteria 2 gecko packet size range is inverted", runtime)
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

    def test_singbox_teardown_unregisters_network_callbacks(self):
        platform = (ROOT / "android_src" / "KingSingBoxPlatformInterface.kt").read_text(encoding="utf-8")
        cleanup = platform[platform.index("fun closeTunDescriptors()"):]
        self.assertIn("callbacks.keys.toList().forEach", cleanup)
        self.assertIn("closeDefaultInterfaceMonitor(listener)", cleanup)
        self.assertIn("connectivity.unregisterNetworkCallback(it)", platform)

    def test_singbox_retains_tun_when_shutdown_is_not_confirmed(self):
        runtime = (ROOT / "android_src" / "KingSingBoxCoreRuntime.kt").read_text(encoding="utf-8")
        self.assertIn("if (running)", runtime)
        self.assertIn("libbox shutdown was not confirmed; retaining TUN descriptors", runtime)
        self.assertIn("running = true", runtime)
        self.assertIn("if (serviceStopped.get())", runtime)
        self.assertIn("commandServer = null", runtime)

    def test_string_iterator_reports_the_real_collection_length(self):
        source = (ROOT / "android_src" / "KingSingBoxPlatformInterface.kt").read_text(encoding="utf-8")
        self.assertIn("private class KingStringArray(private val values: List<String>)", source)
        self.assertIn("override fun len(): Int = values.size", source)
        self.assertNotIn("override fun len(): Int = 0", source)
