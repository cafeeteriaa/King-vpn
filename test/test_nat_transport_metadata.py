import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NatTransportMetadataSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nat = (ROOT / 'lib' / 'nat_ultra.dart').read_text(encoding='utf-8')

    def test_metadata_is_applied_on_the_real_nat_config_path(self):
        start = self.nat.index('String _natCfgRaw(')
        end = self.nat.index('// V13/V16:', start)
        raw_config = self.nat[start:end]
        self.assertIn('cfg = _natApplyTransportMetadata(cfg, x);', raw_config)
        self.assertIn('String _natApplyTransportMetadata(String cfg, _NatSpec x)', self.nat)

    def test_tls_metadata_maps_to_xray_tls_settings(self):
        helper_start = self.nat.index('String _natApplyTransportMetadata(')
        helper_end = self.nat.index('\nString? natChainCfg', helper_start)
        helper = self.nat[helper_start:helper_end]
        for field in (
            "tls['minVersion']",
            "tls['maxVersion']",
            "tls['echConfigList']",
            "tls['pinnedPeerCertSha256']",
            "tls['allowInsecure']",
            "tls['serverName']",
        ):
            self.assertIn(field, helper)
        self.assertIn("RegExp(r'^[0-9a-fA-F]{64}$')", helper)
        self.assertIn("!RegExp(r'[\\r\\n\\x00]')", helper)

    def test_transport_specific_settings_are_not_written_to_unrelated_transports(self):
        helper_start = self.nat.index('String _natApplyTransportMetadata(')
        helper_end = self.nat.index('\nString? natChainCfg', helper_start)
        helper = self.nat[helper_start:helper_end]
        for network in ('ws', 'http', 'httpupgrade', 'xhttp', 'grpc', 'tcp'):
            self.assertIn("network == '" + network + "'", helper)
        self.assertIn("['serviceName'] = x.serviceName", helper)
        self.assertIn("stream['grpcSettings']", helper)
        self.assertIn("settings['headers']", helper)
        self.assertIn("settings['path']", helper)
        self.assertIn("settings['host']", helper)

    def test_reality_fields_and_dns_query_policy_are_wired(self):
        helper_start = self.nat.index('String _natApplyTransportMetadata(')
        helper_end = self.nat.index('\nString? natChainCfg', helper_start)
        helper = self.nat[helper_start:helper_end]
        for field in (
            "reality['fingerprint']",
            "reality['publicKey']",
            "reality['shortId']",
            "reality['spiderX']",
            "dns['queryStrategy']",
        ):
            self.assertIn(field, helper)
        tweaks_start = self.nat.index('String _natApplyTweaks(')
        tweaks_end = self.nat.index('\n// Applies strategy metadata', tweaks_start)
        tweaks = self.nat[tweaks_start:tweaks_end]
        for parameter in ("'net'", "'type'", "'path'", "'host'", "'sni'", "'pbk'", "'sid'", "'spx'"):
            self.assertIn(parameter, tweaks)

    def test_dynamic_strategy_identity_includes_all_metadata_without_separator_collisions(self):
        start = self.nat.index('String _natSig(')
        end = self.nat.index('\n_NatSpec _natMk', start)
        signature = self.nat[start:end]
        self.assertIn('return jsonEncode([', signature)
        for field in (
            'x.tlsVersion', 'x.echConfigList', 'x.pinnedCertSha256',
            'x.allowInsecure', 'headers', 'x.serviceName', 'x.path',
            'x.host', 'x.sni', 'x.pbk', 'x.sid', 'x.spx',
            'x.realityFp', 'x.network', 'x.queryStrategy',
        ):
            self.assertIn(field, signature)


if __name__ == '__main__':
    unittest.main()
