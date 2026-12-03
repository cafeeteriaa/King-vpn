import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class KingGatewayRedirectPolicyTests(unittest.TestCase):
    def test_owner_mtls_client_disables_redirects_before_sending(self):
        source = (ROOT / 'lib' / 'king_gateway_client.dart').read_text(encoding='utf-8')
        start = source.index('Future<KingGatewayResponse> _send(')
        end = source.index('  void close()', start)
        send = source[start:end]

        self.assertIn('..followRedirects = false', send)
        self.assertIn('..maxRedirects = 0', send)

    def test_all_3xx_responses_are_rejected_before_body_decoding(self):
        source = (ROOT / 'lib' / 'king_gateway_client.dart').read_text(encoding='utf-8')
        start = source.index('Future<KingGatewayResponse> _send(')
        end = source.index('  void close()', start)
        send = source[start:end]

        rejection = send.index(
            'if (response.statusCode >= 300 && response.statusCode < 400)'
        )
        drain = send.index('await response.drain<void>().timeout(timeout);', rejection)
        decode = send.index('final decoded = jsonDecode(utf8.decode(bytes));')
        self.assertLess(rejection, drain)
        self.assertLess(drain, decode)


if __name__ == '__main__':
    unittest.main()
