import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_gateway_client.dart';

void main() {
  group('KingGatewayClient input and request primitives', () {
    test('rejects clear-text HTTP before constructing a transport', () {
      expect(
        () => KingGatewayClient(
          baseUri: Uri.parse('http://gateway.example:9443'),
          trustedCaPem: const [],
          ownerCertificatePem: const [],
          ownerPrivateKeyPem: const [],
        ),
        throwsArgumentError,
      );
    });

    test('rejects user info, query and fragment in gateway base URI', () {
      for (final uri in <Uri>[
        Uri.parse('https://owner:secret@gateway.example:9443'),
        Uri.parse('https://gateway.example:9443?token=unsafe'),
        Uri.parse('https://gateway.example:9443/#fragment'),
      ]) {
        expect(
          () => KingGatewayClient(
            baseUri: uri,
            trustedCaPem: const [],
            ownerCertificatePem: const [],
            ownerPrivateKeyPem: const [],
          ),
          throwsArgumentError,
        );
      }
    });

    test('rejects non-root gateway base paths instead of silently discarding them', () {
      expect(
        () => KingGatewayClient(
          baseUri: Uri.parse('https://gateway.example:9443/control'),
          trustedCaPem: const [],
          ownerCertificatePem: const [],
          ownerPrivateKeyPem: const [],
        ),
        throwsArgumentError,
      );
    });

    test('rejects empty credential material before TLS context creation', () {
      expect(
        () => KingGatewayClient(
          baseUri: Uri.parse('https://gateway.example:9443'),
          trustedCaPem: const [],
          ownerCertificatePem: const [1],
          ownerPrivateKeyPem: const [1],
        ),
        throwsArgumentError,
      );
    });

    test('creates URL-safe, sufficiently long, distinct request nonces', () {
      final first = KingGatewayClient.createNonce();
      final second = KingGatewayClient.createNonce();
      expect(first, matches(RegExp(r'^[A-Za-z0-9_-]{40,}$')));
      expect(second, matches(RegExp(r'^[A-Za-z0-9_-]{40,}$')));
      expect(first, isNot(second));
    });

    test('rejects redirect status codes as successful gateway responses', () {
      for (final status in <int>[300, 301, 302, 303, 307, 308]) {
        expect(
          KingGatewayResponse(statusCode: status, body: const {}).isSuccess,
          isFalse,
          reason: 'HTTP $status must not be accepted as a successful response',
        );
      }
    });

    test('typed transport exception never implies runtime verification', () {
      const error = KingGatewayException('not connected');
      expect(error.statusCode, isNull);
      expect(error.toString(), contains('transport'));
    });
  });
}
