import 'package:flutter_test/flutter_test.dart';
import '../lib/king_wireguard_profile.dart';

void main() {
  const privateKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  const publicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

  String profile({String? dns, String allowedIps = '0.0.0.0/0'}) => '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
${dns == null ? '' : 'DNS = $dns'}

[Peer]
PublicKey = $publicKey
Endpoint = vpn.example.com:51820
AllowedIPs = $allowedIps
''';

  group('KING WireGuard profile DNS validation', () {
    test('accepts an omitted optional DNS directive', () {
      final parsed = KingWireGuardProfile.parse(profile(), amnezia: false);
      expect(parsed, isNotNull);
      expect(parsed!.dns, isEmpty);
    });

    test('accepts a valid DNS list', () {
      final parsed = KingWireGuardProfile.parse(
        profile(dns: '1.1.1.1, dns.example.com'),
        amnezia: false,
      );
      expect(parsed, isNotNull);
      expect(parsed!.dns, ['1.1.1.1', 'dns.example.com']);
    });

    test('rejects an empty DNS list member between valid entries', () {
      expect(
        KingWireGuardProfile.parse(
          profile(dns: '1.1.1.1,,8.8.8.8'),
          amnezia: false,
        ),
        isNull,
      );
    });

    test('rejects a DNS directive containing only separators', () {
      expect(
        KingWireGuardProfile.parse(profile(dns: ',,'), amnezia: false),
        isNull,
      );
    });

    test('rejects malformed numeric IPv4 DNS instead of treating it as a hostname', () {
      expect(
        KingWireGuardProfile.parse(
          profile(dns: '999.999.999.999'),
          amnezia: false,
        ),
        isNull,
      );
    });

    test('rejects empty AllowedIPs members', () {
      expect(
        KingWireGuardProfile.parse(
          profile(allowedIps: '0.0.0.0/0,,::/0'),
          amnezia: false,
        ),
        isNull,
      );
    });
  });
}
