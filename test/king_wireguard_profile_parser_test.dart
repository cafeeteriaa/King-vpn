import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/king_wireguard_profile.dart';

void main() {
  const privateKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  const publicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

  String profile({
    String? dns,
    String allowedIps = '0.0.0.0/0',
    String endpoint = 'vpn.example.com:51820',
  }) => '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
${dns == null ? '' : 'DNS = $dns'}

[Peer]
PublicKey = $publicKey
Endpoint = $endpoint
AllowedIPs = $allowedIps
''';

  group('KING WireGuard profile DNS and route validation', () {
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

    test('accepts a Peer section before Interface without merging sections', () {
      final reordered = '''
[Peer]
PublicKey = $publicKey
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0

[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
''';
      final parsed = KingWireGuardProfile.parse(reordered, amnezia: false);
      expect(parsed, isNotNull);
      expect(parsed!.addresses, ['10.0.0.2/32']);
      expect(parsed.toNativeBundle()['protocol'], 'wireguard');
    });

    test('rejects duplicate Interface sections instead of merging them', () {
      final duplicateInterface = '''
${profile()}
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.3/32
''';
      expect(
        KingWireGuardProfile.parse(duplicateInterface, amnezia: false),
        isNull,
      );
    });

    test('bounds peer count before native bundle construction', () {
      final peers = List<String>.generate(
        257,
        (index) => '''
[Peer]
PublicKey = ${base64Encode(List<int>.generate(
          32,
          (byte) => byte < 4 ? (index >> (byte * 8)) & 0xff : 1,
        ))}
Endpoint = peer$index.example.com:51820
AllowedIPs = 10.${index ~/ 256}.${index % 256}.0/24
''',
      ).join();
      expect(
        KingWireGuardProfile.parse('${profile()}$peers', amnezia: false),
        isNull,
      );
    });

    test('rejects excessive route fan-out in a single peer', () {
      final routes = List<String>.generate(
        257,
        (index) => '10.${index ~/ 256}.${index % 256}.0/24',
      ).join(',');
      expect(
        KingWireGuardProfile.parse(
          profile(allowedIps: routes),
          amnezia: false,
        ),
        isNull,
      );
    });

    test('rejects duplicate peer public keys', () {
      final duplicatePeer = '''
[Peer]
PublicKey = $publicKey
Endpoint = vpn2.example.com:51820
AllowedIPs = 10.0.0.0/8
''';
      expect(
        KingWireGuardProfile.parse(
          '${profile()}$duplicatePeer',
          amnezia: false,
        ),
        isNull,
      );
    });

    test('accepts a bracketed IPv6 endpoint', () {
      final parsed = KingWireGuardProfile.parse(
        profile(endpoint: '[2001:db8::1]:51820'),
        amnezia: false,
      );
      expect(parsed, isNotNull);
    });

    test('rejects a bracketed DNS hostname endpoint', () {
      expect(
        KingWireGuardProfile.parse(
          profile(endpoint: '[vpn.example.com]:51820'),
          amnezia: false,
        ),
        isNull,
      );
    });

    test('rejects a bracketed IPv4 endpoint', () {
      expect(
        KingWireGuardProfile.parse(
          profile(endpoint: '[192.0.2.1]:51820'),
          amnezia: false,
        ),
        isNull,
      );
    });

    test('rejects control characters in configuration lines', () {
      final malformed = profile().replaceFirst(
        'Address = 10.0.0.2/32',
        'Address = 10.0.0.2/32\u0000',
      );
      expect(
        KingWireGuardProfile.parse(malformed, amnezia: false),
        isNull,
      );
    });

    test('rejects excessive line counts before section allocation', () {
      final oversizedLineCount =
          '${profile()}\n' + List<String>.filled(4100, '# padding').join('\n');
      expect(
        KingWireGuardProfile.parse(oversizedLineCount, amnezia: false),
        isNull,
      );
    });

    test('validated profile metadata is immutable after parsing', () {
      final parsed = KingWireGuardProfile.parse(
        profile(dns: '1.1.1.1,8.8.8.8'),
        amnezia: false,
      )!;
      expect(
        () => parsed.addresses.add('192.0.2.2/32'),
        throwsUnsupportedError,
      );
      expect(
        () => parsed.dns.add('9.9.9.9'),
        throwsUnsupportedError,
      );
      expect(
        () => parsed.extensions['jc'] = '1',
        throwsUnsupportedError,
      );
    });

    test('native bridge bundle is deeply immutable and JSON serializable', () {
      final parsed = KingWireGuardProfile.parse(profile(), amnezia: false)!;
      final bundle = parsed.toNativeBundle();
      final interface = bundle['interface'] as Map<String, Object?>;
      expect(() => bundle['protocol'] = 'amneziawg', throwsUnsupportedError);
      expect(() => interface['mtu'] = 9000, throwsUnsupportedError);
      expect(
        () => (interface['addresses'] as List<String>).add('192.0.2.2/32'),
        throwsUnsupportedError,
      );
      expect(() => jsonEncode(bundle), returnsNormally);
    });
  });
}
