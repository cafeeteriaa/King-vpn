import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/main.dart' as app;

app.Server _tlsWsServer() => app.Server(
      'vless://00000000-0000-0000-0000-000000000001@example.com:443'
      '?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws',
      'DPI engine test',
      'example.com',
      443,
    )
      ..tls = true
      ..net = 'ws';

Map<String, dynamic> _tlsConfig() => <String, dynamic>{
      'outbounds': <dynamic>[
        <String, dynamic>{
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': <String, dynamic>{},
          'streamSettings': <String, dynamic>{
            'network': 'ws',
            'security': 'tls',
            'tlsSettings': <String, dynamic>{'serverName': 'example.com'},
            'sockopt': <String, dynamic>{},
          },
        },
      ],
    };

void main() {
  group('KING DPI and transformation engines', () {
    final server = _tlsWsServer();

    test('DPI intelligence reports applicable transforms and explanations', () {
      final result = app.KingDpiIntelligenceEngine.inspect(server, 2);
      expect(result['supported'], isTrue);
      expect(result['applicable'], isTrue);
      expect(result['variant'], 2);
      expect(result['fragment'], isTrue);
      expect(result['heavy'], isTrue);
      expect(result['transformations'], contains('tls_fragment'));
      expect(result['reasons'], isEmpty);
    });

    test('fragment engine inserts an Xray fragment outbound and dialer route', () {
      final input = jsonEncode(_tlsConfig());
      final output = jsonDecode(app.KingFragmentEngine.apply(input, server, 2))
          as Map<String, dynamic>;
      final outbounds = output['outbounds'] as List<dynamic>;
      final fragment = outbounds.whereType<Map>().firstWhere(
            (item) => item['tag'] == 'frag-out',
          );
      expect(fragment['protocol'], 'freedom');
      final proxy = outbounds.whereType<Map>().firstWhere(
            (item) => item['tag'] == 'proxy',
          );
      final stream = proxy['streamSettings'] as Map;
      expect((stream['sockopt'] as Map)['dialerProxy'], 'frag-out');
      expect((fragment['settings'] as Map).containsKey('fragment'), isTrue);
    });

    test('traffic engine applies IPv4 socket policy without mutating input', () {
      final input = jsonEncode(_tlsConfig());
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(input, server, 38),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final stream = proxy['streamSettings'] as Map;
      expect((stream['sockopt'] as Map)['domainStrategy'], 'UseIPv4');
      expect((jsonDecode(input)['outbounds'][0]['streamSettings']['sockopt']
          as Map).containsKey('domainStrategy'), isFalse);
    });

    test('SNI camouflage pins the original certificate identity', () {
      final input = jsonEncode(_tlsConfig());
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(input, server, 50),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final tls = ((proxy['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['serverName'], isNot('example.com'));
      expect(tls['verifyPeerCertByName'], 'example.com');
      expect(tls.containsKey('allowInsecure'), isFalse);
    });

    test('DPI selects the explicitly tagged primary proxy in multi-hop configs', () {
      final config = _tlsConfig();
      final auxiliary = Map<String, dynamic>.from(config['outbounds'][0] as Map)
        ..['tag'] = 'auxiliary-proxy';
      (config['outbounds'] as List<dynamic>).insert(0, auxiliary);
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(jsonEncode(config), server, 50),
      ) as Map<String, dynamic>;
      final outbounds = output['outbounds'] as List<dynamic>;
      final primary = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'proxy',
      );
      final auxiliaryOut = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'auxiliary-proxy',
      );
      final primaryTls = ((primary['streamSettings'] as Map)['tlsSettings'] as Map);
      final auxiliaryTls = ((auxiliaryOut['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(primaryTls['serverName'], isNot('example.com'));
      expect(primaryTls['verifyPeerCertByName'], 'example.com');
      expect(auxiliaryTls['serverName'], 'example.com');
      expect(auxiliaryTls.containsKey('verifyPeerCertByName'), isFalse);
    });

    test('SNI camouflage never overwrites an explicit certificate identity', () {
      final conflicting = _tlsConfig();
      final conflictingTls =
          conflicting['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      conflictingTls['verifyPeerCertByName'] = 'pinned.example.net';
      final conflictingInput = jsonEncode(conflicting);
      expect(
        app.KingTrafficTransformationEngine.apply(
          conflictingInput, server, 50,
        ),
        conflictingInput,
      );

      final compatible = _tlsConfig();
      final compatibleTls =
          compatible['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      compatibleTls['verifyPeerCertByName'] =
          'example.com,backup.example.com';
      final compatibleOutput = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(compatible), server, 50,
        ),
      ) as Map<String, dynamic>;
      final primary = (compatibleOutput['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final tls = ((primary['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['serverName'], isNot('example.com'));
      expect(
        tls['verifyPeerCertByName'],
        'example.com,backup.example.com',
      );
    });

    test('SNI camouflage leaves auxiliary TLS outbounds unchanged', () {
      final config = _tlsConfig();
      config['outbounds'].add(<String, dynamic>{
        'tag': 'auxiliary-tls',
        'protocol': 'freedom',
        'settings': <String, dynamic>{},
        'streamSettings': <String, dynamic>{
          'network': 'tcp',
          'security': 'tls',
          'tlsSettings': <String, dynamic>{'serverName': 'control.example.net'},
        },
      });
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(jsonEncode(config), server, 50),
      ) as Map<String, dynamic>;
      final auxiliary = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'auxiliary-tls');
      final auxiliaryTls = ((auxiliary['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(auxiliaryTls['serverName'], 'control.example.net');
      expect(auxiliaryTls.containsKey('verifyPeerCertByName'), isFalse);
      expect(auxiliaryTls.containsKey('allowInsecure'), isFalse);
    });

    test('Reality connections are not changed by TLS SNI camouflage', () {
      final reality = app.Server(
        'vless://00000000-0000-0000-0000-000000000001@example.com:443'
        '?encryption=none&security=reality&sni=example.com&type=tcp',
        'Reality test',
        'example.com',
        443,
      )
        ..tls = true
        ..net = 'tcp';
      final input = jsonEncode(_tlsConfig());
      expect(
        app.KingTrafficTransformationEngine.apply(input, reality, 50),
        input,
      );
    });

    test('out-of-range variants are rejected with a stable diagnostic', () {
      final result = app.KingDpiIntelligenceEngine.inspect(server, 999999);
      expect(result['supported'], isFalse);
      expect(result['reason'], 'variant_out_of_range');
      expect(result['reasons'], contains('variant_out_of_range'));
      expect(app.KingDpiIntelligenceEngine.supports(server, -1), isFalse);
    });

    test('fragment and transport transforms do not alter cleartext transports', () {
      final plain = app.Server(
        'vless://00000000-0000-0000-0000-000000000001@example.com:80'
        '?encryption=none&security=none&type=tcp',
        'Plain transport test',
        'example.com',
        80,
      )..tls = false..net = 'tcp';
      final input = jsonEncode(_tlsConfig());
      expect(app.KingDpiIntelligenceEngine.supports(plain, 2), isFalse);
      expect(app.KingFragmentEngine.apply(input, plain, 2), input);
      expect(app.KingTrafficTransformationEngine.apply(input, plain, 2), input);
    });

    test('malformed core JSON fails closed without throwing', () {
      const malformed = '{not-json';
      expect(app.KingFragmentEngine.apply(malformed, server, 2), malformed);
      expect(app.KingTrafficTransformationEngine.apply(malformed, server, 2), malformed);
    });

    test('IP-only TLS endpoint is not assigned a guessed certificate identity', () {
      final ipOnly = app.Server(
        'vless://00000000-0000-0000-0000-000000000001@1.1.1.1:443'
        '?encryption=none&security=tls&type=ws',
        'IP-only TLS test',
        '1.1.1.1',
        443,
      )..tls = true..net = 'ws';
      expect(app.KingNetworkIdentityCamouflageEngine.certificateName(ipOnly), isEmpty);
      final input = jsonEncode(_tlsConfig());
      expect(app.KingTrafficTransformationEngine.apply(input, ipOnly, 50), input);
    });
  });
}
