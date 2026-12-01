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
  });
}
