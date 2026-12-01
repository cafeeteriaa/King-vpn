import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

void main() {
  Map<String, dynamic> sampleTlsConfig({String? dialerProxy}) => {
        'customUnknown': {'keep': true, 'nested': [1, 2, 3]},
        'dns': {'servers': ['1.1.1.1']},
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': 'origin.example.com',
                  'port': 443,
                  'users': [
                    {'id': 'test-uuid', 'encryption': 'none'}
                  ]
                }
              ]
            },
            'streamSettings': {
              'network': 'ws',
              'security': 'tls',
              'wsSettings': {
                'path': '/old',
                'headers': {'Host': 'origin.example.com', 'X-Keep': 'yes'}
              },
              'tlsSettings': {
                'serverName': 'origin.example.com',
                'fingerprint': 'chrome',
                'alpn': ['h2'],
                'echConfigList': 'original-ech-payload'
              },
              'sockopt': {
                if (dialerProxy != null) 'dialerProxy': dialerProxy,
                'tcpFastOpen': true
              }
            }
          }
        ]
      };

  group('KING config round-trip and preservation', () {
    test('retains unknown nested keys through JSON round-trip', () {
      final source = sampleTlsConfig();
      final output = KingConfigForgeryEngine.roundTrip(
          jsonEncode(KingConfigForgeryEngine.clone(source)));
      // Round-trip API accepts JSON, and the map clone is loss-preserving.
      expect(output, contains('"customUnknown"'));
      expect(output, contains('"nested"'));
      expect(KingConfigForgeryEngine.clone(source)['customUnknown'], source['customUnknown']);
    });

    test('merges Host headers while preserving unrelated source headers and ECH', () {
      final result = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          host: 'cdn.example.com',
          headers: {'X-New': 'added'},
          sni: 'new-sni.example.com',
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final ws = stream['wsSettings'] as Map;
      final headers = ws['headers'] as Map;
      final tls = stream['tlsSettings'] as Map;

      expect(headers['Host'], 'cdn.example.com');
      expect(headers['X-Keep'], 'yes');
      expect(headers['X-New'], 'added');
      expect(tls['echConfigList'], 'original-ech-payload');
      expect(tls['serverName'], 'origin.example.com');
      expect(KingConfigForgeryEngine.reportFrom(result)['SNI Configuration']['status'],
          KingConfigForgeryEngine.unsupported);
    });

    test('serializes ALPN and applies TLS fingerprint without losing ECH', () {
      final result = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          alpn: ['h2', 'http/1.1'],
          echConfigList: 'replacement-ech-payload',
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)['streamSettings']) as Map;
      final tls = stream['tlsSettings'] as Map;
      expect(tls['fingerprint'], 'firefox');
      expect(tls['alpn'], ['h2', 'http/1.1']);
      expect(tls['echConfigList'], 'replacement-ech-payload');
      expect(KingConfigForgeryEngine.reportFrom(result)['ALPN Serialization']['status'],
          KingConfigForgeryEngine.applied);
    });

    test('applies Xray TLS fragmentation when no existing dialer proxy conflicts', () {
      final result = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)['streamSettings']) as Map;
      expect((stream['sockopt'] as Map)['dialerProxy'], 'king-fragment-out');
      final fragmentOutbound = (result['outbounds'] as List)
          .cast<Map>()
          .firstWhere((e) => e['tag'] == 'king-fragment-out');
      expect((fragmentOutbound['settings'] as Map)['fragment']['length'], '50-100');
      expect(KingConfigForgeryEngine.reportFrom(result)['Fragmentation Configuration']['status'],
          KingConfigForgeryEngine.applied);
    });

    test('preserves an existing dialer proxy rather than replacing it', () {
      final result = KingConfigForgeryEngine.apply(
        sampleTlsConfig(dialerProxy: 'existing-relay'),
        const KingConfigTransformationProfile(fragmentLength: '50-100'),
      );
      final stream = (((result['outbounds'] as List).first as Map)['streamSettings']) as Map;
      expect((stream['sockopt'] as Map)['dialerProxy'], 'existing-relay');
      expect((result['outbounds'] as List).whereType<Map>()
          .any((e) => e['tag'] == 'king-fragment-out'), isFalse);
      expect(KingConfigForgeryEngine.reportFrom(result)['Fragmentation Configuration']['status'],
          KingConfigForgeryEngine.unsupported);
    });

    test('rejects invalid ports and unsupported packet segmentation honestly', () {
      final invalidPort = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(endpointPort: 70000),
      );
      expect(KingConfigForgeryEngine.reportFrom(invalidPort)['Port Configuration']['status'],
          KingConfigForgeryEngine.invalid);

      final segmentation = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(packetSegmentation: true),
      );
      expect(KingConfigForgeryEngine.reportFrom(segmentation)['Packet Segmentation']['status'],
          KingConfigForgeryEngine.unsupported);
    });

    test('reports REALITY-only parameters unsupported on TLS', () {
      final result = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          realityParameters: {'publicKey': 'test-key', 'shortId': 'a1b2'},
        ),
      );
      expect(KingConfigForgeryEngine.reportFrom(result)['REALITY Parameters']['status'],
          KingConfigForgeryEngine.unsupported);
    });
  });
}
