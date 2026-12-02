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
      final output = KingConfigProfileTransformationEngine.roundTrip(
          jsonEncode(KingConfigProfileTransformationEngine.clone(source)));
      // Round-trip API accepts JSON, and the map clone is loss-preserving.
      expect(output, contains('"customUnknown"'));
      expect(output, contains('"nested"'));
      expect(KingConfigProfileTransformationEngine.clone(source)['customUnknown'], source['customUnknown']);
    });

    test('merges Host headers while preserving unrelated source headers and ECH', () {
      final result = KingConfigProfileTransformationEngine.apply(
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
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('serializes ALPN and applies TLS fingerprint without losing ECH', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          alpn: ['h2', 'http/1.1'],
          echConfigList: 'AQID',
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)['streamSettings']) as Map;
      final tls = stream['tlsSettings'] as Map;
      expect(tls['fingerprint'], 'firefox');
      expect(tls['alpn'], ['h2', 'http/1.1']);
      expect(tls['echConfigList'], 'AQID');
      // ECH requires TLS 1.3; the applied config must not advertise 1.2.
      expect(tls['minVersion'], '1.3');
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['ALPN Serialization']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('applies Xray TLS fragmentation when no existing dialer proxy conflicts', () {
      final result = KingConfigProfileTransformationEngine.apply(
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
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['Fragmentation Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('preserves an existing dialer proxy rather than replacing it', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(dialerProxy: 'existing-relay'),
        const KingConfigTransformationProfile(fragmentLength: '50-100'),
      );
      final stream = (((result['outbounds'] as List).first as Map)['streamSettings']) as Map;
      expect((stream['sockopt'] as Map)['dialerProxy'], 'existing-relay');
      expect((result['outbounds'] as List).whereType<Map>()
          .any((e) => e['tag'] == 'king-fragment-out'), isFalse);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['Fragmentation Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('uses a collision-free fragment tag and preserves a user-owned outbound', () {
      final source = sampleTlsConfig();
      source['outbounds'] = [
        {'tag': 'king-fragment-out', 'protocol': 'blackhole', 'settings': {'response': {'type': 'none'}}},
        ...(source['outbounds'] as List),
      ];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(fragmentLength: '50-100'),
      );
      final outs = (result['outbounds'] as List).cast<Map>();
      expect(outs.first['protocol'], 'blackhole');
      expect(outs.first['settings'], {'response': {'type': 'none'}});
      final proxy = outs.firstWhere((e) => e['tag'] == 'proxy');
      final stream = proxy['streamSettings'] as Map;
      expect((stream['sockopt'] as Map)['dialerProxy'], 'king-fragment-out-1');
      expect(outs.any((e) => e['tag'] == 'king-fragment-out-1' && e['protocol'] == 'freedom'), isTrue);
    });

    test('rejects invalid ports and unsupported packet segmentation honestly', () {
      final invalidPort = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(endpointPort: 70000),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(invalidPort)['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);

      final segmentation = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(packetSegmentation: true),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(segmentation)['Packet Segmentation']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('applies explicit IP and domain pools as endpoint alternatives', () {
      final source = sampleTlsConfig();
      final proxy = (source['outbounds'] as List).first as Map;
      final settings = proxy['settings'] as Map;
      (settings['vnext'] as List).add({
        'address': 'secondary.example.org',
        'port': 9443,
        'users': [{'id': 'secondary-user', 'encryption': 'none'}],
        'customEndpointMetadata': 'preserve',
      });
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          ipPool: ['203.0.113.10', '2001:db8::10'],
          domainPool: ['edge.example.com', 'backup.example.net'],
          endpointPort: 8443,
        ),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.take(4).map((e) => e['address']).toList(), [
        '203.0.113.10', '2001:db8::10',
        'edge.example.com', 'backup.example.net',
      ]);
      expect(endpoints.take(4).every((e) => e['port'] == 8443), isTrue);
      expect(endpoints.last['address'], 'secondary.example.org');
      expect(endpoints.last['port'], 9443);
      expect(endpoints.last['customEndpointMetadata'], 'preserve');
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['IP Pool']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Domain Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('does not report port or CDN as applied without an endpoint', () {
      final source = sampleTlsConfig();
      final proxy = (source['outbounds'] as List).first as Map;
      ((proxy['settings'] as Map)['vnext'] as List).clear();
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          cdnEndpointAddress: 'cdn.example.com',
          cdnEndpointPort: 443,
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['IP/Domain Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('serializes every explicit endpoint identity instead of dropping CDN or selected IP', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          endpointAddress: 'origin.example.net',
          selectedIp: '203.0.113.20',
          cdnEndpointAddress: 'cdn.example.com',
          endpointPort: 443,
        ),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.take(3).map((e) => e['address']).toList(), [
        'origin.example.net', '203.0.113.20', 'cdn.example.com',
      ]);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('rejects an invalid domain pool atomically', () {
      final source = sampleTlsConfig();
      final before = jsonEncode(source['outbounds']);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          domainPool: ['valid.example.com', 'not a valid host'],
        ),
      );
      expect(jsonEncode(result['outbounds']), before);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Domain Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('persists and restores the complete transformation profile', () {
      const profile = KingConfigTransformationProfile(
        endpointAddress: '203.0.113.10',
        endpointPort: 8443,
        ipPool: ['203.0.113.10', '2001:db8::10'],
        ipRanges: ['203.0.113.0/24'],
        domainPool: ['edge.example.com', 'backup.example.net'],
        host: 'cdn.example.com',
        sni: 'edge.example.com',
        fingerprint: 'chrome',
        alpn: ['h2', 'http/1.1'],
        echConfigList: 'ech-payload',
        tlsParameters: {'minVersion': '1.2', 'maxVersion': '1.3'},
        realityParameters: {'publicKey': 'public-key'},
        headers: {'Host': 'cdn.example.com', 'X-Trace': 'keep'},
        wsPath: '/tunnel',
        fragmentLength: '50-100',
        fragmentInterval: '5-10',
        fragmentPackets: 'tlshello',
        trafficProfile: 'tls-chrome',
      );
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.toJson(), profile.toJson());
    });

    test('profile serialization preserves unknown fields without mutation', () {
      final source = {
        'endpointAddress': 'edge.example.com',
        'tlsParameters': {'minVersion': '1.2', 'customTlsExtension': {'keep': true}},
        'unknownExtension': {'nested': [1, 2, 3]},
      };
      final profile = KingConfigTransformationProfile.fromJson(source);
      final exported = profile.toJson();
      expect(exported['unknownExtension'], source['unknownExtension']);
      expect(exported['tlsParameters'], source['tlsParameters']);
      ((source['unknownExtension'] as Map)['nested'] as List).add(4);
      expect(((exported['unknownExtension'] as Map)['nested'] as List), [1, 2, 3]);
    });

    test('rejects conflicting TLS and REALITY modes without mutating the source', () {
      final source = sampleTlsConfig();
      final before = jsonEncode(source['outbounds']);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          tlsParameters: {'minVersion': '1.3'},
          realityParameters: {'publicKey': 'bad'},
        ),
      );
      expect(jsonEncode(result['outbounds']), before);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['TLS/Certificate Security Parameters']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('rejects malformed REALITY password and mldsa65Verify without outbound', () {
      for (final realityParameters in [
        {'password': 'not-base64'},
        {'mldsa65Verify': 'not-base64'},
      ]) {
        final result = KingConfigProfileTransformationEngine.apply(
          {'outbounds': []},
          KingConfigTransformationProfile(realityParameters: realityParameters),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
      }
    });

    test('rejects contradictory REALITY client key spellings without outbound', () {
      final result = KingConfigProfileTransformationEngine.apply(
        {'outbounds': []},
        const KingConfigTransformationProfile(
          realityParameters: {
            'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'password': 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=',
          },
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)['REALITY Parameters']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('reports well-formed REALITY client fields unsupported without outbound', () {
      final result = KingConfigProfileTransformationEngine.apply(
        {'outbounds': []},
        const KingConfigTransformationProfile(
          realityParameters: {
            'serverName': 'cdn.example.com',
            'password': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'mldsa65Verify': '',
          },
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)['REALITY Parameters']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });
  });
}
