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

    test('uses a collision-free fragment tag and preserves a user-owned outbound', () {
      final source = sampleTlsConfig();
      source['outbounds'] = [
        {'tag': 'king-fragment-out', 'protocol': 'blackhole', 'settings': {'response': {'type': 'none'}}},
        ...(source['outbounds'] as List),
      ];
      final result = KingConfigForgeryEngine.apply(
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

    test('persists and restores the complete transformation profile', () {
      const profile = KingConfigTransformationProfile(
        endpointAddress: '203.0.113.10',
        endpointPort: 8443,
        ipPool: ['203.0.113.10', '2001:db8::10'],
        ipRanges: ['203.0.113.0/24'],
        host: 'cdn.example.com',
        sni: 'edge.example.com',
        fingerprint: 'chrome',
        alpn: ['h2', 'http/1.1'],
        echConfigList: 'ech-payload',
        tlsParameters: {'minVersion': '1.2', 'maxVersion': '1.3'},
        realityParameters: {'publicKey': 'public-key', 'shortId': 'abcd'},
        headers: {'Host': 'cdn.example.com', 'X-Test': 'value'},
        wsPath: '/socket',
        dnsServers: ['1.1.1.1', 'https://dns.example/dns-query'],
        cdnEndpointAddress: 'cdn.example.com',
        cdnEndpointPort: 443,
        fragmentLength: '100-200',
        fragmentInterval: '10-20',
        fragmentPackets: 'tlshello',
        packetSegmentation: true,
        transportProfile: 'ws',
        protocolProfile: 'vless',
        trafficProfile: 'global-speed',
      );
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.toJson(), profile.toJson());
    });

    test('targets the explicitly tagged primary outbound in a multi-outbound config', () {
      final source = sampleTlsConfig();
      final primary = Map<String, dynamic>.from((source['outbounds'] as List).first as Map);
      final sidecar = Map<String, dynamic>.from(primary)
        ..['tag'] = 'sidecar';
      primary['tag'] = 'proxy';
      source['outbounds'] = [sidecar, primary];
      final result = KingConfigForgeryEngine.apply(
        source,
        const KingConfigTransformationProfile(host: 'new.example.com'),
      );
      final outs = (result['outbounds'] as List).cast<Map>();
      final sidecarWs = (outs[0]['streamSettings'] as Map)['wsSettings'] as Map;
      final primaryWs = (outs[1]['streamSettings'] as Map)['wsSettings'] as Map;
      expect((sidecarWs['headers'] as Map)['Host'], 'origin.example.com');
      expect((primaryWs['headers'] as Map)['Host'], 'new.example.com');
    });

    test('overrides Host case-insensitively without leaving duplicate Host keys', () {
      final source = sampleTlsConfig();
      final ws = ((((source['outbounds'] as List).first as Map)['streamSettings'] as Map)['wsSettings'] as Map);
      ws['headers'] = {'host': 'old.example.com', 'X-Keep': 'yes'};
      final result = KingConfigForgeryEngine.apply(
        source,
        const KingConfigTransformationProfile(host: 'new.example.com'),
      );
      final transformed = ((((result['outbounds'] as List).first as Map)['streamSettings'] as Map)['wsSettings'] as Map);
      final headers = transformed['headers'] as Map;
      expect(headers['Host'], 'new.example.com');
      expect(headers.containsKey('host'), isFalse);
      expect(headers['X-Keep'], 'yes');
    });

    test('merges DNS servers without deleting object-form or existing entries', () {
      final source = sampleTlsConfig();
      (source['dns'] as Map)['servers'] = [
        {'address': '1.1.1.1', 'port': 53},
        '8.8.8.8',
      ];
      final result = KingConfigForgeryEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['https://dns.example/dns-query', '8.8.8.8'],
        ),
      );
      final servers = ((result['dns'] as Map)['servers'] as List);
      expect(servers.first, {'address': '1.1.1.1', 'port': 53});
      expect(servers, contains('8.8.8.8'));
      expect(servers, contains('https://dns.example/dns-query'));
    });

    test('replaces DNS servers only when explicitly requested', () {
      final source = sampleTlsConfig();
      (source['dns'] as Map)['queryStrategy'] = 'UseIPv4';
      final merged = KingConfigForgeryEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9'],
        ),
      );
      expect(((merged['dns'] as Map)['servers'] as List), ['1.1.1.1', '9.9.9.9']);

      final replaced = KingConfigForgeryEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9', '9.9.9.9'],
          replaceDnsServers: true,
        ),
      );
      final dns = replaced['dns'] as Map;
      expect(dns['servers'], ['9.9.9.9']);
      expect(dns['queryStrategy'], 'UseIPv4');
      expect(
        KingConfigForgeryEngine.reportFrom(replaced)['DNS Configuration/Substitution']['status'],
        KingConfigForgeryEngine.applied,
      );
    });

    test('rejects unsafe DNS URLs and header injection without applying them', () {
      final dnsResult = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: ['http://dns.example/dns-query'],
        ),
      );
      expect(KingConfigForgeryEngine.reportFrom(dnsResult)['DNS Configuration/Substitution']['status'],
          KingConfigForgeryEngine.invalid);
      expect(((dnsResult['dns'] as Map)['servers'] as List), ['1.1.1.1']);

      final headerResult = KingConfigForgeryEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          headers: {'X-Test': 'safe\r\nX-Injected: yes'},
        ),
      );
      expect(KingConfigForgeryEngine.reportFrom(headerResult)['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigForgeryEngine.invalid);
      final ws = ((((headerResult['outbounds'] as List).first as Map)['streamSettings'] as Map)['wsSettings'] as Map);
      expect((ws['headers'] as Map).containsKey('X-Test'), isFalse);
    });

    test('does not persist private certificate keys or secret fields', () {
      const profile = KingConfigTransformationProfile(
        tlsParameters: {
          'minVersion': '1.2',
          'privateKey': 'must-not-be-persisted',
          'password': 'must-not-be-persisted',
        },
        realityParameters: {
          'publicKey': 'public-key',
          'privateKey': 'must-not-be-persisted',
        },
        headers: {
          'Host': 'cdn.example.com',
          'Authorization': 'Bearer must-not-be-persisted',
        },
      );
      final json = profile.toJson();
      final tls = json['tlsParameters'] as Map;
      expect(tls['minVersion'], '1.2');
      expect(tls.containsKey('privateKey'), isFalse);
      expect(tls.containsKey('password'), isFalse);
      expect((json['realityParameters'] as Map).containsKey('privateKey'), isFalse);
      expect((json['headers'] as Map).containsKey('Authorization'), isFalse);
      final restored = KingConfigTransformationProfile.fromJson({
        'tlsParameters': {
          'maxVersion': '1.3',
          'privateKey': 'must-not-be-persisted',
        }
      });
      expect(restored.tlsParameters.containsKey('privateKey'), isFalse);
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
