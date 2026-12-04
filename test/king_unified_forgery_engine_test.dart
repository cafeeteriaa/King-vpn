import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

void main() {
  Map<String, dynamic> sampleConfig() => {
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
                    {'id': '00000000-0000-4000-8000-000000000001', 'encryption': 'none'}
                  ]
                }
              ]
            },
            'streamSettings': {
              'network': 'ws',
              'security': 'tls',
              'wsSettings': {
                'path': '/',
                'headers': {'Host': 'origin.example.com', 'X-Keep': 'yes'}
              },
              'tlsSettings': {
                'serverName': 'origin.example.com',
                'fingerprint': 'chrome',
                'alpn': ['h2']
              }
            }
          }
        ]
      };

  group('KING unified 190-component forgery engine', () {
    test('catalog contains exactly 190 stable, unique components', () {
      final catalog = KingUnifiedForgeryTrafficIdentityEngine.catalog;
      expect(catalog, hasLength(190));
      expect(catalog.map((row) => row['id']).toSet(), hasLength(190));
      expect(catalog.first['name'], 'Protocol');
      expect(catalog.last['name'], 'Recovery and Failover Verification');
      expect(catalog.map((row) => row['status']).toSet(), containsAll({
        KingUnifiedForgeryTrafficIdentityEngine.statusImplemented,
        KingUnifiedForgeryTrafficIdentityEngine.statusPlanned,
        KingUnifiedForgeryTrafficIdentityEngine.statusUnavailable,
      }));
    });

    test('implementation counts remain complete and internally consistent', () {
      final rows = KingUnifiedForgeryTrafficIdentityEngine.catalog;
      final counts = <String, int>{};
      for (final row in rows) {
        final status = row['status'] as String;
        counts[status] = (counts[status] ?? 0) + 1;
      }
      expect(counts[KingUnifiedForgeryTrafficIdentityEngine.statusImplemented], 67);
      expect(counts[KingUnifiedForgeryTrafficIdentityEngine.statusPlanned], 118);
      expect(counts[KingUnifiedForgeryTrafficIdentityEngine.statusUnavailable], 5);
      expect(counts.values.fold<int>(0, (sum, value) => sum + value), 190);
    });

    test('malformed numeric transport options fail closed instead of disappearing', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'muxConcurrency': 'not-a-number',
        'tcpKeepAliveInterval': 'invalid',
      });
      expect(profile.muxConcurrency, 0);
      expect(profile.tcpKeepAliveInterval, -1);
      final result = KingUnifiedForgeryTrafficIdentityEngine.transformAndInspect(
        sampleConfig(), profile, outboundTag: 'proxy',
      );
      final report = result['adapterReport'] as Map;
      expect((report['Multiplexing Configuration'] as Map)['status'], 'INVALID');
      expect((report['Socket Options'] as Map)['status'], 'INVALID');
    });

    test('new transport and socket profile fields survive secure profile JSON round-trip', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'transportNetwork': 'ws',
        'securityMode': 'tls',
        'networkInterface': 'wlan0',
        'muxEnabled': true,
        'muxConcurrency': 8,
        'tcpFastOpen': true,
        'tcpKeepAliveInterval': 30,
        'tcpKeepAliveIdle': 120,
        'futureTransportOption': {'preserve': true},
      });
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.transportNetwork, 'ws');
      expect(restored.securityMode, 'tls');
      expect(restored.networkInterface, 'wlan0');
      expect(restored.muxEnabled, true);
      expect(restored.muxConcurrency, 8);
      expect(restored.tcpFastOpen, true);
      expect(restored.tcpKeepAliveInterval, 30);
      expect(restored.tcpKeepAliveIdle, 120);
      expect(restored.extensionFields['futureTransportOption'], {'preserve': true});
    });

    test('section boundaries cover A through L without gaps', () {
      final catalog = KingUnifiedForgeryTrafficIdentityEngine.catalog;
      expect(catalog.where((row) => row['section'] == 'A'), hasLength(10));
      expect(catalog.where((row) => row['section'] == 'B'), hasLength(15));
      expect(catalog.where((row) => row['section'] == 'F'), hasLength(25));
      expect(catalog.where((row) => row['section'] == 'L'), hasLength(10));
      expect(catalog.every((row) => (row['adapter'] as String).isNotEmpty), isTrue);
    });

    test('unified facade delegates real transformations and returns separate evidence', () {
      final result = KingUnifiedForgeryTrafficIdentityEngine.transformAndInspect(
        sampleConfig(),
        const KingConfigTransformationProfile(
          host: 'edge.example.net',
          wsPath: '/tunnel',
          headers: {'User-Agent': 'King-Test/1.0'},
          sni: 'edge.example.net',
          fingerprint: 'chrome',
          alpn: ['h2'],
          dnsServers: ['https://dns.example.net/dns-query'],
        ),
        outboundTag: 'proxy',
      );

      final config = result['config'] as Map;
      final coverage = result['coverage'] as Map;
      final outbounds = config['outbounds'] as List;
      final stream = (outbounds.first as Map)['streamSettings'] as Map;
      final ws = stream['wsSettings'] as Map;

      expect(ws['path'], '/tunnel');
      expect((ws['headers'] as Map)['Host'], 'edge.example.net');
      expect((ws['headers'] as Map)['User-Agent'], 'King-Test/1.0');
      expect(coverage['componentCount'], 190);
      expect(coverage['runtimeTrafficVerified'], isFalse);
      expect(coverage['dpiBypassVerified'], isFalse);
      expect((coverage['components'] as List), hasLength(190));
    });

    test('190-row report only marks the exact requested components', () {
      final result = KingUnifiedForgeryTrafficIdentityEngine.transformAndInspect(
        sampleConfig(),
        const KingConfigTransformationProfile(
          host: 'edge.example.net',
          headers: {'User-Agent': 'King-Test/1.0'},
        ),
        outboundTag: 'proxy',
      );
      final rows = (result['coverage'] as Map)['components'] as List;
      Map row(int id) => rows.cast<Map>().firstWhere((item) => item['id'] == id);
      expect(row(41)['requested'], isTrue);
      expect(row(42)['requested'], isTrue);
      expect(row(98)['requested'], isTrue);
      expect(row(97)['requested'], isTrue);
      expect(row(45)['requested'], isFalse);
      expect(row(76)['requested'], isFalse);
      expect(row(45)['configStatus'], 'NOT_APPLIED');
      expect(row(76)['configStatus'], 'NOT_APPLIED');
      expect(row(183)['requested'], isFalse);
      expect(row(146)['requested'], isFalse);
      expect(rows.every((item) => item.containsKey('requested')), isTrue);
    });

    test('applies supported Xray transport, security, mux and socket controls', () {
      final result = KingUnifiedForgeryTrafficIdentityEngine.transformAndInspect(
        sampleConfig(),
        const KingConfigTransformationProfile(
          transportNetwork: 'ws',
          securityMode: 'tls',
          muxEnabled: true,
          muxConcurrency: 8,
          tcpFastOpen: true,
          tcpKeepAliveInterval: 30,
          tcpKeepAliveIdle: 120,
          networkInterface: 'wlan0',
        ),
        outboundTag: 'proxy',
      );
      final config = result['config'] as Map;
      final outbound = (config['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final sockopt = stream['sockopt'] as Map;
      expect(stream['network'], 'ws');
      expect(stream['security'], 'tls');
      expect(outbound['mux'], {'enabled': true, 'concurrency': 8});
      expect(sockopt['tcpFastOpen'], true);
      expect(sockopt['tcpKeepAliveInterval'], 30);
      expect(sockopt['tcpKeepAliveIdle'], 120);
      expect(sockopt['interface'], 'wlan0');
      final rows = (result['coverage'] as Map)['components'] as List;
      for (final id in [3, 4, 5, 37, 40, 123, 131, 175]) {
        final row = rows.cast<Map>().firstWhere((item) => item['id'] == id);
        expect(row['requested'], isTrue, reason: 'component $id');
        expect(row['configStatus'], 'APPLIED', reason: 'component $id');
      }
    });

    test('named traffic presets are tracked as component 146', () {
      final result = KingUnifiedForgeryTrafficIdentityEngine.transformAndInspect(
        sampleConfig(),
        const KingConfigTransformationProfile(trafficProfile: 'chrome'),
        outboundTag: 'proxy',
      );
      final rows = (result['coverage'] as Map)['components'] as List;
      final profileRow = rows.cast<Map>().firstWhere((item) => item['id'] == 146);
      final fingerprintRow = rows.cast<Map>().firstWhere((item) => item['id'] == 76);
      expect(profileRow['requested'], isTrue);
      expect(profileRow['configStatus'], 'APPLIED');
      expect(fingerprintRow['requested'], isTrue);
      expect(fingerprintRow['configStatus'], 'APPLIED');
    });

    test('inspection does not mutate source config or trust imported VERIFIED labels', () {
      final source = sampleConfig();
      source['kingConfigTransformationReport'] = {
        'TLS Fingerprint': {'status': 'VERIFIED', 'detail': 'caller claim'}
      };
      final before = source['outbounds'].toString();

      final coverage = KingUnifiedForgeryTrafficIdentityEngine.inspect(source);

      expect(source['outbounds'].toString(), before);
      expect(coverage['runtimeTrafficVerified'], isFalse);
      final fingerprint = (coverage['components'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 76);
      expect(fingerprint['requested'], isFalse);
      expect(fingerprint['configStatus'], 'NOT_APPLIED');
    });
  });
}
