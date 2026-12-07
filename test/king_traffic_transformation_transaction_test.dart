import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';
import '../lib/king_traffic_transformation_transaction.dart';

void main() {
  Map<String, dynamic> sourceConfig() => <String, dynamic>{
    'customOwnerData': <String, Object?>{
      'keep': true,
      'nested': <Object?>[1, 'two', <String, Object?>{'three': 3}],
    },
    'outbounds': <Object?>[
      <String, Object?>{
        'tag': 'proxy',
        'protocol': 'vless',
        'settings': <String, Object?>{
          'vnext': <Object?>[
            <String, Object?>{
              'address': 'origin.example.test',
              'port': 443,
              'users': <Object?>[
                <String, Object?>{'id': 'test-id', 'encryption': 'none'},
              ],
            },
          ],
        },
        'streamSettings': <String, Object?>{
          'network': 'ws',
          'security': 'tls',
          'wsSettings': <String, Object?>{
            'path': '/original',
            'headers': <String, Object?>{
              'Host': 'origin.example.test',
              'X-Owner': 'preserve-me',
            },
          },
          'tlsSettings': <String, Object?>{
            'serverName': 'origin.example.test',
            'fingerprint': 'chrome',
            'alpn': <String>['h2'],
          },
        },
      },
    ],
  };

  test('commits a valid multi-field profile without losing owner fields', () {
    final source = sourceConfig();
    final before = jsonEncode(source);
    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(
        host: 'edge.example.test',
        wsPath: '/gateway',
        headers: <String, String>{'X-KING-Profile': 'enabled'},
        fingerprint: 'firefox',
        alpn: <String>['h2', 'http/1.1'],
      ),
    );

    expect(result.committed, isTrue);
    expect(jsonEncode(source), before, reason: 'source must remain immutable');
    expect(result.config['customOwnerData'], source['customOwnerData']);
    final outbound = (result.config['outbounds'] as List).first as Map;
    final stream = outbound['streamSettings'] as Map;
    final ws = stream['wsSettings'] as Map;
    final headers = ws['headers'] as Map;
    final tls = stream['tlsSettings'] as Map;
    expect(ws['path'], '/gateway');
    expect(headers['Host'], 'edge.example.test');
    expect(headers['X-Owner'], 'preserve-me');
    expect(headers['X-KING-Profile'], 'enabled');
    expect(tls['fingerprint'], 'firefox');
    expect(tls['alpn'], <String>['h2', 'http/1.1']);
  });

  test('rolls back the entire profile when one requested adapter is unsupported', () {
    final source = sourceConfig();
    final before = jsonEncode(source);
    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(
        host: 'edge.example.test',
        packetSegmentation: true,
      ),
    );

    expect(result.committed, isFalse);
    expect(jsonEncode(result.config), before);
    expect(result.reasons, isNotEmpty);
  });

  test('rolls back on invalid input and never mutates the source', () {
    final source = sourceConfig();
    final before = jsonEncode(source);
    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(
        host: 'bad host value',
        fingerprint: 'not-a-supported-profile',
      ),
    );

    expect(result.committed, isFalse);
    expect(jsonEncode(result.config), before);
    expect(jsonEncode(source), before);
  });

  test('reports config commit separately from runtime verification', () {
    final result = KingTrafficTransformationTransaction.execute(
      sourceConfig(),
      const KingConfigTransformationProfile(host: 'edge.example.test'),
    );

    expect(result.committed, isTrue);
    expect(result.toJson()['evidenceLevel'], 'LOCAL_CONFIG_COMMIT');
    expect(result.toJson()['runtimeTrafficVerified'], isFalse);
  });
  test('applies one profile to every proxy outbound and restores absent tags', () {
    final source = sourceConfig();
    final second = Map<String, dynamic>.from(
      (source['outbounds'] as List).first as Map,
    );
    second.remove('tag');
    second['settings'] = <String, Object?>{
      'vnext': <Object?>[
        <String, Object?>{
          'address': 'second.example.test',
          'port': 443,
          'users': <Object?>[
            <String, Object?>{'id': 'second-id', 'encryption': 'none'},
          ],
        },
      ],
    };
    (source['outbounds'] as List).add(second);

    final result =
        KingTrafficTransformationTransaction.executeForAllProxyOutbounds(
      source,
      const KingConfigTransformationProfile(
        host: 'edge.example.test',
        wsPath: '/all-proxies',
      ),
    );

    expect(result.committed, isTrue);
    final outbounds = (result.config['outbounds'] as List).cast<Map>();
    final first = outbounds.firstWhere((item) => item['tag'] == 'proxy');
    final secondResult = outbounds.firstWhere(
      (item) => item['settings'] is Map &&
          (((item['settings'] as Map)['vnext'] as List).first as Map)['address'] ==
              'second.example.test',
    );
    for (final outbound in <Map>[first, secondResult]) {
      final stream = outbound['streamSettings'] as Map;
      final ws = stream['wsSettings'] as Map;
      expect(ws['path'], '/all-proxies');
      expect((ws['headers'] as Map)['Host'], 'edge.example.test');
    }
    expect(secondResult.containsKey('tag'), isFalse);
    expect(jsonEncode(source), isNot(contains('__king_transaction_target_')));
  });

  test('multi-outbound operation rolls back all outbounds on one unsupported request', () {
    final source = sourceConfig();
    final before = jsonEncode(source);
    final result =
        KingTrafficTransformationTransaction.executeForAllProxyOutbounds(
      source,
      const KingConfigTransformationProfile(
        host: 'edge.example.test',
        packetSegmentation: true,
      ),
    );

    expect(result.committed, isFalse);
    expect(jsonEncode(result.config), before);
  });

  test('unified 190-component facade exposes atomic multi-outbound execution', () {
    final source = sourceConfig();
    final result = KingUnifiedForgeryTrafficIdentityEngine
        .transformAllOutboundsAndInspect(
      source,
      const KingConfigTransformationProfile(
        host: 'facade.example.test',
        wsPath: '/facade',
      ),
    );

    expect(result['committed'], isTrue);
    expect(result['runtimeTrafficVerified'], isFalse);
    final coverage = result['coverage'] as Map;
    expect(coverage['componentCount'], 190);
    final config = result['config'] as Map;
    final outbound = (config['outbounds'] as List).first as Map;
    final ws = ((outbound['streamSettings'] as Map)['wsSettings'] as Map);
    expect(ws['path'], '/facade');
    expect((ws['headers'] as Map)['Host'], 'facade.example.test');
  });

  test('refuses to commit a requested named profile that was only recorded as metadata', () {
    final source = sourceConfig();
    final before = jsonEncode(source);
    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(
        trafficProfile: 'not-a-registered-profile',
      ),
    );

    expect(result.committed, isFalse);
    expect(jsonEncode(result.config), before);
    expect(result.reasons, contains(
      'Traffic Transformation Profile: UNSUPPORTED',
    ));
  });

  test('restores an explicitly null original outbound tag without changing its shape', () {
    final source = sourceConfig();
    final outbound = (source['outbounds'] as List).first as Map;
    outbound['tag'] = null;

    final result =
        KingTrafficTransformationTransaction.executeForAllProxyOutbounds(
      source,
      const KingConfigTransformationProfile(host: 'edge.example.test'),
    );

    expect(result.committed, isTrue);
    final restored = (result.config['outbounds'] as List).first as Map;
    expect(restored.containsKey('tag'), isTrue);
    expect(restored['tag'], isNull);
  });

  test('uses the exact KING traffic identity engine name in its coverage report', () {
    final coverage = KingUnifiedForgeryTrafficIdentityEngine.inspect(
      sourceConfig(),
    );
    expect(
      coverage['engine'],
      'KING UNIFIED FORGERY & TRAFFIC IDENTITY ENGINE',
    );
    expect(coverage['componentCount'], 190);
  });

  test('legacy NAT/Xray strategy output passes through the atomic commit gate', () {
    final original = jsonEncode(sourceConfig());
    final candidate = jsonDecode(original) as Map<String, dynamic>;
    final outbound = (candidate['outbounds'] as List).first as Map;
    final stream = outbound['streamSettings'] as Map;
    stream['wsSettings'] = <String, Object?>{
      'path': '/atomic-legacy',
      'headers': <String, Object?>{'Host': 'edge.example.test'},
    };
    final committed =
        KingTrafficTransformationTransaction.commitSerializedCandidate(
      original,
      jsonEncode(candidate),
    );
    final decoded = jsonDecode(committed) as Map;
    final resultOutbound = (decoded['outbounds'] as List).first as Map;
    final resultWs =
        ((resultOutbound['streamSettings'] as Map)['wsSettings'] as Map);
    expect(resultWs['path'], '/atomic-legacy');
    expect(committed, isNot(original));
    expect(jsonEncode(sourceConfig()), original);
  });

  test('legacy NAT/Xray strategy output rolls back malformed or newly inconsistent JSON', () {
    final original = jsonEncode(sourceConfig());
    final malformed = '{"outbounds": [';
    expect(
      KingTrafficTransformationTransaction.commitSerializedCandidate(
        original, malformed,
      ),
      original,
    );

    final candidate = jsonDecode(original) as Map<String, dynamic>;
    final outbound = (candidate['outbounds'] as List).first as Map;
    outbound['streamSettings'] = 'not-an-object';
    expect(
      KingTrafficTransformationTransaction.commitSerializedCandidate(
        original, jsonEncode(candidate),
      ),
      original,
    );
  });


  test('audits all 190 catalog rows for unique IDs and explicit implementation states', () {
    final rows = KingUnifiedForgeryTrafficIdentityEngine.catalog;
    expect(rows, hasLength(190));

    final ids = rows.map((row) => row['id']).toList();
    expect(ids.toSet(), hasLength(190));
    expect(ids.toSet(), containsAll(List<int>.generate(190, (index) => index + 1)));

    final counts = <String, int>{};
    for (final row in rows) {
      expect((row['name'] as String).trim(), isNotEmpty);
      expect((row['adapter'] as String).trim(), isNotEmpty);
      expect((row['detail'] as String).trim(), isNotEmpty);
      final status = row['status'] as String;
      expect(
        {
          KingUnifiedForgeryTrafficIdentityEngine.statusImplemented,
          KingUnifiedForgeryTrafficIdentityEngine.statusPlanned,
          KingUnifiedForgeryTrafficIdentityEngine.statusUnavailable,
        },
        contains(status),
      );
      counts[status] = (counts[status] ?? 0) + 1;
    }

    expect(counts[KingUnifiedForgeryTrafficIdentityEngine.statusImplemented], 106);
    expect(counts[KingUnifiedForgeryTrafficIdentityEngine.statusPlanned], 79);
    expect(counts[KingUnifiedForgeryTrafficIdentityEngine.statusUnavailable], 5);
  });

  test('coverage report never promotes catalog implementation to runtime proof', () {
    final report = KingUnifiedForgeryTrafficIdentityEngine.inspect(sourceConfig());
    expect(report['componentCount'], 190);
    expect(report['runtimeTrafficVerified'], isFalse);
    expect(report['dpiBypassVerified'], isFalse);
    final rows = report['components'] as List;
    expect(rows, hasLength(190));
    expect(rows.every((row) => (row as Map)['runtimeVerified'] == false), isTrue);
  });

  test('applies Xray raw transport and reports component 39 as implemented', () {
    final source = sourceConfig();
    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(transportNetwork: 'raw'),
    );

    expect(result.committed, isTrue);
    final outbound = (result.config['outbounds'] as List).first as Map;
    final stream = outbound['streamSettings'] as Map;
    expect(stream['network'], 'raw');

    final requestedIds =
        (result.config['kingConfigRequestedComponentIds'] as List).cast<int>();
    expect(requestedIds, contains(39));

    final coverage = KingUnifiedForgeryTrafficIdentityEngine.inspect(
      result.config,
    );
    final component = (coverage['components'] as List)
        .cast<Map>()
        .singleWhere((row) => row['id'] == 39);
    expect(component['status'],
        KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
    expect(component['requested'], isTrue);
    expect(component['configStatus'], 'APPLIED');
    expect(component['runtimeVerified'], isFalse);
  });


  test('rejects case-insensitive duplicate request header names atomically', () {
    final source = sourceConfig();
    final before = jsonEncode(source);
    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(
        headers: <String, String>{
          'Host': 'origin.example.test',
          'host': 'origin.example.test',
        },
      ),
    );

    expect(result.committed, isFalse);
    expect(jsonEncode(result.config), before);
    expect(
      result.reasons,
      contains('WebSocket Host/Path and HTTP Headers: INVALID'),
    );
  });

  test('applies explicit Keep-Alive and Cookie headers and reports their components', () {
    final result = KingTrafficTransformationTransaction.execute(
      sourceConfig(),
      const KingConfigTransformationProfile(
        headers: <String, String>{
          'Keep-Alive': 'timeout=5, max=100',
          'Cookie': 'session=owner-supplied',
          'Content-Length': '0',
        },
      ),
    );

    expect(result.committed, isTrue);
    final outbound = (result.config['outbounds'] as List).first as Map;
    final stream = outbound['streamSettings'] as Map;
    final ws = stream['wsSettings'] as Map;
    final headers = ws['headers'] as Map;
    expect(headers['Keep-Alive'], 'timeout=5, max=100');
    expect(headers['Cookie'], 'session=owner-supplied');
    expect(headers['Content-Length'], '0');

    final coverage = KingUnifiedForgeryTrafficIdentityEngine.inspect(
      result.config,
    );
    final rows = (coverage['components'] as List).cast<Map>();
    for (final id in [105, 109, 110]) {
      final row = rows.singleWhere((item) => item['id'] == id);
      expect(row['status'],
          KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
      expect(row['requested'], isTrue);
      expect(row['configStatus'], 'APPLIED');
    }
    expect(coverage['runtimeTrafficVerified'], isFalse);
  });

  test('rolls back when existing transport headers contain case-insensitive duplicates', () {
    final source = sourceConfig();
    final outbound = (source['outbounds'] as List).first as Map;
    final stream = outbound['streamSettings'] as Map;
    final ws = stream['wsSettings'] as Map;
    final headers = ws['headers'] as Map;
    headers['host'] = 'conflicting.example.test';
    final before = jsonEncode(source);

    final result = KingTrafficTransformationTransaction.execute(
      source,
      const KingConfigTransformationProfile(
        headers: <String, String>{'X-KING-Test': 'safe-value'},
      ),
    );

    expect(result.committed, isFalse);
    expect(jsonEncode(result.config), before);
    expect(jsonEncode(source), before);
    expect(result.reasons, isNotEmpty);
  });

}
