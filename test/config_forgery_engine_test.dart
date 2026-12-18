import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

Map<String, dynamic> _stripKingConfigDiagnostics(Map<String, dynamic> value) {
  final clean = Map<String, dynamic>.from(value);
  clean.remove('kingConfigRequestedCapabilities');
  clean.remove('kingConfigVerificationOutboundIndex');
  clean.remove('kingConfigTransformationReport');
  return clean;
}

void main() {
  group('runtime start-candidate provenance', () {
    test('only generated profile candidates retain the selected variant ID', () {
      final candidates = KingConfigRuntimeTransaction.buildStartCandidates(
        generatedVariant: 23,
        ownConfig: '{"outbounds":[{"tag":"own"}]}',
        transformedConfig: '{"outbounds":[{"tag":"profile"}]}',
        baseConfig: '{"outbounds":[{"tag":"base"}]}',
        relayConfig: '{"outbounds":[{"tag":"relay"}]}',
        prepare: (value) => 'prepared:$value',
      );

      expect(candidates.map((item) => item.source).toList(), [
        'own-config', 'generated-profile', 'base-profile', 'relay',
      ]);
      expect(candidates.map((item) => item.generatedVariant).toList(), [
        null, 23, 23, null,
      ]);
      expect(candidates.map((item) => item.config).toList(), [
        'prepared:{"outbounds":[{"tag":"own"}]}',
        'prepared:{"outbounds":[{"tag":"profile"}]}',
        'prepared:{"outbounds":[{"tag":"base"}]}',
        'prepared:{"outbounds":[{"tag":"relay"}]}',
      ]);
    });

    test('does not duplicate the base candidate when it equals the profile', () {
      final candidates = KingConfigRuntimeTransaction.buildStartCandidates(
        generatedVariant: 7,
        transformedConfig: '{"outbounds":[]}',
        baseConfig: '{"outbounds":[]}',
        prepare: (value) => value,
      );
      expect(candidates, hasLength(1));
      expect(candidates.single.generatedVariant, 7);
      expect(candidates.single.source, 'generated-profile');
    });

    test('records probe results only for the selected generated candidate', () {
      final candidates = KingConfigRuntimeTransaction.buildStartCandidates(
        generatedVariant: 23,
        ownConfig: '{"outbounds":[{"tag":"own"}]}',
        transformedConfig: '{"outbounds":[{"tag":"profile"}]}',
        baseConfig: '{"outbounds":[{"tag":"base"}]}',
        relayConfig: '{"outbounds":[{"tag":"relay"}]}',
        prepare: (value) => value,
      );
      final results = <String>[];
      void record(int variant, bool success) {
        results.add('$variant:$success');
      }

      KingConfigRuntimeTransaction.recordSelectedVariantResult(
        candidate: candidates[0], success: false, record: record,
      );
      KingConfigRuntimeTransaction.recordSelectedVariantResult(
        candidate: candidates[3], success: true, record: record,
      );
      expect(results, isEmpty, reason: 'own-config and relay must not train a generated variant');

      KingConfigRuntimeTransaction.recordSelectedVariantResult(
        candidate: candidates[1], success: false, record: record,
      );
      KingConfigRuntimeTransaction.recordSelectedVariantResult(
        candidate: candidates[2], success: true, record: record,
      );
      expect(results, ['23:false', '23:true']);
    });

    test('returns an immutable ordered candidate snapshot', () {
      final candidates = KingConfigRuntimeTransaction.buildStartCandidates(
        generatedVariant: 1,
        transformedConfig: '{}',
        baseConfig: '{}',
        prepare: (value) => value,
      );
      expect(
        () => candidates.add(const KingConfigRuntimeCandidate(
          config: '{}', generatedVariant: null, source: 'mutated',
        )),
        throwsUnsupportedError,
      );
    });
  });

  group('profile numeric fidelity', () {
    test('rejects fractional TCP socket values instead of truncating them', () {
      const fields = <String>[
        'tcpMaxSeg',
        'tcpKeepAliveInterval',
        'tcpKeepAliveIdle',
        'tcpUserTimeout',
        'tcpWindowClamp',
      ];
      for (final field in fields) {
        expect(
          () => KingConfigTransformationProfile.fromJson({field: 10.75}),
          throwsFormatException,
          reason: field,
        );
      }
    });

    test('rejects numeric values at the signed 64-bit upper boundary', () {
      expect(
        () => KingConfigTransformationProfile.fromJson({
          'tcpMaxSeg': 9223372036854775808.0,
        }),
        throwsFormatException,
      );
    });

    test('round-trips whole-number TCP socket values without changing them', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'tcpMaxSeg': 1460,
        'tcpKeepAliveInterval': 30,
        'tcpKeepAliveIdle': 60,
        'tcpUserTimeout': 1200,
        'tcpWindowClamp': 65535,
      });
      expect(profile.tcpMaxSeg, 1460);
      expect(profile.tcpKeepAliveInterval, 30);
      expect(profile.tcpKeepAliveIdle, 60);
      expect(profile.tcpUserTimeout, 1200);
      expect(profile.tcpWindowClamp, 65535);
    });

    test('rejects malformed collection entries instead of stringifying or dropping them', () {
      for (final field in const [
        'ipPool', 'ipRanges', 'domainPool', 'alpn', 'dnsServers',
      ]) {
        expect(
          () => KingConfigTransformationProfile.fromJson({field: ['valid', 42]}),
          throwsFormatException,
          reason: field,
        );
      }
      expect(
        () => KingConfigTransformationProfile.fromJson({
          'headers': {'Host': 42},
        }),
        throwsFormatException,
      );
      for (final field in const [
        'tlsParameters', 'realityParameters', 'transportSettings',
        'rootSections', 'outboundComponents',
      ]) {
        expect(
          () => KingConfigTransformationProfile.fromJson({field: ['not-an-object']}),
          throwsFormatException,
          reason: field,
        );
      }
      final valid = KingConfigTransformationProfile.fromJson({
        'ipPool': ['192.0.2.1'],
        'ipRanges': ['192.0.2.0/24'],
        'domainPool': ['example.org'],
        'alpn': ['h2', 'http/1.1'],
        'dnsServers': ['1.1.1.1'],
        'headers': {'Host': 'example.org'},
      });
      expect(valid.ipPool, ['192.0.2.1']);
      expect(valid.headers['Host'], 'example.org');
    });

    test('rejects malformed outbound additions instead of silently dropping them', () {
      for (final invalid in <Object?>[
        'not-a-list',
        ['not-an-object'],
        [42],
        [{1: 'non-string-key'}],
      ]) {
        expect(
          () => KingConfigTransformationProfile.fromJson({
            'outboundAdditions': invalid,
          }),
          throwsFormatException,
          reason: '$invalid',
        );
      }

      final input = <String, dynamic>{
        'outboundAdditions': [
          {
            'tag': 'extra-direct',
            'protocol': 'freedom',
            'settings': {'domainStrategy': 'UseIP'},
          },
        ],
      };
      final profile = KingConfigTransformationProfile.fromJson(input);
      expect(profile.outboundAdditions, hasLength(1));
      expect(profile.toJson()['outboundAdditions'], input['outboundAdditions']);

      // The decoded profile owns its nested JSON; caller mutation cannot
      // silently change a queued outbound addition after validation.
      (input['outboundAdditions'][0]['settings'] as Map)['domainStrategy'] = 'changed';
      expect(profile.outboundAdditions.single['settings']['domainStrategy'], 'UseIP');
    });

    test('rejects malformed booleans instead of silently dropping requests', () {
      const fields = <String>[
        'replaceDnsServers',
        'packetSegmentation',
        'tcpFastOpen',
        'tcpMptcp',
      ];
      for (final field in fields) {
        expect(
          () => KingConfigTransformationProfile.fromJson({field: 'true'}),
          throwsFormatException,
          reason: field,
        );
      }
      expect(
        KingConfigTransformationProfile.fromJson({
          'replaceDnsServers': false,
          'packetSegmentation': true,
          'tcpFastOpen': false,
          'tcpMptcp': true,
        }).toJson(),
        containsPair('packetSegmentation', true),
      );
    });
  });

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
    test('applies complete native gRPC transport settings without losing existing fields', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..['network'] = 'grpc'
        ..remove('wsSettings')
        ..['grpcSettings'] = {
          'serviceName': 'legacy-service',
          'authority': 'legacy.example.net',
          'multiMode': false,
          'idle_timeout': 30,
        };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          transportSettings: {
            'grpcSettings': {
              'serviceName': 'king-service',
              'authority': 'edge.example.net',
              'multiMode': true,
            },
          },
        ),
      );
      final resultStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(resultStream['grpcSettings'], {
        'serviceName': 'king-service',
        'authority': 'edge.example.net',
        'multiMode': true,
        'idle_timeout': 30,
      });
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Transport-specific Settings']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      final restored = KingConfigTransformationProfile.fromJson(
        const KingConfigTransformationProfile(
          transportSettings: {
            'grpcSettings': {'serviceName': 'king-service'},
          },
        ).toJson(),
      );
      expect(restored.transportSettings['grpcSettings']['serviceName'],
          'king-service');
    });

    test('rejects transport settings for a different network without mutation', () {
      final source = sampleTlsConfig();
      final before = jsonDecode(jsonEncode(source));
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          transportSettings: {
            'grpcSettings': {'serviceName': 'wrong-transport'},
          },
        ),
      );
      expect(result['outbounds'], before['outbounds']);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Transport-specific Settings']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('simple SNI mode applies only the explicit TLS server name', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      (stream['tlsSettings'] as Map).remove('echConfigList');
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          sniMode: 'simple',
          sni: 'tls.example.net',
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final appliedStream = outbound['streamSettings'] as Map;
      expect((appliedStream['tlsSettings'] as Map)['serverName'], 'tls.example.net');
      expect(((appliedStream['wsSettings'] as Map)['headers'] as Map)['Host'],
          'origin.example.com');
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(KingConfigTransformationProfile.fromJson(
        const KingConfigTransformationProfile(
          sniMode: 'simple', sni: 'tls.example.net',
        ).toJson(),
      ).sniMode, 'simple');
    });

    test('Cloudflare SNI mode binds the supplied hostname to Host and explicit CDN endpoint', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      (stream['tlsSettings'] as Map).remove('echConfigList');
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          sniMode: 'cloudflare',
          sni: 'edge.example.net',
          cdnEndpointAddress: '203.0.113.10',
          cdnEndpointPort: 443,
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final appliedStream = outbound['streamSettings'] as Map;
      final tls = appliedStream['tlsSettings'] as Map;
      final ws = appliedStream['wsSettings'] as Map;
      final endpoint = ((((outbound['settings'] as Map)['vnext'] as List)
          .first as Map));
      expect(tls['serverName'], 'edge.example.net');
      expect((ws['headers'] as Map)['Host'], 'edge.example.net');
      expect(endpoint['address'], '203.0.113.10');
      expect(endpoint['port'], 443);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('Cloudflare SNI mode rejects missing CDN endpoint instead of guessing one', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      (stream['tlsSettings'] as Map).remove('echConfigList');
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          sniMode: 'cloudflare',
          sni: 'edge.example.net',
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final appliedStream = outbound['streamSettings'] as Map;
      expect((appliedStream['tlsSettings'] as Map)['serverName'],
          'origin.example.com');
      expect(((appliedStream['wsSettings'] as Map)['headers'] as Map)['Host'],
          'origin.example.com');
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });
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

    test('composes complete root sections and outbound transport components atomically', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          rootSections: {
            'dns': {'queryStrategy': 'UseIPv4', 'servers': ['9.9.9.9']},
            'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': []},
            'policy': {'levels': {'0': {'handshake': 4}}},
          },
          outboundComponents: {
            'streamSettings': {
              'network': 'ws',
              'wsSettings': {
                'path': '/full-profile',
                'headers': {'Host': 'edge.example.net', 'X-Added': 'yes'},
              },
            },
            'mux': {'enabled': true, 'concurrency': 8},
          },
        ),
      );
      expect((result['dns'] as Map)['servers'], ['9.9.9.9']);
      expect((result['dns'] as Map)['queryStrategy'], 'UseIPv4');
      expect((result['routing'] as Map)['domainStrategy'], 'IPIfNonMatch');
      expect((result['policy'] as Map)['levels'], isA<Map>());
      final outbound = (result['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      expect((stream['wsSettings'] as Map)['path'], '/full-profile');
      expect(((stream['wsSettings'] as Map)['headers'] as Map)['X-Added'], 'yes');
      expect((outbound['mux'] as Map)['concurrency'], 8);
      expect(((stream['tlsSettings'] as Map)['fingerprint']), 'chrome');
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('transport switching preserves inactive settings while applying the selected transport', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          transportProfile: 'grpc',
          outboundComponents: {
            'streamSettings': {
              'network': 'grpc',
              'grpcSettings': {'serviceName': 'edge-service'},
            },
          },
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(stream['network'], 'grpc');
      expect((stream['wsSettings'] as Map)['path'], '/old');
      expect((stream['grpcSettings'] as Map)['serviceName'], 'edge-service');
      expect((stream['tlsSettings'] as Map)['serverName'], 'origin.example.com');
      expect((stream['sockopt'] as Map)['tcpFastOpen'], true);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Transport Compatibility']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('security switching preserves inactive TLS settings and validates REALITY settings', () {
      final source = sampleTlsConfig();
      final originalStream = ((source['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      final originalTls = jsonEncode(originalStream['tlsSettings']);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {
            'streamSettings': {
              'security': 'reality',
              'realitySettings': {
                'serverName': 'reality.example.com',
                'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                'shortId': 'a1b2',
              },
            },
          },
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(stream['security'], 'reality');
      expect(jsonEncode(stream['tlsSettings']), originalTls);
      expect((stream['realitySettings'] as Map)['serverName'],
          'reality.example.com');
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('full configuration composition rejects unsafe HTTP-like transport headers', () {
      final cases = <String, Map<String, dynamic>>{
        'httpupgrade': {
          'host': 'edge.example.com',
          'path': '/upgrade',
          'headers': {'Host': 'edge.example.com', 'X-Bad': 'ok\r\nInjected: yes'},
        },
        'xhttp': {
          'host': 'edge.example.com',
          'path': '/xhttp',
          'mode': 'auto',
          'headers': {'Host': 'edge.example.com', 'X-Bad': 'ok\nInjected: yes'},
        },
        'splithttp': {
          'host': 'edge.example.com',
          'path': 'not-an-absolute-path',
          'mode': 'stream-up',
          'headers': {'X-King-Client': 'edge.example.com'},
        },
      };
      for (final entry in cases.entries) {
        final source = sampleTlsConfig();
        final original = jsonEncode(source['outbounds']);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          KingConfigTransformationProfile(
            outboundComponents: {
              'streamSettings': {
                'network': entry.key,
                '${entry.key}Settings': entry.value,
              },
            },
          ),
        );
        expect(jsonEncode(result['outbounds']), original,
            reason: '${entry.key} invalid headers/path must be rejected atomically');
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: entry.key,
        );
      }
    });

    test('full configuration composition rejects unsafe transport headers atomically', () {
      final source = sampleTlsConfig();
      final original = jsonEncode(source);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {
            'streamSettings': {
              'network': 'ws',
              'wsSettings': {
                'path': '/safe-path',
                'headers': {'Host': 'edge.example', 'X-Injected': 'bad\r\nvalue'},
              },
            },
          },
        ),
      );
      expect(jsonEncode({
        'outbounds': result['outbounds'],
        'dns': result['dns'],
      }), jsonEncode({
        'outbounds': jsonDecode(original)['outbounds'],
        'dns': jsonDecode(original)['dns'],
      }));
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('full configuration composition validates DNS and routing section shapes atomically', () {
      final source = sampleTlsConfig();
      final invalidDns = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          rootSections: {'dns': {'servers': ['https://bad host/dns']}},
        ),
      );
      expect(invalidDns['dns'], {'servers': ['1.1.1.1']});
      expect(KingConfigProfileTransformationEngine.reportFrom(invalidDns)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);

      final invalidRouting = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          rootSections: {'routing': {'rules': ['not-an-object']}},
        ),
      );
      // Invalid root-section composition is atomic: because the source has
      // no routing section, reject the patch and preserve that absence.
      expect(invalidRouting['routing'], isNull);
      expect(invalidRouting['outbounds'], source['outbounds']);
      expect(KingConfigProfileTransformationEngine.reportFrom(invalidRouting)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('full outbound validation preserves TLS 1.2 minimum with ECH and rejects TLS 1.2 maximum', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['tlsSettings'] = {
        'serverName': 'origin.example.com',
        'echConfigList': 'AQID',
        'minVersion': '1.2',
        'maxVersion': '1.3',
      };
      final validEchFallback = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(validEchFallback)
          ['Full Configuration Composition']['status'],
          isNot(KingConfigProfileTransformationEngine.invalid));
      final preservedTls = ((((validEchFallback['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(preservedTls['minVersion'], '1.2');
      expect(preservedTls['maxVersion'], '1.3');

      final invalidMaximumSource = sampleTlsConfig();
      final invalidMaximumStream =
          ((invalidMaximumSource['outbounds'] as List).first as Map)['streamSettings'] as Map;
      invalidMaximumStream['tlsSettings'] = {
        'serverName': 'origin.example.com',
        'echConfigList': 'AQID',
        'minVersion': '1.2',
        'maxVersion': '1.2',
      };
      final invalidEchMaximum = KingConfigProfileTransformationEngine.apply(
        invalidMaximumSource,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(invalidEchMaximum)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);

      final realitySource = sampleTlsConfig();
      final realityStream =
          ((realitySource['outbounds'] as List).first as Map)['streamSettings'] as Map;
      realityStream['realitySettings'] = {
        'serverName': 'reality.example.com',
        'password': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        'shortId': 'xyz1',
      };
      final invalidReality = KingConfigProfileTransformationEngine.apply(
        realitySource,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(invalidReality)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(((realitySource['outbounds'] as List).first as Map)
          ['streamSettings']['realitySettings']['shortId'], 'xyz1');
    });

    test('full outbound validation preserves TLS and REALITY blocks without imposing global exclusivity', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..['tlsSettings'] = {
          'serverName': 'tls.example.com',
          'echConfigList': 'AQID',
          'minVersion': '1.3',
          'maxVersion': '1.3',
          'futureTlsExtension': {'keep': true},
        }
        ..['realitySettings'] = {
          'serverName': 'reality.example.com',
          'password': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'shortId': 'a1b2',
          'futureRealityExtension': {'keep': true},
        };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.applied);
      final appliedStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(appliedStream['tlsSettings']['futureTlsExtension'], {'keep': true});
      expect(appliedStream['realitySettings']['futureRealityExtension'], {'keep': true});
    });

    test('validates recognized transport block shapes while preserving inactive and future settings', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      stream.addAll(<String, Object>{
        'tcpSettings': {
          'header': {'type': 'http', 'request': {}},
          'futureTcpOption': {'keep': true},
        },
        'kcpSettings': {
          'mtu': 1350, 'tti': 20, 'uplinkCapacity': 5,
          'downlinkCapacity': 20, 'congestion': false, 'seed': 'owner-seed',
        },
        'httpSettings': {'host': ['edge.example.com'], 'path': '/tunnel'},
        'quicSettings': {
          'security': 'aes-128-gcm', 'key': 'owner-key',
          'header': {'type': 'srtp'},
        },
        'dsSettings': {'path': '/tmp/king.sock'},
        'httpupgradeSettings': {'host': 'edge.example.com', 'path': '/upgrade'},
        'xhttpSettings': {'host': 'edge.example.com', 'path': '/xhttp', 'mode': 'auto'},
        'splithttpSettings': {'host': 'edge.example.com', 'path': '/split', 'mode': 'stream-up'},
      });
      final valid = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(valid)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.applied);
      final validStream = (((valid['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(validStream['tcpSettings']['futureTcpOption'], {'keep': true});
      expect(validStream['splithttpSettings']['mode'], 'stream-up');

      final invalidSource = sampleTlsConfig();
      final invalidStream = ((invalidSource['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      invalidStream['httpSettings'] = {'host': 42, 'path': '/invalid'};
      final original = jsonEncode(invalidSource);
      final rejected = KingConfigProfileTransformationEngine.apply(
        invalidSource,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(rejected)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(jsonEncode(rejected['outbounds']), jsonEncode(jsonDecode(original)['outbounds']));
    });

    test('full configuration composition rolls back atomically on invalid sections or duplicate tags', () {
      final invalidSection = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          rootSections: {'dns': 'not-an-object'},
        ),
      );
      expect(invalidSection['dns'], {'servers': ['1.1.1.1']});
      expect(KingConfigProfileTransformationEngine.reportFrom(invalidSection)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);

      final duplicateTag = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          outboundAdditions: [
            {'tag': 'proxy', 'protocol': 'freedom', 'settings': {}},
          ],
        ),
      );
      expect((duplicateTag['outbounds'] as List).length, 1);
      expect(KingConfigProfileTransformationEngine.reportFrom(duplicateTag)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('full configuration validation rejects duplicate and malformed existing tags atomically', () {
      for (final mutate in <void Function(Map<String, dynamic>)>[
        (config) {
          (config['outbounds'] as List).add({
            'tag': 'proxy',
            'protocol': 'freedom',
            'settings': {},
          });
        },
        (config) {
          ((config['outbounds'] as List).first as Map)['tag'] = 'bad${String.fromCharCodes([10])}tag';
        },
        (config) {
          config['inbounds'] = [
            {'tag': 'local', 'protocol': 'socks', 'settings': {}},
            {'tag': 'local', 'protocol': 'http', 'settings': {}},
          ];
        },
      ]) {
        final source = sampleTlsConfig();
        mutate(source);
        final before = jsonEncode(source);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
        expect(jsonEncode(result['outbounds']),
            jsonEncode(jsonDecode(before)['outbounds']));
      }
    });

    test('full-tree composition rejects malformed pre-existing DNS and routing sections atomically', () {
      for (final mutate in <void Function(Map<String, dynamic>)>[
        (config) {
          config['dns'] = {'servers': ['https://bad host/dns-query']};
        },
        (config) {
          config['routing'] = {
            'rules': [
              {'type': 'logical', 'operator': 'xor', 'rules': []},
            ],
          };
        },
        (config) {
          config['policy'] = {'levels': 'not-an-object'};
        },
        (config) {
          config['dns'] = {'hosts': {'example.com': 42}};
        },
      ]) {
        final source = sampleTlsConfig();
        mutate(source);
        final before = jsonEncode(source);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
        expect(jsonEncode(_stripKingConfigDiagnostics(result)), before);
      }
    });

    test('full-tree composition validates object-form DNS nameservers atomically', () {
      final invalidServers = <Map<String, Object?>>[
        {'port': 53},
        {'address': ''},
        {'address': '1.1.1.1', 'port': 65536},
        {'address': '1.1.1.1', 'skipFallback': 'false'},
        {'address': '1.1.1.1', 'clientIp': 'not-an-ip'},
        {'address': '1.1.1.1', 'domains': ['domain:ok', 7]},
        {'address': '1.1.1.1', 'domains': 'domain:example.com'},
        {'address': '1.1.1.1', 'queryStrategy': 'UseIPv5'},
        {'address': '1.1.1.1', 'timeoutMs': -1},
      ];
      for (final server in invalidServers) {
        final source = sampleTlsConfig();
        source['dns'] = {'servers': [server]};
        final before = jsonEncode(source);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: jsonEncode(server),
        );
        expect(jsonEncode(_stripKingConfigDiagnostics(result)), before);
      }
    });

    test('full-tree composition preserves valid object-form DNS extensions', () {
      final source = sampleTlsConfig();
      final server = <String, Object?>{
        'address': 'https://1.1.1.1/dns-query',
        'port': 443,
        'domains': ['domain:example.com'],
        'expectedIPs': ['geoip:private'],
        'skipFallback': true,
        'queryStrategy': 'UseIPv4',
        'kingExtension': {'preserve': true},
      };
      source['dns'] = {'servers': [server]};
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(
        (((result['dns'] as Map)['servers'] as List).first as Map)
            ['kingExtension'],
        {'preserve': true},
      );
    });

    test('full-tree composition validates Xray DNS server objects and root options atomically', () {
      final invalidDnsSections = <Map<String, Object?>>[
        {'servers': [{'port': '5353'}]},
        {'servers': [{'address': '1.1.1.1', 'port': 65536}]},
        {'servers': [{'address': '1.1.1.1', 'clientIP': 'not-an-ip'}]},
        {'servers': [{'address': '1.1.1.1', 'skipFallback': 'false'}]},
        {'servers': [{'address': '1.1.1.1', 'domains': ['valid', 7]}]},
        {'servers': [{'address': '1.1.1.1', 'serveExpiredTTL': 4294967296}]},
        {'queryStrategy': 'UseIPv5'},
        {'clientIp': 'not-an-ip'},
        {'hosts': 'not-an-object'},
        {'serveExpiredTTL': -1},
      ];
      for (final badDns in invalidDnsSections) {
        final source = sampleTlsConfig()..['dns'] = badDns;
        final before = jsonEncode(source);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: '$badDns',
        );
        expect(jsonEncode(_stripKingConfigDiagnostics(result)), before, reason: '$badDns');
      }
    });

    test('full-tree composition preserves valid object DNS options and extensions', () {
      final source = sampleTlsConfig();
      source['dns'] = {
        'servers': [
          {
            'address': 'https://1.1.1.1/dns-query',
            'port': 443,
            'domains': ['domain:example.com'],
            'expectedIPs': ['geoip:private'],
            'skipFallback': true,
            'serveStale': false,
            'serveExpiredTTL': 120,
            'queryStrategy': 'UseIPv4',
            'futureServerOption': {'keep': true},
          },
          {'address': 'tls://dns.example.com'},
          {'address': 'tcp://8.8.8.8'},
        ],
        'queryStrategy': 'UseSystem',
        'enableParallelQuery': true,
        'serveStale': true,
        'serveExpiredTTL': 300,
        'futureDnsOption': {'keep': true},
      };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(jsonEncode(result['dns']), jsonEncode(source['dns']));
    });

    test('full configuration validation checks routing rule shapes atomically', () {
      for (final badRule in <Map<String, Object?>>[
        {'type': 'field', 'domain': [1, 'example.com']},
        {'type': 'field', 'domain': ['']},
        {'type': 'field', 'domain': []},
        {'type': 'field', 'inboundTag': []},
        {'type': 'field', 'domain': ['domain:example.com\\nInjected']},
        {'type': 'field', 'inboundTag': ['socks-in\\r\\nInjected']},
        {'type': 'field', 'domain': ['domain:example.com\nInjected']},
        {'type': 'field', 'inboundTag': ['socks-in\r\nInjected']},
        {'type': 'field', 'outboundTag': 12},
        {'type': 'field', 'outboundTag': 'proxy\\nInjected'},
        {'type': 'logical', 'rules': 'not-a-list'},
        {'type': 'logical', 'rules': []},
        // Uppercase logical types must still require a valid operator and rules.
        {'type': 'LOGICAL'},
        {'type': 'LOGICAL', 'operator': 'xor', 'rules': []},
        {
          'type': 'logical',
          'rules': [
            {'type': 'field', 'domain': ['domain:example.com']},
          ],
        },
        {
          'type': 'field',
          'operator': 'and',
          'domain': ['domain:example.com'],
        },
        {
          'type': 'logical',
          'operator': 'xor',
          'rules': [
            {'type': 'field', 'domain': [false]},
          ],
        },
      ]) {
        final source = sampleTlsConfig();
        source['routing'] = {
          'domainStrategy': 'IPIfNonMatch',
          'rules': [badRule],
        };
        final before = jsonEncode(source);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: '$badRule',
        );
        expect(jsonEncode(result['routing']),
            jsonEncode(jsonDecode(before)['routing']));
      }

      final valid = sampleTlsConfig();
      valid['routing'] = {
        'domainStrategy': 'IPIfNonMatch',
        'rules': [
          {
            'type': 'field',
            'inboundTag': ['socks-in'],
            'domain': ['domain:example.com'],
            'network': 'tcp,udp',
            'outboundTag': 'proxy',
            'futureRuleOption': {'preserve': true},
          },
          // Xray's optional rule type defaults to a field rule.
          {
            'domain': ['domain:legacy.example'],
            'outboundTag': 'proxy',
          },
        ],
        'futureRoutingOption': {'preserve': true},
      };
      final accepted = KingConfigProfileTransformationEngine.apply(
        valid,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(accepted)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect((accepted['routing'] as Map)['futureRoutingOption'],
          {'preserve': true});
    });

    test('full configuration validation rejects unsafe balancer selectors atomically', () {
      final source = sampleTlsConfig();
      source['routing'] = {
        'rules': <Object?>[],
        'balancers': [
          {'tag': 'pool', 'selector': ['proxy\\nInjected']},
        ],
      };
      final before = jsonEncode(source);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
      expect(jsonEncode(result['routing']),
          jsonEncode(jsonDecode(before)['routing']));
    });

    test('full routing validates balancer requirements and strategy shapes atomically', () {
      final invalidRoutingSections = <Map<String, Object?>>[
        {'balancers': [{'selector': ['proxy']}]},
        {'balancers': [{'tag': 'pool'}]},
        {'balancers': [{'tag': 'pool', 'selector': []}]},
        {'balancers': [{'tag': 'pool', 'selector': ['proxy'], 'strategy': 'random'}]},
        {'balancers': [{'tag': 'pool', 'selector': ['proxy'], 'strategy': {'type': 7}}]},
        {'balancers': [{'tag': 'pool', 'selector': ['proxy'], 'strategy': {'type': 'leastLatency'}}]},
        {'balancers': [{'tag': 'pool', 'selector': ['proxy'], 'fallbackTag': 'bad\\nroute'}]},
      ];
      for (final routing in invalidRoutingSections) {
        final source = sampleTlsConfig()..['routing'] = routing;
        final before = jsonEncode(source['routing']);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: '$routing',
        );
        expect(jsonEncode(result['routing']), before);
      }

      final valid = sampleTlsConfig()..['routing'] = {
        'domainStrategy': 'IPIfNonMatch',
        'domainMatcher': 'hybrid',
        'balancers': [
          {
            'tag': 'pool',
            'selector': ['proxy-'],
            'strategy': {
              'type': 'LEASTPING',
              'settings': {'expected': 2},
              'futureOption': true,
            },
            'futureBalancerOption': {'preserve': true},
          },
        ],
      };
      final accepted = KingConfigProfileTransformationEngine.apply(
        valid,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(accepted)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(
        ((accepted['routing'] as Map)['balancers'] as List).first,
        (valid['routing'] as Map)['balancers'][0],
      );

      // Current Xray treats unknown domainStrategy strings as AsIs and
      // ignores domainMatcher; the transformer must preserve these values.
      final forwardCompatible = sampleTlsConfig()..['routing'] = {
        'domainStrategy': 'future-strategy',
        'domainMatcher': {'vendorExtension': true},
        'rules': [
          {'domain': ['domain:example.com'], 'outboundTag': 'proxy'},
        ],
        'balancers': [
          {
            'tag': 'pool-default',
            'selector': ['proxy'],
            'strategy': {'type': ''},
            'fallbackTag': 'direct',
          },
        ],
      };
      final forwardResult = KingConfigProfileTransformationEngine.apply(
        forwardCompatible,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(forwardResult)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(forwardResult['routing'], forwardCompatible['routing']);
    });

    test('unknown string routing rule types remain forward-compatible', () {
      final source = sampleTlsConfig();
      source['routing'] = {
        'rules': [
          {
            'type': 'future-xray-rule',
            'domain': ['domain:example.com'],
            'outboundTag': 'proxy',
            'futureRuleOption': {'preserve': true},
          },
        ],
      };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(result['routing'], source['routing']);
    });

    test('logical routing type normalization validates case-insensitively', () {
      final source = sampleTlsConfig();
      source['routing'] = {
        'domainStrategy': 'IPIfNonMatch',
        'rules': [
          {
            'type': 'LOGICAL',
            'operator': 'AND',
            'rules': [
              {'type': 'FIELD', 'domain': ['domain:example.com']},
            ],
            'outboundTag': 'proxy',
          },
        ],
      };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(result['routing'], source['routing']);
    });

    test('full configuration validation checks inbound stream settings atomically', () {
      for (final streamSettings in <Object?>[
        'not-an-object',
        {'network': 'unknown-transport'},
        {'network': 'ws', 'wsSettings': {'path': 'relative-path'}},
      ]) {
        final source = sampleTlsConfig();
        source['inbounds'] = [
          {
            'tag': 'local-in',
            'protocol': 'socks',
            'settings': {'udp': true},
            'streamSettings': streamSettings,
          },
        ];
        final before = jsonEncode(source);
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
        expect(jsonEncode(result['inbounds']),
            jsonEncode(jsonDecode(before)['inbounds']));
      }
    });

    test('public applyFullProfile composes root, outbound and named traffic profile in one pass', () {
      final result = KingConfigProfileTransformationEngine.applyFullProfile(
        sampleTlsConfig(),
        {
          'rootSections': {
            'routing': {'domainStrategy': 'IPIfNonMatch'},
          },
          'outboundComponents': {
            'mux': {'enabled': true, 'concurrency': 12},
          },
          'trafficProfile': 'global-speed',
        },
      );
      expect((result['routing'] as Map)['domainStrategy'], 'IPIfNonMatch');
      expect(((result['outbounds'] as List).first as Map)['mux'], {
        'enabled': true, 'concurrency': 12,
      });
      expect(result['kingTrafficTransformationProfile'], 'global-speed');
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('full configuration profile fields survive JSON serialization', () {
      const profile = KingConfigTransformationProfile(
        tcpMaxSeg: 1360,
        tcpFastOpen: true,
        tcpKeepAliveInterval: 30,
        tcpCongestion: 'cubic',
        rootSections: {'routing': {'domainStrategy': 'AsIs'}},
        outboundComponents: {'mux': {'enabled': true, 'concurrency': 16}},
        outboundAdditions: [
          {'tag': 'direct-extra', 'protocol': 'freedom', 'settings': {}},
        ],
      );
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.toJson(), profile.toJson());
      expect(restored.tcpMaxSeg, 1360);
      expect(restored.tcpFastOpen, isTrue);
    });

    test('applies Xray TCP socket controls without replacing existing sockopt fields', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['sockopt'] = {'dialerProxy': 'existing-fragment', 'mark': 7};
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          tcpMaxSeg: 1280,
          tcpFastOpen: true,
          tcpKeepAliveInterval: 20,
          tcpKeepAliveIdle: 45,
          tcpUserTimeout: 12000,
          tcpWindowClamp: 65535,
          tcpMptcp: false,
          tcpCongestion: 'bbr',
        ),
      );
      final appliedOutbound = (result['outbounds'] as List).first as Map;
      final appliedStream = appliedOutbound['streamSettings'] as Map;
      expect(appliedStream['sockopt'], {
        'dialerProxy': 'existing-fragment',
        'mark': 7,
        'tcpMaxSeg': 1280,
        'tcpFastOpen': true,
        'tcpKeepAliveInterval': 20,
        'tcpKeepAliveIdle': 45,
        'tcpUserTimeout': 12000,
        'tcpWindowClamp': 65535,
        'tcpMptcp': false,
        'tcpcongestion': 'bbr',
      });
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['TCP Socket Options']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('rejects invalid TCP socket ranges and leaves the source socket options intact', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(tcpMaxSeg: 70000),
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(stream['sockopt'], {'tcpFastOpen': true});
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['TCP Socket Options']['status'],
          KingConfigProfileTransformationEngine.invalid);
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
        dnsQueryStrategy: 'UseIPv6',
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
      final result = KingConfigProfileTransformationEngine.apply(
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
      final result = KingConfigProfileTransformationEngine.apply(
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
      final dns = Map<String, dynamic>.from(source['dns'] as Map);
      dns['servers'] = <dynamic>[
        {'address': '1.1.1.1', 'port': 53},
        '8.8.8.8',
      ];
      source['dns'] = dns;
      final result = KingConfigProfileTransformationEngine.apply(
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

    test('applies DNS query strategy independently of DNS servers and proxy availability', () {
      final source = sampleTlsConfig();
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(dnsQueryStrategy: ' UseIPv6 '),
      );
      expect((result['dns'] as Map)['queryStrategy'], 'UseIPv6');
      expect((result['dns'] as Map)['servers'], ['1.1.1.1']);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)['DNS Query Strategy']['status'],
        KingConfigProfileTransformationEngine.applied,
      );

      final dnsOnly = sampleTlsConfig()
        ..['outbounds'] = <Map<String, dynamic>>[
          {'tag': 'direct', 'protocol': 'freedom', 'settings': <String, dynamic>{}},
        ];
      final noProxy = KingConfigProfileTransformationEngine.apply(
        dnsOnly,
        const KingConfigTransformationProfile(dnsQueryStrategy: 'UseIPv4'),
      );
      expect((noProxy['dns'] as Map)['queryStrategy'], 'UseIPv4');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(noProxy)['DNS Query Strategy']['status'],
        KingConfigProfileTransformationEngine.applied,
      );

      final invalid = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(dnsQueryStrategy: 'UseIPv5'),
      );
      expect((invalid['dns'] as Map)['queryStrategy'], isNull);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(invalid)['DNS Query Strategy']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('applies HTTP host/path and preserves SplitHTTP settings independently', () {
      final httpConfig = sampleTlsConfig();
      final httpStream = (((httpConfig['outbounds'] as List).first as Map)['streamSettings'] as Map);
      httpStream['network'] = 'http';
      httpStream['httpSettings'] = {'host': ['origin.example.com'], 'path': '/old'};
      final httpResult = KingConfigProfileTransformationEngine.apply(
        httpConfig,
        const KingConfigTransformationProfile(
          host: 'cdn.example.com',
          wsPath: '/new',
        ),
      );
      final httpSettings = ((((httpResult['outbounds'] as List).first as Map)['streamSettings'] as Map)['httpSettings']) as Map;
      expect(httpSettings['host'], ['origin.example.com', 'cdn.example.com']);
      expect(httpSettings['path'], '/new');

      final splitConfig = sampleTlsConfig();
      final splitStream = (((splitConfig['outbounds'] as List).first as Map)['streamSettings'] as Map);
      splitStream['network'] = 'splithttp';
      splitStream['splithttpSettings'] = {
        'path': '/old',
        'headers': {'Host': 'origin.example.com'},
      };
      splitStream['xhttpSettings'] = {'path': '/must-stay'};
      final splitResult = KingConfigProfileTransformationEngine.apply(
        splitConfig,
        const KingConfigTransformationProfile(
          host: 'split.example.com',
          wsPath: '/split',
        ),
      );
      final splitOut = ((((splitResult['outbounds'] as List).first as Map)['streamSettings']) as Map);
      expect((splitOut['splithttpSettings'] as Map)['path'], '/split');
      expect(((splitOut['splithttpSettings'] as Map)['headers'] as Map)['Host'],
          'split.example.com');
      expect((splitOut['xhttpSettings'] as Map)['path'], '/must-stay');
    });

    test('replaces DNS servers only when explicitly requested', () {
      final source = sampleTlsConfig();
      final dns = Map<String, dynamic>.from(source['dns'] as Map);
      dns['queryStrategy'] = 'UseIPv4';
      source['dns'] = dns;
      final merged = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9'],
        ),
      );
      expect(((merged['dns'] as Map)['servers'] as List), ['1.1.1.1', '9.9.9.9']);

      final replaced = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9', '9.9.9.9'],
          replaceDnsServers: true,
        ),
      );
      final replacedDns = replaced['dns'] as Map;
      expect(replacedDns['servers'], ['9.9.9.9']);
      expect(replacedDns['queryStrategy'], 'UseIPv4');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(replaced)['DNS Configuration/Substitution']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('rejects unsafe DNS URLs and header injection without applying them', () {
      final dnsResult = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: ['http://dns.example/dns-query'],
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(dnsResult)['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(((dnsResult['dns'] as Map)['servers'] as List), ['1.1.1.1']);

      final headerResult = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          headers: {'X-Test': 'safe\r\nX-Injected: yes'},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(headerResult)['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.invalid);
      final ws = ((((headerResult['outbounds'] as List).first as Map)['streamSettings'] as Map)['wsSettings'] as Map);
      expect((ws['headers'] as Map).containsKey('X-Test'), isFalse);
    });

    test('preserves explicit TLS and REALITY credentials in encrypted profiles', () {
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
      // Profile serialization preserves the owner's explicit TLS version.
      expect(tls['minVersion'], '1.2');
      expect(tls['privateKey'], 'must-not-be-persisted');
      expect(tls['password'], 'must-not-be-persisted');
      expect((json['realityParameters'] as Map)['privateKey'],
          'must-not-be-persisted');
      // Explicit owner credentials and auth headers survive the encrypted
      // profile round-trip; schema validation still rejects unsupported use.
      expect((json['headers'] as Map)['Authorization'],
          'Bearer must-not-be-persisted');
      final restored = KingConfigTransformationProfile.fromJson({
        'tlsParameters': {
          'maxVersion': '1.3',
          'privateKey': 'must-not-be-persisted',
        }
      });
      expect(restored.tlsParameters['privateKey'], 'must-not-be-persisted');
    });

    test('reports REALITY-only parameters unsupported on TLS', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          realityParameters: {'publicKey': 'test-key', 'shortId': 'a1b2'},
        ),
      );
      expect(KingConfigProfileTransformationEngine.reportFrom(result)['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('preserves TLS 1.2 minimum in TLS overrides when ECH retains TLS 1.3 maximum', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          tlsParameters: {'minVersion': '1.2', 'maxVersion': '1.3'},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      final tls = ((((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['minVersion'], '1.2');
      expect(tls['maxVersion'], '1.3');

      final invalidMaximum = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          tlsParameters: {'maxVersion': '1.2'},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(invalidMaximum)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('reports REALITY serverName and fingerprint through the SNI/TLS families', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {
          'serverName': 'origin.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'shortId': 'abcd',
          'fingerprint': 'chrome',
        };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          realityParameters: {
            'serverName': 'edge.example.com',
            'fingerprint': 'firefox',
          },
        ),
      );
      final reality = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['realitySettings'] as Map;
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(reality['serverName'], 'edge.example.com');
      expect(reality['fingerprint'], 'firefox');
      expect(report['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['SNI/Host Transformation']['status'],
          KingConfigProfileTransformationEngine.supported);
    });

    test('rejects conflicting separate and nested REALITY SNI/fingerprint overrides', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {
          'serverName': 'origin.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'shortId': 'abcd',
          'fingerprint': 'chrome',
        };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          sni: 'edge.example.com',
          fingerprint: 'chrome',
          realityParameters: {
            'serverName': 'other.example.com',
            'fingerprint': 'firefox',
          },
        ),
      );
      final reality = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['realitySettings'] as Map;
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(reality['serverName'], 'edge.example.com');
      expect(reality['fingerprint'], 'chrome');
      expect(report['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('rejects malformed REALITY identity material without applying it', () {
      final config = sampleTlsConfig();
      final outbound = (config['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {
          'serverName': 'origin.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'shortId': 'a1b2',
          'fingerprint': 'chrome',
        };
      final result = KingConfigProfileTransformationEngine.apply(
        config,
        const KingConfigTransformationProfile(
          realityParameters: {'shortId': 'not-hex'},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['REALITY Parameters']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
      expect(((result['outbounds'] as List).first as Map)
          ['streamSettings']['realitySettings']['shortId'], 'a1b2');
    });

    test('rejects invalid Fragment packet selectors before adding a helper', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fragmentLength: '100-200',
          fragmentInterval: '10-20',
          fragmentPackets: 'tlshello-invalid',
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Fragmentation Configuration']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
      expect(
        (result['outbounds'] as List).where((item) =>
            item is Map && item['tag'].toString().startsWith('king-fragment-out')),
        isEmpty,
      );
    });

    test('recognizes matching NPV fragment helpers without rewriting dialerProxy', () {
      final matching = sampleTlsConfig();
      final outbound = (matching['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['sockopt'] = {'dialerProxy': 'frag-out', 'tcpFastOpen': true};
      (matching['outbounds'] as List).add({
        'tag': 'frag-out',
        'protocol': 'freedom',
        'settings': {
          'fragment': {'packets': 'tlshello', 'length': '100-200', 'interval': '10-20'},
        },
      });
      final applied = KingConfigProfileTransformationEngine.apply(
        matching,
        const KingConfigTransformationProfile(
          fragmentLength: '100-200',
          fragmentInterval: '10-20',
          fragmentPackets: 'tlshello',
        ),
      );
      final appliedOutbound = (applied['outbounds'] as List).first as Map;
      final appliedSockopt = (appliedOutbound['streamSettings'] as Map)['sockopt'] as Map;
      expect(appliedSockopt['dialerProxy'], 'frag-out');
      expect(appliedSockopt['tcpFastOpen'], true);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(applied)
            ['Fragmentation Configuration']['status'],
        KingConfigProfileTransformationEngine.applied,
      );

      final mismatch = sampleTlsConfig();
      final mismatchOutbound = (mismatch['outbounds'] as List).first as Map;
      final mismatchStream = mismatchOutbound['streamSettings'] as Map;
      mismatchStream['sockopt'] = {'dialerProxy': 'user-fragment'};
      (mismatch['outbounds'] as List).add({
        'tag': 'user-fragment',
        'protocol': 'freedom',
        'settings': {
          'fragment': {'packets': 'tlshello', 'length': '50-80', 'interval': '5-10'},
        },
      });
      final preserved = KingConfigProfileTransformationEngine.apply(
        mismatch,
        const KingConfigTransformationProfile(
          fragmentLength: '100-200',
          fragmentInterval: '10-20',
          fragmentPackets: 'tlshello',
        ),
      );
      final preservedOutbound = (preserved['outbounds'] as List).first as Map;
      expect(
        ((preservedOutbound['streamSettings'] as Map)['sockopt'] as Map)['dialerProxy'],
        'user-fragment',
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(preserved)
            ['Fragmentation Configuration']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });

    test('transport and protocol compatibility validate Xray identifiers before comparison', () {
      final matching = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          transportProfile: ' WS ',
          protocolProfile: 'VLESS',
        ),
      );
      final matchingReport = KingConfigProfileTransformationEngine.reportFrom(matching);
      expect(matchingReport['Transport Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(matchingReport['Protocol Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);

      final mismatch = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(transportProfile: 'grpc'),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(mismatch)
            ['Transport Compatibility']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );

      final invalid = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          transportProfile: 'made-up-transport',
          protocolProfile: 'made-up-protocol',
        ),
      );
      final invalidReport = KingConfigProfileTransformationEngine.reportFrom(invalid);
      expect(invalidReport['Transport Compatibility']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(invalidReport['Protocol Compatibility']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('rejects h2-only ALPN for WebSocket transport', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(alpn: ['h2']),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['ALPN Serialization']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });

    test('accepts Xray single-value ranges and zero fragment intervals', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fragmentLength: '120',
          fragmentInterval: '0',
          fragmentPackets: '1-3',
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Fragmentation Configuration']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('reports invalid REALITY compatibility when required identity is missing', () {
      final config = sampleTlsConfig();
      final outbound = (config['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {'serverName': 'origin.example.com'};
      final result = KingConfigProfileTransformationEngine.apply(
        config,
        const KingConfigTransformationProfile(sni: 'edge.example.com'),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['REALITY Compatibility']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('does not apply Host or HTTP headers to plain TCP transport', () {
      final config = sampleTlsConfig();
      final stream = ((config['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      stream
        ..['network'] = 'tcp'
        ..remove('wsSettings')
        ..['tcpSettings'] = {'header': {'type': 'none'}};
      final result = KingConfigProfileTransformationEngine.apply(
        config,
        const KingConfigTransformationProfile(
          host: 'cdn.example.com',
          headers: {'X-Test': 'value'},
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Host Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      final outputStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(outputStream['tcpSettings']['header']['type'], 'none');
    });

    test('applies explicit Host to gRPC authority and preserves service settings', () {
      final config = sampleTlsConfig();
      final stream = ((config['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream
        ..['network'] = 'grpc'
        ..remove('wsSettings')
        ..['grpcSettings'] = {
          'serviceName': 'existing-service',
          'authority': 'old.example.net',
          'multiMode': true,
          'extension': {'keep': true},
        };

      final result = KingConfigProfileTransformationEngine.apply(
        config,
        const KingConfigTransformationProfile(host: 'edge.example.com'),
      );
      final outputStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(outputStream['grpcSettings'], {
        'serviceName': 'existing-service',
        'authority': 'edge.example.com',
        'multiMode': true,
        'extension': {'keep': true},
      });
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Host Forgery/Configuration']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('applies TCP Host headers only when HTTP camouflage is configured', () {
      final config = sampleTlsConfig();
      final stream = ((config['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      stream
        ..['network'] = 'tcp'
        ..remove('wsSettings')
        ..['tcpSettings'] = {
          'header': {
            'type': 'http',
            'request': {'headers': {'Host': 'origin.example.com'}},
          },
        };
      final result = KingConfigProfileTransformationEngine.apply(
        config,
        const KingConfigTransformationProfile(
          host: 'cdn.example.com',
          headers: {'X-Test': 'value'},
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Host Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.applied);
      final requestHeaders = (((((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tcpSettings'] as Map)['header'] as Map)
          ['request']['headers'] as Map;
      expect(requestHeaders['Host'], 'cdn.example.com');
      expect(requestHeaders['X-Test'], 'value');
    });

    test('accepts ALPN identifiers up to the protocol 255-byte bound', () {
      final token = List<String>.filled(64, 'a').join();
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        KingConfigTransformationProfile(alpn: [token]),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['ALPN Serialization']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('materializes bounded resumable IPv4 and IPv6 CIDR pages', () {
      final first = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          ipRanges: ['192.0.2.0/29', '2001:db8::/126'],
          ipRangeOffset: 0,
          ipRangeLimit: 2,
        ),
      );
      final firstEndpoints = ((((first['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(firstEndpoints.take(2).map((e) => e['address']).toList(),
          ['192.0.2.1', '192.0.2.2']);
      final firstRangeReport =
          KingConfigProfileTransformationEngine.reportFrom(first)['IP Range'];
      expect(firstRangeReport['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(firstRangeReport['startCursor'], '0');
      expect(firstRangeReport['nextCursor'], '2');
      expect(firstRangeReport['totalAddresses'], '10');
      expect(firstRangeReport['pageSize'], '2');
      expect(firstRangeReport['uniqueAddressesInPage'], '2');
      expect(firstRangeReport['exhausted'], 'false');

      final next = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          ipRanges: ['192.0.2.0/29', '2001:db8::/126'],
          ipRangeOffset: 2,
          ipRangeLimit: 3,
        ),
      );
      final nextEndpoints = ((((next['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(nextEndpoints.take(3).map((e) => e['address']).toList(),
          ['192.0.2.3', '192.0.2.4', '192.0.2.5']);
      final nextRangeReport =
          KingConfigProfileTransformationEngine.reportFrom(next)['IP Range'];
      expect(nextRangeReport['startCursor'], '2');
      expect(nextRangeReport['nextCursor'], '5');
      expect(nextRangeReport['pageSize'], '3');
      expect(nextRangeReport['exhausted'], 'false');
    });

    test('reports unique IPs separately when CIDR ranges overlap', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          ipRanges: ['192.0.2.0/30', '192.0.2.1/32'],
          ipRangeOffset: 0,
          ipRangeLimit: 8,
        ),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.take(2).map((e) => e['address']).toList(),
          ['192.0.2.1', '192.0.2.2']);
      final report = KingConfigProfileTransformationEngine.reportFrom(result)['IP Range'];
      expect(report['pageSize'], '3');
      expect(report['uniqueAddressesInPage'], '2');
      expect(report['nextCursor'], '3');
      expect(report['totalAddresses'], '3');
      expect(report['exhausted'], 'true');
    });

    test('allows caller-selected CIDR pages larger than the former 4096 ceiling', () {
      const requestedPageSize = 4097;
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          ipRanges: ['10.0.0.0/8'],
          ipRangeOffset: 0,
          ipRangeLimit: requestedPageSize,
        ),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.length, greaterThanOrEqualTo(requestedPageSize));
      expect(endpoints.first['address'], '10.0.0.1');
      expect(endpoints[requestedPageSize - 1]['address'], '10.0.16.1');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['IP Range']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('preserves IP range traversal cursor and page size in profile JSON', () {
      const profile = KingConfigTransformationProfile(
        ipRanges: ['2001:db8::/64'],
        ipRangeOffset: 12345,
        ipRangeLimit: 512,
      );
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.ipRanges, profile.ipRanges);
      expect(restored.ipRangeOffset, 12345);
      expect(restored.ipRangeLimit, 512);
    });

    test('round-trips explicit authentication and provider HTTP headers', () {
      const headers = <String, String>{
        'Authorization': 'Bearer owner-config-token',
        'Cookie': 'session=owner-session',
        'X-API-Key': 'provider-key',
        'X-Custom-Route': 'edge-a',
      };
      const profile = KingConfigTransformationProfile(headers: headers);
      final serialized = profile.toJson();
      expect(serialized['headers'], headers);
      final restored = KingConfigTransformationProfile.fromJson(serialized);
      expect(restored.headers, headers);

      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        restored,
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final appliedHeaders = (stream['wsSettings'] as Map)['headers'] as Map;
      for (final entry in headers.entries) {
        expect(appliedHeaders[entry.key], entry.value);
      }
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['WebSocket Host/Path and HTTP Headers']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('publishes aggregate family states from detailed adapter outcomes', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          alpn: ['h2', 'http/1.1'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint Profiles']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['ALPN Selection']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Header Transformation']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['Traffic Transformation Profiles']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['TLS Handshake Configuration']['status'],
          KingConfigProfileTransformationEngine.supported);
    });

    test('publishes canonical aliases for the complete forgery family', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          alpn: ['h2', 'http/1.1'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint Validation']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['ALPN Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Configuration']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['IP Forgery / IP Configuration']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['ECH Configuration']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['ECH Preservation']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Header Configuration']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['Fragment Configuration']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['Traffic Transformation Profiles']['status'],
          KingConfigProfileTransformationEngine.notApplied);
    });

    test('reports aggregate states when no compatible proxy outbound exists', () {
      final source = sampleTlsConfig();
      source['outbounds'] = [];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          alpn: ['h2'],
          trafficProfile: 'balanced',
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint Profiles']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['ALPN Selection']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['TLS Handshake Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Traffic Transformation Profiles']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('applies root DNS-only profiles without a proxy outbound', () {
      final source = sampleTlsConfig();
      source['outbounds'] = [];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect((result['dns'] as Map)['servers'], ['1.1.1.1', '9.9.9.9']);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['TLS Handshake Configuration']['status'],
          KingConfigProfileTransformationEngine.notApplied);
    });

    test('keeps independent DNS application when proxy-specific transforms are unsupported', () {
      final source = sampleTlsConfig();
      source['outbounds'] = [];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9'],
          fingerprint: 'firefox',
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect((result['dns'] as Map)['servers'], ['1.1.1.1', '9.9.9.9']);
    });

    test('rejects a mixed valid and invalid CIDR collection atomically', () {
      final source = sampleTlsConfig();
      final before = jsonEncode(source['outbounds']);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          ipRanges: ['192.0.2.0/29', 'not-a-cidr'],
          ipRangeOffset: 0,
          ipRangeLimit: 2,
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['IP Range']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['IP/Domain Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(jsonEncode(result['outbounds']), before);
    });

    test('DPI aggregate reports unsupported when any requested handshake transform is unsupported', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          alpn: ['h2'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['ALPN Serialization']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['TLS Handshake Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('DNS-only changes do not claim DPI incompatibility', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: ['9.9.9.9'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.notApplied);
    });

    test('SNI participates in TLS handshake aggregate status', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          sni: 'edge.example.net',
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['TLS Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['TLS Handshake Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('accepts valid HTTP Host authorities with ports and normalized host identity', () {
      final cases = <String, String>{
        'cdn.example.com': 'cdn.example.com:8443',
        '192.0.2.10': '192.0.2.10:443',
        '2001:db8::1': '[2001:db8::1]:9443',
      };
      for (final entry in cases.entries) {
        final result = KingConfigProfileTransformationEngine.apply(
          sampleTlsConfig(),
          KingConfigTransformationProfile(
            host: entry.key,
            headers: {'Host': entry.value},
          ),
        );
        final report = KingConfigProfileTransformationEngine.reportFrom(result);
        expect(
          report['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.applied,
          reason: entry.value,
        );
        final ws = ((((result['outbounds'] as List).first as Map)
            ['streamSettings'] as Map)['wsSettings'] as Map);
        expect((ws['headers'] as Map)['Host'], entry.value);
      }
    });

    test('rejects malformed HTTP Host authorities and ports atomically', () {
      for (final value in const [
        'cdn.example.com:0',
        'cdn.example.com:65536',
        'cdn.example.com:+443',
        'cdn.example.com:-443',
        'cdn.example.com:',
        'user@cdn.example.com',
        'cdn.example.com/path',
        '2001:db8::1:443',
        '[2001:db8::1',
        '[192.0.2.1]:443',
      ]) {
        final source = sampleTlsConfig();
        final before = jsonDecode(jsonEncode(source['outbounds']));
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          KingConfigTransformationProfile(headers: {'Host': value}),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: value,
        );
        expect(result['outbounds'], before, reason: value);
      }
    });

    test('rejects contradictory Host field and Host header values', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          host: 'cdn.example.com',
          headers: {'Host': 'other.example.net', 'X-New': 'value'},
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Host Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.invalid);
      final ws = ((((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['wsSettings'] as Map);
      expect(ws['host'], 'cdn.example.com');
      expect((ws['headers'] as Map)['Host'], 'cdn.example.com');
      expect((ws['headers'] as Map).containsKey('X-New'), isFalse);
    });

    test('applies SNI and its matching replacement ECH resolver atomically', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          sni: 'new-sni.example.com',
          echConfigList:
              'new-sni.example.com+https://resolver.example/dns-query',
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final tls = stream['tlsSettings'] as Map;
      expect(tls['serverName'], 'new-sni.example.com');
      expect(
        tls['echConfigList'],
        'new-sni.example.com+https://resolver.example/dns-query',
      );
      expect(tls['minVersion'], '1.3');
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['ECH Preservation']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('rejects ECH resolver identity that does not match the selected SNI', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          sni: 'new-sni.example.com',
          echConfigList:
              'other-sni.example.com+https://resolver.example/dns-query',
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final tls = stream['tlsSettings'] as Map;
      expect(tls['serverName'], 'origin.example.com');
      expect(tls['echConfigList'], 'original-ech-payload');
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['ECH Preservation']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('preserves ECH TLS 1.3 when applying certificate security overrides', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          tlsParameters: {
            'pinnedPeerCertSha256':
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          },
        ),
      );
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final tls = stream['tlsSettings'] as Map;
      expect(tls['pinnedPeerCertSha256'],
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
      expect(tls['minVersion'], '1.3');
      expect(tls['echConfigList'], 'original-ech-payload');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['DPI Compatibility']['status'],
        KingConfigProfileTransformationEngine.supported,
      );
    });

    test('resumes IPv6 /64 ranges beyond 64-bit cursors without truncation', () {
      const cursor = '18446744073709551615';
      const profile = KingConfigTransformationProfile(
        ipRanges: ['2001:db8::/64'],
        ipRangeCursor: cursor,
        ipRangeLimit: 1,
      );
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.ipRangeCursor, cursor);
      expect(restored.effectiveIpRangeOffset, BigInt.parse(cursor));

      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        restored,
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.first['address'], '2001:db8::ffff:ffff:ffff:ffff');
      final range = KingConfigProfileTransformationEngine.reportFrom(result)['IP Range']!;
      expect(range['status'], KingConfigProfileTransformationEngine.applied);
      expect(range['detail'], contains('18446744073709551616/18446744073709551616'));
    });

    test('rejects malformed decimal range cursors without partial endpoint changes', () {
      final source = sampleTlsConfig();
      final before = jsonEncode(source['outbounds']);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          ipRanges: ['2001:db8::/64'],
          ipRangeCursor: '-1',
          ipRangeLimit: 1,
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)['IP Range']!['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
      expect(jsonEncode(result['outbounds']), before);
    });

    test('runtime verification refuses to upgrade without bidirectional tunnel evidence', () {
      final source = sampleTlsConfig();
      final stream = (((source['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      (stream['tlsSettings'] as Map).remove('echConfigList');
      final transformed = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          sni: 'verify.example.com',
          fingerprint: 'chrome',
        ),
      );
      final result =
          KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        transformed,
        const {
          'connectionEstablished': true,
          'tunnelBytesSent': 1200,
          'tunnelBytesReceived': 0,
          'responseReceived': false,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'verifiedCapabilities': ['SNI Configuration', 'TLS Fingerprint'],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(result.containsKey('kingConfigRuntimeVerification'), isFalse);

      // A stale VERIFIED report/envelope must not survive as trusted state.
      transformed['kingConfigTransformationReport']['TLS Fingerprint']['status'] =
          KingConfigProfileTransformationEngine.verified;
      transformed['kingConfigTransformationReport']['TLS Fingerprint Validation']
          ['status'] = KingConfigProfileTransformationEngine.verified;
      transformed['kingConfigRuntimeVerification'] = {
        'verifiedCapabilities': ['TLS Fingerprint'],
      };
      final replayRejected =
          KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        transformed,
        {
          'verifiedCapabilities': ['TLS Fingerprint'],
          'tunnelBytesSent': 9999,
          'tunnelBytesReceived': 9999,
        },
      );
      final replayReport =
          KingConfigProfileTransformationEngine.reportFrom(replayRejected);
      expect(replayReport['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(replayReport['TLS Fingerprint Validation']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(replayRejected.containsKey('kingConfigRuntimeVerification'), isFalse);
    });

    test('caller-supplied DPI probe claims cannot create VERIFIED status', () {
      final applied = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(fingerprint: 'chrome'),
      );
      expect((applied['kingConfigRequestedCapabilities'] as List),
          contains('DPI Compatibility'));
      final verified = KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        applied,
        const {
          'connectionEstablished': true,
          'tunnelBytesSent': 4096,
          'tunnelBytesReceived': 8192,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'dpiProbePassed': true,
          'verifiedCapabilities': ['TLS Fingerprint', 'DPI Compatibility'],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(verified);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('DPI Compatibility remains unverified without its dedicated probe evidence', () {
      final applied = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(fingerprint: 'chrome'),
      );
      final result = KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        applied,
        const {
          'connectionEstablished': true,
          'tunnelBytesSent': 4096,
          'tunnelBytesReceived': 8192,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'verifiedCapabilities': ['DPI Compatibility'],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('runtime evidence cannot verify an unrequested or injected report capability', () {
      final applied = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(fingerprint: 'chrome'),
      );
      final report = Map<String, dynamic>.from(
        applied['kingConfigTransformationReport'] as Map,
      );
      report['Injected Capability'] = {'status': 'APPLIED'};
      applied['kingConfigTransformationReport'] = report;
      final result = KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        applied,
        const {
          'connectionEstablished': true,
          'tunnelBytesSent': 4096,
          'tunnelBytesReceived': 8192,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'verifiedCapabilities': ['Injected Capability'],
        },
      );
      final resultReport = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(resultReport['Injected Capability']['status'], 'APPLIED');
      expect(resultReport['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(result.containsKey('kingConfigRuntimeVerification'), isFalse);
    });

    test('caller-supplied handshake observations never upgrade capabilities', () {
      final source = sampleTlsConfig();
      (((source['outbounds'] as List).first as Map)['streamSettings'] as Map)
          ['tlsSettings'].remove('echConfigList');
      final transformed = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          sni: 'verify.example.com',
          fingerprint: 'chrome',
        ),
      );
      final result =
          KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        transformed,
        const {
          'connectionEstablished': true,
          'tunnelBytesSent': 1200,
          'tunnelBytesReceived': 2400,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'sniMatched': true,
          'observedSni': 'verify.example.com',
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'verifiedCapabilities': [
            'SNI Configuration',
            'TLS Fingerprint',
            'DPI Compatibility',
            'Packet Segmentation',
          ],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Packet Segmentation']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(result.containsKey('kingConfigRuntimeVerification'), isFalse);
    });

    test('accepts Xray https+local DNS resolvers and rejects unsafe URI variants', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: [
            'https+local://1.1.1.1/dns-query',
            'https://dns.example/dns-query',
          ],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(
        (result['dns'] as Map)['servers'],
        contains('https+local://1.1.1.1/dns-query'),
      );

      final unsafe = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: ['https+local://user:pass@1.1.1.1/dns-query'],
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(unsafe)
            ['DNS Configuration/Substitution']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('named traffic profile preserves DNS query strategy through preset merge', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          trafficProfile: 'chrome',
          dnsQueryStrategy: 'UseIPv6',
        ),
      );
      expect((result['dns'] as Map)['queryStrategy'], 'UseIPv6');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['DNS Query Strategy']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('every published named traffic mode resolves and executes', () {
      final names =
          KingConfigProfileTransformationEngine.supportedTrafficProfiles;
      expect(names, isNotEmpty);
      expect(names.toSet(), hasLength(names.length));
      for (final name in names) {
        final result = KingConfigProfileTransformationEngine.apply(
          sampleTlsConfig(),
          KingConfigTransformationProfile(trafficProfile: name),
        );
        final report =
            KingConfigProfileTransformationEngine.reportFrom(result);
        expect(result['kingTrafficTransformationProfile'], name,
            reason: 'mode identity must be retained for $name');
        if (name == 'alpn-h2' || name == 'alpn-h2-fragment') {
          // The fixture uses WebSocket; Xray rejects h2-only ALPN on WS.
          expect(
            report['Traffic Transformation Profile']['status'],
            KingConfigProfileTransformationEngine.unsupported,
            reason: 'h2-only ALPN must remain incompatible with WebSocket',
          );
          continue;
        }
        expect(
          report['Traffic Transformation Profile']['status'],
          anyOf(
            KingConfigProfileTransformationEngine.applied,
            KingConfigProfileTransformationEngine.supported,
          ),
          reason: 'published mode must resolve without false success: $name; '
              'report: ${report['Traffic Transformation Profile']}',
        );
        expect(
          report['Config Forgery Engine']['status'],
          anyOf(
            KingConfigProfileTransformationEngine.applied,
            KingConfigProfileTransformationEngine.supported,
          ),
          reason: 'engine aggregate must preserve partial capability status: $name',
        );
      }
    });

    test('executes named Chrome traffic profile through TLS fingerprint adapter', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(trafficProfile: 'chrome'),
      );
      final tls = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map;
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(tls['fingerprint'], 'chrome');
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Traffic Transformation Profile']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Traffic Transformation Profiles']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('named traffic profile preserves explicit overrides and other source fields', () {
      final source = sampleTlsConfig();
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          trafficProfile: 'chrome',
          fingerprint: 'firefox',
          host: 'edge.example.com',
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      final ws = stream['wsSettings'] as Map;
      expect(tls['fingerprint'], 'firefox');
      expect(ws['host'], 'edge.example.com');
      expect(ws['headers']['X-Keep'], 'yes');
      expect(result['customUnknown'], source['customUnknown']);
    });

    test('unknown named traffic profile is explicitly unsupported and non-destructive', () {
      final source = sampleTlsConfig();
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(trafficProfile: 'invented-profile'),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Traffic Transformation Profile']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(
        (((result['outbounds'] as List).first as Map)['streamSettings'] as Map)
            ['tlsSettings']['fingerprint'],
        'chrome',
      );
      expect(result['customUnknown'], source['customUnknown']);
    });

    test('invalid CIDR cursor never reports an empty range page as applied beside valid endpoint changes', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          endpointAddress: 'edge.example.com',
          ipRanges: ['not-a-cidr'],
          ipRangeCursor: '-9',
          ipRangeLimit: 2,
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(report['IP Range']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['IP/Domain Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(endpoints.first['address'], 'edge.example.com');
      expect(endpoints.length, 1);
    });

    test('DPI scope includes transport/header and packet-segmentation capability limits', () {
      final compatible = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(transportProfile: 'ws'),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(compatible)
            ['DPI Compatibility']['status'],
        KingConfigProfileTransformationEngine.supported,
      );

      final segmentation = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(packetSegmentation: true),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(segmentation);
      expect(report['Packet Segmentation']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('malformed serialized port and range inputs remain INVALID after profile parsing', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'endpointPort': 70000,
        'cdnEndpointPort': 'not-a-port',
        'ipRanges': ['192.0.2.0/29'],
        'ipRangeOffset': 'not-a-cursor',
        'ipRangeCursor': '',
        'ipRangeLimit': 'not-a-limit',
      });
      expect(profile.cdnEndpointPortRaw, 'not-a-port');
      expect(profile.effectiveIpRangeOffset, isNull);
      expect(profile.ipRangeLimit, -1);
      expect(profile.toJson()['cdnEndpointPort'], 'not-a-port');

      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        profile,
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['IP Range']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('rejects signed, whitespace and fractional serialized endpoint ports', () {
      for (final rawPort in const ['+443', '-443', ' 443', '443 ', '443.0']) {
        final profile = KingConfigTransformationProfile.fromJson({
          'endpointPort': rawPort,
          'cdnEndpointPort': rawPort,
        });
        expect(profile.endpointPortRaw, rawPort);
        expect(profile.cdnEndpointPortRaw, rawPort);
        final result = KingConfigProfileTransformationEngine.apply(
          sampleTlsConfig(),
          profile,
        );
        final report = KingConfigProfileTransformationEngine.reportFrom(result);
        expect(
          report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: rawPort,
        );
        expect(
          report['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: rawPort,
        );
      }
    });

    test('strict unsigned decimal grammar covers CIDR, pagination and fragment fields', () {
      final valid = KingConfigTransformationProfile.fromJson({
        'endpointPort': '443',
        'ipRanges': ['192.0.2.0/29'],
        'ipRangeOffset': '0',
        'ipRangeLimit': '8',
        'fragmentLength': '100-200',
        'fragmentInterval': '10-20',
        'fragmentPackets': '1-3',
      });
      final validResult = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        valid,
      );
      final validReport = KingConfigProfileTransformationEngine.reportFrom(validResult);
      expect(validReport['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(validReport['IP Range']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(validReport['Fragmentation Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);

      final invalidProfiles = <Map<String, dynamic>>[
        {'ipRanges': ['192.0.2.0/+29']},
        {'ipRanges': ['192.0.2.0/29'], 'ipRangeOffset': '+1'},
        {'ipRanges': ['192.0.2.0/29'], 'ipRangeLimit': '+8'},
        {'ipRangeCursor': ' 1'},
        {'ipRangeCursor': '1 '},
        {'ipRangeCursor': '+1'},
        {'fragmentLength': '+100-200'},
        {'fragmentInterval': '10-+20'},
        {'fragmentPackets': '+1-3'},
      ];
      for (final fields in invalidProfiles) {
        final profile = KingConfigTransformationProfile.fromJson(fields);
        final result = KingConfigProfileTransformationEngine.apply(
          sampleTlsConfig(),
          profile,
        );
        final report = KingConfigProfileTransformationEngine.reportFrom(result);
        if (fields.containsKey('ipRanges') ||
            fields.containsKey('ipRangeOffset') ||
            fields.containsKey('ipRangeLimit') ||
            fields.containsKey('ipRangeCursor')) {
          expect(report['IP Range']['status'],
              KingConfigProfileTransformationEngine.invalid,
              reason: fields.toString());
        } else {
          expect(report['Fragmentation Configuration']['status'],
              KingConfigProfileTransformationEngine.invalid,
              reason: fields.toString());
        }
      }
    });

    test('paging-only CIDR controls remain visible and fail closed', () {
      final malformed = KingConfigTransformationProfile.fromJson({
        'ipRangeCursor': ' 1',
      });
      final malformedResult = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        malformed,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(malformedResult)
            ['IP Range']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );

      final orphaned = KingConfigTransformationProfile.fromJson({
        'ipRangeCursor': '1',
      });
      final orphanedResult = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        orphaned,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(orphanedResult)
            ['IP Range']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });

    test('randomized named profile executes fingerprint and fragment adapters and retains its identity', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(trafficProfile: 'randomized'),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      final sockopt = stream['sockopt'] as Map;
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(tls['fingerprint'], 'randomized');
      expect(sockopt['dialerProxy'], startsWith('king-fragment-out'));
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Fragmentation Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(result['kingTrafficTransformationProfile'], 'randomized');
      expect(report['Traffic Transformation Profile']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('named multi-packet fragment profile serializes the packet range', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          trafficProfile: 'fragment-multi-packet',
        ),
      );
      final outbounds = (result['outbounds'] as List).cast<Map>();
      final helper = outbounds.firstWhere(
        (outbound) => outbound['tag'].toString().startsWith('king-fragment-out'),
      );
      final fragment = ((helper['settings'] as Map)['fragment'] as Map);
      expect(fragment['packets'], '1-3');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Traffic Transformation Profile']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('malformed endpoint-only port remains INVALID instead of NOT_APPLIED', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'endpointPort': 'bad-port',
      });
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        profile,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Port Configuration']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('malformed CDN-only port remains INVALID and is not silently omitted', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'cdnEndpointPort': 'bad-port',
      });
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        profile,
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('ALPN duplicate validation normalizes whitespace before serialization', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(alpn: ['h2', ' h2 ']),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['ALPN Serialization']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('named traffic profile aggregates every explicit override into engine status', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['network'] = 'tcp';
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          trafficProfile: 'chrome',
          wsPath: '/unsupported-on-tcp',
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['WebSocket Host/Path and HTTP Headers']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Traffic Transformation Profile']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Traffic Transformation Profiles']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('unknown named profile propagates UNSUPPORTED to Config Forgery Engine', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(trafficProfile: 'not-a-real-profile'),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Traffic Transformation Profile']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.unsupported);
    });

    test('caller-supplied VERIFIED claims cannot alter mixed capability aggregates', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      tls.remove('echConfigList');
      final applied = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          sni: 'edge.example.com',
        ),
      );
      final verified = KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        applied,
        {
          'connectionEstablished': true,
          'tunnelBytesSent': 4096,
          'tunnelBytesReceived': 8192,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'dpiProbePassed': true,
          'verifiedCapabilities': ['TLS Fingerprint', 'DPI Compatibility'],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(verified);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Configuration']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.supported);
    });

    test('mixed APPLIED and SUPPORTED transforms aggregate to SUPPORTED', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          transportProfile: 'ws',
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Transport Compatibility']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Config Forgery Engine']['status'],
          KingConfigProfileTransformationEngine.supported);
    });

    test('DNS-only config reports preservation independently without a proxy outbound', () {
      final source = sampleTlsConfig();
      source['outbounds'] = [
        {'tag': 'direct', 'protocol': 'freedom', 'settings': {}},
      ];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          dnsServers: ['https+local://1.1.1.1/dns-query'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Config Round-trip']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['SNI/Host Preservation']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Fragment Preservation']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['Header Preservation']['status'],
          KingConfigProfileTransformationEngine.supported);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.notApplied);
    });

    test('runtime evidence rejects infinite tunnel byte counters', () {
      final applied = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(fingerprint: 'chrome'),
      );
      final result = KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        applied,
        {
          'connectionEstablished': true,
          'tunnelBytesSent': double.infinity,
          'tunnelBytesReceived': 4096,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'verifiedCapabilities': ['TLS Fingerprint'],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(result.containsKey('kingConfigRuntimeVerification'), isFalse);
    });

    test('requested capability aggregation preserves NOT_APPLIED and SUPPORTED states', () {
      expect(
        KingConfigProfileTransformationEngine.combineStatuses(
          ['APPLIED', 'NOT_APPLIED'],
          ignoreNotApplied: false,
        ),
        KingConfigProfileTransformationEngine.notApplied,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses(
          ['APPLIED', 'SUPPORTED'],
          ignoreNotApplied: false,
        ),
        KingConfigProfileTransformationEngine.supported,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses(
          ['APPLIED', 'NOT_APPLIED'],
        ),
        KingConfigProfileTransformationEngine.applied,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses(
          ['APPLIED', 'VERIFIED'],
        ),
        KingConfigProfileTransformationEngine.supported,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses(
          ['APPLIED', 'VERIFED'],
        ),
        KingConfigProfileTransformationEngine.invalid,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses(
          ['SUPPORTED', 'UNKNOWN_STATE'],
        ),
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('recognizes lifecycle states and preserves failure precedence', () {
      const lifecycleStates = [
        KingConfigProfileTransformationEngine.pending,
        KingConfigProfileTransformationEngine.degraded,
        KingConfigProfileTransformationEngine.experimental,
        KingConfigProfileTransformationEngine.deprecated,
        KingConfigProfileTransformationEngine.requiresRestart,
        KingConfigProfileTransformationEngine.validationFailed,
      ];
      for (final state in lifecycleStates) {
        expect(
          KingConfigProfileTransformationEngine.combineStatuses([state]),
          state,
        );
      }
      expect(
        KingConfigProfileTransformationEngine.combineStatuses([
          KingConfigProfileTransformationEngine.applied,
          KingConfigProfileTransformationEngine.validationFailed,
        ]),
        KingConfigProfileTransformationEngine.validationFailed,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses([
          KingConfigProfileTransformationEngine.degraded,
          KingConfigProfileTransformationEngine.pending,
        ]),
        KingConfigProfileTransformationEngine.degraded,
      );
      expect(
        KingConfigProfileTransformationEngine.combineStatuses([
          KingConfigProfileTransformationEngine.applied,
          'UNKNOWN_STATE',
        ]),
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('normalizes whitespace in Host SNI fingerprint and DNS overrides before applying', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      tls.remove('echConfigList');
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          host: ' edge.example.com ',
          sni: ' edge.example.com ',
          fingerprint: ' CHROME ',
          dnsServers: [' https+local://1.1.1.1/dns-query '],
        ),
      );
      final transformedOutbound = (result['outbounds'] as List).first as Map;
      final transformedStream = transformedOutbound['streamSettings'] as Map;
      final transformedTls = transformedStream['tlsSettings'] as Map;
      final ws = transformedStream['wsSettings'] as Map;
      expect(ws['host'], 'edge.example.com');
      expect(ws['headers']['Host'], 'edge.example.com');
      expect(transformedTls['serverName'], 'edge.example.com');
      expect(transformedTls['fingerprint'], 'chrome');
      expect((result['dns']['servers'] as List).last,
          'https+local://1.1.1.1/dns-query');
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Host Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('normalizes TLS version and certificate-name overrides before serialization', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final tlsSource = stream['tlsSettings'] as Map;
      tlsSource.remove('echConfigList');
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          tlsParameters: {
            'minVersion': ' 1.2 ',
            'maxVersion': ' 1.3 ',
            'verifyPeerCertByName': ' edge.example.com ',
          },
        ),
      );
      final tls = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map;
      expect(tls['minVersion'], '1.2');
      expect(tls['maxVersion'], '1.3');
      expect(tls['verifyPeerCertByName'], 'edge.example.com');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('normalizes REALITY identity and fingerprint overrides before serialization', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['security'] = 'reality';
      stream['realitySettings'] = {
        'serverName': 'origin.example.com',
        'fingerprint': 'chrome',
        'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        'shortId': 'abcd',
      };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          realityParameters: {
            'serverName': ' edge.example.com ',
            'fingerprint': ' CHROME ',
            'publicKey': ' AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= ',
            'shortId': ' abcd ',
          },
        ),
      );
      final reality = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['realitySettings'] as Map;
      expect(reality['serverName'], 'edge.example.com');
      expect(reality['fingerprint'], 'chrome');
      expect(reality['shortId'], 'abcd');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['REALITY Parameters']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('trims ECHConfigList payload before enforcing TLS 1.3', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(echConfigList: ' AQID '),
      );
      final tls = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map;
      expect(tls['echConfigList'], 'AQID');
      expect(tls['minVersion'], '1.3');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['ECH Preservation']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('caller-supplied runtime maps cannot promote any capability to VERIFIED', () {
      final applied = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          alpn: ['h2'],
          echConfigList: 'AQID',
        ),
      );
      final result =
          KingConfigProfileTransformationEngine.withRuntimeVerificationEvidence(
        applied,
        {
          'connectionEstablished': true,
          'tunnelBytesSent': 4096,
          'tunnelBytesReceived': 8192,
          'responseReceived': true,
          'latencyMs': 42,
          'leakCheckPassed': true,
          'tlsHandshakeSucceeded': true,
          'fingerprintMatched': true,
          'observedTlsFingerprint': 'chrome',
          'expectedTlsFingerprint': 'chrome',
          'alpnNegotiated': true,
          'observedAlpn': 'h2',
          'echNegotiated': true,
          'echConfigMatched': true,
          'observedEchConfigList': 'AQID',
          'verifiedCapabilities': [
            'TLS Fingerprint',
            'ALPN Serialization',
            'ECH Preservation',
            'DPI Compatibility',
          ],
        },
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Runtime Verification']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      // h2-only ALPN is incompatible with this WebSocket transport.
      expect(report['ALPN Serialization']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      expect(report['ECH Preservation']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DPI Compatibility']['status'],
          isNot(KingConfigProfileTransformationEngine.verified));
      expect(result.containsKey('kingConfigRuntimeVerification'), isFalse);
    });

    test('reportFrom downgrades forged VERIFIED entries before alias expansion', () {
      final forged = <String, dynamic>{
        'kingConfigTransformationReport': <String, dynamic>{
          'TLS Fingerprint': <String, dynamic>{
            'status': KingConfigProfileTransformationEngine.verified,
            'detail': 'forged from serialized JSON',
          },
          'TLS Fingerprint Validation': <String, dynamic>{
            'status': KingConfigProfileTransformationEngine.verified,
            'detail': 'forged alias',
          },
          'DPI Compatibility': <String, dynamic>{
            'status': KingConfigProfileTransformationEngine.verified,
          },
        },
      };
      final originalReport = KingConfigProfileTransformationEngine.clone(
        forged['kingConfigTransformationReport'] as Map,
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(forged);
      // Reading/normalizing a report must not rewrite persisted caller data.
      expect(forged['kingConfigTransformationReport'], originalReport);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint Validation']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['DPI Compatibility']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['TLS Fingerprint']['detail'].toString(),
          contains('no authenticated native evidence source'));
    });

    test('malformed requested values remain INVALID when no proxy outbound exists', () {
      final result = KingConfigProfileTransformationEngine.apply(
        {'outbounds': <dynamic>[]},
        const KingConfigTransformationProfile(
          endpointAddress: '1.2.3.4',
          endpointPortRaw: 'not-a-port',
          ipRanges: ['not-a-cidr'],
          host: 'bad host value',
          sni: 'bad sni value',
          fingerprint: 'unknown-fingerprint',
          alpn: ['h2', 'h2'],
          dnsServers: ['https+local://1.1.1.1/dns-query'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['IP Range']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['Host Forgery/Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['SNI Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['TLS Fingerprint']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['ALPN Serialization']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(report['DNS Configuration/Substitution']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('report normalization preserves every supported non-verified lifecycle state', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(fingerprint: 'chrome'),
      );
      final raw = Map<String, dynamic>.from(
        result['kingConfigTransformationReport'] as Map,
      );
      const lifecycleStates = [
        KingConfigProfileTransformationEngine.pending,
        KingConfigProfileTransformationEngine.degraded,
        KingConfigProfileTransformationEngine.experimental,
        KingConfigProfileTransformationEngine.deprecated,
        KingConfigProfileTransformationEngine.requiresRestart,
        KingConfigProfileTransformationEngine.validationFailed,
      ];
      for (final state in lifecycleStates) {
        raw['Lifecycle $state'] = <String, String>{
          'status': state,
          'detail': 'valid lifecycle state must survive report normalization',
        };
      }
      result['kingConfigTransformationReport'] = raw;
      final normalized = KingConfigProfileTransformationEngine.reportFrom(result);
      for (final state in lifecycleStates) {
        expect(normalized['Lifecycle $state']['status'], state);
      }
    });

    test('validates REALITY password and ML-DSA fields even without a proxy outbound', () {
      final publicKey = base64Url
          .encode(List<int>.filled(32, 7))
          .replaceAll('=', '');
      final invalidProfiles = [
        KingConfigTransformationProfile.fromJson({
          'realityParameters': {
            'serverName': 'origin.example.com',
            'password': 'not-a-valid-key',
          },
        }),
        KingConfigTransformationProfile.fromJson({
          'realityParameters': {
            'serverName': 'origin.example.com',
            'password': publicKey,
            'mldsa65Verify': 'not-a-valid-ML-DSA-key',
          },
        }),
        KingConfigTransformationProfile.fromJson({
          'realityParameters': {
            'serverName': 'origin.example.com',
            'publicKey': publicKey,
            'password': base64Url
                .encode(List<int>.filled(32, 8))
                .replaceAll('=', ''),
          },
        }),
      ];
      for (final profile in invalidProfiles) {
        final result = KingConfigProfileTransformationEngine.apply(
          {'outbounds': <dynamic>[]},
          profile,
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
      }
    });

    test('valid REALITY client parameters without an outbound remain UNSUPPORTED, not INVALID', () {
      final publicKey = base64Url
          .encode(List<int>.filled(32, 7))
          .replaceAll('=', '');
      final profile = KingConfigTransformationProfile.fromJson({
        'realityParameters': {
          'serverName': 'origin.example.com',
          'password': publicKey,
        },
      });
      final result = KingConfigProfileTransformationEngine.apply(
        {'outbounds': <dynamic>[]},
        profile,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['REALITY Parameters']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });

    test('report aliases are isolated and unknown imported statuses fail closed', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(fingerprint: 'chrome'),
      );
      final raw = Map<String, dynamic>.from(
        result['kingConfigTransformationReport'] as Map,
      );
      result['kingConfigTransformationReport'] = raw;
      final canonicalTls = Map<String, dynamic>.from(
        raw['TLS Fingerprint'] as Map,
      );
      canonicalTls['futureNested'] = <String, dynamic>{
        'preserved': true,
      };
      raw['TLS Fingerprint'] = canonicalTls;
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      (report['TLS Fingerprint Profiles'] as Map)['futureNested'] = {
        'preserved': false,
      };
      expect((report['TLS Fingerprint'] as Map)['futureNested'], {
        'preserved': true,
      });

      raw['Imported Capability'] = <String, dynamic>{
        'status': 'MAGIC_SUCCESS',
        'detail': 'untrusted imported state',
      };
      final normalized = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(normalized['Imported Capability']['status'],
          KingConfigProfileTransformationEngine.invalid);
      expect(normalized['Imported Capability']['detail'],
          contains('Unknown or malformed capability status rejected'));

      raw['Malformed Capability'] = 'VERIFIED';
      final malformed = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(malformed['Malformed Capability']['status'],
          KingConfigProfileTransformationEngine.invalid);
    });

    test('capability report aliases inherit adapter evidence without fabricating success', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          sni: 'edge.example.com',
          fingerprint: 'chrome',
          alpn: ['h2'],
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['SNI Forgery']['status'],
          report['SNI Configuration']['status']);
      expect(report['TLS Fingerprint Forgery']['status'],
          report['TLS Fingerprint']['status']);
      expect(report['TLS Fingerprint validation']['status'],
          report['TLS Fingerprint Validation']['status']);
      expect(report['Config round-trip']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['Packet Segmentation']['status'],
          KingConfigProfileTransformationEngine.notApplied);
    });

    test('preserves explicit secret-bearing TLS and REALITY fields in profiles', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'tlsParameters': {
          'privateKey': 'owner-client-key-material',
          'apiToken': 'owner-tls-token',
          'futureCredential': {'value': 'keep-me'},
        },
        'realityParameters': {
          'privateKey': 'owner-reality-key',
          'password': 'owner-secret',
        },
      });

      final serialized = profile.toJson();
      expect(serialized['tlsParameters'], {
        'privateKey': 'owner-client-key-material',
        'apiToken': 'owner-tls-token',
        'futureCredential': {'value': 'keep-me'},
      });
      expect(serialized['realityParameters'], {
        'privateKey': 'owner-reality-key',
        'password': 'owner-secret',
      });

      final restored = KingConfigTransformationProfile.fromJson(serialized);
      expect(restored.toJson(), serialized);

      // Preservation does not imply execution: unknown TLS fields remain
      // visible to the schema validator and are explicitly rejected.
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        restored,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });

    test('unknown non-secret TLS profile keys remain visible and UNSUPPORTED', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'tlsParameters': {'unrecognizedTlsOption': 'preserve-for-validation'},
      });
      expect(profile.tlsParameters['unrecognizedTlsOption'],
          'preserve-for-validation');
      expect(profile.requestedKeys,
          contains('TLS/Certificate Security Parameters'));
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        profile,
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.unsupported,
      );
    });

    test('applies recognized TLS fields while preserving unknown fields as DEGRADED', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'tlsParameters': {
          // ECH requires TLS 1.3; keep the valid combination while
          // exercising lossless preservation of unsupported future keys.
          'minVersion': '1.3',
          'curvePreferences': ['x25519'],
          'echServerKeys': 'preserve-for-next-core',
        },
      });
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        profile,
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['TLS/Certificate Security Parameters']['status'],
          KingConfigProfileTransformationEngine.degraded);
      final stream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final tls = stream['tlsSettings'] as Map;
      expect(tls['minVersion'], '1.3');
      expect(tls.containsKey('curvePreferences'), isFalse);
      expect(profile.toJson()['tlsParameters'], {
        'minVersion': '1.3',
        'curvePreferences': ['x25519'],
        'echServerKeys': 'preserve-for-next-core',
      });
    });

    test('supports Xray 26.9.9 REALITY password alias and ML-DSA-65 client verification', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {
          'serverName': 'origin.example.com',
          'shortId': 'abcd',
        };
      final publicKey = base64Url
          .encode(List<int>.filled(32, 7))
          .replaceAll('=', '');
      final mldsa65Verify = base64Url
          .encode(List<int>.filled(1952, 0))
          .replaceAll('=', '');
      final profile = KingConfigTransformationProfile.fromJson({
        'realityParameters': {
          'serverName': 'origin.example.com',
          'password': publicKey,
          'mldsa65Verify': mldsa65Verify,
        },
      });
      final result = KingConfigProfileTransformationEngine.apply(source, profile);
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.applied);
      final outStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final reality = outStream['realitySettings'] as Map;
      expect(reality['password'], publicKey);
      expect(reality['mldsa65Verify'], mldsa65Verify);
      expect(reality.containsKey('privateKey'), isFalse);
      expect(report['REALITY Parameters']['status'],
          isNot(KingConfigProfileTransformationEngine.verified));
    });

    test('preserves server-side and future REALITY fields without applying them', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {
          'serverName': 'origin.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'shortId': 'abcd',
        };
      final profile = KingConfigTransformationProfile.fromJson({
        'realityParameters': {
          'serverName': 'origin.example.com',
          'privateKey': 'server-side-secret',
          'serverNames': ['origin.example.com'],
          'mldsa65Seed': 'future-core-field',
        },
      });
      final result = KingConfigProfileTransformationEngine.apply(source, profile);
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['REALITY Parameters']['status'],
          KingConfigProfileTransformationEngine.degraded);
      final outStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      final reality = outStream['realitySettings'] as Map;
      expect(reality['serverName'], 'origin.example.com');
      expect(reality.containsKey('privateKey'), isFalse);
      expect(reality.containsKey('serverNames'), isFalse);
      expect(reality.containsKey('mldsa65Seed'), isFalse);
      expect(profile.toJson()['realityParameters']['mldsa65Seed'],
          'future-core-field');
    });

    test('unknown top-level profile parameters are preserved and reported UNSUPPORTED', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'target': 'owner-supplied-target',
        'serverNames': ['one.example.com'],
        'privateKey': 'owner-private-material',
      });
      expect(profile.toJson()['target'], 'owner-supplied-target');
      expect(profile.toJson()['serverNames'], ['one.example.com']);
      expect(profile.toJson()['privateKey'], 'owner-private-material');
      expect(profile.requestedKeys, contains('Unknown Profile Extensions'));
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        profile,
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Unknown Profile Extensions']['status'],
          KingConfigProfileTransformationEngine.unsupported);
      final out = (result['outbounds'] as List).first as Map;
      expect(out.containsKey('privateKey'), isFalse);
    });

    test('complete config-forgery vocabulary aliases preserve canonical evidence', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          endpointAddress: '203.0.113.10',
          ipPool: ['203.0.113.11'],
          ipRanges: ['203.0.113.0/29'],
          domainPool: ['edge.example.com'],
          host: 'cdn.example.com',
          fingerprint: 'chrome',
          alpn: ['h2'],
          echConfigList: 'AQID',
          headers: {'X-King': 'preserve'},
          wsPath: '/king',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
        ),
      );
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      const aliases = <String, String>{
        'IP Forgery': 'IP Forgery / IP Configuration',
        'IP Configuration': 'IP/Domain Configuration',
        'IP Pool Configuration': 'IP Pool',
        'IP Range Configuration': 'IP Range',
        'Domain Forgery / Domain Configuration': 'Domain Forgery/Configuration',
        'TLS Fingerprint Profiles': 'TLS Fingerprint',
        'ALPN Selection': 'ALPN Serialization',
        'ECH Configuration': 'ECH Preservation',
        'TLS Handshake': 'TLS Handshake Configuration',
        'SNI and Host Transformation': 'SNI/Host Transformation',
        'Header Transformation': 'Header Configuration',
        'WebSocket Host and Path': 'WebSocket Host/Path',
        'HTTP Host and Header Parameters': 'HTTP Host/Header Parameters',
        'Fragment Configuration': 'Fragmentation Configuration',
      };
      for (final entry in aliases.entries) {
        expect(report[entry.key]['status'], report[entry.value]['status'],
            reason: '${entry.key} must inherit ${entry.value} evidence');
      }
      expect(report['Packet Segmentation']['status'],
          KingConfigProfileTransformationEngine.notApplied);
      expect(report['DPI Compatibility']['status'],
          isNot(KingConfigProfileTransformationEngine.verified));
    });

    test('preserves unknown future profile fields across save/load round-trip', () {
      final original = <String, dynamic>{
        'fingerprint': 'chrome',
        'futureTransportOptions': {
          'vendorMode': 'extended',
          'nested': {'keep': true, 'values': [1, 2, 3]},
        },
        'futureProfileRevision': 7,
      };
      final restored = KingConfigTransformationProfile.fromJson(original);
      final serialized = restored.toJson();
      expect(serialized['futureTransportOptions'],
          original['futureTransportOptions']);
      expect(serialized['futureProfileRevision'], 7);

      final secondLoad = KingConfigTransformationProfile.fromJson(serialized);
      expect(secondLoad.toJson(), serialized);

      // Unknown fields remain stored but are not guessed/applied to Xray.
      final applied = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        secondLoad,
      );
      expect(applied['futureTransportOptions'], isNull);
      expect(applied['futureProfileRevision'], isNull);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(applied)
            ['TLS Fingerprint']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('deeply isolates nested profile extensions and TLS/REALITY parameters', () {
      final original = <String, dynamic>{
        'futureTransportOptions': {
          'nested': {'enabled': true, 'values': [1, 2, 3]},
        },
        'tlsParameters': {
          'futureTlsExtension': {'secret': 'owner-value', 'flags': [true, false]},
        },
        'realityParameters': {
          'futureRealityExtension': {'identity': {'keep': 'owner-value'}},
        },
      };
      final profile = KingConfigTransformationProfile.fromJson(original);

      // Mutating the caller's source after loading must not mutate the profile.
      (original['futureTransportOptions'] as Map)['nested']['enabled'] = false;
      (original['tlsParameters'] as Map)['futureTlsExtension']['secret'] = 'changed';
      (original['realityParameters'] as Map)['futureRealityExtension']['identity']['keep'] = 'changed';

      final serialized = profile.toJson();
      expect(
        serialized['futureTransportOptions']['nested']['enabled'],
        isTrue,
      );
      expect(
        serialized['tlsParameters']['futureTlsExtension']['secret'],
        'owner-value',
      );
      expect(
        serialized['realityParameters']['futureRealityExtension']['identity']['keep'],
        'owner-value',
      );

      // Mutating a returned serialization must not mutate the saved profile.
      (serialized['futureTransportOptions'] as Map)['nested']['enabled'] = false;
      (serialized['tlsParameters'] as Map)['futureTlsExtension']['secret'] = 'changed';
      final secondSerialization = profile.toJson();
      expect(
        secondSerialization['futureTransportOptions']['nested']['enabled'],
        isTrue,
      );
      expect(
        secondSerialization['tlsParameters']['futureTlsExtension']['secret'],
        'owner-value',
      );
    });

    test('normalizes raw unknown profile extension keys without losing values', () {
      final original = <Object, Object>{
        'fingerprint': 'chrome',
        42: {'futureFlag': true, 'nested': [1, 2]},
      };
      final profile = KingConfigTransformationProfile.fromJson(original);
      expect(profile.toJson()['42'], {
        'futureFlag': true,
        'nested': [1, 2],
      });
      expect(
        KingConfigTransformationProfile.fromJson(profile.toJson()).toJson(),
        profile.toJson(),
      );
    });

    test('preserves REALITY identity and user-owned fragment helper across round-trip', () {
      final source = sampleTlsConfig();
      final proxy = (source['outbounds'] as List).first as Map;
      final stream = proxy['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = {
          'serverName': 'reality.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'shortId': 'a1b2',
          'fingerprint': 'chrome',
          'spiderX': '/private-path',
          'unknownRealityField': {'preserve': true},
        }
        ..['sockopt'] = {'dialerProxy': 'user-fragment', 'tcpFastOpen': true};
      (source['outbounds'] as List).add({
        'tag': 'user-fragment',
        'protocol': 'freedom',
        'settings': {
          'fragment': {
            'packets': 'tlshello',
            'length': '50-80',
            'interval': '5-10',
            'unknownFragmentField': 'keep',
          },
        },
      });
      final before = jsonDecode(jsonEncode(source));
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(),
      );
      final serialized = KingConfigProfileTransformationEngine.roundTrip(
        jsonEncode(result),
      );
      final after = jsonDecode(serialized) as Map;
      final afterOutbounds = after['outbounds'] as List;
      final afterProxy = afterOutbounds.first as Map;
      final afterStream = afterProxy['streamSettings'] as Map;
      final reality = afterStream['realitySettings'] as Map;
      final fragment = ((afterOutbounds.last as Map)['settings'] as Map)
          ['fragment'] as Map;

      expect(reality, before['outbounds'][0]['streamSettings']['realitySettings']);
      expect(afterStream['sockopt'], {'dialerProxy': 'user-fragment', 'tcpFastOpen': true});
      expect(fragment, before['outbounds'][1]['settings']['fragment']);
      expect(after['customUnknown'], before['customUnknown']);
      expect(source, before);
    });

    test('preserves the complete TLS and WebSocket identity when no override is requested', () {
      final sourceConfig = sampleTlsConfig();
      final original = jsonDecode(jsonEncode(sourceConfig));
      final result = KingConfigProfileTransformationEngine.apply(
        sourceConfig,
        const KingConfigTransformationProfile(),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      final ws = stream['wsSettings'] as Map;
      final headers = ws['headers'] as Map;

      expect(tls['serverName'], 'origin.example.com');
      expect(tls['fingerprint'], 'chrome');
      expect(tls['alpn'], ['h2']);
      expect(tls['echConfigList'], 'original-ech-payload');
      expect(ws['path'], '/old');
      expect(headers['Host'], 'origin.example.com');
      expect(headers['X-Keep'], 'yes');
      expect((stream['sockopt'] as Map)['tcpFastOpen'], isTrue);
      expect(result['customUnknown'], original['customUnknown']);

      final serialized = KingConfigProfileTransformationEngine.roundTrip(
        jsonEncode(result),
      );
      expect(jsonDecode(serialized), equals(result));
      expect(sourceConfig, equals(original));
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Config Round-trip']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('preserves every owner-required future parameter through config round-trip', () {
      // These names span multiple Xray/core generations. Preservation is
      // deliberately separate from claiming that the selected core executes
      // or supports any of them.
      final requiredParameters = <String, dynamic>{
        'target': 'target.example.com',
        'serverNames': ['one.example.com', 'two.example.com'],
        'privateKey': 'owner-private-key-material',
        'shortIds': ['a1b2', 'c3d4'],
        'fingerprint': 'chrome',
        'spiderX': '/owner-path',
        'alpn': ['h2', 'http/1.1'],
        'minVersion': '1.2',
        'maxVersion': '1.3',
        'cipherSuites': ['TLS_AES_128_GCM_SHA256'],
        'curvePreferences': ['X25519'],
        'disable_sni': false,
        'insecure': false,
        'rejectUnknownSni': true,
        'echConfigList': 'AQID',
        'echServerKeys': {'key-id': 'opaque-key-data'},
        'packets': 'tlshello',
        'lengths': '50-100',
        'delays': '5-10',
        'maxSplit': 4,
        'type': 'legacy-extension',
        'rand': true,
        'randRange': '10-20',
        'delay': 15,
        'limitFallbackUpload': 0,
        'limitFallbackDownload': 0,
        'mldsa65Seed': 'opaque-seed',
        'mldsa65Verify': 'opaque-verification-data',
      };
      final source = <String, dynamic>{
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': {'ownerExtensions': requiredParameters},
            'streamSettings': {
              'security': 'reality',
              'realitySettings': requiredParameters,
              'tlsSettings': requiredParameters,
              'wsSettings': {
                'headers': {'Host': 'origin.example.com'},
                'futureHeaderMetadata': {'preserve': true},
              },
              'futureTransportSettings': {
                'nested': [1, {'keep': 'exactly'}],
              },
            },
          },
        ],
        'futureRootExtension': {
          'revision': 9,
          'payload': ['opaque', {'mustRemain': true}],
        },
      };
      final before = jsonDecode(jsonEncode(source));
      final serialized = KingConfigProfileTransformationEngine.roundTrip(
        jsonEncode(source),
      );
      final restored = jsonDecode(serialized);
      expect(restored, equals(before));
      expect(
        (((restored['outbounds'] as List).first as Map)['streamSettings']
            as Map)['realitySettings'],
        equals(requiredParameters),
      );
      expect(
        ((restored['outbounds'] as List).first as Map)['settings']
            ['ownerExtensions'],
        equals(requiredParameters),
      );
      expect(restored['futureRootExtension'], equals(source['futureRootExtension']));
    });

    test('validates TCP HTTP request/response header templates atomically', () {
      final source = sampleTlsConfig();
      ((source['outbounds'] as List).first as Map)['streamSettings']['network'] = 'tcp';
      final before = jsonDecode(jsonEncode(source));
      final valid = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          transportSettings: {
            'tcpSettings': {
              'header': {
                'type': 'http',
                'request': {
                  'version': '1.1',
                  'method': 'GET',
                  'path': ['/'],
                  'headers': {
                    'Host': ['edge.example.com'],
                    'User-Agent': ['KING-VPN'],
                  },
                  'futureRequestField': {'preserve': true},
                },
              },
            },
          },
        ),
      );
      final validHeader = (((valid['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tcpSettings']['header'] as Map;
      expect(validHeader['request']['headers']['Host'], ['edge.example.com']);
      expect(validHeader['request']['futureRequestField'], {'preserve': true});

      final invalid = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          transportSettings: {
            'tcpSettings': {
              'header': {
                'type': 'http',
                'request': {
                  'method': 'GET',
                  'path': ['/'],
                  'headers': {'Host': ['edge.example.com\r\nX-Injected: yes']},
                },
              },
            },
          },
        ),
      );
      expect(invalid['outbounds'], before['outbounds']);
      expect(invalid['customUnknown'], before['customUnknown']);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(invalid)
            ['Transport-specific Settings']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('applies FinalMask through the profile transport settings adapter', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..remove('network')
        ..['method'] = 'raw';
      final mask = <String, dynamic>{
        'tcp': [
          {'type': 'fragment', 'settings': {'packets': 'tlshello'}},
        ],
        'udp': [
          {'type': 'noise', 'settings': {'noise': []}},
        ],
        'quicParams': {'bbrProfile': 'standard', 'debug': false},
        'ownerExtension': {'preserve': true},
      };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        KingConfigTransformationProfile(
          transportSettings: {'finalmask': mask},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Transport-specific Settings']['status'],
        KingConfigProfileTransformationEngine.applied,
      );
      final outputStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(outputStream['finalmask'], mask);
    });

    test('routes transport profile adapters through Xray method aliases', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..remove('network')
        ..['method'] = 'raw';
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          transportSettings: {
            'rawSettings': {
              'acceptProxyProtocol': true,
              'futureRawSetting': {'keep': true},
            },
          },
        ),
      );
      final outputStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(outputStream['rawSettings']['acceptProxyProtocol'], isTrue);
      expect(outputStream['rawSettings']['futureRawSetting'], {'keep': true});
    });

    test('migrates settings between Xray transport aliases without field loss', () {
      final source = sampleTlsConfig();
      final outbound = (source['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream
        ..['network'] = 'raw'
        ..['rawSettings'] = {
          'acceptProxyProtocol': true,
          'header': {'type': 'none', 'futureHeader': {'keep': true}},
        };
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {
            'streamSettings': {
              'network': 'tcp',
              'tcpSettings': {'futureTcpSetting': true},
            },
          },
        ),
      );
      final outputStream = (((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(outputStream.containsKey('rawSettings'), isTrue);
      expect(outputStream['rawSettings']['acceptProxyProtocol'], isTrue);
      expect(outputStream['rawSettings']['header']['futureHeader'], {'keep': true});
      expect(outputStream['tcpSettings']['acceptProxyProtocol'], isTrue);
      expect(outputStream['tcpSettings']['header']['futureHeader'], {'keep': true});
      expect(outputStream['tcpSettings']['futureTcpSetting'], isTrue);
    });

    test('validates KCP seed and QUIC security/header tokens without losing extensions', () {
      final source = sampleTlsConfig();
      final stream = ((source['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      stream.addAll(<String, Object>{
        'kcpSettings': {
          'mtu': 1350,
          'tti': 20,
          'uplinkCapacity': 5,
          'downlinkCapacity': 20,
          'congestion': false,
          'seed': 'owner-seed',
          'header': {'type': 'wechat-video', 'future': {'keep': true}},
          'futureKcpOption': {'retain': true},
        },
        'quicSettings': {
          'security': 'aes-128-gcm',
          'key': 'owner-key',
          'header': {'type': 'srtp', 'future': 'retain'},
          'futureQuicOption': [1, 2, 3],
        },
      });
      final valid = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      final validStream = (((valid['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(validStream['kcpSettings']['futureKcpOption'], {'retain': true});
      expect(validStream['kcpSettings']['header']['future'], {'keep': true});
      expect(validStream['quicSettings']['futureQuicOption'], [1, 2, 3]);

      final invalidSource = sampleTlsConfig();
      final invalidStream = ((invalidSource['outbounds'] as List).first as Map)
          ['streamSettings'] as Map;
      invalidStream['kcpSettings'] = {'seed': 'bad${String.fromCharCodes([13, 10])}seed'};
      final before = jsonDecode(jsonEncode(invalidSource));
      final invalid = KingConfigProfileTransformationEngine.apply(
        invalidSource,
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
      expect(invalid['outbounds'], before['outbounds']);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(invalid)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });
    test('active full-config transport validation rejects unsafe DS and HTTP-like settings atomically', () {
      Map<String, dynamic> applyWith(Map<String, dynamic> streamPatch) {
        final source = sampleTlsConfig();
        final outbound = (source['outbounds'] as List).first as Map;
        outbound['streamSettings'] = <String, dynamic>{
          ...Map<String, dynamic>.from(outbound['streamSettings'] as Map),
          ...streamPatch,
        };
        return KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
      }

      for (final invalidSettings in <Map<String, dynamic>>[
        {'dsSettings': {'path': '/tmp/socket${String.fromCharCodes([13, 10])}Injected'}},
        {'httpupgradeSettings': {'host': 'edge.example.com${String.fromCharCodes([13, 10])}X: y', 'path': '/tunnel'}},
        {'xhttpSettings': {'host': 'edge.example.com', 'path': 'relative'}},
        {'splithttpSettings': {'host': 'bad host', 'path': '/tunnel'}},
        {'httpupgradeSettings': {'path': '/tunnel', 'headers': {'Host': 'edge.example.com${String.fromCharCodes([13, 10])}X: y'}}},
        {'httpupgradeSettings': {'host': 'edge.example.com', 'path': '/tunnel', 'headers': {'Host': 'edge.example.com'}}},
        {'xhttpSettings': {'host': 'edge.example.com', 'path': '/tunnel', 'headers': {'hOsT': 'edge.example.com'}}},
        {'splithttpSettings': {'host': 'edge.example.com', 'path': '/tunnel', 'headers': {'HOST': 'edge.example.com'}}},
      ]) {
        final source = sampleTlsConfig();
        final outbound = (source['outbounds'] as List).first as Map;
        final streamSettings = outbound['streamSettings'] as Map;
        for (final entry in invalidSettings.entries) {
          streamSettings[entry.key] = entry.value;
        }
        // Atomic rejection preserves the exact input supplied to apply().
        final original = jsonDecode(jsonEncode(source));
        final result = KingConfigProfileTransformationEngine.apply(
          source,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(result['outbounds'], original['outbounds']);
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
      }

      final valid = applyWith({
        'dsSettings': {'path': '/run/king-vpn.sock', 'future': {'keep': true}},
        'httpupgradeSettings': {
          'host': 'edge.example.com',
          'path': '/tunnel',
          'mode': 'auto',
          'headers': {'X-King-Trace': 'edge.example.com'},
          'futureOption': [1, 2],
        },
      });
      final validStream = (((valid['outbounds'] as List).first as Map)
          ['streamSettings'] as Map);
      expect(validStream['dsSettings']['future'], {'keep': true});
      expect(validStream['httpupgradeSettings']['futureOption'], [1, 2]);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(valid)
            ['Full Configuration Composition']['status'],
        isNot(KingConfigProfileTransformationEngine.invalid),
      );
    });

  });

  group('pinned Xray StreamConfig compatibility', () {
    Map<String, dynamic> composeWith(Map<String, dynamic> streamSettings) {
      return KingConfigProfileTransformationEngine.apply(
        <String, dynamic>{
          'outbounds': <dynamic>[
            <String, dynamic>{
              'tag': 'proxy',
              'protocol': 'vless',
              'settings': <String, dynamic>{},
              'streamSettings': streamSettings,
            },
          ],
        },
        const KingConfigTransformationProfile(
          outboundComponents: {'mux': {'enabled': true}},
        ),
      );
    }

    test('accepts pinned method aliases and rawSettings without dropping fields', () {
      for (final method in <String>['raw', 'tcp', 'mkcp', 'kcp', 'websocket', 'ws', 'xhttp', 'splithttp', 'grpc', 'hysteria']) {
        final raw = <String, dynamic>{
          'method': method,
          if (method == 'raw' || method == 'tcp')
            'rawSettings': <String, dynamic>{
              'acceptProxyProtocol': true,
              'futureRawOption': {'keep': true},
            },
          if (method == 'hysteria')
            'hysteriaSettings': <String, dynamic>{
              'version': 2,
              'auth': 'owner-auth',
              'udpIdleTimeout': 60,
              'masquerade': {
                'type': 'string',
                'content': 'service',
                'statusCode': 200,
                'headers': {'Content-Type': 'text/plain'},
                'futureMasqOption': true,
              },
            },
        };
        final result = composeWith(raw);
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          isNot(KingConfigProfileTransformationEngine.invalid),
          reason: method,
        );
        final stream = (((result['outbounds'] as List).first as Map)
            ['streamSettings'] as Map);
        expect(stream, raw, reason: method);
      }
    });

    test('accepts the pinned FinalMask type registry and preserves extension fields', () {
      final stream = <String, dynamic>{
        'network': 'raw',
        'finalmask': {
          'tcp': [
            {'type': 'header-custom', 'settings': {'clients': [], 'future': true}},
            {'type': 'fragment', 'settings': {'packets': 'tlshello'}},
            {'type': 'sudoku', 'settings': {'password': 'p'}},
            {'type': 'xmc', 'settings': {'hostname': 'example.org'}},
          ],
          'udp': [
            {'type': 'header-custom', 'settings': {'mode': 'prefix'}},
            {'type': 'mkcp-legacy', 'settings': {'header': 'dns'}},
            {'type': 'noise', 'settings': {'noise': []}},
            {'type': 'salamander', 'settings': {'password': 'p'}},
            {'type': 'sudoku', 'settings': {'password': 'p'}},
            {'type': 'xdns', 'settings': {'domains': ['example.org']}},
            {'type': 'xicmp', 'settings': {'dgram': true}},
            {'type': 'realm', 'settings': {'url': 'realm://token@host/id'}},
            {'type': 'udphop', 'settings': {'mode': 'intervalRemote'}},
          ],
          'quicParams': {
            'congestion': 'bbr',
            'bbrProfile': 'standard',
            'debug': false,
            'maxIdleTimeout': 30,
            'futureQuicOption': 'keep',
          },
          'futureFinalMaskField': {'preserve': true},
        },
      };
      final result = composeWith(stream);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        isNot(KingConfigProfileTransformationEngine.invalid),
      );
      final actual = ((((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['finalmask'] as Map);
      expect(actual, stream['finalmask']);
    });

    test('rejects invalid method, Hysteria schema and FinalMask types atomically', () {
      final invalidStreams = <Map<String, dynamic>>[
        {'method': 'not-a-transport'},
        {'method': 'hysteria', 'hysteriaSettings': {'version': 1}},
        {'method': 'hysteria', 'hysteriaSettings': {'version': 2, 'udpIdleTimeout': 601}},
        {'method': 'raw', 'rawSettings': []},
        {'network': 'raw', 'finalmask': {'tcp': [{'type': 'not-registered', 'settings': {}}]}},
        {'network': 'raw', 'finalmask': {'udp': 'not-a-list'}},
        {'network': 'raw', 'finalmask': {'quicParams': {'debug': 'yes'}}},
      ];
      for (final stream in invalidStreams) {
        final before = <String, dynamic>{
          'outbounds': <dynamic>[
            <String, dynamic>{
              'tag': 'proxy',
              'protocol': 'vless',
              'settings': <String, dynamic>{},
              'streamSettings': stream,
            },
          ],
        };
        final result = KingConfigProfileTransformationEngine.apply(
          before,
          const KingConfigTransformationProfile(
            outboundComponents: {'mux': {'enabled': true}},
          ),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['Full Configuration Composition']['status'],
          KingConfigProfileTransformationEngine.invalid,
          reason: jsonEncode(stream),
        );
        expect(result['outbounds'], before['outbounds']);
      }
    });
  });


  group('KING Xray runtime transaction bridge', () {
    Map<String, dynamic> sourceConfig() => sampleTlsConfig();

    const profile = KingConfigTransformationProfile(
      rootSections: {
        'log': {'loglevel': 'warning'},
      },
    );

    test('accepts a structurally valid candidate but never claims traffic verification', () async {
      final source = sourceConfig();
      String? received;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (serialized) async {
          received = serialized;
          return true;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.runtimeApplied);
      expect(received, isNotNull);
      expect(jsonDecode(received!)['log'], {'loglevel': 'warning'});
      expect(result['rollbackConfig'], isA<String>());
      expect(result['appliedFingerprint'],
          KingConfigRuntimeTransaction.fingerprint(received!));
      expect(result['detail'].toString(), contains('not yet VERIFIED'));
      expect(result['status'], isNot('VERIFIED'));
    });


    test('strips KING-only diagnostics from candidate and rollback runtime payloads', () async {
      final source = sourceConfig()
        ..['kingConfigRequestedCapabilities'] = ['untrusted-claim']
        ..['kingConfigTransformationReport'] = {
          'TLS Fingerprint': {'status': 'VERIFIED'},
        }
        ..['kingConfigVerificationOutboundIndex'] = 0
        ..['kingTrafficTransformationProfile'] = {'profile': 'diagnostic'};
      String? candidatePayload;
      String? rollbackPayload;
      var calls = 0;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (serialized) async {
          calls++;
          if (calls == 1) {
            candidatePayload = serialized;
            return false;
          }
          rollbackPayload = serialized;
          return true;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.rolledBack);
      for (final payload in [candidatePayload!, rollbackPayload!]) {
        final decoded = jsonDecode(payload) as Map;
        expect(decoded.containsKey('kingConfigRequestedCapabilities'), isFalse);
        expect(decoded.containsKey('kingConfigTransformationReport'), isFalse);
        expect(decoded.containsKey('kingConfigVerificationOutboundIndex'), isFalse);
        expect(decoded.containsKey('kingTrafficTransformationProfile'), isFalse);
      }
    });

    test('rejects invalid full-config composition without calling runtime', () async {
      var calls = 0;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: sourceConfig(),
        profile: const KingConfigTransformationProfile(
          rootSections: {'log': 'not-an-object'},
        ),
        applyToRuntime: (_) async {
          calls++;
          return true;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.rejected);
      expect(calls, 0);
    });

    test('rejects stale source fingerprint before touching runtime', () async {
      var calls = 0;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: sourceConfig(),
        profile: profile,
        expectedSourceFingerprint: 'stale-fingerprint',
        applyToRuntime: (_) async {
          calls++;
          return true;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.staleSource);
      expect(calls, 0);
    });

    test('restores previous config when runtime rejects candidate', () async {
      final source = sourceConfig();
      final calls = <String>[];
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (serialized) async {
          calls.add(serialized);
          return calls.length == 2;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.rolledBack);
      expect(calls, hasLength(2));
      expect(jsonDecode(calls.last), source);
      expect(result['rollbackSucceeded'], isTrue);
    });

    test('surfaces rollback failure instead of reporting success', () async {
      var calls = 0;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: sourceConfig(),
        profile: profile,
        applyToRuntime: (_) async {
          calls++;
          return false;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.rollbackFailed);
      expect(result['rollbackAttempted'], isTrue);
      expect(result['rollbackSucceeded'], isFalse);
      expect(calls, 2);
    });

    test('refuses rollback when active config fingerprint has changed', () async {
      final previous = jsonEncode(sourceConfig());
      final current = jsonEncode({
        ...sourceConfig(),
        'log': {'loglevel': 'debug'},
      });
      var calls = 0;
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: previous,
        currentSerializedConfig: current,
        expectedCurrentFingerprint: 'not-the-current-fingerprint',
        applyToRuntime: (_) async {
          calls++;
          return true;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.staleSource);
      expect(calls, 0);
    });

    test('applies a valid rollback snapshot only after fingerprint validation', () async {
      final previous = jsonEncode(sourceConfig());
      final current = jsonEncode({
        ...sourceConfig(),
        'log': {'loglevel': 'debug'},
      });
      String? restored;
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: previous,
        currentSerializedConfig: current,
        expectedCurrentFingerprint:
            KingConfigRuntimeTransaction.fingerprint(
              KingConfigProfileTransformationEngine.roundTrip(current),
            ),
        applyToRuntime: (serialized) async {
          restored = serialized;
          return true;
        },
      );
      expect(result['status'], KingConfigRuntimeTransaction.rolledBack);
      expect(jsonDecode(restored!), sourceConfig());
    });
  });

}
