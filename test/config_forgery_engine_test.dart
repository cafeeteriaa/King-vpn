import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';
import '../lib/king_forgery_remaining_components.dart';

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

  group('KING canonical 190-component inventory integrity', () {
    test('contains all 190 stable component IDs exactly once', () {
      final audit = KingUnifiedForgeryTrafficIdentityEngine.auditInventory();
      expect(audit['expectedComponentCount'], 190);
      expect(audit['actualComponentCount'], 190);
      expect(audit['uniqueIdCount'], 190);
      expect(audit['duplicateIds'], isEmpty);
      expect(audit['missingIds'], isEmpty);
      expect(audit['malformedRows'], isEmpty);
      expect(audit['valid'], isTrue);
      expect(audit['status'], 'INVENTORY_INTACT');
    });

    test('attaches inventory integrity to the 190-row runtime-aware report', () {
      final report = KingUnifiedForgeryTrafficIdentityEngine.inspect(
        sampleTlsConfig(),
      );
      expect(report['componentCount'], 190);
      expect(report['inventoryAudit']['valid'], isTrue);
      expect((report['components'] as List).length, 190);
      expect(report['runtimeTrafficVerified'], isFalse);
      expect(report['dpiBypassVerified'], isFalse);
    });
  });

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

    test('applies valid raw endpoint port strings', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(endpointPortRaw: '8443'),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.first['port'], 8443);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('applies valid raw CDN port strings to explicit CDN endpoints', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          cdnEndpointAddress: 'cdn.example.com',
          cdnEndpointPortRaw: '443',
        ),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.first['address'], 'cdn.example.com');
      expect(endpoints.first['port'], 443);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['CDN/Endpoint Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
    });

    test('rejects conflicting typed and raw endpoint ports atomically', () {
      final source = sampleTlsConfig();
      final before = jsonEncode(source['outbounds']);
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          endpointPort: 443,
          endpointPortRaw: '8443',
        ),
      );
      expect(jsonEncode(result['outbounds']), before);
      expect(KingConfigProfileTransformationEngine.reportFrom(result)
          ['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.invalid);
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

    test('reports a raw CDN port applied to an existing endpoint', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(cdnEndpointPortRaw: '9443'),
      );
      final endpoints = ((((result['outbounds'] as List).first as Map)
          ['settings'] as Map)['vnext'] as List).cast<Map>();
      expect(endpoints.first['port'], 9443);
      final report = KingConfigProfileTransformationEngine.reportFrom(result);
      expect(report['Port Configuration']['status'],
          KingConfigProfileTransformationEngine.applied);
      expect(report['CDN/Endpoint Configuration']['status'],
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

    test('rejects TLS overrides that conflict with an existing ECH identity', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          tlsParameters: {'minVersion': '1.2'},
        ),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
      final tls = ((((result['outbounds'] as List).first as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['minVersion'], isNull);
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
          'curvePreferences': ['X25519'],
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
      expect(tls['curvePreferences'], ['X25519']);
      expect(profile.toJson()['tlsParameters'], {
        'minVersion': '1.3',
        'curvePreferences': ['X25519'],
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
  });

  group('KING outbound network preferences', () {
    test('applies explicit source IP and target strategy to selected outbound', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          sourceIp: '192.0.2.10',
          routePreference: 'UseIPv4',
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      expect(outbound['sendThrough'], '192.0.2.10');
      expect(outbound['targetStrategy'], 'UseIPv4');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Outbound Network Preferences']?['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('rejects invalid source IP and unsupported target strategy atomically', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          sourceIp: 'not-an-ip',
          routePreference: 'PretendIPv4',
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      expect(outbound.containsKey('sendThrough'), isFalse);
      expect(outbound.containsKey('targetStrategy'), isFalse);
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Outbound Network Preferences']?['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
    });

    test('profile JSON round-trip preserves source and route preferences', () {
      final profile = KingConfigTransformationProfile.fromJson({
        'sourceIp': '2001:db8::10',
        'routePreference': 'ForceIPv6',
      });
      final restored = KingConfigTransformationProfile.fromJson(profile.toJson());
      expect(restored.sourceIp, '2001:db8::10');
      expect(restored.routePreference, 'ForceIPv6');
    });
  });


  group('KING 190-component transport and routing coverage', () {
    test('dual-stack route preference is mapped to the exact requested components', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(routePreference: 'UseIPv4v6'),
      );
      final requested = (result['kingConfigRequestedComponentIds'] as List)
          .cast<int>();
      expect(requested, containsAll([15, 25, 54, 174]));
      final outbound = (result['outbounds'] as List).first as Map;
      expect(outbound['targetStrategy'], 'UseIPv4v6');
    });

    test('QUIC and gRPC selections identify UDP and HTTP/2 transport components', () {
      final quic = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(transportNetwork: 'quic'),
      );
      final quicIds = (quic['kingConfigRequestedComponentIds'] as List)
          .cast<int>();
      expect(quicIds, containsAll([32, 33]));

      final grpc = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(transportNetwork: 'grpc'),
      );
      final grpcIds = (grpc['kingConfigRequestedComponentIds'] as List)
          .cast<int>();
      expect(grpcIds, containsAll([35, 38]));
    });

    test('implemented inventory remains disjoint and covers exactly 190 IDs', () {
      final catalog = KingUnifiedForgeryTrafficIdentityEngine.catalog;
      expect(catalog, hasLength(190));
      expect(catalog.map((row) => row['id']).toSet(), hasLength(190));
      for (final id in [15, 22, 25, 32, 35, 68, 69, 92, 93, 96, 105, 107, 108, 111, 112, 132, 155, 163, 174]) {
        final row = catalog.singleWhere((item) => item['id'] == id);
        expect(row['status'], KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
      }
    });
  });


  group('KING TLS supported-group configuration', () {
    test('validates and serializes explicit ECDHE curve preferences', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          tlsParameters: {
            'curvePreferences': ['X25519', 'CurveP256'],
          },
        ),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final tls = ((outbound['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['curvePreferences'], ['X25519', 'CurveP256']);
      final requested = (result['kingConfigRequestedComponentIds'] as List)
          .cast<int>();
      expect(requested, containsAll([9, 81]));
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['TLS/Certificate Security Parameters']?['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('rejects unknown or duplicate TLS curve identifiers', () {
      for (final curves in [
        ['UnknownCurve'],
        ['X25519', 'X25519'],
      ]) {
        final result = KingConfigProfileTransformationEngine.apply(
          sampleTlsConfig(),
          KingConfigTransformationProfile(
            tlsParameters: {'curvePreferences': curves},
          ),
        );
        final outbound = (result['outbounds'] as List).first as Map;
        final tls = ((outbound['streamSettings'] as Map)['tlsSettings'] as Map);
        expect(tls.containsKey('curvePreferences'), isFalse);
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['TLS/Certificate Security Parameters']?['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
      }
    });
  });


  test('TLS fingerprint selects and reports ClientHello profile components', () {
    final result = KingConfigProfileTransformationEngine.apply(
      sampleTlsConfig(),
      const KingConfigTransformationProfile(fingerprint: 'chrome'),
    );
    final requested = (result['kingConfigRequestedComponentIds'] as List)
        .cast<int>();
    expect(requested, containsAll([74, 75, 76]));
    final tls = (((result['outbounds'] as List).first as Map)
        ['streamSettings'] as Map)['tlsSettings'] as Map;
    expect(tls['fingerprint'], 'chrome');
  });


  group('KING DNS resolver schema compatibility', () {
    test('accepts documented h2c DNS-over-HTTPS request format without claiming encryption', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: ['h2c://dns.google/dns-query'],
        ),
      );
      final dns = result['dns'] as Map;
      expect(dns['servers'], contains('h2c://dns.google/dns-query'));
      final requested = (result['kingConfigRequestedComponentIds'] as List)
          .cast<int>();
      expect(requested, contains(57));
      expect(requested, isNot(contains(61)));
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['DNS Configuration/Substitution']?['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('accepts the documented FakeDNS resolver token', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(dnsServers: ['fakedns']),
      );
      expect((result['dns'] as Map)['servers'], contains('fakedns'));
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['DNS Configuration/Substitution']?['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('DNS URI scheme matching is case-insensitive for HTTPS path rules', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(
          dnsServers: ['HTTPS://dns.google/dns-query'],
        ),
      );
      expect(
        (result['dns'] as Map)['servers'],
        contains('HTTPS://dns.google/dns-query'),
      );
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['DNS Configuration/Substitution']?['status'],
        KingConfigProfileTransformationEngine.applied,
      );
    });

    test('rejects h2c without a DNS query path and malformed FakeDNS variants', () {
      for (final server in ['h2c://dns.google', 'fakedns://resolver']) {
        final result = KingConfigProfileTransformationEngine.apply(
          sampleTlsConfig(),
          KingConfigTransformationProfile(dnsServers: [server]),
        );
        expect(
          KingConfigProfileTransformationEngine.reportFrom(result)
              ['DNS Configuration/Substitution']?['status'],
          KingConfigProfileTransformationEngine.invalid,
        );
      }
    });
  });


  test('scoped DNS resolver URIs contribute resolver and protocol component IDs', () {
    final result = KingConfigProfileTransformationEngine.apply(
      sampleTlsConfig(),
      const KingConfigTransformationProfile(
        dnsServerRules: [
          {
            'address': 'h2c://dns.google/dns-query',
            'domains': ['domain:example.com'],
          },
          {
            'address': 'quic+local://dns.adguard.com',
            'domains': ['domain:example.net'],
          },
        ],
      ),
    );
    final requested = (result['kingConfigRequestedComponentIds'] as List)
        .cast<int>();
    expect(requested, containsAll([56, 57, 59, 61, 70]));
    expect(requested, contains(61));
    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['DNS Configuration/Substitution']?['status'],
      KingConfigProfileTransformationEngine.applied,
    );
  });

  test('catalog binds executable transport and protocol profiles to their real adapters', () {
    final result = KingConfigProfileTransformationEngine.apply(
      sampleTlsConfig(),
      const KingConfigTransformationProfile(
        transportProfile: 'ws',
        protocolProfile: 'vless',
      ),
    );
    final report = KingConfigProfileTransformationEngine.reportFrom(result);
    expect(report['Transport Compatibility']?['status'],
        KingConfigProfileTransformationEngine.supported);
    expect(report['Protocol Compatibility']?['status'],
        KingConfigProfileTransformationEngine.supported);

    final inventory = KingUnifiedForgeryTrafficIdentityEngine.inspect(result);
    final components = {
      for (final row in inventory['components'] as List)
        row['id'] as int: row,
    };
    for (final id in [147, 148]) {
      expect(components[id]?['status'],
          KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
      expect(components[id]?['requested'], isTrue);
      expect(components[id]?['configStatus'],
          KingConfigProfileTransformationEngine.supported);
    }
    expect(components[147]?['adapter'], 'Transport Compatibility');
    expect(components[148]?['adapter'], 'Protocol Compatibility');
  });

  group('KING traffic consistency and anomaly analysis', () {
    test('named traffic profile reports clean structural consistency without runtime claims', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(trafficProfile: 'chrome'),
      );
      final inventory = KingUnifiedForgeryTrafficIdentityEngine.inspect(result);
      final components = {
        for (final row in inventory['components'] as List)
          row['id'] as int: row,
      };
      expect(components[149]?['status'],
          KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
      expect(components[150]?['status'],
          KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
      expect(components[149]?['requested'], isTrue);
      expect(components[150]?['requested'], isTrue);
      expect(components[149]?['configStatus'], 'CONSISTENT');
      expect(components[150]?['configStatus'], 'CLEAN');
      expect(components[149]?['runtimeVerified'], isFalse);
      expect(inventory['structuralInspectorCoverage'], 190);
      expect(inventory['all190CanonicalIdsInspected'], isTrue);
      expect(inventory['runtimeTrafficVerified'], isFalse);
      expect(inventory['dpiBypassVerified'], isFalse);
    });

    test('detects duplicate Host headers and inactive TLS settings', () {
      final result = KingConfigProfileTransformationEngine.apply(
        sampleTlsConfig(),
        const KingConfigTransformationProfile(trafficProfile: 'chrome'),
      );
      final outbound = (result['outbounds'] as List).first as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['security'] = 'none';
      final ws = stream['wsSettings'] as Map;
      final headers = ws['headers'] as Map;
      headers['host'] = 'other.example.com';

      final inventory = KingUnifiedForgeryTrafficIdentityEngine.inspect(result);
      final components = {
        for (final row in inventory['components'] as List)
          row['id'] as int: row,
      };
      expect(components[149]?['configStatus'], 'INCONSISTENT');
      expect(components[150]?['configStatus'], 'ANOMALIES_FOUND');
      final findings = components[150]?['configDetail'] as List;
      expect(findings.map((item) => item['code']),
          containsAll(['duplicate_host_header', 'inactive_tls_settings']));
    });

    test('detects missing TLS settings and invalid TLS version ranges', () {
      final config = sampleTlsConfig();
      final stream = ((config['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream['tlsSettings'] = {'serverName': 'edge.example.test', 'minVersion': '1.3', 'maxVersion': '1.2'};
      final findings = (KingTrafficConsistencyAnalyzer.analyze(config)['consistency']?['findings'] as List).cast<Map>();
      expect(findings.map((item) => item['code']), contains('inverted_tls_version_range'));

      stream.remove('tlsSettings');
      final missing = (KingTrafficConsistencyAnalyzer.analyze(config)['consistency']?['findings'] as List).cast<Map>();
      expect(missing.map((item) => item['code']), contains('missing_tls_settings'));
    });

    test('validates required REALITY client fields and short ID encoding', () {
      final config = sampleTlsConfig();
      final stream = ((config['outbounds'] as List).first as Map)['streamSettings'] as Map;
      stream['security'] = 'reality';
      stream['realitySettings'] = {
        'serverName': 'not a hostname',
        'publicKey': '',
        'shortId': 'xyz',
      };
      final findings = (KingTrafficConsistencyAnalyzer.analyze(config)['consistency']?['findings'] as List).cast<Map>();
      expect(findings.map((item) => item['code']), containsAll([
        'invalid_reality_server_name',
        'missing_reality_public_key',
        'invalid_reality_short_id',
      ]));
    });

    test('keeps ECH restricted to TLS 1.3 in static consistency checks', () {
      final config = sampleTlsConfig();
      final stream = ((config['outbounds'] as List).first as Map)['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      tls['echConfigList'] = 'AQID';
      tls['maxVersion'] = '1.2';
      final findings = (KingTrafficConsistencyAnalyzer.analyze(config)['consistency']?['findings'] as List).cast<Map>();
      expect(findings.map((item) => item['code']), contains('ech_tls_version_conflict'));
    });

    test('reports missing outbound data as an invalid consistency result', () {
      final result = KingTrafficConsistencyAnalyzer.analyze({'outbounds': []});
      expect(result['consistency']?['status'], 'INCONSISTENT');
      expect(result['anomalyDetection']?['status'], 'ANOMALIES_FOUND');
    });
  });


  group('KING runtime-only structural evidence boundaries', () {
    test('DNS and endpoint measurement components cannot be inferred from config keys', () {
      final config = sampleTlsConfig();
      config['dns'] = {
        'servers': ['https://dns.example.test/dns-query'],
        'latency': 1,
        'availability': true,
      };
      config['endpointProbe'] = {'latency': 1, 'status': 200};
      final report = KingForgeryRemainingComponentAnalyzer.analyze(config);
      final rows = (report['components'] as List).cast<Map>();
      for (final id in [68, 69, 155, 163]) {
        final row = rows.firstWhere((item) => item['id'] == id);
        expect(row['status'], 'NEEDS_RUNTIME_EVIDENCE', reason: 'component $id');
        expect(row['runtimeVerified'], isFalse);
      }
    });
  });

  group('KING multi-outbound structural aggregation', () {
    test('inspects every proxy outbound without promoting structure to runtime proof', () {
      final config = sampleTlsConfig();
      final second = Map<String, dynamic>.from(config['outbounds'][0] as Map);
      second['tag'] = 'proxy-secondary';
      second['streamSettings'] = {
        'network': 'grpc',
        'security': 'tls',
        'grpcSettings': {'serviceName': 'secondary-service'},
        'tlsSettings': {'serverName': 'secondary.example.com'},
      };
      config['outbounds'] = [
        config['outbounds'][0],
        second,
        {'tag': 'direct', 'protocol': 'freedom'},
      ];
      final before = jsonEncode(config);

      final report = KingForgeryRemainingComponentAnalyzer.analyzeAllOutbounds(config);
      final components = (report['components'] as List).cast<Map>();
      final protocol = components.firstWhere((row) => row['id'] == 1);
      final grpc = components.firstWhere((row) => row['id'] == 113);

      expect(report['proxyOutboundCount'], 2);
      expect(report['perOutbound'], hasLength(2));
      expect(protocol['structuralEvidence'], isTrue);
      expect(grpc['structuralEvidence'], isTrue);
      expect(grpc['matchedOutboundIndexes'], contains(1));
      expect(grpc['runtimeVerified'], isFalse);
      expect(report['runtimeTrafficVerified'], isFalse);
      expect(report['dpiBypassVerified'], isFalse);
      expect(jsonEncode(config), before);
    });
  });

  group('KING 190-component evidence inventory', () {
    test('audits every component into exactly one explicit readiness state', () {
      final audit = KingUnifiedForgeryTrafficIdentityEngine.auditInventory();

      expect(audit['valid'], isTrue);
      expect(audit['status'], 'INVENTORY_INTACT');
      expect(audit['expectedComponentCount'], 190);
      expect(audit['actualComponentCount'], 190);
      expect(audit['uniqueIdCount'], 190);
      expect(audit['statusPartitionValid'], isTrue);
      expect(audit['statusAssignmentPartitionValid'], isTrue);
      expect(audit['overlappingStatusIds'], isEmpty);
      expect(audit['unassignedStatusIds'], isEmpty);
      expect(audit['outOfRangeStatusIds'], isEmpty);
      expect(audit['statusAssignmentCounts'], {
        'IMPLEMENTED': 111,
        'UNAVAILABLE': 0,
        'PLANNED': 79,
      });
      expect(audit['statusTotal'], 190);
      expect(audit['invalidStatusRows'], isEmpty);
      expect(audit['duplicateIds'], isEmpty);
      expect(audit['missingIds'], isEmpty);
      expect(audit['malformedRows'], isEmpty);
      expect(audit['statusCounts'], {
        'IMPLEMENTED': 111,
        'TESTED': 0,
        'VERIFIED': 0,
        'UNAVAILABLE': 0,
        'PLANNED': 79,
      });
    });

    test('keeps all component IDs unique and refuses unsupported runtime claims', () {
      final inventory = KingUnifiedForgeryTrafficIdentityEngine.inspect(
        sampleTlsConfig(),
      );
      final rows = (inventory['components'] as List).cast<Map>();
      final ids = rows.map((row) => row['id'] as int).toList();

      expect(inventory['componentCount'], 190);
      expect(inventory['structuralComponentCoverageCount'], 190);
      expect(inventory['all190ComponentsAccountedFor'], isTrue);
      expect(inventory['structurallyInspectedComponentCount'], 190);
      expect(inventory['structurallyUnassessedComponentCount'], 0);
      expect(rows, hasLength(190));
      expect(ids.toSet(), hasLength(190));
      expect(ids, unorderedEquals(List<int>.generate(190, (index) => index + 1)));
      expect(inventory['runtimeTrafficVerified'], isFalse);
      expect(inventory['dpiBypassVerified'], isFalse);
      expect(rows.every((row) => row['runtimeVerified'] == false), isTrue);
      expect(rows.any((row) =>
          row['status'] == KingUnifiedForgeryTrafficIdentityEngine.statusTested),
          isFalse);
      expect(rows.any((row) =>
          row['status'] == KingUnifiedForgeryTrafficIdentityEngine.statusVerified),
          isFalse);

      final byId = {for (final row in rows) row['id'] as int: row};
      for (final id in [181, 182, 188, 189, 190]) {
        expect(byId[id]?['status'],
            KingUnifiedForgeryTrafficIdentityEngine.statusImplemented);
        expect(byId[id]?['runtimeVerified'], isFalse);
      }
    });
  });

}
