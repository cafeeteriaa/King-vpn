import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import '../lib/main.dart' as app;
import '../lib/config_forgery_engine.dart' as appCfg;

app.Server _tlsWsServer() => app.Server(
      'vless://00000000-0000-0000-0000-000000000001@example.com:443'
      '?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws',
      'DPI engine test',
      'example.com',
      443,
    )
      ..tls = true
      ..net = 'ws';

app.Server _tlsHttpUpgradeServer() => app.Server(
      'vless://00000000-0000-0000-0000-000000000001@example.com:443'
      '?encryption=none&security=tls&sni=example.com&type=httpupgrade&host=example.com&path=%2F',
      'DPI HTTPUpgrade test',
      'example.com',
      443,
    )
      ..tls = true
      ..net = 'httpupgrade';

app.Server _tlsWsNoSniServer() => app.Server(
      'vless://00000000-0000-0000-0000-000000000001@example.com:443'
      '?encryption=none&security=tls&type=ws&host=example.com&path=%2Fws',
      'DPI ECH fallback test',
      'example.com',
      443,
    )
      ..tls = true
      ..net = 'ws';

app.Server _cdnTlsWsServer() => app.Server(
      'vless://00000000-0000-0000-0000-000000000001@edge.example.workers.dev:443'
      '?encryption=none&security=tls&sni=edge.example.workers.dev&type=ws&host=edge.example.workers.dev&path=%2Fws',
      'DPI CDN test',
      'edge.example.workers.dev',
      443,
    )
      ..tls = true
      ..net = 'ws';

Map<String, dynamic> _cdnTlsConfig() => <String, dynamic>{
      'outbounds': <dynamic>[
        <String, dynamic>{
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': <String, dynamic>{},
          'streamSettings': <String, dynamic>{
            'network': 'ws',
            'security': 'tls',
            'tlsSettings': <String, dynamic>{'serverName': 'edge.example.workers.dev'},
            'sockopt': <String, dynamic>{},
          },
        },
      ],
    };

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

Map<String, dynamic> _tlsTcpConfig() {
  final config = _tlsConfig();
  final stream = (config['outbounds'] as List).first['streamSettings'] as Map;
  stream['network'] = 'tcp';
  return config;
}

void main() {
  group('KING DPI and transformation engines', () {
    final server = _tlsWsServer();

    test('generated matrix includes clean no-fingerprint and no-fragment profile variants', () {
      final before = app.KingDpiIntelligenceEngine.variantCount;
      final added = app.natGrow(5000);
      final after = app.KingDpiIntelligenceEngine.variantCount;
      expect(added, greaterThan(0));
      expect(after, before + added);

      final names = app.KingDpiIntelligenceEngine.variantNames;
      final cleanProfileIndexes = <int>[];
      for (var index = before; index < after; index++) {
        final details = app.KingDpiIntelligenceEngine.inspect(_tlsWsServer(), index);
        if (details['fragment'] == false &&
            details['fingerprint'] == false &&
            (details['transformations'] as List).contains('traffic_profile')) {
          cleanProfileIndexes.add(index);
        }
      }
      expect(
        cleanProfileIndexes,
        isNotEmpty,
        reason: 'generated profiles must not force TLS fragmentation or a fingerprint',
      );
    });

    test('generated DPI strategy pool grows dynamically and exposes named traffic profiles', () {
      final before = app.KingDpiIntelligenceEngine.variantCount;
      final added = app.natGrow(64);
      final after = app.KingDpiIntelligenceEngine.variantCount;
      expect(added, greaterThan(0));
      expect(after, before + added);
      final names = app.KingDpiIntelligenceEngine.variantNames;
      expect(names, hasLength(after));
      final profileIndex = names.indexWhere((name) =>
          name.contains('Traffic:tls-chrome'));
      expect(profileIndex, greaterThan(0));
      final profile = app.KingDpiIntelligenceEngine.inspect(server, profileIndex);
      expect(profile['transformations'], contains('traffic_profile'));
    });

    test('named traffic profiles apply concrete Xray defaults through the runtime path', () {
      app.natGrow(64);
      final names = app.KingDpiIntelligenceEngine.variantNames;

      int profileVariant(String name) {
        final index = names.indexOf('Traffic:$name');
        expect(index, greaterThan(0), reason: 'missing generated profile $name');
        return index;
      }

      Map<String, dynamic> proxyFrom(String json) {
        final root = jsonDecode(json) as Map<String, dynamic>;
        return (root['outbounds'] as List<dynamic>)
            .whereType<Map>()
            .cast<Map<String, dynamic>>()
            .firstWhere((item) => item['tag'] == 'proxy');
      }

      final input = jsonEncode(_tlsConfig());
      final chrome = app.KingTrafficTransformationEngine.applyRuntimeProfile(
        input, server, profileVariant('tls-chrome'),
      );
      final chromeProxy = proxyFrom(chrome);
      final chromeTls =
          ((chromeProxy['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(chromeTls['fingerprint'], 'chrome');

      final modernAlpn = app.KingTrafficTransformationEngine.applyRuntimeProfile(
        input, server, profileVariant('alpn-modern'),
      );
      final alpnProxy = proxyFrom(modernAlpn);
      final alpnTls =
          ((alpnProxy['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(alpnTls['alpn'], <String>['h2', 'http/1.1']);

      final cloudflareDoh =
          app.KingTrafficTransformationEngine.applyRuntimeProfile(
        input, server, profileVariant('doh-cloudflare'),
      );
      final dns = (jsonDecode(cloudflareDoh) as Map<String, dynamic>)['dns'] as Map;
      expect(
        (dns['servers'] as List<dynamic>),
        contains('https+local://1.1.1.1/dns-query'),
      );

      final tinyFragment =
          app.KingTrafficTransformationEngine.applyRuntimeProfile(
        input, server, profileVariant('fragment-tiny'),
      );
      final fragmentRoot = jsonDecode(tinyFragment) as Map<String, dynamic>;
      final fragmentOutbounds = fragmentRoot['outbounds'] as List<dynamic>;
      expect(
        fragmentOutbounds.whereType<Map>().any((item) {
          if (item['protocol'] != 'freedom') return false;
          final settings = item['settings'];
          return settings is Map && settings['fragment'] is Map &&
              (settings['fragment'] as Map)['length'] == '1-5';
        }),
        isTrue,
      );
      expect(jsonDecode(input), isA<Map<String, dynamic>>());
    });

    test('all named traffic presets report applied only after concrete config serialization', () {
      const presets = <String>[
        'tls-chrome', 'tls-firefox', 'tls-safari', 'tls-edge',
        'tls-android', 'tls-ios', 'tls-randomized',
        'hello-golang', 'hello-chrome', 'hello-firefox', 'hello-safari',
        'hello-ios', 'hello-android', 'hello-edge', 'hello-360', 'hello-qq',
        'hello-randomized', 'hello-randomized-alpn',
        'hello-randomized-noalpn', 'randomized-noalpn', 'fp-random',
        'fp-qq', 'fp-360', 'alpn-h2', 'alpn-http11', 'alpn-modern',
        'fragment-small', 'fragment-medium', 'fragment-tiny',
        'fragment-multi-packet', 'fragment-20-50', 'fragment-slow',
        'fragment-coarse', 'fragment-1-2-packets', 'fp-chrome-fragment',
        'fp-firefox-fragment-tiny', 'fp-randomized-fragment-medium',
        'fp-ios-fragment', 'alpn-h2-fragment', 'fp-chrome-alpn-modern',
        'doh-cloudflare', 'doh-google', 'doh-quad9',
        'doh-cloudflare-fragment',
      ];

      for (final name in presets) {
        final source = (name == 'alpn-h2' || name == 'alpn-h2-fragment')
            ? _tlsTcpConfig()
            : _tlsConfig();
        final result = appCfg.KingConfigProfileTransformationEngine.apply(
          source,
          appCfg.KingConfigTransformationProfile(trafficProfile: name),
        );
        final report =
            result['kingConfigTransformationReport'] as Map<String, dynamic>;
        final presetStatus =
            report['Traffic Transformation Profiles'] as Map<String, dynamic>;
        expect(
          presetStatus['status'],
          'APPLIED',
          reason: 'preset $name did not serialize its concrete settings',
        );
      }

      final explicitOverride =
          appCfg.KingConfigProfileTransformationEngine.apply(
        _tlsConfig(),
        const appCfg.KingConfigTransformationProfile(
          trafficProfile: 'tls-chrome',
          fingerprint: 'firefox',
        ),
      );
      final tls = ((explicitOverride['outbounds'] as List<dynamic>)[0]
          as Map)['streamSettings']['tlsSettings'] as Map;
      expect(tls['fingerprint'], 'firefox');

      final unknown = appCfg.KingConfigProfileTransformationEngine.apply(
        _tlsConfig(),
        const appCfg.KingConfigTransformationProfile(
          trafficProfile: 'not-a-real-profile',
        ),
      );
      final unknownReport =
          unknown['kingConfigTransformationReport'] as Map<String, dynamic>;
      expect(
        (unknownReport['Traffic Transformation Profiles'] as Map)['status'],
        'UNSUPPORTED',
      );
    });

    test('Hello fingerprint presets serialize their exact supported Xray identifiers', () {
      const expected = <String, String>{
        'hello-golang': 'hellogolang',
        'hello-chrome': 'hellochrome',
        'hello-firefox': 'hellofirefox',
        'hello-safari': 'hellosafari',
        'hello-ios': 'helloios',
        'hello-android': 'helloandroid',
        'hello-edge': 'helloedge',
        'hello-360': 'hello360',
        'hello-qq': 'helloqq',
        'hello-randomized': 'hellorandomized',
        'hello-randomized-alpn': 'hellorandomizedalpn',
        'hello-randomized-noalpn': 'hellorandomizednoalpn',
        'randomized-noalpn': 'randomizednoalpn',
      };

      for (final entry in expected.entries) {
        final output = appCfg.KingConfigProfileTransformationEngine.apply(
          _tlsConfig(),
          appCfg.KingConfigTransformationProfile(trafficProfile: entry.key),
        );
        final outbounds = output['outbounds'] as List<dynamic>;
        final stream = (outbounds.first as Map)['streamSettings'] as Map;
        final tls = stream['tlsSettings'] as Map;
        expect(
          tls['fingerprint'],
          entry.value,
          reason: '${entry.key} must serialize ${entry.value}, not metadata only',
        );
      }
    });

    test('every named traffic preset traverses the complete Xray runtime adapter', () {
      app.natGrow(64);
      final names = app.KingDpiIntelligenceEngine.variantNames;
      const presets = <String>[
        'tls-chrome', 'tls-firefox', 'tls-safari', 'tls-edge',
        'tls-android', 'tls-ios', 'tls-randomized',
        'hello-golang', 'hello-chrome', 'hello-firefox', 'hello-safari',
        'hello-ios', 'hello-android', 'hello-edge', 'hello-360', 'hello-qq',
        'hello-randomized', 'hello-randomized-alpn',
        'hello-randomized-noalpn', 'randomized-noalpn', 'fp-random',
        'fp-qq', 'fp-360', 'alpn-h2', 'alpn-http11', 'alpn-modern',
        'fragment-small', 'fragment-medium', 'fragment-tiny',
        'fragment-multi-packet', 'fragment-20-50', 'fragment-slow',
        'fragment-coarse', 'fragment-1-2-packets', 'fp-chrome-fragment',
        'fp-firefox-fragment-tiny', 'fp-randomized-fragment-medium',
        'fp-ios-fragment', 'alpn-h2-fragment', 'fp-chrome-alpn-modern',
        'doh-cloudflare', 'doh-google', 'doh-quad9',
        'doh-cloudflare-fragment',
      ];

      for (final name in presets) {
        final index = names.indexOf('Traffic:$name');
        expect(index, greaterThan(0), reason: 'missing runtime variant $name');
        final output = app.KingTrafficTransformationEngine.applyRuntimeProfile(
          jsonEncode(_tlsConfig()), server, index,
        );
        expect(
          app.KingXrayConfigCompatibilityEngine.isCompatible(output),
          isTrue,
          reason: 'runtime output for $name is not Xray-compatible',
        );
        final decoded = jsonDecode(output) as Map<String, dynamic>;
        expect(decoded.containsKey('kingConfigTransformationReport'), isFalse);
        expect(decoded.containsKey('kingConfigRequestedCapabilities'), isFalse);
        expect(decoded.containsKey('kingTrafficTransformationProfile'), isFalse);
      }
    });

    test('generated DPI traversal resumes deterministically across batches', () {
      final before = app.KingDpiIntelligenceEngine.variantCount;
      final first = app.natGrow(32);
      final middle = app.KingDpiIntelligenceEngine.variantCount;
      final second = app.natGrow(32);
      final after = app.KingDpiIntelligenceEngine.variantCount;
      expect(first, greaterThan(0));
      expect(second, greaterThan(0));
      expect(middle, before + first);
      expect(after, middle + second);
      expect(app.KingDpiIntelligenceEngine.variantNames, hasLength(after));
    });

    test('DPI generator exposes the full validated TCP keep-alive interval domain', () {
      // Xray's tcpKeepAliveInterval validator accepts 0..86400. The generator
      // reserves zero for the no-override slot and traverses every positive
      // valid second, rather than silently stopping at the former 30s subset.
      expect(app.natGrow(64), greaterThan(0));
      final names = app.KingDpiIntelligenceEngine.variantNames;
      final keepAliveValues = names
          .map((name) => RegExp(r'KeepAlive(\d+)').firstMatch(name))
          .whereType<RegExpMatch>()
          .map((match) => int.parse(match.group(1)!));
      expect(keepAliveValues.any((seconds) => seconds > 30), isTrue,
          reason: 'large valid keep-alive values must be reachable in the first generation batch');
      expect(app.KingDpiIntelligenceEngine.variantCount, names.length);
    });

    test('dynamic DPI matrix generates mux, noise, early-data and MSS combinations', () {
      final added = app.natGrow(50000);
      expect(added, greaterThan(0));
      final names = app.KingDpiIntelligenceEngine.variantNames;
      expect(names.any((name) => name.contains('fp=') && name.contains('Mux')), isTrue);
      expect(names.any((name) => name.contains('fp=') && name.contains('Noise')), isTrue);
      expect(names.any((name) => name.contains('fp=') && name.contains('ED')), isTrue);
      expect(names.any((name) => name.contains('fp=') && name.contains('MSS')), isTrue);
    });

    test('complete compatible strategy matrix retains all legacy families', () {
      final names = app.KingDpiIntelligenceEngine.variantNames;
      expect(names, contains('fp=android'));
      expect(names, contains('Fragment ریز و کند'));
      expect(names, contains('fp=chrome'));
      expect(names, contains('alpn=h2'));
      expect(
        names.where((name) => name.contains('Fragment') && name.contains('fp=')).length,
        greaterThan(50),
      );
      expect(app.KingDpiIntelligenceEngine.variantCount, names.length);
    });


    test('HTTP/2-only ALPN is rejected for WebSocket and HTTPUpgrade', () {
      var h2Variant = -1;
      var mixedVariant = -1;
      for (var variant = 1; variant < 1000; variant++) {
        final info = app.KingDpiIntelligenceEngine.inspect(server, variant);
        if (info['name'] == 'alpn=h2') h2Variant = variant;
        if (info['name'] == 'alpn=h2,http/1.1') mixedVariant = variant;
        if (h2Variant > 0 && mixedVariant > 0) break;
      }
      expect(h2Variant, greaterThan(0));
      expect(mixedVariant, greaterThan(0));

      for (final upgradeServer in <app.Server>[
        server,
        _tlsHttpUpgradeServer(),
      ]) {
        final blocked =
            app.KingDpiIntelligenceEngine.inspect(upgradeServer, h2Variant);
        expect(blocked['supported'], isFalse);
        expect(
          blocked['reasons'],
          contains('alpn_h2_incompatible_with_upgrade_transport'),
        );
        final blockedConfig = _tlsConfig();
        (blockedConfig['outbounds'][0]['streamSettings'] as Map)['network'] =
            upgradeServer.net;
        final blockedJson = jsonEncode(blockedConfig);
        expect(
          app.KingTrafficTransformationEngine.apply(
            blockedJson, upgradeServer, h2Variant,
          ),
          blockedJson,
        );
        expect(
          app.KingDpiIntelligenceEngine.supports(upgradeServer, mixedVariant),
          isTrue,
        );
      }
    });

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

    test('proxy chaining refuses to overwrite either existing dialer chain', () {
      final exitWithChain = _tlsConfig();
      final relay = _tlsConfig();
      final exitProxy = (exitWithChain['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      ((exitProxy['streamSettings'] as Map)['sockopt'] as Map)
          ['dialerProxy'] = 'existing-exit-hop';
      expect(
        app.natChainCfg(jsonEncode(exitWithChain), jsonEncode(relay)),
        isNull,
      );

      final cleanExit = _tlsConfig();
      final relayWithChain = _tlsConfig();
      final relayProxy = (relayWithChain['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      ((relayProxy['streamSettings'] as Map)['sockopt'] as Map)
          ['dialerProxy'] = 'existing-relay-hop';
      expect(
        app.natChainCfg(jsonEncode(cleanExit), jsonEncode(relayWithChain)),
        isNull,
      );
    });

    test('proxy chaining refuses malformed sockopt instead of replacing it', () {
      final exit = _tlsConfig();
      final relay = _tlsConfig();
      final exitProxy = (exit['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      (exitProxy['streamSettings'] as Map)['sockopt'] = 'not-a-map';
      expect(app.natChainCfg(jsonEncode(exit), jsonEncode(relay)), isNull);
    });

    test('proxy chaining refuses malformed stream settings', () {
      final exit = _tlsConfig();
      final relay = _tlsConfig();
      final exitProxy = (exit['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      exitProxy['streamSettings'] = 'not-a-map';
      expect(app.natChainCfg(jsonEncode(exit), jsonEncode(relay)), isNull);
    });

    test('proxy chaining allocates a unique relay hop tag', () {
      final exit = _tlsConfig();
      final relay = _tlsConfig();
      final callerOutbound = <String, dynamic>{
        'tag': 'relay-hop',
        'protocol': 'freedom',
        'settings': <String, dynamic>{'domainStrategy': 'UseIPv4'},
      };
      (exit['outbounds'] as List<dynamic>).add(callerOutbound);
      final output = app.natChainCfg(jsonEncode(exit), jsonEncode(relay));
      expect(output, isNotNull);
      final chained = jsonDecode(output!) as Map<String, dynamic>;
      final outbounds = chained['outbounds'] as List<dynamic>;
      final preserved = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'relay-hop',
      );
      expect(preserved['settings'], <String, dynamic>{'domainStrategy': 'UseIPv4'});
      final generated = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'relay-hop-1',
      );
      expect(generated['protocol'], 'vless');
      final proxy = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'proxy',
      );
      final sockopt = ((proxy['streamSettings'] as Map)['sockopt'] as Map);
      expect(sockopt['dialerProxy'], 'relay-hop-1');
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(output),
        isEmpty,
      );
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

    test('fragment engine preserves an existing outbound dialer chain', () {
      final config = _tlsConfig();
      final proxy = (config['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final stream = proxy['streamSettings'] as Map;
      stream['sockopt'] = <String, dynamic>{
        'dialerProxy': 'owner-relay-hop',
        'tcpNoDelay': true,
      };
      final input = jsonEncode(config);
      final output = app.KingFragmentEngine.apply(input, server, 2);
      expect(output, input);
      final unchanged = jsonDecode(output) as Map<String, dynamic>;
      final unchangedProxy = (unchanged['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final unchangedSockopt =
          ((unchangedProxy['streamSettings'] as Map)['sockopt'] as Map);
      expect(unchangedSockopt['dialerProxy'], 'owner-relay-hop');
      expect(unchangedSockopt['tcpNoDelay'], isTrue);
      expect(
        (unchanged['outbounds'] as List<dynamic>)
            .whereType<Map>()
            .where((item) => item['protocol'] == 'freedom')
            .length,
        0,
      );
    });

    test('fragment engine preserves a caller-owned frag-out outbound on tag collision', () {
      final config = _tlsConfig();
      final callerOutbound = <String, dynamic>{
        'tag': 'frag-out',
        'protocol': 'freedom',
        'settings': <String, dynamic>{'domainStrategy': 'UseIPv4'},
      };
      (config['outbounds'] as List<dynamic>).add(callerOutbound);
      final output = jsonDecode(
        app.KingFragmentEngine.apply(jsonEncode(config), server, 2),
      ) as Map<String, dynamic>;
      final outbounds = output['outbounds'] as List<dynamic>;
      final preserved = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'frag-out',
      );
      expect(preserved['settings'], <String, dynamic>{'domainStrategy': 'UseIPv4'});
      final generated = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'frag-out-1',
      );
      expect((generated['settings'] as Map).containsKey('fragment'), isTrue);
      final proxy = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'proxy',
      );
      final sockopt = ((proxy['streamSettings'] as Map)['sockopt'] as Map);
      expect(sockopt['dialerProxy'], 'frag-out-1');
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(output)),
        isEmpty,
      );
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

    test('CDN-only SNI and port transforms reject ordinary TLS WebSocket hosts', () {
      expect(app.KingDpiIntelligenceEngine.supports(server, 50), isFalse);
      expect(app.KingDpiIntelligenceEngine.supports(server, 10), isFalse);
      final input = jsonEncode(_tlsConfig());
      expect(
        app.KingTrafficTransformationEngine.apply(input, server, 50),
        input,
      );
    });

    test('SNI camouflage pins the original certificate identity', () {
      final cdnServer = _cdnTlsWsServer();
      final input = jsonEncode(_cdnTlsConfig());
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(input, cdnServer, 50),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final tls = ((proxy['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['serverName'], isNot('edge.example.workers.dev'));
      expect(tls['verifyPeerCertByName'], 'edge.example.workers.dev');
      expect(tls.containsKey('allowInsecure'), isFalse);
    });

    test('DPI selects the explicitly tagged primary proxy in multi-hop configs', () {
      final cdnServer = _cdnTlsWsServer();
      final config = _cdnTlsConfig();
      final auxiliary = Map<String, dynamic>.from(config['outbounds'][0] as Map)
        ..['tag'] = 'auxiliary-proxy';
      (config['outbounds'] as List<dynamic>).insert(0, auxiliary);
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(jsonEncode(config), cdnServer, 50),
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
      expect(primaryTls['serverName'], isNot('edge.example.workers.dev'));
      expect(primaryTls['verifyPeerCertByName'], 'edge.example.workers.dev');
      expect(auxiliaryTls['serverName'], 'edge.example.workers.dev');
      expect(auxiliaryTls.containsKey('verifyPeerCertByName'), isFalse);
    });

    test('base camouflage preserves explicit certificate identity allowlists', () {
      final cdnServer = _cdnTlsWsServer();
      for (final identity in [
        'pinned.example.net,backup.example.net',
        '192.0.2.10',
      ]) {
        final config = _cdnTlsConfig();
        final tls = config['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
        tls['verifyPeerCertByName'] = identity;
        final output = jsonDecode(
          app.KingNetworkIdentityCamouflageEngine.applyConfig(
            jsonEncode(config),
            cdnServer,
          ),
        ) as Map<String, dynamic>;
        final proxy = (output['outbounds'] as List<dynamic>)
            .whereType<Map>()
            .firstWhere((item) => item['tag'] == 'proxy');
        final actualTls = ((proxy['streamSettings'] as Map)['tlsSettings'] as Map);
        expect(actualTls['verifyPeerCertByName'], identity);
        expect(actualTls['serverName'], 'edge.example.workers.dev');
      }
    });

    test('SNI camouflage never overwrites an explicit certificate identity', () {
      final cdnServer = _cdnTlsWsServer();
      final conflicting = _cdnTlsConfig();
      final conflictingTls =
          conflicting['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      conflictingTls['verifyPeerCertByName'] = 'pinned.example.net';
      final conflictingInput = jsonEncode(conflicting);
      expect(
        app.KingTrafficTransformationEngine.apply(
          conflictingInput, cdnServer, 50,
        ),
        conflictingInput,
      );

      final compatible = _cdnTlsConfig();
      final compatibleTls =
          compatible['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      compatibleTls['verifyPeerCertByName'] =
          'edge.example.workers.dev,backup.example.com';
      final compatibleOutput = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(compatible), cdnServer, 50,
        ),
      ) as Map<String, dynamic>;
      final primary = (compatibleOutput['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final tls = ((primary['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['serverName'], isNot('edge.example.workers.dev'));
      expect(
        tls['verifyPeerCertByName'],
        'edge.example.workers.dev,backup.example.com',
      );
    });

    test('SNI camouflage leaves auxiliary TLS outbounds unchanged', () {
      final cdnServer = _cdnTlsWsServer();
      final config = _cdnTlsConfig();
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
        app.KingTrafficTransformationEngine.apply(jsonEncode(config), cdnServer, 50),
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

    test('DNS-over-HTTPS transformation adds resilient resolver fallbacks', () {
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(_tlsConfig()), server, 35,
        ),
      ) as Map<String, dynamic>;
      final dns = output['dns'] as Map;
      final servers = dns['servers'] as List<dynamic>;
      expect(servers, contains('https+local://1.1.1.1/dns-query'));
      expect(servers, contains('https+local://8.8.8.8/dns-query'));
      expect(servers, contains('1.1.1.1'));
      expect(servers, contains('localhost'));
    });

    test('DoH transformation preserves caller-supplied DNS resolvers and policy', () {
      final config = _tlsConfig();
      final customResolver = <String, dynamic>{
        'address': 'dns.example.net',
        'port': 5353,
      };
      config['dns'] = <String, dynamic>{
        'servers': <dynamic>['9.9.9.9', customResolver],
        'queryStrategy': 'UseIPv4',
      };
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(config), server, 35,
        ),
      ) as Map<String, dynamic>;
      final dns = output['dns'] as Map;
      final servers = dns['servers'] as List<dynamic>;
      expect(servers, contains('9.9.9.9'));
      expect(
        servers.whereType<Map>().any((item) =>
            item['address'] == customResolver['address'] &&
            item['port'] == customResolver['port']),
        isTrue,
      );
      expect(dns['queryStrategy'], 'UseIPv4');
    });

    test('Mux transformation is applied only to the primary supported outbound', () {
      final config = _tlsConfig();
      final auxiliary = Map<String, dynamic>.from(config['outbounds'][0] as Map)
        ..['tag'] = 'auxiliary-proxy';
      (config['outbounds'] as List<dynamic>).insert(0, auxiliary);
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(config), server, 12,
        ),
      ) as Map<String, dynamic>;
      final outbounds = output['outbounds'] as List<dynamic>;
      final primary = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'proxy',
      );
      final auxiliaryOut = outbounds.whereType<Map>().firstWhere(
        (item) => item['tag'] == 'auxiliary-proxy',
      );
      expect((primary['mux'] as Map)['enabled'], isTrue);
      expect(auxiliaryOut.containsKey('mux'), isFalse);
    });

    test('TCP-only socket strategies are rejected on UDP-based mKCP transport', () {
      final kcp = app.Server(
        'vless://00000000-0000-0000-0000-000000000001@example.com:443'
        '?encryption=none&security=tls&type=kcp',
        'mKCP socket test',
        'example.com',
        443,
      )
        ..tls = true
        ..net = 'kcp';
      var tcpOnlyVariant = -1;
      for (var variant = 1; variant < 1000; variant++) {
        final candidate = app.KingDpiIntelligenceEngine.inspect(kcp, variant);
        final reasons = candidate['reasons'] as List<dynamic>;
        if (reasons.contains('tcp_socket_options_require_tcp_transport')) {
          tcpOnlyVariant = variant;
          break;
        }
      }
      expect(tcpOnlyVariant, greaterThan(0));
      final info = app.KingDpiIntelligenceEngine.inspect(kcp, tcpOnlyVariant);
      expect(info['supported'], isFalse);
      expect(info['reasons'], contains('tcp_socket_options_require_tcp_transport'));

      final config = _tlsConfig();
      ((config['outbounds'] as List<dynamic>)[0]['streamSettings'] as Map)
          ['network'] = 'kcp';
      final input = jsonEncode(config);
      expect(
        app.KingTrafficTransformationEngine.apply(input, kcp, tcpOnlyVariant),
        input,
      );
    });

    test('Mux is rejected for protocols outside Xray VLESS and VMess', () {
      final unsupported = <Map<String, String>>[
        <String, String>{
          'protocol': 'trojan',
          'link': 'trojan://password@example.com:443?security=tls&type=ws&host=example.com&path=%2Fws',
        },
        <String, String>{
          'protocol': 'shadowsocks',
          'link': 'ss://YWVzLTI1Ni1nY206cGFzcw@example.com:443',
        },
      ];
      for (final item in unsupported) {
        final unsupportedServer = app.Server(
          item['link']!,
          'Unsupported Mux ${item['protocol']}',
          'example.com',
          443,
        )
          ..tls = true
          ..net = 'ws';
        final info = app.KingDpiIntelligenceEngine.inspect(unsupportedServer, 12);
        expect(info['supported'], isFalse);
        expect(info['reasons'], contains('mux_protocol_unsupported'));

        final config = _tlsConfig();
        (config['outbounds'] as List<dynamic>)[0]['protocol'] = item['protocol'];
        final input = jsonEncode(config);
        expect(
          app.KingTrafficTransformationEngine.apply(input, unsupportedServer, 12),
          input,
        );
      }
    });

    test('TCP tuning applies supported socket options to the proxy path', () {
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(_tlsConfig()), server, 40,
        ),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final sockopt = ((proxy['streamSettings'] as Map)['sockopt'] as Map);
      expect(sockopt['tcpFastOpen'], isTrue);
    });

    test('ECH strategies use TLS 1.3 and a supported DNS lookup URI', () {
      var echVariant = -1;
      for (var variant = 0; variant < 50000; variant++) {
        final info = app.KingDpiIntelligenceEngine.inspect(server, variant);
        if (info['supported'] == true && info['ech'] == true) {
          echVariant = variant;
          break;
        }
      }
      expect(echVariant, greaterThan(0));
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(_tlsConfig()), server, echVariant,
        ),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final tls = ((proxy['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(tls['minVersion'], '1.3');
      expect(tls['echConfigList'], startsWith('https://'));
      expect(tls.containsKey('allowInsecure'), isFalse);
    });

    test('ECH DNS strategy supplies endpoint name before Xray ApplyECH', () {
      final noSniServer = _tlsWsNoSniServer();
      var echVariant = -1;
      for (var variant = 0; variant < 50000; variant++) {
        final info =
            app.KingDpiIntelligenceEngine.inspect(noSniServer, variant);
        if (info['supported'] == true && info['ech'] == true) {
          echVariant = variant;
          break;
        }
      }
      expect(echVariant, greaterThan(0));
      final config = _tlsConfig();
      final tls = ((config['outbounds'][0]['streamSettings'] as Map)
          ['tlsSettings'] as Map);
      tls.remove('serverName');
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(config), noSniServer, echVariant,
        ),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final appliedTls =
          ((proxy['streamSettings'] as Map)['tlsSettings'] as Map);
      expect(appliedTls['serverName'], 'example.com');
      expect(appliedTls['minVersion'], '1.3');
      expect(appliedTls['echConfigList'], startsWith('https://'));
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(output)),
        isEmpty,
      );
    });

    test('Xray compatibility gate rejects malformed ECH source syntax', () {
      final config = _tlsConfig();
      final tls = ((config['outbounds'][0]['streamSettings'] as Map)
          ['tlsSettings'] as Map);
      tls['minVersion'] = '1.3';
      tls['echConfigList'] = 'http://1.1.1.1/dns-query';
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('invalid_ech_tls_policy:proxy'),
      );
      tls['echConfigList'] = 'not-valid-base64!';
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('invalid_ech_tls_policy:proxy'),
      );
    });

    test('Xray compatibility gate accepts explicit ECH DNS query domain', () {
      final config = _tlsConfig();
      final tls = ((config['outbounds'][0]['streamSettings'] as Map)
          ['tlsSettings'] as Map);
      tls.remove('serverName');
      tls['minVersion'] = '1.3';
      tls['echConfigList'] = 'example.com+https://1.1.1.1/dns-query';
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );
    });

    test('MSS strategies expose a concrete TCP maximum segment size', () {
      var mssVariant = -1;
      for (var variant = 54; variant < 50000; variant++) {
        final info = app.KingDpiIntelligenceEngine.inspect(server, variant);
        if (info['supported'] == true &&
            (info['transformations'] as List<dynamic>).contains('tcp_max_segment')) {
          mssVariant = variant;
          break;
        }
      }
      expect(mssVariant, greaterThan(0));
      final output = jsonDecode(
        app.KingTrafficTransformationEngine.apply(
          jsonEncode(_tlsConfig()), server, mssVariant,
        ),
      ) as Map<String, dynamic>;
      final proxy = (output['outbounds'] as List<dynamic>)
          .whereType<Map>()
          .firstWhere((item) => item['tag'] == 'proxy');
      final sockopt = ((proxy['streamSettings'] as Map)['sockopt'] as Map);
      expect(sockopt['tcpMaxSeg'], greaterThan(0));
    });

    test('Xray compatibility gate accepts a correctly routed fragment config', () {
      final input = jsonEncode(_tlsConfig());
      final transformed = app.KingFragmentEngine.apply(input, server, 2);
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(transformed),
        isEmpty,
      );
    });

    test('Xray compatibility gate rejects dangling outbound references', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['sockopt'] = <String, dynamic>{'dialerProxy': 'missing-hop'};
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('unresolved_dialer_proxy:proxy:missing-hop'),
      );
    });

    test('Xray compatibility gate rejects malformed fragment helper routes', () {
      final config = _tlsConfig();
      (config['outbounds'] as List<dynamic>).add(<String, dynamic>{
        'tag': 'frag-out',
        'protocol': 'freedom',
        'settings': <String, dynamic>{},
      });
      ((config['outbounds'][0]['streamSettings'] as Map)['sockopt'] as Map)
          ['dialerProxy'] = 'frag-out';
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('invalid_fragment_outbound'),
      );
    });

    test('Xray compatibility gate mirrors Freedom Int32Range normalization', () {
      final config = _tlsConfig();
      (config['outbounds'] as List<dynamic>).add(<String, dynamic>{
        'tag': 'fragment-all',
        'protocol': 'freedom',
        'settings': <String, dynamic>{
          'fragment': <String, dynamic>{
            // Empty packets selects all writes; Int32Range swaps reversed bounds.
            'packets': '',
            'length': '12-6',
            'interval': '10-2',
            'maxSplit': 0,
          },
          'noises': <dynamic>[
            <String, dynamic>{
              'type': 'rand',
              'packet': '4-8',
              'delay': '2-0',
              'applyTo': 'ipv4',
            },
            <String, dynamic>{
              'type': 'str',
              'packet': '',
            },
            <String, dynamic>{
              'type': 'hex',
              'packet': 'deadbeef',
            },
            <String, dynamic>{
              'type': 'base64',
              'packet': 'SGVsbG8',
            },
          ],
        },
      });
      ((config['outbounds'] as List<dynamic>)[0]['streamSettings'] as Map)
          ['sockopt']['dialerProxy'] = 'fragment-all';
      ((config['outbounds'] as List<dynamic>)[0]['streamSettings'] as Map)
          ['sockopt']['dialerProxy'] = 'fragment-all';
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );
    });

    test('Xray compatibility gate rejects malformed Fragment ranges and noise', () {
      final config = _tlsConfig();
      (config['outbounds'] as List<dynamic>).add(<String, dynamic>{
        'tag': 'fragment-invalid',
        'protocol': 'freedom',
        'settings': <String, dynamic>{
          'fragment': <String, dynamic>{
            'packets': '0-2',
            'length': '0-12',
            'interval': -1,
            'maxSplit': -1,
          },
          'noises': <dynamic>[
            <String, dynamic>{
              'type': 'rand',
              'packet': '8-4',
              'delay': -1,
              'applyTo': 'ipv8',
            },
            <String, dynamic>{
              'type': 'hex',
              'packet': 'not-hex',
            },
          ],
        },
      });
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('invalid_fragment_outbound'),
      );
    });

    test('Xray compatibility gate rejects legacy removed Freedom noise field', () {
      final config = _tlsConfig();
      (config['outbounds'] as List<dynamic>).add(<String, dynamic>{
        'tag': 'fragment-legacy-noise',
        'protocol': 'freedom',
        'settings': <String, dynamic>{
          'fragment': <String, dynamic>{
            'packets': 'tlshello',
            'length': '10-20',
            'interval': 0,
          },
          'noise': <String, dynamic>{'type': 'rand', 'packet': '4-8'},
        },
      });
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('invalid_fragment_outbound'),
      );
    });

    test('Iran direct routing never targets the Fragment helper outbound', () {
      final oldIranRoute = app.iranRoute;
      final oldIranGeoip = app.iranGeoip;
      addTearDown(() {
        app.iranRoute = oldIranRoute;
        app.iranGeoip = oldIranGeoip;
      });
      app.iranRoute = true;
      app.iranGeoip = false;
      final config = _tlsConfig();
      (config['outbounds'] as List<dynamic>).addAll([
        <String, dynamic>{
          'tag': 'frag-out',
          'protocol': 'freedom',
          'settings': <String, dynamic>{
            'fragment': <String, dynamic>{
              'packets': 'tlshello',
              'length': '100-200',
              'interval': '10-20',
            },
          },
        },
        <String, dynamic>{
          'tag': 'direct-out',
          'protocol': 'freedom',
          'settings': <String, dynamic>{},
        },
      ]);
      final output = jsonDecode(app.withIranRouting(jsonEncode(config))) as Map;
      final rules = ((output['routing'] as Map)['rules'] as List);
      expect((rules.first as Map)['outboundTag'], 'direct-out');
      final repeated =
          jsonDecode(app.withIranRouting(jsonEncode(output))) as Map;
      expect(jsonEncode(repeated), jsonEncode(output),
          reason: 'Iran routing must remain idempotent across normalization passes');
    });

    test('NPV/AM Mux modifies the explicitly tagged primary proxy only', () {
      final old = <String, Object?>{
        'iranRoute': app.iranRoute,
        'fragEnabled': app.fragEnabled,
        'muxEnabled': app.muxEnabled,
        'secureDns': app.secureDns,
        'blockQuic': app.blockQuic,
        'lanDirect': app.lanDirect,
        'routeOnly': app.routeOnly,
        'iranMore': app.iranMore,
      };
      addTearDown(() {
        app.iranRoute = old['iranRoute'] as bool;
        app.fragEnabled = old['fragEnabled'] as bool;
        app.muxEnabled = old['muxEnabled'] as bool;
        app.secureDns = old['secureDns'] as bool;
        app.blockQuic = old['blockQuic'] as bool;
        app.lanDirect = old['lanDirect'] as bool;
        app.routeOnly = old['routeOnly'] as bool;
        app.iranMore = old['iranMore'] as bool;
      });
      app.iranRoute = false;
      app.fragEnabled = false;
      app.muxEnabled = true;
      app.secureDns = false;
      app.blockQuic = false;
      app.lanDirect = false;
      app.routeOnly = false;
      app.iranMore = false;
      final config = _tlsConfig();
      final primary = Map<String, dynamic>.from(config['outbounds'][0] as Map);
      final auxiliary = Map<String, dynamic>.from(primary)
        ..['tag'] = 'auxiliary-proxy';
      (config['outbounds'] as List<dynamic>)
        ..clear()
        ..add(auxiliary)
        ..add(primary);
      final output = jsonDecode(app.withNpvAmCore(jsonEncode(config))) as Map;
      final outbounds = output['outbounds'] as List;
      final mainProxy = outbounds.whereType<Map>().firstWhere((o) => o['tag'] == 'proxy');
      final auxProxy = outbounds.whereType<Map>().firstWhere((o) => o['tag'] == 'auxiliary-proxy');
      expect((mainProxy['mux'] as Map)['enabled'], isTrue);
      expect(auxProxy.containsKey('mux'), isFalse);
      final repeated =
          jsonDecode(app.withNpvAmCore(jsonEncode(output))) as Map;
      expect(jsonEncode(repeated), jsonEncode(output),
          reason: 'NPV/AM routing must not duplicate rules on repeated normalization');
    });

    test('final VPN normalization preserves explicit resolver and routing policy', () {
      final old = <String, Object?>{
        'nationalMode': app.nationalMode,
        'iranRoute': app.iranRoute,
        'fragEnabled': app.fragEnabled,
        'muxEnabled': app.muxEnabled,
        'secureDns': app.secureDns,
        'blockQuic': app.blockQuic,
        'lanDirect': app.lanDirect,
        'routeOnly': app.routeOnly,
        'iranMore': app.iranMore,
      };
      addTearDown(() {
        app.nationalMode = old['nationalMode'] as bool;
        app.iranRoute = old['iranRoute'] as bool;
        app.fragEnabled = old['fragEnabled'] as bool;
        app.muxEnabled = old['muxEnabled'] as bool;
        app.secureDns = old['secureDns'] as bool;
        app.blockQuic = old['blockQuic'] as bool;
        app.lanDirect = old['lanDirect'] as bool;
        app.routeOnly = old['routeOnly'] as bool;
        app.iranMore = old['iranMore'] as bool;
      });
      app.nationalMode = false;
      app.iranRoute = false;
      app.fragEnabled = false;
      app.muxEnabled = false;
      app.secureDns = false;
      app.blockQuic = false;
      app.lanDirect = false;
      app.routeOnly = false;
      app.iranMore = false;
      final config = _tlsConfig()
        ..['dns'] = <String, dynamic>{
          'servers': <dynamic>['resolver.example'],
          'queryStrategy': 'UseIPv4',
        }
        ..['routing'] = <String, dynamic>{'domainStrategy': 'IPIfNonMatch'}
        ..['inbounds'] = <dynamic>[
          <String, dynamic>{
            'tag': 'legacy-socks',
            'listen': '127.0.0.1',
            'port': 1080,
            'protocol': 'socks',
            'settings': <String, dynamic>{'udp': true},
            'sniffing': <String, dynamic>{'enabled': false},
          },
        ];
      final output = jsonDecode(app.normalizeVpnConfig(jsonEncode(config))) as Map;
      expect((output['dns'] as Map)['queryStrategy'], 'UseIPv4');
      expect((output['dns'] as Map)['servers'], contains('resolver.example'));
      expect((output['routing'] as Map)['domainStrategy'], 'IPIfNonMatch');
      final inbounds = output['inbounds'] as List;
      expect(inbounds.whereType<Map>().any((i) => i['port'] == 10808 && i['protocol'] == 'socks'), isTrue);
      expect(inbounds.whereType<Map>().any((i) => i['port'] == 10809 && i['protocol'] == 'http'), isTrue);
      expect((inbounds.first as Map)['sniffing']['enabled'], isFalse);
    });

    test('reliable runtime normalization is stable for active-config fingerprinting', () {
      app.nationalMode = false;
      app.iranRoute = false;
      app.secureDns = false;
      app.ultraMode = false;
      app.indestructibleMode = false;
      final config = _tlsConfig();
      final first = app.normalizeVpnConfig(jsonEncode(config));
      final second = app.normalizeVpnConfig(first);
      expect(jsonDecode(second), equals(jsonDecode(first)));
      final normalized = jsonDecode(first) as Map;
      final inbounds = normalized['inbounds'] as List;
      expect(inbounds.whereType<Map>().any(
        (item) => item['port'] == 10808 && item['protocol'] == 'socks',
      ), isTrue);
      expect(inbounds.whereType<Map>().any(
        (item) => item['port'] == 10809 && item['protocol'] == 'http',
      ), isTrue);
    });

    test('compatibility gate accepts complete Reality identity material', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = <String, dynamic>{
          'serverName': 'www.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          'shortId': 'a1b2c3d4',
          'spiderX': '/',
          'fingerprint': 'chrome',
        };
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );
    });

    test('Config Forgery Engine validates Reality identity and preserves unrelated fields', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = <String, dynamic>{
          'serverName': 'www.example.com',
          'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          'shortId': 'a1b2c3d4',
          'spiderX': '/initial',
          'fingerprint': 'chrome',
          'extraOwnerField': 'preserve-me',
        };
      final input = jsonEncode(config);
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        reality: <String, dynamic>{
          'serverName': 'edge.example.net',
          'spiderX': '/probe',
          'fingerprint': 'hellochrome',
        },
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final reality = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['realitySettings'] as Map;
      expect(reality['serverName'], 'edge.example.net');
      expect(reality['spiderX'], '/probe');
      expect(reality['fingerprint'], 'hellochrome');
      expect(reality['extraOwnerField'], 'preserve-me');
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, reality: <String, dynamic>{'publicKey': 'not-a-key'},
      ), input);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, reality: <String, dynamic>{'fingerprint': 'made-up-profile'},
      ), input);
    });

    test('compatibility gate rejects malformed Reality short ID without rewriting it', () {
      final config = _tlsConfig();
      final reality = <String, dynamic>{
        'serverName': 'www.example.com',
        'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'shortId': 'not-hex',
      };
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream
        ..['security'] = 'reality'
        ..remove('tlsSettings')
        ..['realitySettings'] = reality;
      final original = jsonEncode(config);
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(original);
      expect(issues, contains('invalid_reality_short_id:proxy'));
      expect((jsonDecode(original)['outbounds'][0]['streamSettings']
          ['realitySettings'] as Map)['shortId'], 'not-hex');
    });

    test('compatibility gate detects invalid transport and routing references', () {
      final config = _tlsConfig();
      final outbound = config['outbounds'][0] as Map;
      final stream = outbound['streamSettings'] as Map;
      stream['wsSettings'] = <String, dynamic>{'path': <String>['/invalid']};
      config['routing'] = <String, dynamic>{
        'rules': <dynamic>[
          <String, dynamic>{'type': 'field', 'outboundTag': 'missing-route'},
        ],
      };
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_transport_field:proxy:ws:path'));
      expect(issues, contains('unresolved_routing_outbound:missing-route'));
    });

    test('compatibility gate validates inbound listen and sniffing fields', () {
      final config = _tlsConfig();
      config['inbounds'] = <dynamic>[
        <String, dynamic>{
          'tag': 'local-socks',
          'protocol': 'socks',
          'listen': <String>['127.0.0.1'],
          'port': 10808,
          'sniffing': <String, dynamic>{
            'enabled': 'true',
            'routeOnly': 1,
            'destOverride': <dynamic>['tls', 2],
            'domainsExcluded': 'example.com',
          },
        },
      ];
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_inbound_listen:local-socks'));
      expect(issues, contains('invalid_inbound_sniffing_field:local-socks:enabled'));
      expect(issues, contains('invalid_inbound_sniffing_field:local-socks:routeOnly'));
      expect(issues, contains('invalid_inbound_sniffing_field:local-socks:destOverride'));
      expect(issues, contains('invalid_inbound_sniffing_field:local-socks:domainsExcluded'));
    });

    test('compatibility gate accepts Xray inbound port ranges', () {
      final config = _tlsConfig();
      config['inbounds'] = <dynamic>[
        <String, dynamic>{
          'tag': 'range-socks',
          'protocol': 'socks',
          'listen': '127.0.0.1',
          'port': '10000-20000',
        },
      ];
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );

      final invalid = _tlsConfig();
      invalid['inbounds'] = <dynamic>[
        <String, dynamic>{
          'tag': 'bad-range',
          'protocol': 'socks',
          'port': '20000-10000',
        },
      ];
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(invalid)),
        contains('invalid_inbound_port:bad-range'),
      );
    });

    test('routing compatibility checks inbound, outbound and balancer references', () {
      final config = _tlsConfig();
      config['inbounds'] = <dynamic>[
        <String, dynamic>{'tag': 'local-socks', 'protocol': 'socks', 'port': 10808},
      ];
      config['routing'] = <String, dynamic>{
        'domainStrategy': 'IPIfNonMatch',
        'balancers': <dynamic>[
          <String, dynamic>{
            'tag': 'auto-balance',
            'selector': <String>['proxy'],
            'fallbackTag': 'proxy',
          },
        ],
        'rules': <dynamic>[
          <String, dynamic>{
            'type': 'field',
            'inboundTag': <String>['local-socks'],
            'balancerTag': 'auto-balance',
          },
        ],
      };
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );

      final broken = _tlsConfig();
      broken['inbounds'] = <dynamic>[
        <String, dynamic>{'tag': 'local-socks', 'protocol': 'socks', 'port': 10808},
      ];
      broken['routing'] = <String, dynamic>{
        'domainStrategy': 'not-a-domain-strategy',
        'balancers': <dynamic>[
          <String, dynamic>{
            'tag': 'auto-balance',
            'selector': <String>['proxy'],
            'fallbackTag': 'missing-fallback',
          },
        ],
        'rules': <dynamic>[
          <String, dynamic>{
            'type': 'field',
            'inboundTag': <String>['missing-inbound'],
            'outboundTag': 'proxy',
          },
        ],
      };
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(broken));
      expect(issues, contains('invalid_routing_domain_strategy'));
      expect(issues, contains('unresolved_balancer_fallback:auto-balance:missing-fallback'));
      expect(issues, contains('unresolved_routing_inbound:missing-inbound'));
    });

    test('compatibility gate accepts the explicit disabled Mux sentinel', () {
      final config = _tlsConfig();
      config['outbounds'][0]['mux'] = <String, dynamic>{
        'enabled': false,
        'concurrency': -1,
      };
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );
      config['outbounds'][0]['mux'] = <String, dynamic>{
        'enabled': true,
        'concurrency': -1,
      };
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains('invalid_mux_concurrency:proxy'),
      );
    });

    test('socket and Mux policy reject malformed option types', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['sockopt'] = <String, dynamic>{
        'tcpFastOpen': 'yes',
        'tcpNoDelay': 1,
        'mark': -1,
        'tproxy': 'transparent',
      };
      config['outbounds'][0]['mux'] = <String, dynamic>{
        'enabled': 'true',
        'concurrency': 2048,
      };
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_socket_boolean:proxy:tcpFastOpen'));
      expect(issues, contains('invalid_socket_boolean:proxy:tcpNoDelay'));
      expect(issues, contains('invalid_socket_mark:proxy'));
      expect(issues, contains('invalid_socket_tproxy:proxy'));
      expect(issues, contains('invalid_mux_enabled:proxy'));
      expect(issues, contains('invalid_mux_concurrency:proxy'));
    });

    test('final normalization rolls back generated changes when config gate rejects output', () {
      final config = _tlsConfig();
      config['routing'] = <String, dynamic>{
        'rules': <dynamic>[
          <String, dynamic>{
            'type': 'field',
            'outboundTag': 'missing-user-outbound',
          },
        ],
      };
      final normalized = jsonDecode(
        app.normalizeVpnConfig(jsonEncode(config)),
      ) as Map<String, dynamic>;
      final outbounds = normalized['outbounds'] as List<dynamic>;
      expect(outbounds.whereType<Map>().any((item) => item['tag'] == 'proxy'), isTrue);
      expect(normalized['inbounds'], isNull);
      final rules = ((normalized['routing'] as Map)['rules'] as List<dynamic>);
      expect(
        rules.whereType<Map>().any(
            (rule) => rule['outboundTag'] == 'missing-user-outbound'),
        isTrue,
      );
    });

    test('transport and structured DNS entries validate their config fields', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['wsSettings'] = <String, dynamic>{
        'path': <String>['/bad'],
        'headers': <String, dynamic>{'Host': 'bad host.example'},
      };
      config['dns'] = <String, dynamic>{
        'servers': <dynamic>[
          <String, dynamic>{
            'address': '',
            'port': 70000,
            'domains': <dynamic>[1],
          },
        ],
      };
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_transport_field:proxy:ws:path'));
      expect(issues, contains('invalid_transport_field:proxy:ws:headers.Host'));
      expect(issues, contains('invalid_dns_server_address:0'));
      expect(issues, contains('invalid_dns_server_port:0'));
      expect(issues, contains('invalid_dns_server_field:0:domains'));
    });

    test('transport header validation is case-insensitive and rejects injection', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['wsSettings'] = <String, dynamic>{
        'path': '/ws',
        'headers': <String, dynamic>{'host': <String>['bad.example']},
      };
      var issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_transport_field:proxy:ws:headers.entry'));

      (stream['wsSettings'] as Map)['headers'] = <String, dynamic>{
        'X-Forwarded-Host': 'front.example\r\nInjected: yes',
      };
      issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_transport_field:proxy:ws:headers.entry'));
    });

    test('TLS compatibility checks identity, ALPN and version ranges', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['tlsSettings'] = <String, dynamic>{
        'serverName': <String>['bad.example'],
        'fingerprint': 42,
        'verifyPeerCertByName': false,
        'allowInsecure': 'yes',
        'minVersion': '1.3',
        'maxVersion': '1.2',
        'alpn': <dynamic>['h2', 7],
        'echConfigList': <String>['not-a-string'],
      };
      final issues = app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config));
      expect(issues, contains('invalid_tls_field:proxy:serverName'));
      expect(issues, contains('invalid_tls_field:proxy:fingerprint'));
      expect(issues, contains('invalid_tls_field:proxy:verifyPeerCertByName'));
      expect(issues, contains('invalid_tls_field:proxy:allowInsecure'));
      expect(issues, contains('invalid_tls_version_range:proxy'));
      expect(issues, contains('invalid_tls_alpn:proxy'));
      expect(issues, contains('invalid_ech_tls_policy:proxy'));
    });

    test('Config Forgery Engine performs lossless round-trip and reports feature states', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      tls['fingerprint'] = 'firefox';
      tls['alpn'] = <String>['h2', 'http/1.1'];
      tls['echConfigList'] = 'YmFzZTY0LWVjaA==';
      tls['minVersion'] = '1.3';
      tls['verifyPeerCertByName'] = 'example.com';
      stream['wsSettings'] = <String, dynamic>{
        'path': '/custom',
        'headers': <String, dynamic>{'Host': 'front.example.net', 'X-King': 'preserve'},
      };
      config['ownerExtension'] = <String, dynamic>{'opaque': <int>[1, 2, 3]};
      final input = jsonEncode(config);

      final roundTrip = app.KingConfigForgeryEngine.roundTrip(input);
      expect(roundTrip, isNotNull);
      final output = jsonDecode(roundTrip!) as Map<String, dynamic>;
      expect(output['ownerExtension'], config['ownerExtension']);
      final outTls = output['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      expect(outTls['fingerprint'], 'firefox');
      expect(outTls['alpn'], <String>['h2', 'http/1.1']);
      expect(outTls['echConfigList'], 'YmFzZTY0LWVjaA==');
      expect(outTls['verifyPeerCertByName'], 'example.com');
      final ws = output['outbounds'][0]['streamSettings']['wsSettings'] as Map;
      expect(ws['path'], '/custom');
      expect(ws['headers'], <String, dynamic>{
        'Host': 'front.example.net', 'X-King': 'preserve',
      });

      final report = app.KingConfigForgeryEngine.inspect(
        input,
        appliedFeatures: <String>{
          'tls_fingerprint_validation', 'alpn_serialization',
          'ech_preservation', 'header_preservation',
        },
      );
      expect(report['overall'], 'VERIFIED');
      expect(report['roundTrip'], 'VERIFIED');
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['tls_fingerprint_validation'], 'VERIFIED');
      expect(statuses['alpn_serialization'], 'VERIFIED');
      expect(statuses['ech_preservation'], 'VERIFIED');
      expect(statuses['header_preservation'], 'VERIFIED');
      expect(statuses['ip_range_pool'], 'SUPPORTED');
    });

    test('Config Forgery Engine reports only valid DNS query strategies as configured', () {
      final config = _tlsConfig();
      config['dns'] = <String, dynamic>{
        'queryStrategy': 'UseIPv4',
        'servers': <dynamic>['1.1.1.1'],
      };
      final valid = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      final validStatuses = valid['features'] as Map<String, String>;
      expect(validStatuses['dns_query_strategy'], 'APPLIED');

      config['dns']['queryStrategy'] = 'UseIPv7';
      final invalid = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      final invalidStatuses = invalid['features'] as Map<String, String>;
      expect(invalid['issues'], contains('invalid_dns_query_strategy'));
      expect(invalidStatuses['dns_query_strategy'], 'INVALID');
    });

    test('Config Forgery Engine recognizes WebSocket Host preservation without TLS', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream
        ..['security'] = 'none'
        ..remove('tlsSettings')
        ..['wsSettings'] = <String, dynamic>{
          'path': '/gateway',
          'headers': <String, dynamic>{'Host': 'front.example.net'},
        };
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['sni_host_preservation'], 'APPLIED');
      expect(statuses['host_forgery'], 'APPLIED');
      expect(statuses['tls_fingerprint_validation'], 'UNSUPPORTED');
    });

    test('Config Forgery Engine does not mark empty Host identity as applied', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream
        ..['security'] = 'none'
        ..remove('tlsSettings')
        ..['wsSettings'] = <String, dynamic>{
          'path': '/gateway',
          'headers': <String, dynamic>{'Host': '   '},
        };
      final report = app.KingConfigForgeryEngine.inspect(
        jsonEncode(config),
        requestedFeatures: <String>{'sni_host_preservation', 'host_forgery'},
      );
      final statuses = report['features'] as Map<String, String>;
      expect(
        report['issues'],
        contains('invalid_transport_field:proxy:ws:headers.Host'),
      );
      expect(statuses['sni_host_preservation'], 'NOT_APPLIED');
      expect(statuses['host_forgery'], 'NOT_APPLIED');
    });

    test('Xray compatibility honors StreamConfig method aliases and validates FinalMask structure', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream
        ..remove('network')
        ..['method'] = 'raw'
        ..['rawSettings'] = <String, dynamic>{
          'acceptProxyProtocol': true,
          'futureRawSetting': {'keep': true},
        }
        ..['finalmask'] = <String, dynamic>{
          'tcp': [
            {'type': 'fragment', 'settings': {'packets': 'tlshello'}},
          ],
          'udp': [
            {'type': 'noise', 'settings': {'noise': []}},
          ],
          'futureMaskField': {'keep': true},
        };
      expect(
        app.KingXrayConfigCompatibilityEngine.isCompatible(jsonEncode(config)),
        isTrue,
      );
      (stream['finalmask'] as Map)['tcp'] = 'not-a-list';
      expect(
        app.KingXrayConfigCompatibilityEngine.isCompatible(jsonEncode(config)),
        isFalse,
      );
    });

    test('Config Forgery Engine never equates TCP MSS with packet segmentation', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['sockopt'] = <String, dynamic>{'tcpMaxSeg': 1200};
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['packet_segmentation'], 'UNSUPPORTED');
      expect(statuses['traffic_transformation_profiles'], 'APPLIED');
    });

    test('Config Forgery Engine is the runtime profile pipeline and validates output', () {
      final input = jsonEncode(_tlsConfig());
      final output = app.KingConfigForgeryEngine.applyProfile(input, server, 2);
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final decoded = jsonDecode(output) as Map<String, dynamic>;
      final outbounds = decoded['outbounds'] as List<dynamic>;
      expect(outbounds.whereType<Map>().any((item) =>
        item['protocol'] == 'freedom' &&
        item['settings'] is Map &&
        (item['settings'] as Map)['fragment'] is Map), isTrue);
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(
        app.KingConfigForgeryEngine.applyProfile(input, server, 999999),
      ), isTrue);
    });

    test('Config Forgery Engine lazily expands IPv4 and IPv6 ranges', () {
      expect(
        app.KingConfigForgeryEngine.expandIpRange('192.0.2.0/30').toList(),
        <String>['192.0.2.0', '192.0.2.1', '192.0.2.2', '192.0.2.3'],
      );
      expect(
        app.KingConfigForgeryEngine.expandIpRange('2001:db8::/126').take(4).length,
        4,
      );
      // The discovery iterator is lazy and has no hard-coded CIDR-size cap.
      // Consumers can stream a prefix without materializing the whole range.
      expect(
        app.KingConfigForgeryEngine.expandIpRange('10.0.0.0/8').take(3).toList(),
        <String>['10.0.0.0', '10.0.0.1', '10.0.0.2'],
      );
      expect(
        app.KingConfigForgeryEngine.expandIpRange('192.0.2.1/33').toList(),
        isEmpty,
      );
    });

    test('Config Forgery Engine atomically applies endpoint and IP pool overrides', () {
      final config = _tlsConfig();
      (config['outbounds'][0]['settings'] as Map)['vnext'] = <dynamic>[
        <String, dynamic>{
          'address': 'origin.example.com',
          'port': 443,
          'users': <dynamic>[
            <String, dynamic>{
              'id': '00000000-0000-0000-0000-000000000001',
              'encryption': 'none',
            },
          ],
        },
      ];
      final input = jsonEncode(config);
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        address: 'edge.example.net',
        port: 8443,
        ipPool: <String>['1.1.1.1', '2606:4700:4700::1111'],
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final changed = jsonDecode(output) as Map<String, dynamic>;
      final pool = changed['outbounds'][0]['settings']['vnext'] as List;
      expect(pool, hasLength(2));
      expect(pool.map((entry) => entry['address']).toSet(),
        <String>{'1.1.1.1', '2606:4700:4700::1111'});
      expect(pool.every((entry) => entry['port'] == 8443), isTrue);
      expect(pool.every((entry) => (entry['users'] as List).isNotEmpty), isTrue);
    });

    test('Config Forgery Engine preserves secondary caller-owned endpoints in IP pools', () {
      final config = _tlsConfig();
      (config['outbounds'][0]['settings'] as Map)['vnext'] = <dynamic>[
        <String, dynamic>{
          'address': 'primary.example.com',
          'port': 443,
          'users': <dynamic>[
            <String, dynamic>{
              'id': '00000000-0000-0000-0000-000000000001',
              'encryption': 'none',
            },
          ],
        },
        <String, dynamic>{
          'address': 'backup.example.org',
          'port': 9443,
          'users': <dynamic>[
            <String, dynamic>{
              'id': '00000000-0000-0000-0000-000000000002',
              'encryption': 'none',
            },
          ],
        },
      ];
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config),
        ipPool: <String>['1.1.1.1'],
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final endpoints = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['settings']['vnext'] as List;
      expect(endpoints, hasLength(2));
      expect(endpoints[0]['address'], '1.1.1.1');
      expect(endpoints[1]['address'], 'backup.example.org');
      expect(endpoints[1]['port'], 9443);
      expect(endpoints[1]['users'][0]['id'],
        '00000000-0000-0000-0000-000000000002');
    });

    test('full profile composer merges root, protocol and traffic components atomically', () {
      final input = jsonEncode(_tlsConfig());
      final output = app.KingConfigForgeryEngine.applyFullProfile(
        input,
        rootComponents: <String, dynamic>{
          'dns': <String, dynamic>{'servers': <dynamic>['1.1.1.1']},
          'routing': <String, dynamic>{'domainStrategy': 'IPIfNonMatch'},
        },
        proxyComponents: <String, dynamic>{
          'mux': <String, dynamic>{'enabled': true, 'concurrency': 8},
        },
        trafficComponents: <String, dynamic>{
          'network': 'ws',
          'wsSettings': <String, dynamic>{
            'path': '/full-profile',
            'headers': <String, dynamic>{'Host': 'front.example.net'},
          },
          'sockopt': <String, dynamic>{'tcpFastOpen': true},
        },
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final changed = jsonDecode(output) as Map<String, dynamic>;
      expect(changed['dns']['servers'], <dynamic>['1.1.1.1']);
      expect(changed['routing']['domainStrategy'], 'IPIfNonMatch');
      final proxy = changed['outbounds'][0] as Map;
      expect(proxy['mux']['concurrency'], 8);
      final stream = proxy['streamSettings'] as Map;
      expect(stream['network'], 'ws');
      expect(stream['wsSettings']['path'], '/full-profile');
      expect(stream['wsSettings']['headers']['Host'], 'front.example.net');
      expect(stream['sockopt']['tcpFastOpen'], isTrue);
      expect(app.KingConfigForgeryEngine.applyFullProfile(
        input,
        trafficComponents: <String, dynamic>{'sockopt': 'invalid-shape'},
      ), input);
    });

    test('Config Forgery Engine applies an isolated SNI override', () {
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(_tlsConfig()),
        serverName: 'sni.example.net',
      );
      final changed = jsonDecode(output) as Map<String, dynamic>;
      expect(changed['outbounds'][0]['streamSettings']['tlsSettings']['serverName'],
        'sni.example.net');
    });

    test('Config Forgery Engine applies an isolated TLS fingerprint override', () {
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(_tlsConfig()),
        fingerprint: 'chrome',
      );
      final changed = jsonDecode(output) as Map<String, dynamic>;
      expect(changed['outbounds'][0]['streamSettings']['tlsSettings']['fingerprint'],
        'chrome');
    });

    test('Config Forgery Engine applies an isolated ALPN override', () {
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(_tlsConfig()),
        alpn: <String>['http/1.1'],
      );
      final changed = jsonDecode(output) as Map<String, dynamic>;
      expect(changed['outbounds'][0]['streamSettings']['tlsSettings']['alpn'],
        <String>['http/1.1']);
    });

    test('Config Forgery Engine applies TLS, ALPN, WS Host and path overrides', () {
      final config = _tlsConfig();
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config),
        serverName: 'sni.example.net',
        fingerprint: 'chrome',
        alpn: <String>['http/1.1'],
        host: 'front.example.net',
        path: '/tunnel',
        headers: <String, String>{'X-King': 'preserved'},
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final changed = jsonDecode(output) as Map<String, dynamic>;
      final stream = changed['outbounds'][0]['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      expect(tls['serverName'], 'sni.example.net');
      expect(tls['fingerprint'], 'chrome');
      expect(tls['alpn'], <String>['http/1.1']);
      final ws = stream['wsSettings'] as Map;
      expect(ws['path'], '/tunnel');
      expect(ws['headers']['Host'], 'front.example.net');
      expect(ws['headers']['X-King'], 'preserved');
    });

    test('Config Forgery Engine rolls back invalid multi-field changes atomically', () {
      final input = jsonEncode(_tlsConfig());
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        serverName: 'not a valid hostname',
        port: 70000,
        fingerprint: 'not-a-real-profile',
      );
      expect(output, input);
    });

    test('Config Forgery Engine routes explicit fragment profile through a new outbound', () {
      final config = _tlsConfig();
      final input = jsonEncode(config);
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        fragment: <String, dynamic>{
          'packets': 'tlshello',
          'length': '1-3',
          'interval': '1-2',
        },
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final changed = jsonDecode(output) as Map<String, dynamic>;
      final proxy = changed['outbounds'][0] as Map;
      final sockopt = proxy['streamSettings']['sockopt'] as Map;
      final tag = sockopt['dialerProxy'];
      expect(tag, isNotNull);
      final fragmentOutbound = (changed['outbounds'] as List).whereType<Map>()
          .firstWhere((item) => item['tag'] == tag);
      expect(fragmentOutbound['protocol'], 'freedom');
      expect(fragmentOutbound['settings']['fragment']['packets'], 'tlshello');
      final report = app.KingConfigForgeryEngine.inspect(output);
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['fragment_configuration'], 'APPLIED');
      expect(statuses['fragment_preservation'], 'APPLIED');
    });

    test('Config Forgery Engine serializes Fragment noises at Freedom settings level', () {
      final input = jsonEncode(_tlsConfig());
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        fragment: <String, dynamic>{
          'packets': 'tlshello',
          'length': '1-3',
          'interval': '0-2',
          'noises': <dynamic>[
            <String, dynamic>{'type': 'rand', 'packet': '1-3', 'delay': '0-2'},
          ],
        },
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final outbounds = (jsonDecode(output) as Map<String, dynamic>)['outbounds'] as List;
      final helper = outbounds.cast<Map>().singleWhere(
        (item) => item['tag'].toString().startsWith('king-fragment-out'),
      );
      final settings = helper['settings'] as Map;
      expect(settings['fragment'], containsPair('packets', 'tlshello'));
      expect(settings['noises'], hasLength(1));
      expect((settings['fragment'] as Map).containsKey('noises'), isFalse);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input,
        fragment: <String, dynamic>{
          'packets': 'tlshello',
          'length': '1-3',
          'interval': '0-2',
          'noise': <String, dynamic>{'type': 'rand', 'packet': '1-3'},
        },
      ), input);
    });

    test('Config Forgery Engine preserves existing dialer chains when fragment requested', () {
      final config = _tlsConfig();
      (config['outbounds'][0]['streamSettings']['sockopt'] as Map)['dialerProxy'] =
          'owner-relay';
      final input = jsonEncode(config);
      expect(
        app.KingConfigForgeryEngine.applyConfiguration(
          input,
          fragment: <String, dynamic>{
            'packets': 'tlshello', 'length': '1-3', 'interval': '1-2',
          },
        ),
        input,
      );
    });

    test('Config Forgery Engine keeps configured requested features APPLIED', () {
      final config = _tlsConfig();
      final outbound = config['outbounds'][0] as Map<String, dynamic>;
      outbound['settings'] = <String, dynamic>{
        'vnext': <dynamic>[
          <String, dynamic>{'address': '1.1.1.1', 'port': 443, 'users': <dynamic>[]},
        ],
      };
      final tls = outbound['streamSettings']['tlsSettings'] as Map;
      tls['fingerprint'] = 'chrome';
      final ipReport = app.KingConfigForgeryEngine.inspect(
        jsonEncode(config),
        requestedFeatures: <String>{'tls_fingerprint_validation', 'ip_configuration'},
      );
      final ipStatuses = ipReport['features'] as Map<String, String>;
      expect(ipStatuses['tls_fingerprint_validation'], 'APPLIED');
      expect(ipStatuses['ip_configuration'], 'APPLIED');
      expect(ipStatuses['domain_configuration'], 'SUPPORTED');

      (outbound['settings'] as Map)['vnext'][0]['address'] = 'example.com';
      final domainReport = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      final domainStatuses = domainReport['features'] as Map<String, String>;
      expect(domainStatuses['domain_configuration'], 'APPLIED');
      expect(domainStatuses['ip_configuration'], 'SUPPORTED');
    });

    test('Config Forgery Engine marks requested absent features NOT_APPLIED', () {
      final report = app.KingConfigForgeryEngine.inspect(
        jsonEncode(_tlsConfig()),
        requestedFeatures: <String>{'ip_range_pool', 'fragment_configuration'},
      );
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['ip_range_pool'], 'NOT_APPLIED');
      expect(statuses['fragment_configuration'], 'NOT_APPLIED');
    });

    test('Config Forgery Engine marks TLS camouflage unsupported on cleartext transports', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['security'] = 'none';
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['tls_fingerprint_forgery'], 'UNSUPPORTED');
      expect(statuses['alpn_selection'], 'UNSUPPORTED');
      expect(statuses['ech_configuration'], 'UNSUPPORTED');
      expect(statuses['websocket_host_path'], 'SUPPORTED');
    });

    test('Config Forgery Engine rejects unknown TLS fingerprint profiles', () {
      final config = _tlsConfig();
      final tls = config['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      tls['fingerprint'] = 'made-up-browser';
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      expect(report['overall'], 'INVALID');
      expect(report['issues'], contains('invalid_tls_fingerprint_profile'));
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['tls_fingerprint_validation'], 'INVALID');
      expect(statuses['tls_fingerprint_profiles'], 'INVALID');
    });

    test('Config Forgery Engine does not report Reality applied on a TLS profile', () {
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(_tlsConfig()));
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['reality_parameters'], 'SUPPORTED');
      expect(statuses['reality_compatibility'], 'SUPPORTED');
    });

    test('Config Forgery Engine accepts Xray generated hello fingerprint profiles', () {
      final config = _tlsConfig();
      final tls = config['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      tls['fingerprint'] = 'hellorandomizedalpn';
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(config));
      expect(report['issues'], isEmpty);
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['tls_fingerprint_validation'], 'APPLIED');
    });

    test('Config Forgery Engine does not claim header preservation without headers', () {
      final config = _tlsConfig();
      final report = app.KingConfigForgeryEngine.inspect(
        jsonEncode(config),
        appliedFeatures: <String>{'header_preservation'},
      );
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['header_preservation'], 'NOT_APPLIED');
      expect(report['verification_scope'], 'structural_only');
      expect(report['runtime_traffic_verified'], isFalse);
    });

    test('Config Forgery Engine recognizes case-insensitive Host and modern certificate pins', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['wsSettings'] = <String, dynamic>{
        'path': '/',
        'headers': <String, dynamic>{'host': 'front.example.net'},
      };
      final tls = stream['tlsSettings'] as Map;
      tls['pinnedPeerCertSha256'] = List<String>.filled(64, 'a').join();
      final statuses = app.KingConfigForgeryEngine.inspect(jsonEncode(config))
          ['features'] as Map<String, String>;
      expect(statuses['host_forgery'], 'APPLIED');
      expect(statuses['sni_host_preservation'], 'APPLIED');
      expect(statuses['certificate_security_parameters'], 'APPLIED');
    });

    test('TLS compatibility rejects disabled certificate verification', () {
      final config = _tlsConfig();
      final stream = (config['outbounds'][0] as Map)['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      tls['allowInsecure'] = false;
      expect(
        app.KingXrayConfigCompatibilityEngine.isCompatible(jsonEncode(config)),
        isTrue,
      );
      tls['allowInsecure'] = true;
      final unsafe = jsonEncode(config);
      expect(
        app.KingXrayConfigCompatibilityEngine.isCompatible(unsafe),
        isFalse,
      );
      final report = app.KingConfigForgeryEngine.inspect(unsafe);
      expect(report['overall'], 'INVALID');
      expect(
        report['issues'],
        contains('tls_certificate_validation_disabled:proxy'),
      );
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        unsafe,
        serverName: 'preserve.example.net',
      ), unsafe);
    });

    test('Config Forgery Engine requires positive CDN and handshake evidence', () {
      final config = _tlsConfig();
      final proxy = config['outbounds'][0] as Map;
      proxy['settings'] = <String, dynamic>{
        'vnext': <dynamic>[
          <String, dynamic>{
            'address': 'origin.example.net',
            'port': 443,
            'users': <dynamic>[
              <String, dynamic>{
                'id': '00000000-0000-0000-0000-000000000001',
                'encryption': 'none',
              },
            ],
          },
        ],
      };
      final stream = proxy['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      tls.clear();
      var features = app.KingConfigForgeryEngine.inspect(jsonEncode(config))
          ['features'] as Map<String, String>;
      expect(features['cdn_endpoint_configuration'], 'SUPPORTED');
      expect(features['tls_handshake_configuration'], 'SUPPORTED');

      tls['serverName'] = 'worker-name.workers.dev';
      features = app.KingConfigForgeryEngine.inspect(jsonEncode(config))
          ['features'] as Map<String, String>;
      expect(features['cdn_endpoint_configuration'], 'APPLIED');
      expect(features['tls_handshake_configuration'], 'APPLIED');

      tls['serverName'] = 'origin.example.net';
      features = app.KingConfigForgeryEngine.inspect(jsonEncode(config))
          ['features'] as Map<String, String>;
      expect(features['cdn_endpoint_configuration'], 'SUPPORTED');
    });

    test('Config Forgery Engine does not mark a plain compatible config DPI-applied', () {
      final report = app.KingConfigForgeryEngine.inspect(jsonEncode(_tlsConfig()));
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['dpi_compatibility'], 'SUPPORTED');
    });

    test('Config Forgery Engine marks malformed configs INVALID without throwing', () {
      final report = app.KingConfigForgeryEngine.inspect('{bad-json');
      expect(report['overall'], 'INVALID');
      expect(report['roundTrip'], 'INVALID');
      final statuses = report['features'] as Map<String, String>;
      expect(statuses['config_round_trip'], 'INVALID');
      expect(app.KingConfigForgeryEngine.roundTrip('{bad-json'), isNull);
    });

    test('Config Forgery Engine expands bounded CIDR and domain endpoint pools', () {
      final config = _tlsConfig();
      (config['outbounds'][0]['settings'] as Map)['vnext'] = <dynamic>[
        <String, dynamic>{
          'address': 'origin.example.com', 'port': 443,
          'users': <dynamic>[
            <String, dynamic>{'id': '00000000-0000-0000-0000-000000000001', 'encryption': 'none'},
          ],
        },
      ];
      final input = jsonEncode(config);
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        ipRangeCidr: '192.0.2.0/30',
        domainPool: <String>['edge-a.example.net', 'edge-b.example.net'],
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final pool = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['settings']['vnext'] as List;
      expect(pool.map((item) => item['address']).toSet(), <String>{
        '192.0.2.1', '192.0.2.2', 'edge-a.example.net', 'edge-b.example.net',
      });
      expect(pool.every((item) => item['port'] == 443), isTrue);
    });

    test('Config Forgery Engine applies TLS certificate and security parameters safely', () {
      final input = jsonEncode(_tlsConfig());
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        tlsOptions: <String, dynamic>{
          'minVersion': '1.2',
          'maxVersion': '1.3',
          'verifyPeerCertByName': 'verify.example.net',
          'pinnedPeerCertificateChainSha256': <String>['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='],
          'disableSystemRoot': false,
          'allowInsecure': false,
        },
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final tls = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      expect(tls['minVersion'], '1.2');
      expect(tls['maxVersion'], '1.3');
      expect(tls['verifyPeerCertByName'], 'verify.example.net');
      expect(tls['pinnedPeerCertSha256'], '0000000000000000000000000000000000000000000000000000000000000000');
      expect(tls.containsKey('pinnedPeerCertificateChainSha256'), isFalse);
      expect(tls['allowInsecure'], false);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, tlsOptions: <String, dynamic>{'allowInsecure': true},
      ), input);
    });

    test('TLS overrides validate Xray certificate schema, peer-name lists and ECH policy', () {
      final input = jsonEncode(_tlsConfig());
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input,
        echConfigList: 'https://1.1.1.1/dns-query',
        tlsOptions: <String, dynamic>{
          'serverName': 'ech.example.net',
          'verifyPeerCertByName': 'verify.example.net,backup.example.org',
          'certificates': <dynamic>[
            <String, dynamic>{'certificate': <String>['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'], 'usage': 'verify'},
          ],
          'useSystemCA': true,
        },
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final tls = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
      expect(tls['minVersion'], '1.3');
      expect(tls['echConfigList'], 'https://1.1.1.1/dns-query');
      expect(tls['serverName'], 'ech.example.net');
      expect(tls['verifyPeerCertByName'], 'verify.example.net,backup.example.org');
      expect(tls['certificates'], hasLength(1));
      expect(tls['useSystemCA'], isTrue);
      final ipIdentity = app.KingConfigForgeryEngine.applyConfiguration(
        input, tlsOptions: <String, dynamic>{'serverName': '192.0.2.15'},
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(ipIdentity), isTrue);
      expect(((jsonDecode(ipIdentity) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['tlsSettings'] as Map)['serverName'], '192.0.2.15');
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input,
        tlsOptions: <String, dynamic>{
          'certificates': <dynamic>[<String, dynamic>{'certificate': 'not-a-list'}],
        },
      ), input);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input,
        tlsOptions: <String, dynamic>{'pinnedPeerCertSha256': 'not-a-sha256-pin'},
      ), input);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input,
        echConfigList: 'https://1.1.1.1/dns-query',
        tlsOptions: <String, dynamic>{'minVersion': '1.2'},
      ), input);
    });

    test('Config Forgery Engine serializes HTTP Host as an Xray host list', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['network'] = 'http';
      stream['httpSettings'] = <String, dynamic>{
        'host': <String>['old.example.net', 'backup.example.net'],
        'path': '/old',
      };
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config), host: 'new.example.net', path: '/new',
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final http = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['httpSettings'] as Map;
      expect(http['host'], <String>['new.example.net', 'backup.example.net']);
      expect(http['path'], '/new');
    });

    test('header overrides are token-safe, bounded and case-insensitive', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['network'] = 'ws';
      stream['wsSettings'] = <String, dynamic>{
        'path': '/old',
        'headers': <String, dynamic>{'Host': 'old.example.net', 'X-King': 'keep'},
      };
      final input = jsonEncode(config);
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        input, headers: <String, String>{'host': 'new.example.net'},
      );
      final headers = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['wsSettings']['headers'] as Map;
      expect(headers.keys.where((key) => key.toString().toLowerCase() == 'host'), hasLength(1));
      expect(headers['Host'], 'new.example.net');
      expect(headers['X-King'], 'keep');
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, headers: <String, String>{'Bad Header': 'value'},
      ), input);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, headers: <String, String>{'X-Test': 'bad\r\ninjected'},
      ), input);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, path: '/ws\r\ninjected',
      ), input);
    });

    test('Config Forgery Engine applies bounded gRPC service-name overrides', () {
      final config = _tlsConfig();
      final stream = config['outbounds'][0]['streamSettings'] as Map;
      stream['network'] = 'grpc';
      stream['grpcSettings'] = <String, dynamic>{
        'serviceName': 'original-service', 'multiMode': true,
      };
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config), serviceName: 'king-tunnel',
      );
      expect(app.KingXrayConfigCompatibilityEngine.isCompatible(output), isTrue);
      final grpc = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['grpcSettings'] as Map;
      expect(grpc['serviceName'], 'king-tunnel');
      expect(grpc['multiMode'], isTrue);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config), serviceName: 'invalid\nservice',
      ), jsonEncode(config));
    });

    test('Config Forgery Engine rejects oversized or malformed IP ranges atomically', () {
      final input = jsonEncode(_tlsConfig());
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, ipRangeCidr: '10.0.0.0/8',
      ), input);
      expect(app.KingConfigForgeryEngine.applyConfiguration(
        input, ipRangeCidr: 'not-an-ip/24',
      ), input);
    });

    test('Config Forgery Engine merges DNS overrides and preserves custom resolvers', () {
      final config = _tlsConfig();
      config['dns'] = <String, dynamic>{
        'servers': <dynamic>['https://resolver.owner.example/dns-query'],
        'queryStrategy': 'UseIPv4',
      };
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config),
        dns: <String, dynamic>{
          'servers': <dynamic>['https://resolver.new.example/dns-query'],
          'tag': 'owner-added',
        },
      );
      final dns = (jsonDecode(output) as Map<String, dynamic>)['dns'] as Map;
      expect(dns['servers'], <dynamic>[
        'https://resolver.owner.example/dns-query',
        'https://resolver.new.example/dns-query',
      ]);
      expect(dns['queryStrategy'], 'UseIPv4');
      expect(dns['tag'], 'owner-added');
    });

    test('Config Forgery Engine explicitly substitutes DNS servers without dropping DNS policy', () {
      final config = _tlsConfig();
      config['dns'] = <String, dynamic>{
        'servers': <dynamic>['https://old-resolver.example/dns-query'],
        'queryStrategy': 'UseIPv4',
        'tag': 'owner-policy',
      };
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config),
        dns: <String, dynamic>{
          'servers': <dynamic>['https://new-resolver.example/dns-query'],
        },
        replaceDnsServers: true,
      );
      final dns = (jsonDecode(output) as Map<String, dynamic>)['dns'] as Map;
      expect(dns['servers'], <dynamic>['https://new-resolver.example/dns-query']);
      expect(dns['queryStrategy'], 'UseIPv4');
      expect(dns['tag'], 'owner-policy');
    });

    test('Config Forgery Engine updates WS Host case-insensitively without dropping headers', () {
      final config = _tlsConfig();
      config['outbounds'][0]['streamSettings']['wsSettings'] = <String, dynamic>{
        'path': '/old',
        'headers': <String, dynamic>{'host': 'old.example.net', 'X-Owner': 'keep'},
      };
      final output = app.KingConfigForgeryEngine.applyConfiguration(
        jsonEncode(config), host: 'new.example.net',
      );
      final headers = (jsonDecode(output) as Map<String, dynamic>)
          ['outbounds'][0]['streamSettings']['wsSettings']['headers'] as Map;
      expect(headers['host'], 'new.example.net');
      expect(headers.containsKey('Host'), isFalse);
      expect(headers['X-Owner'], 'keep');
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

    test('Xray compatibility validates extended TCP socket options', () {
      final config = _tlsConfig();
      final sockopt = config['outbounds'][0]['streamSettings']['sockopt'] as Map;
      sockopt.addAll(<String, dynamic>{
        'tcpMaxSeg': 1280,
        'tcpKeepAliveIdle': 45,
        'tcpUserTimeout': 12000,
        'tcpWindowClamp': 65535,
        'tcpMptcp': true,
        'tcpcongestion': 'bbr',
      });
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        isEmpty,
      );

      sockopt['tcpcongestion'] = {'invalid': true};
      expect(
        app.KingXrayConfigCompatibilityEngine.inspect(jsonEncode(config)),
        contains(contains('invalid_tcp_congestion:')),
      );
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
    test('ALPN discovery preserves opaque case and rejects malformed tokens', () {
      const upper = 'King-Probe/1';
      const lower = 'king-probe/1';
      expect(app.natRegisterDiscoveredAlpn(upper), isTrue);
      expect(app.natRegisterDiscoveredAlpn(upper), isFalse);
      // ALPN identifiers are case-sensitive opaque protocol IDs.
      expect(app.natRegisterDiscoveredAlpn(lower), isTrue);
      for (final malformed in <String>[
        '',
        ' h2',
        'h2 ',
        'h2, http/1.1',
        'h2\n',
        'h2\t',
        'é',
      ]) {
        expect(
          app.natRegisterDiscoveredAlpn(malformed),
          isFalse,
          reason: 'Malformed ALPN token was accepted: $malformed',
        );
      }
    });

  });
}
