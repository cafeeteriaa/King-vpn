import 'package:flutter_test/flutter_test.dart';
import '../lib/king_transport_compatibility_pipeline.dart';

void main() {
  Map<String, dynamic> source() => {
    'outbounds': [{
      'tag': 'proxy',
      'protocol': 'vless',
      'settings': {'vnext': [{'address': 'origin.example.com', 'port': 443}]},
      'streamSettings': {
        'network': 'ws',
        'security': 'tls',
        'wsSettings': {'path': '/old', 'headers': {'Host': 'origin.example.com'}},
        'tlsSettings': {
          'serverName': 'origin.example.com',
          'minVersion': '1.2',
          'maxVersion': '1.3',
        },
      },
    }],
  };

  test('composes transport, TLS, DNS and routing in one atomic pass', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {'serviceName': 'king-edge'},
      },
      'tls': {'minVersion': '1.3', 'maxVersion': '1.3', 'alpn': ['h2']},
      'dns': {'servers': ['1.1.1.1', 'https://dns.google/dns-query']},
      'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': []},
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    expect(result['runtimeVerified'], false);
    final config = result['config'] as Map;
    final outbound = (config['outbounds'] as List).single as Map;
    final stream = outbound['streamSettings'] as Map;
    expect(stream['network'], 'grpc');
    expect((stream['wsSettings'] as Map)['path'], '/old');
    expect((stream['grpcSettings'] as Map)['serviceName'], 'king-edge');
    expect((stream['tlsSettings'] as Map)['alpn'], ['h2']);
    expect((config['dns'] as Map)['servers'], ['1.1.1.1', 'https://dns.google/dns-query']);
    expect((config['routing'] as Map)['domainStrategy'], 'IPIfNonMatch');
    expect(result['baselineSha256'], isNot(result['resultSha256']));
  });

  test('preserves unknown TLS extensions and inactive transport settings', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {'serviceName': 'future-compatible'},
      },
      'tls': {
        'minVersion': '1.3',
        'maxVersion': '1.3',
        'futureExtension': {'opaque': [1, 2, 3]},
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final config = result['config'] as Map;
    final stream = ((config['outbounds'] as List).single as Map)['streamSettings'] as Map;
    expect((stream['wsSettings'] as Map)['path'], '/old');
    expect((stream['tlsSettings'] as Map)['futureExtension'], {'opaque': [1, 2, 3]});
  });

  test('fails closed and returns the untouched source for invalid TLS', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'minVersion': '1.3', 'maxVersion': '1.2'},
      'dns': {'servers': ['9.9.9.9']},
    }, outboundTag: 'proxy');

    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['baselineSha256'], result['resultSha256']);
  });

  test('rejects explicit TLS certificate verification bypass', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'allowInsecure': true},
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], original);
  });

  test('rejects malformed DNS and does not partially apply transport', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {'network': 'grpc', 'grpcSettings': {'serviceName': 'safe'}},
      'dns': {'servers': ['https://user:pass@bad.example/dns-query']},
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], original);
  });

  test('does not claim runtime verification for a serialized config', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'routing': {'domainStrategy': 'AsIs'},
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    expect(result['runtimeVerified'], false);
    expect(result['stages'].values, everyElement('APPLIED'));
  });

  test('rejects unknown outbound tags without changing the source', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'dns': {'servers': ['8.8.8.8']},
    }, outboundTag: 'missing');
    expect(result['status'], 'UNSUPPORTED');
    expect(result['config'], original);
  });
  test('updates only the selected outbound and preserves inactive transport blocks', () {
    final original = source();
    final expanded = <String, dynamic>{
      ...original,
      'outbounds': [
        {'tag': 'direct', 'protocol': 'freedom'},
        ...(original['outbounds'] as List),
      ],
      'customRootExtension': {'preserve': true},
    };
    final result = KingTransportCompatibilityPipeline.run(expanded, {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {'serviceName': 'selected-only'},
      },
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    final config = result['config'] as Map;
    final outbounds = config['outbounds'] as List;
    expect(outbounds.first, {'tag': 'direct', 'protocol': 'freedom'});
    final stream = (outbounds[1] as Map)['streamSettings'] as Map;
    expect(stream['network'], 'grpc');
    expect((stream['wsSettings'] as Map)['path'], '/old');
    expect((stream['grpcSettings'] as Map)['serviceName'], 'selected-only');
    expect(config['customRootExtension'], {'preserve': true});
  });

  test('rejects unknown transport atomically', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {'network': 'not-an-xray-transport'},
      'dns': {'servers': ['9.9.9.9']},
    }, outboundTag: 'proxy');

    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['baselineSha256'], result['resultSha256']);
  });

  test('rejects malformed IP literals and accepts valid IPv6 DNS servers', () {
    final original = source();
    final malformed = KingTransportCompatibilityPipeline.run(original, {
      'dns': {'servers': ['2001:::1']},
    }, outboundTag: 'proxy');
    expect(malformed['status'], 'INVALID');
    expect(malformed['config'], original);

    final valid = KingTransportCompatibilityPipeline.run(original, {
      'dns': {'servers': ['2001:db8::1']},
    }, outboundTag: 'proxy');
    expect(valid['status'], 'APPLIED');
    expect((valid['config'] as Map)['dns']['servers'], ['2001:db8::1']);
    expect(valid['runtimeVerified'], false);
  });

  test('returns INVALID instead of throwing for a non-JSON cyclic source', () {
    final cyclic = <String, dynamic>{};
    cyclic['self'] = cyclic;
    final result = KingTransportCompatibilityPipeline.run(cyclic, {
      'dns': {'servers': ['1.1.1.1']},
    });

    expect(result['status'], 'INVALID');
    expect(identical(result['config'], cyclic), isTrue);
    expect(result['runtimeVerified'], false);
    expect(result['baselineSha256'], '');
    expect(result['resultSha256'], '');
  });

  test('accepts Xray TLS pinning and peer-name fields in their native string form', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {
        'pinnedPeerCertSha256': '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'verifyPeerCertByName': 'origin.example.com, backup.example.com',
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final stream = (((result['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    final tls = stream['tlsSettings'] as Map;
    expect(tls['pinnedPeerCertSha256'],
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');
    expect(tls['verifyPeerCertByName'],
        'origin.example.com, backup.example.com');
  });

  test('rejects malformed Xray TLS pinning and peer-name fields atomically', () {
    final original = source();
    for (final patch in [
      {'pinnedPeerCertSha256': 'not-a-sha256-pin'},
      {'verifyPeerCertByName': 'valid.example.com, bad name'},
      {'verifyPeerCertByName': ' origin.example.com '},
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'tls': patch,
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID');
      expect(result['config'], original);
    }
  });

  test('accepts Xray ECH DNS discovery without forcing explicit TLS version fields', () {
    final original = source();
    for (final ech in [
      'https://dns.example.net/dns-query',
      'origin.example.com+https://dns.example.net/dns-query',
      'AQID',
      '+w==',
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'tls': {'echConfigList': ech},
      }, outboundTag: 'proxy');
      expect(result['status'], 'APPLIED', reason: ech);
      expect(result['runtimeVerified'], false);
    }
  });

  test('preserves empty optional TLS defaults and the FromMitM sentinel', () {
    for (final serverName in ['', 'FromMitM']) {
      final result = KingTransportCompatibilityPipeline.run(source(), {
        'tls': {
          'serverName': serverName,
          'fingerprint': '',
          'verifyPeerCertByName': '',
          'pinnedPeerCertSha256': '',
          'echConfigList': '',
        },
      }, outboundTag: 'proxy');
      expect(result['status'], 'APPLIED', reason: serverName);
      final stream = (((result['config'] as Map)['outbounds'] as List).single
          as Map)['streamSettings'] as Map;
      final tls = stream['tlsSettings'] as Map;
      expect(tls['serverName'], serverName);
      expect(tls['verifyPeerCertByName'], '');
      expect(tls['pinnedPeerCertSha256'], '');
      expect(tls['echConfigList'], '');
      expect(result['runtimeVerified'], false);
    }
  });

  test('accepts IP-address ECH DNS discovery endpoints', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'tls': {'echConfigList': 'https://192.0.2.1/dns-query'},
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    expect(result['runtimeVerified'], false);
  });

  test('rejects padded DNS endpoints instead of validating a trimmed copy', () {
    final original = source();
    for (final endpoint in [
      ' 1.1.1.1 ',
      ' https://dns.example/dns-query ',
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'dns': {'servers': [endpoint]},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: endpoint);
      expect(result['config'], original, reason: endpoint);
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('rejects padded TLS server names instead of serializing invalid whitespace', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'serverName': ' origin.example.com '},
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['baselineSha256'], result['resultSha256']);
  });

  test('rejects DNS resolver control bytes and whitespace without changing source', () {
    final original = source();
    for (final endpoint in [
      'https://dns.example/dns-query\t',
      'https://dns.example/dns-query\r\nInjected: yes',
      'https://dns.example/dns-query path',
      'https://dns.example\\dns-query',
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'dns': {'servers': [endpoint]},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: endpoint);
      expect(result['config'], original, reason: endpoint);
    }
  });

  test('rejects padded ECH discovery values without changing the source', () {
    final original = source();
    for (final ech in [
      ' https://dns.example/dns-query',
      'https://dns.example/dns-query ',
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'tls': {'echConfigList': ech},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: ech);
      expect(result['config'], original, reason: ech);
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('rejects ECH discovery control bytes instead of trimming them away', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'echConfigList': 'https://dns.example/dns-query\t'},
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], original);
  });

  test('rejects ECH when explicit TLS bounds exclude TLS 1.3', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {
        'echConfigList': 'AQID',
        'minVersion': '1.2',
        'maxVersion': '1.2',
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], original);
  });

  test('accepts IP literals as TLS server names', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'serverName': '192.0.2.10'},
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
  });


  test('rejects cyclic profile values before any composition is applied', () {
    final original = source();
    final cyclic = <String, dynamic>{};
    cyclic['self'] = cyclic;
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {'extension': cyclic},
      },
      'dns': {'servers': ['9.9.9.9']},
    }, outboundTag: 'proxy');

    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['stages']['schema'], 'INVALID');
    expect(result['baselineSha256'], result['resultSha256']);
    expect(result['runtimeVerified'], false);
  });

  test('rejects non-JSON profile objects before merging transport or DNS', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {'extension': Object()},
      },
      'dns': {'servers': ['1.1.1.1']},
    }, outboundTag: 'proxy');

    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['stages']['schema'], 'INVALID');
    expect(result['baselineSha256'], result['resultSha256']);
    expect(result['runtimeVerified'], false);
  });


  test('reports unknown top-level profile capabilities as unsupported', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {'network': 'grpc'},
      'clientHelloRewrite': {'fingerprint': 'custom-profile'},
    }, outboundTag: 'proxy');

    expect(result['status'], 'UNSUPPORTED');
    expect(result['config'], original);
    expect(result['stages']['schema'], 'UNSUPPORTED');
    expect(result['baselineSha256'], result['resultSha256']);
    expect(result['runtimeVerified'], false);
    expect(result['reason'], contains('clientHelloRewrite'));
  });

  test('rejects control characters in WebSocket and HTTPUpgrade paths atomically', () {
    final original = source();
    for (final network in ['ws', 'httpupgrade']) {
      final section = network == 'ws' ? 'wsSettings' : 'httpupgradeSettings';
      final result = KingTransportCompatibilityPipeline.run(original, {
        'transport': {
          'network': network,
          section: {'path': '/safe\r\nInjected: yes'},
        },
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: network);
      expect(result['config'], original, reason: network);
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('rejects malformed gRPC typed fields without applying any profile stage', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {'serviceName': <String>['not', 'a', 'string']},
      },
      'dns': {'servers': ['1.1.1.1']},
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['baselineSha256'], result['resultSha256']);
  });

  test('preserves unknown transport extension fields while validating known fields', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'transport': {
        'network': 'grpc',
        'grpcSettings': {
          'serviceName': 'king-edge',
          'futureExtension': {'enabled': true, 'mode': 'opaque'},
        },
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final stream = (((result['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    expect((stream['grpcSettings'] as Map)['futureExtension'],
        {'enabled': true, 'mode': 'opaque'});
  });

  test('applies validated Xray REALITY settings only to REALITY outbounds', () {
    final original = source();
    final outbound = (original['outbounds'] as List).single as Map;
    (outbound['streamSettings'] as Map)['security'] = 'reality';
    final result = KingTransportCompatibilityPipeline.run(original, {
      'reality': {
        'serverName': 'cover.example.com',
        'fingerprint': 'chrome',
        'publicKey': 'valid-public-key-material',
        'shortId': 'a1b2c3d4',
        'spiderX': '/assets',
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final stream = (((result['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    expect(stream['realitySettings']['shortId'], 'a1b2c3d4');
    expect(result['runtimeVerified'], false);
  });

  test('rejects malformed REALITY short IDs and leaves source unchanged', () {
    final original = source();
    final outbound = (original['outbounds'] as List).single as Map;
    (outbound['streamSettings'] as Map)['security'] = 'reality';
    for (final shortId in ['xyz123', 'abc', '0123456789abcdef0']) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'reality': {'shortId': shortId},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: shortId);
      expect(result['config'], original, reason: shortId);
    }
  });

  test('composes Xray DNS policy, hosts and resolver options', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'dns': {
        'servers': ['1.1.1.1', 'https://dns.example.net/dns-query'],
        'queryStrategy': 'UseIPv4',
        'disableCache': true,
        'disableFallback': true,
        'clientIp': '192.0.2.10',
        'hosts': {
          'service.example.com': '192.0.2.20',
          'cdn.example.com': ['192.0.2.21', '192.0.2.22'],
        },
        'futureDnsExtension': {'keep': true},
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final dns = (result['config'] as Map)['dns'] as Map;
    expect(dns['queryStrategy'], 'UseIPv4');
    expect(dns['hosts']['cdn.example.com'], ['192.0.2.21', '192.0.2.22']);
    expect(dns['futureDnsExtension'], {'keep': true});
    expect(result['runtimeVerified'], false);
  });

  test('rejects malformed Xray DNS policy fields atomically', () {
    final original = source();
    for (final patch in [
      {'servers': ['1.1.1.1'], 'queryStrategy': 'UseIPv5'},
      {'servers': ['1.1.1.1'], 'disableCache': 'true'},
      {'servers': ['1.1.1.1'], 'clientIp': '192.0.2.999'},
      {'servers': ['1.1.1.1'], 'hosts': {'bad.example': [1]}},
      {'servers': ['1.1.1.1'], 'tag': 'bad\\r\\nTag'},
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'dns': patch,
        'routing': {'domainStrategy': 'IPIfNonMatch'},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: patch.toString());
      expect(result['config'], original, reason: patch.toString());
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('composes validated Xray outbound mux settings and preserves extensions', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'mux': {
        'enabled': true,
        'concurrency': 8,
        'xudpConcurrency': 16,
        'xudpProxyUDP443': 'allow',
        'futureMuxExtension': {'retained': true},
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final outbound = ((result['config'] as Map)['outbounds'] as List).single as Map;
    expect(outbound['mux']['enabled'], true);
    expect(outbound['mux']['concurrency'], 8);
    expect(outbound['mux']['xudpProxyUDP443'], 'allow');
    expect(outbound['mux']['futureMuxExtension'], {'retained': true});
    expect(result['runtimeVerified'], false);
  });

  test('rejects malformed Xray mux settings atomically', () {
    final original = source();
    for (final patch in [
      {'enabled': 'true'},
      {'concurrency': 1025},
      {'concurrency': -2},
      {'xudpConcurrency': 1.5},
      {'xudpProxyUDP443': 'sometimes'},
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'mux': patch,
        'dns': {'servers': ['1.1.1.1']},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: patch.toString());
      expect(result['config'], original, reason: patch.toString());
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('validates common Xray routing rules and preserves extension fields', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'routing': {
        'domainStrategy': 'IPIfNonMatch',
        'domainMatcher': 'hybrid',
        'rules': [
          {
            'type': 'field',
            'domain': ['domain:example.com', 'geosite:category-ads-all'],
            'ip': ['geoip:private'],
            'network': ['tcp', 'udp'],
            'port': '443,1000-2000',
            'outboundTag': 'proxy',
            'futureRuleExtension': {'keep': true},
          },
        ],
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final routing = (result['config'] as Map)['routing'] as Map;
    expect(routing['domainMatcher'], 'hybrid');
    expect(routing['rules'][0]['futureRuleExtension'], {'keep': true});
    expect(result['runtimeVerified'], false);
  });

  test('rejects malformed Xray routing fields without partial DNS changes', () {
    final original = source();
    for (final patch in [
      {'domainStrategy': 'unsafe-mode'},
      {'domainMatcher': 'unknown'},
      {'rules': 'not-a-list'},
      {'rules': [42]},
      {'rules': [{'outboundTag': 'bad\\nTag'}]},
      {'rules': [{'domain': [1, 2, 3]}]},
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'routing': patch,
        'dns': {'servers': ['9.9.9.9']},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: patch.toString());
      expect(result['config'], original, reason: patch.toString());
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('composes validated Xray socket options and preserves extensions', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'sockopt': {
        'tcpFastOpen': true,
        'tcpNoDelay': true,
        'tcpKeepAliveInterval': 30,
        'mark': 42,
        'interface': 'tun0',
        'happyEyeballs': {'tryDelayMs': 250, 'prioritizeIPv6': true},
        'futureSocketExtension': {'enabled': true},
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final stream = (((result['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    expect(stream['sockopt']['tcpFastOpen'], true);
    expect(stream['sockopt']['tcpKeepAliveInterval'], 30);
    expect(stream['sockopt']['happyEyeballs']['tryDelayMs'], 250);
    expect(stream['sockopt']['futureSocketExtension'], {'enabled': true});
    expect(result['runtimeVerified'], false);
  });

  test('rejects malformed Xray socket options atomically', () {
    final original = source();
    for (final patch in [
      {'tcpFastOpen': 'yes'},
      {'mark': -1},
      {'tcpKeepAliveInterval': 2147483648},
      {'interface': 'tun0\\r\\nInjected: yes'},
      {'happyEyeballs': {'tryDelayMs': 60001}},
    ]) {
      final result = KingTransportCompatibilityPipeline.run(original, {
        'sockopt': patch,
        'dns': {'servers': ['1.1.1.1']},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: patch.toString());
      expect(result['config'], original, reason: patch.toString());
      expect(result['baselineSha256'], result['resultSha256']);
    }
  });

  test('does not apply REALITY fields to a TLS outbound', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'reality': {'fingerprint': 'chrome'},
    }, outboundTag: 'proxy');
    expect(result['status'], 'UNSUPPORTED');
    expect(result['config'], original);
  });

}
