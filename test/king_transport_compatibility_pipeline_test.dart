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

  test('preserves every supported Xray TLS boolean switch', () {
    final original = source();
    final tlsOptions = {
      'disableSystemRoot': false,
      'useSystemCA': true,
      'enableSessionResumption': true,
      'rejectUnknownSni': false,
      'preferServerCipherSuites': true,
      'disableSNI': true,
    };
    final result = KingTransportCompatibilityPipeline.run(original, {
      'tls': tlsOptions,
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    final stream = (((result['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    expect(stream['tlsSettings'], containsPair('preferServerCipherSuites', true));
    expect(stream['tlsSettings'], containsPair('disableSNI', true));
    expect(stream['tlsSettings'], containsPair('disableSystemRoot', false));
    expect(stream['tlsSettings'], containsPair('useSystemCA', true));
    expect(result['runtimeVerified'], false);
  });

  test('rejects malformed types for supported Xray TLS boolean switches atomically', () {
    for (final option in ['preferServerCipherSuites', 'disableSNI']) {
      final original = source();
      final result = KingTransportCompatibilityPipeline.run(original, {
        'tls': {option: 'true'},
        'dns': {'servers': ['1.1.1.1']},
      }, outboundTag: 'proxy');

      expect(result['status'], 'INVALID', reason: option);
      expect(result['config'], original, reason: option);
    }
  });

  test('matches primary Xray cipher-suite control-character validation', () {
    final original = source();
    for (final codeUnit in [
      0x00, 0x01, 0x08, 0x0b, 0x0c, 0x0e, 0x1f, 0x7f,
    ]) {
      final invalidValue = 'TLS_AES_128_GCM_SHA256\${String.fromCharCode(codeUnit)}';
      final result = KingTransportCompatibilityPipeline.run(original, {
        'tls': {'cipherSuites': invalidValue},
      }, outboundTag: 'proxy');
      expect(result['status'], 'INVALID', reason: 'U+\${codeUnit.toRadixString(16)}');
      expect(result['config'], original);
    }

    // The primary Xray validator intentionally permits horizontal TAB.
    final tabValue = 'TLS_AES_128_GCM_SHA256\tTLS_AES_256_GCM_SHA384';
    final tabResult = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'cipherSuites': tabValue},
    }, outboundTag: 'proxy');
    expect(tabResult['status'], 'APPLIED');
    final stream = (((tabResult['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    expect((stream['tlsSettings'] as Map)['cipherSuites'], tabValue);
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
        'verifyPeerCertByName': 'origin.example.com,backup.example.com',
      },
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    final stream = (((result['config'] as Map)['outbounds'] as List).single
        as Map)['streamSettings'] as Map;
    final tls = stream['tlsSettings'] as Map;
    expect(tls['pinnedPeerCertSha256'],
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');
    expect(tls['verifyPeerCertByName'],
        'origin.example.com,backup.example.com');
  });

  test('rejects malformed Xray TLS pinning and peer-name fields atomically', () {
    final original = source();
    for (final patch in [
      {'pinnedPeerCertSha256': 'not-a-sha256-pin'},
      {'verifyPeerCertByName': 'valid.example.com, bad name'},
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

  test('preserves Xray DNS host and policy sections without explicit servers', () {
    for (final dns in [
      {
        'hosts': {'service.example': '192.0.2.44'},
        'queryStrategy': 'UseSystem',
        'customExtension': {'keep': true},
      },
      {
        'servers': null,
        'hosts': {'service.example': ['192.0.2.44', '2001:db8::44']},
      },
    ]) {
      final result = KingTransportCompatibilityPipeline.run(source(), {
        'dns': dns,
      }, outboundTag: 'proxy');

      expect(result['status'], 'APPLIED');
      expect((result['config'] as Map)['dns'], dns);
      expect(result['runtimeVerified'], false);
    }
  });

  test('preserves an explicitly empty Xray DNS server list', () {
    final dns = {
      'servers': <dynamic>[],
      'queryStrategy': 'UseSystem',
      'customExtension': {'preserve': true},
    };
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'dns': dns,
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    expect((result['config'] as Map)['dns'], dns);
    expect(result['runtimeVerified'], false);
  });

  test('preserves every Xray DNS resolver scheme supported by the full config engine', () {
    final resolvers = [
      'https://dns.example/dns-query',
      'https+local://dns.example/dns-query',
      'tcp://dns.example',
      'tcp+local://dns.example',
      'h2c://dns.example/dns-query',
      'quic+local://dns.example',
      'tls://dns.example',
      'quic://dns.example',
      'fakedns',
      'localhost',
    ];
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'dns': {'servers': resolvers},
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    expect((result['config'] as Map)['dns']['servers'], resolvers);
  });

  test('composes Xray object-form DNS nameservers without dropping metadata', () {
    final nameserver = {
      'address': 'https://dns.example/dns-query',
      'port': 443,
      'clientIp': '192.0.2.10',
      'queryStrategy': 'UseIPv4',
      'skipFallback': true,
      'domains': ['geosite:private'],
      'extension': {'owner': 'preserve'},
    };
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'dns': {'servers': [nameserver]},
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    expect(((result['config'] as Map)['dns']['servers'] as List).single,
        nameserver);
  });

  test('rejects malformed object-form DNS nameservers atomically', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {'network': 'grpc', 'grpcSettings': {'serviceName': 'safe'}},
      'dns': {'servers': [{'address': 'dns.example', 'port': 70000}]},
    }, outboundTag: 'proxy');

    expect(result['status'], 'INVALID');
    expect(result['config'], original);
    expect(result['baselineSha256'], result['resultSha256']);
  });

  test('validates DNS root policy and host mappings while preserving extensions', () {
    final dns = {
      'servers': ['https://dns.example/dns-query'],
      'queryStrategy': 'UseSystem',
      'clientIp': '192.0.2.20',
      'hosts': {'service.example': ['192.0.2.30', '2001:db8::30']},
      'enableParallelQuery': true,
      'customExtension': {'keep': true},
    };
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'dns': dns,
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    expect((result['config'] as Map)['dns'], dns);
  });

  test('rejects malformed DNS root policy without partial composition', () {
    final original = source();
    final result = KingTransportCompatibilityPipeline.run(original, {
      'transport': {'network': 'grpc', 'grpcSettings': {'serviceName': 'safe'}},
      'dns': {
        'servers': ['9.9.9.9'],
        'queryStrategy': 'UseBogus',
      },
    }, outboundTag: 'proxy');

    expect(result['status'], 'INVALID');
    expect(result['config'], original);
  });

  test('accepts HTTPS DNS resolvers addressed by IPv4 and IPv6 literals', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'dns': {
        'servers': [
          'https://192.0.2.1/dns-query',
          'https://[2001:db8::1]/dns-query',
        ],
      },
    }, outboundTag: 'proxy');

    expect(result['status'], 'APPLIED');
    expect((result['config'] as Map)['dns']['servers'], [
      'https://192.0.2.1/dns-query',
      'https://[2001:db8::1]/dns-query',
    ]);
    expect(result['runtimeVerified'], false);
  });

  test('accepts IP-address ECH DNS discovery endpoints', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'tls': {'echConfigList': 'https://192.0.2.1/dns-query'},
    }, outboundTag: 'proxy');
    expect(result['status'], 'APPLIED');
    expect(result['runtimeVerified'], false);
  });

  test('preserves opaque Xray ECHConfigList strings supported by the primary engine', () {
    const echValues = [
      'future-xray-ech-format:v2;resolver=custom',
      'custom+https://resolver.example/dns-query?profile=king',
      'AQID',
    ];
    for (final echConfigList in echValues) {
      final result = KingTransportCompatibilityPipeline.run(source(), {
        'tls': {'echConfigList': echConfigList},
      }, outboundTag: 'proxy');
      expect(result['status'], 'APPLIED', reason: echConfigList);
      final stream = (((result['config'] as Map)['outbounds'] as List).single
          as Map)['streamSettings'] as Map;
      expect((stream['tlsSettings'] as Map)['echConfigList'],
          echConfigList, reason: echConfigList);
      expect(result['runtimeVerified'], false);
    }
  });

  test('rejects non-string ECHConfigList while retaining primary TLS 1.3 checks', () {
    final original = source();
    final malformed = KingTransportCompatibilityPipeline.run(original, {
      'tls': {'echConfigList': ['not-a-string']},
    }, outboundTag: 'proxy');
    expect(malformed['status'], 'INVALID');
    expect(malformed['config'], original);

    final incompatibleVersion = KingTransportCompatibilityPipeline.run(original, {
      'tls': {
        'echConfigList': 'future-xray-ech-format:v2',
        'minVersion': '1.2',
        'maxVersion': '1.2',
      },
    }, outboundTag: 'proxy');
    expect(incompatibleVersion['status'], 'INVALID');
    expect(incompatibleVersion['config'], original);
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

}
