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
          'verifyPeerCertByName': true,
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

  test('never accepts certificate verification bypass', () {
    final result = KingTransportCompatibilityPipeline.run(source(), {
      'tls': {'verifyPeerCertByName': false},
    }, outboundTag: 'proxy');
    expect(result['status'], 'INVALID');
    expect(result['config'], source());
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

}
