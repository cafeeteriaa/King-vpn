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
  test('DNS endpoint validation rejects control characters and backslashes atomically', () {
    final originalDns = <String, dynamic>{
      'servers': <dynamic>[
        '1.1.1.1',
        'https://resolver.example/dns-query',
        <String, dynamic>{'address': 'preserve-me'},
      ],
      'queryStrategy': 'UseIPv4',
      'tag': 'existing-dns-extension',
    };

    for (final unsafe in <String>[
      'https://resolver.example/dns-query path',
      'https://resolver.example/dns-query\r\nInjected: yes',
      'https://resolver.example\\dns-query',
      'https://resolver.example/dns-query\t',
    ]) {
      final source = <String, dynamic>{
        'dns': <String, dynamic>{
          'servers': List<dynamic>.from(originalDns['servers'] as List),
          'queryStrategy': originalDns['queryStrategy'],
          'tag': originalDns['tag'],
        },
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
        ],
      };

      final result = KingConfigProfileTransformationEngine.apply(
        source,
        KingConfigTransformationProfile(dnsServers: <String>[unsafe]),
      );

      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['DNS Configuration/Substitution']['status'],
        KingConfigProfileTransformationEngine.invalid,
      );
      expect(result['dns'], originalDns);
    }
  });

  test('DNS endpoint validation accepts the documented localhost resolver', () {
    final result = KingConfigProfileTransformationEngine.apply(
      <String, dynamic>{
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
        ],
      },
      const KingConfigTransformationProfile(
        dnsServers: <String>['localhost'],
      ),
    );

    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['DNS Configuration/Substitution']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    expect((result['dns'] as Map)['servers'], <String>['localhost']);
  });

  test('DNS endpoint validation accepts Xray h2c, local QUIC and FakeDNS forms', () {
    final endpoints = <String>[
      'h2c://dns.example/dns-query',
      'quic+local://dns.example',
      'fakedns',
    ];
    final result = KingConfigProfileTransformationEngine.apply(
      <String, dynamic>{
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
        ],
      },
      KingConfigTransformationProfile(dnsServers: endpoints),
    );
    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['DNS Configuration/Substitution']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    expect((result['dns'] as Map)['servers'], endpoints);
  });

  test('DNS endpoint validation rejects invalid object ports and malformed hosts atomically', () {
    for (final dns in <Map<String, dynamic>>[
      {'servers': [{'address': '1.1.1.1', 'port': 0}]},
      {'hosts': {'example.com': <dynamic>['1.1.1.1', 42]}},
      {'hosts': {'example.com': ''}},
    ]) {
      final source = <String, dynamic>{
        'dns': dns,
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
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
      expect(jsonEncode(_stripKingConfigDiagnostics(result)), before);
    }
  });

  test('DNS host mapping keys reject whitespace and control-character injection atomically', () {
    for (final unsafeKey in <String>[
      '',
      ' example.com',
      'example.com ',
      'example.com\\admin',
      'example.com\nInjected',
      'example.com\tInjected',
    ]) {
      final source = <String, dynamic>{
        'dns': <String, dynamic>{
          'hosts': <String, dynamic>{unsafeKey: '1.1.1.1'},
        },
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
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
      expect(jsonEncode(_stripKingConfigDiagnostics(result)), before);
    }
  });

  test('DNS host mapping preserves supported domain selector prefixes', () {
    final hosts = <String, dynamic>{
      'domain:example.com': '1.1.1.1',
      'full:cdn.example.net': <String>['1.0.0.1', '1.1.1.1'],
      'geosite:category-ads-all': '127.0.0.1',
    };
    final source = <String, dynamic>{
      'dns': <String, dynamic>{'hosts': hosts},
      'outbounds': <dynamic>[
        <String, dynamic>{
          'tag': 'direct',
          'protocol': 'freedom',
          'settings': <String, dynamic>{},
        },
      ],
    };
    final result = KingConfigProfileTransformationEngine.apply(
      source,
      KingConfigTransformationProfile(
        rootSections: {'dns': {'hosts': hosts}},
      ),
    );
    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    expect((result['dns'] as Map)['hosts'], hosts);
  });

  test('DNS endpoint validation accepts IPv4 and IPv6 literal HTTPS resolver hosts', () {
    const endpoints = <String>[
      'https://1.1.1.1/dns-query',
      'https://[2001:db8::1]/dns-query',
    ];
    final result = KingConfigProfileTransformationEngine.apply(
      <String, dynamic>{
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
        ],
      },
      const KingConfigTransformationProfile(dnsServers: endpoints),
    );

    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['DNS Configuration/Substitution']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    expect((result['dns'] as Map)['servers'], endpoints);
  });

  test('DNS endpoint validation rejects malformed IPv6 resolver literals atomically', () {
    const unsafe = 'https://[2001:::1]/dns-query';
    final source = <String, dynamic>{
      'dns': <String, dynamic>{'servers': <String>['1.1.1.1']},
      'outbounds': <dynamic>[
        <String, dynamic>{
          'tag': 'direct',
          'protocol': 'freedom',
          'settings': <String, dynamic>{},
        },
      ],
    };
    final before = jsonEncode(source);
    final result = KingConfigProfileTransformationEngine.apply(
      source,
      const KingConfigTransformationProfile(dnsServers: <String>[unsafe]),
    );

    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['DNS Configuration/Substitution']['status'],
      KingConfigProfileTransformationEngine.invalid,
    );
    expect(jsonEncode(_stripKingConfigDiagnostics(result)), before);
  });

  test('DNS endpoint validation continues to accept ordinary IP and HTTPS resolvers', () {
    final result = KingConfigProfileTransformationEngine.apply(
      <String, dynamic>{
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'direct',
            'protocol': 'freedom',
            'settings': <String, dynamic>{},
          },
        ],
      },
      const KingConfigTransformationProfile(
        dnsServers: <String>[
          '1.1.1.1',
          'https://dns.example/dns-query',
        ],
      ),
    );

    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['DNS Configuration/Substitution']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    expect((result['dns'] as Map)['servers'], <String>[
      '1.1.1.1',
      'https://dns.example/dns-query',
    ]);
  });
}
