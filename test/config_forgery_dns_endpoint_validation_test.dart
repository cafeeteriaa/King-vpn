import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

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
