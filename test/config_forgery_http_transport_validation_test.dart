import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

void main() {
  Map<String, dynamic> source() => <String, dynamic>{
    'outbounds': <dynamic>[
      <String, dynamic>{
        'tag': 'proxy',
        'protocol': 'vless',
        'settings': <String, dynamic>{'vnext': <dynamic>[]},
        'streamSettings': <String, dynamic>{
          'network': 'http',
          'httpSettings': <String, dynamic>{
            'host': <String>['cdn.example.com'],
            'path': '/existing',
          },
        },
      },
    ],
  };

  test('HTTP transport rejects malformed host and path atomically', () {
    for (final invalidSettings in <Map<String, dynamic>>[
      <String, dynamic>{'host': 'bad host.example', 'path': '/ok'},
      <String, dynamic>{'host': <String>['good.example', 'bad/host'], 'path': '/ok'},
      <String, dynamic>{'host': 'good.example', 'path': 'relative'},
      <String, dynamic>{'host': 'good.example', 'path': '/safe\r\nInjected: yes'},
    ]) {
      final original = source();
      final result = KingConfigProfileTransformationEngine.applyFullProfile(
        original,
        <String, dynamic>{
          'outboundComponents': <String, dynamic>{
            'streamSettings': <String, dynamic>{
              'network': 'http',
              'httpSettings': invalidSettings,
            },
          },
        },
        outboundTag: 'proxy',
      );
      final outbounds = result['outbounds'] as List;
      final stream = (outbounds.first as Map)['streamSettings'] as Map;
      expect(stream['httpSettings'], <String, dynamic>{
        'host': <String>['cdn.example.com'],
        'path': '/existing',
      });
    }
  });

  test('HTTP transport accepts and preserves valid multi-host configuration', () {
    final result = KingConfigProfileTransformationEngine.applyFullProfile(
      source(),
      <String, dynamic>{
        'outboundComponents': <String, dynamic>{
          'streamSettings': <String, dynamic>{
            'network': 'http',
            'httpSettings': <String, dynamic>{
              'host': <String>['cdn.example.com', 'edge.example.net'],
              'path': '/tunnel',
              'futureOption': <String, dynamic>{'preserve': true},
            },
          },
        },
      },
      outboundTag: 'proxy',
    );
    final outbounds = result['outbounds'] as List;
    final stream = (outbounds.first as Map)['streamSettings'] as Map;
    expect(stream['httpSettings'], <String, dynamic>{
      'host': <String>['cdn.example.com', 'edge.example.net'],
      'path': '/tunnel',
      'futureOption': <String, dynamic>{'preserve': true},
    });
  });
}
