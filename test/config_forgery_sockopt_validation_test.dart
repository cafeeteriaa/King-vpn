import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

Map<String, dynamic> _source() => <String, dynamic>{
  'outbounds': <dynamic>[
    <String, dynamic>{
      'tag': 'proxy',
      'protocol': 'vless',
      'settings': <String, dynamic>{'vnext': <dynamic>[]},
      'streamSettings': <String, dynamic>{
        'network': 'tcp',
        'security': 'none',
        'sockopt': <String, dynamic>{
          'tcpFastOpen': true,
          'futureKernelOption': <String, dynamic>{'keep': true},
        },
      },
    },
  ],
};

void main() {
  test('full outbound composition rejects malformed known sockopt fields atomically', () {
    final cases = <Map<String, dynamic>>[
      <String, dynamic>{'tcpFastOpen': 'true'},
      <String, dynamic>{'mark': -1},
      <String, dynamic>{'tcpKeepAliveInterval': 86401},
      <String, dynamic>{'tcpMaxSeg': 100},
      <String, dynamic>{'tproxy': 'transparent'},
      <String, dynamic>{'dialerProxy': ''},
      <String, dynamic>{'tcpcongestion': 'bad value'},
    ];

    for (final patch in cases) {
      final source = _source();
      final original = source['outbounds'];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        KingConfigTransformationProfile(
          outboundComponents: <String, dynamic>{
            'streamSettings': <String, dynamic>{
              'sockopt': patch,
            },
          },
        ),
      );

      expect(result['outbounds'], original, reason: 'Rejected patch: $patch');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.invalid,
        reason: 'Rejected patch: $patch',
      );
    }
  });

  test('full outbound composition preserves valid sockopt and unknown extensions', () {
    final result = KingConfigProfileTransformationEngine.apply(
      _source(),
      const KingConfigTransformationProfile(
        outboundComponents: <String, dynamic>{
          'streamSettings': <String, dynamic>{
            'sockopt': <String, dynamic>{
              'tcpKeepAliveInterval': 30,
              'tcpMaxSeg': 1400,
              'futureKernelOption': <String, dynamic>{'added': true},
            },
          },
        },
      ),
    );

    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    final sockopt = (((result['outbounds'] as List).first as Map)
        ['streamSettings'] as Map)['sockopt'] as Map;
    expect(sockopt['tcpFastOpen'], true);
    expect(sockopt['tcpKeepAliveInterval'], 30);
    expect(sockopt['tcpMaxSeg'], 1400);
    expect(sockopt['futureKernelOption'], <String, dynamic>{'keep': true, 'added': true});
  });
}
