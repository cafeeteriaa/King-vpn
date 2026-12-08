import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

void main() {
  test('full Xray config accepts empty optional TLS fields and FromMitM', () {
    for (final serverName in ['', 'FromMitM', '[2001:db8::1]']) {
      final source = <String, dynamic>{
        'outbounds': <dynamic>[
          <String, dynamic>{
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': <String, dynamic>{'vnext': <dynamic>[]},
            'streamSettings': <String, dynamic>{
              'network': 'tcp',
              'security': 'tls',
              'tlsSettings': <String, dynamic>{
                'serverName': serverName,
                'fingerprint': '',
                'verifyPeerCertByName': '',
                'pinnedPeerCertSha256': '',
                'echConfigList': '',
                'allowInsecure': false,
              },
            },
          },
        ],
      };

      final result = KingConfigProfileTransformationEngine.apply(
        source,
        const KingConfigTransformationProfile(
          rootSections: <String, dynamic>{
            'log': <String, dynamic>{'loglevel': 'warning'},
          },
        ),
      );

      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.applied,
        reason: 'Xray serverName: $serverName',
      );
      final tls = (((result['outbounds'] as List).single as Map)
          ['streamSettings'] as Map)['tlsSettings'] as Map;
      expect(tls['serverName'], serverName);
      expect(tls['fingerprint'], '');
      expect(tls['verifyPeerCertByName'], '');
      expect(tls['pinnedPeerCertSha256'], '');
      expect(tls['echConfigList'], '');
    }
  });

  test('still rejects TLS certificate verification bypass', () {
    final source = <String, dynamic>{
      'outbounds': <dynamic>[
        <String, dynamic>{
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': <String, dynamic>{'vnext': <dynamic>[]},
          'streamSettings': <String, dynamic>{
            'network': 'tcp',
            'security': 'tls',
            'tlsSettings': <String, dynamic>{'allowInsecure': true},
          },
        },
      ],
    };

    final result = KingConfigProfileTransformationEngine.apply(
      source,
      const KingConfigTransformationProfile(
        rootSections: <String, dynamic>{
          'log': <String, dynamic>{'loglevel': 'warning'},
        },
      ),
    );

    expect(
      KingConfigProfileTransformationEngine.reportFrom(result)
          ['Full Configuration Composition']['status'],
      KingConfigProfileTransformationEngine.invalid,
    );
    expect(result['outbounds'], source['outbounds']);
  });
}
