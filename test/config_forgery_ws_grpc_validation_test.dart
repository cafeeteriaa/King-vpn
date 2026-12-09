import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';

Map<String, dynamic> _source() => <String, dynamic>{
  'outbounds': <dynamic>[
    <String, dynamic>{
      'tag': 'proxy',
      'protocol': 'vless',
      'settings': <String, dynamic>{'vnext': <dynamic>[]},
      'streamSettings': <String, dynamic>{
        'network': 'ws',
        'security': 'none',
        'wsSettings': <String, dynamic>{
          'path': '/existing',
          'headers': <String, dynamic>{'Host': 'origin.example.com'},
          'futureWsOption': <String, dynamic>{'keep': true},
        },
      },
    },
  ],
};

void main() {
  test('full outbound composition rejects malformed WebSocket Host and gRPC authority', () {
    final cases = <Map<String, dynamic>>[
      <String, dynamic>{
        'network': 'ws',
        'wsSettings': <String, dynamic>{
          'headers': <String, dynamic>{'Host': 'bad host.example'},
        },
      },
      <String, dynamic>{
        'network': 'grpc',
        'grpcSettings': <String, dynamic>{
          'authority': 'bad authority.example',
        },
      },
      <String, dynamic>{
        'network': 'grpc',
        'grpcSettings': <String, dynamic>{
          'serviceName': ' ',
        },
      },
    ];

    for (final streamPatch in cases) {
      final source = _source();
      final original = source['outbounds'];
      final result = KingConfigProfileTransformationEngine.apply(
        source,
        KingConfigTransformationProfile(
          outboundComponents: <String, dynamic>{
            'streamSettings': streamPatch,
          },
        ),
      );
      expect(result['outbounds'], original, reason: '$streamPatch');
      expect(
        KingConfigProfileTransformationEngine.reportFrom(result)
            ['Full Configuration Composition']['status'],
        KingConfigProfileTransformationEngine.invalid,
        reason: '$streamPatch',
      );
    }
  });

  test('valid WebSocket Host and gRPC authority preserve extension fields', () {
    final wsResult = KingConfigProfileTransformationEngine.apply(
      _source(),
      const KingConfigTransformationProfile(
        outboundComponents: <String, dynamic>{
          'streamSettings': <String, dynamic>{
            'wsSettings': <String, dynamic>{
              'headers': <String, dynamic>{'Host': 'edge.example.net'},
            },
          },
        },
      ),
    );
    expect(
      KingConfigProfileTransformationEngine.reportFrom(wsResult)
          ['Full Configuration Composition']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    final ws = ((((wsResult['outbounds'] as List).first as Map)
        ['streamSettings'] as Map)['wsSettings'] as Map);
    expect(ws['headers']['Host'], 'edge.example.net');
    expect(ws['futureWsOption'], <String, dynamic>{'keep': true});

    final grpcResult = KingConfigProfileTransformationEngine.apply(
      _source(),
      const KingConfigTransformationProfile(
        outboundComponents: <String, dynamic>{
          'streamSettings': <String, dynamic>{
            'network': 'grpc',
            'grpcSettings': <String, dynamic>{
              'authority': 'grpc.example.net',
              'serviceName': 'edge-service',
              'multiMode': true,
            },
          },
        },
      ),
    );
    expect(
      KingConfigProfileTransformationEngine.reportFrom(grpcResult)
          ['Full Configuration Composition']['status'],
      KingConfigProfileTransformationEngine.applied,
    );
    final grpc = ((((grpcResult['outbounds'] as List).first as Map)
        ['streamSettings'] as Map)['grpcSettings'] as Map);
    expect(grpc['authority'], 'grpc.example.net');
    expect(grpc['serviceName'], 'edge-service');
  });
}
