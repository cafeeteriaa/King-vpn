import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_libbox_profile_engine.dart';

void main() {
  group('Native libbox profile transformation engine', () {
    test('deep-merges DNS, route, TLS and transport while preserving unknown fields', () {
      final source = <String, dynamic>{
        'log': {'level': 'info', 'custom_log_field': true},
        'dns': {'servers': [{'tag': 'local', 'address': '1.1.1.1'}], 'independent_cache': true},
        'route': {'rules': [{'action': 'sniff'}], 'auto_detect_interface': true},
        'outbounds': [
          {'type': 'direct', 'tag': 'direct'},
          {
            'type': 'vless',
            'tag': 'proxy',
            'server': 'old.example',
            'server_port': 443,
            'tls': {'enabled': true, 'server_name': 'old.example', 'utls': {'enabled': true}},
            'transport': {'type': 'ws', 'path': '/old', 'headers': {'X-Old': 'keep'}},
            'vendor_extension': {'preserve': true},
          },
        ],
        'unknown_root': {'preserve': [1, 2, 3]},
      };
      final result = KingLibboxProfileTransformationEngine.apply(
        source: source,
        coreId: 'sing_box',
        rootSections: {
          'dns': {'servers': [{'tag': 'local', 'address': '9.9.9.9'}]},
          'route': {'final': 'proxy'},
        },
        outboundComponents: {
          'server': 'new.example',
          'tls': {'server_name': 'new.example', 'alpn': ['h2', 'http/1.1']},
          'transport': {'path': '/new', 'headers': {'X-New': 'added'}},
        },
        targetOutboundTag: 'proxy',
      );
      expect(result['status'], 'APPLIED');
      final config = result['config'] as Map;
      final proxy = (config['outbounds'] as List)[1] as Map;
      expect(proxy['server'], 'new.example');
      expect((proxy['tls'] as Map)['enabled'], isTrue);
      expect((proxy['tls'] as Map)['server_name'], 'new.example');
      expect((proxy['tls'] as Map)['utls'], {'enabled': true});
      expect((proxy['transport'] as Map)['path'], '/new');
      expect((proxy['transport'] as Map)['headers'], {'X-Old': 'keep', 'X-New': 'added'});
      expect(proxy['vendor_extension'], {'preserve': true});
      expect((config['dns'] as Map)['independent_cache'], isTrue);
      expect((config['route'] as Map)['auto_detect_interface'], isTrue);
      expect(config['unknown_root'], {'preserve': [1, 2, 3]});
      expect((source['outbounds'] as List)[1]['server'], 'old.example');
    });

    test('rejects unknown root sections atomically', () {
      final source = {
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'unknown_root': {'keep': true},
      };
      final result = KingLibboxProfileTransformationEngine.apply(
        source: source,
        coreId: 'sing_box',
        rootSections: {'xrayOnlyRoot': {'enabled': true}},
      );
      expect(result['status'], 'UNSUPPORTED');
      expect(result['config'], source);
    });

    test('rejects duplicate outbound identities without partial mutation', () {
      final source = {
        'outbounds': [
          {'type': 'direct', 'tag': 'direct'},
          {'type': 'shadowsocks', 'tag': 'proxy'},
        ],
      };
      final result = KingLibboxProfileTransformationEngine.apply(
        source: source,
        coreId: 'shadowsocks',
        outboundAdditions: [
          {'type': 'direct', 'tag': 'proxy'},
        ],
      );
      expect(result['status'], 'INVALID');
      expect((result['config'] as Map)['outbounds'], source['outbounds']);
    });

    test('keeps protocol-specific native core identity and rejects mismatches', () {
      for (final entry in <MapEntry<String, String>>[
        const MapEntry('hysteria2', 'hysteria2'),
        const MapEntry('shadowsocks', 'shadowsocks'),
        const MapEntry('wireguard', 'wireguard'),
        const MapEntry('sing_box', 'vless'),
      ]) {
        final source = {
          'outbounds': [
            {'type': 'direct', 'tag': 'direct'},
            {'type': entry.value, 'tag': 'proxy'},
          ],
        };
        final result = KingLibboxProfileTransformationEngine.apply(
          source: source,
          coreId: entry.key,
          outboundComponents: {'server': 'vpn.example'},
          targetOutboundTag: 'proxy',
        );
        expect(result['status'], 'APPLIED', reason: entry.key);
      }
      final wrong = KingLibboxProfileTransformationEngine.apply(
        source: {
          'outbounds': [
            {'type': 'direct'},
          ],
        },
        coreId: 'hysteria2',
        rootSections: {'dns': {'servers': []}},
      );
      expect(wrong['status'], 'VALIDATION_FAILED');
      expect(wrong['issues'], contains('core_outbound_mismatch:hysteria2'));
    });

    test('does not silently target multiple proxy outbounds', () {
      final result = KingLibboxProfileTransformationEngine.apply(
        source: {
          'outbounds': [
            {'type': 'direct', 'tag': 'direct'},
            {'type': 'vless', 'tag': 'one'},
            {'type': 'shadowsocks', 'tag': 'two'},
          ],
        },
        coreId: 'sing_box',
        outboundComponents: {'server': 'vpn.example'},
      );
      expect(result['status'], 'UNSUPPORTED');
      expect((result['config'] as Map)['outbounds'], hasLength(3));
    });

    test('reports unsupported core identities without rewriting the source', () {
      final source = {'outbounds': [{'type': 'direct'}]};
      final result = KingLibboxProfileTransformationEngine.apply(
        source: source,
        coreId: 'nthlink',
        rootSections: {'dns': {'servers': []}},
      );
      expect(result['status'], 'UNSUPPORTED');
      expect(result['config'], source);
    });
  });
}
