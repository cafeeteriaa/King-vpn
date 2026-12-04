import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_leaf_profile_engine.dart';

void main() {
  group('Native Leaf JSON profile transformation engine', () {
    test('deep-merges router, DNS and proxy components while preserving extensions', () {
      final source = {
        'log': {'level': 'warn', 'vendor_log': true},
        'dns': {'servers': ['1.1.1.1'], 'vendor_dns': {'keep': true}},
        'router': {'rules': [{'type': 'field'}]},
        'outbounds': [
          {'protocol': 'direct', 'tag': 'direct'},
          {
            'protocol': 'shadowsocks',
            'tag': 'proxy',
            'server': 'old.example',
            'server_port': 443,
            'tls': {'enabled': true},
            'vendor_extension': {'preserve': true},
          },
        ],
        'unknown_root': {'keep': [1, 2]},
      };
      final result = KingLeafProfileTransformationEngine.apply(
        source: source,
        rootSections: {
          'dns': {'servers': ['9.9.9.9']},
          'router': {'final': 'proxy'},
        },
        outboundComponents: {
          'server': 'new.example',
          'tls': {'server_name': 'new.example'},
        },
        targetOutboundTag: 'proxy',
      );
      expect(result['status'], 'APPLIED');
      final config = result['config'] as Map;
      final proxy = (config['outbounds'] as List)[1] as Map;
      expect(proxy['server'], 'new.example');
      expect(proxy['tls'], {'enabled': true, 'server_name': 'new.example'});
      expect(proxy['vendor_extension'], {'preserve': true});
      expect((config['dns'] as Map)['vendor_dns'], {'keep': true});
      expect(config['unknown_root'], {'keep': [1, 2]});
      expect((source['outbounds'] as List)[1]['server'], 'old.example');
    });

    test('rejects protocol changes, unknown roots and ambiguous proxy targets atomically', () {
      final source = {
        'outbounds': [
          {'protocol': 'direct', 'tag': 'direct'},
          {'protocol': 'ss', 'tag': 'one'},
          {'protocol': 'vmess', 'tag': 'two'},
        ],
      };
      final protocolChange = KingLeafProfileTransformationEngine.apply(
        source: source,
        rootSections: const {},
        outboundComponents: {'protocol': 'trojan'},
        targetOutboundTag: 'one',
      );
      expect(protocolChange['status'], 'UNSUPPORTED');
      expect(protocolChange['config'], source);

      final unknownRoot = KingLeafProfileTransformationEngine.apply(
        source: source,
        rootSections: {'xrayOnly': {'enabled': true}},
      );
      expect(unknownRoot['status'], 'UNSUPPORTED');
      expect(unknownRoot['config'], source);

      final ambiguous = KingLeafProfileTransformationEngine.apply(
        source: source,
        rootSections: const {},
        outboundComponents: {'server': 'vpn.example'},
      );
      expect(ambiguous['status'], 'UNSUPPORTED');
      expect(ambiguous['config'], source);
    });

    test('validates complete candidate and preserves original on failure', () {
      final source = {
        'outbounds': [
          {'protocol': 'direct', 'tag': 'direct'},
          {'protocol': 'ss', 'tag': 'proxy'},
        ],
      };
      final result = KingLeafProfileTransformationEngine.apply(
        source: source,
        rootSections: const {},
        outboundAdditions: [
          {'protocol': 'vmess', 'tag': 'proxy'},
        ],
      );
      expect(result['status'], 'INVALID');
      expect(result['config'], source);
    });
  });
}
