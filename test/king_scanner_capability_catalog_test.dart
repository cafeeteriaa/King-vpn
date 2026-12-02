import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_capability_registry.dart';
import 'package:king_vpn/king_scanner_capability_catalog.dart';

void main() {
  group('KING scanner capability catalog', () {
    test('registers all 22 scanner families in automatic and manual modes', () {
      expect(KingScannerCapabilityCatalog.descriptors, hasLength(44));
      final ids = KingScannerCapabilityCatalog.descriptors.map((item) => item.id).toSet();
      expect(ids, hasLength(44));
      expect(
        ids.every((id) => RegExp(r'^[a-z0-9][a-z0-9.-]*
      for (final family in const [
        'ip', 'ip-range-cidr', 'tcp_port', 'udp_port', 'dns', 'domain',
        'sni', 'tls-certificate', 'dpi-diagnostics', 'cdn', 'alpn',
        'http-https', 'proxy', 'vpn-configuration', 'vpn-core-compatibility',
        'latency', 'speed', 'routing', 'ipv6', 'udp-quic-protocol',
        'sni-tls-http-compatibility', 'connection-health',
      ]) {
        expect(ids, contains('scanner.$family.automatic'));
        expect(ids, contains('scanner.$family.manual'));
      }
    });

    test('every scanner entry has explicit inputs outputs dependencies tests and provenance', () {
      for (final descriptor in KingScannerCapabilityCatalog.descriptors) {
        expect(descriptor.hasCompleteContract, isTrue, reason: descriptor.id);
        expect(descriptor.inputs, isNotEmpty, reason: descriptor.id);
        expect(descriptor.outputs, isNotEmpty, reason: descriptor.id);
        expect(descriptor.dependencies, isNotEmpty, reason: descriptor.id);
        expect(descriptor.testIds, contains('king_scanner_capability_catalog_test'));
        expect(descriptor.sourceReferences, isNotEmpty, reason: descriptor.id);
        expect(descriptor.status, KingCapabilityStatus.pending, reason: descriptor.id);
      }
    });

    test('catalog installation is additive and idempotent', () {
      final registry = KingCapabilityRegistry();
      final before = registry.all.length;
      KingScannerCapabilityCatalog.installInto(registry);
      expect(registry.all.length, before + 44);
      KingScannerCapabilityCatalog.installInto(registry);
      expect(registry.all.length, before + 44);
    });
  });
}
).hasMatch(id)),
        isTrue,
      );
      for (final family in const [
        'ip', 'ip-range-cidr', 'tcp_port', 'udp_port', 'dns', 'domain',
        'sni', 'tls-certificate', 'dpi-diagnostics', 'cdn', 'alpn',
        'http-https', 'proxy', 'vpn-configuration', 'vpn-core-compatibility',
        'latency', 'speed', 'routing', 'ipv6', 'udp-quic-protocol',
        'sni-tls-http-compatibility', 'connection-health',
      ]) {
        expect(ids, contains('scanner.$family.automatic'));
        expect(ids, contains('scanner.$family.manual'));
      }
    });

    test('every scanner entry has explicit inputs outputs dependencies tests and provenance', () {
      for (final descriptor in KingScannerCapabilityCatalog.descriptors) {
        expect(descriptor.hasCompleteContract, isTrue, reason: descriptor.id);
        expect(descriptor.inputs, isNotEmpty, reason: descriptor.id);
        expect(descriptor.outputs, isNotEmpty, reason: descriptor.id);
        expect(descriptor.dependencies, isNotEmpty, reason: descriptor.id);
        expect(descriptor.testIds, contains('king_scanner_capability_catalog_test'));
        expect(descriptor.sourceReferences, isNotEmpty, reason: descriptor.id);
        expect(descriptor.status, KingCapabilityStatus.pending, reason: descriptor.id);
      }
    });

    test('catalog installation is additive and idempotent', () {
      final registry = KingCapabilityRegistry();
      final before = registry.all.length;
      KingScannerCapabilityCatalog.installInto(registry);
      expect(registry.all.length, before + 44);
      KingScannerCapabilityCatalog.installInto(registry);
      expect(registry.all.length, before + 44);
    });
  });
}
