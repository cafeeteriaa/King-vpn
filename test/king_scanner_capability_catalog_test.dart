import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_capability_registry.dart';
import 'package:king_vpn/king_scanner_capability_catalog.dart';

void main() {
  group('KING scanner capability catalog', () {
    test('registers all 22 scanner families in automatic and manual modes', () {
      expect(KingScannerCapabilityCatalog.descriptors, hasLength(44));
      final ids = KingScannerCapabilityCatalog.descriptors.map((item) => item.id).toSet();
      expect(ids, hasLength(44));
      for (final family in const [
        'ip', 'ip_range_cidr', 'tcp_port', 'udp_port', 'dns', 'domain',
        'sni', 'tls_certificate', 'dpi_diagnostics', 'cdn', 'alpn',
        'http_https', 'proxy', 'vpn_configuration', 'vpn_core_compatibility',
        'latency', 'speed', 'routing', 'ipv6', 'udp_quic_protocol',
        'sni_tls_http_compatibility', 'connection_health',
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
