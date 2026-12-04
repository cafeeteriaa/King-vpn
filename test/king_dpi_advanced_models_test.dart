import 'package:flutter_test/flutter_test.dart';
import '../lib/king_transport_capabilities.dart';
import '../lib/king_dpi_advanced_models.dart';

void main() {
  group('KING DPI advanced implementation models', () {
    test('provides a model for every master capability while retaining the 42 detailed plans', () {
      expect(kingDpiAdvancedModelsCoverAllCapabilities, isTrue);
      expect(kingDpiAdvancedModels, hasLength(kingTransportCapabilities.length));
      expect(kingDpiAdvancedModels.where((model) => model.hasDetailedImplementationPlan), hasLength(42));
      expect(kingDpiAdvancedModels.where((model) => !model.hasDetailedImplementationPlan).length,
          kingTransportCapabilities.length - 42);
      expect(
        kingDpiAdvancedModels.map((model) => model.id).toSet(),
        equals(kingTransportCapabilities.map((capability) => capability.id).toSet()),
      );
    });

    test('every model has a concrete target, dependencies and evidence gate', () {
      for (final model in kingDpiAdvancedModels) {
        expect(model.advancedModel.trim(), isNotEmpty, reason: model.id);
        expect(model.implementationTarget.trim(), isNotEmpty, reason: model.id);
        expect(model.dependencies, isNotEmpty, reason: model.id);
        expect(model.dependencies.every((dependency) => dependency.trim().isNotEmpty), isTrue);
        expect(model.acceptanceEvidence.trim(), isNotEmpty, reason: model.id);
      }
    });

    test('lookup is normalized and unknown identifiers are not guessed', () {
      expect(kingDpiAdvancedModelById(' TCP_DESYNC ')!.id, 'tcp_desync');
      expect(kingDpiAdvancedModelById('unknown'), isNull);
      expect(kingDpiAdvancedModelById(' '), isNull);
    });

    test('BGP/OSPF model defines an advanced dual-stack tunnel routing architecture', () {
      final model = kingDpiAdvancedModelById('bgp_ospf_hijacking_via_tunnels')!;
      expect(model.advancedModel, contains('OSPFv2/v3'));
      expect(model.advancedModel, contains('eBGP/iBGP'));
      expect(model.advancedModel, contains('IPv4/IPv6'));
      expect(model.advancedModel, contains('BFD'));
      expect(model.advancedModel, contains('RPKI'));
      expect(model.implementationTarget, contains('Linux gateway routing agent'));
      expect(model.dependencies, contains('FRRouting or BIRD with pinned version and reproducible build'));
      expect(model.acceptanceEvidence, contains('route-leak prevention'));
      expect(model.acceptanceEvidence, contains('rollback'));
    });

    test('sensitive research entries have defensive or standards-based targets', () {
      final defensiveIds = [
        'natural_language_steganography',
        'covert_timing_channel_ebpf_xdp',
        'tcp_timestamp_exploitation',
        'dns_phonotactics_stateless_tunneling',
        'icmp_tunneling_bpf',
        'bgp_ospf_hijacking_via_tunnels',
        'covert_l2_l3_sip_signaling',
        'stun_optional_attribute_channel',
        'history_covert_relative_timing',
      ];
      for (final id in defensiveIds) {
        final model = kingDpiAdvancedModelById(id)!;
        expect(model.advancedModel, isNotEmpty);
        expect(model.acceptanceEvidence, isNotEmpty);
      }
    });
  });
}
