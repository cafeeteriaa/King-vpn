import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_net_melli_gateway.dart';

void main() {
  group('KING Net Melli FRR gateway profile coordinator', () {
    final template = <String, dynamic>{
      'router_id': '192.0.2.1',
      'bgp': <String, dynamic>{'local_as': 64512, 'neighbors': <Map<String, dynamic>>[
        <String, dynamic>{'address': '192.0.2.2', 'remote_as': 64513, 'families': <String>['ipv4', 'ipv6']},
      ]},
      'bfd': <String, dynamic>{'profiles': <Map<String, dynamic>>[
        <String, dynamic>{'name': 'domestic-fast', 'receive_interval': 300, 'transmit_interval': 300, 'detect_multiplier': 3},
        <String, dynamic>{'name': 'global-resilient', 'receive_interval': 1000, 'transmit_interval': 1000, 'detect_multiplier': 5},
      ]},
      'net_melli': <String, dynamic>{'enabled': true, 'active_profile': 'domestic', 'domestic_neighbors': <String>['192.0.2.2'], 'domestic_bfd_profile': 'domestic-fast'},
    };
    test('runtime is not verified by adjacency without fresh bidirectional tunnel traffic', () {
      final capturedAt = DateTime.now().toUtc().toIso8601String();
      Map<String, dynamic> evidence({
        bool adjacency = true,
        bool tunnel = true,
        bool probeVerified = true,
        int tx = 100,
        int rx = 120,
        String interfaceName = 'tun0',
        String target = '198.51.100.10',
        String? timestamp,
      }) => {
        'captured_at': timestamp ?? capturedAt,
        'runtime_adjacency_verified': adjacency,
        'tunnel_traffic_verified': tunnel,
        'tunnel_traffic_probe': {
          'verified': probeVerified,
          'interface': interfaceName,
          'target': target,
          'tx_bytes_delta': tx,
          'rx_bytes_delta': rx,
        },
      };

      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(tunnel: false)), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(probeVerified: false)), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(adjacency: false)), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(tx: 0)), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(rx: 0)), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(interfaceName: '  ')), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(target: '')), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(timestamp: '2020-01-01T00:00:00Z')), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence(timestamp: 'not-a-time')), isFalse);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(
        evidence()), isTrue);
      expect(KingNetMelliGatewayCoordinator.hasVerifiedRuntimeEvidence(null), isFalse);
    });
    test('domestic Smart Pilot decision selects domestic FRR policy', () {
      final config = KingNetMelliGatewayCoordinator.configForProfile(template, 'domestic');
      expect((config['net_melli'] as Map<String, dynamic>)['active_profile'], 'domestic');
      expect(template['net_melli']!['active_profile'], 'domestic');
    });
    test('global Smart Pilot decision selects global policy without data loss', () {
      final config = KingNetMelliGatewayCoordinator.configForProfile(template, 'global');
      expect((config['net_melli'] as Map<String, dynamic>)['active_profile'], 'global');
      expect(config['bgp'], template['bgp']);
      expect(config['bfd'], template['bfd']);
      expect((config['net_melli'] as Map<String, dynamic>)['domestic_neighbors'], <String>['192.0.2.2']);
    });
    test('rejects missing BGP or disabled Net Melli template', () {
      expect(() => KingNetMelliGatewayConfigStore.normalize({'net_melli': <String, dynamic>{'enabled': true}}), throwsArgumentError);
      expect(() => KingNetMelliGatewayConfigStore.normalize({'bgp': <String, dynamic>{'local_as': 64512}, 'net_melli': <String, dynamic>{'enabled': false}}), throwsArgumentError);
    });
    test('rejects unknown profiles instead of silently rewriting config', () {
      expect(() => KingNetMelliGatewayCoordinator.configForProfile(template, 'offline'), throwsArgumentError);
    });
  });
}
