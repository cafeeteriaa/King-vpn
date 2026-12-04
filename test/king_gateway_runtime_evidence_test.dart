import 'package:flutter_test/flutter_test.dart';
import '../lib/king_gateway_client.dart';

void main() {
  group('KING gateway runtime evidence parser', () {
    test('parses verified BGP/OSPF/BFD and bidirectional tunnel evidence', () {
      final response = KingGatewayResponse(
        statusCode: 200,
        body: {
          'frr': {
            'runtime_evidence': {
              'runtime_adjacency_verified': true,
              'bfd_sessions_observed': 3,
              'bfd_sessions_up': 2,
              'bgp_established_peers': 1,
              'ospf_v2_full_neighbors': 1,
              'ospf_v3_full_neighbors': 0,
              'routing_adjacencies_observed': 2,
              'bfd_routing_peer_matches': 2,
              'matched_peer_addresses': ['192.0.2.2', '2001:db8::2'],
              'tunnel_traffic_verified': true,
              'tunnel_traffic_probe': {
                'verified': true,
                'interface': 'tun0',
                'target': '198.51.100.10',
                'tx_bytes_delta': 180,
                'rx_bytes_delta': 240,
                'reason': 'probe succeeded',
              },
            },
          },
        },
      );

      final evidence = response.runtimeEvidence!;
      expect(evidence.runtimeAdjacencyVerified, isTrue);
      expect(evidence.tunnelTrafficVerified, isTrue);
      expect(evidence.bfdSessionsObserved, 3);
      expect(evidence.bfdSessionsUp, 2);
      expect(evidence.bgpEstablishedPeers, 1);
      expect(evidence.ospfV2FullNeighbors, 1);
      expect(evidence.bfdRoutingPeerMatches, 2);
      expect(evidence.matchedPeerAddresses, ['192.0.2.2', '2001:db8::2']);
      expect(evidence.txBytesDelta, 180);
      expect(evidence.rxBytesDelta, 240);
    });

    test('requires positive TX and RX plus interface and target identity', () {
      Map<String, dynamic> body({
        required int tx,
        required int rx,
        String interfaceName = 'tun0',
        String target = '198.51.100.10',
      }) => {
        'frr': {
          'runtime_evidence': {
            'tunnel_traffic_verified': true,
            'tunnel_traffic_probe': {
              'verified': true,
              'interface': interfaceName,
              'target': target,
              'tx_bytes_delta': tx,
              'rx_bytes_delta': rx,
            },
          },
        },
      };

      expect(
        KingGatewayResponse(statusCode: 200, body: body(tx: 10, rx: 12))
            .runtimeEvidence!.tunnelTrafficVerified,
        isTrue,
      );
      for (final invalid in <Map<String, dynamic>>[
        body(tx: 10, rx: 0),
        body(tx: 0, rx: 12),
        body(tx: 10, rx: 12, interfaceName: '  '),
        body(tx: 10, rx: 12, target: ''),
      ]) {
        expect(
          KingGatewayResponse(statusCode: 200, body: invalid)
              .runtimeEvidence!.tunnelTrafficVerified,
          isFalse,
        );
      }
    });

    test('does not promote missing, malformed or one-sided traffic evidence', () {
      final response = KingGatewayResponse(
        statusCode: 200,
        body: {
          'frr': {
            'runtime_evidence': {
              'runtime_adjacency_verified': 'true',
              'tunnel_traffic_verified': true,
              'bfd_sessions_up': -1,
              'tunnel_traffic_probe': {
                'verified': false,
                'tx_bytes_delta': 100,
                'rx_bytes_delta': 0,
              },
            },
          },
        },
      );

      final evidence = response.runtimeEvidence!;
      expect(evidence.runtimeAdjacencyVerified, isFalse);
      expect(evidence.tunnelTrafficVerified, isFalse);
      expect(evidence.bfdSessionsUp, 0);
      expect(evidence.txBytesDelta, 100);
      expect(evidence.rxBytesDelta, 0);
      expect(KingGatewayResponse(statusCode: 200, body: {}).runtimeEvidence, isNull);
    });
  });
}
