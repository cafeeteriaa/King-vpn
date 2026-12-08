import 'package:flutter_test/flutter_test.dart';
import '../lib/king_transport_capabilities.dart';

void main() {
  group('KING transport capability inventory', () {
    test('capability identifiers are unique and stable', () {
      final ids = kingTransportCapabilities.map((item) => item.id).toList();
      expect(ids, isNotEmpty);
      expect(ids.toSet().length, ids.length);
    });

    test('native packet hooks without an adapter are not falsely promoted', () {
      const nativeOnlyBlockers = <String>{
        'tcp_desync',
        'syn_data_injection',
        'tcp_timestamp_faking',
        'tcp_sequence_overlap',
        'tcp_oob_data',
        'ip_udp_fragmentation',
        'udp_length_padding',
        'tcp_ip_fingerprint',
        'packet_segmentation_configuration',
      };
      final byId = <String, KingTransportCapability>{
        for (final item in kingTransportCapabilities) item.id: item,
      };
      for (final id in nativeOnlyBlockers) {
        expect(byId, contains(id), reason: 'Missing inventory entry: $id');
        expect(
          byId[id]!.state,
          KingTransportState.unsupported,
          reason: '$id must not be reported active without a real native adapter',
        );
      }
    });
  });
}
