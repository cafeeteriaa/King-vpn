import 'package:flutter_test/flutter_test.dart';
import '../lib/king_traffic_transformation_engine.dart';

void main() {
  test('catalog is complete and has unique, valid descriptors', () {
    expect(KingTrafficTransformCatalog.validate(), isEmpty);
    expect(KingTrafficTransformCatalog.all.length, 13);
    expect(
      KingTrafficTransformCatalog.all.map((item) => item.id).toSet().length,
      KingTrafficTransformCatalog.all.length,
    );
  });

  test('native capability negotiation accepts only supported transformations', () {
    final decision = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: true,
        transport: KingTransformTransport.tls,
        required: {'tls_fingerprint_selection'},
        optional: {'packet_padding', 'ech_passthrough'},
        endpointSupports: {'ech_passthrough'},
      ),
      nativeCapabilities: {
        'tls_fingerprint_profiles',
        'transport_padding',
        'ech_client_support',
      },
    );
    expect(decision.canProceed, isTrue);
    expect(decision.accepted, {
      'tls_fingerprint_selection',
      'packet_padding',
      'ech_passthrough',
    });
    expect(decision.toMap()['applied'], isEmpty);
  });

  test('missing required native feature blocks plan without fake success', () {
    final decision = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: true,
        required: {'tcp_fragmentation'},
        transport: KingTransformTransport.tcp,
      ),
      nativeCapabilities: const {},
    );
    expect(decision.canProceed, isFalse);
    expect(decision.missingRequired, {'tcp_fragmentation'});
    expect(decision.rejected['tcp_fragmentation'],
        'native_core_capability_missing');
  });

  test('transport mismatch is rejected', () {
    final decision = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: true,
        required: {'tcp_fragmentation'},
        transport: KingTransformTransport.udp,
      ),
      nativeCapabilities: {'tcp_segment_control'},
    );
    expect(decision.canProceed, isFalse);
    expect(decision.rejected['tcp_fragmentation'], 'transport_incompatible');
  });

  test('endpoint-bound features require endpoint proof', () {
    final decision = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: true,
        required: {'ech_passthrough'},
        transport: KingTransformTransport.tls,
      ),
      nativeCapabilities: {'ech_client_support'},
    );
    expect(decision.canProceed, isFalse);
    expect(decision.rejected['ech_passthrough'],
        'endpoint_support_not_confirmed');
  });

  test('high-risk routing requires explicit opt-in and endpoint support', () {
    final blocked = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: true,
        required: {'domain_fronting'},
        transport: KingTransformTransport.tls,
        endpointSupports: {'domain_fronting'},
      ),
      nativeCapabilities: {'explicit_fronting_route'},
    );
    expect(blocked.canProceed, isFalse);
    expect(blocked.rejected['domain_fronting'],
        'high_risk_requires_explicit_opt_in');

    final allowed = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: true,
        required: {'domain_fronting'},
        transport: KingTransformTransport.tls,
        endpointSupports: {'domain_fronting'},
        allowHighRisk: true,
      ),
      nativeCapabilities: {'explicit_fronting_route'},
    );
    expect(allowed.canProceed, isTrue);
    expect(allowed.accepted, {'domain_fronting'});
  });

  test('disabled transformation profile does not alter native capabilities', () {
    final decision = KingTrafficTransformationEngine.negotiate(
      request: const KingTrafficTransformRequest(
        enabled: false,
        required: {'tcp_fragmentation'},
      ),
      nativeCapabilities: {'tcp_segment_control'},
    );
    expect(decision.canProceed, isTrue);
    expect(decision.accepted, isEmpty);
    expect(decision.nativeCapabilities, {'tcp_segment_control'});
  });
}
