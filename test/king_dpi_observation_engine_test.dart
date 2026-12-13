import 'package:flutter_test/flutter_test.dart';
import '../lib/king_dpi_observation_engine.dart';

void main() {
  group('KingDpiObservationEngine', () {
    test('classifies a complete successful endpoint observation', () {
      final result = KingDpiObservationEngine.analyze({
        'dnsStatus': 'VERIFIED',
        'tcpStatus': 'VERIFIED',
        'tlsStatus': 'VERIFIED',
        'httpStatus': 'VERIFIED',
        'negotiatedAlpn': 'h2',
        'dnsLatencyMs': 8.5,
        'tcpLatencyMs': 12,
        'tlsHandshakeLatencyMs': 24,
        'httpLatencyMs': 80,
      });
      final evidence = result['componentEvidence'] as List;
      expect(evidence[0]['id'], 181);
      expect(evidence[0]['observation'], 'HTTP_RESPONSE_OBSERVED');
      expect(evidence[1]['id'], 182);
      expect(evidence[1]['status'], 'COMPATIBLE_OBSERVED');
      expect(result['tunnelVerified'], isFalse);
      expect(result['dpiDetected'], isFalse);
      expect(result['bypassVerified'], isFalse);
    });

    test('distinguishes DNS failure without attributing its cause to DPI', () {
      final result = KingDpiObservationEngine.analyze({
        'dnsStatus': 'FAILED',
        'tcpStatus': 'SKIPPED',
        'tlsStatus': 'SKIPPED',
        'httpStatus': 'SKIPPED',
      });
      final evidence = result['componentEvidence'] as List;
      expect(evidence[0]['observation'], 'DNS_STAGE_FAILED');
      expect(evidence[1]['status'], 'STAGE_FAILURE_OBSERVED');
      expect(result['interpretationBoundary'], contains('do not prove DPI'));
      expect(result['dpiDetected'], isFalse);
    });

    test('separates TCP and TLS stage failures', () {
      final tcp = KingDpiObservationEngine.analyze({
        'dnsStatus': 'VERIFIED', 'tcpStatus': 'FAILED',
        'tlsStatus': 'SKIPPED', 'httpStatus': 'SKIPPED',
      });
      final tls = KingDpiObservationEngine.analyze({
        'dnsStatus': 'VERIFIED', 'tcpStatus': 'VERIFIED',
        'tlsStatus': 'FAILED', 'httpStatus': 'SKIPPED',
      });
      expect((tcp['componentEvidence'] as List)[0]['observation'],
          'TCP_STAGE_FAILED_AFTER_DNS');
      expect((tls['componentEvidence'] as List)[0]['observation'],
          'TLS_STAGE_FAILED_AFTER_TCP');
      expect((tls['componentEvidence'] as List)[1]['status'],
          'PARTIAL_OR_MIXED');
    });

    test('does not call an HTTP failure a TLS failure', () {
      final result = KingDpiObservationEngine.analyze({
        'dnsStatus': 'VERIFIED', 'tcpStatus': 'VERIFIED',
        'tlsStatus': 'VERIFIED', 'httpStatus': 'FAILED',
      });
      expect((result['componentEvidence'] as List)[0]['observation'],
          'HTTP_STAGE_FAILED_AFTER_TLS');
      expect((result['componentEvidence'] as List)[1]['status'],
          'PARTIAL_OR_MIXED');
    });

    test('reports insufficient evidence for skipped or malformed stages', () {
      final result = KingDpiObservationEngine.analyze({
        'dnsStatus': 'SKIPPED',
        'tcpStatus': null,
        'tlsStatus': 'UNKNOWN',
        'httpStatus': 'SKIPPED',
      });
      final evidence = result['componentEvidence'] as List;
      expect(evidence[0]['status'], 'INSUFFICIENT_EVIDENCE');
      expect(evidence[1]['status'], 'UNKNOWN');
      expect((result['confidence'] as Map)['label'], 'NONE');
    });

    test('counts only valid measured stages and latency values', () {
      final result = KingDpiObservationEngine.analyze({
        'dnsStatus': 'VERIFIED', 'tcpStatus': 'VERIFIED',
        'tlsStatus': 'SKIPPED', 'httpStatus': 'SKIPPED',
        'dnsLatencyMs': -1, 'tcpLatencyMs': 10,
        'tlsHandshakeLatencyMs': double.nan, 'httpLatencyMs': '80',
      });
      final profile = (result['componentEvidence'] as List)[1] as Map;
      expect(profile['latencyFieldsMeasured'], ['tcpMs']);
      expect(profile['successfulStages'], 2);
    });

    test('normalizes stage names and ignores arbitrary caller labels', () {
      final result = KingDpiObservationEngine.analyze({
        'dnsStatus': ' verified ', 'tcpStatus': 'verified',
        'tlsStatus': 'verified', 'httpStatus': 'verified',
        'classification': 'DPI_DETECTED',
        'bypassVerified': true,
      });
      expect((result['componentEvidence'] as List)[0]['observation'],
          'HTTP_RESPONSE_OBSERVED');
      expect(result['dpiDetected'], isFalse);
      expect(result['bypassVerified'], isFalse);
    });
  });
}
