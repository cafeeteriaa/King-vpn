/// Defensive interpretation of observed DNS/TCP/TLS/HTTP probe results.
///
/// This is a network-stage classifier, not a DPI detector. It never infers
/// censorship, DPI identity, tunnel routing, or bypass from endpoint failures.
class KingDpiObservationEngine {
  const KingDpiObservationEngine._();

  static const String insufficient = 'INSUFFICIENT_EVIDENCE';
  static const String observed = 'NETWORK_STAGE_OBSERVED';

  static String _status(Object? value) =>
      value is String ? value.trim().toUpperCase() : 'UNKNOWN';

  static bool _validLatency(Object? value) =>
      value is num && value.isFinite && value >= 0;

  static Map<String, Object?> analyze(Map<Object?, Object?> source) {
    final dns = _status(source['dnsStatus']);
    final tcp = _status(source['tcpStatus']);
    final tls = _status(source['tlsStatus']);
    final http = _status(source['httpStatus']);
    final alpnValue = source['negotiatedAlpn'];
    final alpn = alpnValue is String && alpnValue.trim().isNotEmpty
        ? alpnValue.trim()
        : null;

    final stages = <String, String>{
      'dns': dns,
      'tcp': tcp,
      'tls': tls,
      'http': http,
    };
    final measuredStages = stages.entries
        .where((entry) => entry.value == 'VERIFIED' || entry.value == 'FAILED')
        .map((entry) => entry.key)
        .toList(growable: false);
    final successes = stages.values.where((value) => value == 'VERIFIED').length;
    final failures = stages.values.where((value) => value == 'FAILED').length;

    String observation;
    if (measuredStages.isEmpty) {
      observation = insufficient;
    } else if (dns == 'FAILED') {
      observation = 'DNS_STAGE_FAILED';
    } else if (dns == 'VERIFIED' && tcp == 'FAILED') {
      observation = 'TCP_STAGE_FAILED_AFTER_DNS';
    } else if (tcp == 'VERIFIED' && tls == 'FAILED') {
      observation = 'TLS_STAGE_FAILED_AFTER_TCP';
    } else if (tls == 'VERIFIED' && http == 'FAILED') {
      observation = 'HTTP_STAGE_FAILED_AFTER_TLS';
    } else if (http == 'VERIFIED') {
      observation = 'HTTP_RESPONSE_OBSERVED';
    } else if (tls == 'VERIFIED') {
      observation = 'TLS_SESSION_OBSERVED';
    } else if (tcp == 'VERIFIED') {
      observation = 'TCP_CONNECTION_OBSERVED';
    } else {
      observation = observed;
    }

    final bool allStagesSucceeded =
        stages.values.every((value) => value == 'VERIFIED');
    final String compatibility;
    if (measuredStages.isEmpty) {
      compatibility = 'UNKNOWN';
    } else if (allStagesSucceeded) {
      compatibility = 'COMPATIBLE_OBSERVED';
    } else if (successes == 0 && failures > 0 && measuredStages.length == 4) {
      compatibility = 'INCOMPATIBLE_OBSERVED';
    } else if (successes == 0 && failures > 0) {
      // A failed prerequisite commonly causes downstream stages to be
      // skipped. That is evidence of a stage failure, not proof that the
      // complete transport profile is incompatible.
      compatibility = 'STAGE_FAILURE_OBSERVED';
    } else {
      // A skipped or unmeasured stage keeps the profile partial even when
      // earlier layers succeeded. Never upgrade a TCP-only check to full
      // transport compatibility.
      compatibility = 'PARTIAL_OR_MIXED';
    }

    final latencies = <String, Object?>{
      'dnsMs': source['dnsLatencyMs'],
      'tcpMs': source['tcpLatencyMs'],
      'tlsHandshakeMs': source['tlsHandshakeLatencyMs'],
      'httpMs': source['httpLatencyMs'],
    };
    final validLatencyFields = latencies.entries
        .where((entry) => _validLatency(entry.value))
        .map((entry) => entry.key)
        .toList(growable: false);

    return <String, Object?>{
      'engine': 'KING_DPI_OBSERVATION_ENGINE',
      'componentEvidence': <Map<String, Object?>>[
        <String, Object?>{
          'id': 181,
          'name': 'DPI Classification Analysis',
          'status': measuredStages.isEmpty ? insufficient : observed,
          'observation': observation,
          'measuredStages': measuredStages,
        },
        <String, Object?>{
          'id': 182,
          'name': 'DPI Compatibility Profile',
          'status': compatibility,
          'negotiatedAlpn': alpn,
          'successfulStages': successes,
          'failedStages': failures,
          'latencyFieldsMeasured': validLatencyFields,
        },
      ],
      'stageObservations': stages,
      'confidence': <String, Object?>{
        'measuredStageCount': measuredStages.length,
        'successfulStageCount': successes,
        'failedStageCount': failures,
        'label': measuredStages.isEmpty
            ? 'NONE'
            : measuredStages.length >= 3
                ? 'MULTI_STAGE_OBSERVATION'
                : 'LIMITED_STAGE_OBSERVATION',
      },
      'interpretationBoundary':
          'Observed endpoint DNS/TCP/TLS/HTTP behavior only. Failures do not prove DPI, censorship, filtering, or a specific cause. Success does not prove VPN tunnel routing or DPI bypass.',
      'tunnelVerified': false,
      'dpiDetected': false,
      'bypassVerified': false,
    };
  }
}
