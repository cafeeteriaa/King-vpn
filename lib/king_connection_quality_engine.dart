/// Measures real connection quality from completed transfer probes.
class KingConnectionQualitySample {
  final String coreId;
  final DateTime observedAt;
  final Duration measurementWindow;
  final double throughputMbps, downloadMbps, uploadMbps;
  final double latencyMs, packetLossPercent, jitterMs;
  final double stabilityPercent, dnsSuccessPercent, transportReliabilityPercent;
  final bool transferProbeCompleted;
  const KingConnectionQualitySample({
    required this.coreId, required this.observedAt,
    required this.measurementWindow, required this.throughputMbps,
    required this.downloadMbps, required this.uploadMbps,
    required this.latencyMs, required this.packetLossPercent,
    required this.jitterMs, required this.stabilityPercent,
    required this.dnsSuccessPercent, required this.transportReliabilityPercent,
    required this.transferProbeCompleted,
  });
}
class KingConnectionQualityReport {
  final String status;
  final double score;
  final Map<String, double> normalizedMetrics;
  final List<String> findings, regressions;
  const KingConnectionQualityReport({
    required this.status, required this.score,
    required this.normalizedMetrics, required this.findings,
    required this.regressions,
  });
  bool get accepted => status == KingConnectionQualityEngine.measured && regressions.isEmpty;
  Map<String, Object?> toJson() => <String, Object?>{
    'engine': 'KING_CONNECTION_QUALITY_ENGINE', 'status': status,
    'score': score, 'normalizedMetrics': normalizedMetrics,
    'findings': findings, 'regressions': regressions,
    'scoreWeights': const <String, double>{
      'throughput': .35, 'downloadUpload': .20, 'latency': .15,
      'packetLoss': .10, 'stability': .10, 'dns': .05,
      'transportReliability': .05,
    },
    'evidenceBoundary': 'Caller-supplied completed measurements only; not proof of censorship bypass or traffic identity concealment.',
  };
}
class KingConnectionQualityEngine {
  static const measured = 'MEASURED';
  static const pending = 'PENDING_MEASUREMENT';
  static const invalid = 'INVALID_MEASUREMENT';
  static const regressed = 'REGRESSION_DETECTED';
  static const supportedCores = <String>{
    'xray', 'sing-box', 'amneziawg', 'nthlink', 'leaf',
    'hysteria2', 'wireguard', 'shadowsocks',
  };

  /// Canonicalizes historical/catalog spellings without creating new engines.
  /// This keeps the registry, runtime adapters and Smart Pilot on one core ID.
  static String canonicalCoreId(String value) {
    final id = value.trim().toLowerCase().replaceAll(' ', '');
    switch (id) {
      case 'sing_box':
      case 'singbox':
        return 'sing-box';
      case 'amnezia-wg':
      case 'amnezia_wg':
        return 'amneziawg';
      case 'hysteria-2':
      case 'hysteria_2':
        return 'hysteria2';
      case 'wire-guard':
        return 'wireguard';
      case 'shadowsocks-libev':
        return 'shadowsocks';
      case 'nth-link':
        return 'nthlink';
      default:
        return id;
    }
  }

  static bool _range(double v, double min, double max) => v.isFinite && v >= min && v <= max;
  static List<String> _validate(KingConnectionQualitySample s) {
    final e = <String>[];
    if (!supportedCores.contains(canonicalCoreId(s.coreId))) e.add('Unknown core identifier');
    if (s.measurementWindow < const Duration(seconds: 1) || s.measurementWindow > const Duration(minutes: 10)) e.add('Measurement window must be 1 second to 10 minutes');
    if (!_range(s.throughputMbps, 0, 1000000) || !_range(s.downloadMbps, 0, 1000000) || !_range(s.uploadMbps, 0, 1000000)) e.add('Throughput values outside accepted range');
    if (!_range(s.latencyMs, 0, 600000) || !_range(s.jitterMs, 0, 600000)) e.add('Latency or jitter outside accepted range');
    if (!_range(s.packetLossPercent, 0, 100) || !_range(s.stabilityPercent, 0, 100) || !_range(s.dnsSuccessPercent, 0, 100) || !_range(s.transportReliabilityPercent, 0, 100)) e.add('Percentage metrics must be 0..100');
    if (s.downloadMbps > s.throughputMbps * 1.05 || s.uploadMbps > s.throughputMbps * 1.05) e.add('Directional throughput inconsistent with aggregate throughput');
    return e;
  }
  static double _clamp(double v) => v.clamp(0.0, 100.0).toDouble();
  static Map<String, double> _normalize(KingConnectionQualitySample s) => <String, double>{
    'throughput': _clamp(s.throughputMbps),
    'downloadUpload': _clamp((s.downloadMbps + s.uploadMbps) / 2),
    'latency': _clamp(100 / (1 + s.latencyMs / 80)),
    'packetLoss': _clamp(100 * (1 - s.packetLossPercent / 100)),
    'stability': _clamp(s.stabilityPercent), 'dns': _clamp(s.dnsSuccessPercent),
    'transportReliability': _clamp(s.transportReliabilityPercent),
  };
  static double _score(Map<String, double> m) =>
    m['throughput']! * .35 + m['downloadUpload']! * .20 +
    m['latency']! * .15 + m['packetLoss']! * .10 +
    m['stability']! * .10 + m['dns']! * .05 +
    m['transportReliability']! * .05;
  static List<String> _compare(KingConnectionQualitySample a, KingConnectionQualitySample b) {
    final r = <String>[];
    if (a.throughputMbps < b.throughputMbps) r.add('throughputMbps');
    if (a.downloadMbps < b.downloadMbps) r.add('downloadMbps');
    if (a.uploadMbps < b.uploadMbps) r.add('uploadMbps');
    if (a.latencyMs > b.latencyMs) r.add('latencyMs');
    if (a.packetLossPercent > b.packetLossPercent) r.add('packetLossPercent');
    if (a.jitterMs > b.jitterMs) r.add('jitterMs');
    if (a.stabilityPercent < b.stabilityPercent) r.add('stabilityPercent');
    if (a.dnsSuccessPercent < b.dnsSuccessPercent) r.add('dnsSuccessPercent');
    if (a.transportReliabilityPercent < b.transportReliabilityPercent) r.add('transportReliabilityPercent');
    return r;
  }
  static KingConnectionQualityReport evaluate(KingConnectionQualitySample sample, {
    KingConnectionQualitySample? baseline, required DateTime now,
    Duration maxAge = const Duration(minutes: 2),
  }) {
    final errors = _validate(sample);
    if (maxAge <= Duration.zero || errors.isNotEmpty) {
      return KingConnectionQualityReport(status: invalid, score: 0,
        normalizedMetrics: const {}, findings: List.unmodifiable(errors.isEmpty ? ['Invalid maximum evidence age'] : errors),
        regressions: const []);
    }
    final age = now.difference(sample.observedAt);
    if (!sample.transferProbeCompleted || age.isNegative || age > maxAge) {
      return const KingConnectionQualityReport(status: pending, score: 0,
        normalizedMetrics: {}, findings: ['Completed transfer probe and fresh measurement required'], regressions: []);
    }
    final metrics = _normalize(sample);
    final regressions = <String>[];
    final findings = <String>[];
    var baselineReady = baseline == null;
    if (baseline != null) {
      final baselineAge = now.difference(baseline.observedAt);
      final baselineErrors = _validate(baseline);
      if (baselineErrors.isNotEmpty || !baseline.transferProbeCompleted ||
          baselineAge.isNegative || baselineAge > maxAge ||
          canonicalCoreId(baseline.coreId) != canonicalCoreId(sample.coreId)) {
        findings.add('Baseline invalid, stale, incomplete, or from another core');
      } else {
        baselineReady = true;
        regressions.addAll(_compare(sample, baseline));
        if (regressions.isNotEmpty) findings.add('Strict no-regression gate rejected lower measured performance');
      }
    }
    final resultStatus = regressions.isNotEmpty ? regressed :
        (baselineReady ? measured : pending);
    return KingConnectionQualityReport(status: resultStatus,
      score: _score(metrics), normalizedMetrics: Map.unmodifiable(metrics),
      findings: List.unmodifiable(findings), regressions: List.unmodifiable(regressions));
  }
}
