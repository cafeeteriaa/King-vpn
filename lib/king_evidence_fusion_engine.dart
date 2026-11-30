part of 'main.dart';

/// Route evidence is deliberately partitioned: domestic and global metrics
/// are never blended into one performance score.
enum KingEvidenceRoute { domestic, global }

enum KingEvidenceState {
  reachable,
  degraded,
  unavailable,
  unknown,
}

class KingRouteEvidenceSample {
  const KingRouteEvidenceSample({
    required this.route,
    required this.sourceId,
    required this.sampledAt,
    required this.dnsSuccesses,
    required this.dnsAttempts,
    required this.transportSuccesses,
    required this.transportAttempts,
    required this.tlsSuccesses,
    required this.tlsAttempts,
    this.tunnelTrafficVerified = false,
    this.latencyMs,
    this.jitterMs,
    this.packetLossRatio,
    this.throughputMbps,
  });

  final KingEvidenceRoute route;
  final String sourceId;
  final DateTime sampledAt;
  final int dnsSuccesses, dnsAttempts;
  final int transportSuccesses, transportAttempts;
  final int tlsSuccesses, tlsAttempts;
  final bool tunnelTrafficVerified;
  final double? latencyMs, jitterMs, packetLossRatio, throughputMbps;

  bool get countersValid =>
      _validCount(dnsSuccesses, dnsAttempts) &&
      _validCount(transportSuccesses, transportAttempts) &&
      _validCount(tlsSuccesses, tlsAttempts) &&
      tlsAttempts <= transportAttempts &&
      tlsSuccesses <= transportSuccesses;

  /// Reject impossible numeric telemetry before it can affect deduplication,
  /// confidence, route selection or displayed medians.
  bool get metricsValid =>
      _validMetric(latencyMs, maximum: 600000) &&
      _validMetric(jitterMs, maximum: 600000) &&
      _validMetric(throughputMbps, maximum: 100000) &&
      _validMetric(packetLossRatio, maximum: 1);

  static bool _validMetric(double? value, {required double maximum}) =>
      value == null ||
      (value.isFinite && value >= 0 && value <= maximum);

  static bool _validCount(int success, int attempts) =>
      attempts >= 0 && success >= 0 && success <= attempts;
}

class KingRouteEvidenceSummary {
  const KingRouteEvidenceSummary({
    required this.route,
    required this.state,
    required this.confidence,
    required this.samples,
    required this.freshSamples,
    required this.tunnelVerifiedSamples,
    required this.medianLatencyMs,
    required this.medianThroughputMbps,
    required this.reason,
  });

  final KingEvidenceRoute route;
  final KingEvidenceState state;
  final double confidence;
  final int samples, freshSamples, tunnelVerifiedSamples;
  final double? medianLatencyMs, medianThroughputMbps;
  final String reason;

  bool get reachable => state == KingEvidenceState.reachable;
  Map<String, Object?> toMap() => <String, Object?>{
    'route': route.name,
    'state': state.name,
    'confidence': confidence,
    'samples': samples,
    'freshSamples': freshSamples,
    'tunnelVerifiedSamples': tunnelVerifiedSamples,
    'medianLatencyMs': medianLatencyMs,
    'medianThroughputMbps': medianThroughputMbps,
    'reason': reason,
  };
}

class KingEvidenceFusionDecision {
  const KingEvidenceFusionDecision({
    required this.domestic,
    required this.global,
    required this.preferredRoute,
    required this.classification,
    required this.confidence,
    required this.canClaimTunnelHealth,
  });

  final KingRouteEvidenceSummary domestic, global;
  final KingEvidenceRoute? preferredRoute;
  final String classification;
  final double confidence;
  final bool canClaimTunnelHealth;

  Map<String, Object?> toMap() => <String, Object?>{
    'classification': classification,
    'preferredRoute': preferredRoute?.name,
    'confidence': confidence,
    'canClaimTunnelHealth': canClaimTunnelHealth,
    'domestic': domestic.toMap(),
    'global': global.toMap(),
    'scoreMixing': false,
  };
}

/// KING Evidence Fusion Engine (KEF).
///
/// It combines confidence and route classification, not the underlying
/// domestic/global performance scores. DNS-only and handshake-only evidence
/// can never establish a healthy VPN tunnel.
class KingEvidenceFusionEngine {
  KingEvidenceFusionEngine._();

  static const Duration maxEvidenceAge = Duration(minutes: 5);
  static const int minimumIndependentSamples = 2;
  static const int maximumInputSamples = 4096;
  static const double reachableQuorum = 0.60;
  static const double unavailableCeiling = 0.10;

  static KingEvidenceFusionDecision evaluate(
    Iterable<KingRouteEvidenceSample> input, {
    DateTime? now,
  }) {
    final at = now ?? DateTime.now();
    // Bound work even if a caller accidentally supplies a huge or unbounded
    // iterable. Count inspected entries, not only accepted entries, so invalid
    // input cannot force an unbounded filtering pass.
    final samples = <KingRouteEvidenceSample>[];
    var inspected = 0;
    for (final sample in input) {
      if (inspected++ >= maximumInputSamples) break;
      final sourceId = sample.sourceId.trim();
      if (!sample.countersValid ||
          !sample.metricsValid ||
          sourceId.isEmpty ||
          sourceId.length > 256 ||
          sample.sampledAt.isAfter(at) ||
          at.difference(sample.sampledAt) > maxEvidenceAge) {
        continue;
      }
      samples.add(sample);
    }

    final domestic = _summarize(samples, KingEvidenceRoute.domestic);
    final global = _summarize(samples, KingEvidenceRoute.global);

    KingEvidenceRoute? preferred;
    String classification;
    double confidence;

    if (global.reachable && domestic.reachable) {
      // The global speed engine remains responsible for ranking global
      // endpoints; this is only a route availability arbitration.
      preferred = KingEvidenceRoute.global;
      classification = 'both_routes_reachable';
      confidence = (global.confidence + domestic.confidence) / 2;
    } else if (global.reachable) {
      preferred = KingEvidenceRoute.global;
      classification = 'global_reachable';
      confidence = global.confidence;
    } else if (domestic.reachable) {
      preferred = KingEvidenceRoute.domestic;
      classification = global.state == KingEvidenceState.unavailable
          ? 'domestic_only_likely'
          : 'domestic_reachable_global_uncertain';
      confidence = domestic.confidence;
    } else if (global.state == KingEvidenceState.unavailable &&
        domestic.state == KingEvidenceState.unavailable) {
      classification = 'both_routes_unavailable_or_restricted';
      confidence = (global.confidence + domestic.confidence) / 2;
    } else {
      classification = 'insufficient_or_conflicting_evidence';
      confidence = 0;
    }

    return KingEvidenceFusionDecision(
      domestic: domestic,
      global: global,
      preferredRoute: preferred,
      classification: classification,
      confidence: confidence.clamp(0.0, 1.0).toDouble(),
      // Use the deduplicated, freshest per-source summaries. Counting raw
      // inputs here could let conflicting duplicates from one endpoint retain
      // a stale positive tunnel flag.
      canClaimTunnelHealth: preferred == KingEvidenceRoute.global
          ? global.tunnelVerifiedSamples >= minimumIndependentSamples
          : preferred == KingEvidenceRoute.domestic
              ? domestic.tunnelVerifiedSamples >= minimumIndependentSamples
              : false,
    );
  }

  static double _ratio(int successes, int attempts) =>
      attempts <= 0 ? 0.0 : successes / attempts;

  static bool _isMoreConservative(
    KingRouteEvidenceSample candidate,
    KingRouteEvidenceSample current,
  ) {
    final candidateTls = _ratio(candidate.tlsSuccesses, candidate.tlsAttempts);
    final currentTls = _ratio(current.tlsSuccesses, current.tlsAttempts);
    if (candidateTls != currentTls) return candidateTls < currentTls;

    final candidateTransport =
        _ratio(candidate.transportSuccesses, candidate.transportAttempts);
    final currentTransport =
        _ratio(current.transportSuccesses, current.transportAttempts);
    if (candidateTransport != currentTransport) {
      return candidateTransport < currentTransport;
    }
    if (candidate.tunnelTrafficVerified != current.tunnelTrafficVerified) {
      return !candidate.tunnelTrafficVerified;
    }

    final candidateLatency =
        candidate.latencyMs == null || !candidate.latencyMs!.isFinite
            ? double.infinity
            : candidate.latencyMs!;
    final currentLatency =
        current.latencyMs == null || !current.latencyMs!.isFinite
            ? double.infinity
            : current.latencyMs!;
    if (candidateLatency != currentLatency) {
      return candidateLatency > currentLatency;
    }

    final candidateThroughput =
        candidate.throughputMbps == null ||
                !candidate.throughputMbps!.isFinite
            ? 0.0
            : candidate.throughputMbps!;
    final currentThroughput =
        current.throughputMbps == null || !current.throughputMbps!.isFinite
            ? 0.0
            : current.throughputMbps!;
    if (candidateThroughput != currentThroughput) {
      return candidateThroughput < currentThroughput;
    }

    final candidateJitter =
        candidate.jitterMs == null || !candidate.jitterMs!.isFinite
            ? double.infinity
            : candidate.jitterMs!;
    final currentJitter =
        current.jitterMs == null || !current.jitterMs!.isFinite
            ? double.infinity
            : current.jitterMs!;
    if (candidateJitter != currentJitter) {
      return candidateJitter > currentJitter;
    }

    final candidateLoss =
        candidate.packetLossRatio == null ||
                !candidate.packetLossRatio!.isFinite
            ? 1.0
            : candidate.packetLossRatio!;
    final currentLoss =
        current.packetLossRatio == null || !current.packetLossRatio!.isFinite
            ? 1.0
            : current.packetLossRatio!;
    return candidateLoss > currentLoss;
  }

  static KingRouteEvidenceSummary _summarize(
    List<KingRouteEvidenceSample> all,
    KingEvidenceRoute route,
  ) {
    final bySource = <String, KingRouteEvidenceSample>{};
    for (final sample in all.where((sample) => sample.route == route)) {
      final sourceId = sample.sourceId.trim();
      if (sourceId.isEmpty || sourceId.length > 256) continue;
      final existing = bySource[sourceId];
      if (existing == null || sample.sampledAt.isAfter(existing.sampledAt)) {
        bySource[sourceId] = sample;
      } else if (sample.sampledAt.isAtSameMomentAs(existing.sampledAt)) {
        // Same-source, same-time conflicts resolve conservatively and
        // deterministically across TLS, transport and performance evidence.
        if (_isMoreConservative(sample, existing)) {
          bySource[sourceId] = sample;
        }
      }
    }
    final routeSamples = bySource.values.toList(growable: false);
    final count = routeSamples.length;
    final verified = routeSamples.where((sample) =>
      sample.transportAttempts > 0 &&
      sample.transportSuccesses / sample.transportAttempts >= reachableQuorum &&
      sample.tlsAttempts > 0 &&
      sample.tlsSuccesses / sample.tlsAttempts >= reachableQuorum
    ).length;
    final failures = routeSamples.where((sample) =>
      sample.tlsAttempts > 0 &&
      sample.tlsSuccesses / sample.tlsAttempts <= unavailableCeiling
    ).length;
    final ratios = routeSamples.map((sample) =>
      sample.tlsAttempts == 0 ? 0.0 : sample.tlsSuccesses / sample.tlsAttempts
    ).toList();
    final confidence = count < minimumIndependentSamples
        ? 0.0
        : (ratios.fold<double>(0, (a, b) => a + b) / count)
            .clamp(0.0, 1.0).toDouble();

    final state = count < minimumIndependentSamples
        ? KingEvidenceState.unknown
        : verified >= minimumIndependentSamples
            ? KingEvidenceState.reachable
            : failures >= minimumIndependentSamples
                ? KingEvidenceState.unavailable
                : KingEvidenceState.degraded;

    final latency = _median(routeSamples
        .map((sample) => sample.latencyMs)
        .whereType<double>()
        .where((value) => value.isFinite && value > 0 && value <= 600000)
        .toList());
    final throughput = _median(routeSamples
        .where((sample) => sample.tunnelTrafficVerified &&
            sample.transportAttempts > 0 &&
            sample.transportSuccesses / sample.transportAttempts >= reachableQuorum &&
            sample.tlsAttempts > 0 &&
            sample.tlsSuccesses / sample.tlsAttempts >= reachableQuorum)
        .map((sample) => sample.throughputMbps)
        .whereType<double>()
        .where((value) => value.isFinite && value > 0 && value <= 100000)
        .toList());

    return KingRouteEvidenceSummary(
      route: route,
      state: state,
      confidence: confidence,
      samples: count,
      freshSamples: count,
      tunnelVerifiedSamples: routeSamples.where((sample) =>
        sample.tunnelTrafficVerified &&
        sample.transportAttempts > 0 &&
        sample.transportSuccesses / sample.transportAttempts >= reachableQuorum &&
        sample.tlsAttempts > 0 &&
        sample.tlsSuccesses / sample.tlsAttempts >= reachableQuorum).length,
      medianLatencyMs: latency,
      medianThroughputMbps: throughput,
      reason: count < minimumIndependentSamples
          ? 'independent_sample_quorum_not_met'
          : state.name,
    );
  }

  static double? _median(List<double> values) {
    if (values.isEmpty) return null;
    values.sort();
    final middle = values.length ~/ 2;
    return values.length.isOdd
        ? values[middle]
        : (values[middle - 1] + values[middle]) / 2;
  }
}
