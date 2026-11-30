part of 'main.dart';

// =============================================================================
// KING Network State Classifier
//
// This is a presentation/classification adapter over the independent Smart
// Pilot TLS evidence. It does not infer a domestic route from nationalMode,
// VPN connection state, ping counters, DNS-only replies or a single endpoint.
// =============================================================================

enum KingNetworkState {
  globalOpen,
  globalOnly,
  dualStack,
  domesticOnly,
  dpiBlocked,
  chaos,
  unknown,
}

class KingNetworkStateClassifier {
  KingNetworkStateClassifier._();

  static const Duration maximumEvidenceAge = Duration(minutes: 2);
  static const int minimumIndependentEndpointsPerRoute = 3;
  static const Duration maximumEndpointSampleSpread = Duration(seconds: 30);

  /// Classifies only a complete, fresh, independently sampled route snapshot.
  ///
  /// The ten endpoint observations are emitted by PilotNetworkProbe after
  /// certificate-validated TLS handshakes. Their identity, freshness and
  /// aggregate counters are cross-checked before the precomputed route mode
  /// can be used. IPv6-only hints and DNS success never upgrade TLS reachability.
  static KingNetworkState classify(
    NetworkEvidence evidence, {
    DateTime? now,
  }) {
    final at = now ?? DateTime.now();
    if (!evidence.classificationVerified) return KingNetworkState.unknown;

    final domestic = <PilotRouteEndpointSample>[];
    final global = <PilotRouteEndpointSample>[];
    final seen = <String>{};
    DateTime? earliestSample;
    DateTime? latestSample;

    for (final sample in evidence.endpointSamples) {
      final route = sample.route.trim().toLowerCase();
      final source = sample.sourceId.trim();
      final latency = sample.latencyMs;
      final validLatency = latency != null &&
          latency >= 0 &&
          latency <= NetworkEvidence.maximumProbeLatencyMs;
      if (!sample.attempted ||
          (route != 'domestic' && route != 'global') ||
          source.isEmpty ||
          source.length > 256 ||
          RegExp(String.raw`[\x00-\x1F\x7F]`).hasMatch(source) ||
          !seen.add(source) ||
          sample.sampledAt.isAfter(at) ||
          at.difference(sample.sampledAt) > maximumEvidenceAge ||
          (sample.tlsSucceeded ? !validLatency : latency != null)) {
        return KingNetworkState.unknown;
      }
      if (earliestSample == null || sample.sampledAt.isBefore(earliestSample)) {
        earliestSample = sample.sampledAt;
      }
      if (latestSample == null || sample.sampledAt.isAfter(latestSample)) {
        latestSample = sample.sampledAt;
      }
      (route == 'domestic' ? domestic : global).add(sample);
    }

    if (earliestSample == null || latestSample == null ||
        latestSample.difference(earliestSample) > maximumEndpointSampleSpread ||
        domestic.length < minimumIndependentEndpointsPerRoute ||
        global.length < minimumIndependentEndpointsPerRoute ||
        domestic.length != evidence.domesticSamples ||
        global.length != evidence.globalSamples) {
      return KingNetworkState.unknown;
    }

    final domesticSuccesses =
        domestic.where((sample) => sample.tlsSucceeded).length;
    final globalSuccesses =
        global.where((sample) => sample.tlsSucceeded).length;
    if (domesticSuccesses != evidence.domesticSuccesses ||
        globalSuccesses != evidence.globalSuccesses ||
        (evidence.domestic == LinkHealth.healthy &&
            !evidence.domesticTlsReachabilityVerified) ||
        (evidence.global == LinkHealth.healthy &&
            !evidence.globalTlsReachabilityVerified)) {
      return KingNetworkState.unknown;
    }

    // NetworkEvidence.mode already enforces a strict route quorum, rejects
    // degraded/missing groups, and lets contradictory IPv6 path hints veto
    // domestic-only/offline conclusions.
    return switch (evidence.mode) {
      DetectedNetworkMode.domesticOnly => KingNetworkState.domesticOnly,
      DetectedNetworkMode.globalOnly => KingNetworkState.globalOnly,
      DetectedNetworkMode.dualStack => KingNetworkState.dualStack,
      DetectedNetworkMode.offline => KingNetworkState.chaos,
      DetectedNetworkMode.unknown => KingNetworkState.unknown,
    };
  }

  static String label(KingNetworkState state) => switch (state) {
        KingNetworkState.globalOpen => 'اینترنت جهانی در دسترس',
        KingNetworkState.globalOnly => 'مسیر جهانی برقرار؛ مسیر داخلی نامشخص/قطع',
        KingNetworkState.dualStack => 'مسیرهای جهانی و داخلی برقرار',
        KingNetworkState.domesticOnly => 'مسیر داخلی برقرار؛ مسیر جهانی قطع',
        KingNetworkState.dpiBlocked => 'محدودیت پروتکل با شواهد مستقل تأیید شد',
        KingNetworkState.chaos => 'قطعی مسیرهای داخلی و جهانی تأیید شد',
        KingNetworkState.unknown => 'وضعیت شبکه نامشخص؛ شواهد کافی نیست',
      };
}
