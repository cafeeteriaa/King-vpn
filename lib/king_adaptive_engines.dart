part of 'main.dart';

/// Canonical numbered KING VPN engine catalog. The original 13 Net Melli
/// engines remain unchanged; #14 and #15 are cross-cutting VPN engines.
class KingVpnEngineCatalog {
  KingVpnEngineCatalog._();

  static const List<String> engineIds = <String>[
    'connection_orchestrator',
    'network_intelligence',
    'discovery',
    'scanner',
    'compatibility',
    'real_traffic_validator',
    'config_intelligence',
    'network_identity',
    'dpi_traffic_transformation',
    'capability_orchestrator',
    'multi_engine_connector',
    'ai_repair_optimization',
    'resource_health_manager',
    'adaptive_performance',
    'zero_leak_security',
  ];

  static const int engineCount = 15;
  static const String hyperConnectKind = 'cross_cutting_capability';

  static Map<String, Object?> snapshot() => <String, Object?>{
        'engineCount': engineCount,
        'engineIds': engineIds,
        'hyperConnect': <String, Object?>{
          'kind': hyperConnectKind,
          'standbyTarget': KingHyperConnect.standbyTarget,
          'handoverMode': 'single_core_restart_fallback',
        },
      };
}

/// KING Adaptive Performance Engine (#14).
///
/// Scores only measured server evidence. A server with unknown/stale throughput
/// is never described as a speed-verified standby. The score is a ranking aid,
/// not a promise of future bandwidth.
class KingAdaptivePerformanceEngine {
  KingAdaptivePerformanceEngine._();

  static const Duration speedEvidenceMaxAge = Duration(minutes: 10);
  static const Duration pingEvidenceMaxAge = Duration(minutes: 5);
  static const double replacementGain = 1.20;
  static const double severeDropRatio = 0.65;

  static final Map<String, double> _peakSpeed = <String, double>{};
  static final Map<String, int> _slowSamples = <String, int>{};
  static final Map<String, int> _lastObservedSpeedAt = <String, int>{};
  static final Map<String, List<int?>> _latencyHistory = <String, List<int?>>{};

  /// Network identity changed (Wi-Fi/mobile/carrier): old path measurements
  /// must not bias the new route's performance ranking.
  static void clearNetworkEvidence() {
    _peakSpeed.clear();
    _slowSamples.clear();
    _lastObservedSpeedAt.clear();
    _latencyHistory.clear();
  }

  /// Rolling RTT/loss evidence from the active tunnel's real endpoint probes.
  static void recordLatencySample(Server server, int? pingMs) {
    final history = _latencyHistory.putIfAbsent(server.key, () => <int?>[]);
    history.add(pingMs != null && pingMs > 0 ? pingMs : null);
    if (history.length > 20) {
      history.removeRange(0, history.length - 20);
    }
  }

  static double packetLossRatio(Server server) {
    final history = _latencyHistory[server.key];
    if (history == null || history.isEmpty) return 0;
    final lost = history.where((sample) => sample == null).length;
    return lost / history.length;
  }

  /// Median absolute difference between consecutive successful RTT samples.
  static double jitterMs(Server server) {
    final values = (_latencyHistory[server.key] ?? const <int?>[])
        .whereType<int>()
        .toList(growable: false);
    if (values.length < 3) return 0;
    final deltas = <int>[];
    for (var i = 1; i < values.length; i++) {
      deltas.add((values[i] - values[i - 1]).abs());
    }
    deltas.sort();
    return deltas[deltas.length ~/ 2].toDouble();
  }

  static bool observeActiveDegradation(Server active, {DateTime? now}) {
    final speedDropped = observeActiveSpeed(active, now: now);
    final history = _latencyHistory[active.key];
    if (history == null || history.length < 6) return speedDropped;
    final loss = packetLossRatio(active);
    final jitter = jitterMs(active);
    final jitterLimit = max(40.0, (active.ping ?? 0).toDouble() * 0.50);
    return speedDropped || loss >= 0.20 || jitter >= jitterLimit;
  }

  static double? _speed(Server server) =>
      server.medianSpeed ?? server.speed;

  /// Counts only a new, timestamped active-tunnel speed measurement. Two
  /// consecutive low samples are required; stale readings never trigger a swap.
  static bool observeActiveSpeed(Server active, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final measuredAt = active.speedAt;
    final speed = _speed(active);
    if (measuredAt == null ||
        speed == null ||
        speed <= 0 ||
        !speed.isFinite ||
        at.isBefore(measuredAt) ||
        at.difference(measuredAt) > speedEvidenceMaxAge) {
      return false;
    }
    final stamp = measuredAt.millisecondsSinceEpoch;
    if (_lastObservedSpeedAt[active.key] == stamp) return false;
    _lastObservedSpeedAt[active.key] = stamp;
    final peak = _peakSpeed[active.key];
    if (peak == null || peak <= 0) {
      _peakSpeed[active.key] = speed;
      _slowSamples[active.key] = 0;
      return false;
    }
    if (speed <= peak * severeDropRatio) {
      final count = (_slowSamples[active.key] ?? 0) + 1;
      _slowSamples[active.key] = count;
      return count >= 2;
    }
    _slowSamples[active.key] = 0;
    if (speed > peak * 0.85) {
      final decayedPeak = peak * 0.98;
      _peakSpeed[active.key] = speed > decayedPeak ? speed : decayedPeak;
    }
    return false;
  }

  static bool hasFreshPingEvidence(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final pingAt = server.checkedAt;
    return !server.personal &&
        server.miss == 0 &&
        server.ping != null &&
        server.ping! > 0 &&
        pingAt != null &&
        !at.isBefore(pingAt) &&
        at.difference(pingAt) <= pingEvidenceMaxAge;
  }

  static bool hasFreshEvidence(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final speedAt = server.speedAt;
    final speed = _speed(server);
    return hasFreshPingEvidence(server, now: at) &&
        speed != null &&
        speed.isFinite &&
        speed > 0 &&
        server.speedHist.length >= 2 &&
        speedAt != null &&
        !at.isBefore(speedAt) &&
        at.difference(speedAt) <= speedEvidenceMaxAge;
  }

  /// Higher is better. Fresh measured throughput dominates; a ping-only
  /// standby remains eligible but receives a lower-confidence fallback score.
  static double score(Server server, {DateTime? now}) {
    if (!hasFreshPingEvidence(server, now: now)) {
      return double.negativeInfinity;
    }
    final ping = server.ping!.toDouble();
    final latency = 28.0 / (1.0 + ping / 100.0);
    final qualityPenalty = jitterMs(server) * 0.15 + packetLossRatio(server) * 60.0;
    if (!hasFreshEvidence(server, now: now)) {
      return latency - qualityPenalty + server.score.clamp(-10, 10) * 0.2;
    }
    final speed = _speed(server)!;
    final age = (now ?? DateTime.now()).difference(server.speedAt!).inSeconds;
    final freshness = 1.0 - (age / speedEvidenceMaxAge.inSeconds).clamp(0.0, 1.0);
    final throughput = log(1.0 + speed) * 24.0;
    return (throughput + latency + freshness * 5.0 - qualityPenalty +
        server.score.clamp(-10, 10) * 0.2).toDouble();
  }

  static int compare(Server a, Server b, {DateTime? now}) {
    final byScore = score(b, now: now).compareTo(score(a, now: now));
    if (byScore != 0) return byScore;
    return (a.ping ?? 0x7fffffff).compareTo(b.ping ?? 0x7fffffff);
  }

  static bool throughputImprovement(Server candidate, Server active) {
    if (!hasFreshEvidence(candidate) || !hasFreshEvidence(active)) return false;
    final candidateSpeed = _speed(candidate)!;
    final activeSpeed = _speed(active)!;
    return candidateSpeed >= activeSpeed * replacementGain;
  }

  static bool activeThroughputCollapsed(Server active, double previousStableSpeed) {
    final currentSpeed = _speed(active);
    return currentSpeed != null &&
        currentSpeed > 0 &&
        previousStableSpeed > 0 &&
        currentSpeed <= previousStableSpeed * severeDropRatio;
  }

  static bool shouldKeepAfterSwitch(
    Server candidate,
    Server previous, {
    double minimumRatio = 0.90,
  }) {
    final candidateSpeed = _speed(candidate);
    final previousSpeed = _speed(previous);
    if (candidateSpeed == null || candidateSpeed <= 0) return false;
    if (previousSpeed == null || previousSpeed <= 0) return true;
    // Domestic payload targets vary more than the fixed Global test object.
    // Callers may use a slightly wider tolerance for that lower-confidence sample.
    final ratio = minimumRatio.clamp(0.50, 1.0).toDouble();
    return candidateSpeed >= previousSpeed * ratio;
  }
}

/// HyperConnect is a cross-cutting capability, not a separate numbered engine.
/// It keeps a two-entry, evidence-qualified standby list for the native
/// single-core failover path. This is a validated configuration reserve, not
/// a second pre-running VPN tunnel.
class KingHyperConnect {
  KingHyperConnect._();

  static const int standbyTarget = 2;

  static List<Server> standbyPool(
    Iterable<Server> servers,
    Server? active, {
    DateTime? now,
  }) {
    final seen = <String>{};
    final eligible = servers.where((server) {
      // Exclude the active configuration by stable key as well as object identity;
      // duplicate Server instances must never be advertised as standby tunnels.
      if ((active != null && server.key == active.key) ||
          identical(server, active) ||
          !KingAdaptivePerformanceEngine.hasFreshPingEvidence(server, now: now)) {
        return false;
      }
      return seen.add(server.key);
    }).toList()
      ..sort((a, b) => KingAdaptivePerformanceEngine.compare(a, b, now: now));
    return eligible.take(standbyTarget).toList(growable: false);
  }

  static Map<String, Object?> diagnostics(
    Iterable<Server> servers,
    Server? active,
  ) {
    final standby = standbyPool(servers, active);
    return <String, Object?>{
      'active': active?.key,
      'standbyTarget': standbyTarget,
      'standbyReady': standby.length,
      'standbyPreflight': 'fresh_ping_and_config_delay',
      'activeTunnelProofRequiredAfterSwitch': true,
      'standby': standby.map((s) => <String, Object?>{
        'key': s.key,
        'speedMBps': s.medianSpeed ?? s.speed,
        'speedVerified': KingAdaptivePerformanceEngine.hasFreshEvidence(s),
        'pingMs': s.ping,
        'speedAt': s.speedAt?.toIso8601String(),
        'checkedAt': s.checkedAt?.toIso8601String(),
      }).toList(growable: false),
      'handoverMode': 'single_core_restart_fallback',
      'parallelWarmTunnel': false,
    };
  }
}

/// KING Zero-Leak Security Engine (#15). The Android implementation applies
/// both default routes atomically during TUN establishment and fails closed if
/// either route cannot be installed. Android's user-controlled Always-on VPN /
/// lockdown remains the OS-level kill switch.
class KingZeroLeakSecurityEngine {
  KingZeroLeakSecurityEngine._();

  static const String id = 'king_zero_leak_security';
  static const bool requiresIpv4DefaultRoute = true;
  static const bool requiresIpv6DefaultRoute = true;

  static bool routePolicySatisfied({
    required bool ipv4DefaultRouteInstalled,
    required bool ipv6DefaultRouteInstalled,
  }) =>
      ipv4DefaultRouteInstalled && ipv6DefaultRouteInstalled;

  static Map<String, Object?> diagnostics({
    required bool ipv4DefaultRouteInstalled,
    required bool ipv6DefaultRouteInstalled,
  }) =>
      <String, Object?>{
        'id': id,
        'ipv4DefaultRoute': ipv4DefaultRouteInstalled,
        'ipv6DefaultRoute': ipv6DefaultRouteInstalled,
        'failClosed': !routePolicySatisfied(
          ipv4DefaultRouteInstalled: ipv4DefaultRouteInstalled,
          ipv6DefaultRouteInstalled: ipv6DefaultRouteInstalled,
        ),
        'osLockdownManagedByAndroid': true,
      };
}
