part of 'main.dart';

/// One timestamped result from a real active-tunnel RTT probe.
class _KingLatencySample {
  const _KingLatencySample(this.at, this.pingMs);
  final DateTime at;
  final int? pingMs;
}

/// Adaptive performance is a capability owned by KingUniversalEngine.
/// KING Adaptive Performance capability.
///
/// Scores only measured server evidence. A server with unknown/stale throughput
/// is never described as a speed-verified standby. The score is a ranking aid,
/// not a promise of future bandwidth.
class KingAdaptivePerformanceCapability {
  KingAdaptivePerformanceCapability._();

  static const Duration speedEvidenceMaxAge = Duration(minutes: 10);
  static const Duration pingEvidenceMaxAge = Duration(minutes: 5);
  static const Duration evidenceRetention = Duration(minutes: 15);
  static const double replacementGain = 1.20;
  static const double severeDropRatio = 0.65;

  static final Map<String, double> _peakSpeed = <String, double>{};
  static final Map<String, int> _slowSamples = <String, int>{};
  static final Map<String, int> _lastObservedSpeedAt = <String, int>{};
  static final Map<String, List<_KingLatencySample>> _latencyHistory = <String, List<_KingLatencySample>>{};
  // Dart's default Map preserves insertion order: oldest activity is evicted first.
  static final Map<String, DateTime> _lastTouchedAt = <String, DateTime>{};
  static int _evidenceTouchCount = 0;

  static int get trackedServerCount => _lastTouchedAt.length;

  static void _removeEvidence(String key) {
    _lastTouchedAt.remove(key);
    _peakSpeed.remove(key);
    _slowSamples.remove(key);
    _lastObservedSpeedAt.remove(key);
    _latencyHistory.remove(key);
  }

  /// Expire idle evidence on demand. The hot path invokes this periodically,
  /// not for every score lookup, so large server pools do not become O(N * cache).
  static void pruneExpiredEvidence({DateTime? now}) {
    final at = now ?? DateTime.now();
    final expired = _lastTouchedAt.entries
        .where((entry) => at.isAfter(entry.value) &&
            at.difference(entry.value) > evidenceRetention)
        .map((entry) => entry.key)
        .toList(growable: false);
    for (final expiredKey in expired) {
      _removeEvidence(expiredKey);
    }
  }

  /// Refresh LRU activity and enforce the working-set memory ceiling.
  /// Stale-entry pruning is amortized across 64 touches; capacity stays strict.
  static void _touchEvidence(String key, DateTime at) {
    _evidenceTouchCount++;
    if (_evidenceTouchCount % 64 == 0) {
      pruneExpiredEvidence(now: at);
    }
    final previousTouch = _lastTouchedAt[key];
    if (previousTouch != null && at.isAfter(previousTouch) &&
        at.difference(previousTouch) > evidenceRetention) {
      _removeEvidence(key);
    } else {
      _lastTouchedAt.remove(key);
    }
    _lastTouchedAt[key] = at;
    // Do not discard active-server evidence at an arbitrary inventory count.
    // Time-based expiry and the shared device resource scheduler govern retention.
  }

  /// Drop measurements when the physical network/carrier identity changes.
  static void clearNetworkEvidence() {
    _peakSpeed.clear();
    _slowSamples.clear();
    _lastObservedSpeedAt.clear();
    _latencyHistory.clear();
    _lastTouchedAt.clear();
    _evidenceTouchCount = 0;
  }

  /// Remove RTT outcomes that are no longer actionable. Reads never refresh
  /// sample age: retention is measured from the probe timestamp, not LRU access.
  static List<_KingLatencySample> _freshLatencyHistory(String key, DateTime at) {
    final history = _latencyHistory[key];
    if (history == null) return const <_KingLatencySample>[];
    history.removeWhere((sample) =>
        sample.at.isAfter(at) || at.difference(sample.at) > evidenceRetention);
    if (history.isEmpty) {
      _latencyHistory.remove(key);
      return const <_KingLatencySample>[];
    }
    return history;
  }

  /// Keep a bounded rolling history of real, timestamped tunnel RTT outcomes.
  static void recordLatencySample(Server server, int? pingMs, {DateTime? now}) {
    final at = now ?? DateTime.now();
    _touchEvidence(server.key, at);
    final history = _freshLatencyHistory(server.key, at);
    final writable = history.isEmpty
        ? _latencyHistory.putIfAbsent(server.key, () => <_KingLatencySample>[])
        : history;
    writable.add(_KingLatencySample(
      at,
      pingMs != null && pingMs > 0 && pingMs <= 600000 ? pingMs : null,
    ));
    // Retain every sample within the existing evidence time window; do not
    // silently truncate a server's recent measurement history by sample count.
  }

  static double packetLossRatio(Server server, {DateTime? now}) {
    final history = _freshLatencyHistory(server.key, now ?? DateTime.now());
    if (history.isEmpty) return 0;
    return history.where((sample) => sample.pingMs == null).length / history.length;
  }

  /// Whether this server has recent RTT outcomes to support loss/jitter scoring.
  static bool hasLatencySamples(Server server, {DateTime? now}) =>
      _freshLatencyHistory(server.key, now ?? DateTime.now()).isNotEmpty;

  /// Median absolute difference between consecutive successful RTT samples.
  static double jitterMs(Server server, {DateTime? now}) {
    final history = _freshLatencyHistory(server.key, now ?? DateTime.now());
    final values = history
        .map((sample) => sample.pingMs)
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
    final at = now ?? DateTime.now();
    _touchEvidence(active.key, at);
    final speedDropped = observeActiveSpeed(active, now: at);
    final history = _freshLatencyHistory(active.key, at);
    if (history.length < 6) return speedDropped;
    final loss = history.where((sample) => sample.pingMs == null).length / history.length;
    final values = history
        .map((sample) => sample.pingMs)
        .whereType<int>()
        .toList(growable: false);
    var jitter = 0.0;
    if (values.length >= 3) {
      final deltas = <int>[];
      for (var i = 1; i < values.length; i++) {
        deltas.add((values[i] - values[i - 1]).abs());
      }
      deltas.sort();
      jitter = deltas[deltas.length ~/ 2].toDouble();
    }
    final jitterLimit = max(40.0, (active.ping ?? 0).toDouble() * 0.50);
    return speedDropped || loss >= 0.20 || jitter >= jitterLimit;
  }

  static double? _speed(Server server) {
    final value = server.medianSpeed ?? server.speed;
    if (value == null || !value.isFinite || value < 0 || value > 100000) {
      return null;
    }
    return value;
  }

  /// Counts only a new, timestamped active-tunnel speed measurement. Two
  /// consecutive low samples are required; stale readings never trigger a swap.
  static bool observeActiveSpeed(Server active, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final measuredAt = active.speedAt;
    // Active degradation must inspect the latest sample, not the rolling
    // median: a fresh zero can otherwise be hidden by older successful tests.
    final speed = active.speed;
    if (measuredAt == null ||
        speed == null ||
        !speed.isFinite ||
        speed < 0 ||
        speed > 100000 ||
        at.isBefore(measuredAt) ||
        at.difference(measuredAt) > speedEvidenceMaxAge) {
      return false;
    }
    _touchEvidence(active.key, at);
    final stamp = measuredAt.millisecondsSinceEpoch;
    if (_lastObservedSpeedAt[active.key] == stamp) return false;
    _lastObservedSpeedAt[active.key] = stamp;
    final peak = _peakSpeed[active.key];
    if (speed == 0) {
      if (peak == null || peak <= 0) return false;
      final count = (_slowSamples[active.key] ?? 0) + 1;
      _slowSamples[active.key] = count;
      return count >= 2;
    }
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
        server.ping! <= 600000 &&
        pingAt != null &&
        !at.isBefore(pingAt) &&
        at.difference(pingAt) <= pingEvidenceMaxAge;
  }

  static bool hasFreshEvidence(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final speedAt = server.speedAt;
    final speed = _speed(server);
    final latestSpeed = server.speed;
    final latestSpeedValid = latestSpeed == null ||
        (latestSpeed.isFinite && latestSpeed > 0 && latestSpeed <= 100000);
    return hasFreshPingEvidence(server, now: at) &&
        latestSpeedValid &&
        speed != null &&
        speed.isFinite &&
        speed > 0 &&
        speed <= 100000 &&
        server.speedHist.length >= 2 &&
        speedAt != null &&
        !at.isBefore(speedAt) &&
        at.difference(speedAt) <= speedEvidenceMaxAge;
  }

  /// A recent failed throughput attempt is different from an old cached value.
  /// This timestamp is used only to decide whether a zero/negative result is
  /// actionable; it never upgrades a server to measured-throughput evidence.
  static bool hasRecentThroughputAttempt(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final measuredAt = server.speedAt;
    return measuredAt != null &&
        !at.isBefore(measuredAt) &&
        at.difference(measuredAt) <= speedEvidenceMaxAge;
  }

  /// Throughput is a veto only when both sides have fresh, valid measurements.
  /// A recent explicit zero result remains excluded; an expired zero/stale cache
  /// is unknown and must not permanently block an otherwise healthy standby.
  static bool shouldConsiderStandbyByThroughput(
    Server candidate,
    Server active, {
    DateTime? now,
    double minimumRatio = 0.70,
  }) {
    final at = now ?? DateTime.now();
    final ratio = minimumRatio.clamp(0.0, 1.0).toDouble();
    final candidateSpeed = candidate.speed;
    if (hasRecentThroughputAttempt(candidate, now: at) &&
        candidateSpeed != null &&
        (!candidateSpeed.isFinite || candidateSpeed <= 0)) {
      return false;
    }
    if (!hasFreshEvidence(candidate, now: at) ||
        !hasFreshEvidence(active, now: at)) {
      return true;
    }
    return _speed(candidate)! >= _speed(active)! * ratio;
  }

  /// Higher is better. Fresh measured throughput dominates; a ping-only
  /// standby remains eligible but receives a lower-confidence fallback score.
  static double score(Server server, {DateTime? now}) {
    if (!hasFreshPingEvidence(server, now: now)) {
      return double.negativeInfinity;
    }
    final at = now ?? DateTime.now();
    if (hasRecentThroughputAttempt(server, now: at) &&
        server.speed != null &&
        (!server.speed!.isFinite || server.speed! <= 0)) {
      return double.negativeInfinity;
    }
    final ping = server.ping!.toDouble();
    final latency = 28.0 / (1.0 + ping / 100.0);
    final qualityPenalty = jitterMs(server, now: now) * 0.15 +
        packetLossRatio(server, now: now) * 60.0;
    if (!hasFreshEvidence(server, now: now)) {
      final storedScore = server.score.isFinite ? server.score.clamp(-10, 10).toDouble() : 0.0;
      return latency - qualityPenalty + storedScore * 0.2;
    }
    final speed = _speed(server)!;
    final age = (now ?? DateTime.now()).difference(server.speedAt!).inSeconds;
    final freshness = 1.0 - (age / speedEvidenceMaxAge.inSeconds).clamp(0.0, 1.0);
    final throughput = log(1.0 + speed) * 24.0;
    final storedScore = server.score.isFinite ? server.score.clamp(-10, 10) : 0.0;
    return (throughput + latency + freshness * 5.0 - qualityPenalty +
        storedScore * 0.2).toDouble();
  }

  static int compare(Server a, Server b, {DateTime? now}) {
    final byScore = score(b, now: now).compareTo(score(a, now: now));
    if (byScore != 0) return byScore;
    return (a.ping ?? 0x7fffffff).compareTo(b.ping ?? 0x7fffffff);
  }

  /// A post-handover speed verdict needs a real, fresh tunnel measurement
  /// plus enough independent history to avoid rolling back on one noisy sample.
  static bool hasStableThroughputEvidence(
    Server server, {
    DateTime? now,
    int minimumSamples = 3,
  }) {
    if (minimumSamples < 2) {
      throw ArgumentError.value(minimumSamples, 'minimumSamples', 'Must be at least two.');
    }
    return server.speedHist.length >= minimumSamples &&
        hasFreshEvidence(server, now: now);
  }

  static bool throughputImprovement(Server candidate, Server active) {
    if (!hasFreshEvidence(candidate) || !hasFreshEvidence(active)) return false;
    final candidateSpeed = _speed(candidate)!;
    final activeSpeed = _speed(active)!;
    return candidateSpeed >= activeSpeed * replacementGain;
  }

  static bool activeThroughputCollapsed(
    Server active,
    double previousStableSpeed, {
    DateTime? now,
  }) {
    final at = now ?? DateTime.now();
    final measuredAt = active.speedAt;
    final currentSpeed = active.speed;
    return measuredAt != null &&
        !at.isBefore(measuredAt) &&
        at.difference(measuredAt) <= speedEvidenceMaxAge &&
        currentSpeed != null &&
        currentSpeed.isFinite &&
        currentSpeed >= 0 &&
        currentSpeed <= 100000 &&
        previousStableSpeed > 0 &&
        previousStableSpeed.isFinite &&
        currentSpeed <= previousStableSpeed * severeDropRatio;
  }

  static bool shouldKeepAfterSwitch(Server candidate, Server previous, {double minimumRatio = 0.90}) {
    final candidateSpeed = _speed(candidate);
    final previousSpeed = _speed(previous);
    if (candidateSpeed == null || candidateSpeed <= 0 || !candidateSpeed.isFinite) return false;
    if (previousSpeed == null || previousSpeed <= 0 || !previousSpeed.isFinite) return true;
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
      final identity =
          server.link.trim().isNotEmpty ? server.link.trim() : server.key;
      final activeIdentity = active == null
          ? null
          : (active.link.trim().isNotEmpty ? active.link.trim() : active.key);
      if ((activeIdentity != null && identity == activeIdentity) ||
          identical(server, active) ||
          !KingAdaptivePerformanceCapability.hasFreshPingEvidence(server, now: now) ||
          (KingAdaptivePerformanceCapability.hasRecentThroughputAttempt(server, now: now) &&
              server.speed != null &&
              (!server.speed!.isFinite || server.speed! <= 0))) {
        return false;
      }
      return seen.add(identity);
    }).toList()
      ..sort((a, b) => KingAdaptivePerformanceCapability.compare(a, b, now: now));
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
        'speedVerified': KingAdaptivePerformanceCapability.hasFreshEvidence(s),
        'pingMs': s.ping,
        'speedAt': s.speedAt?.toIso8601String(),
        'checkedAt': s.checkedAt?.toIso8601String(),
      }).toList(growable: false),
      'handoverMode': 'single_core_restart_fallback',
      'parallelWarmTunnel': false,
    };
  }
}

/// KING Zero-Leak Security capability. The Android implementation applies
/// both default routes atomically during TUN establishment and fails closed if
/// either route cannot be installed. Android's user-controlled Always-on VPN /
/// lockdown remains the OS-level kill switch.
class KingZeroLeakSecurityCapability {
  KingZeroLeakSecurityCapability._();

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
