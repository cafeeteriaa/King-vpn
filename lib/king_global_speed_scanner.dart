part of 'main.dart';

/// Global-network scanner policy: minimize RTT while retaining a strong
/// preference for endpoints with measured tunnel throughput and stable paths.
/// Net Melli intentionally keeps its own reliability-first policy.
class KingGlobalSpeedScannerCapability {
  KingGlobalSpeedScannerCapability._();

  static const Duration pingMaxAge = Duration(minutes: 5);
  static const Duration throughputMaxAge = Duration(minutes: 10);
  static const int maxPingMs = 600000;
  static const double maxThroughputMBps = 100000;

  static const double pingWeight = 0.42;
  static const double throughputWeight = 0.38;
  static const double lossWeight = 0.12;
  static const double jitterWeight = 0.08;

  static bool hasFreshPing(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final checkedAt = server.checkedAt;
    return !server.personal &&
        server.miss == 0 &&
        server.ping != null &&
        server.ping! > 0 &&
        server.ping! <= maxPingMs &&
        checkedAt != null &&
        !at.isBefore(checkedAt) &&
        at.difference(checkedAt) <= pingMaxAge;
  }

  static bool hasFreshThroughput(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final measuredAt = server.speedAt;
    final latestSpeed = server.speed;
    final latestSpeedValid = latestSpeed == null ||
        (latestSpeed.isFinite &&
            latestSpeed > 0 &&
            latestSpeed <= maxThroughputMBps);
    final speed = server.medianSpeed ?? server.speed;
    return latestSpeedValid &&
        speed != null &&
        speed.isFinite &&
        speed > 0 &&
        speed <= maxThroughputMBps &&
        server.speedHist.length >= 2 &&
        measuredAt != null &&
        !at.isBefore(measuredAt) &&
        at.difference(measuredAt) <= throughputMaxAge;
  }

  /// Returns a normalized 0..1 score. A missing measurement is uncertainty,
  /// not a successful zero-loss/zero-jitter observation.
  static double score(Server server, {DateTime? now}) {
    final at = now ?? DateTime.now();
    if (!hasFreshPing(server, now: at)) return double.negativeInfinity;
    if (KingAdaptivePerformanceCapability.hasRecentThroughputAttempt(
          server,
          now: at,
        ) &&
        server.speed != null &&
        (!server.speed!.isFinite ||
            server.speed! <= 0 ||
            server.speed! > maxThroughputMBps)) {
      return double.negativeInfinity;
    }

    final ping = server.ping!.toDouble();
    final rttScore = 1.0 / (1.0 + ping / 80.0);

    final speed = server.medianSpeed ?? server.speed;
    final throughputScore = hasFreshThroughput(server, now: at)
        ? (() {
            final measuredSpeed = speed!;
            return (measuredSpeed / (measuredSpeed + 2.0))
                .clamp(0.0, 1.0)
                .toDouble();
          })()
        : 0.12;

    final hasQuality = KingAdaptivePerformanceCapability.hasLatencySamples(
      server,
      now: at,
    );
    final lossScore = hasQuality
        ? (1.0 - KingAdaptivePerformanceCapability.packetLossRatio(
            server,
            now: at,
          )).clamp(0.0, 1.0).toDouble()
        : 0.5;
    final jitter = KingAdaptivePerformanceCapability.jitterMs(server, now: at);
    final jitterScore = hasQuality
        ? (1.0 / (1.0 + jitter / 35.0))
        : 0.5;

    return (rttScore * pingWeight +
            throughputScore * throughputWeight +
            lossScore * lossWeight +
            jitterScore * jitterWeight)
        .clamp(0.0, 1.0)
        .toDouble();
  }

  static int compare(Server a, Server b, {DateTime? now}) {
    final at = now ?? DateTime.now();
    final byScore = score(b, now: at).compareTo(score(a, now: at));
    if (byScore != 0) return byScore;
    final byPing = (a.ping ?? 0x7fffffff).compareTo(b.ping ?? 0x7fffffff);
    if (byPing != 0) return byPing;

    // A cached speed value is not ranking evidence after its timestamp expires.
    // Use throughput as a tie-break only when both servers have fresh samples.
    // A stable key provides deterministic ordering without resurrecting stale data.
    final aHasFreshThroughput = hasFreshThroughput(a, now: at);
    final bHasFreshThroughput = hasFreshThroughput(b, now: at);
    if (aHasFreshThroughput && bHasFreshThroughput) {
      final aSpeed = a.medianSpeed ?? a.speed!;
      final bSpeed = b.medianSpeed ?? b.speed!;
      final byThroughput = bSpeed.compareTo(aSpeed);
      if (byThroughput != 0) return byThroughput;
    }
    return a.key.compareTo(b.key);
  }

  static List<Server> rankServers(
    Iterable<Server> servers, {
    DateTime? now,
  }) {
    final at = now ?? DateTime.now();
    final ranked = servers
        .where((server) => hasFreshPing(server, now: at) &&
            score(server, now: at).isFinite)
        .toList(growable: true);
    ranked.sort((a, b) => compare(a, b, now: at));
    return List<Server>.unmodifiable(ranked);
  }

  static Map<String, Object?> diagnostics(
    Iterable<Server> servers, {
    DateTime? now,
  }) {
    final at = now ?? DateTime.now();
    final ranked = rankServers(servers, now: at);
    return <String, Object?>{
      'strategy': 'global_speed',
      'ranking': 'rtt_throughput_loss_jitter',
      'weights': <String, double>{
        'ping': pingWeight,
        'throughput': throughputWeight,
        'loss': lossWeight,
        'jitter': jitterWeight,
      },
      'eligible': ranked.length,
      'freshThroughput': ranked
          .where((server) => hasFreshThroughput(server, now: at))
          .length,
      'top': ranked.take(5).map((server) => <String, Object?>{
        'key': server.key,
        'pingMs': server.ping,
        'speed': hasFreshThroughput(server, now: at)
            ? (server.medianSpeed ?? server.speed)
            : null,
        'score': score(server, now: at),
      }).toList(growable: false),
    };
  }
}
