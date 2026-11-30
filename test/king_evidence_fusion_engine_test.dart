import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  group('KING Evidence Fusion Engine', () {
    final now = DateTime.utc(2026, 11, 29);
    var nextSourceId = 0;

    KingRouteEvidenceSample sample(
      KingEvidenceRoute route, {
      int tlsSuccesses = 2,
      int tlsAttempts = 2,
      bool tunnel = false,
      double? latency,
      double? speed,
      Duration age = Duration.zero,
    }) => KingRouteEvidenceSample(
      route: route,
      sourceId: 'endpoint-${route.name}-${nextSourceId++}',
      sampledAt: now.subtract(age),
      dnsSuccesses: 2,
      dnsAttempts: 2,
      transportSuccesses: tlsSuccesses,
      transportAttempts: tlsAttempts,
      tlsSuccesses: tlsSuccesses,
      tlsAttempts: tlsAttempts,
      tunnelTrafficVerified: tunnel,
      latencyMs: latency,
      throughputMbps: speed,
    );

    test('caps inspected evidence entries before aggregation', () {
      final result = KingEvidenceFusionEngine.evaluate(
        Iterable<KingRouteEvidenceSample>.generate(
          KingEvidenceFusionEngine.maximumInputSamples + 100,
          (_) => sample(KingEvidenceRoute.global),
        ),
        now: now,
      );
      expect(
        result.global.samples,
        KingEvidenceFusionEngine.maximumInputSamples,
      );
      expect(result.global.state, KingEvidenceState.reachable);
    });

    test('global and domestic scores remain independent', () {
      final result = KingEvidenceFusionEngine.evaluate([
        sample(KingEvidenceRoute.global, latency: 18, tunnel: true, speed: 80),
        sample(KingEvidenceRoute.global, latency: 20, tunnel: true, speed: 75),
        sample(KingEvidenceRoute.domestic, latency: 40),
        sample(KingEvidenceRoute.domestic, latency: 45),
      ], now: now);

      expect(result.classification, 'both_routes_reachable');
      expect(result.preferredRoute, KingEvidenceRoute.global);
      expect(result.domestic.medianLatencyMs, 42.5);
      expect(result.global.medianLatencyMs, 19);
      expect(result.toMap()['scoreMixing'], isFalse);
    });

    test('domestic-only is reported only after global failure quorum', () {
      final result = KingEvidenceFusionEngine.evaluate([
        sample(KingEvidenceRoute.domestic),
        sample(KingEvidenceRoute.domestic),
        sample(KingEvidenceRoute.global, tlsSuccesses: 0),
        sample(KingEvidenceRoute.global, tlsSuccesses: 0),
      ], now: now);

      expect(result.classification, 'domestic_only_likely');
      expect(result.preferredRoute, KingEvidenceRoute.domestic);
    });

    test('DNS and transport success without TLS quorum cannot claim reachability', () {
      final result = KingEvidenceFusionEngine.evaluate([
        sample(KingEvidenceRoute.global, tlsSuccesses: 1),
        sample(KingEvidenceRoute.global, tlsSuccesses: 1),
      ], now: now);

      expect(result.global.state, KingEvidenceState.degraded);
      expect(result.preferredRoute, isNull);
      expect(result.canClaimTunnelHealth, isFalse);
    });

    test('stale and future evidence is excluded', () {
      final result = KingEvidenceFusionEngine.evaluate([
        sample(KingEvidenceRoute.global, age: const Duration(minutes: 6)),
        sample(KingEvidenceRoute.global, age: const Duration(minutes: 6)),
        sample(KingEvidenceRoute.domestic, age: const Duration(seconds: 1)),
        sample(KingEvidenceRoute.domestic, age: const Duration(seconds: 1)),
      ], now: now);

      expect(result.global.state, KingEvidenceState.unknown);
      expect(result.domestic.state, KingEvidenceState.reachable);
    });

    test('duplicate endpoint identity cannot satisfy independent quorum', () {
      final one = sample(KingEvidenceRoute.global);
      final result = KingEvidenceFusionEngine.evaluate([one, one], now: now);
      expect(result.global.state, KingEvidenceState.unknown);
      expect(result.global.freshSamples, 1);
    });

    test('source identity normalization prevents whitespace quorum bypass', () {
      final one = sample(KingEvidenceRoute.global);
      final padded = KingRouteEvidenceSample(
        route: one.route,
        sourceId: '  ${one.sourceId}  ',
        sampledAt: one.sampledAt,
        dnsSuccesses: one.dnsSuccesses,
        dnsAttempts: one.dnsAttempts,
        transportSuccesses: one.transportSuccesses,
        transportAttempts: one.transportAttempts,
        tlsSuccesses: one.tlsSuccesses,
        tlsAttempts: one.tlsAttempts,
      );
      final result = KingEvidenceFusionEngine.evaluate([one, padded], now: now);
      expect(result.global.state, KingEvidenceState.unknown);
      expect(result.global.freshSamples, 1);
    });

    test('malformed counters are rejected', () {
      final invalid = KingRouteEvidenceSample(
        route: KingEvidenceRoute.global,
        sourceId: 'malformed-endpoint',
        sampledAt: now,
        dnsSuccesses: 3,
        dnsAttempts: 2,
        transportSuccesses: 2,
        transportAttempts: 2,
        tlsSuccesses: 2,
        tlsAttempts: 2,
      );
      final result = KingEvidenceFusionEngine.evaluate([invalid, invalid], now: now);
      expect(result.global.state, KingEvidenceState.unknown);
    });

    test('non-finite, negative and out-of-range telemetry is rejected', () {
      KingRouteEvidenceSample malformed({
        required String id,
        double? latency,
        double? jitter,
        double? loss,
        double? throughput,
      }) => KingRouteEvidenceSample(
        route: KingEvidenceRoute.global,
        sourceId: id,
        sampledAt: now,
        dnsSuccesses: 1,
        dnsAttempts: 1,
        transportSuccesses: 1,
        transportAttempts: 1,
        tlsSuccesses: 1,
        tlsAttempts: 1,
        latencyMs: latency,
        jitterMs: jitter,
        packetLossRatio: loss,
        throughputMbps: throughput,
      );

      final result = KingEvidenceFusionEngine.evaluate([
        malformed(id: 'nan-latency', latency: double.nan),
        malformed(id: 'negative-jitter', jitter: -1),
        malformed(id: 'loss-over-one', loss: 1.01),
        malformed(id: 'negative-loss', loss: -0.01),
        malformed(id: 'infinite-throughput', throughput: double.infinity),
        malformed(id: 'excessive-latency', latency: 600001),
      ], now: now);

      expect(result.global.samples, 0);
      expect(result.global.state, KingEvidenceState.unknown);
      expect(result.global.medianLatencyMs, isNull);
      expect(result.global.medianThroughputMbps, isNull);
    });

    test('one tunnel-verified endpoint cannot satisfy tunnel health quorum', () {
      final result = KingEvidenceFusionEngine.evaluate([
        sample(KingEvidenceRoute.global, tunnel: true),
        sample(KingEvidenceRoute.global, tunnel: false),
      ], now: now);
      expect(result.global.reachable, isTrue);
      expect(result.canClaimTunnelHealth, isFalse);
    });

    test('conflicting duplicate source observations cannot preserve positive tunnel proof', () {
      final positive = sample(KingEvidenceRoute.global, tunnel: true);
      final conflicting = KingRouteEvidenceSample(
        route: positive.route,
        sourceId: positive.sourceId,
        sampledAt: positive.sampledAt,
        dnsSuccesses: positive.dnsSuccesses,
        dnsAttempts: positive.dnsAttempts,
        transportSuccesses: positive.transportSuccesses,
        transportAttempts: positive.transportAttempts,
        tlsSuccesses: 0,
        tlsAttempts: 2,
        tunnelTrafficVerified: false,
      );
      final independent = sample(KingEvidenceRoute.global, tunnel: true);

      for (final input in [
        [positive, conflicting, independent],
        [conflicting, positive, independent],
      ]) {
        final result = KingEvidenceFusionEngine.evaluate(input, now: now);
        expect(result.global.tunnelVerifiedSamples, 1);
        expect(result.global.state, KingEvidenceState.degraded);
        expect(result.canClaimTunnelHealth, isFalse);
      }
    });

    test('tunnel health requires explicit real tunnel traffic evidence', () {
      final result = KingEvidenceFusionEngine.evaluate([
        sample(KingEvidenceRoute.global),
        sample(KingEvidenceRoute.global),
      ], now: now);
      expect(result.global.reachable, isTrue);
      expect(result.canClaimTunnelHealth, isFalse);
    });
  });
}
