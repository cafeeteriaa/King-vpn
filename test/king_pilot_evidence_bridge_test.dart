import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart' show KingUniversalEngine, KingEvidenceRoute, KingEvidenceState;
import 'package:king_vpn/network_health.dart';

void main() {
  test('real endpoint observations enter KEF with independent identities and no tunnel claim', () {
    final now = DateTime.utc(2026, 11, 29, 9);
    final endpoints = <PilotRouteEndpointSample>[
      for (var i = 0; i < 5; i++)
        PilotRouteEndpointSample(
          route: 'domestic',
          sourceId: 'pilot_tls:domestic:$i',
          sampledAt: now,
          attempted: true,
          tlsSucceeded: i < 4,
          latencyMs: i < 4 ? 20 + i : null,
        ),
      for (var i = 0; i < 5; i++)
        PilotRouteEndpointSample(
          route: 'global',
          sourceId: 'pilot_tls:global:$i',
          sampledAt: now,
          attempted: true,
          tlsSucceeded: false,
        ),
    ];
    final evidence = NetworkEvidence(
      domestic: LinkHealth.healthy,
      global: LinkHealth.unreachable,
      domesticSamples: 5,
      globalSamples: 5,
      domesticSuccesses: 4,
      endpointSamples: List<PilotRouteEndpointSample>.unmodifiable(endpoints),
    );
    final fused = KingUniversalEngine.ingestPilotNetworkEvidence(evidence, now: now);
    expect(KingUniversalEngine.capabilityIds, contains('pilot_endpoint_evidence_bridge'));
    expect(fused.domestic.state, KingEvidenceState.reachable);
    expect(fused.global.state, KingEvidenceState.unavailable);
    expect(fused.preferredRoute, KingEvidenceRoute.domestic);
    expect(fused.canClaimTunnelHealth, isFalse);
    expect(fused.domestic.freshSamples, 5);
    expect(fused.global.freshSamples, 5);
    expect(KingUniversalEngine.latestPilotRouteEvidence, same(fused));
    final plan = KingUniversalEngine.latestPilotRoutePlan!;
    expect(plan.route, KingEvidenceRoute.domestic);
    expect(plan.canRunDiscovery, isTrue);
    expect(plan.canAttemptConnection, isFalse);
    expect(plan.canClaimTunnelHealth, isFalse);
    expect(plan.blockReasons, contains('zero_leak_policy_not_ready'));
  });

  test('cached route decisions expire after the evidence freshness window', () {
    final old = DateTime.now().subtract(
      KingEvidenceFusionEngine.maxEvidenceAge + const Duration(seconds: 1),
    );
    final evidence = NetworkEvidence(
      domestic: LinkHealth.healthy,
      global: LinkHealth.unreachable,
      domesticSamples: 5,
      globalSamples: 5,
      domesticSuccesses: 5,
      endpointSamples: <PilotRouteEndpointSample>[
        for (var i = 0; i < 2; i++)
          PilotRouteEndpointSample(
            route: 'domestic',
            sourceId: 'old-domestic-$i',
            sampledAt: old,
            attempted: true,
            tlsSucceeded: true,
          ),
      ],
    );
    KingUniversalEngine.ingestPilotNetworkEvidence(evidence, now: old);
    expect(KingUniversalEngine.latestPilotRouteEvidence, isNull);
    expect(KingUniversalEngine.latestPilotRoutePlan, isNull);
  });
  test('aggregate counts without endpoint identities cannot satisfy KEF quorum', () {
    final now = DateTime.utc(2026, 11, 29, 9);
    final evidence = NetworkEvidence(
      domestic: LinkHealth.healthy,
      global: LinkHealth.unreachable,
      domesticSamples: 5,
      globalSamples: 5,
      domesticSuccesses: 5,
    );
    final fused = KingUniversalEngine.ingestPilotNetworkEvidence(evidence, now: now);
    expect(fused.domestic.state, KingEvidenceState.unknown);
    expect(fused.global.state, KingEvidenceState.unknown);
    expect(fused.preferredRoute, isNull);
    expect(fused.canClaimTunnelHealth, isFalse);
  });
}