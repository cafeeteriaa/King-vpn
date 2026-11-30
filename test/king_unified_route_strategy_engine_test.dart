import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  final now = DateTime.utc(2026, 11, 29, 8);
  List<KingRouteEvidenceSample> evidence({
    bool global = true,
    bool domestic = true,
    bool tunnel = false,
  }) {
    final samples = <KingRouteEvidenceSample>[];
    for (var i = 0; i < 2; i++) {
      if (global) {
        samples.add(KingRouteEvidenceSample(
          route: KingEvidenceRoute.global,
          sourceId: 'global-$i',
          sampledAt: now,
          dnsSuccesses: 1, dnsAttempts: 1,
          transportSuccesses: 1, transportAttempts: 1,
          tlsSuccesses: 1, tlsAttempts: 1,
          tunnelTrafficVerified: tunnel,
          latencyMs: 25 + i.toDouble(),
          throughputMbps: tunnel ? 80 + i.toDouble() : null,
        ));
      }
      if (domestic) {
        samples.add(KingRouteEvidenceSample(
          route: KingEvidenceRoute.domestic,
          sourceId: 'domestic-$i',
          sampledAt: now,
          dnsSuccesses: 1, dnsAttempts: 1,
          transportSuccesses: 1, transportAttempts: 1,
          tlsSuccesses: 1, tlsAttempts: 1,
          latencyMs: 12 + i.toDouble(),
          tunnelTrafficVerified: tunnel,
          throughputMbps: tunnel ? 20 + i.toDouble() : null,
        ));
      }
    }
    return samples;
  }

  test('15 historical engines are retained as capability bundles under one owner', () {
    expect(KingUniversalEngine.engineCount, 1);
    expect(KingLegacyEngineCapabilityMap.all, hasLength(15));
    expect(KingLegacyEngineCapabilityMap.validate(), isEmpty);
    expect(KingLegacyEngineCapabilityMap.all.map((e) => e.capabilityId).toSet(),
        hasLength(15));
    expect(
      KingLegacyEngineCapabilityMap.all.every(
        (entry) => entry.id == entry.capabilityId &&
            entry.responsibility.trim().isNotEmpty,
      ),
      isTrue,
    );
    expect(KingCapabilityRegistry.find('unified_route_strategy_engine'),
        isNotNull);
    expect(KingCapabilityRegistry.find('congestion_control')?.readiness,
        'adapter_required');
    expect(KingCapabilityRegistry.find('tunnel_route_enforcement')?.readiness,
        'adapter_required');
  });

  test('every strategy requirement resolves through the canonical capability registry', () {
    final fused = KingUniversalEngine.fuseRouteEvidence(evidence(), now: now);
    for (final mode in [KingRouteStrategyMode.globalSpeed, KingRouteStrategyMode.netMelli]) {
      final plan = KingUniversalEngine.planRouteStrategy(
        evidence: fused,
        requestedMode: mode,
        workerBudget: 2,
        generationCurrent: true,
        zeroLeakPolicyReady: true,
      );
      expect(plan.requiredCapabilities, isNotEmpty);
      expect(plan.requiredCapabilities.every(
        (id) => KingCapabilityRegistry.find(id) != null), isTrue);
    }
  });

  test('automatic strategy selects global speed without blending domestic score', () {
    final fused = KingUniversalEngine.fuseRouteEvidence(evidence(tunnel: true), now: now);
    final plan = KingUniversalEngine.planRouteStrategy(
      evidence: fused,
      workerBudget: 3,
      generationCurrent: true,
      zeroLeakPolicyReady: true,
    );
    expect(plan.route, KingEvidenceRoute.global);
    expect(plan.mode, KingRouteStrategyMode.globalSpeed);
    expect(plan.policy, 'global_speed_ping_throughput_loss_jitter');
    expect(plan.canRunDiscovery, isTrue);
    expect(plan.canAttemptConnection, isTrue);
    expect(plan.canClaimTunnelHealth, isTrue);
    expect(plan.scoreMixing, isFalse);
  });

  test('domestic-only evidence selects reliability-first Net Melli', () {
    final samples = <KingRouteEvidenceSample>[
      ...evidence(global: false),
      for (var i = 0; i < 2; i++)
        KingRouteEvidenceSample(
          route: KingEvidenceRoute.global,
          sourceId: 'failed-global-$i',
          sampledAt: now,
          dnsSuccesses: 0, dnsAttempts: 1,
          transportSuccesses: 0, transportAttempts: 1,
          tlsSuccesses: 0, tlsAttempts: 1,
        ),
    ];
    final fused = KingUniversalEngine.fuseRouteEvidence(samples, now: now);
    final plan = KingUniversalEngine.planRouteStrategy(
      evidence: fused,
      workerBudget: 2,
      generationCurrent: true,
      zeroLeakPolicyReady: true,
    );
    expect(plan.route, KingEvidenceRoute.domestic);
    expect(plan.mode, KingRouteStrategyMode.netMelli);
    expect(plan.policy, 'net_melli_reliability_first');
    expect(plan.canAttemptConnection, isTrue);
    expect(plan.canClaimTunnelHealth, isFalse);
    expect(
      plan.requiredCapabilities,
      containsAll([
        'tunnel_route_enforcement',
        'dns_leak_guard',
        'ipv6_leak_guard',
        'network_change_leak_guard',
        'secure_dns_control',
        'privacy_dns_policy',
        'kill_switch_policy',
        'zero_leak_security',
      ]),
    );
  });

  test('manual Net Melli selection uses domestic tunnel proof even when global is preferred', () {
    final fused = KingUniversalEngine.fuseRouteEvidence(
      evidence(global: true, domestic: true, tunnel: true), now: now);
    expect(fused.preferredRoute, KingEvidenceRoute.global);
    final plan = KingUniversalEngine.planRouteStrategy(
      evidence: fused,
      requestedMode: KingRouteStrategyMode.netMelli,
      workerBudget: 2,
      generationCurrent: true,
      zeroLeakPolicyReady: true,
    );
    expect(plan.route, KingEvidenceRoute.domestic);
    expect(plan.canAttemptConnection, isTrue);
    expect(plan.canClaimTunnelHealth, isTrue);
  });

  test('manual route selection never bypasses route reachability evidence', () {
    final fused = KingUniversalEngine.fuseRouteEvidence(
      evidence(global: false, domestic: true), now: now);
    final plan = KingUniversalEngine.planRouteStrategy(
      evidence: fused,
      requestedMode: KingRouteStrategyMode.globalSpeed,
      workerBudget: 2,
      generationCurrent: true,
      zeroLeakPolicyReady: true,
    );
    expect(plan.route, KingEvidenceRoute.global);
    expect(plan.canRunDiscovery, isTrue);
    expect(plan.canAttemptConnection, isFalse);
    expect(plan.canClaimTunnelHealth, isFalse);
    expect(plan.blockReasons, contains('route_not_proven_reachable'));
  });

  test('zero leak, generation and resource gates fail closed', () {
    final fused = KingUniversalEngine.fuseRouteEvidence(evidence(), now: now);
    final blocked = KingUniversalEngine.planRouteStrategy(
      evidence: fused,
      workerBudget: 0,
      generationCurrent: false,
      zeroLeakPolicyReady: false,
    );
    expect(blocked.canRunDiscovery, isFalse);
    expect(blocked.canAttemptConnection, isFalse);
    expect(blocked.canClaimTunnelHealth, isFalse);
    expect(blocked.blockReasons, containsAll([
      'shared_resource_budget_exhausted',
      'stale_network_or_scan_generation',
      'zero_leak_policy_not_ready',
    ]));
  });

  test('no route quorum yields diagnostic-only plan', () {
    final fused = KingUniversalEngine.fuseRouteEvidence(const [], now: now);
    final plan = KingUniversalEngine.planRouteStrategy(
      evidence: fused,
      workerBudget: 2,
      generationCurrent: true,
      zeroLeakPolicyReady: true,
    );
    expect(plan.route, isNull);
    expect(plan.canRunDiscovery, isTrue);
    expect(plan.canAttemptConnection, isFalse);
    expect(plan.blockReasons, contains('no_route_quorum_select_diagnostic_scan'));
  });
}
