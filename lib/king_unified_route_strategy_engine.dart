part of 'main.dart';

enum KingRouteStrategyMode { automatic, globalSpeed, netMelli }

/// Historical engines are preserved as named capability bundles, not as
/// competing schedulers, VPN services or TUN owners.
class KingLegacyEngineCapability {
  const KingLegacyEngineCapability({
    required this.id,
    required this.capabilityId,
    required this.responsibility,
  });
  final String id;
  final String capabilityId;
  final String responsibility;
}

class KingLegacyEngineCapabilityMap {
  KingLegacyEngineCapabilityMap._();

  static const List<KingLegacyEngineCapability> all =
      <KingLegacyEngineCapability>[
    KingLegacyEngineCapability(id: 'connection_orchestrator',
      capabilityId: 'connection_orchestrator',
      responsibility: 'Connection lifecycle and ordered failover.'),
    KingLegacyEngineCapability(id: 'network_intelligence',
      capabilityId: 'network_intelligence',
      responsibility: 'Independent domestic/global network diagnosis.'),
    KingLegacyEngineCapability(id: 'discovery',
      capabilityId: 'discovery',
      responsibility: 'Source-attributed endpoint and resource discovery.'),
    KingLegacyEngineCapability(id: 'scanner',
      capabilityId: 'scanner',
      responsibility: 'Serial cancellable scan phases and durable cursors.'),
    KingLegacyEngineCapability(id: 'compatibility',
      capabilityId: 'compatibility',
      responsibility: 'Network, operator, device and protocol compatibility.'),
    KingLegacyEngineCapability(id: 'real_traffic_validator',
      capabilityId: 'real_traffic_validator',
      responsibility: 'Actual requests through the active core and TUN.'),
    KingLegacyEngineCapability(id: 'config_intelligence',
      capabilityId: 'config_intelligence',
      responsibility: 'Safe configuration compilation and variant planning.'),
    KingLegacyEngineCapability(id: 'network_identity',
      capabilityId: 'network_identity',
      responsibility: 'Physical network and operator identity.'),
    KingLegacyEngineCapability(id: 'dpi_traffic_transformation',
      capabilityId: 'dpi_traffic_transformation',
      responsibility: 'Runtime-supported DPI and traffic transformations only.'),
    KingLegacyEngineCapability(id: 'capability_orchestrator',
      capabilityId: 'capability_orchestrator',
      responsibility: 'Capability dependencies, availability and fallback.'),
    KingLegacyEngineCapability(id: 'multi_capability_connector',
      capabilityId: 'multi_capability_connector',
      responsibility: 'Connect scanner, protocol and evidence adapters.'),
    KingLegacyEngineCapability(id: 'ai_repair_optimization',
      capabilityId: 'ai_repair_optimization',
      responsibility: 'Evidence-gated repair proposals and optimization.'),
    KingLegacyEngineCapability(id: 'resource_health_manager',
      capabilityId: 'resource_health_manager',
      responsibility: 'Shared memory, worker, battery and thermal budgets.'),
    KingLegacyEngineCapability(id: 'adaptive_performance',
      capabilityId: 'adaptive_performance',
      responsibility: 'QoE, RTT, throughput, loss, jitter and path quality.'),
    KingLegacyEngineCapability(id: 'zero_leak_security',
      capabilityId: 'zero_leak_security',
      responsibility: 'Fail-closed DNS, IPv4/IPv6 and tunnel route enforcement.'),
  ];

  static List<String> validate() {
    final errors = <String>[];
    final ids = <String>{};
    final capabilityIds = <String>{};
    final idPattern = RegExp(r'^[a-z][a-z0-9_]*$');
    for (final item in all) {
      if (!ids.add(item.id)) {
        errors.add('duplicate_legacy_engine:' + item.id);
      }
      if (!capabilityIds.add(item.capabilityId)) {
        errors.add('duplicate_capability_mapping:' + item.capabilityId);
      }
      if (!idPattern.hasMatch(item.id) ||
          !idPattern.hasMatch(item.capabilityId)) {
        errors.add('invalid_legacy_engine_identity:' + item.id);
      }
      if (item.id != item.capabilityId) {
        errors.add('legacy_engine_identity_mismatch:' + item.id);
      }
      if (item.responsibility.trim().isEmpty) {
        errors.add('missing_legacy_engine_responsibility:' + item.id);
      }
      if (KingCapabilityRegistry.find(item.capabilityId) == null) {
        errors.add('missing_capability:' + item.capabilityId);
      }
    }
    return List<String>.unmodifiable(errors);
  }
}

class KingRouteStrategyPlan {
  const KingRouteStrategyPlan({
    required this.mode,
    required this.route,
    required this.policy,
    required this.canRunDiscovery,
    required this.canAttemptConnection,
    required this.canClaimTunnelHealth,
    required this.scoreMixing,
    required this.requiredCapabilities,
    required this.blockReasons,
  });

  final KingRouteStrategyMode mode;
  final KingEvidenceRoute? route;
  final String policy;
  final bool canRunDiscovery;
  final bool canAttemptConnection;
  final bool canClaimTunnelHealth;
  final bool scoreMixing;
  final List<String> requiredCapabilities;
  final List<String> blockReasons;

  Map<String, Object?> toMap() => <String, Object?>{
    'mode': mode.name,
    'route': route?.name,
    'policy': policy,
    'canRunDiscovery': canRunDiscovery,
    'canAttemptConnection': canAttemptConnection,
    'canClaimTunnelHealth': canClaimTunnelHealth,
    'scoreMixing': scoreMixing,
    'requiredCapabilities': requiredCapabilities,
    'blockReasons': blockReasons,
    'lifecycleOwner': KingUniversalEngine.id,
  };
}

/// KING Unified Route Strategy Engine (KURSE).
///
/// This is the single policy bridge between KEF, the independent global and
/// Net Melli scanners, resource limits and the zero-leak gate. It chooses a
/// route policy; it never blends global speed scores with domestic reliability.
class KingUnifiedRouteStrategyEngine {
  KingUnifiedRouteStrategyEngine._();

  static const List<String> _globalRequirements = <String>[
    'global_route_classifier',
    'global_speed_scanner',
    'adaptive_performance',
    'bandwidth_estimator',
    'packet_loss_jitter_monitor',
    'congestion_control',
    'packet_pacing',
    'bufferbloat_detection',
    'operator_performance_learning',
    'ipv4_ipv6_path_optimizer',
    'mtu_path_discovery',
    'real_traffic_validator',
    'dual_stack_route_policy',
    'tunnel_route_enforcement',
    'dns_leak_guard',
    'ipv6_leak_guard',
    'network_change_leak_guard',
    'secure_dns_control',
    'kill_switch_policy',
    'leak_guard',
  ];

  static const List<String> _domesticRequirements = <String>[
    'domestic_route_classifier',
    'operator_network_profile',
    'discovery',
    'scanner',
    'durable_scan_journal',
    'real_traffic_validator',
    'dual_stack_route_policy',
    'tunnel_route_enforcement',
    'dns_leak_guard',
    'ipv6_leak_guard',
    'network_change_leak_guard',
    'secure_dns_control',
    'privacy_dns_policy',
    'kill_switch_policy',
    'zero_leak_security',
    'leak_guard',
  ];

  static KingRouteStrategyPlan evaluate({
    required KingEvidenceFusionDecision evidence,
    KingRouteStrategyMode requestedMode = KingRouteStrategyMode.automatic,
    required int workerBudget,
    required bool generationCurrent,
    required bool zeroLeakPolicyReady,
  }) {
    final route = switch (requestedMode) {
      KingRouteStrategyMode.globalSpeed => KingEvidenceRoute.global,
      KingRouteStrategyMode.netMelli => KingEvidenceRoute.domestic,
      KingRouteStrategyMode.automatic => evidence.preferredRoute,
    };
    final mode = route == null
        ? KingRouteStrategyMode.automatic
        : route == KingEvidenceRoute.global
            ? KingRouteStrategyMode.globalSpeed
            : KingRouteStrategyMode.netMelli;
    final state = route == KingEvidenceRoute.global
        ? evidence.global.state
        : route == KingEvidenceRoute.domestic
            ? evidence.domestic.state
            : KingEvidenceState.unknown;
    final reachable = state == KingEvidenceState.reachable;
    final resourcesReady = workerBudget > 0;
    // Discovery is also the recovery path for an unavailable route and the
    // diagnostic path when route quorum is not yet established.
    final canDiscover = resourcesReady && generationCurrent;
    final canConnect = route != null &&
        reachable &&
        generationCurrent &&
        zeroLeakPolicyReady;
    final selectedRouteSummary = route == KingEvidenceRoute.global
        ? evidence.global
        : route == KingEvidenceRoute.domestic
            ? evidence.domestic
            : null;
    final sameRouteTunnelProof = selectedRouteSummary != null &&
        selectedRouteSummary.tunnelVerifiedSamples >=
            KingEvidenceFusionEngine.minimumIndependentSamples;
    final reasons = <String>[];
    if (route == null) reasons.add('no_route_quorum_select_diagnostic_scan');
    if (!resourcesReady) reasons.add('shared_resource_budget_exhausted');
    if (!generationCurrent) reasons.add('stale_network_or_scan_generation');
    if (route != null && !reachable) reasons.add('route_not_proven_reachable');
    if (!zeroLeakPolicyReady) reasons.add('zero_leak_policy_not_ready');
    final requirements = route == KingEvidenceRoute.global
        ? _globalRequirements
        : route == KingEvidenceRoute.domestic
            ? _domesticRequirements
            : const <String>[];
    return KingRouteStrategyPlan(
      mode: mode,
      route: route,
      policy: route == KingEvidenceRoute.global
          ? 'global_speed_ping_throughput_loss_jitter'
          : route == KingEvidenceRoute.domestic
              ? 'net_melli_reliability_first'
              : 'diagnostic_only_no_route_selected',
      canRunDiscovery: canDiscover,
      canAttemptConnection: canConnect,
      canClaimTunnelHealth: canConnect && sameRouteTunnelProof,
      scoreMixing: false,
      requiredCapabilities: List<String>.unmodifiable(requirements),
      blockReasons: List<String>.unmodifiable(reasons),
    );
  }
}
