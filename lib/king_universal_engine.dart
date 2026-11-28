part of 'main.dart';

/// The single lifecycle authority for every KING VPN connection path.
///
/// Protocol cores and feature capabilities remain adapters behind this facade; they do
/// not own independent connection lifecycles or launch competing schedulers.
class KingUniversalEngine {
  KingUniversalEngine._();

  /// KING VPN exposes one top-level engine. Former numbered engines are
  /// capabilities scheduled and governed by this single lifecycle.
  static const String id = 'king_universal';
  static const int engineCount = 1;
  static const List<String> engineIds = <String>[id];
  static const List<String> capabilityIds = <String>[
    'connection_orchestrator', 'network_intelligence', 'discovery', 'scanner',
    'compatibility', 'real_traffic_validator', 'config_intelligence',
    'network_identity', 'dpi_traffic_transformation', 'capability_orchestrator',
    'multi_engine_connector', 'ai_repair_optimization', 'resource_health_manager',
    'adaptive_performance', 'zero_leak_security',
  ];
  static const String hyperConnectKind = 'shared_capability';

  static Map<String, Object?> snapshot() => <String, Object?>{
        'engineCount': engineCount,
        'engineIds': engineIds,
        'capabilities': capabilityIds,
        'hyperConnect': <String, Object?>{
          'kind': hyperConnectKind,
          'standbyTarget': KingHyperConnect.standbyTarget,
          'handoverMode': 'single_core_restart_fallback',
        },
      };

  static int _generation = 0;
  static int? _activeGeneration;

  /// Starts a new user-requested connection generation and invalidates stale work.
  static int beginRun() {
    _generation++;
    _activeGeneration = _generation;
    return _generation;
  }

  /// Legacy/automatic paths may enter the same lifecycle without a UI tap.
  static int ensureRun() => _activeGeneration ?? beginRun();

  static bool isCurrent(int generation) =>
      generation == _generation && generation == _activeGeneration;

  /// Invalidates all outstanding async continuations without touching the core.
  /// The caller remains responsible for stopping the native tunnel.
  static void cancelRun() {
    _generation++;
    _activeGeneration = null;
  }

  static void completeRun(int generation) {
    if (isCurrent(generation)) _activeGeneration = null;
  }

  /// A conservative shared worker budget; callers may lower it under memory
  /// pressure, but no feature is allowed to create its own unbounded pool.
  static int workerBudget({int processors = 2, int memoryClassMb = 192}) {
    final cpuBudget = processors.clamp(1, 4).toInt();
    final memoryBudget = memoryClassMb < 128 ? 1 : (memoryClassMb < 256 ? 2 : 3);
    return cpuBudget < memoryBudget ? cpuBudget : memoryBudget;
  }

  /// One policy entry point for ranking and standby selection.
  static List<Server> rankServers(
    Iterable<Server> servers, {
    Server? active,
    DateTime? now,
  }) {
    String identity(Server server) =>
        server.link.trim().isNotEmpty ? server.link.trim() : server.key;
    final unique = <String, Server>{};
    for (final server in servers) {
      final configIdentity = identity(server);
      if (configIdentity.isNotEmpty) {
        unique.putIfAbsent(configIdentity, () => server);
      }
    }
    final result = unique.values.toList(growable: true);
    result.sort((a, b) =>
        KingAdaptivePerformanceCapability.compare(a, b, now: now));
    if (active != null) {
      result.removeWhere((server) => identity(server) == identity(active));
      result.insert(0, active);
    }
    return result;
  }

  static List<Server> standbyServers(
    Iterable<Server> servers,
    Server? active, {
    DateTime? now,
  }) =>
      KingHyperConnect.standbyPool(servers, active, now: now);

  static bool zeroLeakRoutesReady({
    required bool ipv4DefaultRouteInstalled,
    required bool ipv6DefaultRouteInstalled,
  }) =>
      KingZeroLeakSecurityCapability.routePolicySatisfied(
        ipv4DefaultRouteInstalled: ipv4DefaultRouteInstalled,
        ipv6DefaultRouteInstalled: ipv6DefaultRouteInstalled,
      );
}
