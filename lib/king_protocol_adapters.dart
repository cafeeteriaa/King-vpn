import 'king_six_protocol_scaffold.dart';
import 'king_traffic_transformation_engine.dart';

/// Protocol cores and local transports are adapters owned by KingUniversalEngine.
/// This registry intentionally contains no independent VPN-engine lifecycle.
class KingProtocolAdapterId {
  static const xray = 'xray';
  static const hysteria2 = 'hysteria2';
  static const singBox = 'singbox';
  static const nthLink = 'nthlink';
  static const shroudly = 'shroudly';
  static const byeDpi = 'byedpi';
  static const powerTunnel = 'powertunnel';
  static const amneziaWg = 'amneziawg';
  static const shadowsocks = 'shadowsocks';
  static const openConnect = 'openconnect';
  static const wireGuard = 'wireguard';

  static const localTransportIds = <String>{
    shroudly,
    byeDpi,
    powerTunnel,
  };

  /// Canonical adapter identity set used to detect catalog drift.
  static const all = <String>{
    xray,
    hysteria2,
    singBox,
    nthLink,
    shroudly,
    byeDpi,
    powerTunnel,
    amneziaWg,
    shadowsocks,
    openConnect,
    wireGuard,
  };
}

enum KingProtocolAdapterKind {
  fullTunnelCore,
  localProxyTransport,
  providerManaged,
}

enum KingAdapterReadiness {
  integrated,
  integrationPathVerified,
  adapterRequired,
}

class KingProtocolAdapterDescriptor {
  const KingProtocolAdapterDescriptor({
    required this.id,
    required this.name,
    required this.kind,
    required this.readiness,
    required this.priority,
    required this.runtimeFamily,
    required this.summary,
    this.selectable = false,
  });

  final String id;
  final String name;
  final String summary;
  final String runtimeFamily;
  final KingProtocolAdapterKind kind;
  final KingAdapterReadiness readiness;
  final int priority;
  final bool selectable;
}

/// Describes adapter readiness only. The universal engine owns all lifecycle/TUN state.
class KingProtocolAdapterCatalog {
  KingProtocolAdapterCatalog._();

  static const List<KingProtocolAdapterDescriptor> all =
      <KingProtocolAdapterDescriptor>[
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.xray,
      name: 'Xray',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.integrated,
      priority: 0,
      runtimeFamily: 'xray',
      summary: 'Current primary Android VPN core.',
      selectable: true,
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.amneziaWg,
      name: 'AmneziaWG',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 10,
      runtimeFamily: 'amneziaWgGo',
      summary:
          'Runs on the shared AmneziaWG Go userspace runtime; no separate tunnel owner.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.wireGuard,
      name: 'WireGuard',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 20,
      runtimeFamily: 'amneziaWgGo',
      summary:
          'WireGuard-compatible mode of the shared AmneziaWG Go userspace runtime; not yet selectable.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.singBox,
      name: 'sing-box',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 30,
      runtimeFamily: 'singBoxLibbox',
      summary:
          'Uses the shared sing-box/libbox Android runtime; not yet selectable.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.hysteria2,
      name: 'Hysteria 2',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 40,
      runtimeFamily: 'singBoxLibbox',
      summary:
          'Hysteria 2 outbound on the shared sing-box/libbox Android runtime; not yet selectable.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.shadowsocks,
      name: 'Shadowsocks',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 50,
      runtimeFamily: 'singBoxLibbox',
      summary:
          'Uses the shared sing-box/libbox Android runtime; not yet selectable.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.openConnect,
      name: 'OpenConnect',
      kind: KingProtocolAdapterKind.fullTunnelCore,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 60,
      runtimeFamily: 'openconnectNative',
      summary: 'Requires a maintained Android VPN adapter.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.nthLink,
      name: 'nthLink',
      kind: KingProtocolAdapterKind.providerManaged,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 80,
      runtimeFamily: 'providerManaged',
      summary: 'Provider-managed service; requires external service infrastructure.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.shroudly,
      name: 'Shroudly',
      kind: KingProtocolAdapterKind.localProxyTransport,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 90,
      runtimeFamily: 'shroudlyLocal',
      summary: 'Local transport helper; never owns the device VPN.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.byeDpi,
      name: 'ByeDPI',
      kind: KingProtocolAdapterKind.localProxyTransport,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 91,
      runtimeFamily: 'byeDpiLocal',
      summary: 'Local DPI transport helper.',
    ),
    KingProtocolAdapterDescriptor(
      id: KingProtocolAdapterId.powerTunnel,
      name: 'PowerTunnel',
      kind: KingProtocolAdapterKind.localProxyTransport,
      readiness: KingAdapterReadiness.adapterRequired,
      priority: 92,
      runtimeFamily: 'powerTunnelLocal',
      summary: 'Local proxy/transport helper.',
    ),
  ];

  static KingProtocolAdapterDescriptor? find(String id) {
    for (final item in all) {
      if (item.id == id) return item;
    }
    return null;
  }

  static List<KingProtocolAdapterDescriptor> get selectable =>
      List<KingProtocolAdapterDescriptor>.unmodifiable(
        all.where((entry) => entry.selectable),
      );

  static bool isLocalOnly(String id) =>
      KingProtocolAdapterId.localTransportIds.contains(id);

  /// Returns every structural inconsistency that could make UI selection,
  /// diagnostics, or native runtime routing disagree.
  static List<String> validate() {
    final ids = <String>{};
    final errors = <String>[];

    for (final entry in all) {
      if (!ids.add(entry.id)) {
        errors.add('duplicate_adapter:${entry.id}');
      }
      if (!KingProtocolAdapterId.all.contains(entry.id)) {
        errors.add('unknown_adapter_id:${entry.id}');
      }
      if (entry.id.trim().isEmpty ||
          entry.id != entry.id.trim() ||
          entry.name.trim().isEmpty ||
          entry.runtimeFamily.trim().isEmpty ||
          entry.summary.trim().isEmpty ||
          entry.priority < 0) {
        errors.add('invalid_adapter_descriptor:${entry.id}');
      }

      final declaredLocal =
          KingProtocolAdapterId.localTransportIds.contains(entry.id);
      final isLocalTransport =
          entry.kind == KingProtocolAdapterKind.localProxyTransport;
      if (declaredLocal != isLocalTransport) {
        errors.add('local_transport_classification_mismatch:${entry.id}');
      }
      final providerManaged = entry.id == KingProtocolAdapterId.nthLink;
      if ((entry.kind == KingProtocolAdapterKind.providerManaged) != providerManaged) {
        errors.add('provider_classification_mismatch:${entry.id}');
      }
      if (entry.kind == KingProtocolAdapterKind.fullTunnelCore &&
          (declaredLocal || providerManaged)) {
        errors.add('invalid_full_tunnel_classification:${entry.id}');
      }

      if (entry.selectable &&
          entry.readiness != KingAdapterReadiness.integrated) {
        errors.add('selectable_adapter_not_integrated:${entry.id}');
      }
      if (!entry.selectable &&
          entry.readiness == KingAdapterReadiness.integrated) {
        errors.add('integrated_adapter_not_selectable:${entry.id}');
      }
      if (entry.kind != KingProtocolAdapterKind.fullTunnelCore &&
          entry.selectable) {
        errors.add('non_core_adapter_selectable:${entry.id}');
      }
    }

    if (ids.length != KingProtocolAdapterId.all.length ||
        !ids.containsAll(KingProtocolAdapterId.all)) {
      errors.add('adapter_id_catalog_drift');
    }

    // The six-protocol scaffold and the wider adapter catalog describe the same
    // six core IDs. Reject drift instead of letting readiness/runtime family
    // silently diverge between UI selection, diagnostics and the native bridge.
    for (final spec in KingSixProtocolCatalog.all) {
      final adapter = find(spec.id);
      if (adapter == null) {
        errors.add('missing_six_protocol_adapter:${spec.id}');
        continue;
      }
      if (adapter.runtimeFamily != spec.runtimeFamily.name) {
        errors.add('runtime_family_mismatch:${spec.id}');
      }
      final integrated =
          spec.readiness == KingSixProtocolReadiness.integrated;
      if (integrated !=
              (adapter.readiness == KingAdapterReadiness.integrated) ||
          integrated != adapter.selectable) {
        errors.add('readiness_mismatch:${spec.id}');
      }
    }

    errors.addAll(KingTrafficTransformCatalog.validate());
    return List<String>.unmodifiable(errors);
  }

  static Map<String, Object?> snapshot() => <String, Object?>{
        'lifecycleOwner': 'king_universal',
        'independentEngineCount': 0,
        'adapterCount': all.length,
        'selectableAdapterIds':
            selectable.map((entry) => entry.id).toList(growable: false),
        'catalogValid': validate().isEmpty,
        'trafficTransformationCount': KingTrafficTransformCatalog.all.length,
        'trafficTransformations': KingTrafficTransformCatalog.all
            .map((item) => <String, Object?>{
                  'id': item.id,
                  'kind': item.kind.name,
                  'transports': item.transports.map((value) => value.name).toList(growable: false),
                  'requiredNativeCapabilities': item.requiredNativeCapabilities.toList()..sort(),
                  'risk': item.risk.name,
                  'requiresExplicitEndpointSupport': item.requiresExplicitEndpointSupport,
                })
            .toList(growable: false),
        'adapters': all
            .map((entry) => <String, Object?>{
                  'id': entry.id,
                  'name': entry.name,
                  'kind': entry.kind.name,
                  'readiness': entry.readiness.name,
                  'priority': entry.priority,
                  'runtimeFamily': entry.runtimeFamily,
                  'selectable': entry.selectable,
                })
            .toList(growable: false),
      };
}
