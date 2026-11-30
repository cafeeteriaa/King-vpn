import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  test('universal engine has one lifecycle and a broad unique capability surface', () {
    expect(KingUniversalEngine.engineCount, 1);
    expect(KingUniversalEngine.engineIds, ['king_universal']);
    expect(KingCapabilityRegistry.specs.length, greaterThanOrEqualTo(80));
    expect(KingCapabilityRegistry.ids.toSet().length, KingCapabilityRegistry.ids.length);
    expect(KingCapabilityRegistry.validate(), isEmpty);
    expect(KingCapabilityRegistry.snapshot()['independentEngineCount'], 0);
    expect(KingCapabilityRegistry.snapshot()['lifecycleOwner'], 'king_universal');
  });

  test('core feature families are reserved inside the universal engine', () {
    expect(KingCapabilityRegistry.ids, containsAll([
      'runtime_capability_negotiation', 'xray_core_adapter', 'sing_box_core_adapter', 'wireguard_core_adapter',
      'amneziawg_adapter', 'shadowsocks_adapter', 'hysteria2_adapter',
      'openconnect_adapter', 'dns_over_https', 'dns_over_tls', 'dns_over_quic',
      'ipv6_path_selection', 'dual_stack_route_policy', 'nat_traversal',
      'domestic_route_classifier', 'global_route_classifier', 'safe_handover',
      'rollback_controller', 'durable_scan_journal', 'ech_capability',
      'masque_transport', 'app_split_tunneling', 'lan_proxy_sharing',
      'thermal_aware_scheduler', 'battery_aware_scheduler', 'crash_watchdog',
      'self_healing', 'offline_resource_store', 'ai_assisted_repair',
      'mode_profiles', 'quality_of_service',
    ]));
  });

  test('research and adapter-only features are never advertised as verified', () {
    expect(KingCapabilityRegistry.find('traffic_fragmentation_adapter')?.readiness,
        'research_only');
    expect(KingCapabilityRegistry.find('sing_box_core_adapter')?.readiness,
        'adapter_required');
    expect(KingCapabilityRegistry.find('xray_core_adapter')?.readiness,
        'foundation');
  });
}
