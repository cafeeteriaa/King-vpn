part of 'main.dart';

/// Validated Android resource telemetry consumed by the single engine scheduler.
/// Missing optional fields use conservative defaults; malformed heap limits are rejected.
class KingDeviceResourceSnapshot {
  const KingDeviceResourceSnapshot({
    required this.memoryClassMb,
    required this.availableMemoryMb,
    required this.heapHeadroomMb,
    required this.batteryPercent,
    required this.thermalRestricted,
    required this.metered,
  });

  final int memoryClassMb;
  final int availableMemoryMb;
  final int heapHeadroomMb;
  final int batteryPercent;
  final bool thermalRestricted;
  final bool metered;

  static KingDeviceResourceSnapshot? tryParse(Map<String, dynamic>? value) {
    if (value == null) return null;
    int? integerValue(String key) {
      final raw = value[key];
      if (raw is! num || !raw.isFinite ||
          raw < -0x7fffffffffffffff - 1 || raw > 0x7fffffffffffffff ||
          raw != raw.toInt()) return null;
      return raw.toInt();
    }
    final memoryClass = integerValue('memoryClassMb');
    if (memoryClass == null || memoryClass < 32 || memoryClass > 8192) {
      return null;
    }
    int nonNegative(String key) {
      final parsed = integerValue(key) ?? 0;
      return parsed < 0 ? 0 : parsed;
    }
    int safeHeapHeadroom() {
      final parsed = integerValue('heapHeadroomMb');
      return parsed == null || parsed <= 0 ? 1 : parsed;
    }
    // Missing or malformed safety signals must not silently authorize background work.
    final rawBattery = integerValue('batteryPercent') ?? 0;
    return KingDeviceResourceSnapshot(
      memoryClassMb: memoryClass,
      availableMemoryMb: nonNegative('availableMemoryMb'),
      heapHeadroomMb: safeHeapHeadroom(),
      batteryPercent: rawBattery.clamp(0, 100).toInt(),
      thermalRestricted: value['thermalRestricted'] != false,
      metered: value['metered'] != false,
    );
  }
}

/// Capability registration is not a claim that every adapter is operational.
class KingCapabilitySpec {
  const KingCapabilitySpec({required this.id, required this.family,
    required this.readiness, required this.description});
  final String id, family, readiness, description;
  Map<String,Object?> toMap()=> <String,Object?>{
    'id':id,'family':family,'readiness':readiness,
    'description':description,'lifecycleOwner':KingUniversalEngine.id,
  };
}

/// Canonical feature registry: one engine, no independent lifecycle owners.
class KingCapabilityRegistry {
  KingCapabilityRegistry._();
  static const List<KingCapabilitySpec> specs=<KingCapabilitySpec>[
    KingCapabilitySpec(id:'connection_orchestrator',family:'lifecycle',readiness:'foundation',description:'Single connection state machine.'),
    KingCapabilitySpec(id:'network_intelligence',family:'network',readiness:'foundation',description:'Independent route probes and confidence classification.'),
    KingCapabilitySpec(id:'discovery',family:'discovery',readiness:'foundation',description:'Source-attributed resumable discovery.'),
    KingCapabilitySpec(id:'scanner',family:'discovery',readiness:'foundation',description:'Serial cancellable scan phases and durable cursors.'),
    KingCapabilitySpec(id:'compatibility',family:'protocol',readiness:'foundation',description:'Core/device compatibility.'),
    KingCapabilitySpec(id:'real_traffic_validator',family:'evidence',readiness:'foundation',description:'Actual traffic proof through active core and TUN.'),
    KingCapabilitySpec(id:'config_intelligence',family:'protocol',readiness:'foundation',description:'Configuration planning and selection.'),
    KingCapabilitySpec(id:'network_identity',family:'network',readiness:'foundation',description:'Network identity and carrier-change invalidation.'),
    KingCapabilitySpec(id:'dpi_traffic_transformation',family:'transport',readiness:'adapter_required',description:'Only runtime-supported transformations.'),
    KingCapabilitySpec(id:'capability_orchestrator',family:'control',readiness:'foundation',description:'Dependency and fallback resolution.'),
    KingCapabilitySpec(id:'multi_capability_connector',family:'control',readiness:'foundation',description:'Connects internal capabilities under the universal lifecycle.'),
    KingCapabilitySpec(id:'ai_repair_optimization',family:'recovery',readiness:'adapter_required',description:'Evidence-driven repair with guarded execution.'),
    KingCapabilitySpec(id:'resource_health_manager',family:'resource',readiness:'foundation',description:'Shared worker and memory budgets.'),
    KingCapabilitySpec(id:'adaptive_performance',family:'performance',readiness:'foundation',description:'Throughput/latency/jitter/loss-aware ranking.'),
    KingCapabilitySpec(id:'global_speed_scanner',family:'global_speed',readiness:'foundation',description:'Global-mode ping-first and measured-throughput scanner ranking.'),
    KingCapabilitySpec(id:'evidence_fusion_engine',family:'evidence',readiness:'foundation',description:'Fuses independent domestic/global route evidence without mixing their scoring policies.'),
    KingCapabilitySpec(id:'pilot_endpoint_evidence_bridge',family:'evidence',readiness:'foundation',description:'Preserves per-target Smart Pilot TLS observations and forwards them to KEF.'),
    KingCapabilitySpec(id:'unified_route_strategy_engine',family:'routing',readiness:'foundation',description:'Selects the independent global-speed or Net Melli policy from fused route evidence.'),
    KingCapabilitySpec(id:'congestion_control',family:'performance',readiness:'adapter_required',description:'Congestion policy negotiated with the active transport core.'),
    KingCapabilitySpec(id:'packet_pacing',family:'performance',readiness:'adapter_required',description:'Pacing only when supported by the active core or socket adapter.'),
    KingCapabilitySpec(id:'bufferbloat_detection',family:'performance',readiness:'adapter_required',description:'Detects queueing delay separately from baseline RTT.'),
    KingCapabilitySpec(id:'operator_performance_learning',family:'performance',readiness:'foundation',description:'Partitions measured path quality by privacy-safe operator profile.'),
    KingCapabilitySpec(id:'ipv4_ipv6_path_optimizer',family:'network',readiness:'foundation',description:'Compares dual-stack path evidence without weakening leak policy.'),
    KingCapabilitySpec(id:'tunnel_route_enforcement',family:'security',readiness:'adapter_required',description:'Enforces traffic routing through the active VPN TUN.'),
    KingCapabilitySpec(id:'dns_leak_guard',family:'security',readiness:'foundation',description:'Verifies resolver routing against the selected tunnel policy.'),
    KingCapabilitySpec(id:'ipv6_leak_guard',family:'security',readiness:'foundation',description:'Verifies IPv6 containment or explicit safe disablement.'),
    KingCapabilitySpec(id:'network_change_leak_guard',family:'security',readiness:'adapter_required',description:'Rechecks route containment after physical network changes.'),
    KingCapabilitySpec(id:'secure_dns_control',family:'dns',readiness:'foundation',description:'Applies the selected resolver policy without silent public-DNS fallback.'),
    KingCapabilitySpec(id:'zero_leak_security',family:'security',readiness:'foundation',description:'Fail-closed dual-stack routing.'),
    KingCapabilitySpec(id:'network_transport_abstraction',family:'transport',readiness:'foundation',description:'Unified transport contract.'),
    KingCapabilitySpec(id:'protocol_adapter_registry',family:'protocol',readiness:'foundation',description:'Negotiated protocol-core adapters.'),
    KingCapabilitySpec(id:'xray_core_adapter',family:'protocol',readiness:'foundation',description:'Xray adapter under universal lifecycle.'),
    KingCapabilitySpec(id:'sing_box_core_adapter',family:'protocol',readiness:'adapter_required',description:'sing-box runtime adapter.'),
    KingCapabilitySpec(id:'wireguard_core_adapter',family:'protocol',readiness:'adapter_required',description:'WireGuard adapter under shared TUN.'),
    KingCapabilitySpec(id:'amneziawg_adapter',family:'protocol',readiness:'adapter_required',description:'AmneziaWG compatibility adapter.'),
    KingCapabilitySpec(id:'shadowsocks_adapter',family:'protocol',readiness:'adapter_required',description:'Shadowsocks transport adapter.'),
    KingCapabilitySpec(id:'hysteria2_adapter',family:'protocol',readiness:'adapter_required',description:'Hysteria 2 QUIC adapter.'),
    KingCapabilitySpec(id:'openconnect_adapter',family:'protocol',readiness:'adapter_required',description:'OpenConnect adapter subject to dependency review.'),
    KingCapabilitySpec(id:'tls_fingerprint_intelligence',family:'transport',readiness:'adapter_required',description:'Supported TLS fingerprint selection.'),
    KingCapabilitySpec(id:'ech_capability',family:'transport',readiness:'adapter_required',description:'Encrypted ClientHello negotiation.'),
    KingCapabilitySpec(id:'masque_transport',family:'transport',readiness:'adapter_required',description:'MASQUE transport.'),
    KingCapabilitySpec(id:'quic_transport',family:'transport',readiness:'adapter_required',description:'QUIC selection and fallback.'),
    KingCapabilitySpec(id:'udp_transport',family:'transport',readiness:'foundation',description:'UDP policy and fallback.'),
    KingCapabilitySpec(id:'tcp_tuning',family:'transport',readiness:'adapter_required',description:'TCP Fast Open and socket tuning.'),
    KingCapabilitySpec(id:'mtu_path_discovery',family:'network',readiness:'adapter_required',description:'Path MTU discovery.'),
    KingCapabilitySpec(id:'dns_over_https',family:'dns',readiness:'adapter_required',description:'DoH resolver adapter.'),
    KingCapabilitySpec(id:'dns_over_tls',family:'dns',readiness:'adapter_required',description:'DoT resolver adapter.'),
    KingCapabilitySpec(id:'dns_over_quic',family:'dns',readiness:'adapter_required',description:'DoQ resolver adapter.'),
    KingCapabilitySpec(id:'dns_failover',family:'dns',readiness:'foundation',description:'Resolver health and failover.'),
    KingCapabilitySpec(id:'ipv6_path_selection',family:'network',readiness:'foundation',description:'Independent IPv6 path selection.'),
    KingCapabilitySpec(id:'dual_stack_route_policy',family:'security',readiness:'foundation',description:'Atomic IPv4/IPv6 route requirements.'),
    KingCapabilitySpec(id:'nat_traversal',family:'network',readiness:'adapter_required',description:'NAT classification and supported traversal.'),
    KingCapabilitySpec(id:'network_change_recovery',family:'recovery',readiness:'foundation',description:'Generation-fenced network recovery.'),
    KingCapabilitySpec(id:'captive_portal_detection',family:'network',readiness:'adapter_required',description:'Portal detection separated from tunnel proof.'),
    KingCapabilitySpec(id:'carrier_aware_routing',family:'network',readiness:'foundation',description:'Carrier-aware routing policy.'),
    KingCapabilitySpec(id:'domestic_route_classifier',family:'net_melli',readiness:'foundation',description:'Domestic reachability quorum.'),
    KingCapabilitySpec(id:'global_route_classifier',family:'net_melli',readiness:'foundation',description:'Global reachability quorum.'),
    KingCapabilitySpec(id:'multi_target_health_probe',family:'evidence',readiness:'foundation',description:'Independent endpoint quorum.'),
    KingCapabilitySpec(id:'tunnel_traffic_accounting',family:'evidence',readiness:'adapter_required',description:'Trusted tunnel byte counters.'),
    KingCapabilitySpec(id:'packet_loss_jitter_monitor',family:'performance',readiness:'adapter_required',description:'Fresh rolling loss and jitter.'),
    KingCapabilitySpec(id:'latency_prediction',family:'performance',readiness:'adapter_required',description:'Trend estimate; never replaces measured evidence.'),
    KingCapabilitySpec(id:'bandwidth_estimator',family:'performance',readiness:'foundation',description:'Payload-aware throughput estimates.'),
    KingCapabilitySpec(id:'active_path_degradation',family:'performance',readiness:'foundation',description:'Sustained degradation and anti-flap.'),
    KingCapabilitySpec(id:'standby_pool',family:'continuity',readiness:'foundation',description:'Preflighted configs, not parallel tunnels.'),
    KingCapabilitySpec(id:'safe_handover',family:'continuity',readiness:'adapter_required',description:'Core-supported handover with restart fallback.'),
    KingCapabilitySpec(id:'rollback_controller',family:'continuity',readiness:'foundation',description:'Post-switch validation and rollback.'),
    KingCapabilitySpec(id:'session_continuity',family:'continuity',readiness:'adapter_required',description:'Session intent across core changes.'),
    KingCapabilitySpec(id:'scan_scheduler',family:'discovery',readiness:'foundation',description:'One serial scheduler and shared leases.'),
    KingCapabilitySpec(id:'durable_scan_journal',family:'discovery',readiness:'foundation',description:'Crash-safe checkpoints and cursor fencing.'),
    KingCapabilitySpec(id:'source_provenance',family:'discovery',readiness:'foundation',description:'Source, timestamp, confidence and deduplication.'),
    KingCapabilitySpec(id:'endpoint_discovery',family:'discovery',readiness:'foundation',description:'Resumable IP/domain/port discovery.'),
    KingCapabilitySpec(id:'config_parser_validator',family:'protocol',readiness:'foundation',description:'Strict config parsing, not tunnel proof.'),
    KingCapabilitySpec(id:'config_variant_compiler',family:'protocol',readiness:'foundation',description:'Compatible config variants.'),
    KingCapabilitySpec(id:'cdn_endpoint_intelligence',family:'transport',readiness:'adapter_required',description:'CDN endpoint evidence.'),
    KingCapabilitySpec(id:'sni_alpn_intelligence',family:'transport',readiness:'foundation',description:'SNI/ALPN handshake evidence.'),
    KingCapabilitySpec(id:'dpi_strategy_selector',family:'transport',readiness:'adapter_required',description:'Supported DPI strategies only.'),
    KingCapabilitySpec(id:'traffic_fragmentation_adapter',family:'transport',readiness:'research_only',description:'Reserved for safe OS/core support; no raw injection claim.'),
    KingCapabilitySpec(id:'privacy_dns_policy',family:'security',readiness:'foundation',description:'DNS leak prevention and resolver policy.'),
    KingCapabilitySpec(id:'leak_guard',family:'security',readiness:'foundation',description:'DNS/IPv4/IPv6 leak verification.'),
    KingCapabilitySpec(id:'kill_switch_policy',family:'security',readiness:'adapter_required',description:'Android lockdown coordination.'),
    KingCapabilitySpec(id:'app_split_tunneling',family:'routing',readiness:'adapter_required',description:'Per-app routing via Android VPN APIs.'),
    KingCapabilitySpec(id:'lan_proxy_sharing',family:'routing',readiness:'adapter_required',description:'Consented authenticated LAN sharing.'),
    KingCapabilitySpec(id:'http_proxy_bridge',family:'routing',readiness:'adapter_required',description:'HTTP bridge with loop/leak protection.'),
    KingCapabilitySpec(id:'telegram_proxy_provider',family:'integrations',readiness:'adapter_required',description:'Refreshable Telegram proxy sources.'),
    KingCapabilitySpec(id:'resource_pressure_controller',family:'resource',readiness:'foundation',description:'Adaptive concurrency and batches.'),
    KingCapabilitySpec(id:'thermal_aware_scheduler',family:'resource',readiness:'adapter_required',description:'Thermal-aware background yielding.'),
    KingCapabilitySpec(id:'battery_aware_scheduler',family:'resource',readiness:'adapter_required',description:'Battery-aware scan cadence.'),
    KingCapabilitySpec(id:'memory_pressure_recovery',family:'resource',readiness:'foundation',description:'Safe yielding under memory pressure.'),
    KingCapabilitySpec(id:'crash_watchdog',family:'recovery',readiness:'adapter_required',description:'Core/service exit detection and bounded restart.'),
    KingCapabilitySpec(id:'self_healing',family:'recovery',readiness:'adapter_required',description:'Evidence-gated recovery and rollback.'),
    KingCapabilitySpec(id:'diagnostic_telemetry',family:'observability',readiness:'foundation',description:'Privacy-filtered diagnostics.'),
    KingCapabilitySpec(id:'offline_resource_store',family:'discovery',readiness:'foundation',description:'Offline resource pool and freshness rules.'),
    KingCapabilitySpec(id:'update_integrity',family:'security',readiness:'foundation',description:'Update authenticity and rollback protection.'),
    KingCapabilitySpec(id:'policy_guard',family:'security',readiness:'foundation',description:'Central policy gate.'),
    KingCapabilitySpec(id:'secure_secret_store',family:'security',readiness:'foundation',description:'Android-backed secrets and redaction.'),
    KingCapabilitySpec(id:'ai_assisted_repair',family:'intelligence',readiness:'adapter_required',description:'AI proposals with policy-gated execution.'),
    KingCapabilitySpec(id:'operator_network_profile',family:'net_melli',readiness:'foundation',description:'Privacy-safe operator profiles.'),
    KingCapabilitySpec(id:'mode_profiles',family:'control',readiness:'foundation',description:'Online/Offline/Personal/Scanner policies.'),
    KingCapabilitySpec(id:'network_probe_quorum',family:'evidence',readiness:'foundation',description:'Independent quorum and partial evidence.'),
    KingCapabilitySpec(id:'connection_deadline_budget',family:'performance',readiness:'foundation',description:'First-connect and background deadlines.'),
    KingCapabilitySpec(id:'quality_of_service',family:'routing',readiness:'adapter_required',description:'Traffic prioritization when supported.'),
    KingCapabilitySpec(id:'threat_model_analyzer',family:'security',readiness:'research_only',description:'Explicit attacker and trust-boundary model.'),
    KingCapabilitySpec(id:'vpn_exit_trust_analyzer',family:'trust',readiness:'adapter_required',description:'Assess exit-provider trust and metadata exposure.'),
    KingCapabilitySpec(id:'malicious_server_detector',family:'trust',readiness:'adapter_required',description:'Detect anomalous server behavior and revoke trust.'),
    KingCapabilitySpec(id:'trust_revocation_manager',family:'trust',readiness:'foundation',description:'Revoke compromised sources, keys, profiles and servers.'),
    KingCapabilitySpec(id:'untrusted_config_sandbox',family:'security',readiness:'adapter_required',description:'Parse and inspect imports without executing them.'),
    KingCapabilitySpec(id:'parser_fuzz_guard',family:'security',readiness:'research_only',description:'Fuzz protocol parsers and reject pathological inputs.'),
    KingCapabilitySpec(id:'import_permission_firewall',family:'security',readiness:'foundation',description:'Least-privilege review of imported profiles and actions.'),
    KingCapabilitySpec(id:'secret_exposure_guard',family:'security',readiness:'foundation',description:'Redact tokens, credentials and private keys from logs.'),
    KingCapabilitySpec(id:'local_ipc_authentication',family:'security',readiness:'adapter_required',description:'Authenticate and authorize local service IPC.'),
    KingCapabilitySpec(id:'crash_safe_state_recovery',family:'recovery',readiness:'adapter_required',description:'Recover atomically from process death and partial writes.'),
    KingCapabilitySpec(id:'open_proxy_abuse_guard',family:'trust',readiness:'adapter_required',description:'Prevent unintended public proxy exposure and abuse.'),
    KingCapabilitySpec(id:'lan_access_control',family:'security',readiness:'adapter_required',description:'Require explicit consent and authenticated LAN clients.'),
    KingCapabilitySpec(id:'server_quarantine',family:'trust',readiness:'foundation',description:'Quarantine suspicious or repeatedly failing endpoints.'),
    KingCapabilitySpec(id:'source_poisoning_detector',family:'trust',readiness:'adapter_required',description:'Detect poisoned feeds, duplicates and provenance anomalies.'),
    KingCapabilitySpec(id:'emergency_connectivity_policy',family:'safety',readiness:'foundation',description:'User-controlled fallback when normal routes fail.'),
    KingCapabilitySpec(id:'safe_disconnect_controller',family:'safety',readiness:'adapter_required',description:'Controlled disconnect with explicit leak-safe policy.'),
    KingCapabilitySpec(id:'diagnostics_export_redactor',family:'privacy',readiness:'foundation',description:'User-triggered diagnostics export with secret scrubbing.'),
    KingCapabilitySpec(id:'metered_network_guard',family:'resource',readiness:'adapter_required',description:'Respect metered data budgets and user policy.'),
    KingCapabilitySpec(id:'roaming_cost_guard',family:'resource',readiness:'adapter_required',description:'Avoid costly roaming scans and background transfers.'),
    KingCapabilitySpec(id:'device_capability_negotiator',family:'compatibility',readiness:'adapter_required',description:'Negotiate features against Android and device support.'),
    KingCapabilitySpec(id:'profile_migration_engine',family:'compatibility',readiness:'adapter_required',description:'Versioned, reversible profile and state migrations.'),
    KingCapabilitySpec(id:'remote_revocation_policy',family:'security',readiness:'adapter_required',description:'Verify signed emergency revocation policy before applying.'),
    KingCapabilitySpec(id:'release_health_gate',family:'quality',readiness:'adapter_required',description:'Gate rollout on crash, connectivity and regression evidence.'),
    KingCapabilitySpec(id:'backward_compatibility_guard',family:'compatibility',readiness:'foundation',description:'Protect existing profiles and persisted state across upgrades.'),
    KingCapabilitySpec(id:'active_probe_risk_assessor',family:'privacy',readiness:'adapter_required',description:'Assess probe detectability, rate and operational risk.'),
    KingCapabilitySpec(id:'traffic_fingerprint_assessor',family:'transport',readiness:'research_only',description:'Measure protocol fingerprint compatibility without stealth guarantees.'),
    KingCapabilitySpec(id:'protocol_detection_confidence',family:'transport',readiness:'foundation',description:'Track confidence and uncertainty in protocol classification.'),
    KingCapabilitySpec(id:'blocking_pattern_correlator',family:'network',readiness:'adapter_required',description:'Correlate multi-signal blocking and degradation evidence.'),
    KingCapabilitySpec(id:'privacy_control_center',family:'privacy',readiness:'adapter_required',description:'Expose clear controls for diagnostics, probes and data retention.'),
    KingCapabilitySpec(id:'connection_explanation',family:'ux_safety',readiness:'foundation',description:'Explain connection decisions and failure causes in plain language.'),
    KingCapabilitySpec(id:'expert_override_audit',family:'control',readiness:'foundation',description:'Audit expert overrides and retain safe defaults.'),
    KingCapabilitySpec(id:'multi_profile_isolation',family:'security',readiness:'adapter_required',description:'Isolate profiles, credentials and policy contexts.'),
    KingCapabilitySpec(id:'owner_admin_user_rbac',family:'security',readiness:'adapter_required',description:'Separate owner, administrator and ordinary-user privileges.'),
    KingCapabilitySpec(id:'property_based_test_suite',family:'quality',readiness:'research_only',description:'Property-based invariants for lifecycle, routing and parsing.'),
    KingCapabilitySpec(id:'config_parser_fuzzing',family:'quality',readiness:'research_only',description:'Continuous fuzzing of untrusted protocol configuration parsers.'),
    KingCapabilitySpec(id:'differential_core_testing',family:'quality',readiness:'research_only',description:'Compare adapter behavior against protocol-core reference outcomes.'),
    KingCapabilitySpec(id:'network_fault_injection',family:'quality',readiness:'research_only',description:'Inject loss, latency, DNS faults, handover and process crashes.'),
    KingCapabilitySpec(id:'canary_release_controller',family:'quality',readiness:'adapter_required',description:'Gradual rollout with automatic pause and rollback criteria.'),
    KingCapabilitySpec(id:'sbom_provenance_verifier',family:'supply_chain',readiness:'adapter_required',description:'Track dependencies, licenses, provenance and known vulnerabilities.'),
    KingCapabilitySpec(id:'reproducible_build_gate',family:'supply_chain',readiness:'research_only',description:'Verify reproducible release artifacts and signing provenance.'),
    KingCapabilitySpec(id:'consent_telemetry_policy',family:'privacy',readiness:'foundation',description:'Explicit opt-in, minimization and retention controls for telemetry.'),
    KingCapabilitySpec(id:'android_lifecycle_guard',family:'compatibility',readiness:'adapter_required',description:'Handle revoke, reboot, Doze, foreground service and OEM limits.'),
    KingCapabilitySpec(id:'always_on_lockdown_coordinator',family:'security',readiness:'adapter_required',description:'Coordinate with Android user-controlled Always-on and lockdown.'),
    KingCapabilitySpec(id:'multi_user_profile_guard',family:'compatibility',readiness:'adapter_required',description:'Respect Android users and managed work-profile boundaries.'),
    KingCapabilitySpec(id:'configuration_transaction_store',family:'control',readiness:'adapter_required',description:'Atomic config updates with validation, commit and rollback.'),
    KingCapabilitySpec(id:'control_data_plane_boundary',family:'architecture',readiness:'foundation',description:'Separate policy/control decisions from packet forwarding.'),
    KingCapabilitySpec(id:'policy_decision_audit',family:'observability',readiness:'foundation',description:'Trace why policies selected, blocked or rolled back an action.'),
    KingCapabilitySpec(id:'failure_mode_risk_matrix',family:'quality',readiness:'foundation',description:'Rank failure modes by severity, likelihood and detectability.'),
    KingCapabilitySpec(id:'network_environment_simulator',family:'quality',readiness:'research_only',description:'Repeatable mobile, Wi-Fi, NAT and domestic/global network scenarios.'),
  ];
  static List<String> get ids=>List<String>.unmodifiable(specs.map((s)=>s.id));
  static KingCapabilitySpec? find(String id){for(final s in specs){if(s.id==id)return s;}return null;}
  static List<String> validate(){
    final errors=<String>[],seen=<String>{};
    const readinessValues=<String>{'foundation','adapter_required','research_only'};
    final idPattern=RegExp(r'^[a-z][a-z0-9_]*$');
    for(final s in specs){
      if(!seen.add(s.id))errors.add('duplicate:'+s.id);
      if(!idPattern.hasMatch(s.id))errors.add('invalid_id:'+s.id);
      if(!idPattern.hasMatch(s.family))errors.add('invalid_family:'+s.id);
      if(!readinessValues.contains(s.readiness))errors.add('invalid_readiness:'+s.id);
      if(s.description.trim().isEmpty)errors.add('missing_description:'+s.id);
    }
    return List<String>.unmodifiable(errors);
  }
  static Map<String,Object?> snapshot(){
    final counts=<String,int>{'foundation':0,'adapter_required':0,'research_only':0};
    for(final s in specs){counts[s.readiness]=(counts[s.readiness]??0)+1;}
    return <String,Object?>{'count':specs.length,'lifecycleOwner':KingUniversalEngine.id,
      'independentEngineCount':0,'readinessCounts':counts,'catalogValid':validate().isEmpty,
      'items':specs.map((s)=>s.toMap()).toList(growable:false)};
  }
}

/// Runtime implementation contract for a registered capability.
/// The handler is invoked only by KingUniversalEngine's shared flight scheduler.
typedef KingCapabilityHandler = Future<Object?> Function(Object? input, int generation);

/// Protocol connection operations are adapters; lifecycle and failover stay
/// owned by KingUniversalEngine.
class KingEngineConnectResult {
  const KingEngineConnectResult({required this.started, required this.trafficVerified, this.detail = ''});
  final bool started;
  final bool trafficVerified;
  final String detail;
}
abstract class KingConnectionAdapter {
  String get id;
  bool get available;
  Future<KingEngineConnectResult> connect();
  Future<bool> verifyTraffic();
  Future<void> disconnect();
}
class KingAutoSwitchResult {
  const KingAutoSwitchResult({required this.connected, required this.engine, this.detail = ''});
  final bool connected;
  final String? engine;
  final String detail;
}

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
  static final List<String> capabilityIds = KingCapabilityRegistry.ids;
  static const String hyperConnectKind = 'shared_capability';
  static KingEvidenceFusionDecision? _latestPilotRouteEvidence;
  static KingRouteStrategyPlan? _latestPilotRoutePlan;
  static DateTime? _latestPilotRouteEvidenceAt;

  static KingEvidenceFusionDecision ingestPilotNetworkEvidence(
    NetworkEvidence evidence, {
    DateTime? now,
  }) {
    final samples = evidence.endpointSamples
        .where((sample) => sample.attempted &&
            (sample.route == 'domestic' || sample.route == 'global'))
        .map((sample) => KingRouteEvidenceSample(
          route: sample.route == 'domestic'
              ? KingEvidenceRoute.domestic
              : KingEvidenceRoute.global,
          sourceId: sample.sourceId,
          sampledAt: sample.sampledAt,
          dnsSuccesses: 0,
          dnsAttempts: 0,
          transportSuccesses: 0,
          transportAttempts: 0,
          tlsSuccesses: sample.tlsSucceeded ? 1 : 0,
          tlsAttempts: 1,
          tunnelTrafficVerified: false,
          latencyMs: sample.latencyMs?.toDouble(),
        ))
        .toList(growable: false);
    final evaluatedAt = now ?? DateTime.now();
    final decision = fuseRouteEvidence(samples, now: evaluatedAt);
    _latestPilotRouteEvidence = decision;
    _latestPilotRouteEvidenceAt = evaluatedAt;
    // Until Android's active-TUN and leak-guard adapters provide a fresh
    // attestation, this plan is diagnostic only and cannot authorize connect.
    _latestPilotRoutePlan = planRouteStrategy(
      evidence: decision,
      workerBudget: 1,
      generationCurrent: true,
      zeroLeakPolicyReady: false,
    );
    return decision;
  }

  static bool get _pilotEvidenceFresh {
    final sampledAt = _latestPilotRouteEvidenceAt;
    if (sampledAt == null) return false;
    final age = DateTime.now().difference(sampledAt);
    return !age.isNegative && age <= KingEvidenceFusionEngine.maxEvidenceAge;
  }

  static KingEvidenceFusionDecision? get latestPilotRouteEvidence =>
      _pilotEvidenceFresh ? _latestPilotRouteEvidence : null;
  static KingRouteStrategyPlan? get latestPilotRoutePlan =>
      _pilotEvidenceFresh ? _latestPilotRoutePlan : null;


  /// The single arbitration entry point for independent domestic/global
  /// reachability evidence. Route-specific ranking remains in its own engine.
  static KingEvidenceFusionDecision fuseRouteEvidence(
    Iterable<KingRouteEvidenceSample> samples, {
    DateTime? now,
  }) => KingEvidenceFusionEngine.evaluate(samples, now: now);


  /// Selects one route policy after evidence fusion. This does not claim
  /// tunnel health unless the same route has explicit real-traffic proof.
  static KingRouteStrategyPlan planRouteStrategy({
    required KingEvidenceFusionDecision evidence,
    KingRouteStrategyMode requestedMode = KingRouteStrategyMode.automatic,
    required int workerBudget,
    required bool generationCurrent,
    required bool zeroLeakPolicyReady,
  }) => KingUnifiedRouteStrategyEngine.evaluate(
    evidence: evidence,
    requestedMode: requestedMode,
    workerBudget: workerBudget,
    generationCurrent: generationCurrent,
    zeroLeakPolicyReady: zeroLeakPolicyReady,
  );

  static Map<String, Object?> snapshot() => <String, Object?>{
        'engineCount': engineCount,
        'engineIds': engineIds,
        'capabilities': capabilityIds,
        'pilotRouteEvidence': latestPilotRouteEvidence?.toMap(),
        'pilotRouteStrategy': latestPilotRoutePlan?.toMap(),
        'capabilityRegistry': KingCapabilityRegistry.snapshot(),
        'capabilityRuntime': capabilityRuntimeSnapshot(),
        'protocolAdapters': KingProtocolAdapterCatalog.snapshot(),
        'sixProtocolScaffold': KingSixProtocolCatalog.snapshot(),
        'capabilityRunScopes': Map<String, int>.unmodifiable(_capabilityGenerations),
        'activeCapabilityFlights': Map<String, int>.unmodifiable(_capabilityFlightTokens),
        'activeCapabilityFlightScopes': Map<String, String>.unmodifiable(_capabilityFlightScopes),
        'protocolConnection': <String, Object?>{
          'generation': _adapterGeneration,
          'activeAdapterId': _activeConnectionAdapter?.id,
          'connectingAdapterId': _connectingConnectionAdapter?.id,
          'connectInFlight': _adapterConnectFlight != null,
          'teardownFailed': _adapterTeardownFailed,
          'teardownFailedAdapterIds': _failedTeardownAdapters.keys.toList(growable: false),
          'teardownFailureKinds': Map<String, String>.unmodifiable(_adapterTeardownFailureKinds),
        },
        'hyperConnect': <String, Object?>{
          'kind': hyperConnectKind,
          'standbyTarget': KingHyperConnect.standbyTarget,
          'handoverMode': 'single_core_restart_fallback',
        },
      };

  static int _generation = 0;
  static int? _activeGeneration;
  static const String netMelliScanScope = 'net_melli_scan';
  static final Map<String, KingCapabilityHandler> _capabilityHandlers =
      <String, KingCapabilityHandler>{};
  static final Map<String, int> _capabilityGenerations = <String, int>{};
  static final Map<String, Future<Object?>> _capabilityFlights = <String, Future<Object?>>{};
  static final Map<String, int> _capabilityFlightTokens = <String, int>{};
  static final Map<String, String> _capabilityFlightScopes = <String, String>{};
  static final Map<String, Type> _capabilityFlightTypes = <String, Type>{};
  // Protocol fallback is state owned by this engine, never by a second coordinator.
  static int _adapterGeneration = 0;
  static KingConnectionAdapter? _activeConnectionAdapter;
  static KingConnectionAdapter? _connectingConnectionAdapter;
  static Future<void> _adapterTeardownBarrier = Future<void>.value();
  static Future<void>? _adapterDisconnectFlight;
  static Future<KingAutoSwitchResult>? _adapterConnectFlight;
  static int _adapterFlightGeneration = -1;
  static final Map<String, KingConnectionAdapter> _failedTeardownAdapters = {};
  static final Map<String, String> _adapterTeardownFailureKinds = {};
  static bool get _adapterTeardownFailed => _failedTeardownAdapters.isNotEmpty;

  static Future<bool> _teardownProtocolAdapter(KingConnectionAdapter adapter) async {
    final previous = _adapterTeardownBarrier;
    final teardown = previous.then<void>(
      (_) async { await adapter.disconnect(); },
      onError: (Object _, StackTrace __) async { await adapter.disconnect(); },
    );
    _adapterTeardownBarrier = teardown;
    try {
      await teardown;
      _failedTeardownAdapters.remove(adapter.id);
      _adapterTeardownFailureKinds.remove(adapter.id);
      return true;
    } catch (error) {
      _failedTeardownAdapters[adapter.id] = adapter;
      _adapterTeardownFailureKinds[adapter.id] = error.runtimeType.toString();
      return false;
    }
  }

  /// Scoped capability generations remain owned by this single lifecycle.
  static int beginCapabilityRun(String scope) {
    final key = scope.trim();
    if (key.isEmpty) throw ArgumentError.value(scope, 'scope', 'Scope must not be empty.');
    final next = (_capabilityGenerations[key] ?? 0) + 1;
    _capabilityGenerations[key] = next;
    return next;
  }
  static int capabilityRunToken(String scope) => _capabilityGenerations[scope.trim()] ?? 0;
  static bool isCapabilityRunCurrent(String scope, int token) => capabilityRunToken(scope) == token;
  static void cancelCapabilityRun(String scope) {
    final key = scope.trim();
    if (key.isNotEmpty) _capabilityGenerations[key] = capabilityRunToken(key) + 1;
  }

  /// Invalidates every scoped capability continuation at a connection boundary.
  /// Existing flights are not force-killed: their owners must unwind, and the
  /// shared scheduler prevents a replacement from overlapping stale work.
  static void _invalidateAllCapabilityRuns() {
    for (final scope in _capabilityGenerations.keys.toList(growable: false)) {
      _capabilityGenerations[scope] = (_capabilityGenerations[scope] ?? 0) + 1;
    }
  }

  /// Registers a real implementation behind a declared capability ID.
  /// Research-only catalog entries cannot be promoted into runtime by registration.
  static void registerCapabilityHandler(
    String capabilityId,
    KingCapabilityHandler handler,
  ) {
    final id = capabilityId.trim();
    final spec = KingCapabilityRegistry.find(id);
    if (spec == null) {
      throw ArgumentError.value(capabilityId, 'capabilityId', 'Unknown capability.');
    }
    if (spec.readiness == 'research_only') {
      throw StateError('Research-only capability "$id" is not runtime-registrable.');
    }
    if (_capabilityHandlers.containsKey(id)) {
      throw StateError('Capability "$id" already has a runtime handler.');
    }
    _capabilityHandlers[id] = handler;
  }

  /// Removes an implementation only after its work has left the shared scheduler.
  static bool unregisterCapabilityHandler(String capabilityId) {
    final id = capabilityId.trim();
    if (hasCapabilityFlight('capability:$id')) return false;
    return _capabilityHandlers.remove(id) != null;
  }

  /// Executes registered functionality through the single engine scheduler.
  /// Same-scope callers join one flight; different scopes serialize by capability.
  static Future<T> executeCapability<T>({
    required String capabilityId,
    required String scope,
    required Object? input,
  }) {
    final id = capabilityId.trim();
    final scopeKey = scope.trim();
    if (scopeKey.isEmpty) {
      throw ArgumentError.value(scope, 'scope', 'Scope must not be empty.');
    }
    final spec = KingCapabilityRegistry.find(id);
    if (spec == null) {
      throw ArgumentError.value(capabilityId, 'capabilityId', 'Unknown capability.');
    }
    if (spec.readiness == 'research_only') {
      throw StateError('Research-only capability "$id" cannot execute.');
    }
    final handler = _capabilityHandlers[id];
    if (handler == null) {
      throw StateError('Capability "$id" has no registered runtime implementation.');
    }
    return runCapabilityFlight<T>(
      key: 'capability:$id',
      scope: 'capability:$id:$scopeKey',
      run: (generation) async => await handler(input, generation) as T,
    );
  }

  /// Invalidates a scope. Handlers must check their generation before committing.
  static void cancelCapabilityExecution({
    required String capabilityId,
    required String scope,
  }) {
    final id = capabilityId.trim();
    final scopeKey = scope.trim();
    if (id.isEmpty || scopeKey.isEmpty) return;
    cancelCapabilityRun('capability:$id:$scopeKey');
  }

  static Map<String, Object?> capabilityRuntimeStatus(String capabilityId) {
    final id = capabilityId.trim();
    final spec = KingCapabilityRegistry.find(id);
    if (spec == null) {
      throw ArgumentError.value(capabilityId, 'capabilityId', 'Unknown capability.');
    }
    return <String, Object?>{
      'id': id,
      'readiness': spec.readiness,
      'registered': _capabilityHandlers.containsKey(id),
      'inFlight': hasCapabilityFlight('capability:$id'),
    };
  }

  static Map<String, Object?> capabilityRuntimeSnapshot() {
    final readiness = <String, int>{
      'foundation': 0,
      'adapter_required': 0,
      'research_only': 0,
    };
    var registered = 0;
    var active = 0;
    for (final spec in KingCapabilityRegistry.specs) {
      readiness[spec.readiness] = (readiness[spec.readiness] ?? 0) + 1;
      if (_capabilityHandlers.containsKey(spec.id)) registered++;
      if (hasCapabilityFlight('capability:${spec.id}')) active++;
    }
    return <String, Object?>{
      'registeredHandlers': registered,
      'activeFlights': active,
      'catalogReadiness': Map<String, int>.unmodifiable(readiness),
      'lifecycleOwner': id,
    };
  }

  static bool hasCapabilityFlight(String key) => _capabilityFlights.containsKey(key.trim());

  /// The single shared flight scheduler for capability work. Same-generation
  /// callers join one future; stale work must unwind before a replacement starts.
  static Future<T> runCapabilityFlight<T>({
    required String key,
    required String scope,
    required Future<T> Function(int generation) run,
  }) {
    final flightKey = key.trim();
    final flightScope = scope.trim();
    if (flightKey.isEmpty) throw ArgumentError.value(key, 'key', 'Flight key must not be empty.');
    if (flightScope.isEmpty) throw ArgumentError.value(scope, 'scope', 'Scope must not be empty.');
    final active = _capabilityFlights[flightKey];
    final activeToken = _capabilityFlightTokens[flightKey];
    if (active != null) {
      if (_capabilityFlightScopes[flightKey] == flightScope &&
          activeToken != null &&
          isCapabilityRunCurrent(flightScope, activeToken)) {
        if (_capabilityFlightTypes[flightKey] != T) {
          throw StateError(
            'Capability flight "$flightKey" is already active with a different result type.',
          );
        }
        return active as Future<T>;
      }
      return _awaitCapabilityFlightAndRestart<T>(flightKey, flightScope, active, run);
    }

    final generation = beginCapabilityRun(flightScope);
    // Future.sync converts a synchronous adapter exception into the same
    // tracked asynchronous failure path used for ordinary Future errors.
    final raw = Future<T>.sync(() => run(generation));
    late final Future<T> tracked;
    tracked = _trackCapabilityFlight<T>(
      flightKey, generation, raw, () => tracked,
    );
    _capabilityFlights[flightKey] = tracked;
    _capabilityFlightTokens[flightKey] = generation;
    _capabilityFlightScopes[flightKey] = flightScope;
    _capabilityFlightTypes[flightKey] = T;
    return tracked;
  }

  static Future<T> _trackCapabilityFlight<T>(
    String key,
    int generation,
    Future<T> raw,
    Future<T> Function() trackedRef,
  ) async {
    try {
      return await raw;
    } finally {
      if (_capabilityFlightTokens[key] == generation &&
          identical(_capabilityFlights[key], trackedRef())) {
        _capabilityFlights.remove(key);
        _capabilityFlightTokens.remove(key);
        _capabilityFlightScopes.remove(key);
        _capabilityFlightTypes.remove(key);
      }
    }
  }

  static Future<T> _awaitCapabilityFlightAndRestart<T>(
    String key,
    String scope,
    Future<Object?> active,
    Future<T> Function(int generation) run,
  ) async {
    try {
      await active;
    } catch (_) {
      // A failed stale flight must not prevent its replacement.
    }
    if (identical(_capabilityFlights[key], active)) {
      _capabilityFlights.remove(key);
      _capabilityFlightTokens.remove(key);
      _capabilityFlightScopes.remove(key);
      _capabilityFlightTypes.remove(key);
    }
    return runCapabilityFlight<T>(key: key, scope: scope, run: run);
  }

  /// Starts a new user-requested connection generation and invalidates stale work.
  static int beginRun() {
    ++_adapterGeneration;
    _invalidateAllCapabilityRuns();
    _generation++;
    _activeGeneration = _generation;
    return _generation;
  }

  /// Legacy/automatic paths may enter the same lifecycle without a UI tap.
  static int ensureRun() => _activeGeneration ?? beginRun();

  static bool isCurrent(int generation) =>
      generation == _generation && generation == _activeGeneration;

  /// Invalidates every scoped async continuation without touching the core.
  /// The caller remains responsible for stopping the native tunnel.
  static void cancelRun() {
    ++_adapterGeneration;
    _invalidateAllCapabilityRuns();
    _generation++;
    _activeGeneration = null;
  }

  static void completeRun(int generation) {
    if (isCurrent(generation)) _activeGeneration = null;
  }

  /// A conservative shared worker budget; callers may lower it under memory
  /// pressure, but no feature is allowed to create its own unbounded pool.
  static KingResourceBudget resourceBudget({
    int processors = 2,
    int memoryClassMb = 128,
    int availableMemoryMb = 0,
    int heapHeadroomMb = 0,
    int batteryPercent = 100,
    bool thermalRestricted = false,
    bool metered = false,
    bool userAllowedMeteredScan = false,
  }) => KingResourceBudget.calculate(
    processors: processors,
    memoryClassMb: memoryClassMb,
    availableMemoryMb: availableMemoryMb,
    heapHeadroomMb: heapHeadroomMb,
    batteryPercent: batteryPercent,
    thermalRestricted: thermalRestricted,
    metered: metered,
    userAllowedMeteredScan: userAllowedMeteredScan,
  );

  /// Caps a caller's requested fan-out by the single shared device budget.
  /// User preferences can lower concurrency, never bypass resource or consent policy.
  static int capWorkerRequest(int requestedWorkers, int sharedBudget) {
    final requested = requestedWorkers.clamp(1, 32).toInt();
    final budget = sharedBudget.clamp(1, 32).toInt();
    return requested < budget ? requested : budget;
  }

  static int workerBudget({
    int processors = 2,
    int memoryClassMb = 128,
    int availableMemoryMb = 0,
    int heapHeadroomMb = 0,
    int batteryPercent = 100,
    bool thermalRestricted = false,
    bool metered = false,
    bool userAllowedMeteredScan = false,
  }) => resourceBudget(
    processors: processors,
    memoryClassMb: memoryClassMb,
    availableMemoryMb: availableMemoryMb,
    heapHeadroomMb: heapHeadroomMb,
    batteryPercent: batteryPercent,
    thermalRestricted: thermalRestricted,
    metered: metered,
    userAllowedMeteredScan: userAllowedMeteredScan,
  ).maxWorkers;

  /// Protocol adapters are ordered here; they never create independent connection owners.
  static List<KingProtocolAdapterDescriptor> selectProtocolAdapters(
    Iterable<String> requestedIds, {Iterable<String>? availableIds}) {
    final requested = requestedIds.toSet();
    final available = (availableIds ?? requested).toSet();
    final selected = KingProtocolAdapterCatalog.selectable.where((adapter) =>
      requested.contains(adapter.id) && available.contains(adapter.id)).toList();
    selected.sort((a, b) => a.priority.compareTo(b.priority));
    return List<KingProtocolAdapterDescriptor>.unmodifiable(selected);
  }

  static List<KingConnectionAdapter> _orderedConnectionAdapters(
    Iterable<KingConnectionAdapter> adapters,
  ) {
    final byId = <String, KingConnectionAdapter>{};
    for (final adapter in adapters) {
      if (byId.containsKey(adapter.id)) {
        throw ArgumentError('Duplicate protocol adapter identifier: ${adapter.id}');
      }
      byId[adapter.id] = adapter;
    }
    return selectProtocolAdapters(byId.keys)
        .map((descriptor) => byId[descriptor.id]!)
        .toList(growable: false);
  }

  /// Ordered, evidence-gated protocol fallback under the single engine.
  /// Only adapters marked selectable by the canonical registry are attempted.
  static Future<KingAutoSwitchResult> connectProtocolAdapters({
    required Iterable<KingConnectionAdapter> adapters,
    bool replaceActive = false,
  }) {
    // Coalesce every connect request, including health verification of an
    // already-active tunnel. Otherwise duplicate UI/lifecycle calls could
    // independently probe, tear down, or replace the same core.
    final ordered = _orderedConnectionAdapters(adapters);
    final disconnecting = _adapterDisconnectFlight;
    if (disconnecting != null) {
      return _waitForDisconnectAndConnect(
        disconnecting, ordered, _adapterGeneration, replaceActive,
      );
    }
    final existing = _adapterConnectFlight;
    if (existing != null) {
      if (_adapterFlightGeneration == _adapterGeneration) return existing;
      // A cancelled/stale flight must fully unwind (including native TUN
      // teardown) before a replacement flight is allowed to start.
      return _waitForProtocolFlightAndReconnect(
        existing, ordered, _adapterGeneration, replaceActive,
      );
    }
    final token = ++_adapterGeneration;
    late final Future<KingAutoSwitchResult> future;
    future = _connectProtocolAdaptersInternal(
      token, ordered, replaceActive,
    ).whenComplete(() {
      if (identical(_adapterConnectFlight, future)) {
        _adapterConnectFlight = null;
        _adapterFlightGeneration = -1;
      }
    });
    _adapterConnectFlight = future;
    _adapterFlightGeneration = token;
    return future;
  }

  static Future<KingAutoSwitchResult> _waitForDisconnectAndConnect(
    Future<void> previous,
    List<KingConnectionAdapter> adapters,
    int requestedGeneration,
    bool replaceActive,
  ) async {
    try {
      await previous;
    } catch (error) {
      return KingAutoSwitchResult(
        connected: false, engine: null,
        detail: 'disconnect failed: ${error.runtimeType}',
      );
    }
    if (requestedGeneration != _adapterGeneration) {
      return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
    }
    if (_adapterTeardownFailed) {
      return const KingAutoSwitchResult(connected: false, engine: null, detail: 'teardown failed; reconnect halted');
    }
    return connectProtocolAdapters(
      adapters: adapters, replaceActive: replaceActive,
    );
  }

  static Future<KingAutoSwitchResult> _waitForProtocolFlightAndReconnect(
    Future<KingAutoSwitchResult> previous,
    List<KingConnectionAdapter> adapters,
    int requestedGeneration,
    bool replaceActive,
  ) async {
    try {
      await previous;
    } catch (_) {
      // The prior flight's teardown outcome is retained in the engine's
      // failure ledger and checked by the next internal connect attempt.
    }

    // An explicit disconnect or newer lifecycle transition while waiting must
    // cancel this queued reconnect. If another waiter already started the
    // current generation, join it rather than creating a second flight.
    if (_adapterGeneration != requestedGeneration) {
      final current = _adapterConnectFlight;
      if (current != null && _adapterFlightGeneration == _adapterGeneration) {
        return current;
      }
      return const KingAutoSwitchResult(
        connected: false, engine: null, detail: 'cancelled');
    }
    return connectProtocolAdapters(
      adapters: adapters, replaceActive: replaceActive,
    );
  }

  static Future<KingAutoSwitchResult> _connectProtocolAdaptersInternal(
    int token,
    List<KingConnectionAdapter> adapters,
    bool replaceActive,
  ) async {
    try { await _adapterTeardownBarrier; } catch (_) {}
    if (_adapterTeardownFailed) {
      return const KingAutoSwitchResult(connected: false, engine: null,
        detail: 'teardown failed; failover halted');
    }
    if (token != _adapterGeneration) {
      return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
    }

    // An active core is not healthy merely because it was healthy when first
    // promoted. Revalidate real tunnel traffic on every duplicate connect
    // request. A failed/throwing probe triggers serialized teardown before
    // any replacement is considered.
    final active = _activeConnectionAdapter;
    if (active != null) {
      var healthy = false;
      try {
        healthy = await active.verifyTraffic();
      } catch (_) {
        healthy = false;
      }
      if (token != _adapterGeneration ||
          !identical(_activeConnectionAdapter, active)) {
        return const KingAutoSwitchResult(
          connected: false, engine: null, detail: 'cancelled');
      }
      if (healthy && !replaceActive) {
        return KingAutoSwitchResult(
          connected: true, engine: active.id, detail: 'already active; tunnel health reverified');
      }
      // Server failover uses the same Xray core adapter with a new config.
      // Explicit replacement tears down the old config first, then starts the
      // requested one under this same lifecycle and teardown barrier.
      _activeConnectionAdapter = null;
      if (!await _teardownProtocolAdapter(active)) {
        return KingAutoSwitchResult(
          connected: false, engine: null,
          detail: 'active tunnel failed verification and teardown failed for ${active.id}');
      }
      if (token != _adapterGeneration) {
        return const KingAutoSwitchResult(
          connected: false, engine: null, detail: 'cancelled');
      }
    }

    for (final adapter in adapters) {
      if (token != _adapterGeneration) break;
      if (!adapter.available) continue;
      _connectingConnectionAdapter = adapter;
      KingEngineConnectResult start;
      try {
        start = await adapter.connect();
      } catch (_) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'teardown failed after connect error for ${adapter.id}');
        }
        continue;
      }
      if (token != _adapterGeneration) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'cancelled; teardown failed for ${adapter.id}');
        }
        return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
      }
      if (!start.started) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'teardown failed for ${adapter.id}');
        }
        continue;
      }
      var verified = start.trafficVerified;
      if (!verified) {
        try { verified = await adapter.verifyTraffic(); } catch (_) { verified = false; }
      }
      if (token != _adapterGeneration) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'cancelled; teardown failed for ${adapter.id}');
        }
        return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
      }
      if (verified) {
        _connectingConnectionAdapter = null;
        _activeConnectionAdapter = adapter;
        return KingAutoSwitchResult(connected: true, engine: adapter.id, detail: start.detail);
      }
      _connectingConnectionAdapter = null;
      if (!await _teardownProtocolAdapter(adapter)) {
        return KingAutoSwitchResult(connected: false, engine: null,
          detail: 'teardown failed for ${adapter.id}');
      }
    }
    return const KingAutoSwitchResult(connected: false, engine: null,
      detail: 'no engine produced verified tunnel traffic');
  }

  static Future<void> disconnectProtocolAdapter() {
    final existing = _adapterDisconnectFlight;
    if (existing != null) {
      ++_adapterGeneration;
      return existing;
    }
    late final Future<void> flight;
    flight = _disconnectProtocolAdapterInternal().whenComplete(() {
      if (identical(_adapterDisconnectFlight, flight)) _adapterDisconnectFlight = null;
    });
    _adapterDisconnectFlight = flight;
    return flight;
  }

  static Future<void> _disconnectProtocolAdapterInternal() async {
    ++_adapterGeneration;
    // Invalidate and join any active startup/health flight before touching its
    // adapter. This prevents verifyTraffic() racing a native TUN teardown.
    final pending = _adapterConnectFlight;
    if (pending != null) {
      try { await pending; } catch (_) {}
    }
    final active = _activeConnectionAdapter;
    _activeConnectionAdapter = null;
    if (active != null && !await _teardownProtocolAdapter(active)) {
      throw StateError('Protocol adapter teardown failed for ${active.id}');
    }
    // Another concurrent disconnect may already have cleared the active
    // pointer while its native teardown is still running. Never report the
    // service disconnected until the shared teardown barrier has settled.
    try { await _adapterTeardownBarrier; } catch (_) {}
    for (final adapter in _failedTeardownAdapters.values.toList(growable: false)) {
      if (!await _teardownProtocolAdapter(adapter)) {
        throw StateError('Protocol adapter teardown retry failed for ${adapter.id}');
      }
    }
  }

  static Future<KingAutoSwitchResult> recoverProtocolAdapterFromTrafficFailure({
    required Iterable<KingConnectionAdapter> adapters,
  }) async {
    if (_activeConnectionAdapter != null) {
      try { await disconnectProtocolAdapter(); }
      catch (error) {
        return KingAutoSwitchResult(connected: false, engine: null,
          detail: 'recovery halted: teardown failed: $error');
      }
    }
    return connectProtocolAdapters(adapters: adapters);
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

  /// One trusted ranking entry point with genuinely separate route policies.
  /// Global mode sorts by fresh RTT/throughput/loss/jitter; Net Melli keeps
  /// the reliability-first adaptive comparator. Unknown/stale servers remain
  /// as fallbacks after measured global endpoints rather than being discarded.
  static List<Server> rankServersForPolicy(
    Iterable<Server> servers, {
    bool globalSpeedMode = false,
    Server? active,
    DateTime? now,
  }) {
    String identity(Server server) =>
        server.link.trim().isNotEmpty ? server.link.trim() : server.key;
    final unique = <String, Server>{};
    for (final server in servers) {
      final key = identity(server);
      if (key.isNotEmpty) unique.putIfAbsent(key, () => server);
    }
    final result = unique.values.toList(growable: true);
    result.sort((a, b) => globalSpeedMode
        ? KingGlobalSpeedScannerCapability.compare(a, b, now: now)
        : KingAdaptivePerformanceCapability.compare(a, b, now: now));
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

  static Future<KingServerTrustRepository>? _trustRepositoryFuture;

  /// The trust repository is lazy-loaded once and remains owned by the one engine.
  /// A transient storage/plugin initialization error is not cached forever.
  static Future<KingServerTrustRepository> get trustRepository async {
    final active = _trustRepositoryFuture;
    if (active != null) return active;
    final pending = KingServerTrustRepository.load();
    _trustRepositoryFuture = pending;
    try {
      return await pending;
    } catch (_) {
      if (identical(_trustRepositoryFuture, pending)) {
        _trustRepositoryFuture = null;
      }
      rethrow;
    }
  }

  /// Hashes server identity before persistence; raw links and credentials never
  /// become trust-ledger keys.
  static String serverTrustKey(Server server) {
    final identity = server.link.trim().isNotEmpty ? server.link.trim() : server.key;
    return sha256.convert(utf8.encode(identity)).toString();
  }

  /// Updates trust only after a real request was verified through the active
  /// tunnel. Core-start, permission, DNS-only and platform errors are not enough.
  static Future<bool> recordServerOutcome(
    Server server, {
    required bool realTunnelTrafficVerified,
    required bool success,
  }) async {
    if (!realTunnelTrafficVerified) return false;
    try {
      final repository = await trustRepository;
      if (!repository.persistenceHealthy) return false;
      final key = serverTrustKey(server);
      return success
          ? await repository.recordSuccess(key)
          : await repository.recordFailure(key);
    } catch (error, stack) {
      errJournalAdd(error, kind: 'TRUST-OUTCOME-RECORD', st: stack);
      return false;
    }
  }

  /// Trust-aware ranking entry point. Revoked/quarantined servers are excluded
  /// before adaptive ranking; the ordinary synchronous ranker stays available
  /// for callers that explicitly manage their own trust policy.
  static Future<List<Server>> rankTrustedServers(
    Iterable<Server> servers, {
    Server? active,
    Iterable<String> alwaysAllowServerKeys = const <String>[],
    DateTime? now,
    bool globalSpeedMode = false,
  }) async {
    final overrides = alwaysAllowServerKeys.toSet();
    late final KingServerTrustRepository repository;
    try {
      repository = await trustRepository;
    } catch (error, stack) {
      errJournalAdd(error, kind: 'TRUST-LEDGER-UNAVAILABLE', st: stack);
      final explicit = servers.where((server) => overrides.contains(server.key));
      final explicitActive = active != null && overrides.contains(active.key)
          ? active : null;
      return rankServersForPolicy(explicit, active: explicitActive, now: now, globalSpeedMode: globalSpeedMode);
    }
    bool allowed(Server server) => overrides.contains(server.key) ||
      (repository.persistenceHealthy &&
       repository.ledger.isTrusted(serverTrustKey(server), now: now));
    final eligible = servers.where(allowed).toList();
    final trustedActive = active != null && allowed(active) ? active : null;
    return rankServersForPolicy(eligible, active: trustedActive, now: now, globalSpeedMode: globalSpeedMode);
  }

  static bool zeroLeakRoutesReady({
    required bool ipv4DefaultRouteInstalled,
    required bool ipv6DefaultRouteInstalled,
  }) =>
      KingZeroLeakSecurityCapability.routePolicySatisfied(
        ipv4DefaultRouteInstalled: ipv4DefaultRouteInstalled,
        ipv6DefaultRouteInstalled: ipv6DefaultRouteInstalled,
      );
}
);
    for(final s in specs){
      if(!seen.add(s.id))errors.add('duplicate:'+s.id);
      if(!idPattern.hasMatch(s.id))errors.add('invalid_id:'+s.id);
      if(!idPattern.hasMatch(s.family))errors.add('invalid_family:'+s.id);
      if(!readinessValues.contains(s.readiness))errors.add('invalid_readiness:'+s.id);
      if(s.description.trim().isEmpty)errors.add('missing_description:'+s.id);
    }
    return List<String>.unmodifiable(errors);
  }
  static Map<String,Object?> snapshot(){
    final counts=<String,int>{'foundation':0,'adapter_required':0,'research_only':0};
    for(final s in specs){counts[s.readiness]=(counts[s.readiness]??0)+1;}
    return <String,Object?>{'count':specs.length,'lifecycleOwner':KingUniversalEngine.id,
      'independentEngineCount':0,'readinessCounts':counts,'catalogValid':validate().isEmpty,
      'items':specs.map((s)=>s.toMap()).toList(growable:false)};
  }
}

/// Runtime implementation contract for a registered capability.
/// The handler is invoked only by KingUniversalEngine's shared flight scheduler.
typedef KingCapabilityHandler = Future<Object?> Function(Object? input, int generation);

/// Protocol connection operations are adapters; lifecycle and failover stay
/// owned by KingUniversalEngine.
class KingEngineConnectResult {
  const KingEngineConnectResult({required this.started, required this.trafficVerified, this.detail = ''});
  final bool started;
  final bool trafficVerified;
  final String detail;
}
abstract class KingConnectionAdapter {
  String get id;
  bool get available;
  Future<KingEngineConnectResult> connect();
  Future<bool> verifyTraffic();
  Future<void> disconnect();
}
class KingAutoSwitchResult {
  const KingAutoSwitchResult({required this.connected, required this.engine, this.detail = ''});
  final bool connected;
  final String? engine;
  final String detail;
}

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
  static final List<String> capabilityIds = KingCapabilityRegistry.ids;
  static const String hyperConnectKind = 'shared_capability';
  static KingEvidenceFusionDecision? _latestPilotRouteEvidence;
  static KingRouteStrategyPlan? _latestPilotRoutePlan;
  static DateTime? _latestPilotRouteEvidenceAt;

  static KingEvidenceFusionDecision ingestPilotNetworkEvidence(
    NetworkEvidence evidence, {
    DateTime? now,
  }) {
    final samples = evidence.endpointSamples
        .where((sample) => sample.attempted &&
            (sample.route == 'domestic' || sample.route == 'global'))
        .map((sample) => KingRouteEvidenceSample(
          route: sample.route == 'domestic'
              ? KingEvidenceRoute.domestic
              : KingEvidenceRoute.global,
          sourceId: sample.sourceId,
          sampledAt: sample.sampledAt,
          dnsSuccesses: 0,
          dnsAttempts: 0,
          transportSuccesses: 0,
          transportAttempts: 0,
          tlsSuccesses: sample.tlsSucceeded ? 1 : 0,
          tlsAttempts: 1,
          tunnelTrafficVerified: false,
          latencyMs: sample.latencyMs?.toDouble(),
        ))
        .toList(growable: false);
    final evaluatedAt = now ?? DateTime.now();
    final decision = fuseRouteEvidence(samples, now: evaluatedAt);
    _latestPilotRouteEvidence = decision;
    _latestPilotRouteEvidenceAt = evaluatedAt;
    // Until Android's active-TUN and leak-guard adapters provide a fresh
    // attestation, this plan is diagnostic only and cannot authorize connect.
    _latestPilotRoutePlan = planRouteStrategy(
      evidence: decision,
      workerBudget: 1,
      generationCurrent: true,
      zeroLeakPolicyReady: false,
    );
    return decision;
  }

  static bool get _pilotEvidenceFresh {
    final sampledAt = _latestPilotRouteEvidenceAt;
    if (sampledAt == null) return false;
    final age = DateTime.now().difference(sampledAt);
    return !age.isNegative && age <= KingEvidenceFusionEngine.maxEvidenceAge;
  }

  static KingEvidenceFusionDecision? get latestPilotRouteEvidence =>
      _pilotEvidenceFresh ? _latestPilotRouteEvidence : null;
  static KingRouteStrategyPlan? get latestPilotRoutePlan =>
      _pilotEvidenceFresh ? _latestPilotRoutePlan : null;


  /// The single arbitration entry point for independent domestic/global
  /// reachability evidence. Route-specific ranking remains in its own engine.
  static KingEvidenceFusionDecision fuseRouteEvidence(
    Iterable<KingRouteEvidenceSample> samples, {
    DateTime? now,
  }) => KingEvidenceFusionEngine.evaluate(samples, now: now);


  /// Selects one route policy after evidence fusion. This does not claim
  /// tunnel health unless the same route has explicit real-traffic proof.
  static KingRouteStrategyPlan planRouteStrategy({
    required KingEvidenceFusionDecision evidence,
    KingRouteStrategyMode requestedMode = KingRouteStrategyMode.automatic,
    required int workerBudget,
    required bool generationCurrent,
    required bool zeroLeakPolicyReady,
  }) => KingUnifiedRouteStrategyEngine.evaluate(
    evidence: evidence,
    requestedMode: requestedMode,
    workerBudget: workerBudget,
    generationCurrent: generationCurrent,
    zeroLeakPolicyReady: zeroLeakPolicyReady,
  );

  static Map<String, Object?> snapshot() => <String, Object?>{
        'engineCount': engineCount,
        'engineIds': engineIds,
        'capabilities': capabilityIds,
        'pilotRouteEvidence': latestPilotRouteEvidence?.toMap(),
        'pilotRouteStrategy': latestPilotRoutePlan?.toMap(),
        'capabilityRegistry': KingCapabilityRegistry.snapshot(),
        'capabilityRuntime': capabilityRuntimeSnapshot(),
        'protocolAdapters': KingProtocolAdapterCatalog.snapshot(),
        'sixProtocolScaffold': KingSixProtocolCatalog.snapshot(),
        'capabilityRunScopes': Map<String, int>.unmodifiable(_capabilityGenerations),
        'activeCapabilityFlights': Map<String, int>.unmodifiable(_capabilityFlightTokens),
        'activeCapabilityFlightScopes': Map<String, String>.unmodifiable(_capabilityFlightScopes),
        'protocolConnection': <String, Object?>{
          'generation': _adapterGeneration,
          'activeAdapterId': _activeConnectionAdapter?.id,
          'connectingAdapterId': _connectingConnectionAdapter?.id,
          'connectInFlight': _adapterConnectFlight != null,
          'teardownFailed': _adapterTeardownFailed,
          'teardownFailedAdapterIds': _failedTeardownAdapters.keys.toList(growable: false),
          'teardownFailureKinds': Map<String, String>.unmodifiable(_adapterTeardownFailureKinds),
        },
        'hyperConnect': <String, Object?>{
          'kind': hyperConnectKind,
          'standbyTarget': KingHyperConnect.standbyTarget,
          'handoverMode': 'single_core_restart_fallback',
        },
      };

  static int _generation = 0;
  static int? _activeGeneration;
  static const String netMelliScanScope = 'net_melli_scan';
  static final Map<String, KingCapabilityHandler> _capabilityHandlers =
      <String, KingCapabilityHandler>{};
  static final Map<String, int> _capabilityGenerations = <String, int>{};
  static final Map<String, Future<Object?>> _capabilityFlights = <String, Future<Object?>>{};
  static final Map<String, int> _capabilityFlightTokens = <String, int>{};
  static final Map<String, String> _capabilityFlightScopes = <String, String>{};
  static final Map<String, Type> _capabilityFlightTypes = <String, Type>{};
  // Protocol fallback is state owned by this engine, never by a second coordinator.
  static int _adapterGeneration = 0;
  static KingConnectionAdapter? _activeConnectionAdapter;
  static KingConnectionAdapter? _connectingConnectionAdapter;
  static Future<void> _adapterTeardownBarrier = Future<void>.value();
  static Future<void>? _adapterDisconnectFlight;
  static Future<KingAutoSwitchResult>? _adapterConnectFlight;
  static int _adapterFlightGeneration = -1;
  static final Map<String, KingConnectionAdapter> _failedTeardownAdapters = {};
  static final Map<String, String> _adapterTeardownFailureKinds = {};
  static bool get _adapterTeardownFailed => _failedTeardownAdapters.isNotEmpty;

  static Future<bool> _teardownProtocolAdapter(KingConnectionAdapter adapter) async {
    final previous = _adapterTeardownBarrier;
    final teardown = previous.then<void>(
      (_) async { await adapter.disconnect(); },
      onError: (Object _, StackTrace __) async { await adapter.disconnect(); },
    );
    _adapterTeardownBarrier = teardown;
    try {
      await teardown;
      _failedTeardownAdapters.remove(adapter.id);
      _adapterTeardownFailureKinds.remove(adapter.id);
      return true;
    } catch (error) {
      _failedTeardownAdapters[adapter.id] = adapter;
      _adapterTeardownFailureKinds[adapter.id] = error.runtimeType.toString();
      return false;
    }
  }

  /// Scoped capability generations remain owned by this single lifecycle.
  static int beginCapabilityRun(String scope) {
    final key = scope.trim();
    if (key.isEmpty) throw ArgumentError.value(scope, 'scope', 'Scope must not be empty.');
    final next = (_capabilityGenerations[key] ?? 0) + 1;
    _capabilityGenerations[key] = next;
    return next;
  }
  static int capabilityRunToken(String scope) => _capabilityGenerations[scope.trim()] ?? 0;
  static bool isCapabilityRunCurrent(String scope, int token) => capabilityRunToken(scope) == token;
  static void cancelCapabilityRun(String scope) {
    final key = scope.trim();
    if (key.isNotEmpty) _capabilityGenerations[key] = capabilityRunToken(key) + 1;
  }

  /// Invalidates every scoped capability continuation at a connection boundary.
  /// Existing flights are not force-killed: their owners must unwind, and the
  /// shared scheduler prevents a replacement from overlapping stale work.
  static void _invalidateAllCapabilityRuns() {
    for (final scope in _capabilityGenerations.keys.toList(growable: false)) {
      _capabilityGenerations[scope] = (_capabilityGenerations[scope] ?? 0) + 1;
    }
  }

  /// Registers a real implementation behind a declared capability ID.
  /// Research-only catalog entries cannot be promoted into runtime by registration.
  static void registerCapabilityHandler(
    String capabilityId,
    KingCapabilityHandler handler,
  ) {
    final id = capabilityId.trim();
    final spec = KingCapabilityRegistry.find(id);
    if (spec == null) {
      throw ArgumentError.value(capabilityId, 'capabilityId', 'Unknown capability.');
    }
    if (spec.readiness == 'research_only') {
      throw StateError('Research-only capability "$id" is not runtime-registrable.');
    }
    if (_capabilityHandlers.containsKey(id)) {
      throw StateError('Capability "$id" already has a runtime handler.');
    }
    _capabilityHandlers[id] = handler;
  }

  /// Removes an implementation only after its work has left the shared scheduler.
  static bool unregisterCapabilityHandler(String capabilityId) {
    final id = capabilityId.trim();
    if (hasCapabilityFlight('capability:$id')) return false;
    return _capabilityHandlers.remove(id) != null;
  }

  /// Executes registered functionality through the single engine scheduler.
  /// Same-scope callers join one flight; different scopes serialize by capability.
  static Future<T> executeCapability<T>({
    required String capabilityId,
    required String scope,
    required Object? input,
  }) {
    final id = capabilityId.trim();
    final scopeKey = scope.trim();
    if (scopeKey.isEmpty) {
      throw ArgumentError.value(scope, 'scope', 'Scope must not be empty.');
    }
    final spec = KingCapabilityRegistry.find(id);
    if (spec == null) {
      throw ArgumentError.value(capabilityId, 'capabilityId', 'Unknown capability.');
    }
    if (spec.readiness == 'research_only') {
      throw StateError('Research-only capability "$id" cannot execute.');
    }
    final handler = _capabilityHandlers[id];
    if (handler == null) {
      throw StateError('Capability "$id" has no registered runtime implementation.');
    }
    return runCapabilityFlight<T>(
      key: 'capability:$id',
      scope: 'capability:$id:$scopeKey',
      run: (generation) async => await handler(input, generation) as T,
    );
  }

  /// Invalidates a scope. Handlers must check their generation before committing.
  static void cancelCapabilityExecution({
    required String capabilityId,
    required String scope,
  }) {
    final id = capabilityId.trim();
    final scopeKey = scope.trim();
    if (id.isEmpty || scopeKey.isEmpty) return;
    cancelCapabilityRun('capability:$id:$scopeKey');
  }

  static Map<String, Object?> capabilityRuntimeStatus(String capabilityId) {
    final id = capabilityId.trim();
    final spec = KingCapabilityRegistry.find(id);
    if (spec == null) {
      throw ArgumentError.value(capabilityId, 'capabilityId', 'Unknown capability.');
    }
    return <String, Object?>{
      'id': id,
      'readiness': spec.readiness,
      'registered': _capabilityHandlers.containsKey(id),
      'inFlight': hasCapabilityFlight('capability:$id'),
    };
  }

  static Map<String, Object?> capabilityRuntimeSnapshot() {
    final readiness = <String, int>{
      'foundation': 0,
      'adapter_required': 0,
      'research_only': 0,
    };
    var registered = 0;
    var active = 0;
    for (final spec in KingCapabilityRegistry.specs) {
      readiness[spec.readiness] = (readiness[spec.readiness] ?? 0) + 1;
      if (_capabilityHandlers.containsKey(spec.id)) registered++;
      if (hasCapabilityFlight('capability:${spec.id}')) active++;
    }
    return <String, Object?>{
      'registeredHandlers': registered,
      'activeFlights': active,
      'catalogReadiness': Map<String, int>.unmodifiable(readiness),
      'lifecycleOwner': id,
    };
  }

  static bool hasCapabilityFlight(String key) => _capabilityFlights.containsKey(key.trim());

  /// The single shared flight scheduler for capability work. Same-generation
  /// callers join one future; stale work must unwind before a replacement starts.
  static Future<T> runCapabilityFlight<T>({
    required String key,
    required String scope,
    required Future<T> Function(int generation) run,
  }) {
    final flightKey = key.trim();
    final flightScope = scope.trim();
    if (flightKey.isEmpty) throw ArgumentError.value(key, 'key', 'Flight key must not be empty.');
    if (flightScope.isEmpty) throw ArgumentError.value(scope, 'scope', 'Scope must not be empty.');
    final active = _capabilityFlights[flightKey];
    final activeToken = _capabilityFlightTokens[flightKey];
    if (active != null) {
      if (_capabilityFlightScopes[flightKey] == flightScope &&
          activeToken != null &&
          isCapabilityRunCurrent(flightScope, activeToken)) {
        if (_capabilityFlightTypes[flightKey] != T) {
          throw StateError(
            'Capability flight "$flightKey" is already active with a different result type.',
          );
        }
        return active as Future<T>;
      }
      return _awaitCapabilityFlightAndRestart<T>(flightKey, flightScope, active, run);
    }

    final generation = beginCapabilityRun(flightScope);
    // Future.sync converts a synchronous adapter exception into the same
    // tracked asynchronous failure path used for ordinary Future errors.
    final raw = Future<T>.sync(() => run(generation));
    late final Future<T> tracked;
    tracked = _trackCapabilityFlight<T>(
      flightKey, generation, raw, () => tracked,
    );
    _capabilityFlights[flightKey] = tracked;
    _capabilityFlightTokens[flightKey] = generation;
    _capabilityFlightScopes[flightKey] = flightScope;
    _capabilityFlightTypes[flightKey] = T;
    return tracked;
  }

  static Future<T> _trackCapabilityFlight<T>(
    String key,
    int generation,
    Future<T> raw,
    Future<T> Function() trackedRef,
  ) async {
    try {
      return await raw;
    } finally {
      if (_capabilityFlightTokens[key] == generation &&
          identical(_capabilityFlights[key], trackedRef())) {
        _capabilityFlights.remove(key);
        _capabilityFlightTokens.remove(key);
        _capabilityFlightScopes.remove(key);
        _capabilityFlightTypes.remove(key);
      }
    }
  }

  static Future<T> _awaitCapabilityFlightAndRestart<T>(
    String key,
    String scope,
    Future<Object?> active,
    Future<T> Function(int generation) run,
  ) async {
    try {
      await active;
    } catch (_) {
      // A failed stale flight must not prevent its replacement.
    }
    if (identical(_capabilityFlights[key], active)) {
      _capabilityFlights.remove(key);
      _capabilityFlightTokens.remove(key);
      _capabilityFlightScopes.remove(key);
      _capabilityFlightTypes.remove(key);
    }
    return runCapabilityFlight<T>(key: key, scope: scope, run: run);
  }

  /// Starts a new user-requested connection generation and invalidates stale work.
  static int beginRun() {
    ++_adapterGeneration;
    _invalidateAllCapabilityRuns();
    _generation++;
    _activeGeneration = _generation;
    return _generation;
  }

  /// Legacy/automatic paths may enter the same lifecycle without a UI tap.
  static int ensureRun() => _activeGeneration ?? beginRun();

  static bool isCurrent(int generation) =>
      generation == _generation && generation == _activeGeneration;

  /// Invalidates every scoped async continuation without touching the core.
  /// The caller remains responsible for stopping the native tunnel.
  static void cancelRun() {
    ++_adapterGeneration;
    _invalidateAllCapabilityRuns();
    _generation++;
    _activeGeneration = null;
  }

  static void completeRun(int generation) {
    if (isCurrent(generation)) _activeGeneration = null;
  }

  /// A conservative shared worker budget; callers may lower it under memory
  /// pressure, but no feature is allowed to create its own unbounded pool.
  static KingResourceBudget resourceBudget({
    int processors = 2,
    int memoryClassMb = 128,
    int availableMemoryMb = 0,
    int heapHeadroomMb = 0,
    int batteryPercent = 100,
    bool thermalRestricted = false,
    bool metered = false,
    bool userAllowedMeteredScan = false,
  }) => KingResourceBudget.calculate(
    processors: processors,
    memoryClassMb: memoryClassMb,
    availableMemoryMb: availableMemoryMb,
    heapHeadroomMb: heapHeadroomMb,
    batteryPercent: batteryPercent,
    thermalRestricted: thermalRestricted,
    metered: metered,
    userAllowedMeteredScan: userAllowedMeteredScan,
  );

  /// Caps a caller's requested fan-out by the single shared device budget.
  /// User preferences can lower concurrency, never bypass resource or consent policy.
  static int capWorkerRequest(int requestedWorkers, int sharedBudget) {
    final requested = requestedWorkers.clamp(1, 32).toInt();
    final budget = sharedBudget.clamp(1, 32).toInt();
    return requested < budget ? requested : budget;
  }

  static int workerBudget({
    int processors = 2,
    int memoryClassMb = 128,
    int availableMemoryMb = 0,
    int heapHeadroomMb = 0,
    int batteryPercent = 100,
    bool thermalRestricted = false,
    bool metered = false,
    bool userAllowedMeteredScan = false,
  }) => resourceBudget(
    processors: processors,
    memoryClassMb: memoryClassMb,
    availableMemoryMb: availableMemoryMb,
    heapHeadroomMb: heapHeadroomMb,
    batteryPercent: batteryPercent,
    thermalRestricted: thermalRestricted,
    metered: metered,
    userAllowedMeteredScan: userAllowedMeteredScan,
  ).maxWorkers;

  /// Protocol adapters are ordered here; they never create independent connection owners.
  static List<KingProtocolAdapterDescriptor> selectProtocolAdapters(
    Iterable<String> requestedIds, {Iterable<String>? availableIds}) {
    final requested = requestedIds.toSet();
    final available = (availableIds ?? requested).toSet();
    final selected = KingProtocolAdapterCatalog.selectable.where((adapter) =>
      requested.contains(adapter.id) && available.contains(adapter.id)).toList();
    selected.sort((a, b) => a.priority.compareTo(b.priority));
    return List<KingProtocolAdapterDescriptor>.unmodifiable(selected);
  }

  static List<KingConnectionAdapter> _orderedConnectionAdapters(
    Iterable<KingConnectionAdapter> adapters,
  ) {
    final byId = <String, KingConnectionAdapter>{};
    for (final adapter in adapters) {
      if (byId.containsKey(adapter.id)) {
        throw ArgumentError('Duplicate protocol adapter identifier: ${adapter.id}');
      }
      byId[adapter.id] = adapter;
    }
    return selectProtocolAdapters(byId.keys)
        .map((descriptor) => byId[descriptor.id]!)
        .toList(growable: false);
  }

  /// Ordered, evidence-gated protocol fallback under the single engine.
  /// Only adapters marked selectable by the canonical registry are attempted.
  static Future<KingAutoSwitchResult> connectProtocolAdapters({
    required Iterable<KingConnectionAdapter> adapters,
    bool replaceActive = false,
  }) {
    // Coalesce every connect request, including health verification of an
    // already-active tunnel. Otherwise duplicate UI/lifecycle calls could
    // independently probe, tear down, or replace the same core.
    final ordered = _orderedConnectionAdapters(adapters);
    final disconnecting = _adapterDisconnectFlight;
    if (disconnecting != null) {
      return _waitForDisconnectAndConnect(
        disconnecting, ordered, _adapterGeneration, replaceActive,
      );
    }
    final existing = _adapterConnectFlight;
    if (existing != null) {
      if (_adapterFlightGeneration == _adapterGeneration) return existing;
      // A cancelled/stale flight must fully unwind (including native TUN
      // teardown) before a replacement flight is allowed to start.
      return _waitForProtocolFlightAndReconnect(
        existing, ordered, _adapterGeneration, replaceActive,
      );
    }
    final token = ++_adapterGeneration;
    late final Future<KingAutoSwitchResult> future;
    future = _connectProtocolAdaptersInternal(
      token, ordered, replaceActive,
    ).whenComplete(() {
      if (identical(_adapterConnectFlight, future)) {
        _adapterConnectFlight = null;
        _adapterFlightGeneration = -1;
      }
    });
    _adapterConnectFlight = future;
    _adapterFlightGeneration = token;
    return future;
  }

  static Future<KingAutoSwitchResult> _waitForDisconnectAndConnect(
    Future<void> previous,
    List<KingConnectionAdapter> adapters,
    int requestedGeneration,
    bool replaceActive,
  ) async {
    try {
      await previous;
    } catch (error) {
      return KingAutoSwitchResult(
        connected: false, engine: null,
        detail: 'disconnect failed: ${error.runtimeType}',
      );
    }
    if (requestedGeneration != _adapterGeneration) {
      return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
    }
    if (_adapterTeardownFailed) {
      return const KingAutoSwitchResult(connected: false, engine: null, detail: 'teardown failed; reconnect halted');
    }
    return connectProtocolAdapters(
      adapters: adapters, replaceActive: replaceActive,
    );
  }

  static Future<KingAutoSwitchResult> _waitForProtocolFlightAndReconnect(
    Future<KingAutoSwitchResult> previous,
    List<KingConnectionAdapter> adapters,
    int requestedGeneration,
    bool replaceActive,
  ) async {
    try {
      await previous;
    } catch (_) {
      // The prior flight's teardown outcome is retained in the engine's
      // failure ledger and checked by the next internal connect attempt.
    }

    // An explicit disconnect or newer lifecycle transition while waiting must
    // cancel this queued reconnect. If another waiter already started the
    // current generation, join it rather than creating a second flight.
    if (_adapterGeneration != requestedGeneration) {
      final current = _adapterConnectFlight;
      if (current != null && _adapterFlightGeneration == _adapterGeneration) {
        return current;
      }
      return const KingAutoSwitchResult(
        connected: false, engine: null, detail: 'cancelled');
    }
    return connectProtocolAdapters(
      adapters: adapters, replaceActive: replaceActive,
    );
  }

  static Future<KingAutoSwitchResult> _connectProtocolAdaptersInternal(
    int token,
    List<KingConnectionAdapter> adapters,
    bool replaceActive,
  ) async {
    try { await _adapterTeardownBarrier; } catch (_) {}
    if (_adapterTeardownFailed) {
      return const KingAutoSwitchResult(connected: false, engine: null,
        detail: 'teardown failed; failover halted');
    }
    if (token != _adapterGeneration) {
      return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
    }

    // An active core is not healthy merely because it was healthy when first
    // promoted. Revalidate real tunnel traffic on every duplicate connect
    // request. A failed/throwing probe triggers serialized teardown before
    // any replacement is considered.
    final active = _activeConnectionAdapter;
    if (active != null) {
      var healthy = false;
      try {
        healthy = await active.verifyTraffic();
      } catch (_) {
        healthy = false;
      }
      if (token != _adapterGeneration ||
          !identical(_activeConnectionAdapter, active)) {
        return const KingAutoSwitchResult(
          connected: false, engine: null, detail: 'cancelled');
      }
      if (healthy && !replaceActive) {
        return KingAutoSwitchResult(
          connected: true, engine: active.id, detail: 'already active; tunnel health reverified');
      }
      // Server failover uses the same Xray core adapter with a new config.
      // Explicit replacement tears down the old config first, then starts the
      // requested one under this same lifecycle and teardown barrier.
      _activeConnectionAdapter = null;
      if (!await _teardownProtocolAdapter(active)) {
        return KingAutoSwitchResult(
          connected: false, engine: null,
          detail: 'active tunnel failed verification and teardown failed for ${active.id}');
      }
      if (token != _adapterGeneration) {
        return const KingAutoSwitchResult(
          connected: false, engine: null, detail: 'cancelled');
      }
    }

    for (final adapter in adapters) {
      if (token != _adapterGeneration) break;
      if (!adapter.available) continue;
      _connectingConnectionAdapter = adapter;
      KingEngineConnectResult start;
      try {
        start = await adapter.connect();
      } catch (_) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'teardown failed after connect error for ${adapter.id}');
        }
        continue;
      }
      if (token != _adapterGeneration) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'cancelled; teardown failed for ${adapter.id}');
        }
        return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
      }
      if (!start.started) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'teardown failed for ${adapter.id}');
        }
        continue;
      }
      var verified = start.trafficVerified;
      if (!verified) {
        try { verified = await adapter.verifyTraffic(); } catch (_) { verified = false; }
      }
      if (token != _adapterGeneration) {
        _connectingConnectionAdapter = null;
        if (!await _teardownProtocolAdapter(adapter)) {
          return KingAutoSwitchResult(connected: false, engine: null,
            detail: 'cancelled; teardown failed for ${adapter.id}');
        }
        return const KingAutoSwitchResult(connected: false, engine: null, detail: 'cancelled');
      }
      if (verified) {
        _connectingConnectionAdapter = null;
        _activeConnectionAdapter = adapter;
        return KingAutoSwitchResult(connected: true, engine: adapter.id, detail: start.detail);
      }
      _connectingConnectionAdapter = null;
      if (!await _teardownProtocolAdapter(adapter)) {
        return KingAutoSwitchResult(connected: false, engine: null,
          detail: 'teardown failed for ${adapter.id}');
      }
    }
    return const KingAutoSwitchResult(connected: false, engine: null,
      detail: 'no engine produced verified tunnel traffic');
  }

  static Future<void> disconnectProtocolAdapter() {
    final existing = _adapterDisconnectFlight;
    if (existing != null) {
      ++_adapterGeneration;
      return existing;
    }
    late final Future<void> flight;
    flight = _disconnectProtocolAdapterInternal().whenComplete(() {
      if (identical(_adapterDisconnectFlight, flight)) _adapterDisconnectFlight = null;
    });
    _adapterDisconnectFlight = flight;
    return flight;
  }

  static Future<void> _disconnectProtocolAdapterInternal() async {
    ++_adapterGeneration;
    // Invalidate and join any active startup/health flight before touching its
    // adapter. This prevents verifyTraffic() racing a native TUN teardown.
    final pending = _adapterConnectFlight;
    if (pending != null) {
      try { await pending; } catch (_) {}
    }
    final active = _activeConnectionAdapter;
    _activeConnectionAdapter = null;
    if (active != null && !await _teardownProtocolAdapter(active)) {
      throw StateError('Protocol adapter teardown failed for ${active.id}');
    }
    // Another concurrent disconnect may already have cleared the active
    // pointer while its native teardown is still running. Never report the
    // service disconnected until the shared teardown barrier has settled.
    try { await _adapterTeardownBarrier; } catch (_) {}
    for (final adapter in _failedTeardownAdapters.values.toList(growable: false)) {
      if (!await _teardownProtocolAdapter(adapter)) {
        throw StateError('Protocol adapter teardown retry failed for ${adapter.id}');
      }
    }
  }

  static Future<KingAutoSwitchResult> recoverProtocolAdapterFromTrafficFailure({
    required Iterable<KingConnectionAdapter> adapters,
  }) async {
    if (_activeConnectionAdapter != null) {
      try { await disconnectProtocolAdapter(); }
      catch (error) {
        return KingAutoSwitchResult(connected: false, engine: null,
          detail: 'recovery halted: teardown failed: $error');
      }
    }
    return connectProtocolAdapters(adapters: adapters);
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

  /// One trusted ranking entry point with genuinely separate route policies.
  /// Global mode sorts by fresh RTT/throughput/loss/jitter; Net Melli keeps
  /// the reliability-first adaptive comparator. Unknown/stale servers remain
  /// as fallbacks after measured global endpoints rather than being discarded.
  static List<Server> rankServersForPolicy(
    Iterable<Server> servers, {
    bool globalSpeedMode = false,
    Server? active,
    DateTime? now,
  }) {
    String identity(Server server) =>
        server.link.trim().isNotEmpty ? server.link.trim() : server.key;
    final unique = <String, Server>{};
    for (final server in servers) {
      final key = identity(server);
      if (key.isNotEmpty) unique.putIfAbsent(key, () => server);
    }
    final result = unique.values.toList(growable: true);
    result.sort((a, b) => globalSpeedMode
        ? KingGlobalSpeedScannerCapability.compare(a, b, now: now)
        : KingAdaptivePerformanceCapability.compare(a, b, now: now));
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

  static Future<KingServerTrustRepository>? _trustRepositoryFuture;

  /// The trust repository is lazy-loaded once and remains owned by the one engine.
  /// A transient storage/plugin initialization error is not cached forever.
  static Future<KingServerTrustRepository> get trustRepository async {
    final active = _trustRepositoryFuture;
    if (active != null) return active;
    final pending = KingServerTrustRepository.load();
    _trustRepositoryFuture = pending;
    try {
      return await pending;
    } catch (_) {
      if (identical(_trustRepositoryFuture, pending)) {
        _trustRepositoryFuture = null;
      }
      rethrow;
    }
  }

  /// Hashes server identity before persistence; raw links and credentials never
  /// become trust-ledger keys.
  static String serverTrustKey(Server server) {
    final identity = server.link.trim().isNotEmpty ? server.link.trim() : server.key;
    return sha256.convert(utf8.encode(identity)).toString();
  }

  /// Updates trust only after a real request was verified through the active
  /// tunnel. Core-start, permission, DNS-only and platform errors are not enough.
  static Future<bool> recordServerOutcome(
    Server server, {
    required bool realTunnelTrafficVerified,
    required bool success,
  }) async {
    if (!realTunnelTrafficVerified) return false;
    try {
      final repository = await trustRepository;
      if (!repository.persistenceHealthy) return false;
      final key = serverTrustKey(server);
      return success
          ? await repository.recordSuccess(key)
          : await repository.recordFailure(key);
    } catch (error, stack) {
      errJournalAdd(error, kind: 'TRUST-OUTCOME-RECORD', st: stack);
      return false;
    }
  }

  /// Trust-aware ranking entry point. Revoked/quarantined servers are excluded
  /// before adaptive ranking; the ordinary synchronous ranker stays available
  /// for callers that explicitly manage their own trust policy.
  static Future<List<Server>> rankTrustedServers(
    Iterable<Server> servers, {
    Server? active,
    Iterable<String> alwaysAllowServerKeys = const <String>[],
    DateTime? now,
    bool globalSpeedMode = false,
  }) async {
    final overrides = alwaysAllowServerKeys.toSet();
    late final KingServerTrustRepository repository;
    try {
      repository = await trustRepository;
    } catch (error, stack) {
      errJournalAdd(error, kind: 'TRUST-LEDGER-UNAVAILABLE', st: stack);
      final explicit = servers.where((server) => overrides.contains(server.key));
      final explicitActive = active != null && overrides.contains(active.key)
          ? active : null;
      return rankServersForPolicy(explicit, active: explicitActive, now: now, globalSpeedMode: globalSpeedMode);
    }
    bool allowed(Server server) => overrides.contains(server.key) ||
      (repository.persistenceHealthy &&
       repository.ledger.isTrusted(serverTrustKey(server), now: now));
    final eligible = servers.where(allowed).toList();
    final trustedActive = active != null && allowed(active) ? active : null;
    return rankServersForPolicy(eligible, active: trustedActive, now: now, globalSpeedMode: globalSpeedMode);
  }

  static bool zeroLeakRoutesReady({
    required bool ipv4DefaultRouteInstalled,
    required bool ipv6DefaultRouteInstalled,
  }) =>
      KingZeroLeakSecurityCapability.routePolicySatisfied(
        ipv4DefaultRouteInstalled: ipv4DefaultRouteInstalled,
        ipv6DefaultRouteInstalled: ipv6DefaultRouteInstalled,
      );
}
