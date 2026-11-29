/// KING VPN shared capability registry.
///
/// This is a policy/architecture layer, not proof that a transport is operational.
/// A capability may only be promoted when its required evidence is supplied.
enum KingCapabilityState {
  unavailable,
  planned,
  scaffolded,
  integrated,
  runtimeReady,
  tested,
  deviceVerified,
}

enum KingPlatform {
  android,
  ios,
  desktop,
  server,
}

enum KingEvidenceKind {
  sourceAudit,
  unitTest,
  integrationTest,
  androidInstrumentation,
  realDevice,
  realNetwork,
  securityReview,
  resourceReview,
}

class KingCapabilityEvidence {
  const KingCapabilityEvidence({
    required this.kind,
    required this.reference,
    required this.observedAt,
    this.notes = '',
  });

  final KingEvidenceKind kind;
  final String reference;
  final DateTime observedAt;
  final String notes;

  /// A non-empty locator only; callers must verify the referenced artifact.
  bool get hasReference => reference.trim().isNotEmpty;
}

class KingCapabilityDescriptor {
  KingCapabilityDescriptor({
    required this.id,
    required this.title,
    required this.state,
    Set<String> dependencies = const <String>{},
    Set<KingPlatform> platforms = const <KingPlatform>{KingPlatform.android},
    this.requiresServer = false,
    this.securityCritical = false,
    this.description = '',
    List<KingCapabilityEvidence> evidence = const [],
  })  : dependencies = Set<String>.unmodifiable(dependencies),
        platforms = Set<KingPlatform>.unmodifiable(platforms),
        evidence = List<KingCapabilityEvidence>.unmodifiable(evidence) {
    if (id.trim().isEmpty) {
      throw ArgumentError.value(id, 'id', 'must not be empty');
    }
    if (dependencies.contains(id)) {
      throw ArgumentError.value(id, 'dependencies', 'cannot depend on itself');
    }
  }

  final String id;
  final String title;
  final String description;
  final Set<String> dependencies;
  final Set<KingPlatform> platforms;
  final bool requiresServer;
  final bool securityCritical;
  final List<KingCapabilityEvidence> evidence;
  final KingCapabilityState state;

  /// Indicates that evidence locators were recorded, not that they were independently attested.
  bool get hasEvidenceReferences =>
      evidence.isNotEmpty && evidence.every((item) => item.hasReference);

  bool hasEvidence(KingEvidenceKind kind) =>
      evidence.any((item) => item.kind == kind && item.hasReference);

  KingCapabilityDescriptor copyWith({
    KingCapabilityState? state,
    List<KingCapabilityEvidence>? evidence,
  }) {
    return KingCapabilityDescriptor(
      id: id,
      title: title,
      description: description,
      dependencies: dependencies,
      platforms: platforms,
      requiresServer: requiresServer,
      securityCritical: securityCritical,
      state: state ?? this.state,
      evidence: evidence ?? this.evidence,
    );
  }
}

class KingCapabilityDecision {
  const KingCapabilityDecision({
    required this.allowed,
    required this.state,
    this.reasons = const <String>[],
  });

  final bool allowed;
  final KingCapabilityState state;
  final List<String> reasons;
}

/// Central source of truth for feature maturity and dependency gating.
///
/// Existing feature entries are deliberately marked [integrated], not
/// [tested] or [deviceVerified], until runtime evidence is attached.
class KingCapabilityRegistry {
  KingCapabilityRegistry._(Map<String, KingCapabilityDescriptor> entries)
      : _entries = entries;

  factory KingCapabilityRegistry.withProjectBaseline() {
    final entries = <KingCapabilityDescriptor>[
      _entry('xray', 'Xray core', KingCapabilityState.integrated),
      _entry('dns_doh', 'DNS / DoH', KingCapabilityState.integrated),
      _entry('tls_fragment', 'TLS fragmentation', KingCapabilityState.integrated),
      _entry('tls_fingerprint', 'TLS fingerprint selection',
          KingCapabilityState.integrated),
      _entry('ech', 'ECH configuration path', KingCapabilityState.integrated),
      _entry('tcp_fast_open', 'TCP Fast Open',
          KingCapabilityState.integrated),
      _entry('mux', 'Mux configuration', KingCapabilityState.integrated),
      _entry('ipv4_ipv6', 'IPv4 / IPv6 handling',
          KingCapabilityState.integrated),
      _entry('localhost_socks', 'Local SOCKS proxy',
          KingCapabilityState.integrated),
      _entry('localhost_http', 'Local HTTP proxy',
          KingCapabilityState.integrated),
      _entry('kill_switch', 'Kill switch policy',
          KingCapabilityState.integrated),
      _entry('lan_proxy', 'Authenticated LAN proxy sharing',
          KingCapabilityState.planned,
          dependencies: const {'localhost_socks'},
          securityCritical: true),
      _entry('per_app_routing', 'Android per-app VPN exclusions',
          KingCapabilityState.integrated,
          securityCritical: true),
      _entry('mtu_intelligence', 'MTU / PMTU intelligence',
          KingCapabilityState.planned,
          dependencies: const {'ipv4_ipv6'}),
      _entry('ddr_dns64', 'DDR and DNS64/NAT64 intelligence',
          KingCapabilityState.planned,
          dependencies: const {'dns_doh', 'ipv4_ipv6'}),
      _entry('masque', 'MASQUE transport',
          KingCapabilityState.planned,
          requiresServer: true),
      _entry('tor_transport', 'Tor transport engine',
          KingCapabilityState.planned),
      _entry('multipath_quic', 'Multipath QUIC intelligence',
          KingCapabilityState.planned,
          requiresServer: true),
      _entry('dpi_research_lab', 'Isolated DPI research lab',
          KingCapabilityState.planned),
    ];
    return KingCapabilityRegistry._({
      for (final entry in entries) entry.id: entry,
    });
  }

  final Map<String, KingCapabilityDescriptor> _entries;

  List<KingCapabilityDescriptor> get all => List.unmodifiable(
        _entries.values.toList()
          ..sort((a, b) => a.id.compareTo(b.id)),
      );

  KingCapabilityDescriptor? operator [](String id) => _entries[id];

  void register(KingCapabilityDescriptor descriptor) {
    if (_entries.containsKey(descriptor.id)) {
      throw StateError('Capability already registered: ${descriptor.id}');
    }
    if (descriptor.state.index >= KingCapabilityState.runtimeReady.index) {
      throw StateError(
        'New capabilities must be registered below runtime-ready and promoted with evidence',
      );
    }
    _entries[descriptor.id] = descriptor;
  }

  /// Determines whether a capability may be enabled for this platform.
  /// This checks declared prerequisites only; it does not claim network success.
  KingCapabilityDecision evaluate(
    String id, {
    required KingPlatform platform,
    bool serverConfigured = false,
  }) {
    final item = _entries[id];
    if (item == null) {
      return const KingCapabilityDecision(
        allowed: false,
        state: KingCapabilityState.unavailable,
        reasons: ['Unknown capability'],
      );
    }

    final reasons = <String>[];
    if (!item.platforms.contains(platform)) {
      reasons.add('Unsupported platform: ${platform.name}');
    }
    if (item.requiresServer && !serverConfigured) {
      reasons.add('A compatible server endpoint is required');
    }
    for (final dependency in item.dependencies) {
      final prerequisite = _entries[dependency];
      if (prerequisite == null ||
          prerequisite.state.index <
              KingCapabilityState.runtimeReady.index) {
        reasons.add('Prerequisite is not runtime-ready: $dependency');
      }
    }
    if (item.state == KingCapabilityState.unavailable) {
      reasons.add('Capability is marked unavailable');
    } else if (item.state.index < KingCapabilityState.runtimeReady.index) {
      reasons.add('Capability has not reached runtime-ready maturity');
    }

    return KingCapabilityDecision(
      allowed: reasons.isEmpty,
      state: item.state,
      reasons: List.unmodifiable(reasons),
    );
  }

  /// Adds auditable evidence. Maturity promotion is intentionally explicit.
  ///
  /// [tested] requires unit or integration test evidence.
  /// [deviceVerified] requires real-device, real-network and security evidence.
  void recordEvidence(String id, KingCapabilityEvidence evidence) {
    final current = _entries[id];
    if (current == null) {
      throw StateError('Unknown capability: $id');
    }
    if (!evidence.hasReference) {
      throw ArgumentError('Evidence must include a non-empty reference');
    }
    _entries[id] = current.copyWith(
      evidence: [...current.evidence, evidence],
    );
  }

  void promote(String id, KingCapabilityState target) {
    final current = _entries[id];
    if (current == null) {
      throw StateError('Unknown capability: $id');
    }
    if (target.index < current.state.index) {
      throw StateError('Capability state cannot move backwards');
    }

    final evidence = current.evidence;
    bool has(KingEvidenceKind kind) =>
        evidence.any((item) => item.kind == kind && item.hasReference);

    if (target.index >= KingCapabilityState.runtimeReady.index &&
        current.state.index < KingCapabilityState.integrated.index) {
      throw StateError('Capability must be integrated before runtime-ready');
    }
    if (target.index >= KingCapabilityState.tested.index &&
        current.state.index < KingCapabilityState.runtimeReady.index) {
      throw StateError('Capability must be runtime-ready before marking tested');
    }
    if (target == KingCapabilityState.deviceVerified &&
        current.state != KingCapabilityState.tested) {
      throw StateError('Capability must be tested before device verification');
    }
    if (target.index >= KingCapabilityState.runtimeReady.index) {
      for (final dependency in current.dependencies) {
        final prerequisite = _entries[dependency];
        if (prerequisite == null ||
            prerequisite.state.index <
                KingCapabilityState.runtimeReady.index) {
          throw StateError(
            'Prerequisite must be runtime-ready before promoting $id: $dependency',
          );
        }
      }
    }
    if (target.index >= KingCapabilityState.runtimeReady.index &&
        !(has(KingEvidenceKind.sourceAudit) &&
            has(KingEvidenceKind.integrationTest))) {
      throw StateError(
        'Runtime-ready requires source-audit and integration-test evidence',
      );
    }
    if (target.index >= KingCapabilityState.tested.index &&
        !(has(KingEvidenceKind.unitTest) ||
            has(KingEvidenceKind.integrationTest))) {
      throw StateError('Test evidence is required before marking tested');
    }
    if (target.index >= KingCapabilityState.runtimeReady.index &&
        current.securityCritical &&
        !has(KingEvidenceKind.securityReview)) {
      throw StateError(
        'Security-critical capability requires security-review evidence',
      );
    }
    if (target == KingCapabilityState.deviceVerified &&
        !(has(KingEvidenceKind.realDevice) &&
            has(KingEvidenceKind.realNetwork) &&
            has(KingEvidenceKind.securityReview) &&
            has(KingEvidenceKind.resourceReview))) {
      throw StateError(
        'Device verification requires real-device, real-network, '
        'security and resource evidence',
      );
    }
    _entries[id] = current.copyWith(state: target);
  }

  static KingCapabilityDescriptor _entry(
    String id,
    String title,
    KingCapabilityState state, {
    Set<String> dependencies = const <String>{},
    bool requiresServer = false,
    bool securityCritical = false,
  }) {
    return KingCapabilityDescriptor(
      id: id,
      title: title,
      state: state,
      dependencies: dependencies,
      requiresServer: requiresServer,
      securityCritical: securityCritical,
    );
  }
}
