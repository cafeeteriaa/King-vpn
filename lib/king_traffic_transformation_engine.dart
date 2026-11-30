/// KING VPN traffic-transformation capability model.
///
/// This file is deliberately a policy/negotiation layer, not a packet
/// interceptor. A transformation is executable only when the selected native
/// core explicitly advertises its capability. The planner never reports a
/// transformation as applied merely because it was requested.
enum KingTrafficTransformKind {
  tcpFragmentation,
  tlsClientHelloFragmentation,
  httpHeaderFragmentation,
  packetPadding,
  packetTiming,
  mtuAdaptation,
  mssClamping,
  tlsFingerprintSelection,
  echPassthrough,
  domainFronting,
  protocolMimicry,
  udpEncapsulation,
  congestionAdaptation,
}

enum KingTransformTransport { tcp, tls, http, udp, quic, any }

enum KingTransformRisk { low, moderate, high }

class KingTrafficTransformDescriptor {
  const KingTrafficTransformDescriptor({
    required this.id,
    required this.kind,
    required this.transports,
    required this.requiredNativeCapabilities,
    required this.risk,
    required this.description,
    this.requiresExplicitEndpointSupport = false,
  });

  final String id;
  final KingTrafficTransformKind kind;
  final Set<KingTransformTransport> transports;
  final Set<String> requiredNativeCapabilities;
  final KingTransformRisk risk;
  final String description;
  final bool requiresExplicitEndpointSupport;
}

/// Canonical catalog: all known transforms remain discoverable even when a
/// particular core, OS version, or endpoint cannot execute them.
class KingTrafficTransformCatalog {
  KingTrafficTransformCatalog._();

  static const List<KingTrafficTransformDescriptor> all = [
    KingTrafficTransformDescriptor(
      id: 'tcp_fragmentation',
      kind: KingTrafficTransformKind.tcpFragmentation,
      transports: {KingTransformTransport.tcp, KingTransformTransport.tls, KingTransformTransport.http},
      requiredNativeCapabilities: {'tcp_segment_control'},
      risk: KingTransformRisk.moderate,
      description: 'Split TCP application writes at the native transport boundary.',
    ),
    KingTrafficTransformDescriptor(
      id: 'tls_client_hello_fragmentation',
      kind: KingTrafficTransformKind.tlsClientHelloFragmentation,
      transports: {KingTransformTransport.tls, KingTransformTransport.tcp},
      requiredNativeCapabilities: {'tls_client_hello_fragmentation'},
      risk: KingTransformRisk.moderate,
      description: 'Fragment the TLS ClientHello before encryption at a TLS-aware core.',
    ),
    KingTrafficTransformDescriptor(
      id: 'http_header_fragmentation',
      kind: KingTrafficTransformKind.httpHeaderFragmentation,
      transports: {KingTransformTransport.http, KingTransformTransport.tcp},
      requiredNativeCapabilities: {'http_header_write_control'},
      risk: KingTransformRisk.moderate,
      description: 'Control HTTP header write boundaries without changing header semantics.',
    ),
    KingTrafficTransformDescriptor(
      id: 'packet_padding',
      kind: KingTrafficTransformKind.packetPadding,
      transports: {KingTransformTransport.tcp, KingTransformTransport.udp, KingTransformTransport.quic},
      requiredNativeCapabilities: {'transport_padding'},
      risk: KingTransformRisk.low,
      description: 'Apply protocol-valid padding within negotiated transport limits.',
    ),
    KingTrafficTransformDescriptor(
      id: 'packet_timing',
      kind: KingTrafficTransformKind.packetTiming,
      transports: {KingTransformTransport.tcp, KingTransformTransport.udp, KingTransformTransport.quic},
      requiredNativeCapabilities: {'packet_pacing'},
      risk: KingTransformRisk.low,
      description: 'Apply bounded pacing while preserving congestion and latency controls.',
    ),
    KingTrafficTransformDescriptor(
      id: 'mtu_adaptation',
      kind: KingTrafficTransformKind.mtuAdaptation,
      transports: {KingTransformTransport.any},
      requiredNativeCapabilities: {'path_mtu_discovery', 'tun_mtu_control'},
      risk: KingTransformRisk.low,
      description: 'Adapt path MTU from measured path evidence.',
    ),
    KingTrafficTransformDescriptor(
      id: 'mss_clamping',
      kind: KingTrafficTransformKind.mssClamping,
      transports: {KingTransformTransport.tcp},
      requiredNativeCapabilities: {'tcp_mss_clamping'},
      risk: KingTransformRisk.low,
      description: 'Clamp TCP MSS consistently with the effective path MTU.',
    ),
    KingTrafficTransformDescriptor(
      id: 'tls_fingerprint_selection',
      kind: KingTrafficTransformKind.tlsFingerprintSelection,
      transports: {KingTransformTransport.tls},
      requiredNativeCapabilities: {'tls_fingerprint_profiles'},
      risk: KingTransformRisk.moderate,
      description: 'Select a supported TLS ClientHello profile at the TLS implementation.',
    ),
    KingTrafficTransformDescriptor(
      id: 'ech_passthrough',
      kind: KingTrafficTransformKind.echPassthrough,
      transports: {KingTransformTransport.tls},
      requiredNativeCapabilities: {'ech_client_support'},
      risk: KingTransformRisk.low,
      description: 'Preserve and use ECH only when the client and endpoint negotiate it.',
      requiresExplicitEndpointSupport: true,
    ),
    KingTrafficTransformDescriptor(
      id: 'domain_fronting',
      kind: KingTrafficTransformKind.domainFronting,
      transports: {KingTransformTransport.tls, KingTransformTransport.http},
      requiredNativeCapabilities: {'explicit_fronting_route'},
      risk: KingTransformRisk.high,
      description: 'Use only an explicitly configured, provider-authorized fronting route.',
      requiresExplicitEndpointSupport: true,
    ),
    KingTrafficTransformDescriptor(
      id: 'protocol_mimicry',
      kind: KingTrafficTransformKind.protocolMimicry,
      transports: {KingTransformTransport.tcp, KingTransformTransport.tls, KingTransformTransport.udp, KingTransformTransport.quic},
      requiredNativeCapabilities: {'protocol_mimicry_profiles'},
      risk: KingTransformRisk.high,
      description: 'Use a core-native, protocol-valid compatibility profile.',
    ),
    KingTrafficTransformDescriptor(
      id: 'udp_encapsulation',
      kind: KingTrafficTransformKind.udpEncapsulation,
      transports: {KingTransformTransport.udp, KingTransformTransport.quic},
      requiredNativeCapabilities: {'udp_encapsulation'},
      risk: KingTransformRisk.moderate,
      description: 'Encapsulate UDP only when the selected core and remote endpoint support it.',
      requiresExplicitEndpointSupport: true,
    ),
    KingTrafficTransformDescriptor(
      id: 'congestion_adaptation',
      kind: KingTrafficTransformKind.congestionAdaptation,
      transports: {KingTransformTransport.tcp, KingTransformTransport.udp, KingTransformTransport.quic},
      requiredNativeCapabilities: {'congestion_control_profiles'},
      risk: KingTransformRisk.low,
      description: 'Select a congestion profile using measured loss, RTT and throughput.',
    ),
  ];

  static KingTrafficTransformDescriptor? find(String id) {
    for (final item in all) {
      if (item.id == id) return item;
    }
    return null;
  }

  static List<String> validate() {
    final errors = <String>[];
    final ids = <String>{};
    for (final item in all) {
      if (!ids.add(item.id)) errors.add('duplicate_transform:${item.id}');
      if (item.id.trim().isEmpty ||
          item.requiredNativeCapabilities.isEmpty ||
          item.transports.isEmpty ||
          item.description.trim().isEmpty) {
        errors.add('invalid_transform_descriptor:${item.id}');
      }
    }
    return List<String>.unmodifiable(errors);
  }
}

class KingTrafficTransformRequest {
  const KingTrafficTransformRequest({
    required this.enabled,
    this.required = const <String>{},
    this.optional = const <String>{},
    this.transport = KingTransformTransport.any,
    this.endpointSupports = const <String>{},
    this.allowHighRisk = false,
  });

  final bool enabled;
  final Set<String> required;
  final Set<String> optional;
  final KingTransformTransport transport;
  final Set<String> endpointSupports;
  final bool allowHighRisk;
}

class KingTrafficTransformDecision {
  const KingTrafficTransformDecision({
    required this.accepted,
    required this.missingRequired,
    required this.unavailableOptional,
    required this.rejected,
    required this.nativeCapabilities,
  });

  final Set<String> accepted;
  final Set<String> missingRequired;
  final Set<String> unavailableOptional;
  final Map<String, String> rejected;
  final Set<String> nativeCapabilities;

  bool get canProceed => missingRequired.isEmpty && rejected.isEmpty;

  Map<String, Object?> toMap() => {
    'canProceed': canProceed,
    'accepted': accepted.toList()..sort(),
    'missingRequired': missingRequired.toList()..sort(),
    'unavailableOptional': unavailableOptional.toList()..sort(),
    'rejected': rejected,
    'nativeCapabilities': nativeCapabilities.toList()..sort(),
    'applied': const <String>[],
    'applicationRequiresNativeAcknowledgement': true,
  };
}

/// Negotiates requested transformations against live native-core and
/// endpoint capabilities. This layer cannot forge native support.
class KingTrafficTransformationEngine {
  KingTrafficTransformationEngine._();

  static KingTrafficTransformDecision negotiate({
    required KingTrafficTransformRequest request,
    required Set<String> nativeCapabilities,
  }) {
    final required = request.required.difference(request.optional);
    final optional = request.optional.difference(required);
    final accepted = <String>{};
    final missing = <String>{};
    final unavailable = <String>{};
    final rejected = <String, String>{};

    if (!request.enabled) {
      return KingTrafficTransformDecision(
        accepted: const <String>{},
        missingRequired: const <String>{},
        unavailableOptional: const <String>{},
        rejected: const <String, String>{},
        nativeCapabilities: Set<String>.unmodifiable(nativeCapabilities),
      );
    }

    for (final id in {...required, ...optional}) {
      final descriptor = KingTrafficTransformCatalog.find(id);
      if (descriptor == null) {
        if (required.contains(id)) {
          missing.add(id);
        } else {
          unavailable.add(id);
        }
        continue;
      }
      String? reason;
      if (request.transport != KingTransformTransport.any &&
          !descriptor.transports.contains(KingTransformTransport.any) &&
          !descriptor.transports.contains(request.transport)) {
        reason = 'transport_incompatible';
      } else if (descriptor.risk == KingTransformRisk.high &&
          !request.allowHighRisk) {
        reason = 'high_risk_requires_explicit_opt_in';
      } else if (descriptor.requiresExplicitEndpointSupport &&
          !request.endpointSupports.contains(id)) {
        reason = 'endpoint_support_not_confirmed';
      } else if (!nativeCapabilities.containsAll(
          descriptor.requiredNativeCapabilities)) {
        reason = 'native_core_capability_missing';
      }

      if (reason != null) {
        if (required.contains(id)) {
          missing.add(id);
          rejected[id] = reason;
        } else {
          unavailable.add(id);
        }
      } else {
        accepted.add(id);
      }
    }

    return KingTrafficTransformDecision(
      accepted: Set<String>.unmodifiable(accepted),
      missingRequired: Set<String>.unmodifiable(missing),
      unavailableOptional: Set<String>.unmodifiable(unavailable),
      rejected: Map<String, String>.unmodifiable(rejected),
      nativeCapabilities: Set<String>.unmodifiable(nativeCapabilities),
    );
  }
}
