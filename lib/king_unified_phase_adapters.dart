import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'king_capability_registry.dart';
import 'king_dpi_chain.dart';
import 'king_network_engines.dart';
import 'king_unified_network_engine.dart';
import 'prefs_store.dart';

class KingStunProbeResult {
  const KingStunProbeResult({
    required this.server,
    required this.port,
    required this.transactionId,
    this.mappedAddress,
    this.mappedPort,
  });
  final String server;
  final int port;
  final String transactionId;
  final String? mappedAddress;
  final int? mappedPort;
  Map<String, Object?> toJson() => <String, Object?>{
    'server': server, 'port': port, 'transaction_id': transactionId,
    'mapped_address': mappedAddress, 'mapped_port': mappedPort,
  };
}

/// One bounded RFC 5389 Binding request per explicitly configured STUN target.
class KingStunDatagramProbe {
  static const int _magicCookie = 0x2112A442;

  static Future<KingStunProbeResult?> probe({
    required String host,
    required int port,
    Duration timeout = const Duration(seconds: 3),
  }) async {
    RawDatagramSocket? socket;
    StreamSubscription<RawSocketEvent>? subscription;
    try {
      final addresses = await InternetAddress.lookup(
        host, type: InternetAddressType.IPv4,
      ).timeout(timeout);
      if (addresses.isEmpty) return null;
      final target = addresses.first;
      final bound = await RawDatagramSocket.bind(
        InternetAddress.anyIPv4, 0,
      ).timeout(timeout);
      socket = bound;
      final transaction = List<int>.generate(
        12, (_) => Random.secure().nextInt(256),
      );
      final packet = Uint8List(20);
      final view = ByteData.sublistView(packet);
      view.setUint16(0, 0x0001, Endian.big);
      view.setUint16(2, 0, Endian.big);
      view.setUint32(4, _magicCookie, Endian.big);
      packet.setRange(8, 20, transaction);
      final completer = Completer<KingStunProbeResult?>();
      subscription = bound.listen((event) {
        if (event != RawSocketEvent.read) return;
        final datagram = bound.receive();
        if (datagram == null || datagram.address.address != target.address ||
            datagram.port != port) return;
        final parsed = parseBindingResponse(
          datagram.data,
          transactionId: transaction,
          server: host,
          port: port,
        );
        if (parsed != null && !completer.isCompleted) completer.complete(parsed);
      });
      bound.send(packet, target, port);
      return await completer.future.timeout(timeout);
    } catch (_) {
      return null;
    } finally {
      await subscription?.cancel();
      socket?.close();
    }
  }

  static KingStunProbeResult? parseBindingResponse(
    Uint8List bytes, {
    required List<int> transactionId,
    required String server,
    required int port,
  }) {
    if (bytes.length < 20 || transactionId.length != 12) return null;
    final view = ByteData.sublistView(bytes);
    if (view.getUint16(0, Endian.big) != 0x0101 ||
        view.getUint32(4, Endian.big) != _magicCookie) return null;
    for (var i = 0; i < 12; i++) {
      if (bytes[8 + i] != transactionId[i]) return null;
    }
    final messageEnd = min(bytes.length, 20 + view.getUint16(2, Endian.big));
    var offset = 20;
    String? mappedAddress;
    int? mappedPort;
    while (offset + 4 <= messageEnd) {
      final type = view.getUint16(offset, Endian.big);
      final length = view.getUint16(offset + 2, Endian.big);
      final value = offset + 4;
      if (value + length > messageEnd) return null;
      if ((type == 0x0020 || type == 0x0001) && length >= 8) {
        final family = bytes[value + 1];
        if (family == 0x01 && length >= 8) {
          final xor = type == 0x0020;
          mappedPort = view.getUint16(value + 2, Endian.big) ^ (xor ? 0x2112 : 0);
          const cookie = <int>[0x21, 0x12, 0xA4, 0x42];
          final octets = <int>[];
          for (var i = 0; i < 4; i++) {
            octets.add(bytes[value + 4 + i] ^ (xor ? cookie[i] : 0));
          }
          mappedAddress = octets.join('.');
        }
      }
      offset = value + ((length + 3) & ~3);
    }
    return KingStunProbeResult(
      server: server,
      port: port,
      transactionId: transactionId.map((v) => v.toRadixString(16).padLeft(2, '0')).join(),
      mappedAddress: mappedAddress,
      mappedPort: mappedPort,
    );
  }
}

class KingUdpServicePhaseAdapter implements KingNetworkPhaseAdapter {
  const KingUdpServicePhaseAdapter({
    this.targets = const <(String, int)>[
      ('stun.cloudflare.com', 3478),
      ('stun.l.google.com', 19302),
    ],
  });
  final List<(String, int)> targets;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.udpPortIntelligence;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    if (!context.request.tunnelDownConfirmed) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'UDP underlay probes require a confirmed tunnel-down state',
      );
    }
    final dns = context.previousResults[KingNetworkPhase.dnsIntelligence];
    final dnsRaw = dns?.evidence.metadata['resolver_hits'];
    final dnsCount = dnsRaw is List ? dnsRaw.length : 0;
    final results = <KingStunProbeResult>[];
    for (final target in targets) {
      context.cancellation.throwIfCancelled();
      final result = await KingStunDatagramProbe.probe(host: target.$1, port: target.$2);
      if (result != null) results.add(result);
    }
    context.cancellation.throwIfCancelled();
    final success = dnsCount > 0 || results.isNotEmpty;
    return KingNetworkPhaseResult(
      phase: phase,
      status: success ? KingNetworkPhaseStatus.completed : KingNetworkPhaseStatus.partial,
      detail: success
          ? 'UDP evidence collected from DNS/53 and/or explicit STUN binding services'
          : 'No validated UDP response was observed from configured services',
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(),
        confidence: ((dnsCount > 0 ? 0.5 : 0) + min(results.length, 2) * 0.25).clamp(0.0, 1.0).toDouble(),
        realTrafficVerified: false,
        metadata: <String, Object?>{
          'dns_udp_53_resolvers': dnsCount,
          'stun_responses': results.map((item) => item.toJson()).toList(growable: false),
          'tested_services': targets.map((item) => <String, Object?>{'host': item.$1, 'port': item.$2}).toList(growable: false),
          'probe_scope': 'explicit_service_allowlist_only',
        },
      ),
    );
  }
}

class KingNatCdnPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingNatCdnPhaseAdapter({
    this.policyHosts = const <KingNetworkPolicy, List<String>>{
      KingNetworkPolicy.netMelli: <String>['www.aparat.com', 'www.digikala.com', 'www.cloudflare.com'],
      KingNetworkPolicy.globalInternet: <String>['www.cloudflare.com', 'www.google.com', 'www.wikipedia.org'],
    },
    this.timeout = const Duration(seconds: 4),
  });
  final Map<KingNetworkPolicy, List<String>> policyHosts;
  final Duration timeout;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.natCdnIntelligence;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    if (!context.request.tunnelDownConfirmed) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'NAT/CDN underlay analysis requires a confirmed tunnel-down state',
      );
    }
    final hosts = (policyHosts[context.request.policy] ?? const <String>[])
        .map((host) => host.trim().toLowerCase())
        .where((host) => host.isNotEmpty && host.contains('.') && !host.contains('/'))
        .toSet().toList(growable: false);
    if (hosts.isEmpty) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'No policy-specific CDN host allowlist is configured',
      );
    }
    final client = HttpClient()..connectionTimeout = timeout;
    final observations = <Map<String, Object?>>[];
    try {
      for (final host in hosts) {
        context.cancellation.throwIfCancelled();
        final watch = Stopwatch()..start();
        List<InternetAddress> addresses = const <InternetAddress>[];
        try { addresses = await InternetAddress.lookup(host).timeout(timeout); } catch (_) {}
        var statusCode = 0;
        var server = '', via = '', cache = '', cloudflareRay = '';
        String? failure;
        try {
          final path = host.contains('cloudflare.com') ? '/cdn-cgi/trace' : '/';
          final request = await client.openUrl('HEAD', Uri.https(host, path)).timeout(timeout);
          request.followRedirects = false;
          request.persistentConnection = false;
          final response = await request.close().timeout(timeout);
          statusCode = response.statusCode;
          server = response.headers.value(HttpHeaders.serverHeader) ?? '';
          via = response.headers.value('via') ?? '';
          cache = response.headers.value('x-cache') ?? '';
          cloudflareRay = response.headers.value('cf-ray') ?? '';
          await response.drain<void>().timeout(timeout);
        } catch (error) { failure = error.runtimeType.toString(); }
        watch.stop();
        final marker = <String>[server, via, cache, cloudflareRay].join(' ').toLowerCase();
        final cdnMarker = marker.contains('cloudflare') || marker.contains('cf-ray') ||
            marker.contains('cache') || marker.contains('varnish') || marker.contains('akamai');
        observations.add(<String, Object?>{
          'host': host,
          'resolved_addresses': addresses.map((a) => a.address).toSet().toList(growable: false),
          'http_status': statusCode,
          'latency_ms': watch.elapsedMilliseconds,
          'server_header': server,
          'via_header': via,
          'cache_header': cache,
          'cdn_marker_observed': cdnMarker,
          'failure_class': failure,
        });
      }
    } finally {
      client.close(force: true);
    }
    final reachable = observations.where((item) {
      final status = item['http_status'] as int;
      return status >= 200 && status < 500;
    }).length;
    final udp = context.previousResults[KingNetworkPhase.udpPortIntelligence];
    final stunRaw = udp?.evidence.metadata['stun_responses'];
    final stun = stunRaw is List ? stunRaw.whereType<Map>().toList(growable: false) : const <Map>[];
    final mappedAddress = stun.map((item) => item['mapped_address']?.toString() ?? '')
        .firstWhere((value) => value.isNotEmpty, orElse: () => '');
    final localAddresses = <String>{};
    try {
      for (final interface in await NetworkInterface.list(includeLoopback: false)) {
        for (final address in interface.addresses) {
          localAddresses.add(address.address);
        }
      }
    } catch (_) {}
    final mappingDiffers = mappedAddress.isNotEmpty && !localAddresses.contains(mappedAddress);
    final hasDns = observations.any((item) => (item['resolved_addresses'] as List).isNotEmpty);
    final complete = reachable > 0 && mappedAddress.isNotEmpty;
    return KingNetworkPhaseResult(
      phase: phase,
      status: complete ? KingNetworkPhaseStatus.completed : KingNetworkPhaseStatus.partial,
      detail: complete
          ? 'HTTPS/CDN headers and STUN mapped-address evidence collected; exact NAT type is not inferred'
          : 'CDN/HTTPS evidence collected; NAT mapping evidence remains incomplete',
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(),
        confidence: hosts.isEmpty ? 0 : reachable / hosts.length,
        realTrafficVerified: false,
        metadata: <String, Object?>{
          'host_observations': observations,
          'reachable_https_hosts': reachable,
          'cdn_markers': observations.where((item) => item['cdn_marker_observed'] == true)
              .map((item) => item['host']).toList(growable: false),
          'stun_mapped_address': mappedAddress.isEmpty ? null : mappedAddress,
          'mapping_differs_from_local_interface': mappedAddress.isEmpty ? null : mappingDiffers,
          'nat_classification': mappedAddress.isEmpty ? 'unavailable' : 'mapping_observed_type_not_determined',
          'dns_observed': hasDns,
          'probe_scope': 'fixed_policy_host_allowlist_and_stun_services',
        },
      ),
    );
  }
}

class KingCamouflageDiscoveryPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingCamouflageDiscoveryPhaseAdapter();
  @override
  KingNetworkPhase get phase => KingNetworkPhase.camouflageDiscovery;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    final sni = context.previousResults[KingNetworkPhase.sniIntelligence];
    final tls = context.previousResults[KingNetworkPhase.tlsAlpnIntelligence];
    final sniMetadata = sni?.evidence.metadata ?? const <String, Object?>{};
    final tlsMetadata = tls?.evidence.metadata ?? const <String, Object?>{};
    final hits = sniMetadata['sni_hits'];
    final alpn = tlsMetadata['negotiated_alpn'];
    final hasSni = hits is List && hits.isNotEmpty;
    final hasAlpn = alpn is List && alpn.isNotEmpty;
    if (!hasSni && !hasAlpn) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'No certificate-validated SNI/TLS/ALPN observations are available to analyze',
      );
    }
    return KingNetworkPhaseResult(
      phase: phase,
      status: hasSni && hasAlpn ? KingNetworkPhaseStatus.completed : KingNetworkPhaseStatus.partial,
      detail: 'Negotiated TLS metadata analyzed; raw packet-level ClientHello fingerprint is not exposed',
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(),
        confidence: (hasSni ? 0.5 : 0) + (hasAlpn ? 0.5 : 0),
        realTrafficVerified: false,
        metadata: <String, Object?>{
          'sni_observations': hits ?? const <Object?>[],
          'negotiated_alpn': alpn ?? const <Object?>[],
          'fingerprint_source': 'certificate_validated_tls_negotiation',
          'raw_client_hello_available': false,
          'traffic_transformation_scope': 'app_owned_tunnel_profiles_only',
        },
      ),
    );
  }
}

/// Allows the DPI chain to perform its own profile-bound runtime and
/// traffic verification when protocol inventory is eligible but not yet
/// profile-validated. PARTIAL is never promoted to COMPLETED here.
bool kingProtocolTransportEligibleForDpiRuntimeVerification({
  required KingNetworkPhaseResult? result,
  required String expectedCoreId,
  required String expectedProtocolId,
  required String expectedRuntimeAdapterId,
  required String expectedRuntimeGroup,
}) {
  if (result == null ||
      result.phase != KingNetworkPhase.protocolTransportIntelligence ||
      (result.status != KingNetworkPhaseStatus.partial &&
          result.status != KingNetworkPhaseStatus.completed)) {
    return false;
  }
  final metadata = result.evidence.metadata;
  final capabilityIds = metadata['matching_capability_ids'];
  return metadata['core_id']?.toString() == expectedCoreId &&
      metadata['protocol_id']?.toString().toLowerCase() ==
          expectedProtocolId.toLowerCase() &&
      metadata['runtime_adapter_id'] == expectedRuntimeAdapterId &&
      metadata['runtime_group'] == expectedRuntimeGroup &&
      metadata['core_runtime_eligible'] == true &&
      capabilityIds is List && capabilityIds.isNotEmpty;
}

class KingProtocolTransportPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingProtocolTransportPhaseAdapter({required this.catalog, required this.capabilities});
  final KingNetworkEngineCatalog catalog;
  final KingCapabilityRegistry capabilities;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.protocolTransportIntelligence;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    final coreId = context.request.profile.coreId;
    if (coreId == null || coreId.trim().isEmpty) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'The selected connection did not provide a core identity',
      );
    }
    final binding = KingDpiCoreMatrix.resolve(coreId);
    if (binding == null) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'The selected core identity is not one of the seven project targets',
        evidence: KingNetworkEvidence(metadata: <String, Object?>{
          'core_id': coreId, 'known_project_core': false,
        }),
      );
    }
    final canonicalCoreId = binding.id;
    final core = catalog[canonicalCoreId] ?? catalog[coreId];
    if (core == null || core.role != KingEngineRole.fullDeviceVpn ||
        core.state != KingIntegrationState.integrated) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'The selected core has no integrated full-device runtime adapter',
        evidence: KingNetworkEvidence(metadata: <String, Object?>{
          'core_id': canonicalCoreId, 'runtime_adapter_id': binding.runtimeAdapterId, 'runtime_group': binding.runtimeGroup, 'catalog_state': core?.state.name ?? 'not_registered',
        }),
      );
    }
    final protocolId = context.request.profile.protocolId?.trim().toLowerCase();
    if (protocolId == null || protocolId.isEmpty) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.partial,
        detail: 'Core runtime is eligible, but protocol identity is missing',
        evidence: KingNetworkEvidence(metadata: <String, Object?>{
          'core_id': coreId, 'core_runtime_eligible': true,
          'protocol_profile_validated': false,
        }),
      );
    }
    final matching = capabilities.all.where((item) =>
      item.supportedCores.contains(canonicalCoreId) &&
      (item.id.toLowerCase() == protocolId ||
       item.aliases.any((alias) => alias.toLowerCase() == protocolId))).toList(growable: false);
    if (matching.isEmpty) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'No protocol-specific capability record binds this protocol to the selected core',
        evidence: KingNetworkEvidence(metadata: <String, Object?>{
          'core_id': canonicalCoreId, 'runtime_adapter_id': binding.runtimeAdapterId, 'runtime_group': binding.runtimeGroup, 'protocol_id': protocolId,
          'core_runtime_eligible': true,
        }),
      );
    }
    final cataloguedAsAvailable = matching.any((item) =>
      item.status == KingCapabilityStatus.supported ||
      item.status == KingCapabilityStatus.applied ||
      item.status == KingCapabilityStatus.verified);
    // A registry label is inventory metadata, not proof that this exact
    // profile parsed, started, negotiated its transport, or carried traffic.
    // Keep this phase PARTIAL until a profile-bound runtime probe exists.
    return KingNetworkPhaseResult(
      phase: phase,
      status: KingNetworkPhaseStatus.partial,
      detail: cataloguedAsAvailable
          ? 'Protocol is catalogued for this core; profile-specific runtime validation and real tunnel traffic are still required'
          : 'Protocol capability is present but not enabled by evidence-backed registry status',
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(),
        confidence: cataloguedAsAvailable ? 0.7 : 0.3,
        metadata: <String, Object?>{
          'core_id': canonicalCoreId,
          'protocol_id': protocolId,
          'runtime_adapter_id': binding.runtimeAdapterId,
          'runtime_group': binding.runtimeGroup,
          'core_runtime_eligible': true,
          'matching_capability_ids': matching.map((item) => item.id).toList(growable: false),
          // A catalogue match is not itself a live runtime validation.
          'profile_specific_runtime_validated': false,
        },
      ),
    );
  }
}

class KingConfigurationProfileProposal {
  const KingConfigurationProfileProposal({
    required this.profileId, required this.fingerprint, required this.coreId,
    required this.variantId, required this.syntacticallyValid, required this.applied,
    required this.rollbackAvailable, this.transformationApplied = false,
    this.runtimeBound = false, this.rollbackFingerprint, this.detail = '',
    this.destinationHost = '', this.destinationPort = 0, this.protocolId = '',
    this.requireTlsValidation = false, this.tlsOwnedByCore = true,
  });
  final String profileId, fingerprint, coreId, variantId;
  /// The compatible transformation pipeline changed the generated profile.
  /// This is distinct from a live native-core session binding.
  final bool transformationApplied;
  /// True only when this exact fingerprint belongs to the active core session.
  final bool runtimeBound;
  final bool syntacticallyValid, applied, rollbackAvailable;
  /// Fingerprint of the valid pre-transformation profile used to reconstruct rollback.
  final String? rollbackFingerprint;
  final String detail;
  final String destinationHost;
  final int destinationPort;
  final String protocolId;
  final bool requireTlsValidation;
  final bool tlsOwnedByCore;
}
typedef KingConfigurationProfileBuilder =
    Future<KingConfigurationProfileProposal?> Function(KingNetworkPhaseContext context);

class KingConfigurationTransformationPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingConfigurationTransformationPhaseAdapter({required this.build});
  final KingConfigurationProfileBuilder build;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.configurationTransformation;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    final proposal = await build(context);
    context.cancellation.throwIfCancelled();
    if (proposal == null) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'No selected profile is available to the configuration builder',
      );
    }
    final requestedCore = context.request.profile.coreId;
    final requestedProtocol = context.request.profile.protocolId;
    final profileBindingMatches = proposal.profileId == context.request.profile.id;
    final coreBindingMatches = requestedCore != null &&
        KingDpiCoreMatrix.canonicalId(proposal.coreId) ==
            KingDpiCoreMatrix.canonicalId(requestedCore);
    final protocolBindingMatches = requestedProtocol != null &&
        proposal.protocolId.trim().toLowerCase() ==
            requestedProtocol.trim().toLowerCase();
    final bindingMatches = profileBindingMatches &&
        coreBindingMatches && protocolBindingMatches;
    final valid = proposal.syntacticallyValid &&
        proposal.fingerprint.trim().isNotEmpty && bindingMatches;
    // A syntactically valid proposal for another profile/core/protocol must
    // never be reported as applied to this request.
    // Preparation is separate from live-core binding and traffic verification.
    final complete = valid && proposal.transformationApplied;
    return KingNetworkPhaseResult(
      phase: phase,
      status: complete ? KingNetworkPhaseStatus.completed : KingNetworkPhaseStatus.partial,
      detail: proposal.detail.isNotEmpty ? proposal.detail :
        (complete
          ? (proposal.runtimeBound
              ? 'Compatible transformed profile is bound to the active core session'
              : 'Compatible transformed profile prepared; live core binding and traffic verification remain separate')
          : 'No validated transformation was applied to the generated profile'),
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(),
        confidence: valid && complete ? 0.85 : (valid ? 0.5 : 0.2),
        realTrafficVerified: false,
        metadata: <String, Object?>{
          'profile_id': proposal.profileId, 'profile_fingerprint': proposal.fingerprint,
          'core_id': proposal.coreId, 'variant_id': proposal.variantId,
          'syntactically_valid': proposal.syntacticallyValid,
          'request_binding_matches': bindingMatches,
          'profile_binding_matches': profileBindingMatches,
          'core_binding_matches': coreBindingMatches,
          'protocol_binding_matches': protocolBindingMatches,
          'transformation_applied': proposal.transformationApplied,
          'runtime_bound': proposal.runtimeBound,
          'applied': proposal.applied,
          'rollback_available': proposal.rollbackAvailable,
          'rollback_fingerprint': proposal.rollbackFingerprint,
          'raw_configuration_persisted': false,
          'destination_host': proposal.destinationHost,
          'destination_port': proposal.destinationPort,
          'protocol_id': proposal.protocolId,
          'require_tls_validation': proposal.requireTlsValidation,
          'tls_owned_by_core': proposal.tlsOwnedByCore,
        },
      ),
    );
  }
}

class KingTunnelTrafficEvidence {
  const KingTunnelTrafficEvidence({
    required this.passed, required this.observedAt, required this.successfulSamples,
    required this.totalSamples, required this.testReference, this.latencyMs,
    this.downloadBytes = 0, this.uploadBytes = 0,
  });
  final bool passed;
  final DateTime observedAt;
  final int successfulSamples, totalSamples;
  final String testReference;
  final double? latencyMs;
  final int downloadBytes, uploadBytes;
}
typedef KingTunnelActiveCheck = bool Function();
typedef KingTunnelTrafficProbe =
    Future<KingTunnelTrafficEvidence?> Function(KingNetworkPhaseContext context);

class KingTunnelTrafficVerificationPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingTunnelTrafficVerificationPhaseAdapter({required this.isActive, required this.verify});
  final KingTunnelActiveCheck isActive;
  final KingTunnelTrafficProbe verify;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.realTransportVerification;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    if (context.request.tunnelDownConfirmed || !isActive()) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'Real data-plane verification requires an active app-owned VPN or proxy tunnel',
      );
    }
    final evidence = await verify(context);
    context.cancellation.throwIfCancelled();
    if (evidence == null || evidence.totalSamples <= 0) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'The active core did not provide a usable traffic probe result',
      );
    }
    final passed = evidence.passed && evidence.successfulSamples > 0 &&
        evidence.uploadBytes > 0 && evidence.downloadBytes > 0;
    return KingNetworkPhaseResult(
      phase: phase,
      status: passed ? KingNetworkPhaseStatus.completed : KingNetworkPhaseStatus.failed,
      failureReason: passed ? null : 'No successful request/response sample passed through the active tunnel',
      detail: passed ? 'App-owned tunnel carried request and response traffic'
          : 'Active tunnel failed the real data-plane request/response check',
      evidence: KingNetworkEvidence(
        observedAt: evidence.observedAt,
        latencyMs: evidence.latencyMs,
        realTrafficVerified: passed,
        confidence: (evidence.successfulSamples / evidence.totalSamples).clamp(0.0, 1.0).toDouble(),
        testReference: evidence.testReference,
        metadata: <String, Object?>{
          'successful_samples': evidence.successfulSamples,
          'total_samples': evidence.totalSamples,
          'download_bytes': evidence.downloadBytes,
          'upload_bytes': evidence.uploadBytes,
          'probe_scope': 'active_app_owned_tunnel',
          'bidirectional_http_request_response': evidence.uploadBytes > 0 && evidence.downloadBytes > 0,
        },
      ),
    );
  }
}

class KingAdaptiveRecoveryResult {
  const KingAdaptiveRecoveryResult({required this.recovered, required this.detail, this.recoveryReference});
  final bool recovered;
  final String detail;
  final String? recoveryReference;
}
typedef KingAdaptiveRecoveryAction =
    Future<KingAdaptiveRecoveryResult?> Function(KingNetworkPhaseContext context);
typedef KingDpiChainPhaseRunner =
    Future<KingDpiRunResult?> Function(KingNetworkPhaseContext context);

class KingAdaptiveRecoveryPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingAdaptiveRecoveryPhaseAdapter({
    required this.recover,
    this.runDpiChain,
    this.verifyRecovered,
  });
  final KingAdaptiveRecoveryAction recover;
  final KingDpiChainPhaseRunner? runDpiChain;
  /// A recovery callback is only an action acknowledgement. This probe must
  /// independently prove fresh bidirectional traffic through the recovered tunnel.
  final KingTunnelTrafficProbe? verifyRecovered;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.adaptiveRecovery;

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    final dpiRunner = runDpiChain;
    String? dpiExecutionFailure;
    if (dpiRunner != null) {
      KingDpiRunResult? dpiResult;
      try {
        dpiResult = await dpiRunner(context);
      } catch (error) {
        context.cancellation.throwIfCancelled();
        dpiExecutionFailure = 'DPI chain execution failed: $error';
      }
      context.cancellation.throwIfCancelled();
      if (dpiResult != null) {
        final verified = dpiResult.success &&
            dpiResult.hasVerifiedBidirectionalTraffic;
        final transformationsComplete = dpiResult.transformationsComplete;
        if (verified || dpiResult.recoveryAttempted) {
          return KingNetworkPhaseResult(
            phase: phase,
            status: verified
                ? (transformationsComplete
                    ? KingNetworkPhaseStatus.completed
                    : KingNetworkPhaseStatus.partial)
                : KingNetworkPhaseStatus.failed,
            failureReason: verified ? null : dpiResult.failureReason,
            detail: verified
                ? (transformationsComplete
                    ? 'DPI chain and bidirectional tunnel traffic verified'
                    : 'Tunnel traffic verified; requested transformations lack native adapters')
                : 'DPI chain attempted recovery but could not verify fresh bidirectional tunnel traffic',
            evidence: KingNetworkEvidence(
              observedAt: DateTime.now(),
              confidence: verified ? 1 : 0,
              realTrafficVerified: verified,
              metadata: <String, Object?>{
                'dpi_chain_success': dpiResult.success,
                'dpi_transformations_complete': transformationsComplete,
                'dpi_unavailable_strategies': dpiResult.unavailableStrategies
                    .map((strategy) => strategy.name).toList(),
                'dpi_failure_reason': dpiResult.failureReason,
                'dpi_completed_stages':
                    dpiResult.completedStages.map((stage) => stage.name).toList(),
                'dpi_bidirectional_traffic_verified':
                    dpiResult.hasVerifiedBidirectionalTraffic,
                'dpi_tls_peer_validated': dpiResult.tlsPeerValidated,
                'dpi_recovery_attempted': dpiResult.recoveryAttempted,
                'dpi_recovery_succeeded': dpiResult.recoverySucceeded,
                'dpi_recovery_required': dpiResult.recoveryRequired,
              },
            ),
          );
        }
      }
    }
    final verification = context.previousResults[KingNetworkPhase.realTransportVerification];
    if (verification == null || verification.status == KingNetworkPhaseStatus.skipped ||
        verification.status == KingNetworkPhaseStatus.unavailable) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.skipped,
        detail: 'Recovery is not triggered without an actual failed tunnel verification',
      );
    }
    if (verification.status == KingNetworkPhaseStatus.completed &&
        verification.evidence.realTrafficVerified) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.skipped,
        detail: 'The verified tunnel is healthy; no recovery action is required',
      );
    }
    final result = await recover(context);
    context.cancellation.throwIfCancelled();
    if (result == null) {
      return KingNetworkPhaseResult(
        phase: phase, status: KingNetworkPhaseStatus.unavailable,
        detail: 'No authorized connection lifecycle recovery callback is configured',
      );
    }
    KingTunnelTrafficEvidence? freshEvidence;
    String? verificationFailure;
    if (result.recovered) {
      try {
        freshEvidence = await verifyRecovered?.call(context);
      } catch (error) {
        context.cancellation.throwIfCancelled();
        verificationFailure = error.toString();
      }
    }
    context.cancellation.throwIfCancelled();
    final verified = result.recovered &&
        freshEvidence != null &&
        freshEvidence.passed &&
        freshEvidence.totalSamples > 0 &&
        freshEvidence.successfulSamples > 0 &&
        freshEvidence.successfulSamples <= freshEvidence.totalSamples &&
        freshEvidence.uploadBytes > 0 &&
        freshEvidence.downloadBytes > 0;
    final detail = verified
        ? result.detail
        : result.recovered
            ? 'Recovery callback returned success, but fresh bidirectional tunnel traffic was not verified'
            : result.detail;
    return KingNetworkPhaseResult(
      phase: phase,
      status: verified ? KingNetworkPhaseStatus.completed : KingNetworkPhaseStatus.failed,
      failureReason: verified ? null : (verificationFailure ?? detail),
      detail: detail,
      evidence: KingNetworkEvidence(
        observedAt: freshEvidence?.observedAt ?? DateTime.now(),
        latencyMs: freshEvidence?.latencyMs,
        confidence: verified
            ? (freshEvidence!.successfulSamples / freshEvidence!.totalSamples)
                .clamp(0.0, 1.0).toDouble()
            : 0,
        realTrafficVerified: verified,
        testReference: freshEvidence?.testReference ?? result.recoveryReference,
        metadata: <String, Object?>{
          'recovery_callback_succeeded': result.recovered,
          'fresh_verification_passed': verified,
          'successful_samples': freshEvidence?.successfulSamples ?? 0,
          'total_samples': freshEvidence?.totalSamples ?? 0,
          'upload_bytes': freshEvidence?.uploadBytes ?? 0,
          'download_bytes': freshEvidence?.downloadBytes ?? 0,
          if (dpiExecutionFailure != null)
            'dpi_execution_failure': dpiExecutionFailure,
        },
      ),
    );
  }
}

class KingPersistentResourcePoolPhaseAdapter implements KingNetworkPhaseAdapter {
  KingPersistentResourcePoolPhaseAdapter({
    required this.pool,
    this.preferenceKey = 'king_unified_resource_pool_v1',
  });
  final KingNetworkResourcePool pool;
  final String preferenceKey;
  Future<void>? _loadFlight;
  bool _loaded = false;
  @override
  KingNetworkPhase get phase => KingNetworkPhase.resourcePoolMaintenance;

  Future<void> _load() async {
    if (_loaded) return;
    _loadFlight ??= _loadImpl();
    await _loadFlight;
  }

  Future<void> _loadImpl() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(preferenceKey);
      if (raw != null && raw.isNotEmpty) {
        final decoded = jsonDecode(raw);
        if (decoded is! List) {
          throw const FormatException('Resource pool checkpoint must be a list');
        }
        final restored = <KingNetworkResourceRecord>[];
        for (final value in decoded.whereType<Map>()) {
          final item = Map<String, dynamic>.from(value);
          final id = item['id']?.toString() ?? '';
          if (id.isEmpty) continue;
          final metrics = item['metrics'] is Map
              ? Map<String, dynamic>.from(item['metrics'] as Map)
              : <String, dynamic>{};
          final failures = (item['failures'] as List? ?? const <Object?>[])
              .whereType<String>().toSet();
          final sourceValues = item['source_kinds'] is List
              ? (item['source_kinds'] as List).whereType<String>()
              : <String>[
                  if (item['source_kind'] is String)
                    item['source_kind'] as String,
                ];
          final sourceKinds = sourceValues
              .map((name) => KingNetworkResourceSourceKind.values.firstWhere(
                    (kind) => kind.name == name,
                    orElse: () => KingNetworkResourceSourceKind.unknown,
                  ))
              .toSet();
          if (sourceKinds.isEmpty) {
            sourceKinds.add(KingNetworkResourceSourceKind.unknown);
          }
          restored.add(KingNetworkResourceRecord(
            id: id,
            kind: KingNetworkResourceKind.values.firstWhere(
              (v) => v.name == item['kind'],
              orElse: () => KingNetworkResourceKind.unknown,
            ),
            state: KingNetworkResourceState.values.firstWhere(
              (v) => v.name == item['state'],
              orElse: () => KingNetworkResourceState.pendingVerification,
            ),
            sourceKinds: Set<KingNetworkResourceSourceKind>.unmodifiable(
              sourceKinds,
            ),
            metrics: KingNetworkResourceMetrics(
              availabilityRatio: (metrics['availability'] as num?)?.toDouble() ?? 0,
              throughputMbps: (metrics['throughput'] as num?)?.toDouble() ?? 0,
              downloadMbps: (metrics['download'] as num?)?.toDouble() ?? 0,
              uploadMbps: (metrics['upload'] as num?)?.toDouble() ?? 0,
              latencyMs: (metrics['latency'] as num?)?.toDouble() ?? 0,
              packetLossRatio: (metrics['loss'] as num?)?.toDouble() ?? 1,
              stabilityRatio: (metrics['stability'] as num?)?.toDouble() ?? 0,
              dnsHealthRatio: (metrics['dns'] as num?)?.toDouble() ?? 0,
              ipv4Available: metrics['ipv4'] == true,
              ipv6Available: metrics['ipv6'] == true,
              transportReliability: (metrics['transport'] as num?)?.toDouble() ?? 0,
            ),
            lastTestAt: DateTime.tryParse(item['last_test']?.toString() ?? '') ?? DateTime.fromMillisecondsSinceEpoch(0),
            independentFailureEvidence: Set<String>.unmodifiable(failures),
            history: (item['history'] as List? ?? const <Object?>[])
                .whereType<Map>()
                .map((rawEvidence) {
              final saved = Map<String, dynamic>.from(rawEvidence);
              final metadata = saved['metadata'] is Map
                  ? Map<String, Object?>.from(saved['metadata'] as Map)
                  : const <String, Object?>{};
              return KingNetworkEvidence(
                observedAt: DateTime.tryParse(saved['observed_at']?.toString() ?? ''),
                networkType: saved['network_type']?.toString(),
                latencyMs: (saved['latency_ms'] as num?)?.toDouble(),
                packetLossRatio: (saved['packet_loss_ratio'] as num?)?.toDouble(),
                downloadMbps: (saved['download_mbps'] as num?)?.toDouble(),
                uploadMbps: (saved['upload_mbps'] as num?)?.toDouble(),
                throughputMbps: (saved['throughput_mbps'] as num?)?.toDouble(),
                stabilityRatio: (saved['stability_ratio'] as num?)?.toDouble(),
                ipv4Available: saved['ipv4_available'] as bool?,
                ipv6Available: saved['ipv6_available'] as bool?,
                dnsHealthy: saved['dns_healthy'] as bool?,
                realTrafficVerified: saved['real_traffic_verified'] == true,
                confidence: (saved['confidence'] as num?)?.toDouble() ?? 0,
                failureCode: saved['failure_code']?.toString(),
                testReference: saved['test_reference']?.toString(),
                metadata: metadata,
              );
            }).toList(growable: false),
          ));
        }
        for (final record in restored) {
          pool.upsert(record);
        }
      }
      _loaded = true;
    } finally {
      _loadFlight = null;
    }
  }

  Future<void> _save() async {
    final prefs = await SharedPreferences.getInstance();
    final records = pool.all.map((record) => <String, Object?>{
      'id': record.id, 'kind': record.kind.name, 'state': record.state.name,
      'source_kinds': record.sourceKinds
          .map((kind) => kind.name)
          .toList(growable: false),
      'last_test': record.lastTestAt.toIso8601String(),
      'failures': record.independentFailureEvidence.toList(growable: false),
      'history': record.history.map(_encodeEvidence).toList(growable: false),
      'metrics': <String, Object?>{
        'availability': record.metrics.availabilityRatio,
        'throughput': record.metrics.throughputMbps,
        'download': record.metrics.downloadMbps,
        'upload': record.metrics.uploadMbps,
        'latency': record.metrics.latencyMs,
        'loss': record.metrics.packetLossRatio,
        'stability': record.metrics.stabilityRatio,
        'dns': record.metrics.dnsHealthRatio,
        'ipv4': record.metrics.ipv4Available,
        'ipv6': record.metrics.ipv6Available,
        'transport': record.metrics.transportReliability,
      },
    }).toList(growable: false);
    await prefs.setString(preferenceKey, jsonEncode(records));
  }

  Map<String, Object?> _encodeEvidence(KingNetworkEvidence evidence) => {
    'observed_at': evidence.observedAt?.toIso8601String(),
    'network_type': evidence.networkType,
    'latency_ms': evidence.latencyMs,
    'packet_loss_ratio': evidence.packetLossRatio,
    'download_mbps': evidence.downloadMbps,
    'upload_mbps': evidence.uploadMbps,
    'throughput_mbps': evidence.throughputMbps,
    'stability_ratio': evidence.stabilityRatio,
    'ipv4_available': evidence.ipv4Available,
    'ipv6_available': evidence.ipv6Available,
    'dns_healthy': evidence.dnsHealthy,
    'real_traffic_verified': evidence.realTrafficVerified,
    'confidence': evidence.confidence,
    'failure_code': evidence.failureCode,
    'test_reference': evidence.testReference,
    'metadata': evidence.metadata,
  };

  String _resourceId(String kind, String value) =>
      sha256.convert(utf8.encode(kind + ':' + value)).toString();

  KingNetworkResourceSourceKind _sourceKind(KingConnectionProfile profile) {
    if (profile.sourceKind != KingNetworkResourceSourceKind.unknown) {
      return profile.sourceKind;
    }
    return switch (profile.scope) {
      KingConnectionScope.onlineSource => KingNetworkResourceSourceKind.online,
      KingConnectionScope.offlineSource => KingNetworkResourceSourceKind.offline,
      KingConnectionScope.personalServer => KingNetworkResourceSourceKind.personal,
      _ => KingNetworkResourceSourceKind.unknown,
    };
  }

  void _addEvidence({
    required String kind,
    required String value,
    required KingNetworkResourceKind resourceKind,
    required KingNetworkResourceState state,
    required KingNetworkEvidence evidence,
    required KingNetworkResourceSourceKind sourceKind,
  }) {
    if (value.isEmpty) return;
    final id = _resourceId(kind, value);
    final old = pool[id];
    // A discovery observation must never downgrade an already verified record
    // or erase a prior rejection/degradation history. Only fresh real-tunnel
    // verification can promote the record back to VERIFIED.
    final effectiveState = state == KingNetworkResourceState.verified
        ? KingNetworkResourceState.verified
        : old?.state ?? state;
    final effectiveSourceKinds = <KingNetworkResourceSourceKind>{
      ...?old?.sourceKinds,
    };
    if (sourceKind != KingNetworkResourceSourceKind.unknown) {
      effectiveSourceKinds
        ..remove(KingNetworkResourceSourceKind.unknown)
        ..add(sourceKind);
    }
    if (effectiveSourceKinds.isEmpty) {
      effectiveSourceKinds.add(KingNetworkResourceSourceKind.unknown);
    }
    final failures = state == KingNetworkResourceState.verified
        ? const <String>{}
        : old?.independentFailureEvidence ?? const <String>{};
    pool.upsert(KingNetworkResourceRecord(
      id: id,
      kind: resourceKind,
      state: effectiveState,
      sourceKinds: Set<KingNetworkResourceSourceKind>.unmodifiable(
        effectiveSourceKinds,
      ),
      metrics: KingNetworkResourceMetrics(
        availabilityRatio: effectiveState == KingNetworkResourceState.verified ? 1 : 0,
        latencyMs: evidence.latencyMs ?? 0,
        packetLossRatio: evidence.packetLossRatio ?? (effectiveState == KingNetworkResourceState.verified ? 0 : 1),
        stabilityRatio: evidence.stabilityRatio ?? 0,
        dnsHealthRatio: evidence.dnsHealthy == true ? 1 : 0,
        ipv4Available: evidence.ipv4Available == true,
        ipv6Available: evidence.ipv6Available == true,
        throughputMbps: evidence.throughputMbps ?? 0,
        downloadMbps: evidence.downloadMbps ?? 0,
        uploadMbps: evidence.uploadMbps ?? 0,
        transportReliability: evidence.realTrafficVerified ? 1 : 0,
      ),
      lastTestAt: evidence.observedAt ?? DateTime.now(),
      independentFailureEvidence: Set<String>.unmodifiable(failures),
      history: <KingNetworkEvidence>[...?old?.history, evidence].take(12).toList(growable: false),
    ));
  }

  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    context.cancellation.throwIfCancelled();
    await _load();
    for (final result in context.previousResults.values) {
      context.cancellation.throwIfCancelled();
      final evidence = result.evidence;
      final ipValues = evidence.metadata['discovered_ips'];
      if (ipValues is List) {
        for (final value in ipValues.whereType<Map>()) {
          _addEvidence(
            kind: 'ip', value: value['address']?.toString() ?? '',
            resourceKind: KingNetworkResourceKind.ipEndpoint,
            state: KingNetworkResourceState.pendingVerification, evidence: evidence,
            sourceKind: _sourceKind(context.request.profile),
          );
        }
      }
      final dnsValues = evidence.metadata['resolver_hits'];
      if (dnsValues is List) {
        for (final value in dnsValues.whereType<Map>()) {
          _addEvidence(
            kind: 'dns', value: value['resolver']?.toString() ?? '',
            resourceKind: KingNetworkResourceKind.dnsResolver,
            state: KingNetworkResourceState.pendingVerification, evidence: evidence,
            sourceKind: _sourceKind(context.request.profile),
          );
        }
      }
      final sniValues = evidence.metadata['sni_hits'];
      if (sniValues is List) {
        for (final value in sniValues.whereType<Map>()) {
          _addEvidence(
            kind: 'sni', value: value['sni']?.toString() ?? '',
            resourceKind: KingNetworkResourceKind.sniProfile,
            state: KingNetworkResourceState.pendingVerification, evidence: evidence,
            sourceKind: _sourceKind(context.request.profile),
          );
        }
      }
      final cdnValues = evidence.metadata['cdn_markers'];
      if (cdnValues is List) {
        for (final value in cdnValues) {
          _addEvidence(
            kind: 'cdn', value: value.toString(),
            resourceKind: KingNetworkResourceKind.configurationProfile,
            state: KingNetworkResourceState.pendingVerification, evidence: evidence,
            sourceKind: _sourceKind(context.request.profile),
          );
        }
      }
    }
    final verified = context.previousResults[KingNetworkPhase.realTransportVerification];
    if (verified?.evidence.realTrafficVerified == true) {
      _addEvidence(
        kind: 'vpn-profile', value: context.request.profile.id,
        resourceKind: context.request.profile.scope == KingConnectionScope.proxy
            ? KingNetworkResourceKind.proxyEndpoint : KingNetworkResourceKind.vpnEndpoint,
        state: KingNetworkResourceState.verified, evidence: verified!.evidence,
        sourceKind: _sourceKind(context.request.profile),
      );
    }
    await _save();
    return KingNetworkPhaseResult(
      phase: phase,
      status: KingNetworkPhaseStatus.completed,
      detail: 'Resource pool checkpoint persisted; transient failures are retained and no automatic pruning is performed',
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(), confidence: 1,
        metadata: <String, Object?>{
          'resource_count': pool.all.length,
          'verified_count': pool.all.where((r) => r.state == KingNetworkResourceState.verified).length,
          'pending_verification_count': pool.all.where((r) => r.state == KingNetworkResourceState.pendingVerification).length,
          'pruning_performed': false,
          'resource_ids_hashed': true,
        },
      ),
    );
  }
}
