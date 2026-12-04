import 'dart:io';
import 'dart:typed_data';

/// Address-family-safe IP prefix used by KING's routing policy layer.
class KingIpPrefix {
  final InternetAddress network;
  final int prefixLength;

  const KingIpPrefix._(this.network, this.prefixLength);

  factory KingIpPrefix.parse(String value) {
    final parts = value.trim().split('/');
    if (parts.length != 2) {
      throw FormatException('Prefix must use address/length notation.');
    }
    final address = InternetAddress.tryParse(parts[0].trim());
    final length = int.tryParse(parts[1].trim());
    if (address == null || length == null) {
      throw FormatException('Invalid IP prefix: $value');
    }
    final width = address.type == InternetAddressType.IPv4 ? 32 : 128;
    if (length < 0 || length > width) {
      throw FormatException('Prefix length is outside the address family.');
    }
    final bytes = List<int>.from(address.rawAddress);
    for (var bit = length; bit < width; bit++) {
      final byteIndex = bit ~/ 8;
      final mask = 1 << (7 - (bit % 8));
      bytes[byteIndex] &= ~mask;
    }
    return KingIpPrefix._(
      InternetAddress.fromRawAddress(Uint8List.fromList(bytes), type: address.type),
      length,
    );
  }

  int get addressWidth =>
      network.type == InternetAddressType.IPv4 ? 32 : 128;

  bool contains(KingIpPrefix other) {
    if (network.type != other.network.type ||
        prefixLength > other.prefixLength) {
      return false;
    }
    for (var bit = 0; bit < prefixLength; bit++) {
      final byteIndex = bit ~/ 8;
      final mask = 1 << (7 - (bit % 8));
      if ((network.rawAddress[byteIndex] & mask) !=
          (other.network.rawAddress[byteIndex] & mask)) {
        return false;
      }
    }
    return true;
  }

  @override
  String toString() => '${network.address}/$prefixLength';
}

enum KingRoutingProtocol { bgp, ospf }

enum KingRpkiState { valid, notFound, invalid }

enum KingRouteRejection {
  none,
  unauthenticatedPeer,
  unhealthyTunnel,
  invalidRpki,
  prefixNotAllowed,
  defaultRouteNotAuthorized,
  nextHopFamilyMismatch,
  asPathLoop,
  invalidAsPath,
  maximumPrefixExceeded,
  duplicatePrefix,
}

class KingRouteAdvertisement {
  final KingIpPrefix prefix;
  final InternetAddress nextHop;
  final KingRoutingProtocol protocol;
  final KingRpkiState rpkiState;
  final bool peerAuthenticated;
  final bool tunnelHealthy;
  final List<int> asPath;

  KingRouteAdvertisement({
    required this.prefix,
    required this.nextHop,
    required this.protocol,
    required this.rpkiState,
    required this.peerAuthenticated,
    required this.tunnelHealthy,
    List<int> asPath = const [],
  }) : asPath = List.unmodifiable(asPath);
}

class KingRouteDecision {
  final KingRouteAdvertisement route;
  final KingRouteRejection rejection;

  const KingRouteDecision(this.route, this.rejection);

  bool get accepted => rejection == KingRouteRejection.none;
}

class KingRoutingPolicy {
  /// Empty means no application-level prefix allowlist. Operators can supply
  /// per-peer import/export policy when they want explicit prefix scoping.
  final List<KingIpPrefix> allowedPrefixes;
  final int localAs;

  /// Optional operator-selected ceiling. Null means the engine does not add
  /// an arbitrary prefix-count ceiling; the daemon/host resource policy remains
  /// responsible for protecting the gateway's actual capacity.
  final int? maximumPrefixes;
  final bool allowDefaultRoute;
  final bool rejectInvalidRpki;

  KingRoutingPolicy({
    List<KingIpPrefix> allowedPrefixes = const [],
    required this.localAs,
    this.maximumPrefixes,
    this.allowDefaultRoute = true,
    this.rejectInvalidRpki = true,
  }) : allowedPrefixes = List.unmodifiable(allowedPrefixes) {
    if (localAs < 1 || localAs > 0xffffffff) {
      throw ArgumentError.value(localAs, 'localAs', 'Must be a valid 32-bit ASN.');
    }
    if (maximumPrefixes != null && maximumPrefixes! < 1) {
      throw ArgumentError.value(
        maximumPrefixes,
        'maximumPrefixes',
        'Must be positive when configured; omit it for no application-level ceiling.',
      );
    }
  }

  KingRouteDecision evaluate(
    KingRouteAdvertisement route, {
    int alreadyAccepted = 0,
    Set<String> acceptedPrefixKeys = const {},
  }) {
    KingRouteDecision reject(KingRouteRejection reason) =>
        KingRouteDecision(route, reason);

    if (!route.peerAuthenticated) {
      return reject(KingRouteRejection.unauthenticatedPeer);
    }
    if (!route.tunnelHealthy) {
      return reject(KingRouteRejection.unhealthyTunnel);
    }
    if (rejectInvalidRpki &&
        route.protocol == KingRoutingProtocol.bgp &&
        route.rpkiState == KingRpkiState.invalid) {
      return reject(KingRouteRejection.invalidRpki);
    }
    if (route.prefix.prefixLength == 0 && !allowDefaultRoute) {
      return reject(KingRouteRejection.defaultRouteNotAuthorized);
    }
    if (allowedPrefixes.isNotEmpty &&
        !allowedPrefixes.any((allowed) => allowed.contains(route.prefix))) {
      return reject(KingRouteRejection.prefixNotAllowed);
    }
    if (route.nextHop.type != route.prefix.network.type) {
      return reject(KingRouteRejection.nextHopFamilyMismatch);
    }
    if (route.protocol == KingRoutingProtocol.bgp) {
      if (route.asPath.any((asn) => asn < 1 || asn > 0xffffffff)) {
        return reject(KingRouteRejection.invalidAsPath);
      }
      if (route.asPath.contains(localAs)) {
        return reject(KingRouteRejection.asPathLoop);
      }
    }
    // Distinct next hops for one prefix are valid multipath candidates;
    // only an exact repeated path is a duplicate.
    final key = '${route.prefix}|${route.protocol.name}|${route.nextHop.address}';
    if (acceptedPrefixKeys.contains(key)) {
      return reject(KingRouteRejection.duplicatePrefix);
    }
    final prefixLimit = maximumPrefixes;
    if (prefixLimit != null && alreadyAccepted >= prefixLimit) {
      return reject(KingRouteRejection.maximumPrefixExceeded);
    }
    return KingRouteDecision(route, KingRouteRejection.none);
  }

  /// Builds a deterministic, side-effect-free route admission plan.
  /// This does not start a routing daemon or modify the Android VPN table.
  List<KingRouteDecision> plan(Iterable<KingRouteAdvertisement> routes) {
    final decisions = <KingRouteDecision>[];
    final acceptedKeys = <String>{};
    var acceptedCount = 0;
    for (final route in routes) {
      final decision = evaluate(
        route,
        alreadyAccepted: acceptedCount,
        acceptedPrefixKeys: acceptedKeys,
      );
      decisions.add(decision);
      if (decision.accepted) {
        acceptedCount++;
        acceptedKeys.add('${route.prefix}|${route.protocol.name}|${route.nextHop.address}');
      }
    }
    return List.unmodifiable(decisions);
  }
}


/// A gateway is eligible only when its route passed policy and its tunnel
/// health has been independently verified by the caller.
class KingGatewayCandidate {
  final String gatewayId;
  final KingRouteDecision routeDecision;
  final bool tunnelVerified;
  final int preference;
  final double latencyMs;
  final double packetLossPercent;
  final int consecutiveFailures;

  const KingGatewayCandidate({
    required this.gatewayId,
    required this.routeDecision,
    required this.tunnelVerified,
    this.preference = 100,
    this.latencyMs = 0,
    this.packetLossPercent = 0,
    this.consecutiveFailures = 0,
  });

  bool get eligible =>
      gatewayId.trim().isNotEmpty &&
      routeDecision.accepted &&
      tunnelVerified &&
      preference >= 0 &&
      latencyMs >= 0 &&
      latencyMs.isFinite &&
      packetLossPercent >= 0 &&
      packetLossPercent < 100 &&
      packetLossPercent.isFinite &&
      consecutiveFailures >= 0;

  /// Lower is better. Operator preference is a positive advantage, not a
  /// penalty; failure history influences ranking without imposing a cutoff.
  double get score =>
      latencyMs +
      packetLossPercent * 50 +
      consecutiveFailures * 250 -
      preference * 1000;
}

class KingGatewaySelection {
  final KingGatewayCandidate? selected;
  final bool retainedCurrentGateway;
  final List<String> rejectedGatewayIds;

  const KingGatewaySelection({
    required this.selected,
    required this.retainedCurrentGateway,
    required this.rejectedGatewayIds,
  });
}

/// Deterministic gateway selection with hysteresis to avoid route flapping.
/// It only selects from verified, policy-accepted candidates; it never
/// installs routes or changes the active VPN by itself.
KingGatewaySelection selectKingGateway(
  Iterable<KingGatewayCandidate> candidates, {
  String? currentGatewayId,
  double switchMargin = 100,
}) {
  if (switchMargin < 0 || !switchMargin.isFinite) {
    throw ArgumentError.value(switchMargin, 'switchMargin');
  }
  final all = candidates.toList(growable: false);
  final eligible = all.where((candidate) => candidate.eligible).toList()
    ..sort((a, b) {
      final scoreOrder = a.score.compareTo(b.score);
      return scoreOrder != 0
          ? scoreOrder
          : a.gatewayId.compareTo(b.gatewayId);
    });
  final rejected = all
      .where((candidate) => !candidate.eligible)
      .map((candidate) => candidate.gatewayId)
      .toList(growable: false);
  if (eligible.isEmpty) {
    return KingGatewaySelection(
      selected: null,
      retainedCurrentGateway: false,
      rejectedGatewayIds: List.unmodifiable(rejected),
    );
  }
  final best = eligible.first;
  final current = eligible.where(
    (candidate) => candidate.gatewayId == currentGatewayId,
  );
  if (current.isNotEmpty &&
      current.first.score - best.score < switchMargin) {
    return KingGatewaySelection(
      selected: current.first,
      retainedCurrentGateway: true,
      rejectedGatewayIds: List.unmodifiable(rejected),
    );
  }
  return KingGatewaySelection(
    selected: best,
    retainedCurrentGateway: false,
    rejectedGatewayIds: List.unmodifiable(rejected),
  );
}
