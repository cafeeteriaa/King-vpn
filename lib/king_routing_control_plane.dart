import 'dart:io';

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
      InternetAddress.fromRawAddress(bytes, type: address.type),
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
    final width = addressWidth;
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
  final List<KingIpPrefix> allowedPrefixes;
  final int localAs;
  final int maximumPrefixes;
  final bool allowDefaultRoute;

  KingRoutingPolicy({
    required List<KingIpPrefix> allowedPrefixes,
    required this.localAs,
    this.maximumPrefixes = 256,
    this.allowDefaultRoute = false,
  }) : allowedPrefixes = List.unmodifiable(allowedPrefixes) {
    if (localAs < 1 || localAs > 0xffffffff) {
      throw ArgumentError.value(localAs, 'localAs', 'Must be a valid 32-bit ASN.');
    }
    if (maximumPrefixes < 1 || maximumPrefixes > 100000) {
      throw ArgumentError.value(
        maximumPrefixes,
        'maximumPrefixes',
        'Must be between 1 and 100000.',
      );
    }
    if (this.allowedPrefixes.isEmpty) {
      throw ArgumentError('At least one owner-approved prefix is required.');
    }
  }

  KingRouteDecision evaluate(
    KingRouteAdvertisement route, {
    int alreadyAccepted = 0,
    Set<String> acceptedPrefixKeys = const {},
  }) {
    KingRouteRejection reject(KingRouteRejection reason) =>
        KingRouteDecision(route, reason);

    if (!route.peerAuthenticated) {
      return reject(KingRouteRejection.unauthenticatedPeer);
    }
    if (!route.tunnelHealthy) {
      return reject(KingRouteRejection.unhealthyTunnel);
    }
    if (route.protocol == KingRoutingProtocol.bgp &&
        route.rpkiState == KingRpkiState.invalid) {
      return reject(KingRouteRejection.invalidRpki);
    }
    if (route.prefix.prefixLength == 0 && !allowDefaultRoute) {
      return reject(KingRouteRejection.defaultRouteNotAuthorized);
    }
    if (!allowedPrefixes.any((allowed) => allowed.contains(route.prefix))) {
      return reject(KingRouteRejection.prefixNotAllowed);
    }
    if (route.nextHop.type != route.prefix.network.type) {
      return reject(KingRouteRejection.nextHopFamilyMismatch);
    }
    if (route.protocol == KingRoutingProtocol.bgp &&
        route.asPath.contains(localAs)) {
      return reject(KingRouteRejection.asPathLoop);
    }
    final key = route.prefix.toString();
    if (acceptedPrefixKeys.contains(key)) {
      return reject(KingRouteRejection.duplicatePrefix);
    }
    if (alreadyAccepted >= maximumPrefixes) {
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
        acceptedKeys.add(route.prefix.toString());
      }
    }
    return List.unmodifiable(decisions);
  }
}
