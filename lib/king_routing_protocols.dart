import 'dart:io';

import 'king_routing_types.dart' show KingRoutingProtocol;

/// Offline configuration and evidence models for BGP, OSPF and BFD.
///
/// This library deliberately does not claim to run routing daemons or create
/// live adjacencies. It validates settings and evaluates timestamped runtime
/// observations supplied by a real platform adapter or gateway.
enum KingBgpPeerState { idle, connect, active, openSent, openConfirm, established, unknown }
enum KingOspfNeighborState { down, attempt, init, twoWay, exStart, exchange, loading, full, unknown }
enum KingBfdSessionState { down, init, up, adminDown, unknown }

class KingRoutingValidationIssue {
  const KingRoutingValidationIssue(this.field, this.message);
  final String field;
  final String message;
  @override
  String toString() => '$field: $message';
}

bool _isIp(String value) => InternetAddress.tryParse(value) != null;
bool _isIpv4(String value) =>
    InternetAddress.tryParse(value)?.type == InternetAddressType.IPv4;
bool _isIpv6(String value) =>
    InternetAddress.tryParse(value)?.type == InternetAddressType.IPv6;

/// Validated BGP neighbor settings; no network session is created here.
class KingBgpPeerConfig {
  const KingBgpPeerConfig({
    required this.neighborAddress,
    required this.localAs,
    required this.remoteAs,
    required this.routerId,
    this.keepaliveSeconds = 30,
    this.holdSeconds = 90,
    this.description,
    this.enabled = true,
  });

  final String neighborAddress;
  final int localAs;
  final int remoteAs;
  final String routerId;
  final int keepaliveSeconds;
  final int holdSeconds;
  final String? description;
  final bool enabled;

  List<KingRoutingValidationIssue> validate() {
    final issues = <KingRoutingValidationIssue>[];
    if (!_isIp(neighborAddress)) {
      issues.add(const KingRoutingValidationIssue('neighborAddress', 'باید IPv4 یا IPv6 معتبر باشد'));
    }
    if (localAs < 1 || localAs > 4294967295) {
      issues.add(const KingRoutingValidationIssue('localAs', 'ASN خارج از محدوده معتبر است'));
    }
    if (remoteAs < 1 || remoteAs > 4294967295) {
      issues.add(const KingRoutingValidationIssue('remoteAs', 'ASN خارج از محدوده معتبر است'));
    }
    if (!_isIpv4(routerId)) {
      issues.add(const KingRoutingValidationIssue('routerId', 'Router ID باید IPv4 معتبر باشد'));
    }
    if (holdSeconds != 0 && holdSeconds < 3) {
      issues.add(const KingRoutingValidationIssue('holdSeconds', 'Hold timer باید صفر یا حداقل ۳ ثانیه باشد'));
    }
    if (keepaliveSeconds < 0 ||
        (holdSeconds == 0 && keepaliveSeconds != 0) ||
        (holdSeconds > 0 && keepaliveSeconds > holdSeconds ~/ 3)) {
      issues.add(const KingRoutingValidationIssue(
        'keepaliveSeconds',
        'وقتی Hold صفر است Keepalive نیز باید صفر باشد؛ در غیر این صورت حداکثر یک‌سوم Hold مجاز است',
      ));
    }
    if (description != null && description!.length > 80) {
      issues.add(const KingRoutingValidationIssue('description', 'توضیح نباید بیش از ۸۰ نویسه باشد'));
    }
    return List.unmodifiable(issues);
  }
}

/// Validated OSPF interface settings for offline profile preparation.
class KingOspfInterfaceConfig {
  const KingOspfInterfaceConfig({
    required this.interfaceName,
    required this.areaId,
    this.cost = 10,
    this.helloSeconds = 10,
    this.deadSeconds = 40,
    this.passive = false,
    this.enabled = true,
  });

  final String interfaceName;
  final String areaId;
  final int cost;
  final int helloSeconds;
  final int deadSeconds;
  final bool passive;
  final bool enabled;

  List<KingRoutingValidationIssue> validate() {
    final issues = <KingRoutingValidationIssue>[];
    if (interfaceName.trim().isEmpty || interfaceName.length > 64 ||
        !RegExp(r'^[A-Za-z0-9_.:-]+$').hasMatch(interfaceName)) {
      issues.add(const KingRoutingValidationIssue('interfaceName', 'نام رابط شبکه معتبر نیست'));
    }
    final areaParts = areaId.split('.');
    final validArea = _isIpv4(areaId) ||
        (areaParts.length == 1 &&
            int.tryParse(areaId) != null &&
            int.parse(areaId) >= 0 &&
            int.parse(areaId) <= 4294967295);
    if (!validArea) {
      issues.add(const KingRoutingValidationIssue('areaId', 'Area ID باید IPv4 یا عدد ۳۲ بیتی باشد'));
    }
    if (cost < 1 || cost > 65535) {
      issues.add(const KingRoutingValidationIssue('cost', 'هزینه مسیر باید بین ۱ تا ۶۵۵۳۵ باشد'));
    }
    if (helloSeconds < 1 || deadSeconds <= helloSeconds) {
      issues.add(const KingRoutingValidationIssue('timers', 'Dead interval باید از Hello interval بیشتر باشد'));
    }
    return List.unmodifiable(issues);
  }
}

/// BFD timer profile. This is a profile only; it does not transmit BFD packets.
class KingBfdProfile {
  const KingBfdProfile({
    this.transmitIntervalMs = 300,
    this.receiveIntervalMs = 300,
    this.multiplier = 3,
    this.enabled = true,
  });

  final int transmitIntervalMs;
  final int receiveIntervalMs;
  final int multiplier;
  final bool enabled;

  int get detectionTimeMs => receiveIntervalMs * multiplier;

  List<KingRoutingValidationIssue> validate() {
    final issues = <KingRoutingValidationIssue>[];
    if (transmitIntervalMs < 50 || transmitIntervalMs > 60000) {
      issues.add(const KingRoutingValidationIssue('transmitIntervalMs', 'بازه مجاز ۵۰ تا ۶۰۰۰۰ میلی‌ثانیه است'));
    }
    if (receiveIntervalMs < 50 || receiveIntervalMs > 60000) {
      issues.add(const KingRoutingValidationIssue('receiveIntervalMs', 'بازه مجاز ۵۰ تا ۶۰۰۰۰ میلی‌ثانیه است'));
    }
    if (multiplier < 1 || multiplier > 255) {
      issues.add(const KingRoutingValidationIssue('multiplier', 'مقدار باید بین ۱ تا ۲۵۵ باشد'));
    }
    return List.unmodifiable(issues);
  }
}

/// A timestamped observation. It is not inferred from config or HTTP success.
class KingRoutingPeerObservation {
  const KingRoutingPeerObservation({
    required this.protocol,
    required this.peerAddress,
    required this.state,
    required this.observedAt,
    this.detail,
  });

  final KingRoutingProtocol protocol;
  final String peerAddress;
  final String state;
  final DateTime observedAt;
  final String? detail;

  bool isFresh({
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
    Duration futureSkew = const Duration(seconds: 5),
  }) {
    if (!_isIp(peerAddress) || maxAge < Duration.zero || futureSkew < Duration.zero) {
      return false;
    }
    final age = (now ?? DateTime.now().toUtc()).toUtc().difference(observedAt.toUtc());
    return age <= maxAge && age >= -futureSkew;
  }

  bool get isOperational {
    switch (protocol) {
      case KingRoutingProtocol.bgp:
        return state.toLowerCase() == 'established';
      case KingRoutingProtocol.ospf:
        return state.toLowerCase() == 'full';
      case KingRoutingProtocol.bfd:
        return state.toLowerCase() == 'up';
    }
  }

  bool isVerified({
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
  }) => isFresh(now: now, maxAge: maxAge) && isOperational;
}

class KingRoutingHealth {
  const KingRoutingHealth({
    required this.freshObservations,
    required this.operationalPeers,
    required this.staleObservations,
    required this.downPeers,
  });

  final int freshObservations;
  final int operationalPeers;
  final int staleObservations;
  final int downPeers;

  bool get hasOperationalEvidence => operationalPeers > 0;
}

class KingRoutingHealthEvaluator {
  const KingRoutingHealthEvaluator();

  KingRoutingHealth evaluate(
    Iterable<KingRoutingPeerObservation> observations, {
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
  }) {
    var fresh = 0, up = 0, stale = 0, down = 0;
    for (final item in observations) {
      if (!item.isFresh(now: now, maxAge: maxAge)) {
        stale++;
      } else {
        fresh++;
        if (item.isOperational) {
          up++;
        } else {
          down++;
        }
      }
    }
    return KingRoutingHealth(
      freshObservations: fresh,
      operationalPeers: up,
      staleObservations: stale,
      downPeers: down,
    );
  }
}

/// A route learned from an explicitly identified protocol observation.
class KingRouteCandidate {
  const KingRouteCandidate({
    required this.prefix,
    required this.nextHop,
    required this.protocol,
    required this.protocolState,
    required this.metric,
    required this.administrativeDistance,
    required this.observedAt,
    this.localPreference = 100,
    this.bfdRequired = false,
    this.bfdState,
  });

  final String prefix;
  final String nextHop;
  final KingRoutingProtocol protocol;
  final String protocolState;
  final int metric;
  final int administrativeDistance;
  final int localPreference;
  final DateTime observedAt;
  final bool bfdRequired;
  final String? bfdState;

  int? get prefixLength {
    final parts = prefix.split('/');
    if (parts.length != 2) return null;
    final address = InternetAddress.tryParse(parts[0]);
    final length = int.tryParse(parts[1]);
    if (address == null || length == null) return null;
    final max = address.type == InternetAddressType.IPv4 ? 32 : 128;
    return length >= 0 && length <= max ? length : null;
  }

  bool get isStructurallyValid =>
      prefixLength != null &&
      _isIp(nextHop) &&
      InternetAddress.tryParse(prefix.split('/').first)?.type ==
          InternetAddress.tryParse(nextHop)?.type &&
      metric >= 0 &&
      administrativeDistance >= 0 &&
      localPreference >= 0;

  bool isEligible({
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
  }) {
    if (!isStructurallyValid) return false;
    final age = (now ?? DateTime.now().toUtc()).toUtc().difference(observedAt.toUtc());
    if (age > maxAge || age < const Duration(seconds: -5)) return false;
    final state = protocolState.toLowerCase();
    final protocolUp = switch (protocol) {
      KingRoutingProtocol.bgp => state == 'established',
      KingRoutingProtocol.ospf => state == 'full',
      KingRoutingProtocol.bfd => false,
    };
    if (!protocolUp) return false;
    return !bfdRequired || bfdState?.toLowerCase() == 'up';
  }
}

class KingRouteSelection {
  const KingRouteSelection({
    required this.route,
    required this.reason,
    this.standbyRoutes = const <KingRouteCandidate>[],
  });
  final KingRouteCandidate? route;
  final String reason;
  /// Ordered, independently eligible alternatives for failover planning.
  final List<KingRouteCandidate> standbyRoutes;
}

/// Deterministic local route ranking and standby planning; it does not install
/// routes in the OS or claim that a selected next hop is currently reachable.
class KingRouteSelector {
  const KingRouteSelector();

  KingRouteSelection select(
    Iterable<KingRouteCandidate> candidates, {
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
  }) {
    final eligible = candidates.where((route) =>
        route.isEligible(now: now, maxAge: maxAge)).toList();
    if (eligible.isEmpty) {
      return const KingRouteSelection(
        route: null,
        reason: 'هیچ مسیر دارای شواهد تازه و همسایگی عملیاتی وجود ندارد',
      );
    }
    eligible.sort((a, b) {
      final prefix = b.prefixLength!.compareTo(a.prefixLength!);
      if (prefix != 0) return prefix;
      final distance = a.administrativeDistance.compareTo(b.administrativeDistance);
      if (distance != 0) return distance;
      final preference = b.localPreference.compareTo(a.localPreference);
      if (preference != 0) return preference;
      final metric = a.metric.compareTo(b.metric);
      if (metric != 0) return metric;
      return a.nextHop.compareTo(b.nextHop);
    });
    return KingRouteSelection(
      route: eligible.first,
      standbyRoutes: List.unmodifiable(eligible.skip(1)),
      reason: 'انتخاب مسیر اصلی و مسیرهای آماده جایگزین بر اساس طولانی‌ترین Prefix، فاصله مدیریتی، ترجیح و Metric',
    );
  }
}


enum KingRouteFailoverAction {
  initialSelection,
  keepCurrent,
  switchToStandby,
  noHealthyRoute,
}

/// A local failover decision. The owning tunnel/runtime must consume this
/// plan; creating it never changes OS routes or tunnel state.
class KingRouteFailoverDecision {
  const KingRouteFailoverDecision({
    required this.action,
    required this.route,
    required this.reason,
    this.standbyRoutes = const <KingRouteCandidate>[],
  });

  final KingRouteFailoverAction action;
  final KingRouteCandidate? route;
  final String reason;
  final List<KingRouteCandidate> standbyRoutes;

  bool get requiresRuntimeSwitch =>
      action == KingRouteFailoverAction.switchToStandby;
}

/// Plans deterministic failover from fresh route evidence. A healthy active
/// route is sticky to prevent route flapping; stale/down routes are replaced
/// by the best eligible alternative. No route is installed by this planner.
class KingRouteFailoverPlanner {
  const KingRouteFailoverPlanner({this.selector = const KingRouteSelector()});

  final KingRouteSelector selector;

  KingRouteFailoverDecision evaluate({
    required KingRouteCandidate? activeRoute,
    required Iterable<KingRouteCandidate> candidates,
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
  }) {
    final eligible = candidates
        .where((route) => route.isEligible(now: now, maxAge: maxAge))
        .toList(growable: false);

    if (activeRoute != null &&
        activeRoute.isEligible(now: now, maxAge: maxAge)) {
      final alternatives = selector.select(
        eligible.where((route) => !_sameRoute(route, activeRoute)),
        now: now,
        maxAge: maxAge,
      );
      return KingRouteFailoverDecision(
        action: KingRouteFailoverAction.keepCurrent,
        route: activeRoute,
        standbyRoutes: <KingRouteCandidate>[
          if (alternatives.route != null) alternatives.route!,
          ...alternatives.standbyRoutes,
        ],
        reason: 'مسیر فعال هنوز شواهد عملیاتی تازه دارد؛ برای جلوگیری از نوسان حفظ شد',
      );
    }

    final selection = selector.select(eligible, now: now, maxAge: maxAge);
    if (selection.route == null) {
      return const KingRouteFailoverDecision(
        action: KingRouteFailoverAction.noHealthyRoute,
        route: null,
        reason: 'هیچ مسیر جایگزین سالم و دارای شواهد تازه وجود ندارد',
      );
    }
    return KingRouteFailoverDecision(
      action: activeRoute == null
          ? KingRouteFailoverAction.initialSelection
          : KingRouteFailoverAction.switchToStandby,
      route: selection.route,
      standbyRoutes: selection.standbyRoutes,
      reason: activeRoute == null
          ? 'مسیر اولیه از میان مسیرهای دارای شواهد تازه انتخاب شد'
          : 'مسیر فعال نامعتبر یا منقضی است؛ بهترین مسیر جایگزین انتخاب شد',
    );
  }

  bool _sameRoute(KingRouteCandidate a, KingRouteCandidate b) =>
      a.prefix == b.prefix &&
      a.nextHop == b.nextHop &&
      a.protocol == b.protocol;
}
