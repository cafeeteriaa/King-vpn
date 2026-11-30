import 'dart:io';

/// Independent domestic/global network evidence model for Smart Pilot ∞.
enum LinkHealth { unknown, healthy, degraded, unreachable }
enum DetectedNetworkMode { unknown, domesticOnly, globalOnly, dualStack, offline }

/// Internal route selected by the single Smart Pilot controller.
enum PilotNetworkStrategy { domestic, global, preserve, offline }

class PilotRouteEndpointSample {
  const PilotRouteEndpointSample({required this.route, required this.sourceId, required this.sampledAt, required this.attempted, required this.tlsSucceeded, this.latencyMs});
  final String route;
  final String sourceId;
  final DateTime sampledAt;
  final bool attempted;
  final bool tlsSucceeded;
  final int? latencyMs;
}

class NetworkEvidence {
  const NetworkEvidence({
    required this.domestic,
    required this.global,
    this.domesticSamples = 0,
    this.globalSamples = 0,
    this.domesticSuccesses = 0,
    this.globalSuccesses = 0,
    this.domesticLatencyMs,
    this.globalLatencyMs,
    this.domesticTlsReachabilityVerified = false,
    this.globalTlsReachabilityVerified = false,
    this.domesticIpv6Successes = 0,
    this.globalIpv6Successes = 0,
    this.domesticIpv6LatencyMs,
    this.globalIpv6LatencyMs,
    this.endpointSamples = const <PilotRouteEndpointSample>[],
  });

  final LinkHealth domestic;
  final LinkHealth global;
  final int domesticSamples;
  final int globalSamples;
  final int domesticSuccesses;
  final int globalSuccesses;
  final int? domesticLatencyMs;
  final int? globalLatencyMs;
  final bool domesticTlsReachabilityVerified;
  final bool globalTlsReachabilityVerified;
  /// IPv6 path reachability is tracked separately from authenticated TLS.
  final int domesticIpv6Successes;
  final int globalIpv6Successes;
  final int? domesticIpv6LatencyMs;
  final int? globalIpv6LatencyMs;
  final List<PilotRouteEndpointSample> endpointSamples;

  Map<String, Object?> toMap() => <String, Object?>{
    'domestic': domestic.name,
    'global': global.name,
    'domesticSamples': domesticSamples,
    'globalSamples': globalSamples,
    'domesticSuccesses': domesticSuccesses,
    'globalSuccesses': globalSuccesses,
    'domesticLatencyMs': domesticLatencyMs,
    'globalLatencyMs': globalLatencyMs,
    'domesticIpv6Successes': domesticIpv6Successes,
    'globalIpv6Successes': globalIpv6Successes,
    'domesticIpv6LatencyMs': domesticIpv6LatencyMs,
    'globalIpv6LatencyMs': globalIpv6LatencyMs,
    'confidence': confidence,
    'mode': mode.name,
    'classificationVerified': classificationVerified,
    'endpointEvidenceCount': endpointSamples.length,
  };

  NetworkEvidence withIpv6Evidence({
    required int domesticIpv6Successes,
    required int globalIpv6Successes,
    int? domesticIpv6LatencyMs,
    int? globalIpv6LatencyMs,
  }) => NetworkEvidence(
    domestic: domestic,
    global: global,
    domesticSamples: domesticSamples,
    globalSamples: globalSamples,
    domesticSuccesses: this.domesticSuccesses,
    globalSuccesses: this.globalSuccesses,
    domesticLatencyMs: this.domesticLatencyMs,
    globalLatencyMs: this.globalLatencyMs,
    domesticTlsReachabilityVerified: domesticTlsReachabilityVerified,
    globalTlsReachabilityVerified: globalTlsReachabilityVerified,
    domesticIpv6Successes: domesticIpv6Successes,
    globalIpv6Successes: globalIpv6Successes,
    domesticIpv6LatencyMs: domesticIpv6LatencyMs,
    globalIpv6LatencyMs: globalIpv6LatencyMs,
    endpointSamples: endpointSamples,
  );

  DetectedNetworkMode get mode {
    if (domesticSamples < 3 || globalSamples < 3 ||
        domesticSuccesses < 0 || globalSuccesses < 0 ||
        domesticSuccesses > domesticSamples || globalSuccesses > globalSamples ||
        (domestic == LinkHealth.healthy && domesticSuccesses < 3) ||
        (global == LinkHealth.healthy && globalSuccesses < 3) ||
        (domestic == LinkHealth.unreachable && domesticSuccesses != 0) ||
        (global == LinkHealth.unreachable && globalSuccesses != 0)) {
      return DetectedNetworkMode.unknown;
    }
    if (domestic == LinkHealth.unknown && global == LinkHealth.unknown) {
      return DetectedNetworkMode.unknown;
    }
    // A degraded group means only a minority of endpoints responded; do not
    // label it as a confirmed network class or infer the other side is unavailable.
    if (domestic == LinkHealth.degraded || global == LinkHealth.degraded) {
      return DetectedNetworkMode.unknown;
    }
    final domesticUp = domestic == LinkHealth.healthy;
    final globalUp = global == LinkHealth.healthy;
    final domesticIpv6Hint = domesticIpv6Successes >= 2;
    final globalIpv6Hint = globalIpv6Successes >= 2;
    if (!domesticUp && !globalUp) {
      if (domestic == LinkHealth.unreachable && global == LinkHealth.unreachable) {
        // TCP/443 over IPv6 is only a path hint; it prevents a false offline
        // label but never upgrades the route to verified HTTPS reachability.
        return domesticIpv6Hint || globalIpv6Hint
            ? DetectedNetworkMode.unknown
            : DetectedNetworkMode.offline;
      }
      return DetectedNetworkMode.unknown;
    }
    if (domesticUp && globalUp) return DetectedNetworkMode.dualStack;
    if (domesticUp && global == LinkHealth.unreachable) {
      return globalIpv6Hint
          ? DetectedNetworkMode.unknown
          : DetectedNetworkMode.domesticOnly;
    }
    if (globalUp && domestic == LinkHealth.unreachable) {
      return domesticIpv6Hint
          ? DetectedNetworkMode.unknown
          : DetectedNetworkMode.globalOnly;
    }
    return DetectedNetworkMode.unknown;
  }

  /// TLS reachability is not proof that VPN tunnel traffic is passing.
  /// This helper reports only the matching endpoint group's TLS evidence.
  bool acceptsTlsReachability({required bool nationalOnly}) {
    if (nationalOnly) {
      return domestic == LinkHealth.healthy &&
          domesticSamples >= 3 &&
          domesticSuccesses >= 3 &&
          domesticTlsReachabilityVerified;
    }
    return global == LinkHealth.healthy &&
        globalSamples >= 3 &&
        globalSuccesses >= 3 &&
        globalTlsReachabilityVerified;
  }

  /// A route class is verified only when both endpoint groups were sampled
  /// sufficiently and the resulting mode is decisive. This is distinct from
  /// the successful-handshake ratio: a confirmed domestic-only or offline
  /// network can be correctly classified even though few/no routes succeed.
  bool get classificationVerified =>
      domesticSamples >= 3 &&
      globalSamples >= 3 &&
      domesticSuccesses >= 0 &&
      domesticSuccesses <= domesticSamples &&
      globalSuccesses >= 0 &&
      globalSuccesses <= globalSamples &&
      (domestic == LinkHealth.healthy
          ? domesticSuccesses >= 3
          : domestic == LinkHealth.unreachable && domesticSuccesses == 0) &&
      (global == LinkHealth.healthy
          ? globalSuccesses >= 3
          : global == LinkHealth.unreachable && globalSuccesses == 0) &&
      mode != DetectedNetworkMode.unknown;

  double get confidence {
    // Invalid counters are not evidence. In particular, successes greater
    // than attempts must never create confidence through a clamped ratio.
    if (domesticSamples < 0 ||
        globalSamples < 0 ||
        domesticSuccesses < 0 ||
        globalSuccesses < 0 ||
        domesticSuccesses > domesticSamples ||
        globalSuccesses > globalSamples) {
      return 0;
    }
    final successfulSamples = domesticSuccesses + globalSuccesses;
    final attemptedSamples = domesticSamples + globalSamples;
    if (successfulSamples <= 0 || attemptedSamples <= 0) return 0;
    final coverage = (successfulSamples / attemptedSamples).clamp(0, 1).toDouble();
    final verified = (domestic == LinkHealth.healthy &&
                domesticSamples >= 3 &&
                domesticSuccesses >= 3 &&
                domesticTlsReachabilityVerified
            ? 1
            : 0) +
        (global == LinkHealth.healthy &&
                globalSamples >= 3 &&
                globalSuccesses >= 3 &&
                globalTlsReachabilityVerified
            ? 1
            : 0);
    return (coverage * (0.55 + verified * 0.225)).clamp(0, 1).toDouble();
  }
}


/// Conservative strategy selection with minimum evidence requirements.
/// Partial evidence preserves the last strategy instead of guessing.
PilotNetworkStrategy choosePilotNetworkStrategy(NetworkEvidence evidence) {
  // A single successful endpoint is only a hint (degraded), not enough to
  // change the active route. Require the scanner's >=2/3 quorum on each side.
  final countersValid = evidence.domesticSamples >= 0 &&
      evidence.globalSamples >= 0 &&
      evidence.domesticSuccesses >= 0 &&
      evidence.globalSuccesses >= 0 &&
      evidence.domesticSuccesses <= evidence.domesticSamples &&
      evidence.globalSuccesses <= evidence.globalSamples;
  if (!countersValid) return PilotNetworkStrategy.preserve;

  final domesticConfirmed = evidence.domestic == LinkHealth.healthy &&
      evidence.domesticSamples >= 3 &&
      evidence.domesticSuccesses >= 3;
  final globalConfirmed = evidence.global == LinkHealth.healthy &&
      evidence.globalSamples >= 3 &&
      evidence.globalSuccesses >= 3;
  // Two independent failed probes remain the minimum failure quorum. The
  // production probe itself attempts all five targets before emitting an
  // unreachable group; this also preserves compatibility with older callers.
  final domesticFailed = evidence.domestic == LinkHealth.unreachable &&
      evidence.domesticSamples >= 2 && evidence.domesticSuccesses == 0;
  final globalFailed = evidence.global == LinkHealth.unreachable &&
      evidence.globalSamples >= 2 && evidence.globalSuccesses == 0;

  // A contradictory IPv6 path is a reason to preserve the current route,
  // not proof that HTTPS works over IPv6. Do not label the opposite family cut.
  if (domesticConfirmed && globalFailed && evidence.globalIpv6Successes >= 2) {
    return PilotNetworkStrategy.preserve;
  }
  if (globalConfirmed && domesticFailed && evidence.domesticIpv6Successes >= 2) {
    return PilotNetworkStrategy.preserve;
  }
  if (domesticConfirmed && globalConfirmed) {
    final domesticMs = evidence.domesticLatencyMs;
    final globalMs = evidence.globalLatencyMs;
    if (domesticMs != null && globalMs != null &&
        domesticMs >= 0 && globalMs >= 0 &&
        domesticMs <= 600000 && globalMs <= 600000) {
      // Switch only for a material gain; avoid oscillation on tiny variations.
      if (domesticMs <= globalMs * 0.80 && globalMs - domesticMs >= 80) {
        return PilotNetworkStrategy.domestic;
      }
      if (globalMs <= domesticMs * 0.80 && domesticMs - globalMs >= 80) {
        return PilotNetworkStrategy.global;
      }
    }
    return PilotNetworkStrategy.preserve;
  }
  if (domesticConfirmed && !globalConfirmed && globalFailed) return PilotNetworkStrategy.domestic;
  if (globalConfirmed && !domesticConfirmed && domesticFailed) return PilotNetworkStrategy.global;
  if (domesticFailed && globalFailed) {
    final domesticIpv6 = evidence.domesticIpv6Successes >= 2;
    final globalIpv6 = evidence.globalIpv6Successes >= 2;
    // When TLS is filtered on both families, a directional IPv6 path quorum
    // can still choose which source pool to try first. This is only a route
    // preference: configs still require real tunnel-traffic validation.
    if (domesticIpv6 && !globalIpv6) return PilotNetworkStrategy.domestic;
    if (globalIpv6 && !domesticIpv6) return PilotNetworkStrategy.global;
    if (domesticIpv6 && globalIpv6) return PilotNetworkStrategy.preserve;
    return PilotNetworkStrategy.offline;
  }
  return PilotNetworkStrategy.preserve;
}


/// A stable, testable snapshot of the non-VPN network interfaces.
class KingNetworkInterfaceSnapshot {
  const KingNetworkInterfaceSnapshot({
    required this.name,
    required this.addresses,
  });

  final String name;
  final List<String> addresses;
}

/// Fingerprints the active physical network without including the VPN TUN.
/// The result changes when the active interface or its addresses change.
class KingNetworkFingerprint {
  KingNetworkFingerprint._();

  static final RegExp _vpnInterfaceName = RegExp(
    r'^(?:tun|tap|ppp|wg|awg|utun|vpn|ipsec|xfrm|tailscale|wireguard|xray|v2ray|zerotier|zt|warp|amnezia|singbox|mihomo|clash|tunl|ip6tnl|sit|gre|gretap|ipip|vti|vti6)[0-9]*$',
    caseSensitive: false,
  );

  /// Shared Android/Linux VPN-interface classifier used by fingerprints and
  /// the background scanner's fail-closed guard.
  static bool isVpnInterfaceName(String value) =>
      _vpnInterfaceName.hasMatch(value.trim());
  // Narrower allowlist for proving that the app's VPN runtime installed a
  // service-style tunnel. Generic kernel tunnels and third-party overlays are
  // excluded from physical fingerprints but cannot certify KING VPN startup.
  static final RegExp _activeVpnServiceInterfaceName = RegExp(
    r'^(?:tun|tap|utun|vpn|ppp|wg|awg|wireguard|xray|v2ray|amnezia|singbox|mihomo|clash|ipsec|xfrm)[0-9]*$',
    caseSensitive: false,
  );

  static bool isActiveVpnServiceInterfaceName(String value) =>
      _activeVpnServiceInterfaceName.hasMatch(value.trim());

  static String fromInterfaces(
    Iterable<KingNetworkInterfaceSnapshot> interfaces,
  ) {
    final values = <String>{};
    for (final interface in interfaces) {
      final name = interface.name.trim().toLowerCase();
      if (name.isEmpty || isVpnInterfaceName(name)) continue;
      for (final rawAddress in interface.addresses) {
        final address = rawAddress.trim();
        if (address.isEmpty || address == '127.0.0.1' || address == '::1') {
          continue;
        }
        values.add('$name|$address');
      }
    }
    final sorted = values.toList()..sort();
    return sorted.join(';');
  }

  static List<String> parseDefaultRoutes({
    Iterable<String> ipv4Lines = const <String>[],
    Iterable<String> ipv6Lines = const <String>[],
  }) {
    final routes = <String>{};
    for (final line in ipv4Lines) {
      final fields = line.trim().split(RegExp(r'\s+'));
      if (fields.length < 8 || fields[1] != '00000000' || fields[7] != '00000000') continue;
      final flags = int.tryParse(fields[3], radix: 16) ?? 0;
      final iface = fields[0].toLowerCase();
      if ((flags & 1) == 0 || isVpnInterfaceName(iface)) continue;
      routes.add('v4:$iface:${fields[2]}:${fields[6]}');
    }
    for (final line in ipv6Lines) {
      final fields = line.trim().split(RegExp(r'\s+'));
      if (fields.length < 10 ||
          fields[0] != List<String>.filled(32, '0').join() ||
          fields[1].toLowerCase() != '00' ||
          fields[3].toLowerCase() != '00') continue;
      final flags = int.tryParse(fields[8], radix: 16) ?? 0;
      final iface = fields[9].toLowerCase();
      if ((flags & 1) == 0 || _vpnInterfaceName.hasMatch(iface)) continue;
      routes.add('v6:$iface:${fields[4]}:${fields[5]}');
    }
    return routes.toList()..sort();
  }

  /// Classifies the interface(s) that actually own the default route, not
  /// merely interfaces that happen to be up. Simultaneous Wi-Fi and cellular
  /// defaults remain "mixed" instead of being guessed as Wi-Fi.
  static String classifyDefaultRouteInterfaces(Iterable<String> routes) {
    final types = <String>{};
    for (final route in routes) {
      final fields = route.trim().split(':');
      if (fields.length < 2) continue;
      final iface = fields[1].trim().toLowerCase();
      if (iface.isEmpty || isVpnInterfaceName(iface)) continue;
      if (iface.startsWith('wlan') || iface.startsWith('wifi')) {
        types.add('wifi');
      } else if (iface.contains('rmnet') ||
          iface.startsWith('ccmni') ||
          iface.startsWith('pdp') ||
          iface.startsWith('wwan') ||
          iface.contains('cell')) {
        types.add('mob');
      } else {
        types.add('net');
      }
    }
    if (types.isEmpty) return 'unknown';
    if (types.length > 1) return 'mixed';
    return types.single;
  }

  static String withDefaultRoutes(String interfaces, Iterable<String> routes) {
    final sorted = routes.toList()..sort();
    // A physical interface list alone cannot identify the active egress when
    // Wi-Fi and cellular are simultaneously up. Missing either side of the
    // fingerprint is therefore unknown evidence, not a stable network ID.
    if (interfaces.trim().isEmpty || sorted.isEmpty) return '';
    return '$interfaces#${sorted.join(';')}';
  }

  static Future<String> capture() async {
    final interfaces = await NetworkInterface.list(includeLoopback: false);
    final interfaceFingerprint = fromInterfaces(interfaces.map((interface) =>
        KingNetworkInterfaceSnapshot(
          name: interface.name,
          addresses: interface.addresses
              .where((address) => !address.isLoopback)
              .map((address) => address.address)
              .toList(growable: false),
        )));
    // Interface lists alone miss a default-route switch when Wi-Fi and cellular
    // are both up. Linux/Android route tables provide the active default egress.
    Future<List<String>> readRoutes(String path) async {
      try {
        return await File(path).readAsLines();
      } catch (_) {
        return const <String>[];
      }
    }
    final ipv4 = await readRoutes('/proc/net/route');
    final ipv6 = await readRoutes('/proc/net/ipv6_route');
    final defaults = parseDefaultRoutes(ipv4Lines: ipv4, ipv6Lines: ipv6);
    return withDefaultRoutes(interfaceFingerprint, defaults);
  }

  static bool changed(String before, String after) =>
      before.trim().isEmpty || after.trim().isEmpty || before != after;
}

/// Monotonic fail-closed guard for long-running network discovery.
class KingNetworkScanGuard {
  KingNetworkScanGuard({required this.initialFingerprint})
      : _cancelled = initialFingerprint.trim().isEmpty;

  final String initialFingerprint;
  bool _cancelled;

  bool get shouldCancel => _cancelled;

  void observe({
    required bool vpnInterfaceActive,
    required String currentFingerprint,
  }) {
    if (vpnInterfaceActive ||
        KingNetworkFingerprint.changed(initialFingerprint, currentFingerprint)) {
      _cancelled = true;
    }
  }
}
,
    caseSensitive: false,
  );

  static bool isActiveVpnServiceInterfaceName(String value) =>
      _activeVpnServiceInterfaceName.hasMatch(value.trim());

  static String fromInterfaces(
    Iterable<KingNetworkInterfaceSnapshot> interfaces,
  ) {
    final values = <String>{};
    for (final interface in interfaces) {
      final name = interface.name.trim().toLowerCase();
      if (name.isEmpty || isVpnInterfaceName(name)) continue;
      for (final rawAddress in interface.addresses) {
        final address = rawAddress.trim();
        if (address.isEmpty || address == '127.0.0.1' || address == '::1') {
          continue;
        }
        values.add('$name|$address');
      }
    }
    final sorted = values.toList()..sort();
    return sorted.join(';');
  }

  static List<String> parseDefaultRoutes({
    Iterable<String> ipv4Lines = const <String>[],
    Iterable<String> ipv6Lines = const <String>[],
  }) {
    final routes = <String>{};
    for (final line in ipv4Lines) {
      final fields = line.trim().split(RegExp(r'\s+'));
      if (fields.length < 8 || fields[1] != '00000000' || fields[7] != '00000000') continue;
      final flags = int.tryParse(fields[3], radix: 16) ?? 0;
      final iface = fields[0].toLowerCase();
      if ((flags & 1) == 0 || isVpnInterfaceName(iface)) continue;
      routes.add('v4:$iface:${fields[2]}:${fields[6]}');
    }
    for (final line in ipv6Lines) {
      final fields = line.trim().split(RegExp(r'\s+'));
      if (fields.length < 10 ||
          fields[0] != List<String>.filled(32, '0').join() ||
          fields[1].toLowerCase() != '00' ||
          fields[3].toLowerCase() != '00') continue;
      final flags = int.tryParse(fields[8], radix: 16) ?? 0;
      final iface = fields[9].toLowerCase();
      if ((flags & 1) == 0 || _vpnInterfaceName.hasMatch(iface)) continue;
      routes.add('v6:$iface:${fields[4]}:${fields[5]}');
    }
    return routes.toList()..sort();
  }

  /// Classifies the interface(s) that actually own the default route, not
  /// merely interfaces that happen to be up. Simultaneous Wi-Fi and cellular
  /// defaults remain "mixed" instead of being guessed as Wi-Fi.
  static String classifyDefaultRouteInterfaces(Iterable<String> routes) {
    final types = <String>{};
    for (final route in routes) {
      final fields = route.trim().split(':');
      if (fields.length < 2) continue;
      final iface = fields[1].trim().toLowerCase();
      if (iface.isEmpty || isVpnInterfaceName(iface)) continue;
      if (iface.startsWith('wlan') || iface.startsWith('wifi')) {
        types.add('wifi');
      } else if (iface.contains('rmnet') ||
          iface.startsWith('ccmni') ||
          iface.startsWith('pdp') ||
          iface.startsWith('wwan') ||
          iface.contains('cell')) {
        types.add('mob');
      } else {
        types.add('net');
      }
    }
    if (types.isEmpty) return 'unknown';
    if (types.length > 1) return 'mixed';
    return types.single;
  }

  static String withDefaultRoutes(String interfaces, Iterable<String> routes) {
    final sorted = routes.toList()..sort();
    // A physical interface list alone cannot identify the active egress when
    // Wi-Fi and cellular are simultaneously up. Missing either side of the
    // fingerprint is therefore unknown evidence, not a stable network ID.
    if (interfaces.trim().isEmpty || sorted.isEmpty) return '';
    return '$interfaces#${sorted.join(';')}';
  }

  static Future<String> capture() async {
    final interfaces = await NetworkInterface.list(includeLoopback: false);
    final interfaceFingerprint = fromInterfaces(interfaces.map((interface) =>
        KingNetworkInterfaceSnapshot(
          name: interface.name,
          addresses: interface.addresses
              .where((address) => !address.isLoopback)
              .map((address) => address.address)
              .toList(growable: false),
        )));
    // Interface lists alone miss a default-route switch when Wi-Fi and cellular
    // are both up. Linux/Android route tables provide the active default egress.
    Future<List<String>> readRoutes(String path) async {
      try {
        return await File(path).readAsLines();
      } catch (_) {
        return const <String>[];
      }
    }
    final ipv4 = await readRoutes('/proc/net/route');
    final ipv6 = await readRoutes('/proc/net/ipv6_route');
    final defaults = parseDefaultRoutes(ipv4Lines: ipv4, ipv6Lines: ipv6);
    return withDefaultRoutes(interfaceFingerprint, defaults);
  }

  static bool changed(String before, String after) =>
      before.trim().isEmpty || after.trim().isEmpty || before != after;
}

/// Monotonic fail-closed guard for long-running network discovery.
class KingNetworkScanGuard {
  KingNetworkScanGuard({required this.initialFingerprint})
      : _cancelled = initialFingerprint.trim().isEmpty;

  final String initialFingerprint;
  bool _cancelled;

  bool get shouldCancel => _cancelled;

  void observe({
    required bool vpnInterfaceActive,
    required String currentFingerprint,
  }) {
    if (vpnInterfaceActive ||
        KingNetworkFingerprint.changed(initialFingerprint, currentFingerprint)) {
      _cancelled = true;
    }
  }
}
