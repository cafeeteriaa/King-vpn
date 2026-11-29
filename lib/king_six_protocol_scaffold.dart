import 'dart:convert';

/// The six protocol families selected for the KING VPN shared runtime.
/// This catalog is structural; it does not claim six native cores are integrated.
enum KingSixProtocol { xray, hysteria2, singBox, shadowsocks, wireGuard, amneziaWg }
enum KingSixProtocolReadiness { integrated, scaffoldOnly }
enum KingProtocolRuntimeState { idle, starting, started, verified, stopping, stopped, unavailable, failed }

class KingSixProtocolSpec {
  const KingSixProtocolSpec({
    required this.protocol, required this.id, required this.displayName,
    required this.configKind, required this.readiness, required this.priority,
    required this.nativeRuntime,
  });
  final KingSixProtocol protocol;
  final String id, displayName, configKind, nativeRuntime;
  final KingSixProtocolReadiness readiness;
  final int priority;
  Map<String, Object?> toMap() => <String, Object?>{
    'id': id, 'displayName': displayName, 'configKind': configKind,
    'readiness': readiness.name, 'priority': priority,
    'nativeRuntime': nativeRuntime, 'lifecycleOwner': 'king_universal',
  };
}

class KingSixProtocolCatalog {
  KingSixProtocolCatalog._();
  static const List<KingSixProtocolSpec> all = <KingSixProtocolSpec>[
    KingSixProtocolSpec(protocol: KingSixProtocol.xray, id: 'xray',
      displayName: 'Xray', configKind: 'VLESS/VMess/Trojan/SS URI or Xray JSON',
      readiness: KingSixProtocolReadiness.integrated, priority: 0,
      nativeRuntime: 'Existing flutter_v2ray_client integration'),
    KingSixProtocolSpec(protocol: KingSixProtocol.hysteria2, id: 'hysteria2',
      displayName: 'Hysteria 2', configKind: 'hy2:// or hysteria2:// URI',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 10,
      nativeRuntime: 'Native QUIC-capable core required'),
    KingSixProtocolSpec(protocol: KingSixProtocol.singBox, id: 'singbox',
      displayName: 'sing-box', configKind: 'sing-box JSON outbound configuration',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 20,
      nativeRuntime: 'Pinned sing-box Android/libbox runtime required'),
    KingSixProtocolSpec(protocol: KingSixProtocol.shadowsocks, id: 'shadowsocks',
      displayName: 'Shadowsocks', configKind: 'ss:// share URI',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 30,
      nativeRuntime: 'Compatible Shadowsocks core or sing-box outbound'),
    KingSixProtocolSpec(protocol: KingSixProtocol.wireGuard, id: 'wireguard',
      displayName: 'WireGuard', configKind: 'WireGuard .conf profile',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 40,
      nativeRuntime: 'Android WireGuard userspace/TUN adapter required'),
    KingSixProtocolSpec(protocol: KingSixProtocol.amneziaWg, id: 'amneziawg',
      displayName: 'AmneziaWG', configKind: 'AmneziaWG .conf with protocol extensions',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 50,
      nativeRuntime: 'Compatible AmneziaWG userspace/TUN adapter required'),
  ];

  static KingSixProtocolSpec? find(String id) {
    for (final spec in all) { if (spec.id == id) return spec; }
    return null;
  }

  static Map<String, Object?> snapshot() => <String, Object?>{
    'lifecycleOwner': 'king_universal',
    'protocolCount': all.length,
    'protocols': all.map((spec) => spec.toMap()).toList(growable: false),
    'nativeRuntimeIntegrated': all.where((s) => s.readiness == KingSixProtocolReadiness.integrated)
        .map((s) => s.id).toList(growable: false),
    'scaffoldOnly': all.where((s) => s.readiness == KingSixProtocolReadiness.scaffoldOnly)
        .map((s) => s.id).toList(growable: false),
  };
}

/// Platform drivers are injected by native integrations. This contract owns no
/// TUN, scheduler, retry loop or background worker.
abstract class KingProtocolNativeDriver {
  Future<bool> start(String configuration);
  Future<bool> verifyTunnelTraffic();
  Future<void> stop();
}

class KingProtocolAdapterResult {
  const KingProtocolAdapterResult({
    required this.started, required this.trafficVerified,
    required this.state, required this.detail,
  });
  final bool started, trafficVerified;
  final KingProtocolRuntimeState state;
  final String detail;
}

/// Fail-closed runtime shell. A missing native driver never simulates success.
class KingSixProtocolRuntimeAdapter {
  KingSixProtocolRuntimeAdapter({
    required this.protocol, required this.configuration, this.driver,
  });
  final KingSixProtocol protocol;
  final String configuration;
  final KingProtocolNativeDriver? driver;
  KingProtocolRuntimeState _state = KingProtocolRuntimeState.idle;

  KingProtocolRuntimeState get state => _state;
  String get id => KingSixProtocolCatalog.all.singleWhere((s) => s.protocol == protocol).id;
  bool get configurationValid => KingSixProtocolConfigValidator.validate(protocol, configuration);

  Future<KingProtocolAdapterResult> connect() async {
    final native = driver;
    if (native == null) {
      _state = KingProtocolRuntimeState.unavailable;
      return _result(false, false, 'native_runtime_not_integrated');
    }
    if (!configurationValid) {
      _state = KingProtocolRuntimeState.failed;
      return _result(false, false, 'invalid_or_incompatible_configuration');
    }
    if (_state == KingProtocolRuntimeState.starting || _state == KingProtocolRuntimeState.stopping) {
      return _result(false, false, 'adapter_transition_in_progress');
    }
    _state = KingProtocolRuntimeState.starting;
    var startAttempted = false;
    try {
      startAttempted = true;
      final started = await native.start(configuration);
      if (!started) {
        _state = KingProtocolRuntimeState.failed;
        return _result(false, false, 'native_start_failed');
      }
      _state = KingProtocolRuntimeState.started;
      final verified = await native.verifyTunnelTraffic();
      if (!verified) {
        await native.stop();
        _state = KingProtocolRuntimeState.failed;
        return _result(true, false, 'real_tunnel_traffic_not_verified');
      }
      _state = KingProtocolRuntimeState.verified;
      return _result(true, true, 'real_tunnel_traffic_verified');
    } catch (error) {
      if (startAttempted) {
        try { await native.stop(); } catch (_) {}
      }
      _state = KingProtocolRuntimeState.failed;
      return _result(false, false, 'native_runtime_error:' + error.runtimeType.toString());
    }
  }

  Future<void> disconnect() async {
    final native = driver;
    if (native == null) {
      _state = KingProtocolRuntimeState.stopped;
      return;
    }
    _state = KingProtocolRuntimeState.stopping;
    try {
      await native.stop();
      _state = KingProtocolRuntimeState.stopped;
    } catch (_) {
      _state = KingProtocolRuntimeState.failed;
      rethrow;
    }
  }

  KingProtocolAdapterResult _result(bool started, bool verified, String detail) =>
      KingProtocolAdapterResult(started: started, trafficVerified: verified,
        state: _state, detail: detail);

  /// No profile, token, password or key is emitted in diagnostics.
  Map<String, Object?> diagnosticSnapshot() => <String, Object?>{
    'adapterId': id, 'state': _state.name,
    'configurationValid': configurationValid,
    'nativeDriverAttached': driver != null,
    'lifecycleOwner': 'king_universal',
  };
}

class KingSixProtocolConfigValidator {
  KingSixProtocolConfigValidator._();

  static bool validate(KingSixProtocol protocol, String raw) {
    final value = raw.trim();
    if (value.isEmpty || value.length > 1024 * 1024) return false;
    switch (protocol) {
      case KingSixProtocol.xray:
        return _uri(value, const {'vless', 'vmess', 'trojan', 'ss'}) || _jsonOutbounds(value, requireEndpoint: false);
      case KingSixProtocol.hysteria2:
        return _uri(value, const {'hy2', 'hysteria2'});
      case KingSixProtocol.singBox:
        return _jsonOutbounds(value, requireEndpoint: true);
      case KingSixProtocol.shadowsocks:
        return _uri(value, const {'ss'});
      case KingSixProtocol.wireGuard:
        return _wireGuard(value, amnezia: false);
      case KingSixProtocol.amneziaWg:
        return _wireGuard(value, amnezia: true);
    }
  }

  static bool _uri(String value, Set<String> schemes) {
    final uri = Uri.tryParse(value);
    if (uri == null || !schemes.contains(uri.scheme.toLowerCase())) return false;
    if (uri.host.isEmpty || uri.userInfo.isEmpty) return false;
    return !uri.hasPort || (uri.port > 0 && uri.port <= 65535);
  }

  static bool _jsonOutbounds(String value, {required bool requireEndpoint}) {
    try {
      final decoded = jsonDecode(value);
      if (decoded is! Map || decoded['outbounds'] is! List) return false;
      if (!requireEndpoint) return true;
      return (decoded['outbounds'] as List).any((item) {
        if (item is! Map) return false;
        final server = item['server'], port = item['server_port'], type = item['type'];
        return server is String && server.trim().isNotEmpty &&
          port is num && port > 0 && port <= 65535 &&
          type is String && type.trim().isNotEmpty;
      });
    } catch (_) { return false; }
  }

  static bool _wireGuard(String value, {required bool amnezia}) {
    final sections = RegExp(r'^\[(Interface|Peer)\]\s*$', multiLine: true).hasMatch(value);
    final privateKey = RegExp(r'^PrivateKey\s*=\s*\S+', multiLine: true).hasMatch(value);
    final publicKey = RegExp(r'^PublicKey\s*=\s*\S+', multiLine: true).hasMatch(value);
    final endpoint = RegExp(r'^Endpoint\s*=\s*\S+:\d+', multiLine: true).hasMatch(value);
    final allowed = RegExp(r'^AllowedIPs\s*=\s*\S+', multiLine: true).hasMatch(value);
    if (!sections || !privateKey || !publicKey || !endpoint || !allowed) return false;
    if (amnezia && !RegExp(r'^(Jc|Jmin|Jmax|S[1-4]|H[1-4])\s*=', multiLine: true).hasMatch(value)) return false;
    return true;
  }
}
