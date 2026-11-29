import 'dart:convert';
import 'dart:io';

/// The six protocol families selected for the KING VPN shared runtime.
/// This catalog is structural; it does not claim six native cores are integrated.
enum KingSixProtocol { xray, hysteria2, singBox, shadowsocks, wireGuard, amneziaWg }
enum KingSixProtocolReadiness { integrated, scaffoldOnly }
enum KingNativeRuntimeFamily { xray, singBoxLibbox, amneziaWgGo }
enum KingProtocolRuntimeState { idle, starting, started, verified, stopping, stopped, unavailable, failed }

class KingSixProtocolSpec {
  const KingSixProtocolSpec({
    required this.protocol, required this.id, required this.displayName,
    required this.configKind, required this.readiness, required this.priority,
    required this.nativeRuntime, required this.runtimeFamily,
  });
  final KingSixProtocol protocol;
  final String id, displayName, configKind, nativeRuntime;
  final KingSixProtocolReadiness readiness;
  final KingNativeRuntimeFamily runtimeFamily;
  final int priority;
  Map<String, Object?> toMap() => <String, Object?>{
    'id': id, 'displayName': displayName, 'configKind': configKind,
    'readiness': readiness.name, 'priority': priority,
    'nativeRuntime': nativeRuntime, 'runtimeFamily': runtimeFamily.name,
    'lifecycleOwner': 'king_universal',
  };
}

class KingSixProtocolCatalog {
  KingSixProtocolCatalog._();
  static const List<KingSixProtocolSpec> all = <KingSixProtocolSpec>[
    KingSixProtocolSpec(protocol: KingSixProtocol.xray, id: 'xray',
      displayName: 'Xray', configKind: 'VLESS/VMess/Trojan/SS URI or Xray JSON',
      readiness: KingSixProtocolReadiness.integrated, priority: 0,
      nativeRuntime: 'Existing flutter_v2ray_client integration',
      runtimeFamily: KingNativeRuntimeFamily.xray),
    KingSixProtocolSpec(protocol: KingSixProtocol.hysteria2, id: 'hysteria2',
      displayName: 'Hysteria 2', configKind: 'hy2:// or hysteria2:// URI',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 10,
      nativeRuntime: 'Shared sing-box Android libbox runtime',
      runtimeFamily: KingNativeRuntimeFamily.singBoxLibbox),
    KingSixProtocolSpec(protocol: KingSixProtocol.singBox, id: 'singbox',
      displayName: 'sing-box', configKind: 'sing-box JSON outbound configuration',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 20,
      nativeRuntime: 'Shared sing-box Android libbox runtime',
      runtimeFamily: KingNativeRuntimeFamily.singBoxLibbox),
    KingSixProtocolSpec(protocol: KingSixProtocol.shadowsocks, id: 'shadowsocks',
      displayName: 'Shadowsocks', configKind: 'ss:// share URI or sing-box JSON',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 30,
      nativeRuntime: 'Shared sing-box Android libbox runtime',
      runtimeFamily: KingNativeRuntimeFamily.singBoxLibbox),
    KingSixProtocolSpec(protocol: KingSixProtocol.wireGuard, id: 'wireguard',
      displayName: 'WireGuard', configKind: 'WireGuard .conf profile',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 40,
      nativeRuntime: 'Shared AmneziaWG Go userspace runtime in WireGuard-compatible mode',
      runtimeFamily: KingNativeRuntimeFamily.amneziaWgGo),
    KingSixProtocolSpec(protocol: KingSixProtocol.amneziaWg, id: 'amneziawg',
      displayName: 'AmneziaWG', configKind: 'AmneziaWG .conf with protocol extensions',
      readiness: KingSixProtocolReadiness.scaffoldOnly, priority: 50,
      nativeRuntime: 'Shared AmneziaWG Go userspace runtime',
      runtimeFamily: KingNativeRuntimeFamily.amneziaWgGo),
  ];

  static KingSixProtocolSpec? find(String id) {
    for (final spec in all) { if (spec.id == id) return spec; }
    return null;
  }

  static Map<String, Object?> snapshot() => <String, Object?>{
    'lifecycleOwner': 'king_universal',
    'protocolCount': all.length,
    'protocols': all.map((spec) => spec.toMap()).toList(growable: false),
    'nativeRuntimeFamilies': KingNativeRuntimeFamily.values.map((family) => family.name).toList(growable: false),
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
  KingNormalizedProtocolConfig? get normalizedConfiguration =>
      KingSixProtocolConfigNormalizer.normalize(protocol, configuration);
  bool get configurationValid => normalizedConfiguration != null;

  Future<KingProtocolAdapterResult> connect() async {
    final native = driver;
    if (native == null) {
      _state = KingProtocolRuntimeState.unavailable;
      return _result(false, false, 'native_runtime_not_integrated');
    }
    final normalized = normalizedConfiguration;
    if (normalized == null) {
      _state = KingProtocolRuntimeState.failed;
      return _result(false, false, 'invalid_or_incompatible_configuration');
    }
    if (_state == KingProtocolRuntimeState.starting || _state == KingProtocolRuntimeState.stopping) {
      return _result(false, false, 'adapter_transition_in_progress');
    }
    if (_state == KingProtocolRuntimeState.verified) {
      return _result(false, false, 'already_connected');
    }
    _state = KingProtocolRuntimeState.starting;
    var startAttempted = false;
    try {
      startAttempted = true;
      final started = await native.start(normalized.payload);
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
    if (_state == KingProtocolRuntimeState.stopping) return;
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
    'runtimeFamily': KingSixProtocolCatalog.find(id)!.runtimeFamily.name,
    'lifecycleOwner': 'king_universal',
  };
}


/// A normalized payload for a native runtime. Hysteria2 and Shadowsocks are
/// converted to sing-box outbound fragments; the libbox platform bridge must
/// attach its single Android TUN inbound before starting the core.
class KingNormalizedProtocolConfig {
  const KingNormalizedProtocolConfig({
    required this.protocol, required this.runtimeFamily,
    required this.kind, required this.payload,
  });
  final KingSixProtocol protocol;
  final KingNativeRuntimeFamily runtimeFamily;
  final String kind;
  final String payload;
}

class KingSixProtocolConfigNormalizer {
  KingSixProtocolConfigNormalizer._();

  static KingNormalizedProtocolConfig? normalize(KingSixProtocol protocol, String raw) {
    final value = raw.trim();
    if (!KingSixProtocolConfigValidator.validate(protocol, value)) return null;
    final spec = KingSixProtocolCatalog.all.singleWhere((item) => item.protocol == protocol);
    switch (protocol) {
      case KingSixProtocol.xray:
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'xray_native_config', payload: value);
      case KingSixProtocol.singBox:
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'singbox_full_config', payload: value);
      case KingSixProtocol.wireGuard:
      case KingSixProtocol.amneziaWg:
        final profile = KingWireGuardProfile.parse(
          value, amnezia: protocol == KingSixProtocol.amneziaWg);
        if (profile == null) return null;
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'amneziawg_go_profile_bundle',
          payload: jsonEncode(profile.toNativeBundle()));
      case KingSixProtocol.hysteria2:
        final uri = Uri.parse(value);
        final query = uri.queryParameters;
        const supported = <String>{
          'sni', 'insecure', 'alpn', 'obfs', 'obfs-password',
          'upmbps', 'downmbps', 'network', 'hop_interval',
          'hop_interval_max', 'bbr_profile', 'disable_chrome_parrot',
          'server_ports',
        };
        if (query.keys.any((key) => !supported.contains(key))) return null;
        final tls = <String, Object?>{
          'enabled': true,
          'server_name': query['sni']?.trim().isNotEmpty == true
              ? query['sni']!.trim() : uri.host,
        };
        final insecure = _parseBool(query['insecure']);
        if (query.containsKey('insecure')) {
          if (insecure == null) return null;
          tls['insecure'] = insecure;
        }
        final alpn = query['alpn'];
        if (alpn != null) {
          final values = alpn.split(',').map((item) => item.trim()).where((item) => item.isNotEmpty).toList();
          if (values.isEmpty) return null;
          tls['alpn'] = values;
        }
        final outbound = <String, Object?>{
          'type': 'hysteria2',
          'tag': 'king-proxy',
          'server': uri.host,
          'server_port': uri.port,
          'tls': tls,
        };
        if (uri.userInfo.isNotEmpty) outbound['password'] = uri.userInfo;
        final obfsType = query['obfs'];
        final obfsPassword = query['obfs-password'];
        if (obfsType != null || obfsPassword != null) {
          if (!const {'salamander', 'gecko'}.contains(obfsType) ||
              obfsPassword == null || obfsPassword.isEmpty) return null;
          outbound['obfs'] = <String, Object?>{
            'type': obfsType,
            'password': obfsPassword,
          };
        }
        for (final entry in <String, String>{
          'upmbps': 'up_mbps',
          'downmbps': 'down_mbps',
        }.entries) {
          final rawNumber = query[entry.key];
          if (rawNumber != null) {
            final number = int.tryParse(rawNumber);
            if (number == null || number <= 0) return null;
            outbound[entry.value] = number;
          }
        }
        final network = query['network'];
        if (network != null) {
          if (!const {'tcp', 'udp'}.contains(network)) return null;
          outbound['network'] = network;
        }
        for (final key in const ['hop_interval', 'hop_interval_max']) {
          if (query[key] != null && query[key]!.trim().isNotEmpty) outbound[key] = query[key]!.trim();
        }
        final bbr = query['bbr_profile'];
        if (bbr != null) {
          if (!const {'standard', 'conservative', 'aggressive'}.contains(bbr)) return null;
          outbound['bbr_profile'] = bbr;
        }
        final disableParrot = query['disable_chrome_parrot'];
        if (disableParrot != null) {
          final parsed = _parseBool(disableParrot);
          if (parsed == null) return null;
          outbound['disable_chrome_parrot'] = parsed;
        }
        final serverPorts = query['server_ports'];
        if (serverPorts != null) {
          final ports = serverPorts.split(',').map((item) => item.trim()).where((item) => item.isNotEmpty).toList();
          if (ports.isEmpty) return null;
          outbound.remove('server_port');
          outbound['server_ports'] = ports;
        }
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'singbox_outbound_fragment',
          payload: jsonEncode(<String, Object?>{
            'outbounds': <Object?>[outbound],
            'route': <String, Object?>{'final': 'king-proxy'},
          }));
      case KingSixProtocol.shadowsocks:
        final uri = Uri.parse(value);
        final query = uri.queryParameters;
        if (query.keys.any((key) => !const {'plugin', 'plugin_opts', 'uot'}.contains(key))) return null;
        final auth = _decodeShadowsocksUserInfo(uri.userInfo);
        if (auth == null || !_supportedShadowsocksMethod(auth.$1)) return null;
        final outbound = <String, Object?>{
          'type': 'shadowsocks',
          'tag': 'king-proxy',
          'server': uri.host,
          'server_port': uri.port,
          'method': auth.$1,
          'password': auth.$2,
        };
        final plugin = query['plugin'];
        if (plugin != null && plugin.isNotEmpty) {
          final parts = plugin.split(';');
          if (!const {'obfs-local', 'v2ray-plugin'}.contains(parts.first)) return null;
          outbound['plugin'] = parts.first;
          final options = parts.skip(1).join(';');
          if (options.isNotEmpty) outbound['plugin_opts'] = options;
        } else if (query.containsKey('plugin_opts')) {
          return null;
        }
        final uot = query['uot'];
        if (uot != null) {
          final enabled = _parseBool(uot);
          if (enabled == null) return null;
          outbound['udp_over_tcp'] = enabled ? <String, Object?>{} : false;
        }
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'singbox_outbound_fragment',
          payload: jsonEncode(<String, Object?>{
            'outbounds': <Object?>[outbound],
            'route': <String, Object?>{'final': 'king-proxy'},
          }));
    }
  }

  static bool? _parseBool(String? value) {
    switch (value?.trim().toLowerCase()) {
      case '1':
      case 'true':
        return true;
      case '0':
      case 'false':
        return false;
      default:
        return null;
    }
  }

  static bool _supportedShadowsocksMethod(String method) => const {
    '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305', 'none',
    'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
    'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
    'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
    'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
    'rc4-md5', 'chacha20-ietf', 'xchacha20',
  }.contains(method.toLowerCase());

  static (String, String)? _decodeShadowsocksUserInfo(String userInfo) {
    var decoded = userInfo;
    if (!decoded.contains(':')) {
      try {
        decoded = utf8.decode(base64.decode(base64.normalize(decoded)));
      } catch (_) {
        try {
          decoded = utf8.decode(base64Url.decode(base64Url.normalize(decoded)));
        } catch (_) {
          return null;
        }
      }
    }
    final separator = decoded.indexOf(':');
    if (separator <= 0 || separator == decoded.length - 1) return null;
    final method = decoded.substring(0, separator).trim();
    final password = decoded.substring(separator + 1);
    if (method.isEmpty || password.isEmpty) return null;
    return (method, password);
  }
}


/// Strict profile parser and UAPI serializer for the shared Go userspace core.
/// The JSON envelope is consumed by KING's JNI bridge; IPC is passed to the
/// native device only after the single VpnService TUN has been established.
class KingWireGuardProfile {
  KingWireGuardProfile._({required this.privateKey, required this.addresses,
    required this.dns, required this.mtu, required this.listenPort,
    required this.peers, required this.extensions});
  final String privateKey;
  final List<String> addresses, dns;
  final int? mtu, listenPort;
  final List<Map<String, Object?>> peers;
  final Map<String, int> extensions;

  static KingWireGuardProfile? parse(String raw, {required bool amnezia}) {
    final sections = <Map<String, Object?>>[];
    Map<String, String>? current;
    for (final rawLine in raw.split(RegExp(r'\r?\n'))) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      final section = RegExp(r'^\[(Interface|Peer)\]
  KingSixProtocolConfigValidator._();

  static bool validate(KingSixProtocol protocol, String raw) {
    final value = raw.trim();
    if (value.isEmpty || value.length > 1024 * 1024) return false;
    switch (protocol) {
      case KingSixProtocol.xray:
        return _uri(value, const {'vless', 'vmess', 'trojan', 'ss'}) || _jsonOutbounds(value, requireEndpoint: false);
      case KingSixProtocol.hysteria2:
        return _uri(value, const {'hy2', 'hysteria2'}, requireUserInfo: false);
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

  static bool _uri(String value, Set<String> schemes, {bool requireUserInfo = true}) {
    final uri = Uri.tryParse(value);
    if (uri == null || !schemes.contains(uri.scheme.toLowerCase())) return false;
    if (uri.host.isEmpty || (requireUserInfo && uri.userInfo.isEmpty)) return false;
    return uri.hasPort && uri.port > 0 && uri.port <= 65535;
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
          port is int && port > 0 && port <= 65535 &&
          type is String && type.trim().isNotEmpty;
      });
    } catch (_) { return false; }
  }

  static bool _wireGuard(String value, {required bool amnezia}) =>
      KingWireGuardProfile.parse(value, amnezia: amnezia) != null;

  static bool _validKey(String? value) {
    if (value == null) return false;
    try { return base64.decode(base64.normalize(value)).length == 32; } catch (_) { return false; }
  }
}
, caseSensitive: false).firstMatch(line);
      if (section != null) {
        current = <String, String>{};
        sections.add(<String, Object?>{'name': section.group(1)!.toLowerCase(), 'values': current});
        continue;
      }
      if (current == null) return null;
      final separator = line.indexOf('=');
      if (separator <= 0) return null;
      final key = line.substring(0, separator).trim().toLowerCase();
      final value = line.substring(separator + 1).trim();
      if (key.isEmpty || value.isEmpty || current.containsKey(key)) return null;
      current[key] = value;
    }
    final interfaces = sections.where((s) => s['name'] == 'interface')
      .map((s) => s['values'] as Map<String, String>).toList();
    final peerSections = sections.where((s) => s['name'] == 'peer')
      .map((s) => s['values'] as Map<String, String>).toList();
    if (interfaces.length != 1 || peerSections.isEmpty) return null;
    final iface = interfaces.single;
    const interfaceKeys = <String>{
      'privatekey','address','dns','mtu','listenport',
      'jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4',
    };
    if (iface.keys.any((key) => !interfaceKeys.contains(key))) return null;
    final privateKey = _decodeKey(iface['privatekey']);
    final addresses = _csv(iface['address']);
    if (privateKey == null || addresses.isEmpty || addresses.any((v) => !_validCidr(v))) return null;
    final dns = _csv(iface['dns']);
    if (dns.any((v) => InternetAddress.tryParse(v) == null &&
      !RegExp(r'^[a-zA-Z0-9.-]+
  KingSixProtocolConfigValidator._();

  static bool validate(KingSixProtocol protocol, String raw) {
    final value = raw.trim();
    if (value.isEmpty || value.length > 1024 * 1024) return false;
    switch (protocol) {
      case KingSixProtocol.xray:
        return _uri(value, const {'vless', 'vmess', 'trojan', 'ss'}) || _jsonOutbounds(value, requireEndpoint: false);
      case KingSixProtocol.hysteria2:
        return _uri(value, const {'hy2', 'hysteria2'}, requireUserInfo: false);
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

  static bool _uri(String value, Set<String> schemes, {bool requireUserInfo = true}) {
    final uri = Uri.tryParse(value);
    if (uri == null || !schemes.contains(uri.scheme.toLowerCase())) return false;
    if (uri.host.isEmpty || (requireUserInfo && uri.userInfo.isEmpty)) return false;
    return uri.hasPort && uri.port > 0 && uri.port <= 65535;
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
          port is int && port > 0 && port <= 65535 &&
          type is String && type.trim().isNotEmpty;
      });
    } catch (_) { return false; }
  }

  static bool _wireGuard(String value, {required bool amnezia}) {
    final sections = RegExp(r'^\[(Interface|Peer)\]\s*$', multiLine: true).allMatches(value).length >= 2;
    final privateKey = RegExp(r'^PrivateKey\s*=\s*(\S+)', multiLine: true).firstMatch(value)?.group(1);
    final publicKey = RegExp(r'^PublicKey\s*=\s*(\S+)', multiLine: true).firstMatch(value)?.group(1);
    final endpoint = RegExp(r'^Endpoint\s*=\s*(\[[^]]+\]|[^\s:]+):(\d+)\s*$', multiLine: true).firstMatch(value);
    final allowed = RegExp(r'^AllowedIPs\s*=\s*(.+)$', multiLine: true).firstMatch(value)?.group(1);
    if (!sections || !_validKey(privateKey) || !_validKey(publicKey) || endpoint == null || allowed == null) return false;
    final port = int.tryParse(endpoint.group(2)!);
    if (port == null || port < 1 || port > 65535) return false;
    for (final item in allowed.split(',')) {
      final pair = item.trim().split('/');
      if (pair.length != 2) return false;
      final address = InternetAddress.tryParse(pair[0].trim());
      final prefix = int.tryParse(pair[1].trim());
      if (address == null || prefix == null ||
          (address.type == InternetAddressType.IPv4 ? prefix < 0 || prefix > 32 : prefix < 0 || prefix > 128)) return false;
    }
    if (amnezia && !RegExp(r'^(Jc|Jmin|Jmax|S[1-4]|H[1-4])\s*=\s*\d+', multiLine: true).hasMatch(value)) return false;
    return true;
  }

  static bool _validKey(String? value) {
    if (value == null) return false;
    try { return base64.decode(base64.normalize(value)).length == 32; } catch (_) { return false; }
  }
}
).hasMatch(v))) return null;
    final mtu = iface['mtu'] == null ? null : int.tryParse(iface['mtu']!);
    if (iface.containsKey('mtu') && (mtu == null || mtu < 576 || mtu > 9000)) return null;
    final listenPort = iface['listenport'] == null ? null : int.tryParse(iface['listenport']!);
    if (iface.containsKey('listenport') && (listenPort == null || listenPort < 1 || listenPort > 65535)) return null;
    final extensions = <String, int>{};
    for (final key in const ['jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4']) {
      if (iface[key] == null) continue;
      final n = int.tryParse(iface[key]!);
      if (n == null || n < 0 || n > 0xffffffff) return null;
      extensions[key] = n;
    }
    if (!amnezia && extensions.isNotEmpty) return null;
    if (amnezia && extensions.isEmpty) return null;
    if (extensions.containsKey('jmin') != extensions.containsKey('jmax')) return null;
    if (extensions.containsKey('jmin') &&
        extensions['jmin']! > extensions['jmax']!) return null;
    if ((extensions['jc'] ?? 0) > 128 ||
        (extensions['jmin'] ?? 0) > 1280 ||
        (extensions['jmax'] ?? 0) > 1280) return null;
    final peers = <Map<String, Object?>>[];
    const peerKeys = <String>{
      'publickey','presharedkey','endpoint','allowedips','persistentkeepalive',
    };
    for (final peer in peerSections) {
      if (peer.keys.any((key) => !peerKeys.contains(key))) return null;
      final publicKey = _decodeKey(peer['publickey']);
      final psk = peer['presharedkey'] == null ? null : _decodeKey(peer['presharedkey']);
      final endpoint = peer['endpoint'];
      final allowed = _csv(peer['allowedips']);
      final keepalive = peer['persistentkeepalive'] == null ? null : int.tryParse(peer['persistentkeepalive']!);
      if (publicKey == null || (peer.containsKey('presharedkey') && psk == null) ||
        (endpoint == null || !_validEndpoint(endpoint)) || allowed.isEmpty ||
        allowed.any((v) => !_validCidr(v)) ||
        (peer.containsKey('persistentkeepalive') && (keepalive == null || keepalive < 0 || keepalive > 65535))) return null;
      peers.add(<String, Object?>{
        'publicKey': publicKey, if (psk != null) 'presharedKey': psk,
        if (endpoint != null) 'endpoint': endpoint, 'allowedIps': allowed,
        if (keepalive != null) 'persistentKeepalive': keepalive,
      });
    }
    return KingWireGuardProfile._(privateKey: privateKey, addresses: addresses,
      dns: dns, mtu: mtu, listenPort: listenPort, peers: peers, extensions: extensions);
  }

  Map<String, Object?> toNativeBundle() {
    final ipc = StringBuffer()
      ..writeln('private_key=${_hex(privateKey)}')
      ..writeln('replace_peers=true');
    if (listenPort != null) ipc.writeln('listen_port=$listenPort');
    for (final peer in peers) {
      ipc
        ..writeln('public_key=${_hex(peer['publicKey'] as String)}')
        ..writeln('replace_allowed_ips=true');
      final psk = peer['presharedKey'];
      if (psk is String) ipc.writeln('preshared_key=${_hex(psk)}');
      final endpoint = peer['endpoint'];
      if (endpoint is String) ipc.writeln('endpoint=$endpoint');
      for (final cidr in peer['allowedIps'] as List<String>) {
        ipc.writeln('allowed_ip=$cidr');
      }
      final keepalive = peer['persistentKeepalive'];
      if (keepalive is int) ipc.writeln('persistent_keepalive_interval=$keepalive');
    }
    for (final entry in extensions.entries) {
      ipc.writeln('${entry.key}=${entry.value}');
    }
    return <String, Object?>{
      'format': 'king_amneziawg_profile_v1',
      'protocol': extensions.isEmpty ? 'wireguard' : 'amneziawg',
      'interface': <String, Object?>{
        'addresses': addresses, 'dns': dns, if (mtu != null) 'mtu': mtu,
      },
      'ipc': ipc.toString(),
    };
  }

  static List<String> _csv(String? value) => value == null ? <String>[] :
    value.split(',').map((v) => v.trim()).where((v) => v.isNotEmpty).toList();
  static String? _decodeKey(String? value) {
    if (value == null) return null;
    try {
      final bytes = base64.decode(base64.normalize(value));
      return bytes.length == 32 ? base64Encode(bytes) : null;
    } catch (_) { return null; }
  }
  static String _hex(String key) =>
    base64.decode(base64.normalize(key)).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  static bool _validCidr(String value) {
    final parts = value.split('/');
    if (parts.length != 2) return false;
    final ip = InternetAddress.tryParse(parts[0]);
    final prefix = int.tryParse(parts[1]);
    return ip != null && prefix != null &&
      (ip.type == InternetAddressType.IPv4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128);
  }
  static bool _validEndpoint(String value) {
    final match = RegExp(r'^(?:\[([0-9a-fA-F:]+)\]|([^\s:]+)):(\d+)
  KingSixProtocolConfigValidator._();

  static bool validate(KingSixProtocol protocol, String raw) {
    final value = raw.trim();
    if (value.isEmpty || value.length > 1024 * 1024) return false;
    switch (protocol) {
      case KingSixProtocol.xray:
        return _uri(value, const {'vless', 'vmess', 'trojan', 'ss'}) || _jsonOutbounds(value, requireEndpoint: false);
      case KingSixProtocol.hysteria2:
        return _uri(value, const {'hy2', 'hysteria2'}, requireUserInfo: false);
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

  static bool _uri(String value, Set<String> schemes, {bool requireUserInfo = true}) {
    final uri = Uri.tryParse(value);
    if (uri == null || !schemes.contains(uri.scheme.toLowerCase())) return false;
    if (uri.host.isEmpty || (requireUserInfo && uri.userInfo.isEmpty)) return false;
    return uri.hasPort && uri.port > 0 && uri.port <= 65535;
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
          port is int && port > 0 && port <= 65535 &&
          type is String && type.trim().isNotEmpty;
      });
    } catch (_) { return false; }
  }

  static bool _wireGuard(String value, {required bool amnezia}) {
    final sections = RegExp(r'^\[(Interface|Peer)\]\s*$', multiLine: true).allMatches(value).length >= 2;
    final privateKey = RegExp(r'^PrivateKey\s*=\s*(\S+)', multiLine: true).firstMatch(value)?.group(1);
    final publicKey = RegExp(r'^PublicKey\s*=\s*(\S+)', multiLine: true).firstMatch(value)?.group(1);
    final endpoint = RegExp(r'^Endpoint\s*=\s*(\[[^]]+\]|[^\s:]+):(\d+)\s*$', multiLine: true).firstMatch(value);
    final allowed = RegExp(r'^AllowedIPs\s*=\s*(.+)$', multiLine: true).firstMatch(value)?.group(1);
    if (!sections || !_validKey(privateKey) || !_validKey(publicKey) || endpoint == null || allowed == null) return false;
    final port = int.tryParse(endpoint.group(2)!);
    if (port == null || port < 1 || port > 65535) return false;
    for (final item in allowed.split(',')) {
      final pair = item.trim().split('/');
      if (pair.length != 2) return false;
      final address = InternetAddress.tryParse(pair[0].trim());
      final prefix = int.tryParse(pair[1].trim());
      if (address == null || prefix == null ||
          (address.type == InternetAddressType.IPv4 ? prefix < 0 || prefix > 32 : prefix < 0 || prefix > 128)) return false;
    }
    if (amnezia && !RegExp(r'^(Jc|Jmin|Jmax|S[1-4]|H[1-4])\s*=\s*\d+', multiLine: true).hasMatch(value)) return false;
    return true;
  }

  static bool _validKey(String? value) {
    if (value == null) return false;
    try { return base64.decode(base64.normalize(value)).length == 32; } catch (_) { return false; }
  }
}
).firstMatch(value);
    if (match == null) return false;
    final port = int.tryParse(match.group(3)!);
    return port != null && port > 0 && port <= 65535;
  }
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
        return _uri(value, const {'hy2', 'hysteria2'}, requireUserInfo: false);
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

  static bool _uri(String value, Set<String> schemes, {bool requireUserInfo = true}) {
    final uri = Uri.tryParse(value);
    if (uri == null || !schemes.contains(uri.scheme.toLowerCase())) return false;
    if (uri.host.isEmpty || (requireUserInfo && uri.userInfo.isEmpty)) return false;
    return uri.hasPort && uri.port > 0 && uri.port <= 65535;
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
          port is int && port > 0 && port <= 65535 &&
          type is String && type.trim().isNotEmpty;
      });
    } catch (_) { return false; }
  }

  static bool _wireGuard(String value, {required bool amnezia}) {
    final sections = RegExp(r'^\[(Interface|Peer)\]\s*$', multiLine: true).allMatches(value).length >= 2;
    final privateKey = RegExp(r'^PrivateKey\s*=\s*(\S+)', multiLine: true).firstMatch(value)?.group(1);
    final publicKey = RegExp(r'^PublicKey\s*=\s*(\S+)', multiLine: true).firstMatch(value)?.group(1);
    final endpoint = RegExp(r'^Endpoint\s*=\s*(\[[^]]+\]|[^\s:]+):(\d+)\s*$', multiLine: true).firstMatch(value);
    final allowed = RegExp(r'^AllowedIPs\s*=\s*(.+)$', multiLine: true).firstMatch(value)?.group(1);
    if (!sections || !_validKey(privateKey) || !_validKey(publicKey) || endpoint == null || allowed == null) return false;
    final port = int.tryParse(endpoint.group(2)!);
    if (port == null || port < 1 || port > 65535) return false;
    for (final item in allowed.split(',')) {
      final pair = item.trim().split('/');
      if (pair.length != 2) return false;
      final address = InternetAddress.tryParse(pair[0].trim());
      final prefix = int.tryParse(pair[1].trim());
      if (address == null || prefix == null ||
          (address.type == InternetAddressType.IPv4 ? prefix < 0 || prefix > 32 : prefix < 0 || prefix > 128)) return false;
    }
    if (amnezia && !RegExp(r'^(Jc|Jmin|Jmax|S[1-4]|H[1-4])\s*=\s*\d+', multiLine: true).hasMatch(value)) return false;
    return true;
  }

  static bool _validKey(String? value) {
    if (value == null) return false;
    try { return base64.decode(base64.normalize(value)).length == 32; } catch (_) { return false; }
  }
}
