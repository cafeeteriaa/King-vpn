import 'dart:async';
import 'dart:convert';
import 'king_wireguard_profile.dart';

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
  Future<void> _operationTail = Future<void>.value();

  KingProtocolRuntimeState get state => _state;
  String get id => KingSixProtocolCatalog.all.singleWhere((s) => s.protocol == protocol).id;
  KingNormalizedProtocolConfig? get normalizedConfiguration =>
      KingSixProtocolConfigNormalizer.normalize(protocol, configuration);
  bool get configurationValid => normalizedConfiguration != null;

  Future<T> _enqueue<T>(Future<T> Function() operation) {
    final completer = Completer<T>();
    _operationTail = _operationTail.then((_) async {
      try {
        completer.complete(await operation());
      } catch (error, stackTrace) {
        completer.completeError(error, stackTrace);
      }
    });
    return completer.future;
  }

  Future<KingProtocolAdapterResult> connect() => _enqueue(_connectLocked);

  Future<KingProtocolAdapterResult> _connectLocked() async {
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
    if (_state == KingProtocolRuntimeState.verified) {
      var stillVerified = false;
      try {
        stillVerified = await native.verifyTunnelTraffic();
      } catch (_) {
        stillVerified = false;
      }
      if (stillVerified) {
        return _result(true, true, 'already_connected_and_traffic_verified');
      }

      // A cached VERIFIED state is not durable proof that the native tunnel is
      // still passing traffic. Clean up the stale session before a fresh start.
      _state = KingProtocolRuntimeState.stopping;
      try {
        await native.stop();
      } catch (_) {
        _state = KingProtocolRuntimeState.failed;
        return _result(false, false, 'stale_runtime_cleanup_failed');
      }
      _state = KingProtocolRuntimeState.stopped;
    }
    _state = KingProtocolRuntimeState.starting;
    var startAttempted = false;
    try {
      startAttempted = true;
      final started = await native.start(normalized.payload);
      if (!started) {
        try { await native.stop(); } catch (_) {}
        _state = KingProtocolRuntimeState.failed;
        return _result(false, false, 'native_start_failed');
      }
      _state = KingProtocolRuntimeState.started;
      final verified = await native.verifyTunnelTraffic();
      if (!verified) {
        // Mark cleanup as owned before awaiting it. If stop throws, the catch
        // path must not issue a second stop in the same connect operation;
        // the caller can retry cleanup through disconnect().
        startAttempted = false;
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

  Future<void> disconnect() => _enqueue(_disconnectLocked);

  Future<void> _disconnectLocked() async {
    final native = driver;
    if (native == null || _state == KingProtocolRuntimeState.idle ||
        _state == KingProtocolRuntimeState.stopped ||
        _state == KingProtocolRuntimeState.unavailable) {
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
    // Enforce the raw-input ceiling before trimming or invoking URI/JSON
    // decoders. WireGuard profiles are parsed exactly once so validation and
    // native serialization cannot diverge or double the parser's allocation.
    if (raw.isEmpty || raw.length > 1024 * 1024) return null;
    final value = raw.trim();
    if (value.isEmpty || value.length > 1024 * 1024) return null;
    final spec = KingSixProtocolCatalog.all.singleWhere((item) => item.protocol == protocol);
    if (protocol == KingSixProtocol.wireGuard ||
        protocol == KingSixProtocol.amneziaWg) {
      final profile = KingWireGuardProfile.parse(
        value,
        amnezia: protocol == KingSixProtocol.amneziaWg,
      );
      if (profile == null) return null;
      return KingNormalizedProtocolConfig(
        protocol: protocol,
        runtimeFamily: spec.runtimeFamily,
        kind: 'amneziawg_go_profile_bundle',
        payload: jsonEncode(profile.toNativeBundle()),
      );
    }
    if (!KingSixProtocolConfigValidator.validate(protocol, value)) return null;
    switch (protocol) {
      case KingSixProtocol.xray:
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'xray_native_config', payload: value);
      case KingSixProtocol.singBox:
        return KingNormalizedProtocolConfig(protocol: protocol,
          runtimeFamily: spec.runtimeFamily, kind: 'singbox_full_config', payload: value);
      case KingSixProtocol.wireGuard:
      case KingSixProtocol.amneziaWg:
        // Handled above through the single strict parse-and-serialize path.
        return null;
      case KingSixProtocol.hysteria2:
        final uri = Uri.parse(value);
        final query = uri.queryParameters;
        const supported = <String>{
          'sni', 'insecure', 'alpn', 'obfs', 'obfs-password',
          'upmbps', 'downmbps', 'network', 'hop_interval',
          'hop_interval_max', 'bbr_profile', 'disable_chrome_parrot',
          'server_ports',
        };
        if (query.keys.any((key) => !supported.contains(key)) ||
            uri.queryParametersAll.values.any((values) => values.length != 1) ||
            (query.containsKey('sni') && !_validServerName(query['sni']!)) ||
            !_validPortHopping(query) ||
            (query['server_ports'] != null && !_validServerPorts(query['server_ports']!))) {
          return null;
        }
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
          final values = alpn.split(',').map((item) => item.trim()).toList();
          if (values.isEmpty || values.any((item) => item.isEmpty)) return null;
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
          if (query[key] != null) outbound[key] = query[key]!.trim();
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
        if (query.keys.any((key) => !const {'plugin', 'plugin_opts', 'uot'}.contains(key)) ||
            uri.queryParametersAll.values.any((values) => values.length != 1)) {
          return null;
        }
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
        final explicitPluginOptions = query['plugin_opts'];
        if (plugin != null && plugin.isNotEmpty) {
          final parts = plugin.split(';');
          if (!const {'obfs-local', 'v2ray-plugin'}.contains(parts.first)) return null;
          outbound['plugin'] = parts.first;
          final options = <String>[
            ...parts.skip(1).where((part) => part.isNotEmpty),
            if (explicitPluginOptions != null && explicitPluginOptions.trim().isNotEmpty)
              explicitPluginOptions.trim(),
          ];
          if (options.any((part) => !part.contains('=') || part.startsWith('=') || part.endsWith('='))) return null;
          if (options.isNotEmpty) outbound['plugin_opts'] = options.join(';');
        } else if (explicitPluginOptions != null) {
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

  static bool _validServerName(String raw) {
    final value = raw.trim();
    if (value.isEmpty || value.length > 253 || value.endsWith('.')) return false;
    final labels = value.split('.');
    return labels.every((label) =>
        label.isNotEmpty &&
        label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?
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

  static bool _validServerPorts(String raw) {
    final entries = raw.split(',');
    if (entries.isEmpty || entries.any((entry) => entry.trim().isEmpty)) return false;
    for (final entry in entries) {
      final match = RegExp(r'^(\d{1,5})(?::(\d{1,5}))?$').firstMatch(entry.trim());
      if (match == null) return false;
      final first = int.tryParse(match.group(1)!);
      final last = int.tryParse(match.group(2) ?? match.group(1)!);
      if (first == null || last == null || first < 1 || last > 65535 || first > last) return false;
    }
    return true;
  }

  static int? _durationMilliseconds(String raw) {
    final match = RegExp(r'^(\d+)(ms|s|m|h)$').firstMatch(raw.trim());
    if (match == null) return null;
    final amount = int.tryParse(match.group(1)!);
    if (amount == null || amount <= 0) return null;
    final multiplier = switch (match.group(2)) {
      'ms' => 1, 's' => 1000, 'm' => 60000, 'h' => 3600000, _ => 0,
    };
    if (amount > 0x7fffffff ~/ multiplier) return null;
    return amount * multiplier;
  }

  static bool _validPortHopping(Map<String, String> query) {
    final minimum = query['hop_interval'];
    final maximum = query['hop_interval_max'];
    final minMs = minimum == null ? 30000 : _durationMilliseconds(minimum);
    final maxMs = maximum == null ? null : _durationMilliseconds(maximum);
    if (minMs == null || (maximum != null && maxMs == null)) return false;
    return maxMs == null || maxMs >= minMs;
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
    final method = decoded.substring(0, separator).trim().toLowerCase();
    final password = decoded.substring(separator + 1);
    if (method.isEmpty || password.isEmpty) return null;
    return (method, password);
  }
}

class KingSixProtocolConfigValidator {
  KingSixProtocolConfigValidator._();

  static bool validate(KingSixProtocol protocol, String raw) {
    if (raw.isEmpty || raw.length > 1024 * 1024) return false;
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
      final outbounds = decoded['outbounds'] as List;
      if (outbounds.isEmpty) return false;
      if (!requireEndpoint) {
        return outbounds.any((item) =>
          item is Map && item['protocol'] is String &&
          (item['protocol'] as String).trim().isNotEmpty);
      }
      return outbounds.any((item) {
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

}
)
            .hasMatch(label));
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

  static bool _validServerPorts(String raw) {
    final entries = raw.split(',');
    if (entries.isEmpty || entries.any((entry) => entry.trim().isEmpty)) return false;
    for (final entry in entries) {
      final match = RegExp(r'^(\d{1,5})(?::(\d{1,5}))?$').firstMatch(entry.trim());
      if (match == null) return false;
      final first = int.tryParse(match.group(1)!);
      final last = int.tryParse(match.group(2) ?? match.group(1)!);
      if (first == null || last == null || first < 1 || last > 65535 || first > last) return false;
    }
    return true;
  }

  static int? _durationMilliseconds(String raw) {
    final match = RegExp(r'^(\d+)(ms|s|m|h)$').firstMatch(raw.trim());
    if (match == null) return null;
    final amount = int.tryParse(match.group(1)!);
    if (amount == null || amount <= 0) return null;
    final multiplier = switch (match.group(2)) {
      'ms' => 1, 's' => 1000, 'm' => 60000, 'h' => 3600000, _ => 0,
    };
    if (amount > 0x7fffffff ~/ multiplier) return null;
    return amount * multiplier;
  }

  static bool _validPortHopping(Map<String, String> query) {
    final minimum = query['hop_interval'];
    final maximum = query['hop_interval_max'];
    final minMs = minimum == null ? 30000 : _durationMilliseconds(minimum);
    final maxMs = maximum == null ? null : _durationMilliseconds(maximum);
    if (minMs == null || (maximum != null && maxMs == null)) return false;
    return maxMs == null || maxMs >= minMs;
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
    final method = decoded.substring(0, separator).trim().toLowerCase();
    final password = decoded.substring(separator + 1);
    if (method.isEmpty || password.isEmpty) return null;
    return (method, password);
  }
}

class KingSixProtocolConfigValidator {
  KingSixProtocolConfigValidator._();

  static bool validate(KingSixProtocol protocol, String raw) {
    if (raw.isEmpty || raw.length > 1024 * 1024) return false;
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
      final outbounds = decoded['outbounds'] as List;
      if (outbounds.isEmpty) return false;
      if (!requireEndpoint) {
        return outbounds.any((item) =>
          item is Map && item['protocol'] is String &&
          (item['protocol'] as String).trim().isNotEmpty);
      }
      return outbounds.any((item) {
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

}
