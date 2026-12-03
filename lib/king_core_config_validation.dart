import 'dart:convert';

/// Core-aware structural checks for non-Xray profiles.
///
/// This is deliberately not a replacement for each native engine's parser.
/// It rejects obvious format/core mismatches while leaving native validation
/// and live-runtime verification as separate evidence requirements.
class KingCoreConfigValidation {
  KingCoreConfigValidation._();

  static List<String> inspect(String config, String coreId) {
    final raw = config.trim();
    if (raw.isEmpty) return const <String>['empty_config'];
    switch (coreId) {
      case 'xray':
        // Xray's detailed compatibility engine is owned by nat_ultra.dart.
        return const <String>['xray_validator_required'];
      case 'amneziawg':
      case 'wireguard':
        return _inspectWireGuard(raw, coreId);
      case 'nthlink':
        return _inspectLeaf(raw);
      case 'sing_box':
      case 'hysteria2':
      case 'shadowsocks':
        return _inspectSingBoxJson(raw, coreId);
      default:
        return <String>['unknown_core:$coreId'];
    }
  }

  static List<String> _inspectWireGuard(String raw, String coreId) {
    if (raw.startsWith('{')) {
      return _inspectSingBoxJson(raw, coreId);
    }
    final hasInterface = RegExp(r'^\s*\[Interface\]\s*$',
        multiLine: true, caseSensitive: false).hasMatch(raw);
    final hasPeer = RegExp(r'^\s*\[Peer\]\s*$',
        multiLine: true, caseSensitive: false).hasMatch(raw);
    if (!hasInterface || !hasPeer) return const <String>['wireguard_sections_missing'];
    if (!RegExp(r'^\s*PrivateKey\s*=\s*\S+',
        multiLine: true, caseSensitive: false).hasMatch(raw)) {
      return const <String>['wireguard_private_key_missing'];
    }
    if (!RegExp(r'^\s*PublicKey\s*=\s*\S+',
        multiLine: true, caseSensitive: false).hasMatch(raw)) {
      return const <String>['wireguard_peer_key_missing'];
    }
    if (coreId == 'amneziawg' &&
        !RegExp(r'^\s*(?:Jc|Jmin|Jmax|S[1-4]|H[1-4]|I[1-5])\s*=',
            multiLine: true, caseSensitive: false).hasMatch(raw)) {
      return const <String>['amneziawg_obfuscation_parameters_missing'];
    }
    return const <String>[];
  }

  static List<String> _inspectLeaf(String raw) {
    // The pinned Leaf FFI calls leaf::config::from_string; the project
    // configuration is the native INI/TOML-like Leaf format, not sing-box JSON.
    final lines = raw.split(RegExp(r'\r?\n'));
    final generalIndex = lines.indexWhere((line) =>
        RegExp(r'^\s*\[General\]\s*

  static List<String> _inspectSingBoxJson(String raw, String coreId) {
    dynamic decoded;
    try {
      decoded = jsonDecode(raw);
    } catch (_) {
      return <String>['invalid_json_for_$coreId'];
    }
    if (decoded is! Map) return <String>['invalid_root_for_$coreId'];
    final outbounds = decoded['outbounds'];
    if (outbounds is! List || outbounds.isEmpty) {
      return <String>['outbounds_missing_for_$coreId'];
    }
    final types = <String>{};
    for (final item in outbounds) {
      if (item is! Map || item['type'] is! String ||
          (item['type'] as String).trim().isEmpty) {
        return <String>['invalid_outbound_for_$coreId'];
      }
      types.add((item['type'] as String).trim().toLowerCase());
    }
    final requiredType = switch (coreId) {
      'hysteria2' => 'hysteria2',
      'shadowsocks' => 'shadowsocks',
      'wireguard' => 'wireguard',
      _ => null,
    };
    if (requiredType != null && !types.contains(requiredType)) {
      return <String>['core_outbound_mismatch:$coreId'];
    }
    final inbounds = decoded['inbounds'];
    if (inbounds != null && inbounds is! List) {
      return <String>['invalid_inbounds_for_$coreId'];
    }
    return const <String>[];
  }
}
, caseSensitive: false).hasMatch(line));
    final proxyIndex = lines.indexWhere((line) =>
        RegExp(r'^\s*\[Proxy\]\s*

  static List<String> _inspectSingBoxJson(String raw, String coreId) {
    dynamic decoded;
    try {
      decoded = jsonDecode(raw);
    } catch (_) {
      return <String>['invalid_json_for_$coreId'];
    }
    if (decoded is! Map) return <String>['invalid_root_for_$coreId'];
    final outbounds = decoded['outbounds'];
    if (outbounds is! List || outbounds.isEmpty) {
      return <String>['outbounds_missing_for_$coreId'];
    }
    final types = <String>{};
    for (final item in outbounds) {
      if (item is! Map || item['type'] is! String ||
          (item['type'] as String).trim().isEmpty) {
        return <String>['invalid_outbound_for_$coreId'];
      }
      types.add((item['type'] as String).trim().toLowerCase());
    }
    final requiredType = switch (coreId) {
      'hysteria2' => 'hysteria2',
      'shadowsocks' => 'shadowsocks',
      'wireguard' => 'wireguard',
      _ => null,
    };
    if (requiredType != null && !types.contains(requiredType)) {
      return <String>['core_outbound_mismatch:$coreId'];
    }
    final inbounds = decoded['inbounds'];
    if (inbounds != null && inbounds is! List) {
      return <String>['invalid_inbounds_for_$coreId'];
    }
    return const <String>[];
  }
}
, caseSensitive: false).hasMatch(line));
    if (generalIndex < 0 || proxyIndex < 0 || proxyIndex <= generalIndex) {
      return const <String>['leaf_ini_sections_missing'];
    }
    final proxyEnd = lines.indexWhere(
      (line) => RegExp(r'^\s*\[[^]]+\]\s*

  static List<String> _inspectSingBoxJson(String raw, String coreId) {
    dynamic decoded;
    try {
      decoded = jsonDecode(raw);
    } catch (_) {
      return <String>['invalid_json_for_$coreId'];
    }
    if (decoded is! Map) return <String>['invalid_root_for_$coreId'];
    final outbounds = decoded['outbounds'];
    if (outbounds is! List || outbounds.isEmpty) {
      return <String>['outbounds_missing_for_$coreId'];
    }
    final types = <String>{};
    for (final item in outbounds) {
      if (item is! Map || item['type'] is! String ||
          (item['type'] as String).trim().isEmpty) {
        return <String>['invalid_outbound_for_$coreId'];
      }
      types.add((item['type'] as String).trim().toLowerCase());
    }
    final requiredType = switch (coreId) {
      'hysteria2' => 'hysteria2',
      'shadowsocks' => 'shadowsocks',
      'wireguard' => 'wireguard',
      _ => null,
    };
    if (requiredType != null && !types.contains(requiredType)) {
      return <String>['core_outbound_mismatch:$coreId'];
    }
    final inbounds = decoded['inbounds'];
    if (inbounds != null && inbounds is! List) {
      return <String>['invalid_inbounds_for_$coreId'];
    }
    return const <String>[];
  }
}
).hasMatch(line),
      proxyIndex + 1,
    );
    final end = proxyEnd < 0 ? lines.length : proxyEnd;
    final proxyEntries = lines
        .skip(proxyIndex + 1)
        .take(end - proxyIndex - 1)
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty && !line.startsWith('#') &&
            !line.startsWith(';'));
    if (!proxyEntries.any((line) => line.contains('='))) {
      return const <String>['leaf_proxy_entries_missing'];
    }
    return const <String>[];
  }

  static List<String> _inspectSingBoxJson(String raw, String coreId) {
    dynamic decoded;
    try {
      decoded = jsonDecode(raw);
    } catch (_) {
      return <String>['invalid_json_for_$coreId'];
    }
    if (decoded is! Map) return <String>['invalid_root_for_$coreId'];
    final outbounds = decoded['outbounds'];
    if (outbounds is! List || outbounds.isEmpty) {
      return <String>['outbounds_missing_for_$coreId'];
    }
    final types = <String>{};
    for (final item in outbounds) {
      if (item is! Map || item['type'] is! String ||
          (item['type'] as String).trim().isEmpty) {
        return <String>['invalid_outbound_for_$coreId'];
      }
      types.add((item['type'] as String).trim().toLowerCase());
    }
    final requiredType = switch (coreId) {
      'hysteria2' => 'hysteria2',
      'shadowsocks' => 'shadowsocks',
      'wireguard' => 'wireguard',
      _ => null,
    };
    if (requiredType != null && !types.contains(requiredType)) {
      return <String>['core_outbound_mismatch:$coreId'];
    }
    final inbounds = decoded['inbounds'];
    if (inbounds != null && inbounds is! List) {
      return <String>['invalid_inbounds_for_$coreId'];
    }
    return const <String>[];
  }
}
