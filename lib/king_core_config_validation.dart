import 'dart:convert';

/// Core-aware structural checks for non-Xray profiles.
///
/// This does not replace a native core parser or live runtime verification.
class KingCoreConfigValidation {
  KingCoreConfigValidation._();

  static List<String> inspect(String config, String coreId) {
    final raw = config.trim();
    if (raw.isEmpty) return const <String>['empty_config'];
    switch (coreId) {
      case 'xray':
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
    final sections = <String, List<String>>{};
    String? current;
    for (final sourceLine in raw.split(RegExp(r'\r?\n'))) {
      final line = sourceLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      final section = RegExp(r'^\[([^\]]+)\]$').firstMatch(line);
      if (section != null) {
        current = section.group(1)!.trim().toLowerCase();
        sections.putIfAbsent(current, () => <String>[]);
        continue;
      }
      if (current == null || !line.contains('=')) {
        return <String>['wireguard_invalid_line'];
      }
      sections[current]!.add(line);
    }
    final interfaceLines = sections['interface'];
    final peerSections = sections.entries
        .where((entry) => entry.key == 'peer')
        .map((entry) => entry.value)
        .toList(growable: false);
    if (interfaceLines == null || peerSections.isEmpty) {
      return const <String>['wireguard_sections_missing'];
    }

    Map<String, String> parseFields(List<String> lines, String section) {
      final fields = <String, String>{};
      for (final line in lines) {
        final split = line.indexOf('=');
        if (split <= 0) continue;
        final key = line.substring(0, split).trim().toLowerCase();
        final value = line.substring(split + 1).trim();
        if (key.isEmpty || value.isEmpty || fields.containsKey(key)) {
          throw FormatException('invalid or duplicate $section field');
        }
        fields[key] = value;
      }
      return fields;
    }

    late final Map<String, String> interface;
    try {
      interface = parseFields(interfaceLines, 'Interface');
    } on FormatException {
      return const <String>['wireguard_invalid_interface_fields'];
    }
    if (interface['privatekey'] == null) {
      return const <String>['wireguard_private_key_missing'];
    }
    for (final peerLines in peerSections) {
      late final Map<String, String> peer;
      try {
        peer = parseFields(peerLines, 'Peer');
      } on FormatException {
        return const <String>['wireguard_invalid_peer_fields'];
      }
      if (peer['publickey'] == null) {
        return const <String>['wireguard_peer_key_missing'];
      }
      final endpoint = peer['endpoint'];
      if (endpoint != null && !_validEndpoint(endpoint)) {
        return const <String>['wireguard_invalid_peer_endpoint'];
      }
      final allowedIps = peer['allowedips'];
      if (allowedIps != null && allowedIps.split(',').any((item) =>
          item.trim().isEmpty || !item.trim().contains('/'))) {
        return const <String>['wireguard_invalid_allowed_ips'];
      }
    }
    if (coreId == 'amneziawg') {
      const obfuscationKeys = <String>{
        'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4',
        'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5',
      };
      if (!interface.keys.any(obfuscationKeys.contains)) {
        return const <String>['amneziawg_obfuscation_parameters_missing'];
      }
      final jc = int.tryParse(interface['jc'] ?? '');
      final jmin = int.tryParse(interface['jmin'] ?? '');
      final jmax = int.tryParse(interface['jmax'] ?? '');
      if ((interface.containsKey('jc') && (jc == null || jc < 0 || jc > 128)) ||
          (interface.containsKey('jmin') && (jmin == null || jmin < 0)) ||
          (interface.containsKey('jmax') && (jmax == null || jmax < 0)) ||
          (jmin != null && jmax != null && jmin > jmax)) {
        return const <String>['amneziawg_invalid_jitter_parameters'];
      }
    }
    return const <String>[];
  }

  static bool _validEndpoint(String value) {
    final text = value.trim();
    if (text.isEmpty || text.contains(RegExp(r'\s'))) return false;
    final uri = Uri.tryParse('udp://$text');
    return uri != null && uri.host.isNotEmpty &&
        uri.hasPort && uri.port >= 1 && uri.port <= 65535;
  }
  static List<String> _inspectLeaf(String raw) {
    // The pinned Leaf FFI calls leaf::config::from_string; the project
    // configuration is the native INI/TOML-like Leaf format, not sing-box JSON.
    final lines = raw.split(RegExp(r'\r?\n'));
    final generalIndex = lines.indexWhere((line) =>
        RegExp(r'^\s*\[General\]\s*$', caseSensitive: false).hasMatch(line));
    final proxyIndex = lines.indexWhere((line) =>
        RegExp(r'^\s*\[Proxy\]\s*$', caseSensitive: false).hasMatch(line));
    if (generalIndex < 0 || proxyIndex < 0 || proxyIndex <= generalIndex) {
      return const <String>['leaf_ini_sections_missing'];
    }
    final proxyEnd = lines.indexWhere((line) {
      final value = line.trim();
      return value.startsWith('[') && value.endsWith(']');
    }, proxyIndex + 1);
    final end = proxyEnd < 0 ? lines.length : proxyEnd;
    final proxyEntries = lines
        .skip(proxyIndex + 1)
        .take(end - proxyIndex - 1)
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty &&
            !line.startsWith('#') && !line.startsWith(';'));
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

    final issues = <String>[];
    const objectSections = <String>[
      'log', 'dns', 'route', 'ntp', 'certificate', 'experimental',
    ];
    for (final key in objectSections) {
      final value = decoded[key];
      if (value != null && value is! Map) {
        issues.add('invalid_\${key}_section_for_$coreId');
      }
    }
    const listSections = <String>['inbounds', 'outbounds', 'endpoints'];
    for (final key in listSections) {
      final value = decoded[key];
      if (value != null && value is! List) {
        issues.add('invalid_\${key}_section_for_$coreId');
      }
    }

    final outbounds = decoded['outbounds'];
    if (outbounds is! List || outbounds.isEmpty) {
      issues.add('outbounds_missing_for_$coreId');
    }
    final types = <String>{};
    final tags = <String>{};
    if (outbounds is List) {
      for (var index = 0; index < outbounds.length; index++) {
        final item = outbounds[index];
        if (item is! Map || item['type'] is! String ||
            (item['type'] as String).trim().isEmpty) {
          issues.add('invalid_outbound_for_$coreId:$index');
          continue;
        }
        types.add((item['type'] as String).trim().toLowerCase());
        final tag = item['tag'];
        if (tag != null && tag is! String) {
          issues.add('invalid_outbound_tag_for_$coreId:$index');
        } else if (tag is String && tag.isNotEmpty && !tags.add(tag)) {
          issues.add('duplicate_outbound_tag_for_$coreId:$tag');
        }
      }
    }

    final requiredType = switch (coreId) {
      'hysteria2' => 'hysteria2',
      'shadowsocks' => 'shadowsocks',
      'wireguard' || 'amneziawg' => 'wireguard',
      _ => null,
    };
    if (requiredType != null && !types.contains(requiredType)) {
      issues.add('core_outbound_mismatch:$coreId');
    }

    final inbounds = decoded['inbounds'];
    final inboundTags = <String>{};
    if (inbounds is List) {
      for (var index = 0; index < inbounds.length; index++) {
        final item = inbounds[index];
        if (item is! Map || item['type'] is! String ||
            (item['type'] as String).trim().isEmpty) {
          issues.add('invalid_inbound_for_$coreId:$index');
          continue;
        }
        final tag = item['tag'];
        if (tag != null && tag is! String) {
          issues.add('invalid_inbound_tag_for_$coreId:$index');
        } else if (tag is String && tag.isNotEmpty && !inboundTags.add(tag)) {
          issues.add('duplicate_inbound_tag_for_$coreId:$tag');
        }
      }
    }

    final dns = decoded['dns'];
    if (dns is Map && dns['servers'] != null && dns['servers'] is! List) {
      issues.add('invalid_dns_servers_for_$coreId');
    }
    final route = decoded['route'];
    if (route is Map) {
      if (route['rules'] != null && route['rules'] is! List) {
        issues.add('invalid_route_rules_for_$coreId');
      }
      if (route['final'] != null &&
          (route['final'] is! String || (route['final'] as String).trim().isEmpty)) {
        issues.add('invalid_route_final_for_$coreId');
      }
    }
    return issues;
  }}
