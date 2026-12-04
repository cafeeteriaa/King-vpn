import 'dart:convert';
import 'dart:io' show InternetAddress, InternetAddressType;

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
      if (coreId == 'amneziawg') {
        return const <String>['amneziawg_native_ini_required'];
      }
      return _inspectSingBoxJson(raw, coreId);
    }
    final sections = <String, List<List<String>>>{};
    String? current;
    for (final sourceLine in raw.split(RegExp(r'\r?\n'))) {
      final line = sourceLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      final section = RegExp(r'^\[([^\]]+)\]$').firstMatch(line);
      if (section != null) {
        current = section.group(1)!.trim().toLowerCase();
        sections.putIfAbsent(current, () => <List<String>>[]).add(<String>[]);
        continue;
      }
      if (current == null || !line.contains('=')) {
        return <String>['wireguard_invalid_line'];
      }
      sections[current]!.last.add(line);
    }
    final interfaceBlocks = sections['interface'];
    final peerSections = sections['peer'] ?? const <List<String>>[];
    if (interfaceBlocks == null || interfaceBlocks.length != 1 || peerSections.isEmpty) {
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
      interface = parseFields(interfaceBlocks.first, 'Interface');
    } on FormatException {
      return const <String>['wireguard_invalid_interface_fields'];
    }
    final privateKey = interface['privatekey'];
    if (privateKey == null || !_validWireGuardKey(privateKey)) {
      return const <String>['wireguard_private_key_missing_or_invalid'];
    }
    final address = interface['address'];
    if (address == null || !_validCidrList(address)) {
      return const <String>['wireguard_interface_address_missing_or_invalid'];
    }
    final mtuText = interface['mtu'];
    if (mtuText != null) {
      final mtu = int.tryParse(mtuText);
      if (mtu == null || mtu < 576 || mtu > 9000) {
        return const <String>['wireguard_interface_mtu_invalid'];
      }
    }
    for (final peerLines in peerSections) {
      late final Map<String, String> peer;
      try {
        peer = parseFields(peerLines, 'Peer');
      } on FormatException {
        return const <String>['wireguard_invalid_peer_fields'];
      }
      final publicKey = peer['publickey'];
      if (publicKey == null || !_validWireGuardKey(publicKey)) {
        return const <String>['wireguard_peer_key_missing_or_invalid'];
      }
      final endpoint = peer['endpoint'];
      if (endpoint == null || !_validEndpoint(endpoint)) {
        return const <String>['wireguard_invalid_peer_endpoint'];
      }
      final allowedIps = peer['allowedips'];
      if (allowedIps == null || !_validCidrList(allowedIps)) {
        return const <String>['wireguard_invalid_allowed_ips'];
      }
      final psk = peer['presharedkey'];
      if (psk != null && !_validWireGuardKey(psk)) {
        return const <String>['wireguard_invalid_preshared_key'];
      }
      final keepalive = peer['persistentkeepalive'];
      if (keepalive != null) {
        final parsed = int.tryParse(keepalive);
        if (parsed == null || parsed < 0 || parsed > 65535) {
          return const <String>['wireguard_invalid_persistent_keepalive'];
        }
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

  static bool _validWireGuardKey(String value) {
    try {
      return base64.decode(value.trim()).length == 32;
    } on FormatException {
      return false;
    }
  }

  static bool _validCidrList(String value) {
    final entries = value.split(',');
    if (entries.isEmpty) return false;
    for (final rawEntry in entries) {
      final entry = rawEntry.trim();
      final separator = entry.lastIndexOf('/');
      if (separator <= 0 || separator == entry.length - 1) return false;
      final address = entry.substring(0, separator);
      final prefix = int.tryParse(entry.substring(separator + 1));
      final parsed = InternetAddress.tryParse(address);
      if (parsed == null || prefix == null) return false;
      final maxPrefix = parsed.type == InternetAddressType.IPv4 ? 32 : 128;
      if (prefix < 0 || prefix > maxPrefix) return false;
    }
    return true;
  }

  static bool _validEndpoint(String value) {
    final text = value.trim();
    if (text.isEmpty || text.contains(RegExp(r'\s'))) return false;
    final uri = Uri.tryParse('udp://$text');
    return uri != null && uri.host.isNotEmpty &&
        uri.hasPort && uri.port >= 1 && uri.port <= 65535;
  }

  static List<String> _inspectLeaf(String raw) {
    // Pinned Leaf FFI config::from_string accepts JSON first, then native .conf.
    if (raw.startsWith('{')) return _inspectLeafJson(raw);
    return _inspectLeafConf(raw);
  }

  static List<String> _inspectLeafJson(String raw) {
    dynamic decoded;
    try {
      decoded = jsonDecode(raw);
    } catch (_) {
      return const <String>['leaf_invalid_json'];
    }
    if (decoded is! Map) return const <String>['leaf_invalid_json_root'];
    final issues = <String>[];
    for (final key in <String>['log', 'dns', 'router']) {
      final value = decoded[key];
      if (value != null && value is! Map) {
        issues.add('leaf_invalid_${key}_section');
      }
    }
    for (final key in <String>['inbounds', 'outbounds']) {
      final value = decoded[key];
      if (value != null && value is! List) {
        issues.add('leaf_invalid_${key}_section');
      }
    }
    final outbounds = decoded['outbounds'];
    if (outbounds is! List || outbounds.isEmpty) {
      issues.add('leaf_outbounds_missing');
    } else {
      final tags = <String>{};
      for (var index = 0; index < outbounds.length; index++) {
        final outbound = outbounds[index];
        if (outbound is! Map ||
            outbound['protocol'] is! String ||
            (outbound['protocol'] as String).trim().isEmpty) {
          issues.add('leaf_invalid_outbound:$index');
          continue;
        }
        final tag = outbound['tag'];
        if (tag != null && tag is! String) {
          issues.add('leaf_invalid_outbound_tag:$index');
        } else if (tag is String && tag.isNotEmpty && !tags.add(tag)) {
          issues.add('leaf_duplicate_outbound_tag:$tag');
        }
      }
    }
    final inbounds = decoded['inbounds'];
    if (inbounds is List) {
      for (var index = 0; index < inbounds.length; index++) {
        final inbound = inbounds[index];
        if (inbound is! Map ||
            inbound['protocol'] is! String ||
            (inbound['protocol'] as String).trim().isEmpty) {
          issues.add('leaf_invalid_inbound:$index');
        }
      }
    }
    final dns = decoded['dns'];
    if (dns is Map && dns['servers'] != null && dns['servers'] is! List) {
      issues.add('leaf_invalid_dns_servers');
    }
    final router = decoded['router'];
    if (router is Map && router['rules'] != null && router['rules'] is! List) {
      issues.add('leaf_invalid_router_rules');
    }
    return issues;
  }

  static List<String> _inspectLeafConf(String raw) {
    final lines = raw.split(RegExp(r'\r?\n'));
    String? current;
    final proxyTags = <String>{};
    var proxySectionSeen = false;
    var validProxyCount = 0;
    var invalidProxyCount = 0;
    final groupTags = <String>{};
    var proxyGroupSectionSeen = false;
    var invalidGroupCount = 0;

    for (final sourceLine in lines) {
      final line = sourceLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      final section = RegExp(r'^\[\s*([^\]]+)\s*\]$').firstMatch(line);
      if (section != null) {
        current = section.group(1)!.trim().toLowerCase().replaceAll(' ', '').replaceAll('_', '');
        if (current == 'proxy') proxySectionSeen = true;
        if (current == 'proxygroup') proxyGroupSectionSeen = true;
        continue;
      }
      if (current == 'proxy') {
        final split = line.indexOf('=');
        if (split <= 0) {
          invalidProxyCount++;
          continue;
        }
        final tag = line.substring(0, split).trim();
        final params = line.substring(split + 1).split(',').map((v) => v.trim()).toList();
        if (tag.isEmpty || !proxyTags.add(tag) || params.isEmpty || params.first.isEmpty) {
          invalidProxyCount++;
          continue;
        }
        final protocol = params.first.toLowerCase();
        if (protocol == 'direct' || protocol == 'drop' || protocol == 'reject') {
          validProxyCount++;
          continue;
        }
        if (params.length < 3) {
          invalidProxyCount++;
          continue;
        }
        final port = int.tryParse(params[2]);
        if (params[1].isEmpty || port == null || port < 1 || port > 65535) {
          invalidProxyCount++;
          continue;
        }
        validProxyCount++;
      } else if (current == 'proxygroup') {
        final split = line.indexOf('=');
        if (split <= 0) {
          invalidGroupCount++;
          continue;
        }
        final tag = line.substring(0, split).trim();
        final params = line.substring(split + 1).split(',').map((v) => v.trim()).toList();
        if (tag.isEmpty || !groupTags.add(tag) || params.length < 2 ||
            params.first.isEmpty || !params.skip(1).any((value) => value.isNotEmpty && !value.contains('='))) {
          invalidGroupCount++;
        }
      }
    }
    if (!proxySectionSeen || validProxyCount == 0) {
      return const <String>['leaf_proxy_entries_missing'];
    }
    final issues = <String>[];
    if (invalidProxyCount > 0) issues.add('leaf_invalid_proxy_entries:$invalidProxyCount');
    if (proxyGroupSectionSeen && invalidGroupCount > 0) {
      issues.add('leaf_invalid_proxy_groups:$invalidGroupCount');
    }
    return issues;
  }

  static bool _validServerAddress(String value) {
    final host = value.trim();
    if (host.isEmpty || host.length > 253 ||
        host.contains(RegExp(r'[\s/@?#]'))) return false;
    if (InternetAddress.tryParse(host) != null) return true;
    final labels = host.split('.');
    return labels.length >= 2 && labels.every((label) =>
        label.isNotEmpty && label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
            .hasMatch(label));
  }

  static bool _validTransportHeaders(Object? value) {
    if (value is! Map) return false;
    for (final entry in value.entries) {
      final key = entry.key;
      final headerValue = entry.value;
      if (key is! String || key.isEmpty ||
          !RegExp(r"^[A-Za-z0-9!#$%&'*+.^_|~-]+$").hasMatch(key) ||
          headerValue is! String ||
          headerValue.contains('\r') || headerValue.contains('\n')) {
        return false;
      }
    }
    return true;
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
        issues.add('invalid_${key}_section_for_$coreId');
      }
    }
    const listSections = <String>['inbounds', 'outbounds', 'endpoints'];
    for (final key in listSections) {
      final value = decoded[key];
      if (value != null && value is! List) {
        issues.add('invalid_${key}_section_for_$coreId');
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
        final server = item['server'];
        if (server != null &&
            (server is! String || !_validServerAddress(server))) {
          issues.add('invalid_outbound_server_for_$coreId:$index');
        }
        final serverPort = item['server_port'];
        if (serverPort != null &&
            (serverPort is! int || serverPort < 1 || serverPort > 65535)) {
          issues.add('invalid_outbound_server_port_for_$coreId:$index');
        }
        for (final key in <String>['tls', 'transport', 'multiplex']) {
          final value = item[key];
          if (value != null && value is! Map) {
            issues.add('invalid_outbound_${key}_for_$coreId:$index');
          }
        }
        final tls = item['tls'];
        if (tls is Map) {
          if (tls['enabled'] != null && tls['enabled'] is! bool) {
            issues.add('invalid_outbound_tls_enabled_for_$coreId:$index');
          }
          if (tls['server_name'] != null &&
              (tls['server_name'] is! String ||
               (tls['server_name'] as String).trim().isEmpty)) {
            issues.add('invalid_outbound_tls_server_name_for_$coreId:$index');
          }
          if (tls['alpn'] != null &&
              (tls['alpn'] is! List ||
               (tls['alpn'] as List).any((value) => value is! String || value.trim().isEmpty))) {
            issues.add('invalid_outbound_tls_alpn_for_$coreId:$index');
          }
          for (final key in <String>['utls', 'reality', 'ech']) {
            if (tls[key] != null && tls[key] is! Map) {
              issues.add('invalid_outbound_tls_${key}_for_$coreId:$index');
            }
          }
        }
        final transport = item['transport'];
        if (transport is Map) {
          if (transport['type'] != null &&
              (transport['type'] is! String ||
               (transport['type'] as String).trim().isEmpty)) {
            issues.add('invalid_outbound_transport_type_for_$coreId:$index');
          }
          if (transport['path'] != null && transport['path'] is! String) {
            issues.add('invalid_outbound_transport_path_for_$coreId:$index');
          }
          if (transport['headers'] != null &&
              !_validTransportHeaders(transport['headers'])) {
            issues.add('invalid_outbound_transport_headers_for_$coreId:$index');
          }
        }
        final multiplex = item['multiplex'];
        if (multiplex is Map) {
          if (multiplex['enabled'] != null && multiplex['enabled'] is! bool) {
            issues.add('invalid_outbound_multiplex_enabled_for_$coreId:$index');
          }
          if (multiplex['protocol'] != null &&
              (multiplex['protocol'] is! String ||
               (multiplex['protocol'] as String).trim().isEmpty)) {
            issues.add('invalid_outbound_multiplex_protocol_for_$coreId:$index');
          }
          for (final key in <String>['max_connections', 'max_streams']) {
            final value = multiplex[key];
            if (value != null && (value is! int || value < 1)) {
              issues.add('invalid_outbound_multiplex_${key}_for_$coreId:$index');
            }
          }
        }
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
  }
}
)
            .hasMatch(label));
  }

  static bool _validTransportHeaders(Object? value) {
    if (value is! Map) return false;
    for (final entry in value.entries) {
      final key = entry.key;
      final headerValue = entry.value;
      if (key is! String || key.isEmpty ||
          !RegExp(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$").hasMatch(key) ||
          headerValue is! String ||
          headerValue.contains('\\r') || headerValue.contains('\\n')) {
        return false;
      }
    }
    return true;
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
        issues.add('invalid_${key}_section_for_$coreId');
      }
    }
    const listSections = <String>['inbounds', 'outbounds', 'endpoints'];
    for (final key in listSections) {
      final value = decoded[key];
      if (value != null && value is! List) {
        issues.add('invalid_${key}_section_for_$coreId');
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
        final server = item['server'];
        if (server != null && (server is! String || server.trim().isEmpty)) {
          issues.add('invalid_outbound_server_for_$coreId:$index');
        }
        final serverPort = item['server_port'];
        if (serverPort != null &&
            (serverPort is! int || serverPort < 1 || serverPort > 65535)) {
          issues.add('invalid_outbound_server_port_for_$coreId:$index');
        }
        for (final key in <String>['tls', 'transport', 'multiplex']) {
          final value = item[key];
          if (value != null && value is! Map) {
            issues.add('invalid_outbound_${key}_for_$coreId:$index');
          }
        }
        final tls = item['tls'];
        if (tls is Map) {
          if (tls['enabled'] != null && tls['enabled'] is! bool) {
            issues.add('invalid_outbound_tls_enabled_for_$coreId:$index');
          }
          if (tls['server_name'] != null &&
              (tls['server_name'] is! String ||
               (tls['server_name'] as String).trim().isEmpty)) {
            issues.add('invalid_outbound_tls_server_name_for_$coreId:$index');
          }
          if (tls['alpn'] != null &&
              (tls['alpn'] is! List ||
               (tls['alpn'] as List).any((value) => value is! String || value.trim().isEmpty))) {
            issues.add('invalid_outbound_tls_alpn_for_$coreId:$index');
          }
          for (final key in <String>['utls', 'reality', 'ech']) {
            if (tls[key] != null && tls[key] is! Map) {
              issues.add('invalid_outbound_tls_${key}_for_$coreId:$index');
            }
          }
        }
        final transport = item['transport'];
        if (transport is Map) {
          if (transport['type'] != null &&
              (transport['type'] is! String ||
               (transport['type'] as String).trim().isEmpty)) {
            issues.add('invalid_outbound_transport_type_for_$coreId:$index');
          }
          if (transport['path'] != null && transport['path'] is! String) {
            issues.add('invalid_outbound_transport_path_for_$coreId:$index');
          }
          if (transport['headers'] != null && transport['headers'] is! Map) {
            issues.add('invalid_outbound_transport_headers_for_$coreId:$index');
          }
        }
        final multiplex = item['multiplex'];
        if (multiplex is Map) {
          if (multiplex['enabled'] != null && multiplex['enabled'] is! bool) {
            issues.add('invalid_outbound_multiplex_enabled_for_$coreId:$index');
          }
          if (multiplex['protocol'] != null &&
              (multiplex['protocol'] is! String ||
               (multiplex['protocol'] as String).trim().isEmpty)) {
            issues.add('invalid_outbound_multiplex_protocol_for_$coreId:$index');
          }
          for (final key in <String>['max_connections', 'max_streams']) {
            final value = multiplex[key];
            if (value != null && (value is! int || value < 1)) {
              issues.add('invalid_outbound_multiplex_${key}_for_$coreId:$index');
            }
          }
        }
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
  }
}
