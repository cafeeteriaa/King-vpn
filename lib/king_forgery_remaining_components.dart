import 'dart:convert';

/// Read-only structural adapter for the remaining KING configuration
/// inventory. It inspects owner-supplied JSON and never changes the source.
///
/// IMPORTANT: STRUCTURE_PRESENT is not a claim that a core executes a field.
/// Live network properties are always returned as NEEDS_RUNTIME_EVIDENCE.
class KingForgeryRemainingComponentAnalyzer {
  static const List<int> componentIds = <int>[
    1, 2, 6, 7, 10, 18, 20, 21, 28, 29, 36, 39, 46, 48, 50, 51, 58, 60,
    77, 78, 79, 80, 82, 83, 88, 90, 91, 94, 95, 109, 110, 113, 114, 115,
    116, 117, 118, 119, 120, 121, 122, 124, 125, 126, 127, 128, 129, 130,
    133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
    151, 154, 159, 160, 161, 162, 164, 166, 167, 168, 169, 170, 171, 172,
    173, 176, 177, 178, 179, 180, 184,
  ];

  static const Map<int, String> _names = <int, String>{
    1: 'Protocol', 2: 'Protocol Version', 6: 'Authentication Mode',
    7: 'Encryption Mode', 10: 'Session Mode', 18: 'IP Rotation',
    20: 'IP Reputation', 21: 'IP Geolocation', 28: 'Source Port',
    29: 'Port Range', 36: 'HTTP/3', 39: 'Raw Transport',
    46: 'Authority', 48: 'Origin', 50: 'URL', 51: 'Query Parameters',
    58: 'DNS-over-TLS', 60: 'DNS-over-HTTP/3', 77: 'JA3 Compatibility',
    78: 'JA4 Compatibility', 79: 'Cipher Ordering',
    80: 'Extension Ordering', 82: 'Signature Algorithms', 83: 'Key Share',
    88: 'Session Tickets', 90: 'Certificate Chain', 91: 'OCSP',
    94: 'TLS Record Compatibility', 95: 'TLS Error Recovery',
    109: 'Keep-Alive', 110: 'Cookie Handling', 113: 'HTTP/2 Settings',
    114: 'HTTP/2 Stream Management', 115: 'HTTP/3 Settings', 116: 'MTU',
    117: 'MSS', 118: 'PMTU Discovery', 119: 'TCP Window',
    120: 'Window Scaling', 121: 'TCP Timestamp', 122: 'TCP Options',
    124: 'TCP Segmentation', 125: 'Packet Fragmentation Compatibility',
    126: 'Packet Size Distribution', 127: 'Packet Timing',
    128: 'Retransmission', 129: 'Congestion Control', 130: 'Flow Control',
    133: 'Idle Timeout', 134: 'UDP Behavior',
    135: 'UDP Fragmentation Compatibility', 136: 'Traffic Pattern Analysis',
    137: 'Traffic Classification', 138: 'Flow Metadata',
    139: 'Packet Sequence Analysis', 140: 'Burst Pattern Analysis',
    141: 'Inter-Packet Timing', 142: 'Directional Traffic Pattern',
    143: 'Upload/Download Ratio', 144: 'Connection Duration',
    145: 'Session Behavior', 151: 'CDN Provider', 154: 'Edge Selection',
    159: 'Reverse Proxy', 160: 'Proxy Compatibility',
    161: 'Domain-to-CDN Mapping', 162: 'CDN Health', 164: 'CDN Failover',
    166: 'Routing Profile', 167: 'Default Gateway', 168: 'Static Route',
    169: 'Split Tunneling', 170: 'Full Tunneling', 171: 'NAT Type',
    172: 'NAT Traversal', 173: 'UDP Hole Punching Compatibility',
    176: 'Wi-Fi Compatibility', 177: 'Mobile Network Compatibility',
    178: 'MTU Path Compatibility', 179: 'Route Health', 180: 'Path Failover',
    184: 'Protocol Adaptation',
  };

  // These values cannot be established from a static JSON document.
  static const Set<int> _runtimeOnly = <int>{
    20, 21, 58, 60, 77, 78, 88, 90, 91, 94, 95, 118, 126, 127, 128, 129,
    130, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
    151, 154, 162, 164, 167, 171, 172, 173, 176, 177, 178, 179, 180,
  };

  static Map<String, dynamic> _map(Object? value) =>
      value is Map ? <String, dynamic>{
        for (final entry in value.entries)
          entry.key.toString(): entry.value,
      } : <String, dynamic>{};

  static List<Map<String, dynamic>> _maps(Object? value) =>
      value is List ? value.whereType<Map>().map(_map).toList() :
          <Map<String, dynamic>>[];

  static bool _hasAny(Map<String, dynamic> source, List<String> keys) =>
      keys.any(source.containsKey);

  static bool _hasPath(Map<String, dynamic> root, String path) {
    Object? current = root;
    for (final segment in path.split('.')) {
      if (current is Map && current.containsKey(segment)) {
        current = current[segment];
      } else {
        return false;
      }
    }
    return current != null;
  }

  static bool _validPort(Object? value) {
    final port = int.tryParse(value?.toString() ?? '');
    return port != null && port > 0 && port <= 65535;
  }

  static Map<String, dynamic> analyze(Map config) {
    final root = _map(config);
    final outbounds = _maps(root['outbounds']);
    final outbound = outbounds.cast<Map<String, dynamic>?>().firstWhere(
      (item) => item != null &&
          !const {'freedom', 'blackhole', 'dns'}.contains(
            item['protocol']?.toString().toLowerCase()),
      orElse: () => null,
    ) ?? <String, dynamic>{};
    final stream = _map(outbound['streamSettings']);
    final tls = _map(stream['tlsSettings']);
    final sockopt = _map(stream['sockopt']);
    final settings = _map(outbound['settings']);
    final dns = _map(root['dns']);
    final routing = _map(root['routing']);
    final rules = _maps(routing['rules']);
    final transports = <String, dynamic>{
      ..._map(stream['wsSettings']),
      ..._map(stream['grpcSettings']),
      ..._map(stream['httpSettings']),
      ..._map(stream['httpupgradeSettings']),
      ..._map(stream['xhttpSettings']),
      ..._map(stream['kcpSettings']),
      ..._map(stream['quicSettings']),
    };
    final evidence = <int, bool>{
      1: outbound['protocol'] != null,
      2: _hasAny(outbound, const ['protocolVersion', 'version']) ||
          _hasAny(settings, const ['version', 'protocolVersion']),
      6: _hasAny(settings, const ['users', 'user', 'auth', 'password', 'method', 'security']),
      7: _hasAny(settings, const ['method', 'security', 'encryption']) ||
          _hasAny(stream, const ['security']),
      10: _hasAny(outbound, const ['mux', 'session', 'sessionMode']) ||
          _hasAny(sockopt, const ['tcpKeepAliveInterval', 'tcpKeepAliveIdle']),
      18: _hasAny(outbound, const ['ipRotation', 'rotateIp', 'ipPool', 'ipRanges']) ||
          _hasAny(settings, const ['ipRotation', 'rotateIp', 'ipPool', 'ipRanges']),
      20: false, 21: false,
      28: _validPort(sockopt['sourcePort']) || _validPort(outbound['sourcePort']),
      29: _hasAny(sockopt, const ['sourcePortRange', 'destinationPortRange', 'portRange']) ||
          _hasAny(settings, const ['sourcePortRange', 'destinationPortRange', 'portRange']),
      36: stream['network']?.toString().toLowerCase() == 'h3' ||
          _hasAny(stream, const ['http3Settings']) ||
          _hasAny(_map(transports['quicSettings']), const ['http3', 'http3Settings']) ||
          _map(transports['quicSettings'])['alpn']?.toString().toLowerCase().contains('h3') == true,
      39: stream['network']?.toString().toLowerCase() == 'raw',
      46: _hasAny(stream, const ['authority']) ||
          _hasAny(transports, const ['authority', 'host']),
      48: _hasAny(transports, const ['origin']) ||
          _hasAny(_map(transports['headers']), const ['Origin']),
      50: _hasAny(transports, const ['url', 'uri', 'requestUrl']),
      51: _hasAny(transports, const ['query', 'queryParameters']),
      58: _hasAny(dns, const ['servers']) &&
          (dnsEncode(root['dns']).contains('tls://') ||
           dnsEncode(root['dns']).contains('dot://')),
      60: dnsEncode(root['dns']).contains('h3://') ||
          dnsEncode(root['dns']).contains('quic+'),
      77: _hasAny(tls, const ['fingerprint', 'clientHello', 'ja3']),
      78: _hasAny(tls, const ['fingerprint', 'clientHello', 'ja4']),
      79: _hasAny(tls, const ['cipherSuites', 'cipherSuiteOrder']),
      80: _hasAny(tls, const ['extensions', 'extensionOrder']),
      82: _hasAny(tls, const ['signatureAlgorithms']),
      83: _hasAny(tls, const ['keyShare', 'keyShares', 'curvePreferences']),
      88: _hasAny(tls, const ['sessionTickets', 'enableSessionResumption']),
      90: _hasAny(tls, const ['certificates', 'certificateChain', 'pinnedPeerCertSha256']),
      91: _hasAny(tls, const ['ocsp', 'ocspStapling', 'certificate']),
      94: _hasAny(tls, const ['recordSizeLimit', 'recordPadding', 'recordFragmentation', 'recordLayer']),
      95: _hasAny(tls, const ['tlsRecovery', 'tlsErrorRecovery', 'handshakeRetry', 'tlsFallback']),
      109: _hasAny(sockopt, const ['tcpKeepAliveInterval', 'tcpKeepAliveIdle']) ||
          _hasAny(outbound, const ['keepAlive']),
      110: _hasAny(settings, const ['cookie', 'cookies']) ||
          _hasAny(_map(transports['headers']), const ['Cookie', 'cookie', 'Set-Cookie']),
      113: _hasAny(stream, const ['httpSettings', 'grpcSettings']),
      114: _hasAny(stream, const ['grpcSettings', 'httpSettings']),
      115: _hasAny(stream, const ['quicSettings', 'httpupgradeSettings', 'xhttpSettings']),
      116: _hasAny(sockopt, const ['mtu', 'mtuDiscovery']) ||
          _hasAny(stream, const ['mtu', 'mtuDiscovery']),
      117: _hasAny(sockopt, const ['tcpMaxSeg', 'mss']),
      118: false,
      119: _hasAny(sockopt, const ['tcpWindow', 'tcpWindowSize']),
      120: _hasAny(sockopt, const ['windowScaling', 'tcpWindowScaling']),
      121: _hasAny(sockopt, const ['tcpTimestamp']),
      122: _hasAny(sockopt, const ['tcpFastOpen', 'tcpKeepAliveInterval', 'tcpKeepAliveIdle']),
      124: false, 125: false,
      126: false, 127: false, 128: false, 129: false, 130: false,
      133: _hasAny(sockopt, const ['tcpKeepAliveIdle', 'tcpUserTimeout']) ||
          _hasAny(outbound, const ['timeout', 'idleTimeout']),
      134: stream['network']?.toString().toLowerCase() == 'kcp' ||
          stream['network']?.toString().toLowerCase() == 'quic',
      135: false, 136: false, 137: false, 138: false, 139: false,
      140: false, 141: false, 142: false, 143: false, 144: false, 145: false,
      151: _hasAny(root, const ['cdn', 'cdnProvider']) ||
          _hasAny(outbound, const ['cdn', 'cdnProvider']),
      154: _hasAny(root, const ['edge', 'edgeSelection']) ||
          _hasAny(outbound, const ['edge', 'edgeSelection']),
      159: _hasAny(root, const ['reverseProxy', 'reverse_proxies']) ||
          _hasAny(outbound, const ['reverseProxy', 'reverseProxySettings']),
      160: _hasAny(outbound, const ['proxySettings', 'proxyProtocol', 'proxy']),
      161: _hasAny(root, const ['cdnMappings', 'domainToCdn']),
      162: false, 164: _hasAny(outbound, const ['fallbacks']) ||
          _hasAny(root, const ['observatory']),
      166: _hasAny(outbound, const ['sendThrough', 'targetStrategy']) ||
          _hasAny(routing, const ['profile', 'routingProfile']),
      167: _hasAny(sockopt, const ['gateway', 'defaultGateway']) ||
          _hasAny(outbound, const ['gateway', 'defaultGateway']) ||
          _hasAny(routing, const ['gateway', 'defaultGateway']),
      168: _hasAny(routing, const ['staticRoutes', 'routes']),
      169: rules.any((rule) => _hasAny(rule, const ['inboundTag', 'outboundTag', 'ip', 'domain'])),
      170: outbound.isNotEmpty,
      171: false, 172: false, 173: false,
      176: _hasAny(root, const ['wifi', 'wifiPolicy']),
      177: _hasAny(root, const ['mobile', 'cellular', 'mobilePolicy']),
      178: false, 179: false, 180: false,
      184: _hasAny(root, const ['protocolAdaptation', 'protocolAdapters']) ||
          _hasAny(outbound, const ['protocolAdaptation', 'protocolAdapters']),
    };

    final rows = <Map<String, dynamic>>[];
    for (final id in componentIds) {
      final runtime = _runtimeOnly.contains(id);
      final present = evidence[id] ?? false;
      rows.add(<String, dynamic>{
        'id': id,
        'name': _names[id] ?? 'Component $id',
        'status': runtime
            ? 'NEEDS_RUNTIME_EVIDENCE'
            : present ? 'STRUCTURE_PRESENT' : 'NOT_CONFIGURED',
        'structuralEvidence': present,
        'runtimeVerified': false,
        'detail': runtime
            ? 'A static JSON inspection cannot establish this live network property.'
            : present
                ? 'A related configuration field exists; selected-core execution is not proven.'
                : 'No matching configuration field was found in the supplied document.',
      });
    }
    return <String, dynamic>{
      'componentCount': rows.length,
      'counts': <String, int>{
        'STRUCTURE_PRESENT': rows.where((r) => r['status'] == 'STRUCTURE_PRESENT').length,
        'NOT_CONFIGURED': rows.where((r) => r['status'] == 'NOT_CONFIGURED').length,
        'NEEDS_RUNTIME_EVIDENCE': rows.where((r) => r['status'] == 'NEEDS_RUNTIME_EVIDENCE').length,
      },
      'components': rows,
      'sourceUnchanged': true,
      'runtimeTrafficVerified': false,
      'dpiBypassVerified': false,
      'evidenceBoundary':
          'Read-only structural inspection. No packet rewriting, unrelated-service impersonation, live probing, DPI bypass, tunnel health, NAT traversal, or leak-free routing is claimed.',
    };
  }

  /// Inspects every proxy outbound in one pass. The legacy single-outbound
  /// analyzer remains unchanged for compatibility; this aggregate report avoids
  /// silently ignoring capabilities configured on later proxy outbounds.
  /// Presence is merged as structural evidence only, never as runtime proof.
  static Map<String, dynamic> analyzeAllOutbounds(Map config) {
    final root = _map(config);
    final outbounds = _maps(root['outbounds']);
    final proxyOutbounds = outbounds.where((outbound) =>
        !const {'freedom', 'blackhole', 'dns'}.contains(
          outbound['protocol']?.toString().toLowerCase())).toList();
    if (proxyOutbounds.isEmpty) {
      final empty = analyze(<String, dynamic>{...root, 'outbounds': <dynamic>[]});
      return <String, dynamic>{
        ...empty,
        'proxyOutboundCount': 0,
        'perOutbound': <Map<String, dynamic>>[],
        'aggregation': 'NO_PROXY_OUTBOUNDS',
      };
    }

    final reports = <Map<String, dynamic>>[];
    for (var index = 0; index < proxyOutbounds.length; index++) {
      final report = analyze(<String, dynamic>{
        ...root,
        'outbounds': <dynamic>[proxyOutbounds[index]],
      });
      reports.add(<String, dynamic>{
        'outboundIndex': index,
        'tag': proxyOutbounds[index]['tag']?.toString() ?? '',
        'protocol': proxyOutbounds[index]['protocol']?.toString() ?? '',
        'counts': report['counts'],
        'components': report['components'],
      });
    }

    final merged = <int, Map<String, dynamic>>{};
    for (final row in componentIds) {
      final matches = <Map<String, dynamic>>[];
      for (final report in reports) {
        final rows = (report['components'] as List).whereType<Map>();
        for (final candidate in rows) {
          if (candidate['id'] == row) {
            matches.add(Map<String, dynamic>.from(candidate));
            break;
          }
        }
      }
      final first = matches.first;
      final present = matches.any((item) => item['structuralEvidence'] == true);
      final runtimeOnly = _runtimeOnly.contains(row);
      merged[row] = <String, dynamic>{
        ...first,
        'status': runtimeOnly
            ? 'NEEDS_RUNTIME_EVIDENCE'
            : present ? 'STRUCTURE_PRESENT' : 'NOT_CONFIGURED',
        'structuralEvidence': present,
        'runtimeVerified': false,
        'matchedOutboundIndexes': <int>[
          for (var index = 0; index < matches.length; index++)
            if (matches[index]['structuralEvidence'] == true) index,
        ],
        'outboundEvidence': matches,
        'detail': runtimeOnly
            ? 'Live network evidence is required; structural presence on an outbound is insufficient.'
            : present
                ? 'A related field exists on at least one proxy outbound; runtime execution is not proven.'
                : 'No matching field was found across the inspected proxy outbounds.',
      };
    }
    final rows = merged.values.toList(growable: false);
    return <String, dynamic>{
      'componentCount': rows.length,
      'counts': <String, int>{
        'STRUCTURE_PRESENT': rows.where((r) => r['status'] == 'STRUCTURE_PRESENT').length,
        'NOT_CONFIGURED': rows.where((r) => r['status'] == 'NOT_CONFIGURED').length,
        'NEEDS_RUNTIME_EVIDENCE': rows.where((r) => r['status'] == 'NEEDS_RUNTIME_EVIDENCE').length,
      },
      'components': rows,
      'proxyOutboundCount': proxyOutbounds.length,
      'perOutbound': reports,
      'sourceUnchanged': true,
      'runtimeTrafficVerified': false,
      'dpiBypassVerified': false,
      'evidenceBoundary':
          'Read-only structural aggregation across all proxy outbounds. No packet rewriting, unrelated-service impersonation, live probing, DPI bypass, tunnel health, NAT traversal, or leak-free routing is claimed.',
    };
  }

  static String dnsEncode(Object? value) {
    try {
      return jsonEncode(value).toLowerCase();
    } on Object {
      return '';
    }
  }
}
