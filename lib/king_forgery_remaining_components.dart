import 'dart:convert';

/// Read-only structural adapter for the remaining KING configuration
/// inventory. It inspects owner-supplied JSON and never changes the source.
///
/// IMPORTANT: STRUCTURE_PRESENT is not a claim that a core executes a field.
/// Live network properties are always returned as NEEDS_RUNTIME_EVIDENCE.
class KingForgeryRemainingComponentAnalyzer {
  static const List<int> componentIds = <int>[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190
  ];

  static const Map<int, String> _names = <int, String>{
    1: 'Protocol',
    2: 'Protocol Version',
    3: 'Connection Type',
    4: 'Network Type',
    5: 'Security Mode',
    6: 'Authentication Mode',
    7: 'Encryption Mode',
    8: 'Cipher Suite',
    9: 'Key Exchange',
    10: 'Session Mode',
    11: 'Server Address',
    12: 'Server IP',
    13: 'IPv4',
    14: 'IPv6',
    15: 'Dual Stack',
    16: 'IP Pool',
    17: 'IP Range',
    18: 'IP Rotation',
    19: 'IP Selection',
    20: 'IP Reputation',
    21: 'IP Geolocation',
    22: 'Source IP',
    23: 'Destination IP',
    24: 'Address Family',
    25: 'Route Preference',
    26: 'Server Port',
    27: 'Destination Port',
    28: 'Source Port',
    29: 'Port Range',
    30: 'Port Selection',
    31: 'TCP',
    32: 'UDP',
    33: 'QUIC',
    34: 'HTTP',
    35: 'HTTP/2',
    36: 'HTTP/3',
    37: 'WebSocket',
    38: 'gRPC',
    39: 'Raw Transport',
    40: 'Multiplexing',
    41: 'Host',
    42: 'Host Header',
    43: 'Domain',
    44: 'Subdomain',
    45: 'Server Name',
    46: 'Authority',
    47: 'Destination Host',
    48: 'Origin',
    49: 'Path',
    50: 'URL',
    51: 'Query Parameters',
    52: 'Header Compatibility',
    53: 'Virtual Host',
    54: 'Domain Resolution',
    55: 'Domain Validation',
    56: 'DNS Server',
    57: 'DNS-over-HTTPS',
    58: 'DNS-over-TLS',
    59: 'DNS-over-QUIC',
    60: 'DNS-over-HTTP/3',
    61: 'Encrypted DNS',
    62: 'DNS Cache',
    63: 'DNS Fallback',
    64: 'DNS Parallel Query',
    65: 'DNS Routing Tag',
    66: 'System Hosts Integration',
    67: 'DNS Response Validation',
    68: 'DNS Latency',
    69: 'DNS Availability',
    70: 'Split DNS',
    71: 'TLS Version',
    72: 'TLS 1.2',
    73: 'TLS 1.3',
    74: 'ClientHello',
    75: 'ClientHello Profile',
    76: 'TLS Fingerprint',
    77: 'JA3 Compatibility',
    78: 'JA4 Compatibility',
    79: 'Cipher Ordering',
    80: 'Extension Ordering',
    81: 'Supported Groups',
    82: 'Signature Algorithms',
    83: 'Key Share',
    84: 'ALPN',
    85: 'SNI',
    86: 'ECH Compatibility',
    87: 'Session Resumption',
    88: 'Session Tickets',
    89: 'Certificate Validation',
    90: 'Certificate Chain',
    91: 'OCSP',
    92: 'TLS Handshake',
    93: 'Handshake Timing',
    94: 'TLS Record Compatibility',
    95: 'TLS Error Recovery',
    96: 'HTTP Method',
    97: 'HTTP Headers',
    98: 'User-Agent',
    99: 'Accept',
    100: 'Accept-Encoding',
    101: 'Accept-Language',
    102: 'Cache-Control',
    103: 'Connection Header',
    104: 'Content-Type',
    105: 'Content-Length',
    106: 'Host Header Consistency',
    107: 'HTTP Request Pattern',
    108: 'HTTP Response Pattern',
    109: 'Keep-Alive',
    110: 'Cookie Handling',
    111: 'Redirect Handling',
    112: 'HTTP Status Validation',
    113: 'HTTP/2 Settings',
    114: 'HTTP/2 Stream Management',
    115: 'HTTP/3 Settings',
    116: 'MTU',
    117: 'MSS',
    118: 'PMTU Discovery',
    119: 'TCP Window',
    120: 'Window Scaling',
    121: 'TCP Timestamp',
    122: 'TCP Options',
    123: 'TCP Fast Open',
    124: 'TCP Segmentation',
    125: 'Packet Fragmentation Compatibility',
    126: 'Packet Size Distribution',
    127: 'Packet Timing',
    128: 'Retransmission',
    129: 'Congestion Control',
    130: 'Flow Control',
    131: 'Keepalive',
    132: 'Connection Timeout',
    133: 'Idle Timeout',
    134: 'UDP Behavior',
    135: 'UDP Fragmentation Compatibility',
    136: 'Traffic Pattern Analysis',
    137: 'Traffic Classification',
    138: 'Flow Metadata',
    139: 'Packet Sequence Analysis',
    140: 'Burst Pattern Analysis',
    141: 'Inter-Packet Timing',
    142: 'Directional Traffic Pattern',
    143: 'Upload/Download Ratio',
    144: 'Connection Duration',
    145: 'Session Behavior',
    146: 'Protocol Behavior Profile',
    147: 'Transport Compatibility Profile',
    148: 'Application Compatibility Profile',
    149: 'Traffic Consistency Validation',
    150: 'Anomaly Detection',
    151: 'CDN Provider',
    152: 'CDN Host',
    153: 'CDN IP',
    154: 'Edge Selection',
    155: 'Edge Availability',
    156: 'Origin Server',
    157: 'Origin Host',
    158: 'Origin Validation',
    159: 'Reverse Proxy',
    160: 'Proxy Compatibility',
    161: 'Domain-to-CDN Mapping',
    162: 'CDN Health',
    163: 'CDN Latency',
    164: 'CDN Failover',
    165: 'Custom Domain Compatibility',
    166: 'Routing Profile',
    167: 'Default Gateway',
    168: 'Static Route',
    169: 'Split Tunneling',
    170: 'Full Tunneling',
    171: 'NAT Type',
    172: 'NAT Traversal',
    173: 'UDP Hole Punching Compatibility',
    174: 'IPv4/IPv6 Route Selection',
    175: 'Network Interface',
    176: 'Wi-Fi Compatibility',
    177: 'Mobile Network Compatibility',
    178: 'MTU Path Compatibility',
    179: 'Route Health',
    180: 'Path Failover',
    181: 'DPI Classification Analysis',
    182: 'DPI Compatibility Profile',
    183: 'Obfuscation Compatibility',
    184: 'Protocol Adaptation',
    185: 'Configuration Normalization',
    186: 'Configuration Consistency',
    187: 'Parameter Dependency Validation',
    188: 'Real Tunnel Traffic Verification',
    189: 'Leak and Privacy Verification',
    190: 'Recovery and Failover Verification',
  };

  // These properties require active network observations, not config keys.
  // In particular DNS latency/availability, endpoint probes and TLS handshake
  // timing must never be reported as present from a static JSON document.
  static const Set<int> _runtimeOnly = <int>{
    20, 21, 58, 60, 68, 69, 77, 78, 88, 90, 91, 92, 93, 94, 95, 118, 126, 127, 128, 129,
    130, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
    151, 154, 155, 162, 163, 164, 167, 171, 172, 173, 176, 177, 178, 179, 180, 181, 182, 188, 189, 190,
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

  static String _normalizedKey(String value) =>
      value.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');

  /// Searches JSON object keys only. Values, hostnames, payloads and arbitrary
  /// user text are never treated as evidence of a configured capability.
  static bool _containsNormalizedKey(Object? value, String expected) {
    if (value is Map) {
      for (final entry in value.entries) {
        if (_normalizedKey(entry.key.toString()) == expected) return true;
        if (_containsNormalizedKey(entry.value, expected)) return true;
      }
    } else if (value is List) {
      for (final item in value) {
        if (_containsNormalizedKey(item, expected)) return true;
      }
    }
    return false;
  }

  static bool _genericKeyEvidence(
    int id, Map<String, dynamic> root, String name,
  ) {
    // Exact normalized name matching gives every canonical row a deterministic
    // inspector while avoiding broad substring matches and value-based guesses.
    final normalized = _normalizedKey(name);
    if (normalized.isEmpty) return false;
    if (_containsNormalizedKey(root, normalized)) return true;
    const aliases = <int, List<String>>{
      2: ['version', 'protocolVersion'],
      3: ['network', 'transportNetwork', 'connectionType'],
      4: ['network', 'transportNetwork'],
      5: ['security', 'securityMode'],
      8: ['cipherSuites', 'cipherSuite'],
      9: ['curvePreferences', 'keyExchange'],
      11: ['address', 'serverAddress', 'endpointAddress'],
      12: ['ip', 'serverIp', 'selectedIp'],
      13: ['ip', 'ipv4'],
      14: ['ipv6'],
      15: ['targetStrategy', 'domainStrategy'],
      16: ['ipPool'],
      17: ['ipRanges'],
      19: ['selectedIp', 'ipSelection'],
      22: ['sendThrough', 'sourceIp'],
      23: ['address', 'destinationIp'],
      24: ['domainStrategy', 'addressFamily'],
      25: ['targetStrategy', 'routePreference'],
      26: ['port', 'endpointPort'],
      27: ['port', 'destinationPort'],
      30: ['port', 'portSelection'],
      31: ['tcpSettings', 'tcp'],
      32: ['udp', 'udpSettings'],
      33: ['quicSettings', 'quic'],
      34: ['httpSettings', 'http'],
      35: ['httpSettings', 'http2Settings'],
      37: ['wsSettings', 'websocket'],
      38: ['grpcSettings', 'grpc'],
      40: ['mux', 'multiplexing'],
      41: ['host', 'serverName'],
      42: ['headers'],
      43: ['domain', 'address'],
      44: ['subdomain'],
      45: ['serverName', 'sni'],
      47: ['address', 'host'],
      49: ['path'],
      52: ['headers'],
      53: ['host', 'serverName'],
      54: ['domainStrategy', 'queryStrategy'],
      55: ['domain', 'address'],
      56: ['servers'],
      57: ['https', 'doh'],
      59: ['quic', 'doq'],
      61: ['servers', 'disableFallback'],
      62: ['disableCache'],
      63: ['disableFallback'],
      64: ['enableParallelQuery'],
      65: ['tag'],
      66: ['useSystemHosts'],
      67: ['disableFallbackIfMatch'],
      70: ['rules', 'domains'],
      71: ['minVersion', 'maxVersion'],
      72: ['minVersion', 'maxVersion'],
      73: ['minVersion', 'maxVersion'],
      74: ['fingerprint'],
      75: ['fingerprint'],
      76: ['fingerprint'],
      81: ['curvePreferences'],
      84: ['alpn'],
      85: ['serverName'],
      86: ['echConfigList'],
      87: ['enableSessionResumption'],
      89: ['allowInsecure', 'pinnedPeerCertSha256'],
      96: ['method'],
      97: ['headers'],
      98: ['userAgent'],
      99: ['accept'],
      100: ['acceptEncoding'],
      101: ['acceptLanguage'],
      102: ['cacheControl'],
      103: ['connection'],
      104: ['contentType'],
      105: ['contentLength'],
      106: ['host'],
      107: ['headers', 'path'],
      108: ['response', 'status'],
      111: ['followRedirect', 'redirect'],
      112: ['status'],
      113: ['httpSettings', 'grpcSettings'],
      114: ['grpcSettings', 'httpSettings'],
      115: ['quicSettings', 'httpupgradeSettings', 'xhttpSettings'],
      116: ['mtu'],
      117: ['mss', 'tcpMaxSeg'],
      119: ['tcpWindow', 'tcpWindowSize'],
      120: ['windowScaling', 'tcpWindowScaling'],
      121: ['tcpTimestamp'],
      122: ['tcpFastOpen', 'tcpKeepAliveInterval'],
      123: ['tcpFastOpen'],
      131: ['tcpKeepAliveInterval', 'tcpKeepAliveIdle'],
      132: ['timeout', 'connectTimeout'],
      133: ['idleTimeout', 'tcpKeepAliveIdle'],
      146: ['trafficProfile'],
      147: ['transportProfile'],
      148: ['protocolProfile'],
      149: ['trafficConsistency'],
      150: ['anomalyDetection'],
      152: ['cdnEndpointAddress', 'cdnHost'],
      153: ['cdnEndpointAddress', 'cdnIp'],
      156: ['origin', 'originServer'],
      157: ['originHost'],
      158: ['originValidation'],
      165: ['cdnEndpointAddress', 'domain'],
      166: ['routingProfile', 'targetStrategy'],
      168: ['routes', 'staticRoutes'],
      169: ['rules'],
      170: ['outbounds'],
      174: ['targetStrategy'],
      175: ['interface'],
      183: ['fragment', 'fragmentLength', 'packetSegmentation'],
      184: ['protocolAdapters', 'protocolAdaptation'],
      185: ['config'],
      186: ['config'],
      187: ['dependencies'],
    };
    for (final alias in aliases[id] ?? const <String>[]) {
      if (_containsNormalizedKey(root, _normalizedKey(alias))) return true;
    }
    return false;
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
      final present = evidence[id] ?? _genericKeyEvidence(id, root, _names[id] ?? 'Component $id');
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
      'structuralInspectorCoverage': rows.length,
      'all190CanonicalIdsInspected': rows.length == 190,
      'runtimeOnlyComponentIds': _runtimeOnly.toList()..sort(),
      'evidenceBoundary':
          'Read-only exact-key structural inspection. Runtime-only properties remain unverified. No packet rewriting, unrelated-service impersonation, live probing, DPI bypass, tunnel health, NAT traversal, or leak-free routing is claimed.',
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
