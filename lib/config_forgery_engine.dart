import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Loss-preserving transformations for Xray-compatible JSON.
/// APPLIED means serialized into config; VERIFIED requires runtime evidence.
class KingConfigProfileTransformationEngine {
  static const applied = 'APPLIED';
  static const verified = 'VERIFIED';
  static const supported = 'SUPPORTED';
  static const unsupported = 'UNSUPPORTED';
  static const invalid = 'INVALID';
  static const notApplied = 'NOT_APPLIED';

  static const fingerprints = <String>{
    'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq',
    'random', 'randomized', 'randomizednoalpn', 'hellogolang',
    'hellochrome', 'hellofirefox', 'hellosafari', 'helloios',
    'helloandroid', 'helloedge', 'hello360', 'helloqq',
    'hellorandomized', 'hellorandomizedalpn', 'hellorandomizednoalpn',
  };

  static bool _validAlpnToken(String value) =>
      value.isNotEmpty && value.length <= 255 &&
      RegExp(r'^[A-Za-z0-9._/-]+$').hasMatch(value);

  static String _aggregateStatuses(
    Iterable<String> values, {bool ignoreNotApplied = true,}
  ) {
    final states = values
        .where((value) => !ignoreNotApplied || value != notApplied)
        .toList();
    if (states.isEmpty) return notApplied;
    if (states.contains(invalid)) return invalid;
    if (states.contains(unsupported)) return unsupported;
    if (states.contains(notApplied)) return notApplied;
    if (states.every((value) => value == verified)) return verified;
    if (states.every((value) => value == applied || value == verified)) {
      return applied;
    }
    if (states.contains(supported)) return supported;
    if (states.contains(applied)) return applied;
    return notApplied;
  }

  static String combineStatuses(
    Iterable<String> values, {bool ignoreNotApplied = true,}
  ) => _aggregateStatuses(values, ignoreNotApplied: ignoreNotApplied);
  static Map<String, dynamic> clone(Map source) =>
      Map<String, dynamic>.from(jsonDecode(jsonEncode(source)) as Map);

  static String roundTrip(String json, {int indent = 2}) {
    final value = jsonDecode(json);
    if (value is! Map) throw const FormatException('Config root must be an object');
    return JsonEncoder.withIndent(List<String>.filled(indent.clamp(0, 8).toInt(), ' ').join()).convert(value);
  }

  static Map<String, dynamic> _m(Object? value) =>
      value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};
  static List<dynamic> _l(Object? value) =>
      value is List ? List<dynamic>.from(value) : <dynamic>[];

  static bool _port(Object? value) {
    final n = value is int ? value : int.tryParse(value.toString());
    return n != null && n > 0 && n <= 65535;
  }

  static bool _host(String value) {
    final v = value.trim();
    if (v.isEmpty || v.contains(RegExp(r'[\s/@?#]'))) return false;
    if (InternetAddress.tryParse(v) != null) return true;
    if (v.length > 253) return false;
    final labels = v.split('.');
    return labels.length >= 2 && labels.every((e) =>
        e.isNotEmpty && e.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$').hasMatch(e));
  }

  static bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty) return false;
    if (InternetAddress.tryParse(v) != null || _host(v)) return true;
    final uri = Uri.tryParse(v);
    const supportedSchemes = {'https', 'https+local'};
    return uri != null &&
        supportedSchemes.contains(uri.scheme.toLowerCase()) &&
        _host(uri.host) &&
        uri.userInfo.isEmpty &&
        !uri.hasFragment &&
        (!uri.hasPort || (uri.port >= 1 && uri.port <= 65535));
  }

  static bool _validEchConfigList(String value, Map<String, dynamic> tls) {
    final raw = value.trim();
    if (raw.isEmpty) return false;
    if (!raw.contains('://')) {
      try {
        final normalized = raw.replaceAll('-', '+').replaceAll('_', '/');
        return base64.decode(base64.normalize(normalized)).isNotEmpty;
      } catch (_) { return false; }
    }
    var resolver = raw;
    final plus = raw.indexOf('+');
    if (plus >= 0) {
      final queryName = raw.substring(0, plus);
      final configuredName = tls['serverName']?.toString() ?? '';
      if (!_host(queryName) ||
          InternetAddress.tryParse(queryName) != null ||
          queryName.toLowerCase() != configuredName.toLowerCase()) {
        return false;
      }
      resolver = raw.substring(plus + 1);
    } else {
      final serverName = tls['serverName']?.toString() ?? '';
      if (!_host(serverName) || InternetAddress.tryParse(serverName) != null) return false;
    }
    final uri = Uri.tryParse(resolver);
    return uri != null && uri.scheme == 'https' && _host(uri.host) &&
        uri.userInfo.isEmpty && !uri.hasFragment && (!uri.hasPort || uri.port == 443);
  }

  static bool _validTlsOverrides(
    Map<String, dynamic> overrides,
    Map<String, dynamic> currentTls,
  ) {
    const allowed = {
      'minVersion', 'maxVersion', 'cipherSuites', 'disableSystemRoot',
      'enableSessionResumption', 'preferServerCipherSuites',
      'pinnedPeerCertSha256', 'verifyPeerCertByName',
    };
    if (overrides.keys.any((key) => !allowed.contains(key))) return false;
    const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
    final minText = (overrides['minVersion'] ?? currentTls['minVersion'])?.toString();
    final maxText = (overrides['maxVersion'] ?? currentTls['maxVersion'])?.toString();
    if (minText != null && !versions.containsKey(minText)) return false;
    if (maxText != null && !versions.containsKey(maxText)) return false;
    if (minText != null && maxText != null && versions[minText]! > versions[maxText]!) return false;
    if (currentTls['echConfigList'] != null) {
      final currentMin = currentTls['minVersion']?.toString();
      final currentMax = currentTls['maxVersion']?.toString();
      if ((currentMin != null && currentMin != '1.3') ||
          (currentMax != null && currentMax != '1.3') ||
          (overrides.containsKey('minVersion') &&
              overrides['minVersion']?.toString() != '1.3') ||
          (overrides.containsKey('maxVersion') &&
              overrides['maxVersion']?.toString() != '1.3')) {
        return false;
      }
    }
    for (final key in const {
      'disableSystemRoot', 'enableSessionResumption', 'preferServerCipherSuites',
    }) {
      if (overrides.containsKey(key) && overrides[key] is! bool) return false;
    }
    if (overrides.containsKey('cipherSuites')) {
      final suites = overrides['cipherSuites'];
      if (suites is! String || suites.trim().isEmpty || suites.length > 2048 ||
          !_validHeaderValue(suites)) return false;
    }
    if (overrides.containsKey('pinnedPeerCertSha256')) {
      final pins = overrides['pinnedPeerCertSha256'];
      if (pins is! String || pins.trim().isEmpty ||
          !pins.split(',').every((pin) =>
              RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}$').hasMatch(pin.trim()))) return false;
    }
    if (overrides.containsKey('verifyPeerCertByName')) {
      final names = overrides['verifyPeerCertByName'];
      if (names is! String || names.trim().isEmpty ||
          names.split(',').any((name) =>
              !_host(name.trim()) || name.contains(RegExp(r'[\r\n\x00]')))) return false;
    }
    return true;
  }

  static bool _validRealityOverrides(
    Map<String, dynamic> overrides,
    Map<String, dynamic> current,
  ) {
    const allowed = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
    if (overrides.keys.any((key) => !allowed.contains(key))) return false;
    final merged = <String, dynamic>{...current, ...overrides};
    final serverName = merged['serverName'];
    if (serverName is! String || !_host(serverName) ||
        InternetAddress.tryParse(serverName) != null) return false;
    final publicKey = merged['publicKey'];
    if (publicKey is! String) return false;
    try {
      final normalized = publicKey.replaceAll('-', '+').replaceAll('_', '/');
      if (base64.decode(base64.normalize(normalized)).length != 32) return false;
    } catch (_) { return false; }
    final fingerprint = merged['fingerprint'];
    if (fingerprint != null &&
        (fingerprint is! String || !fingerprints.contains(fingerprint.toLowerCase()))) return false;
    final shortId = merged['shortId'];
    if (shortId != null &&
        (shortId is! String || shortId.length > 16 || shortId.length.isOdd ||
         !RegExp(r'^[0-9a-fA-F]*$').hasMatch(shortId))) return false;
    final spiderX = merged['spiderX'];
    if (spiderX != null &&
        (spiderX is! String || spiderX.length > 2048 || !spiderX.startsWith('/') ||
         spiderX.contains(RegExp(r'[\r\n\x00]')))) return false;
    if (merged['show'] != null && merged['show'] is! bool) return false;
    return true;
  }

  static bool _validFragmentPackets(String value) {
    final packets = value.toLowerCase();
    if (packets.isEmpty || packets == 'tlshello') return true;
    final parts = packets.split('-');
    if (parts.length > 2) return false;
    final values = parts.map((part) => int.tryParse(part)).toList();
    if (values.any((value) => value == null || value < 1 || value > 2147483647)) return false;
    return values.length == 1 || values[1]! >= values[0]!;
  }

  static bool _validHeaderName(String value) =>
      RegExp(r"^[!#\$%&'*+.^_`|~0-9A-Za-z-]+$").hasMatch(value);

  static bool _validHeaderValue(String value) =>
      !RegExp(r'[\r\n\x00-\x08\x0B\x0C\x0E-\x1F\x7F]').hasMatch(value);

  static bool _cidr(String value) {
    final p = value.split('/');
    if (p.length != 2) return false;
    final ip = InternetAddress.tryParse(p[0]);
    final prefix = int.tryParse(p[1]);
    return ip != null && prefix != null && prefix >= 0 &&
        prefix <= (ip.type == InternetAddressType.IPv4 ? 32 : 128);
  }

  /// Materialize a bounded, resumable page from IPv4 or IPv6 CIDR ranges.
  /// The offset is across the concatenated ranges; no network-sized list is built.
  static List<String> _ipRangePage(
    List<String> ranges, BigInt offset, int limit,
  ) {
    var skip = offset;
    final output = <String>[];
    for (final range in ranges) {
      if (output.length >= limit) break;
      if (!_cidr(range)) continue;
      final parts = range.split('/');
      final ip = InternetAddress.tryParse(parts[0]);
      final prefix = int.parse(parts[1]);
      if (ip == null) continue;
      final width = ip.rawAddress.length * 8;
      final hostBits = width - prefix;
      final base = BigInt.parse(
        ip.rawAddress.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        radix: 16,
      );
      final network = (base >> hostBits) << hostBits;
      var first = network;
      var count = BigInt.one << hostBits;
      // IPv4 network and broadcast addresses are not endpoint hosts except
      // for /31 and /32, where both addresses are valid point-to-point hosts.
      if (ip.type == InternetAddressType.IPv4 && prefix <= 30) {
        first += BigInt.one;
        count -= BigInt.from(2);
      }
      if (skip >= count) {
        skip -= count;
        continue;
      }
      var index = skip;
      skip = BigInt.zero;
      while (index < count && output.length < limit) {
        final value = first + index;
        final bytes = Uint8List.fromList(List<int>.generate(
          ip.rawAddress.length,
          (i) => ((value >> (8 * (ip.rawAddress.length - i - 1))) &
                  BigInt.from(255)).toInt(),
        ));
        output.add(InternetAddress.fromRawAddress(bytes).address);
        index += BigInt.one;
      }
      if (output.length >= limit) break;
      // The current range was exhausted; continue at the next CIDR.
    }
    return output;
  }

  static BigInt _ipRangePageTotal(List<String> ranges) {
    var total = BigInt.zero;
    for (final range in ranges) {
      if (!_cidr(range)) continue;
      final parts = range.split('/');
      final ip = InternetAddress.tryParse(parts[0]);
      if (ip == null) continue;
      final hostBits = ip.rawAddress.length * 8 - int.parse(parts[1]);
      var count = BigInt.one << hostBits;
      if (ip.type == InternetAddressType.IPv4 &&
          int.parse(parts[1]) <= 30) {
        count -= BigInt.from(2);
      }
      total += count;
    }
    return total;
  }

  /// Validate owner input even when no proxy outbound exists. Adapter absence
  /// must never hide malformed values behind UNSUPPORTED.
  static bool _invalidWithoutOutbound(
    KingConfigTransformationProfile profile, String capability,
  ) {
    bool validRange(String value, {int minimum = 1}) {
      final parts = value.split('-');
      if (parts.length > 2) return false;
      final low = int.tryParse(parts.first);
      final high = int.tryParse(parts.length == 1 ? parts.first : parts.last);
      return low != null && high != null && low >= minimum &&
          high >= low && high <= 2147483647;
    }
    switch (capability) {
      case 'IP/Domain Configuration':
        return <String>[
          if (profile.endpointAddress != null) profile.endpointAddress!,
          if (profile.selectedIp != null) profile.selectedIp!,
        ].any((value) => !_host(value));
      case 'IP Pool':
        return profile.ipPool.any((value) =>
            InternetAddress.tryParse(value.trim()) == null);
      case 'IP Range':
        return profile.ipRanges.any((value) => !_cidr(value)) ||
            profile.effectiveIpRangeOffset == null ||
            profile.effectiveIpRangeOffset! < BigInt.zero ||
            profile.ipRangeLimit < 1 || profile.ipRangeLimit > 4096;
      case 'Domain Forgery/Configuration':
        return profile.domainPool.any((value) =>
            !_host(value) || InternetAddress.tryParse(value.trim()) != null);
      case 'Port Configuration':
        return (profile.endpointPort != null && !_port(profile.endpointPort)) ||
            (profile.endpointPortRaw != null && !_port(profile.endpointPortRaw)) ||
            (profile.cdnEndpointPort != null && !_port(profile.cdnEndpointPort)) ||
            (profile.cdnEndpointPortRaw != null && !_port(profile.cdnEndpointPortRaw));
      case 'CDN/Endpoint Configuration':
        return (profile.cdnEndpointAddress != null &&
                !_host(profile.cdnEndpointAddress!)) ||
            (profile.cdnEndpointPort != null && !_port(profile.cdnEndpointPort)) ||
            (profile.cdnEndpointPortRaw != null && !_port(profile.cdnEndpointPortRaw));
      case 'Host Forgery/Configuration':
        return !_host(profile.host ?? '');
      case 'SNI Configuration':
        return !_host(profile.sni ?? '') ||
            InternetAddress.tryParse(profile.sni!.trim()) != null;
      case 'TLS Fingerprint':
        return !fingerprints.contains(profile.fingerprint!.trim().toLowerCase());
      case 'ALPN Serialization':
        final values = profile.alpn.map((value) => value.trim()).toList();
        return values.any((value) => !_validAlpnToken(value)) ||
            values.toSet().length != values.length;
      case 'ECH Preservation':
        final raw = profile.echConfigList!.trim();
        if (raw.isEmpty) return true;
        if (!raw.contains('://')) {
          try {
            final normalized = raw.replaceAll('-', '+').replaceAll('_', '/');
            return base64.decode(base64.normalize(normalized)).isEmpty;
          } catch (_) { return true; }
        }
        final resolver = raw.contains('+')
            ? raw.substring(raw.indexOf('+') + 1) : raw;
        final uri = Uri.tryParse(resolver);
        return uri == null || uri.scheme != 'https' || !_host(uri.host) ||
            uri.userInfo.isNotEmpty || uri.hasFragment ||
            (uri.hasPort && uri.port != 443);
      case 'TLS/Certificate Security Parameters':
        return !_validTlsOverrides(profile.tlsParameters, <String, dynamic>{});
      case 'REALITY Parameters':
        const allowed = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
        if (profile.realityParameters.keys.any((key) => !allowed.contains(key))) return true;
        for (final entry in profile.realityParameters.entries) {
          final value = entry.value;
          switch (entry.key) {
            case 'serverName':
              if (value is! String || !_host(value) ||
                  InternetAddress.tryParse(value.trim()) != null) return true;
            case 'fingerprint':
              if (value is! String || !fingerprints.contains(value.trim().toLowerCase())) return true;
            case 'publicKey':
              if (value is! String) return true;
              try {
                final normalized = value.trim().replaceAll('-', '+').replaceAll('_', '/');
                if (base64.decode(base64.normalize(normalized)).length != 32) return true;
              } catch (_) { return true; }
            case 'shortId':
              if (value is! String || value.length > 16 || value.length.isOdd ||
                  !RegExp(r'^[0-9a-fA-F]*
    const protocols = {'vmess', 'vless', 'trojan', 'shadowsocks', 'socks'};
    return item is Map &&
        protocols.contains((item['protocol']?.toString() ?? '').toLowerCase());
  }

  /// Resolve the exact outbound slot before cloning it. Matching only by
  /// protocol later is unsafe when a config contains multiple VLESS/VMess
  /// outbounds (for example a sidecar before the primary proxy).
  // Compatibility lookup retained for callers/tests that need the selected
  // outbound value; mutation itself always uses the exact index below.
  static Map<String, dynamic>? _proxy(List<dynamic> list, String? tag) {
    bool eligible(Object? item) => _eligibleProxy(item);
    if (tag != null) {
      for (final item in list) {
        if (eligible(item) && item['tag']?.toString() == tag) {
          return Map<String, dynamic>.from(item as Map);
        }
      }
      return null;
    }
    for (final preferred in const ['proxy', 'proxy-out', 'main-proxy']) {
      for (final item in list) {
        if (eligible(item) && item['tag']?.toString() == preferred) {
          return Map<String, dynamic>.from(item as Map);
        }
      }
    }
    for (final item in list) {
      if (eligible(item)) return Map<String, dynamic>.from(item as Map);
    }
    return null;
  }

  static int _proxyIndex(List<dynamic> list, String? tag) {
    if (tag != null) {
      return list.indexWhere((item) =>
          _eligibleProxy(item) && item['tag']?.toString() == tag);
    }
    for (final preferred in const ['proxy', 'proxy-out', 'main-proxy']) {
      final index = list.indexWhere((item) =>
          _eligibleProxy(item) && item['tag']?.toString() == preferred);
      if (index >= 0) return index;
    }
    return list.indexWhere(_eligibleProxy);
  }

  static Map<String, dynamic> _mergeHeaders(
    Object? source,
    Map<String, String> overrides,
  ) {
    final result = _m(source);
    for (final entry in overrides.entries) {
      final key = entry.key.toLowerCase();
      result.removeWhere((existing, _) => existing.toLowerCase() == key);
      result[entry.key] = entry.value;
    }
    return result;
  }

  static KingConfigTransformationProfile? _namedTrafficPreset(
    String name,
  ) {
    switch (name.trim().toLowerCase()) {
      case 'chrome':
      case 'tls-chrome':
        return const KingConfigTransformationProfile(fingerprint: 'chrome');
      case 'firefox':
      case 'tls-firefox':
        return const KingConfigTransformationProfile(fingerprint: 'firefox');
      case 'safari':
      case 'tls-safari':
        return const KingConfigTransformationProfile(fingerprint: 'safari');
      case 'edge':
      case 'tls-edge':
        return const KingConfigTransformationProfile(fingerprint: 'edge');
      case 'android':
      case 'tls-android':
        return const KingConfigTransformationProfile(fingerprint: 'android');
      case 'ios':
      case 'tls-ios':
        return const KingConfigTransformationProfile(fingerprint: 'ios');
      case 'randomized':
      case 'tls-randomized':
        return const KingConfigTransformationProfile(
          fingerprint: 'randomized',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'random':
      case 'fp-random':
        return const KingConfigTransformationProfile(fingerprint: 'random');
      case 'qq':
      case 'fp-qq':
        return const KingConfigTransformationProfile(fingerprint: 'qq');
      case '360':
      case 'fp-360':
        return const KingConfigTransformationProfile(fingerprint: '360');
      case 'alpn-h2':
        return const KingConfigTransformationProfile(alpn: ['h2']);
      case 'alpn-http11':
      case 'alpn-http/1.1':
        return const KingConfigTransformationProfile(alpn: ['http/1.1']);
      case 'alpn-modern':
        return const KingConfigTransformationProfile(alpn: ['h2', 'http/1.1']);
      case 'fragment-small':
        return const KingConfigTransformationProfile(
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-medium':
        return const KingConfigTransformationProfile(
          fragmentLength: '100-200',
          fragmentInterval: '10-20',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-tiny':
        return const KingConfigTransformationProfile(
          fragmentLength: '1-5',
          fragmentInterval: '1-2',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-multi-packet':
        return const KingConfigTransformationProfile(
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: '1-3',
        );
      case 'fragment-20-50':
        return const KingConfigTransformationProfile(
          fragmentLength: '20-50',
          fragmentInterval: '1-3',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-slow':
        return const KingConfigTransformationProfile(
          fragmentLength: '5-15',
          fragmentInterval: '20-40',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-coarse':
        return const KingConfigTransformationProfile(
          fragmentLength: '200-400',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-1-2-packets':
        return const KingConfigTransformationProfile(
          fragmentLength: '30-60',
          fragmentInterval: '10-20',
          fragmentPackets: '1-2',
        );
      case 'fp-chrome-fragment':
        return const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fp-firefox-fragment-tiny':
        return const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          fragmentLength: '1-5',
          fragmentInterval: '1-2',
          fragmentPackets: 'tlshello',
        );
      case 'fp-randomized-fragment-medium':
        return const KingConfigTransformationProfile(
          fingerprint: 'randomized',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fp-ios-fragment':
        return const KingConfigTransformationProfile(
          fingerprint: 'ios',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'alpn-h2-fragment':
        return const KingConfigTransformationProfile(
          alpn: ['h2'],
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fp-chrome-alpn-modern':
        return const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          alpn: ['h2', 'http/1.1'],
        );
      case 'doh-cloudflare':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://1.1.1.1/dns-query'],
        );
      case 'doh-google':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://8.8.8.8/dns-query'],
        );
      case 'doh-quad9':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://9.9.9.9/dns-query'],
        );
      case 'doh-cloudflare-fragment':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://1.1.1.1/dns-query'],
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      default:
        return null;
    }
  }

  static KingConfigTransformationProfile _mergeTrafficPreset(
    KingConfigTransformationProfile requested,
    KingConfigTransformationProfile preset,
  ) {
    return KingConfigTransformationProfile(
      endpointAddress: requested.endpointAddress,
      endpointPort: requested.endpointPort,
      endpointPortRaw: requested.endpointPortRaw,
      selectedIp: requested.selectedIp,
      ipPool: requested.ipPool,
      ipRanges: requested.ipRanges,
      ipRangeOffset: requested.ipRangeOffset,
      ipRangeLimit: requested.ipRangeLimit,
      ipRangeCursor: requested.ipRangeCursor,
      domainPool: requested.domainPool,
      host: requested.host,
      sni: requested.sni,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
    );
  }

  static Map<String, dynamic> _applyNamedTrafficPreset(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final preset = _namedTrafficPreset(profile.trafficProfile!);
    final baseProfile = _mergeTrafficPreset(
      profile,
      preset ?? const KingConfigTransformationProfile(),
    );
    final result = apply(source, baseProfile, outboundTag: outboundTag);
    result['kingTrafficTransformationProfile'] = profile.trafficProfile;
    result['kingConfigRequestedCapabilities'] = <String>{
      ...baseProfile.requestedKeys,
      'Traffic Transformation Profile',
    }.toList();
    final report = _m(result['kingConfigTransformationReport']);
    if (preset == null) {
      report['Traffic Transformation Profile'] = <String, String>{
        'status': unsupported,
        'detail': 'Unknown named profile; no implicit or guessed preset was applied',
      };
    } else {
      final keys = baseProfile.requestedKeys;
      final states = keys
          .map((key) => _m(report[key])['status'])
          .whereType<String>()
          .toList();
      final state = _aggregateStatuses(states, ignoreNotApplied: false);
      report['Traffic Transformation Profile'] = <String, String>{
        'status': state,
        'detail': state == applied
            ? 'Named preset "${profile.trafficProfile}" executed through the Config Forgery Engine'
            : 'Named preset "${profile.trafficProfile}" resolved, but its requested transforms were not fully applied',
      };
    }
    final engineStates = <String>[
      ...baseProfile.requestedKeys
          .map((key) => _m(report[key])['status'])
          .whereType<String>(),
      _m(report['Traffic Transformation Profile'])['status'] ??
          (preset == null ? unsupported : notApplied),
    ];
    report['Config Forgery Engine'] = <String, String>{
      'status': _aggregateStatuses(engineStates, ignoreNotApplied: false),
    };
    report['Traffic Transformation Profiles'] =
        Map<String, String>.from(report['Traffic Transformation Profile']);
    result['kingConfigTransformationReport'] = report;
    return result;
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    final root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.fragmentLength != null ||
        profile.fragmentInterval != null || profile.fragmentPackets != null ||
        profile.fingerprint != null || profile.alpn.isNotEmpty ||
        profile.echConfigList != null || profile.sni != null ||
        profile.tlsParameters.isNotEmpty ||
        profile.realityParameters.isNotEmpty ||
        profile.host != null || profile.headers.isNotEmpty ||
        profile.wsPath != null || profile.packetSegmentation == true ||
        profile.transportProfile != null || profile.protocolProfile != null;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
    String aggregateStatus(List<String> keys) =>
        _aggregateStatuses(keys
            .map((key) => report[key]?['status'])
            .whereType<String>());

    void markAggregateFamilyStatuses() {
      mark('IP Forgery / IP Configuration', aggregateStatus([
        'IP/Domain Configuration', 'IP Pool', 'IP Range',
      ]));
      mark('TLS Fingerprint Validation', aggregateStatus(['TLS Fingerprint']));
      mark('ALPN Configuration', aggregateStatus(['ALPN Serialization']));
      mark('ECH Configuration', aggregateStatus(['ECH Preservation']));
      mark('TLS Configuration', aggregateStatus([
        'TLS/Certificate Security Parameters', 'TLS Fingerprint',
        'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
      ]));
      mark('TLS Handshake Configuration', aggregateStatus([
        'TLS/Certificate Security Parameters', 'TLS Fingerprint',
        'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
      ]));
      mark('Certificate/Security Parameters',
          aggregateStatus(['TLS/Certificate Security Parameters']));
      mark('Header Configuration',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('WebSocket Host/Path',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('HTTP Host/Header Parameters',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('Fragment Configuration',
          aggregateStatus(['Fragmentation Configuration']));
      mark('SNI/Host Transformation', aggregateStatus([
        'Host Forgery/Configuration', 'SNI Configuration',
      ]));
      mark('TLS Fingerprint Profiles', aggregateStatus(['TLS Fingerprint']));
      mark('ALPN Selection', aggregateStatus(['ALPN Serialization']));
      mark('Header Transformation',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('Traffic Transformation Profiles',
          aggregateStatus(['Traffic Transformation Profile']));
      mark('Config Forgery Engine', _aggregateStatuses(
          profile.requestedKeys.map((key) => report[key]?['status'])
              .whereType<String>(),
          ignoreNotApplied: false));
    }

    final outs = _l(root['outbounds']);
    final outboundIndex = _proxyIndex(outs, outboundTag);
    final outbound = outboundIndex < 0
        ? null
        : Map<String, dynamic>.from(outs[outboundIndex] as Map);
    if (outbound == null) {
      // DNS is a root-level Xray setting, not a proxy-outbound transform.
      // Keep it independently usable in direct-only / DNS-only configs.
      for (final key in profile.requestedKeys) {
        if (key != 'DNS Configuration/Substitution') {
          mark(key, _invalidWithoutOutbound(profile, key)
              ? invalid : unsupported,
              _invalidWithoutOutbound(profile, key)
                  ? 'Malformed owner input; rejected before adapter capability checks'
                  : 'No compatible proxy outbound');
        }
      }
      if (profile.dnsServers.isNotEmpty) {
        final invalidDns = profile.dnsServers
            .where((server) => !_validDnsServer(server)).toList();
        if (invalidDns.isNotEmpty) {
          mark('DNS Configuration/Substitution', invalid,
              'Invalid DNS server entries: ' + invalidDns.join(','));
        } else {
          final dns = _m(root['dns']);
          final existing = _l(dns['servers']);
          final knownStrings = profile.replaceDnsServers
              ? <String>{}
              : existing.whereType<String>()
                  .map((value) => value.trim().toLowerCase()).toSet();
          final merged = profile.replaceDnsServers
              ? <dynamic>[]
              : List<dynamic>.from(existing);
          for (final server in profile.dnsServers) {
            final normalized = server.trim();
            if (knownStrings.add(normalized.toLowerCase())) {
              merged.add(normalized);
            }
          }
          dns['servers'] = merged;
          root['dns'] = dns;
          mark('DNS Configuration/Substitution', applied,
              profile.replaceDnsServers
                  ? 'Explicit replacement applied without a proxy outbound'
                  : 'Merged DNS resolvers while preserving existing entries');
        }
      } else {
        mark('DNS Configuration/Substitution', notApplied);
      }
      mark('Config Round-trip', supported,
          'Unknown JSON fields are deep-copied and retained');
      mark('SNI/Host Preservation', supported,
          'Source values are retained unless a validated override is requested');
      mark('Fragment Preservation', supported,
          'Existing fragment and transport fields are not removed');
      mark('Header Preservation', supported,
          'Existing header maps are copied before any explicit merge');
      mark('REALITY Compatibility',
          profile.realityParameters.isEmpty ? notApplied : unsupported,
          'No compatible proxy outbound is available for REALITY transforms');
      markAggregateFamilyStatuses();
      mark('DPI Compatibility', !dpiRelevantRequested
          ? notApplied : unsupported,
          'No compatible proxy outbound; runtime DPI evidence is unavailable');
      root['kingConfigTransformationReport'] = report;
      return root;
    }

    final stream = _m(outbound['streamSettings']);
    final network = (stream['network']?.toString() ?? 'tcp').toLowerCase();
    final security = (stream['security']?.toString() ?? 'none').toLowerCase();
    final tlsMode = security == 'tls';
    final realityMode = security == 'reality';
    final tls = _m(stream['tlsSettings']);
    final reality = _m(stream['realitySettings']);
    var streamChanged = false;
    var outboundChanged = false;

    // Endpoint pools are explicit owner input. Build alternatives from the
    // selected endpoint plus supplied IP/domain pools; never synthesize hosts.
    final requestedAddresses = <String>[
      if (profile.endpointAddress != null) profile.endpointAddress!,
      if (profile.selectedIp != null) profile.selectedIp!,
      if (profile.cdnEndpointAddress != null) profile.cdnEndpointAddress!,
    ];
    final address = requestedAddresses.isEmpty ? null : requestedAddresses.first;
    final settings = _m(outbound['settings']);
    final endpointKey = settings['vnext'] is List ? 'vnext' : 'servers';
    final rawEndpoints = settings[endpointKey];
    final endpoints = rawEndpoints is List
        ? List<dynamic>.from(rawEndpoints)
        : <dynamic>[];
    // CIDR collections are atomic: never apply a partial page when any
    // configured range or its paging controls are invalid.
    final rangeInputsValid = profile.ipRanges.every(_cidr);
    final rangeOffset = profile.effectiveIpRangeOffset;
    final rangePagingValid = rangeOffset != null &&
        rangeOffset >= BigInt.zero &&
        profile.ipRangeLimit >= 1 && profile.ipRangeLimit <= 4096;
    final rangePage = rangeInputsValid && rangePagingValid
        ? _ipRangePage(
            profile.ipRanges,
            rangeOffset!,
            profile.ipRangeLimit,
          )
        : <String>[];
    final rangeTotal = profile.ipRanges.isEmpty || !rangeInputsValid
        ? BigInt.zero : _ipRangePageTotal(profile.ipRanges);
    final hasEndpointPool = profile.ipPool.isNotEmpty ||
        profile.domainPool.isNotEmpty ||
        (profile.ipRanges.isNotEmpty && rangeInputsValid &&
            rangePagingValid && rangePage.isNotEmpty);
    final endpointPort = profile.cdnEndpointPort ?? profile.endpointPort;
    final endpointPortRequested = profile.endpointPort != null ||
        profile.endpointPortRaw != null || profile.cdnEndpointPort != null ||
        profile.cdnEndpointPortRaw != null;
    final invalidIps = profile.ipPool.where((value) =>
        InternetAddress.tryParse(value.trim()) == null).toList();
    final invalidDomains = profile.domainPool.where((value) {
      final normalized = value.trim();
      return !_host(normalized) ||
          InternetAddress.tryParse(normalized) != null;
    }).toList();
    final invalidAddresses = requestedAddresses.where((value) => !_host(value)).toList();
    final invalidAddress = invalidAddresses.isNotEmpty;
    final invalidPort = profile.endpointPortRaw != null ||
        profile.cdnEndpointPortRaw != null ||
        (endpointPort != null && !_port(endpointPort));
    final invalidEndpointIdentity = invalidIps.isNotEmpty ||
        invalidDomains.isNotEmpty || invalidAddress;

    if (invalidIps.isNotEmpty) {
      mark('IP Pool', invalid, 'Invalid IP entries: ' + invalidIps.join(','));
    } else if (profile.ipPool.isNotEmpty) {
      mark('IP Pool', supported, 'Validated explicit IP pool');
    } else {
      mark('IP Pool', notApplied);
    }
    if (invalidDomains.isNotEmpty) {
      mark('Domain Forgery/Configuration', invalid,
          'Invalid domain entries: ' + invalidDomains.join(','));
    } else if (profile.domainPool.isNotEmpty) {
      mark('Domain Forgery/Configuration', supported,
          'Validated explicit domain pool');
    } else {
      mark('Domain Forgery/Configuration', notApplied);
    }
    if (profile.ipRanges.isNotEmpty) {
      if (!rangeInputsValid || !rangePagingValid) {
        mark('IP Range', invalid,
            'CIDR values, BigInt cursor, and page size must be valid; no partial range page was applied');
      } else {
      final bad = profile.ipRanges.where((value) => !_cidr(value)).toList();
      mark('IP Range', bad.isEmpty ? supported : invalid,
          bad.isEmpty
              ? 'Validated CIDR ranges; bounded page of ${rangePage.length} endpoint addresses materialized at offset ${profile.ipRangeOffset}'
              : 'Invalid ranges: ' + bad.join(','));
      }
    } else {
      mark('IP Range', notApplied);
    }

    final endpointSelectionRequested = address != null || hasEndpointPool;
    if (invalidEndpointIdentity) {
      mark('IP/Domain Configuration', invalid,
          'Invalid endpoint identity; source endpoints were preserved');
    } else if (endpointSelectionRequested && invalidPort) {
      mark('IP/Domain Configuration', notApplied,
          'Endpoint update rejected atomically because the requested port is invalid');
    } else if (endpointSelectionRequested) {
      if (endpoints.isEmpty || endpoints.first is! Map) {
        mark('IP/Domain Configuration', unsupported,
            'No compatible endpoint object exists');
        if (profile.ipPool.isNotEmpty) {
          mark('IP Pool', unsupported, 'No compatible endpoint object exists');
        }
        if (profile.domainPool.isNotEmpty) {
          mark('Domain Forgery/Configuration', unsupported,
              'No compatible endpoint object exists');
        }
      } else {
        final selectedAddresses = <String>[];
        final seenAddresses = <String>{};
        void addAddress(String value) {
          final normalized = value.trim();
          final key = normalized.toLowerCase();
          if (seenAddresses.add(key)) selectedAddresses.add(normalized);
        }
        for (final value in requestedAddresses) {
          addAddress(value);
        }
        for (final value in profile.ipPool) {
          addAddress(value);
        }
        for (final value in profile.domainPool) {
          addAddress(value);
        }
        for (final value in rangePage) {
          addAddress(value);
        }
        final primary = Map<String, dynamic>.from(endpoints.first as Map);
        settings[endpointKey] = <dynamic>[
          for (final endpointAddress in selectedAddresses)
            <String, dynamic>{
              ...primary,
              'address': endpointAddress,
              if (endpointPort != null) 'port': endpointPort,
            },
          ...endpoints.skip(1),
        ];
        outbound['settings'] = settings;
        outboundChanged = true;
        mark('IP/Domain Configuration', applied,
            'Explicit endpoint selection/pools serialized; secondary endpoints preserved');
        if (profile.ipPool.isNotEmpty) {
          mark('IP Pool', applied, 'Explicit IP alternatives serialized');
        }
        if (profile.domainPool.isNotEmpty) {
          mark('Domain Forgery/Configuration', applied,
              'Explicit domain alternatives serialized');
        }
        if (profile.ipRanges.isNotEmpty &&
            rangeInputsValid && rangePagingValid) {
          final nextOffset = rangeOffset! + BigInt.from(rangePage.length);
          mark('IP Range', applied,
              'Serialized ${rangePage.length} addresses; cursor $nextOffset/$rangeTotal');
        }
      }
    } else if (profile.ipRanges.isNotEmpty) {
      final rangeInvalid = !rangeInputsValid || !rangePagingValid;
      final rangeState = rangeInvalid
          ? invalid : rangePage.isEmpty ? supported : unsupported;
      final rangeDetail = rangeInvalid
          ? 'Invalid CIDR collection or paging controls; no range endpoint was applied'
          : rangePage.isEmpty
              ? 'No addresses remain at the requested range cursor'
              : 'No compatible endpoint object exists for the requested range page';
      mark('IP Range', rangeState, rangeDetail);
      mark('IP/Domain Configuration', rangeState, rangeDetail);
    } else {
      mark('IP/Domain Configuration', notApplied);
    }

    if (endpointPortRequested) {
      if (invalidPort) {
        mark('Port Configuration', invalid, 'Port must be 1..65535');
      } else if (!endpointSelectionRequested) {
        if (endpoints.isNotEmpty && endpoints.first is Map) {
          final primary = Map<String, dynamic>.from(endpoints.first as Map);
          primary['port'] = endpointPort;
          endpoints[0] = primary;
          settings[endpointKey] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('Port Configuration', applied);
        } else {
          mark('Port Configuration', unsupported,
              'No compatible endpoint object exists');
        }
      } else if (report['IP/Domain Configuration']?['status'] == applied) {
        mark('Port Configuration', applied,
            'Port applied to each generated endpoint alternative');
      } else {
        mark('Port Configuration', unsupported,
            'Endpoint update could not be applied to this outbound');
      }
    } else {
      mark('Port Configuration', notApplied);
    }
    if (profile.cdnEndpointAddress != null ||
        profile.cdnEndpointPort != null ||
        profile.cdnEndpointPortRaw != null) {
      final cdnApplied =
          report['IP/Domain Configuration']?['status'] == applied ||
          (profile.cdnEndpointAddress == null &&
              profile.cdnEndpointPort != null &&
              report['Port Configuration']?['status'] == applied);
      mark('CDN/Endpoint Configuration',
          invalidEndpointIdentity || invalidPort ? invalid :
          cdnApplied ? applied : unsupported,
          'Explicit CDN endpoint values only; no endpoint is inferred');
    } else {
      mark('CDN/Endpoint Configuration', notApplied);
    }

    if (profile.host != null) {
      final host = profile.host!.trim();
      if (!_host(host)) {
        mark('Host Forgery/Configuration', invalid);
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        tr['headers'] = _mergeHeaders(
          tr['headers'],
          <String, String>{'Host': host},
        );
        tr['host'] = host;
        stream[key] = tr;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'http') {
        final http = _m(stream['httpSettings']);
        final rawHosts = http['host'];
        final hosts = rawHosts is List
            ? rawHosts.map((value) => value.toString()).toList()
            : rawHosts is String && rawHosts.isNotEmpty
                ? <String>[rawHosts]
                : <String>[];
        if (!hosts.contains(host)) hosts.add(host);
        http['host'] = hosts;
        stream['httpSettings'] = http;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'tcp' &&
          _m(stream['tcpSettings'])['header'] is Map &&
          _m(_m(stream['tcpSettings'])['header'])['type'] == 'http') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final request = _m(header['request']);
        request['headers'] = _mergeHeaders(
          request['headers'],
          <String, String>{'Host': host},
        );
        header['request'] = request;
        tcp['header'] = header;
        stream['tcpSettings'] = tcp;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else {
        mark('Host Forgery/Configuration', unsupported);
      }
    } else { mark('Host Forgery/Configuration', notApplied); }

    if (profile.sni != null) {
      final sni = profile.sni!.trim();
      if (!_host(sni) || InternetAddress.tryParse(sni) != null) {
        mark('SNI Configuration', invalid, 'SNI must be a DNS hostname');
      } else if (tlsMode && (tls['echConfigList'] == null ||
          tls['echConfigList'].toString().isEmpty ||
          tls['serverName']?.toString().trim() == sni ||
          (profile.echConfigList != null &&
              profile.echConfigList!.contains('://') &&
              _validEchConfigList(
                profile.echConfigList!,
                <String, dynamic>{...tls, 'serverName': sni},
              )))) {
        tls['serverName'] = sni;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('SNI Configuration', applied);
      } else if (tlsMode) {
        mark('SNI Configuration', unsupported,
            'ECH is present; changing SNI requires a matching refreshed ECHConfigList');
      } else if (realityMode) {
        reality['serverName'] = sni;
        stream['realitySettings'] = reality;
        streamChanged = true;
        mark('SNI Configuration', applied);
      } else {
        mark('SNI Configuration', unsupported);
      }
    } else { mark('SNI Configuration', notApplied); }

    if (profile.fingerprint != null) {
      final fp = profile.fingerprint!.trim().toLowerCase();
      if (!fingerprints.contains(fp)) {
        mark('TLS Fingerprint', invalid, 'Unknown fingerprint profile');
      } else if (tlsMode) {
        tls['fingerprint'] = fp;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('TLS Fingerprint', applied);
      } else if (realityMode) {
        reality['fingerprint'] = fp;
        stream['realitySettings'] = reality;
        streamChanged = true;
        mark('TLS Fingerprint', applied);
      } else { mark('TLS Fingerprint', unsupported); }
    } else { mark('TLS Fingerprint', notApplied); }

    if (profile.alpn.isNotEmpty) {
      final normalizedAlpn = profile.alpn.map((e) => e.trim()).toList();
      if (normalizedAlpn.any((e) => !_validAlpnToken(e)) ||
          normalizedAlpn.toSet().length != normalizedAlpn.length) {
        mark('ALPN Serialization', invalid, 'Unsupported ALPN token');
      } else if (tlsMode &&
          !(const {'ws', 'httpupgrade'}.contains(network) &&
            profile.alpn.map((e) => e.trim()).toList().length == 1 &&
            profile.alpn.single.trim() == 'h2')) {
        tls['alpn'] = profile.alpn.map((e) => e.trim()).toList();
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ALPN Serialization', applied);
      } else { mark('ALPN Serialization', unsupported); }
    } else { mark('ALPN Serialization', notApplied); }

    if (profile.echConfigList != null) {
      if (profile.echConfigList!.trim().isEmpty) {
        mark('ECH Preservation', invalid);
      } else if (tlsMode &&
          (tls['minVersion'] == null || tls['minVersion'].toString() == '1.3') &&
          (tls['maxVersion'] == null || tls['maxVersion'].toString() == '1.3') &&
          _validEchConfigList(profile.echConfigList!, tls)) {
        tls['minVersion'] = '1.3';
        tls['echConfigList'] = profile.echConfigList!.trim();
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ECH Preservation', applied, 'Validated ECH payload preserved; TLS 1.3 enforced');
      } else if (tlsMode) {
        mark('ECH Preservation', invalid, 'ECH requires a valid base64/HTTPS ECHConfigList and TLS 1.3');
      } else { mark('ECH Preservation', unsupported, 'ECH requires TLS'); }
    } else {
      mark(
        'ECH Preservation',
        tlsMode && tls.containsKey('echConfigList') ? supported : notApplied,
        tlsMode && tls.containsKey('echConfigList')
            ? 'Existing ECHConfigList is preserved unchanged'
            : 'No ECH setting was requested or present',
      );
    }

    if (profile.tlsParameters.isNotEmpty) {
      if (!tlsMode) {
        mark('TLS/Certificate Security Parameters', unsupported);
      } else {
        const keys = {'minVersion', 'maxVersion', 'cipherSuites',
          'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'pinnedPeerCertSha256',
          'verifyPeerCertByName'};
        final supplied = Map<String, dynamic>.from(profile.tlsParameters);
        final recognized = Map<String, dynamic>.fromEntries(
            supplied.entries.where((entry) => keys.contains(entry.key)));
        for (final key in const {
          'minVersion', 'maxVersion', 'cipherSuites',
          'pinnedPeerCertSha256', 'verifyPeerCertByName',
        }) {
          final value = recognized[key];
          if (value is String) {
            recognized[key] = (key == 'pinnedPeerCertSha256' ||
                    key == 'verifyPeerCertByName')
                ? value.split(',').map((part) => part.trim()).join(',')
                : value.trim();
          }
        }
        if (recognized.isEmpty || recognized.length != supplied.length ||
            !_validTlsOverrides(recognized, tls)) {
          mark('TLS/Certificate Security Parameters', invalid,
              'TLS versions, certificate pins, names, and typed options must match the pinned Xray schema');
        } else {
          if (tls['echConfigList'] != null && tls['minVersion'] == null) {
            tls['minVersion'] = '1.3';
          }
          tls.addAll(recognized);
          stream['tlsSettings'] = tls;
          streamChanged = true;
          mark('TLS/Certificate Security Parameters', applied);
        }
      }
    } else { mark('TLS/Certificate Security Parameters', notApplied); }

    if (profile.realityParameters.isNotEmpty) {
      if (!realityMode) {
        mark('REALITY Parameters', unsupported);
      } else {
        const keys = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
        final supplied = Map<String, dynamic>.from(profile.realityParameters);
        final recognized = Map<String, dynamic>.fromEntries(
            supplied.entries.where((entry) => keys.contains(entry.key)));
        for (final key in const {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX'}) {
          final value = recognized[key];
          if (value is String) {
            recognized[key] = key == 'fingerprint'
                ? value.trim().toLowerCase() : value.trim();
          }
        }
        if (recognized.isEmpty || recognized.length != supplied.length ||
            !_validRealityOverrides(recognized, reality)) {
          mark('REALITY Parameters', invalid,
              'REALITY identity, public key, shortId, fingerprint, and typed fields are invalid');
        } else {
          reality.addAll(recognized);
          stream['realitySettings'] = reality;
          streamChanged = true;
          mark('REALITY Parameters', applied);
        }
      }
    } else { mark('REALITY Parameters', notApplied); }

    if (profile.wsPath != null || profile.headers.isNotEmpty) {
      final invalidHeader = profile.headers.entries.any((e) =>
          !_validHeaderName(e.key) || !_validHeaderValue(e.value) ||
          (e.key.toLowerCase() == 'host' && !_host(e.value)));
      final invalidPath = profile.wsPath != null &&
          (!profile.wsPath!.startsWith('/') ||
              !_validHeaderValue(profile.wsPath!));
      // Host is represented in both the transport host field and HTTP headers.
      // Reject contradictory owner input instead of silently letting the later
      // header merge override the separately reported Host transformation.
      final conflictingHost = profile.host != null &&
          profile.headers.entries.any((entry) =>
              entry.key.toLowerCase() == 'host' &&
              entry.value.trim().toLowerCase() != profile.host!.trim().toLowerCase());
      if (invalidHeader || invalidPath || conflictingHost) {
        mark('WebSocket Host/Path and HTTP Headers', invalid,
            conflictingHost
                ? 'Conflicting Host values: use the same value for host and headers.Host'
                : 'Invalid header name/value or WebSocket path');
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        if (profile.wsPath != null) tr['path'] = profile.wsPath;
        tr['headers'] = _mergeHeaders(tr['headers'], profile.headers);
        stream[key] = tr;
        streamChanged = true;
        mark('WebSocket Host/Path and HTTP Headers', applied);
      } else if (network == 'http') {
        final http = _m(stream['httpSettings']);
        if (profile.wsPath != null) http['path'] = profile.wsPath;
        final hostHeader = profile.headers.entries.where(
            (entry) => entry.key.toLowerCase() == 'host').toList();
        if (hostHeader.isNotEmpty) {
          final rawHosts = http['host'];
          final hosts = rawHosts is List
              ? rawHosts.map((value) => value.toString()).toList()
              : rawHosts is String && rawHosts.isNotEmpty
                  ? <String>[rawHosts]
                  : <String>[];
          if (!hosts.contains(hostHeader.last.value)) hosts.add(hostHeader.last.value);
          http['host'] = hosts;
        }
        stream['httpSettings'] = http;
        streamChanged = profile.wsPath != null || hostHeader.isNotEmpty;
        final unsupportedHeaders = profile.headers.keys.any(
            (key) => key.toLowerCase() != 'host');
        mark(
          'WebSocket Host/Path and HTTP Headers',
          unsupportedHeaders ? unsupported : applied,
          unsupportedHeaders
              ? 'HTTP host/path applied; arbitrary headers are not supported by this transport'
              : 'HTTP host/path applied',
        );
      } else if (network == 'tcp' && profile.headers.isNotEmpty &&
          _m(stream['tcpSettings'])['header'] is Map &&
          _m(_m(stream['tcpSettings'])['header'])['type'] == 'http') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final req = _m(header['request']);
        req['headers'] = _mergeHeaders(req['headers'], profile.headers);
        header['request'] = req;
        tcp['header'] = header;
        stream['tcpSettings'] = tcp;
        streamChanged = true;
        mark('WebSocket Host/Path and HTTP Headers', applied);
      } else { mark('WebSocket Host/Path and HTTP Headers', unsupported); }
    } else { mark('WebSocket Host/Path and HTTP Headers', notApplied); }

    if (profile.dnsServers.isNotEmpty) {
      final invalidDns = profile.dnsServers.where((e) => !_validDnsServer(e)).toList();
      if (invalidDns.isNotEmpty) {
        mark('DNS Configuration/Substitution', invalid,
            'Invalid DNS server entries: ' + invalidDns.join(','));
      } else {
        final dns = _m(root['dns']);
        final existing = _l(dns['servers']);
        final knownStrings = profile.replaceDnsServers
            ? <String>{}
            : existing.whereType<String>()
                .map((value) => value.trim().toLowerCase()).toSet();
        final merged = profile.replaceDnsServers
            ? <dynamic>[]
            : List<dynamic>.from(existing);
        for (final server in profile.dnsServers) {
          final normalized = server.trim();
          if (knownStrings.add(normalized.toLowerCase())) {
            merged.add(normalized);
          }
        }
        dns['servers'] = merged;
        root['dns'] = dns;
        mark(
          'DNS Configuration/Substitution',
          applied,
          profile.replaceDnsServers
              ? 'Explicit replacement applied; non-DNS root settings preserved'
              : 'Merged without deleting existing string or object-form DNS servers',
        );
      }
    } else { mark('DNS Configuration/Substitution', notApplied); }

    if (profile.fragmentLength != null || profile.fragmentInterval != null ||
        profile.fragmentPackets != null) {
      if (!tlsMode && !realityMode) {
        mark('Fragmentation Configuration', unsupported, 'TLS/REALITY required');
      } else {
        bool validRange(String value, {int minimum = 1}) {
          final parts = value.split('-');
          if (parts.length > 2) return false;
          final low = int.tryParse(parts.first);
          final high = int.tryParse(parts.length == 1 ? parts.first : parts.last);
          return low != null && high != null && low >= minimum &&
              high >= low && high <= 2147483647;
        }
        final length = profile.fragmentLength ?? '100-200';
        final interval = profile.fragmentInterval ?? '10-20';
        if (!validRange(length) || !validRange(interval, minimum: 0) ||
            !_validFragmentPackets(profile.fragmentPackets ?? 'tlshello')) {
          mark('Fragmentation Configuration', invalid,
              'Length, interval, and packet selector must match Xray Fragment syntax');
        } else {
        final fragment = {'packets': profile.fragmentPackets ?? 'tlshello',
          'length': length,
          'interval': interval};
        final sockopt = _m(stream['sockopt']);
        final existingDialer = sockopt['dialerProxy']?.toString() ?? '';
        final existingHelper = outs.whereType<Map>().where(
            (e) => e['tag']?.toString() == existingDialer).toList();
        if (existingDialer.isNotEmpty) {
          final alreadyApplied = existingDialer.startsWith('king-fragment-out') &&
              existingHelper.isNotEmpty &&
              existingHelper.first['protocol'] == 'freedom' &&
              _m(existingHelper.first['settings'])['fragment'].toString() ==
                  fragment.toString();
          // 'Existing dialerProxy is preserved' remains a hard invariant.
          mark('Fragmentation Configuration',
              alreadyApplied ? applied : unsupported,
              alreadyApplied
                  ? 'Matching KING fragment helper already exists; left unchanged'
                  : 'Existing dialerProxy and its outbound are preserved');
        } else {
          var helperTag = 'king-fragment-out';
          var suffix = 1;
          while (outs.whereType<Map>().any(
              (e) => e['tag']?.toString() == helperTag)) {
            helperTag = 'king-fragment-out-' + suffix.toString();
            suffix++;
          }
          final fragOutbound = <String, dynamic>{
            'tag': helperTag,
            'protocol': 'freedom',
            'settings': <String, dynamic>{'fragment': fragment},
          };
          outs.add(fragOutbound);
          sockopt['dialerProxy'] = helperTag;
          stream['sockopt'] = sockopt;
          streamChanged = true;
          mark('Fragmentation Configuration', applied,
              'Created a collision-free helper outbound without replacing existing tags');
        }
        }
      }
    } else { mark('Fragmentation Configuration', notApplied); }

    if (profile.packetSegmentation == true) {
      mark('Packet Segmentation', unsupported,
          'tcpMaxSeg is not equivalent to packet segmentation; no portable Xray JSON control');
    } else { mark('Packet Segmentation', notApplied); }

    if (profile.transportProfile != null) {
      mark('Transport Compatibility',
          profile.transportProfile!.trim().toLowerCase() == network
              ? supported : unsupported);
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      mark('Protocol Compatibility',
          profile.protocolProfile!.trim().toLowerCase() ==
                  outbound['protocol']?.toString().trim().toLowerCase()
              ? supported : unsupported);
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', notApplied,
          'Profile label is preserved as metadata only; no named runtime preset is bound to the active Xray variant');
    } else { mark('Traffic Transformation Profile', notApplied); }

    mark('Config Round-trip', supported,
        'Unknown JSON fields are deep-copied and retained');
    mark('SNI/Host Preservation', supported,
        'Source values are retained unless a validated override is requested');
    mark('Fragment Preservation', supported,
        'Existing fragment and transport fields are not removed');
    mark('Header Preservation', supported,
        'Existing header maps are copied before any explicit merge');
    final realityParameterStatus =
        report['REALITY Parameters']?['status'];
    final realityStructurallyValid =
        realityMode && _validRealityOverrides(<String, dynamic>{}, reality);
    mark('REALITY Compatibility',
        !realityMode
            ? (profile.realityParameters.isEmpty ? notApplied : unsupported)
            : (!realityStructurallyValid || realityParameterStatus == invalid)
                ? invalid
                : supported);
    final dpiStates = [
      report['Fragmentation Configuration']?['status'],
      report['TLS/Certificate Security Parameters']?['status'],
      report['REALITY Parameters']?['status'],
      report['TLS Fingerprint']?['status'],
      report['ALPN Serialization']?['status'],
      report['ECH Preservation']?['status'],
      report['SNI Configuration']?['status'],
      report['Host Forgery/Configuration']?['status'],
      report['WebSocket Host/Path and HTTP Headers']?['status'],
      report['Packet Segmentation']?['status'],
      report['Transport Compatibility']?['status'],
      report['Protocol Compatibility']?['status'],
    ];
    final dpiTransformApplied = dpiStates.contains(applied);
    final dpiTransformSupported = dpiStates.contains(supported);
    final dpiTransformInvalid = dpiStates.contains(invalid);
    final dpiTransformUnsupported = dpiStates.contains(unsupported);
    mark('DPI Compatibility',
        !dpiRelevantRequested ? notApplied :
        dpiTransformInvalid ? invalid :
        dpiTransformUnsupported ? unsupported :
        (dpiTransformApplied || dpiTransformSupported) ? supported : unsupported,
        'Structural transforms are supported where reported; live handshake, tunneled traffic, and network-path evidence are still required for verification');

    // Publish the same family-level status contract on successful paths.
    markAggregateFamilyStatuses();

    if (streamChanged) outbound['streamSettings'] = stream;
    if (outboundChanged || streamChanged) {
      final selectedTag = outbound['tag']?.toString();
      if (outboundIndex >= 0 &&
          (selectedTag == null ||
              (outs[outboundIndex] is Map &&
                  (outs[outboundIndex] as Map)['tag']?.toString() == selectedTag))) {
        outs[outboundIndex] = outbound;
      }
    }
    root['outbounds'] = outs;
    root['kingConfigTransformationReport'] = report;
    return root;
  }

  /// Upgrades only explicitly named, already serialized capabilities after
  /// caller-supplied runtime evidence proves bidirectional tunneled traffic.
  /// This method never performs a network test and never manufactures evidence.
  static Map<String, dynamic> withRuntimeVerificationEvidence(
    Map config,
    Map<String, dynamic> evidence,
  ) {
    final result = clone(config);
    final report = _m(result['kingConfigTransformationReport']);
    final sent = evidence['tunnelBytesSent'];
    final received = evidence['tunnelBytesReceived'];
    final latency = evidence['latencyMs'];
    final capabilities = evidence['verifiedCapabilities'];
    final baseEvidenceValid =
        evidence['connectionEstablished'] == true &&
        sent is num && sent.isFinite && sent > 0 &&
        received is num && received.isFinite && received > 0 &&
        evidence['responseReceived'] == true &&
        latency is num && latency.isFinite && latency >= 0 &&
        evidence['leakCheckPassed'] == true &&
        capabilities is List && capabilities.isNotEmpty &&
        capabilities.every((value) => value is String);
    if (!baseEvidenceValid) {
      report['Runtime Verification'] = <String, String>{
        'status': invalid,
        'detail': 'Bidirectional tunnel traffic, response, latency, leak-check, and explicit capability evidence are required',
      };
      result['kingConfigTransformationReport'] = report;
      return result;
    }

    final accepted = <String>[];
    final rejected = <String>[];
    for (final capability in (capabilities as List).cast<String>().toSet()) {
      final current = _m(report[capability]);
      final currentStatus = current['status'];
      const aggregateOnly = {
        'Config Forgery Engine', 'IP Forgery / IP Configuration',
        'TLS Fingerprint Validation', 'ALPN Configuration', 'ECH Configuration',
        'TLS Configuration', 'TLS Handshake Configuration',
        'Certificate/Security Parameters', 'Header Configuration',
        'WebSocket Host/Path', 'HTTP Host/Header Parameters',
        'Fragment Configuration', 'SNI/Host Transformation',
        'TLS Fingerprint Profiles', 'ALPN Selection', 'Header Transformation',
        'Traffic Transformation Profiles', 'Config Round-trip',
        'SNI/Host Preservation', 'Fragment Preservation', 'Header Preservation',
      };
      final eligible = (currentStatus == applied || currentStatus == supported) &&
          !aggregateOnly.contains(capability);
      const tlsRequired = {
        'TLS Fingerprint', 'TLS/Certificate Security Parameters',
        'ECH Preservation', 'ALPN Serialization', 'SNI Configuration',
      };
      const realityRequired = {'REALITY Parameters', 'REALITY Compatibility'};
      const fingerprintRequired = {'TLS Fingerprint'};
      const alpnRequired = {'ALPN Serialization'};
      const echRequired = {'ECH Preservation'};
      const sniRequired = {'SNI Configuration'};
      const certificateRequired = {
        'TLS/Certificate Security Parameters',
      };
      const dnsRequired = {'DNS Configuration/Substitution'};
      const fragmentationRequired = {'Fragmentation Configuration'};
      const headerRequired = {
        'WebSocket Host/Path and HTTP Headers', 'Host Forgery/Configuration',
      };
      const endpointRequired = {
        'IP/Domain Configuration', 'IP Pool', 'IP Range',
        'Domain Forgery/Configuration', 'Port Configuration',
        'CDN/Endpoint Configuration',
      };
      const transportRequired = {
        'Transport Compatibility', 'Protocol Compatibility',
      };
      const profileRequired = {'Traffic Transformation Profile'};
      final extraEvidenceValid =
          (!tlsRequired.contains(capability) ||
              evidence['tlsHandshakeSucceeded'] == true) &&
          (!fingerprintRequired.contains(capability) ||
              (evidence['fingerprintMatched'] == true &&
               evidence['observedTlsFingerprint'] is String &&
               evidence['expectedTlsFingerprint'] is String &&
               (evidence['observedTlsFingerprint'] as String).toLowerCase() ==
                   (evidence['expectedTlsFingerprint'] as String).toLowerCase())) &&
          (!alpnRequired.contains(capability) ||
              (evidence['alpnNegotiated'] == true &&
               evidence['observedAlpn'] is String &&
               (evidence['observedAlpn'] as String).isNotEmpty)) &&
          (!echRequired.contains(capability) ||
              evidence['echNegotiated'] == true) &&
          (!sniRequired.contains(capability) ||
              evidence['sniMatched'] == true) &&
          (!certificateRequired.contains(capability) ||
              evidence['certificateValidationPassed'] == true) &&
          (!realityRequired.contains(capability) ||
              evidence['realityHandshakeSucceeded'] == true) &&
          (!dnsRequired.contains(capability) ||
              evidence['dnsProbePassed'] == true) &&
          (!fragmentationRequired.contains(capability) ||
              evidence['fragmentationProbePassed'] == true) &&
          (!headerRequired.contains(capability) ||
              evidence['headerProbePassed'] == true) &&
          (!endpointRequired.contains(capability) ||
              evidence['endpointProbePassed'] == true) &&
          (!transportRequired.contains(capability) ||
              evidence['transportProbePassed'] == true) &&
          (!profileRequired.contains(capability) ||
              evidence['profileProbePassed'] == true) &&
          (capability != 'DPI Compatibility' ||
              evidence['dpiProbePassed'] == true);
      if (!eligible || !extraEvidenceValid) {
        rejected.add(capability);
        continue;
      }
      current['status'] = verified;
      current['detail'] = [
        if (current['detail'] != null) current['detail'].toString(),
        'Verified using bidirectional tunneled traffic: ' +
            sent.toString() + 'B sent/' + received.toString() +
            'B received, response, ' + latency.toString() +
            'ms latency, and leak check',
      ].where((value) => value.isNotEmpty).join('; ');
      report[capability] = current;
      accepted.add(capability);
    }
    report['Runtime Verification'] = <String, String>{
      'status': accepted.isNotEmpty ? verified : unsupported,
      if (accepted.isNotEmpty) 'verifiedCapabilities': accepted.join(','),
      if (rejected.isNotEmpty) 'rejectedCapabilities': rejected.join(','),
      'detail': 'Evidence is caller-supplied runtime telemetry; this method does not execute network probes',
    };
    void refreshAggregate(String key, List<String> members) {
      report[key] = <String, String>{
        'status': _aggregateStatuses(members
            .map((member) => _m(report[member])['status'])
            .whereType<String>()),
      };
    }
    refreshAggregate('IP Forgery / IP Configuration', [
      'IP/Domain Configuration', 'IP Pool', 'IP Range',
    ]);
    refreshAggregate('TLS Fingerprint Validation', ['TLS Fingerprint']);
    refreshAggregate('REALITY Compatibility', ['REALITY Parameters']);
    refreshAggregate('ALPN Configuration', ['ALPN Serialization']);
    refreshAggregate('ECH Configuration', ['ECH Preservation']);
    refreshAggregate('TLS Configuration', [
      'TLS/Certificate Security Parameters', 'TLS Fingerprint',
      'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
    ]);
    refreshAggregate('TLS Handshake Configuration', [
      'TLS/Certificate Security Parameters', 'TLS Fingerprint',
      'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
    ]);
    refreshAggregate('Certificate/Security Parameters',
        ['TLS/Certificate Security Parameters']);
    refreshAggregate('Header Configuration',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('WebSocket Host/Path',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('HTTP Host/Header Parameters',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('Fragment Configuration',
        ['Fragmentation Configuration']);
    refreshAggregate('SNI/Host Transformation', [
      'Host Forgery/Configuration', 'SNI Configuration',
    ]);
    refreshAggregate('TLS Fingerprint Profiles', ['TLS Fingerprint']);
    refreshAggregate('ALPN Selection', ['ALPN Serialization']);
    refreshAggregate('Header Transformation',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('Traffic Transformation Profiles',
        ['Traffic Transformation Profile']);
    final requested = result['kingConfigRequestedCapabilities'];
    if (requested is List) {
      report['Config Forgery Engine'] = <String, String>{
        'status': _aggregateStatuses(
          requested.whereType<String>().map((key) => _m(report[key])['status'])
              .whereType<String>(),
          ignoreNotApplied: false,
        ),
      };
    }
    result['kingConfigTransformationReport'] = report;
    result['kingConfigRuntimeVerification'] = <String, dynamic>{
      'evidenceVersion': 1,
      'tunnelBytesSent': sent,
      'tunnelBytesReceived': received,
      'responseReceived': true,
      'latencyMs': latency,
      'leakCheckPassed': true,
      'verifiedCapabilities': accepted,
    };
    return result;
  }

  static Map<String, dynamic> reportFrom(Map config) =>
      _m(config['kingConfigTransformationReport']);
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    final rawHeaders = _object(value['headers']);
    final rawOffset = value['ipRangeOffset']?.toString();
    final parsedOffset = int.tryParse(rawOffset ?? '');
    final rawLimit = value['ipRangeLimit']?.toString();
    final parsedLimit = int.tryParse(rawLimit ?? '');
    final rawEndpointPort = value['endpointPort']?.toString();
    final rawCdnEndpointPort = value['cdnEndpointPort']?.toString();
    final parsedEndpointPort = int.tryParse(rawEndpointPort ?? '');
    final parsedCdnEndpointPort = int.tryParse(rawCdnEndpointPort ?? '');
    final headers = _safeHeaders(rawHeaders.map((key, item) =>
        MapEntry(key, item.toString())));
    return KingConfigTransformationProfile(
      endpointAddress: value['endpointAddress']?.toString(),
      endpointPort: parsedEndpointPort,
      endpointPortRaw: rawEndpointPort != null && parsedEndpointPort == null
          ? rawEndpointPort : null,
      selectedIp: value['selectedIp']?.toString(),
      ipPool: _strings(value['ipPool']),
      ipRanges: _strings(value['ipRanges']),
      ipRangeOffset: parsedOffset ?? 0,
      ipRangeLimit: parsedLimit ?? (rawLimit == null ? 256 : -1),
      ipRangeCursor: (value['ipRangeCursor']?.toString().isNotEmpty ?? false)
          ? value['ipRangeCursor'].toString()
          : (rawOffset != null && parsedOffset == null ? rawOffset : ''),
      domainPool: _strings(value['domainPool']),
      host: value['host']?.toString(),
      sni: value['sni']?.toString(),
      fingerprint: value['fingerprint']?.toString(),
      alpn: _strings(value['alpn']),
      echConfigList: value['echConfigList']?.toString(),
      tlsParameters: _safeTlsParameters(_object(value['tlsParameters'])),
      realityParameters: _safeRealityParameters(_object(value['realityParameters'])) ,
      headers: headers,
      wsPath: value['wsPath']?.toString(),
      dnsServers: _strings(value['dnsServers']),
      replaceDnsServers: value['replaceDnsServers'] == true,
      cdnEndpointAddress: value['cdnEndpointAddress']?.toString(),
      cdnEndpointPort: parsedCdnEndpointPort,
      cdnEndpointPortRaw: rawCdnEndpointPort != null &&
              parsedCdnEndpointPort == null
          ? rawCdnEndpointPort : null,
      fragmentLength: value['fragmentLength']?.toString(),
      fragmentInterval: value['fragmentInterval']?.toString(),
      fragmentPackets: value['fragmentPackets']?.toString(),
      packetSegmentation: value['packetSegmentation'] is bool
          ? value['packetSegmentation'] as bool : null,
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
    );
  }

  static const _forbiddenSecretKeys = <String>{
    'privateKey', 'private_key', 'key', 'password', 'secret',
  };

  static Map<String, dynamic> _safeTlsParameters(Map<String, dynamic> source) {
    const allowed = {'minVersion', 'maxVersion', 'cipherSuites',
      'disableSystemRoot', 'enableSessionResumption', 'preferServerCipherSuites',
      'pinnedPeerCertSha256', 'verifyPeerCertByName'};
    return Map<String, dynamic>.fromEntries(source.entries.where(
        (e) => allowed.contains(e.key) && !_forbiddenSecretKeys.contains(e.key)));
  }

  static Map<String, dynamic> _safeRealityParameters(Map<String, dynamic> source) {
    const allowed = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
    return Map<String, dynamic>.fromEntries(source.entries.where(
        (e) => allowed.contains(e.key) && !_forbiddenSecretKeys.contains(e.key)));
  }

  static Map<String, String> _safeHeaders(Map<String, String> source) {
    const sensitive = {'authorization', 'proxy-authorization', 'cookie',
      'set-cookie', 'x-api-key', 'x-auth-token'};
    return Map<String, String>.fromEntries(source.entries.where(
        (e) => !sensitive.contains(e.key.toLowerCase())));
  }

  Map<String, dynamic> toJson() => {
    'endpointAddress': endpointAddress,
    'endpointPort': endpointPortRaw ?? endpointPort,
    'selectedIp': selectedIp,
    'ipPool': ipPool,
    'ipRanges': ipRanges,
    'ipRangeOffset': ipRangeOffset,
    'ipRangeLimit': ipRangeLimit,
    'ipRangeCursor': ipRangeCursor,
    'domainPool': domainPool,
    'host': host,
    'sni': sni,
    'fingerprint': fingerprint,
    'alpn': alpn,
    'echConfigList': echConfigList,
    'tlsParameters': _safeTlsParameters(tlsParameters),
    'realityParameters': _safeRealityParameters(realityParameters),
    'headers': _safeHeaders(headers),
    'wsPath': wsPath,
    'dnsServers': dnsServers,
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  List<String> get requestedKeys => [
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null) 'SNI Configuration',
    if (fingerprint != null) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
  ];
}
).hasMatch(value.trim())) return true;
            case 'spiderX':
              if (value is! String || value.length > 2048 || !value.startsWith('/') ||
                  value.contains(RegExp(r'[\r\n\x00]'))) return true;
            case 'show':
              if (value is! bool) return true;
          }
        }
        return false;
      case 'WebSocket Host/Path and HTTP Headers':
        return profile.headers.entries.any((entry) =>
                !_validHeaderName(entry.key) || !_validHeaderValue(entry.value) ||
                (entry.key.toLowerCase() == 'host' && !_host(entry.value))) ||
            (profile.wsPath != null &&
                (!profile.wsPath!.startsWith('/') || !_validHeaderValue(profile.wsPath!))) ||
            (profile.host != null && profile.headers.entries.any((entry) =>
                entry.key.toLowerCase() == 'host' &&
                entry.value.trim().toLowerCase() != profile.host!.trim().toLowerCase()));
      case 'DNS Configuration/Substitution':
        return profile.dnsServers.any((value) => !_validDnsServer(value));
      case 'Fragmentation Configuration':
        return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
            (profile.fragmentInterval != null &&
                !validRange(profile.fragmentInterval!, minimum: 0)) ||
            (profile.fragmentPackets != null &&
                !_validFragmentPackets(profile.fragmentPackets!));
      default:
        return false;
    }
  }
  static bool _eligibleProxy(Object? item) {
    const protocols = {'vmess', 'vless', 'trojan', 'shadowsocks', 'socks'};
    return item is Map &&
        protocols.contains((item['protocol']?.toString() ?? '').toLowerCase());
  }

  /// Resolve the exact outbound slot before cloning it. Matching only by
  /// protocol later is unsafe when a config contains multiple VLESS/VMess
  /// outbounds (for example a sidecar before the primary proxy).
  // Compatibility lookup retained for callers/tests that need the selected
  // outbound value; mutation itself always uses the exact index below.
  static Map<String, dynamic>? _proxy(List<dynamic> list, String? tag) {
    bool eligible(Object? item) => _eligibleProxy(item);
    if (tag != null) {
      for (final item in list) {
        if (eligible(item) && item['tag']?.toString() == tag) {
          return Map<String, dynamic>.from(item as Map);
        }
      }
      return null;
    }
    for (final preferred in const ['proxy', 'proxy-out', 'main-proxy']) {
      for (final item in list) {
        if (eligible(item) && item['tag']?.toString() == preferred) {
          return Map<String, dynamic>.from(item as Map);
        }
      }
    }
    for (final item in list) {
      if (eligible(item)) return Map<String, dynamic>.from(item as Map);
    }
    return null;
  }

  static int _proxyIndex(List<dynamic> list, String? tag) {
    if (tag != null) {
      return list.indexWhere((item) =>
          _eligibleProxy(item) && item['tag']?.toString() == tag);
    }
    for (final preferred in const ['proxy', 'proxy-out', 'main-proxy']) {
      final index = list.indexWhere((item) =>
          _eligibleProxy(item) && item['tag']?.toString() == preferred);
      if (index >= 0) return index;
    }
    return list.indexWhere(_eligibleProxy);
  }

  static Map<String, dynamic> _mergeHeaders(
    Object? source,
    Map<String, String> overrides,
  ) {
    final result = _m(source);
    for (final entry in overrides.entries) {
      final key = entry.key.toLowerCase();
      result.removeWhere((existing, _) => existing.toLowerCase() == key);
      result[entry.key] = entry.value;
    }
    return result;
  }

  static KingConfigTransformationProfile? _namedTrafficPreset(
    String name,
  ) {
    switch (name.trim().toLowerCase()) {
      case 'chrome':
      case 'tls-chrome':
        return const KingConfigTransformationProfile(fingerprint: 'chrome');
      case 'firefox':
      case 'tls-firefox':
        return const KingConfigTransformationProfile(fingerprint: 'firefox');
      case 'safari':
      case 'tls-safari':
        return const KingConfigTransformationProfile(fingerprint: 'safari');
      case 'edge':
      case 'tls-edge':
        return const KingConfigTransformationProfile(fingerprint: 'edge');
      case 'android':
      case 'tls-android':
        return const KingConfigTransformationProfile(fingerprint: 'android');
      case 'ios':
      case 'tls-ios':
        return const KingConfigTransformationProfile(fingerprint: 'ios');
      case 'randomized':
      case 'tls-randomized':
        return const KingConfigTransformationProfile(
          fingerprint: 'randomized',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'random':
      case 'fp-random':
        return const KingConfigTransformationProfile(fingerprint: 'random');
      case 'qq':
      case 'fp-qq':
        return const KingConfigTransformationProfile(fingerprint: 'qq');
      case '360':
      case 'fp-360':
        return const KingConfigTransformationProfile(fingerprint: '360');
      case 'alpn-h2':
        return const KingConfigTransformationProfile(alpn: ['h2']);
      case 'alpn-http11':
      case 'alpn-http/1.1':
        return const KingConfigTransformationProfile(alpn: ['http/1.1']);
      case 'alpn-modern':
        return const KingConfigTransformationProfile(alpn: ['h2', 'http/1.1']);
      case 'fragment-small':
        return const KingConfigTransformationProfile(
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-medium':
        return const KingConfigTransformationProfile(
          fragmentLength: '100-200',
          fragmentInterval: '10-20',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-tiny':
        return const KingConfigTransformationProfile(
          fragmentLength: '1-5',
          fragmentInterval: '1-2',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-multi-packet':
        return const KingConfigTransformationProfile(
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: '1-3',
        );
      case 'fragment-20-50':
        return const KingConfigTransformationProfile(
          fragmentLength: '20-50',
          fragmentInterval: '1-3',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-slow':
        return const KingConfigTransformationProfile(
          fragmentLength: '5-15',
          fragmentInterval: '20-40',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-coarse':
        return const KingConfigTransformationProfile(
          fragmentLength: '200-400',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fragment-1-2-packets':
        return const KingConfigTransformationProfile(
          fragmentLength: '30-60',
          fragmentInterval: '10-20',
          fragmentPackets: '1-2',
        );
      case 'fp-chrome-fragment':
        return const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fp-firefox-fragment-tiny':
        return const KingConfigTransformationProfile(
          fingerprint: 'firefox',
          fragmentLength: '1-5',
          fragmentInterval: '1-2',
          fragmentPackets: 'tlshello',
        );
      case 'fp-randomized-fragment-medium':
        return const KingConfigTransformationProfile(
          fingerprint: 'randomized',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fp-ios-fragment':
        return const KingConfigTransformationProfile(
          fingerprint: 'ios',
          fragmentLength: '50-100',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'alpn-h2-fragment':
        return const KingConfigTransformationProfile(
          alpn: ['h2'],
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      case 'fp-chrome-alpn-modern':
        return const KingConfigTransformationProfile(
          fingerprint: 'chrome',
          alpn: ['h2', 'http/1.1'],
        );
      case 'doh-cloudflare':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://1.1.1.1/dns-query'],
        );
      case 'doh-google':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://8.8.8.8/dns-query'],
        );
      case 'doh-quad9':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://9.9.9.9/dns-query'],
        );
      case 'doh-cloudflare-fragment':
        return const KingConfigTransformationProfile(
          dnsServers: ['https+local://1.1.1.1/dns-query'],
          fragmentLength: '10-30',
          fragmentInterval: '5-10',
          fragmentPackets: 'tlshello',
        );
      default:
        return null;
    }
  }

  static KingConfigTransformationProfile _mergeTrafficPreset(
    KingConfigTransformationProfile requested,
    KingConfigTransformationProfile preset,
  ) {
    return KingConfigTransformationProfile(
      endpointAddress: requested.endpointAddress,
      endpointPort: requested.endpointPort,
      endpointPortRaw: requested.endpointPortRaw,
      selectedIp: requested.selectedIp,
      ipPool: requested.ipPool,
      ipRanges: requested.ipRanges,
      ipRangeOffset: requested.ipRangeOffset,
      ipRangeLimit: requested.ipRangeLimit,
      ipRangeCursor: requested.ipRangeCursor,
      domainPool: requested.domainPool,
      host: requested.host,
      sni: requested.sni,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
    );
  }

  static Map<String, dynamic> _applyNamedTrafficPreset(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final preset = _namedTrafficPreset(profile.trafficProfile!);
    final baseProfile = _mergeTrafficPreset(
      profile,
      preset ?? const KingConfigTransformationProfile(),
    );
    final result = apply(source, baseProfile, outboundTag: outboundTag);
    result['kingTrafficTransformationProfile'] = profile.trafficProfile;
    result['kingConfigRequestedCapabilities'] = <String>{
      ...baseProfile.requestedKeys,
      'Traffic Transformation Profile',
    }.toList();
    final report = _m(result['kingConfigTransformationReport']);
    if (preset == null) {
      report['Traffic Transformation Profile'] = <String, String>{
        'status': unsupported,
        'detail': 'Unknown named profile; no implicit or guessed preset was applied',
      };
    } else {
      final keys = baseProfile.requestedKeys;
      final states = keys
          .map((key) => _m(report[key])['status'])
          .whereType<String>()
          .toList();
      final state = _aggregateStatuses(states, ignoreNotApplied: false);
      report['Traffic Transformation Profile'] = <String, String>{
        'status': state,
        'detail': state == applied
            ? 'Named preset "${profile.trafficProfile}" executed through the Config Forgery Engine'
            : 'Named preset "${profile.trafficProfile}" resolved, but its requested transforms were not fully applied',
      };
    }
    final engineStates = <String>[
      ...baseProfile.requestedKeys
          .map((key) => _m(report[key])['status'])
          .whereType<String>(),
      _m(report['Traffic Transformation Profile'])['status'] ??
          (preset == null ? unsupported : notApplied),
    ];
    report['Config Forgery Engine'] = <String, String>{
      'status': _aggregateStatuses(engineStates, ignoreNotApplied: false),
    };
    report['Traffic Transformation Profiles'] =
        Map<String, String>.from(report['Traffic Transformation Profile']);
    result['kingConfigTransformationReport'] = report;
    return result;
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    final root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.fragmentLength != null ||
        profile.fragmentInterval != null || profile.fragmentPackets != null ||
        profile.fingerprint != null || profile.alpn.isNotEmpty ||
        profile.echConfigList != null || profile.sni != null ||
        profile.tlsParameters.isNotEmpty ||
        profile.realityParameters.isNotEmpty ||
        profile.host != null || profile.headers.isNotEmpty ||
        profile.wsPath != null || profile.packetSegmentation == true ||
        profile.transportProfile != null || profile.protocolProfile != null;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
    String aggregateStatus(List<String> keys) =>
        _aggregateStatuses(keys
            .map((key) => report[key]?['status'])
            .whereType<String>());

    void markAggregateFamilyStatuses() {
      mark('IP Forgery / IP Configuration', aggregateStatus([
        'IP/Domain Configuration', 'IP Pool', 'IP Range',
      ]));
      mark('TLS Fingerprint Validation', aggregateStatus(['TLS Fingerprint']));
      mark('ALPN Configuration', aggregateStatus(['ALPN Serialization']));
      mark('ECH Configuration', aggregateStatus(['ECH Preservation']));
      mark('TLS Configuration', aggregateStatus([
        'TLS/Certificate Security Parameters', 'TLS Fingerprint',
        'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
      ]));
      mark('TLS Handshake Configuration', aggregateStatus([
        'TLS/Certificate Security Parameters', 'TLS Fingerprint',
        'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
      ]));
      mark('Certificate/Security Parameters',
          aggregateStatus(['TLS/Certificate Security Parameters']));
      mark('Header Configuration',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('WebSocket Host/Path',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('HTTP Host/Header Parameters',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('Fragment Configuration',
          aggregateStatus(['Fragmentation Configuration']));
      mark('SNI/Host Transformation', aggregateStatus([
        'Host Forgery/Configuration', 'SNI Configuration',
      ]));
      mark('TLS Fingerprint Profiles', aggregateStatus(['TLS Fingerprint']));
      mark('ALPN Selection', aggregateStatus(['ALPN Serialization']));
      mark('Header Transformation',
          aggregateStatus(['WebSocket Host/Path and HTTP Headers']));
      mark('Traffic Transformation Profiles',
          aggregateStatus(['Traffic Transformation Profile']));
      mark('Config Forgery Engine', _aggregateStatuses(
          profile.requestedKeys.map((key) => report[key]?['status'])
              .whereType<String>(),
          ignoreNotApplied: false));
    }

    final outs = _l(root['outbounds']);
    final outboundIndex = _proxyIndex(outs, outboundTag);
    final outbound = outboundIndex < 0
        ? null
        : Map<String, dynamic>.from(outs[outboundIndex] as Map);
    if (outbound == null) {
      // DNS is a root-level Xray setting, not a proxy-outbound transform.
      // Keep it independently usable in direct-only / DNS-only configs.
      for (final key in profile.requestedKeys) {
        if (key != 'DNS Configuration/Substitution') {
          mark(key, unsupported, 'No compatible proxy outbound');
        }
      }
      if (profile.dnsServers.isNotEmpty) {
        final invalidDns = profile.dnsServers
            .where((server) => !_validDnsServer(server)).toList();
        if (invalidDns.isNotEmpty) {
          mark('DNS Configuration/Substitution', invalid,
              'Invalid DNS server entries: ' + invalidDns.join(','));
        } else {
          final dns = _m(root['dns']);
          final existing = _l(dns['servers']);
          final knownStrings = profile.replaceDnsServers
              ? <String>{}
              : existing.whereType<String>()
                  .map((value) => value.trim().toLowerCase()).toSet();
          final merged = profile.replaceDnsServers
              ? <dynamic>[]
              : List<dynamic>.from(existing);
          for (final server in profile.dnsServers) {
            final normalized = server.trim();
            if (knownStrings.add(normalized.toLowerCase())) {
              merged.add(normalized);
            }
          }
          dns['servers'] = merged;
          root['dns'] = dns;
          mark('DNS Configuration/Substitution', applied,
              profile.replaceDnsServers
                  ? 'Explicit replacement applied without a proxy outbound'
                  : 'Merged DNS resolvers while preserving existing entries');
        }
      } else {
        mark('DNS Configuration/Substitution', notApplied);
      }
      mark('Config Round-trip', supported,
          'Unknown JSON fields are deep-copied and retained');
      mark('SNI/Host Preservation', supported,
          'Source values are retained unless a validated override is requested');
      mark('Fragment Preservation', supported,
          'Existing fragment and transport fields are not removed');
      mark('Header Preservation', supported,
          'Existing header maps are copied before any explicit merge');
      mark('REALITY Compatibility',
          profile.realityParameters.isEmpty ? notApplied : unsupported,
          'No compatible proxy outbound is available for REALITY transforms');
      markAggregateFamilyStatuses();
      mark('DPI Compatibility', !dpiRelevantRequested
          ? notApplied : unsupported,
          'No compatible proxy outbound; runtime DPI evidence is unavailable');
      root['kingConfigTransformationReport'] = report;
      return root;
    }

    final stream = _m(outbound['streamSettings']);
    final network = (stream['network']?.toString() ?? 'tcp').toLowerCase();
    final security = (stream['security']?.toString() ?? 'none').toLowerCase();
    final tlsMode = security == 'tls';
    final realityMode = security == 'reality';
    final tls = _m(stream['tlsSettings']);
    final reality = _m(stream['realitySettings']);
    var streamChanged = false;
    var outboundChanged = false;

    // Endpoint pools are explicit owner input. Build alternatives from the
    // selected endpoint plus supplied IP/domain pools; never synthesize hosts.
    final requestedAddresses = <String>[
      if (profile.endpointAddress != null) profile.endpointAddress!,
      if (profile.selectedIp != null) profile.selectedIp!,
      if (profile.cdnEndpointAddress != null) profile.cdnEndpointAddress!,
    ];
    final address = requestedAddresses.isEmpty ? null : requestedAddresses.first;
    final settings = _m(outbound['settings']);
    final endpointKey = settings['vnext'] is List ? 'vnext' : 'servers';
    final rawEndpoints = settings[endpointKey];
    final endpoints = rawEndpoints is List
        ? List<dynamic>.from(rawEndpoints)
        : <dynamic>[];
    // CIDR collections are atomic: never apply a partial page when any
    // configured range or its paging controls are invalid.
    final rangeInputsValid = profile.ipRanges.every(_cidr);
    final rangeOffset = profile.effectiveIpRangeOffset;
    final rangePagingValid = rangeOffset != null &&
        rangeOffset >= BigInt.zero &&
        profile.ipRangeLimit >= 1 && profile.ipRangeLimit <= 4096;
    final rangePage = rangeInputsValid && rangePagingValid
        ? _ipRangePage(
            profile.ipRanges,
            rangeOffset!,
            profile.ipRangeLimit,
          )
        : <String>[];
    final rangeTotal = profile.ipRanges.isEmpty || !rangeInputsValid
        ? BigInt.zero : _ipRangePageTotal(profile.ipRanges);
    final hasEndpointPool = profile.ipPool.isNotEmpty ||
        profile.domainPool.isNotEmpty ||
        (profile.ipRanges.isNotEmpty && rangeInputsValid &&
            rangePagingValid && rangePage.isNotEmpty);
    final endpointPort = profile.cdnEndpointPort ?? profile.endpointPort;
    final endpointPortRequested = profile.endpointPort != null ||
        profile.endpointPortRaw != null || profile.cdnEndpointPort != null ||
        profile.cdnEndpointPortRaw != null;
    final invalidIps = profile.ipPool.where((value) =>
        InternetAddress.tryParse(value.trim()) == null).toList();
    final invalidDomains = profile.domainPool.where((value) {
      final normalized = value.trim();
      return !_host(normalized) ||
          InternetAddress.tryParse(normalized) != null;
    }).toList();
    final invalidAddresses = requestedAddresses.where((value) => !_host(value)).toList();
    final invalidAddress = invalidAddresses.isNotEmpty;
    final invalidPort = profile.endpointPortRaw != null ||
        profile.cdnEndpointPortRaw != null ||
        (endpointPort != null && !_port(endpointPort));
    final invalidEndpointIdentity = invalidIps.isNotEmpty ||
        invalidDomains.isNotEmpty || invalidAddress;

    if (invalidIps.isNotEmpty) {
      mark('IP Pool', invalid, 'Invalid IP entries: ' + invalidIps.join(','));
    } else if (profile.ipPool.isNotEmpty) {
      mark('IP Pool', supported, 'Validated explicit IP pool');
    } else {
      mark('IP Pool', notApplied);
    }
    if (invalidDomains.isNotEmpty) {
      mark('Domain Forgery/Configuration', invalid,
          'Invalid domain entries: ' + invalidDomains.join(','));
    } else if (profile.domainPool.isNotEmpty) {
      mark('Domain Forgery/Configuration', supported,
          'Validated explicit domain pool');
    } else {
      mark('Domain Forgery/Configuration', notApplied);
    }
    if (profile.ipRanges.isNotEmpty) {
      if (!rangeInputsValid || !rangePagingValid) {
        mark('IP Range', invalid,
            'CIDR values, BigInt cursor, and page size must be valid; no partial range page was applied');
      } else {
      final bad = profile.ipRanges.where((value) => !_cidr(value)).toList();
      mark('IP Range', bad.isEmpty ? supported : invalid,
          bad.isEmpty
              ? 'Validated CIDR ranges; bounded page of ${rangePage.length} endpoint addresses materialized at offset ${profile.ipRangeOffset}'
              : 'Invalid ranges: ' + bad.join(','));
      }
    } else {
      mark('IP Range', notApplied);
    }

    final endpointSelectionRequested = address != null || hasEndpointPool;
    if (invalidEndpointIdentity) {
      mark('IP/Domain Configuration', invalid,
          'Invalid endpoint identity; source endpoints were preserved');
    } else if (endpointSelectionRequested && invalidPort) {
      mark('IP/Domain Configuration', notApplied,
          'Endpoint update rejected atomically because the requested port is invalid');
    } else if (endpointSelectionRequested) {
      if (endpoints.isEmpty || endpoints.first is! Map) {
        mark('IP/Domain Configuration', unsupported,
            'No compatible endpoint object exists');
        if (profile.ipPool.isNotEmpty) {
          mark('IP Pool', unsupported, 'No compatible endpoint object exists');
        }
        if (profile.domainPool.isNotEmpty) {
          mark('Domain Forgery/Configuration', unsupported,
              'No compatible endpoint object exists');
        }
      } else {
        final selectedAddresses = <String>[];
        final seenAddresses = <String>{};
        void addAddress(String value) {
          final normalized = value.trim();
          final key = normalized.toLowerCase();
          if (seenAddresses.add(key)) selectedAddresses.add(normalized);
        }
        for (final value in requestedAddresses) {
          addAddress(value);
        }
        for (final value in profile.ipPool) {
          addAddress(value);
        }
        for (final value in profile.domainPool) {
          addAddress(value);
        }
        for (final value in rangePage) {
          addAddress(value);
        }
        final primary = Map<String, dynamic>.from(endpoints.first as Map);
        settings[endpointKey] = <dynamic>[
          for (final endpointAddress in selectedAddresses)
            <String, dynamic>{
              ...primary,
              'address': endpointAddress,
              if (endpointPort != null) 'port': endpointPort,
            },
          ...endpoints.skip(1),
        ];
        outbound['settings'] = settings;
        outboundChanged = true;
        mark('IP/Domain Configuration', applied,
            'Explicit endpoint selection/pools serialized; secondary endpoints preserved');
        if (profile.ipPool.isNotEmpty) {
          mark('IP Pool', applied, 'Explicit IP alternatives serialized');
        }
        if (profile.domainPool.isNotEmpty) {
          mark('Domain Forgery/Configuration', applied,
              'Explicit domain alternatives serialized');
        }
        if (profile.ipRanges.isNotEmpty &&
            rangeInputsValid && rangePagingValid) {
          final nextOffset = rangeOffset! + BigInt.from(rangePage.length);
          mark('IP Range', applied,
              'Serialized ${rangePage.length} addresses; cursor $nextOffset/$rangeTotal');
        }
      }
    } else if (profile.ipRanges.isNotEmpty) {
      final rangeInvalid = !rangeInputsValid || !rangePagingValid;
      final rangeState = rangeInvalid
          ? invalid : rangePage.isEmpty ? supported : unsupported;
      final rangeDetail = rangeInvalid
          ? 'Invalid CIDR collection or paging controls; no range endpoint was applied'
          : rangePage.isEmpty
              ? 'No addresses remain at the requested range cursor'
              : 'No compatible endpoint object exists for the requested range page';
      mark('IP Range', rangeState, rangeDetail);
      mark('IP/Domain Configuration', rangeState, rangeDetail);
    } else {
      mark('IP/Domain Configuration', notApplied);
    }

    if (endpointPortRequested) {
      if (invalidPort) {
        mark('Port Configuration', invalid, 'Port must be 1..65535');
      } else if (!endpointSelectionRequested) {
        if (endpoints.isNotEmpty && endpoints.first is Map) {
          final primary = Map<String, dynamic>.from(endpoints.first as Map);
          primary['port'] = endpointPort;
          endpoints[0] = primary;
          settings[endpointKey] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('Port Configuration', applied);
        } else {
          mark('Port Configuration', unsupported,
              'No compatible endpoint object exists');
        }
      } else if (report['IP/Domain Configuration']?['status'] == applied) {
        mark('Port Configuration', applied,
            'Port applied to each generated endpoint alternative');
      } else {
        mark('Port Configuration', unsupported,
            'Endpoint update could not be applied to this outbound');
      }
    } else {
      mark('Port Configuration', notApplied);
    }
    if (profile.cdnEndpointAddress != null ||
        profile.cdnEndpointPort != null ||
        profile.cdnEndpointPortRaw != null) {
      final cdnApplied =
          report['IP/Domain Configuration']?['status'] == applied ||
          (profile.cdnEndpointAddress == null &&
              profile.cdnEndpointPort != null &&
              report['Port Configuration']?['status'] == applied);
      mark('CDN/Endpoint Configuration',
          invalidEndpointIdentity || invalidPort ? invalid :
          cdnApplied ? applied : unsupported,
          'Explicit CDN endpoint values only; no endpoint is inferred');
    } else {
      mark('CDN/Endpoint Configuration', notApplied);
    }

    if (profile.host != null) {
      final host = profile.host!.trim();
      if (!_host(host)) {
        mark('Host Forgery/Configuration', invalid);
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        tr['headers'] = _mergeHeaders(
          tr['headers'],
          <String, String>{'Host': host},
        );
        tr['host'] = host;
        stream[key] = tr;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'http') {
        final http = _m(stream['httpSettings']);
        final rawHosts = http['host'];
        final hosts = rawHosts is List
            ? rawHosts.map((value) => value.toString()).toList()
            : rawHosts is String && rawHosts.isNotEmpty
                ? <String>[rawHosts]
                : <String>[];
        if (!hosts.contains(host)) hosts.add(host);
        http['host'] = hosts;
        stream['httpSettings'] = http;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'tcp' &&
          _m(stream['tcpSettings'])['header'] is Map &&
          _m(_m(stream['tcpSettings'])['header'])['type'] == 'http') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final request = _m(header['request']);
        request['headers'] = _mergeHeaders(
          request['headers'],
          <String, String>{'Host': host},
        );
        header['request'] = request;
        tcp['header'] = header;
        stream['tcpSettings'] = tcp;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else {
        mark('Host Forgery/Configuration', unsupported);
      }
    } else { mark('Host Forgery/Configuration', notApplied); }

    if (profile.sni != null) {
      final sni = profile.sni!.trim();
      if (!_host(sni) || InternetAddress.tryParse(sni) != null) {
        mark('SNI Configuration', invalid, 'SNI must be a DNS hostname');
      } else if (tlsMode && (tls['echConfigList'] == null ||
          tls['echConfigList'].toString().isEmpty ||
          tls['serverName']?.toString().trim() == sni ||
          (profile.echConfigList != null &&
              profile.echConfigList!.contains('://') &&
              _validEchConfigList(
                profile.echConfigList!,
                <String, dynamic>{...tls, 'serverName': sni},
              )))) {
        tls['serverName'] = sni;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('SNI Configuration', applied);
      } else if (tlsMode) {
        mark('SNI Configuration', unsupported,
            'ECH is present; changing SNI requires a matching refreshed ECHConfigList');
      } else if (realityMode) {
        reality['serverName'] = sni;
        stream['realitySettings'] = reality;
        streamChanged = true;
        mark('SNI Configuration', applied);
      } else {
        mark('SNI Configuration', unsupported);
      }
    } else { mark('SNI Configuration', notApplied); }

    if (profile.fingerprint != null) {
      final fp = profile.fingerprint!.trim().toLowerCase();
      if (!fingerprints.contains(fp)) {
        mark('TLS Fingerprint', invalid, 'Unknown fingerprint profile');
      } else if (tlsMode) {
        tls['fingerprint'] = fp;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('TLS Fingerprint', applied);
      } else if (realityMode) {
        reality['fingerprint'] = fp;
        stream['realitySettings'] = reality;
        streamChanged = true;
        mark('TLS Fingerprint', applied);
      } else { mark('TLS Fingerprint', unsupported); }
    } else { mark('TLS Fingerprint', notApplied); }

    if (profile.alpn.isNotEmpty) {
      final normalizedAlpn = profile.alpn.map((e) => e.trim()).toList();
      if (normalizedAlpn.any((e) => !_validAlpnToken(e)) ||
          normalizedAlpn.toSet().length != normalizedAlpn.length) {
        mark('ALPN Serialization', invalid, 'Unsupported ALPN token');
      } else if (tlsMode &&
          !(const {'ws', 'httpupgrade'}.contains(network) &&
            profile.alpn.map((e) => e.trim()).toList().length == 1 &&
            profile.alpn.single.trim() == 'h2')) {
        tls['alpn'] = profile.alpn.map((e) => e.trim()).toList();
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ALPN Serialization', applied);
      } else { mark('ALPN Serialization', unsupported); }
    } else { mark('ALPN Serialization', notApplied); }

    if (profile.echConfigList != null) {
      if (profile.echConfigList!.trim().isEmpty) {
        mark('ECH Preservation', invalid);
      } else if (tlsMode &&
          (tls['minVersion'] == null || tls['minVersion'].toString() == '1.3') &&
          (tls['maxVersion'] == null || tls['maxVersion'].toString() == '1.3') &&
          _validEchConfigList(profile.echConfigList!, tls)) {
        tls['minVersion'] = '1.3';
        tls['echConfigList'] = profile.echConfigList!.trim();
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ECH Preservation', applied, 'Validated ECH payload preserved; TLS 1.3 enforced');
      } else if (tlsMode) {
        mark('ECH Preservation', invalid, 'ECH requires a valid base64/HTTPS ECHConfigList and TLS 1.3');
      } else { mark('ECH Preservation', unsupported, 'ECH requires TLS'); }
    } else {
      mark(
        'ECH Preservation',
        tlsMode && tls.containsKey('echConfigList') ? supported : notApplied,
        tlsMode && tls.containsKey('echConfigList')
            ? 'Existing ECHConfigList is preserved unchanged'
            : 'No ECH setting was requested or present',
      );
    }

    if (profile.tlsParameters.isNotEmpty) {
      if (!tlsMode) {
        mark('TLS/Certificate Security Parameters', unsupported);
      } else {
        const keys = {'minVersion', 'maxVersion', 'cipherSuites',
          'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'pinnedPeerCertSha256',
          'verifyPeerCertByName'};
        final supplied = Map<String, dynamic>.from(profile.tlsParameters);
        final recognized = Map<String, dynamic>.fromEntries(
            supplied.entries.where((entry) => keys.contains(entry.key)));
        for (final key in const {
          'minVersion', 'maxVersion', 'cipherSuites',
          'pinnedPeerCertSha256', 'verifyPeerCertByName',
        }) {
          final value = recognized[key];
          if (value is String) {
            recognized[key] = (key == 'pinnedPeerCertSha256' ||
                    key == 'verifyPeerCertByName')
                ? value.split(',').map((part) => part.trim()).join(',')
                : value.trim();
          }
        }
        if (recognized.isEmpty || recognized.length != supplied.length ||
            !_validTlsOverrides(recognized, tls)) {
          mark('TLS/Certificate Security Parameters', invalid,
              'TLS versions, certificate pins, names, and typed options must match the pinned Xray schema');
        } else {
          if (tls['echConfigList'] != null && tls['minVersion'] == null) {
            tls['minVersion'] = '1.3';
          }
          tls.addAll(recognized);
          stream['tlsSettings'] = tls;
          streamChanged = true;
          mark('TLS/Certificate Security Parameters', applied);
        }
      }
    } else { mark('TLS/Certificate Security Parameters', notApplied); }

    if (profile.realityParameters.isNotEmpty) {
      if (!realityMode) {
        mark('REALITY Parameters', unsupported);
      } else {
        const keys = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
        final supplied = Map<String, dynamic>.from(profile.realityParameters);
        final recognized = Map<String, dynamic>.fromEntries(
            supplied.entries.where((entry) => keys.contains(entry.key)));
        for (final key in const {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX'}) {
          final value = recognized[key];
          if (value is String) {
            recognized[key] = key == 'fingerprint'
                ? value.trim().toLowerCase() : value.trim();
          }
        }
        if (recognized.isEmpty || recognized.length != supplied.length ||
            !_validRealityOverrides(recognized, reality)) {
          mark('REALITY Parameters', invalid,
              'REALITY identity, public key, shortId, fingerprint, and typed fields are invalid');
        } else {
          reality.addAll(recognized);
          stream['realitySettings'] = reality;
          streamChanged = true;
          mark('REALITY Parameters', applied);
        }
      }
    } else { mark('REALITY Parameters', notApplied); }

    if (profile.wsPath != null || profile.headers.isNotEmpty) {
      final invalidHeader = profile.headers.entries.any((e) =>
          !_validHeaderName(e.key) || !_validHeaderValue(e.value) ||
          (e.key.toLowerCase() == 'host' && !_host(e.value)));
      final invalidPath = profile.wsPath != null &&
          (!profile.wsPath!.startsWith('/') ||
              !_validHeaderValue(profile.wsPath!));
      // Host is represented in both the transport host field and HTTP headers.
      // Reject contradictory owner input instead of silently letting the later
      // header merge override the separately reported Host transformation.
      final conflictingHost = profile.host != null &&
          profile.headers.entries.any((entry) =>
              entry.key.toLowerCase() == 'host' &&
              entry.value.trim().toLowerCase() != profile.host!.trim().toLowerCase());
      if (invalidHeader || invalidPath || conflictingHost) {
        mark('WebSocket Host/Path and HTTP Headers', invalid,
            conflictingHost
                ? 'Conflicting Host values: use the same value for host and headers.Host'
                : 'Invalid header name/value or WebSocket path');
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        if (profile.wsPath != null) tr['path'] = profile.wsPath;
        tr['headers'] = _mergeHeaders(tr['headers'], profile.headers);
        stream[key] = tr;
        streamChanged = true;
        mark('WebSocket Host/Path and HTTP Headers', applied);
      } else if (network == 'http') {
        final http = _m(stream['httpSettings']);
        if (profile.wsPath != null) http['path'] = profile.wsPath;
        final hostHeader = profile.headers.entries.where(
            (entry) => entry.key.toLowerCase() == 'host').toList();
        if (hostHeader.isNotEmpty) {
          final rawHosts = http['host'];
          final hosts = rawHosts is List
              ? rawHosts.map((value) => value.toString()).toList()
              : rawHosts is String && rawHosts.isNotEmpty
                  ? <String>[rawHosts]
                  : <String>[];
          if (!hosts.contains(hostHeader.last.value)) hosts.add(hostHeader.last.value);
          http['host'] = hosts;
        }
        stream['httpSettings'] = http;
        streamChanged = profile.wsPath != null || hostHeader.isNotEmpty;
        final unsupportedHeaders = profile.headers.keys.any(
            (key) => key.toLowerCase() != 'host');
        mark(
          'WebSocket Host/Path and HTTP Headers',
          unsupportedHeaders ? unsupported : applied,
          unsupportedHeaders
              ? 'HTTP host/path applied; arbitrary headers are not supported by this transport'
              : 'HTTP host/path applied',
        );
      } else if (network == 'tcp' && profile.headers.isNotEmpty &&
          _m(stream['tcpSettings'])['header'] is Map &&
          _m(_m(stream['tcpSettings'])['header'])['type'] == 'http') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final req = _m(header['request']);
        req['headers'] = _mergeHeaders(req['headers'], profile.headers);
        header['request'] = req;
        tcp['header'] = header;
        stream['tcpSettings'] = tcp;
        streamChanged = true;
        mark('WebSocket Host/Path and HTTP Headers', applied);
      } else { mark('WebSocket Host/Path and HTTP Headers', unsupported); }
    } else { mark('WebSocket Host/Path and HTTP Headers', notApplied); }

    if (profile.dnsServers.isNotEmpty) {
      final invalidDns = profile.dnsServers.where((e) => !_validDnsServer(e)).toList();
      if (invalidDns.isNotEmpty) {
        mark('DNS Configuration/Substitution', invalid,
            'Invalid DNS server entries: ' + invalidDns.join(','));
      } else {
        final dns = _m(root['dns']);
        final existing = _l(dns['servers']);
        final knownStrings = profile.replaceDnsServers
            ? <String>{}
            : existing.whereType<String>()
                .map((value) => value.trim().toLowerCase()).toSet();
        final merged = profile.replaceDnsServers
            ? <dynamic>[]
            : List<dynamic>.from(existing);
        for (final server in profile.dnsServers) {
          final normalized = server.trim();
          if (knownStrings.add(normalized.toLowerCase())) {
            merged.add(normalized);
          }
        }
        dns['servers'] = merged;
        root['dns'] = dns;
        mark(
          'DNS Configuration/Substitution',
          applied,
          profile.replaceDnsServers
              ? 'Explicit replacement applied; non-DNS root settings preserved'
              : 'Merged without deleting existing string or object-form DNS servers',
        );
      }
    } else { mark('DNS Configuration/Substitution', notApplied); }

    if (profile.fragmentLength != null || profile.fragmentInterval != null ||
        profile.fragmentPackets != null) {
      if (!tlsMode && !realityMode) {
        mark('Fragmentation Configuration', unsupported, 'TLS/REALITY required');
      } else {
        bool validRange(String value, {int minimum = 1}) {
          final parts = value.split('-');
          if (parts.length > 2) return false;
          final low = int.tryParse(parts.first);
          final high = int.tryParse(parts.length == 1 ? parts.first : parts.last);
          return low != null && high != null && low >= minimum &&
              high >= low && high <= 2147483647;
        }
        final length = profile.fragmentLength ?? '100-200';
        final interval = profile.fragmentInterval ?? '10-20';
        if (!validRange(length) || !validRange(interval, minimum: 0) ||
            !_validFragmentPackets(profile.fragmentPackets ?? 'tlshello')) {
          mark('Fragmentation Configuration', invalid,
              'Length, interval, and packet selector must match Xray Fragment syntax');
        } else {
        final fragment = {'packets': profile.fragmentPackets ?? 'tlshello',
          'length': length,
          'interval': interval};
        final sockopt = _m(stream['sockopt']);
        final existingDialer = sockopt['dialerProxy']?.toString() ?? '';
        final existingHelper = outs.whereType<Map>().where(
            (e) => e['tag']?.toString() == existingDialer).toList();
        if (existingDialer.isNotEmpty) {
          final alreadyApplied = existingDialer.startsWith('king-fragment-out') &&
              existingHelper.isNotEmpty &&
              existingHelper.first['protocol'] == 'freedom' &&
              _m(existingHelper.first['settings'])['fragment'].toString() ==
                  fragment.toString();
          // 'Existing dialerProxy is preserved' remains a hard invariant.
          mark('Fragmentation Configuration',
              alreadyApplied ? applied : unsupported,
              alreadyApplied
                  ? 'Matching KING fragment helper already exists; left unchanged'
                  : 'Existing dialerProxy and its outbound are preserved');
        } else {
          var helperTag = 'king-fragment-out';
          var suffix = 1;
          while (outs.whereType<Map>().any(
              (e) => e['tag']?.toString() == helperTag)) {
            helperTag = 'king-fragment-out-' + suffix.toString();
            suffix++;
          }
          final fragOutbound = <String, dynamic>{
            'tag': helperTag,
            'protocol': 'freedom',
            'settings': <String, dynamic>{'fragment': fragment},
          };
          outs.add(fragOutbound);
          sockopt['dialerProxy'] = helperTag;
          stream['sockopt'] = sockopt;
          streamChanged = true;
          mark('Fragmentation Configuration', applied,
              'Created a collision-free helper outbound without replacing existing tags');
        }
        }
      }
    } else { mark('Fragmentation Configuration', notApplied); }

    if (profile.packetSegmentation == true) {
      mark('Packet Segmentation', unsupported,
          'tcpMaxSeg is not equivalent to packet segmentation; no portable Xray JSON control');
    } else { mark('Packet Segmentation', notApplied); }

    if (profile.transportProfile != null) {
      mark('Transport Compatibility',
          profile.transportProfile!.trim().toLowerCase() == network
              ? supported : unsupported);
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      mark('Protocol Compatibility',
          profile.protocolProfile!.trim().toLowerCase() ==
                  outbound['protocol']?.toString().trim().toLowerCase()
              ? supported : unsupported);
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', notApplied,
          'Profile label is preserved as metadata only; no named runtime preset is bound to the active Xray variant');
    } else { mark('Traffic Transformation Profile', notApplied); }

    mark('Config Round-trip', supported,
        'Unknown JSON fields are deep-copied and retained');
    mark('SNI/Host Preservation', supported,
        'Source values are retained unless a validated override is requested');
    mark('Fragment Preservation', supported,
        'Existing fragment and transport fields are not removed');
    mark('Header Preservation', supported,
        'Existing header maps are copied before any explicit merge');
    final realityParameterStatus =
        report['REALITY Parameters']?['status'];
    final realityStructurallyValid =
        realityMode && _validRealityOverrides(<String, dynamic>{}, reality);
    mark('REALITY Compatibility',
        !realityMode
            ? (profile.realityParameters.isEmpty ? notApplied : unsupported)
            : (!realityStructurallyValid || realityParameterStatus == invalid)
                ? invalid
                : supported);
    final dpiStates = [
      report['Fragmentation Configuration']?['status'],
      report['TLS/Certificate Security Parameters']?['status'],
      report['REALITY Parameters']?['status'],
      report['TLS Fingerprint']?['status'],
      report['ALPN Serialization']?['status'],
      report['ECH Preservation']?['status'],
      report['SNI Configuration']?['status'],
      report['Host Forgery/Configuration']?['status'],
      report['WebSocket Host/Path and HTTP Headers']?['status'],
      report['Packet Segmentation']?['status'],
      report['Transport Compatibility']?['status'],
      report['Protocol Compatibility']?['status'],
    ];
    final dpiTransformApplied = dpiStates.contains(applied);
    final dpiTransformSupported = dpiStates.contains(supported);
    final dpiTransformInvalid = dpiStates.contains(invalid);
    final dpiTransformUnsupported = dpiStates.contains(unsupported);
    mark('DPI Compatibility',
        !dpiRelevantRequested ? notApplied :
        dpiTransformInvalid ? invalid :
        dpiTransformUnsupported ? unsupported :
        (dpiTransformApplied || dpiTransformSupported) ? supported : unsupported,
        'Structural transforms are supported where reported; live handshake, tunneled traffic, and network-path evidence are still required for verification');

    // Publish the same family-level status contract on successful paths.
    markAggregateFamilyStatuses();

    if (streamChanged) outbound['streamSettings'] = stream;
    if (outboundChanged || streamChanged) {
      final selectedTag = outbound['tag']?.toString();
      if (outboundIndex >= 0 &&
          (selectedTag == null ||
              (outs[outboundIndex] is Map &&
                  (outs[outboundIndex] as Map)['tag']?.toString() == selectedTag))) {
        outs[outboundIndex] = outbound;
      }
    }
    root['outbounds'] = outs;
    root['kingConfigTransformationReport'] = report;
    return root;
  }

  /// Upgrades only explicitly named, already serialized capabilities after
  /// caller-supplied runtime evidence proves bidirectional tunneled traffic.
  /// This method never performs a network test and never manufactures evidence.
  static Map<String, dynamic> withRuntimeVerificationEvidence(
    Map config,
    Map<String, dynamic> evidence,
  ) {
    final result = clone(config);
    final report = _m(result['kingConfigTransformationReport']);
    final sent = evidence['tunnelBytesSent'];
    final received = evidence['tunnelBytesReceived'];
    final latency = evidence['latencyMs'];
    final capabilities = evidence['verifiedCapabilities'];
    final baseEvidenceValid =
        evidence['connectionEstablished'] == true &&
        sent is num && sent.isFinite && sent > 0 &&
        received is num && received.isFinite && received > 0 &&
        evidence['responseReceived'] == true &&
        latency is num && latency.isFinite && latency >= 0 &&
        evidence['leakCheckPassed'] == true &&
        capabilities is List && capabilities.isNotEmpty &&
        capabilities.every((value) => value is String);
    if (!baseEvidenceValid) {
      report['Runtime Verification'] = <String, String>{
        'status': invalid,
        'detail': 'Bidirectional tunnel traffic, response, latency, leak-check, and explicit capability evidence are required',
      };
      result['kingConfigTransformationReport'] = report;
      return result;
    }

    final accepted = <String>[];
    final rejected = <String>[];
    for (final capability in (capabilities as List).cast<String>().toSet()) {
      final current = _m(report[capability]);
      final currentStatus = current['status'];
      const aggregateOnly = {
        'Config Forgery Engine', 'IP Forgery / IP Configuration',
        'TLS Fingerprint Validation', 'ALPN Configuration', 'ECH Configuration',
        'TLS Configuration', 'TLS Handshake Configuration',
        'Certificate/Security Parameters', 'Header Configuration',
        'WebSocket Host/Path', 'HTTP Host/Header Parameters',
        'Fragment Configuration', 'SNI/Host Transformation',
        'TLS Fingerprint Profiles', 'ALPN Selection', 'Header Transformation',
        'Traffic Transformation Profiles', 'Config Round-trip',
        'SNI/Host Preservation', 'Fragment Preservation', 'Header Preservation',
      };
      final eligible = (currentStatus == applied || currentStatus == supported) &&
          !aggregateOnly.contains(capability);
      const tlsRequired = {
        'TLS Fingerprint', 'TLS/Certificate Security Parameters',
        'ECH Preservation', 'ALPN Serialization', 'SNI Configuration',
      };
      const realityRequired = {'REALITY Parameters', 'REALITY Compatibility'};
      const fingerprintRequired = {'TLS Fingerprint'};
      const alpnRequired = {'ALPN Serialization'};
      const echRequired = {'ECH Preservation'};
      const sniRequired = {'SNI Configuration'};
      const certificateRequired = {
        'TLS/Certificate Security Parameters',
      };
      const dnsRequired = {'DNS Configuration/Substitution'};
      const fragmentationRequired = {'Fragmentation Configuration'};
      const headerRequired = {
        'WebSocket Host/Path and HTTP Headers', 'Host Forgery/Configuration',
      };
      const endpointRequired = {
        'IP/Domain Configuration', 'IP Pool', 'IP Range',
        'Domain Forgery/Configuration', 'Port Configuration',
        'CDN/Endpoint Configuration',
      };
      const transportRequired = {
        'Transport Compatibility', 'Protocol Compatibility',
      };
      const profileRequired = {'Traffic Transformation Profile'};
      final extraEvidenceValid =
          (!tlsRequired.contains(capability) ||
              evidence['tlsHandshakeSucceeded'] == true) &&
          (!fingerprintRequired.contains(capability) ||
              (evidence['fingerprintMatched'] == true &&
               evidence['observedTlsFingerprint'] is String &&
               evidence['expectedTlsFingerprint'] is String &&
               (evidence['observedTlsFingerprint'] as String).toLowerCase() ==
                   (evidence['expectedTlsFingerprint'] as String).toLowerCase())) &&
          (!alpnRequired.contains(capability) ||
              (evidence['alpnNegotiated'] == true &&
               evidence['observedAlpn'] is String &&
               (evidence['observedAlpn'] as String).isNotEmpty)) &&
          (!echRequired.contains(capability) ||
              evidence['echNegotiated'] == true) &&
          (!sniRequired.contains(capability) ||
              evidence['sniMatched'] == true) &&
          (!certificateRequired.contains(capability) ||
              evidence['certificateValidationPassed'] == true) &&
          (!realityRequired.contains(capability) ||
              evidence['realityHandshakeSucceeded'] == true) &&
          (!dnsRequired.contains(capability) ||
              evidence['dnsProbePassed'] == true) &&
          (!fragmentationRequired.contains(capability) ||
              evidence['fragmentationProbePassed'] == true) &&
          (!headerRequired.contains(capability) ||
              evidence['headerProbePassed'] == true) &&
          (!endpointRequired.contains(capability) ||
              evidence['endpointProbePassed'] == true) &&
          (!transportRequired.contains(capability) ||
              evidence['transportProbePassed'] == true) &&
          (!profileRequired.contains(capability) ||
              evidence['profileProbePassed'] == true) &&
          (capability != 'DPI Compatibility' ||
              evidence['dpiProbePassed'] == true);
      if (!eligible || !extraEvidenceValid) {
        rejected.add(capability);
        continue;
      }
      current['status'] = verified;
      current['detail'] = [
        if (current['detail'] != null) current['detail'].toString(),
        'Verified using bidirectional tunneled traffic: ' +
            sent.toString() + 'B sent/' + received.toString() +
            'B received, response, ' + latency.toString() +
            'ms latency, and leak check',
      ].where((value) => value.isNotEmpty).join('; ');
      report[capability] = current;
      accepted.add(capability);
    }
    report['Runtime Verification'] = <String, String>{
      'status': accepted.isNotEmpty ? verified : unsupported,
      if (accepted.isNotEmpty) 'verifiedCapabilities': accepted.join(','),
      if (rejected.isNotEmpty) 'rejectedCapabilities': rejected.join(','),
      'detail': 'Evidence is caller-supplied runtime telemetry; this method does not execute network probes',
    };
    void refreshAggregate(String key, List<String> members) {
      report[key] = <String, String>{
        'status': _aggregateStatuses(members
            .map((member) => _m(report[member])['status'])
            .whereType<String>()),
      };
    }
    refreshAggregate('IP Forgery / IP Configuration', [
      'IP/Domain Configuration', 'IP Pool', 'IP Range',
    ]);
    refreshAggregate('TLS Fingerprint Validation', ['TLS Fingerprint']);
    refreshAggregate('REALITY Compatibility', ['REALITY Parameters']);
    refreshAggregate('ALPN Configuration', ['ALPN Serialization']);
    refreshAggregate('ECH Configuration', ['ECH Preservation']);
    refreshAggregate('TLS Configuration', [
      'TLS/Certificate Security Parameters', 'TLS Fingerprint',
      'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
    ]);
    refreshAggregate('TLS Handshake Configuration', [
      'TLS/Certificate Security Parameters', 'TLS Fingerprint',
      'ALPN Serialization', 'ECH Preservation', 'SNI Configuration',
    ]);
    refreshAggregate('Certificate/Security Parameters',
        ['TLS/Certificate Security Parameters']);
    refreshAggregate('Header Configuration',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('WebSocket Host/Path',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('HTTP Host/Header Parameters',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('Fragment Configuration',
        ['Fragmentation Configuration']);
    refreshAggregate('SNI/Host Transformation', [
      'Host Forgery/Configuration', 'SNI Configuration',
    ]);
    refreshAggregate('TLS Fingerprint Profiles', ['TLS Fingerprint']);
    refreshAggregate('ALPN Selection', ['ALPN Serialization']);
    refreshAggregate('Header Transformation',
        ['WebSocket Host/Path and HTTP Headers']);
    refreshAggregate('Traffic Transformation Profiles',
        ['Traffic Transformation Profile']);
    final requested = result['kingConfigRequestedCapabilities'];
    if (requested is List) {
      report['Config Forgery Engine'] = <String, String>{
        'status': _aggregateStatuses(
          requested.whereType<String>().map((key) => _m(report[key])['status'])
              .whereType<String>(),
          ignoreNotApplied: false,
        ),
      };
    }
    result['kingConfigTransformationReport'] = report;
    result['kingConfigRuntimeVerification'] = <String, dynamic>{
      'evidenceVersion': 1,
      'tunnelBytesSent': sent,
      'tunnelBytesReceived': received,
      'responseReceived': true,
      'latencyMs': latency,
      'leakCheckPassed': true,
      'verifiedCapabilities': accepted,
    };
    return result;
  }

  static Map<String, dynamic> reportFrom(Map config) =>
      _m(config['kingConfigTransformationReport']);
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    final rawHeaders = _object(value['headers']);
    final rawOffset = value['ipRangeOffset']?.toString();
    final parsedOffset = int.tryParse(rawOffset ?? '');
    final rawLimit = value['ipRangeLimit']?.toString();
    final parsedLimit = int.tryParse(rawLimit ?? '');
    final rawEndpointPort = value['endpointPort']?.toString();
    final rawCdnEndpointPort = value['cdnEndpointPort']?.toString();
    final parsedEndpointPort = int.tryParse(rawEndpointPort ?? '');
    final parsedCdnEndpointPort = int.tryParse(rawCdnEndpointPort ?? '');
    final headers = _safeHeaders(rawHeaders.map((key, item) =>
        MapEntry(key, item.toString())));
    return KingConfigTransformationProfile(
      endpointAddress: value['endpointAddress']?.toString(),
      endpointPort: parsedEndpointPort,
      endpointPortRaw: rawEndpointPort != null && parsedEndpointPort == null
          ? rawEndpointPort : null,
      selectedIp: value['selectedIp']?.toString(),
      ipPool: _strings(value['ipPool']),
      ipRanges: _strings(value['ipRanges']),
      ipRangeOffset: parsedOffset ?? 0,
      ipRangeLimit: parsedLimit ?? (rawLimit == null ? 256 : -1),
      ipRangeCursor: (value['ipRangeCursor']?.toString().isNotEmpty ?? false)
          ? value['ipRangeCursor'].toString()
          : (rawOffset != null && parsedOffset == null ? rawOffset : ''),
      domainPool: _strings(value['domainPool']),
      host: value['host']?.toString(),
      sni: value['sni']?.toString(),
      fingerprint: value['fingerprint']?.toString(),
      alpn: _strings(value['alpn']),
      echConfigList: value['echConfigList']?.toString(),
      tlsParameters: _safeTlsParameters(_object(value['tlsParameters'])),
      realityParameters: _safeRealityParameters(_object(value['realityParameters'])) ,
      headers: headers,
      wsPath: value['wsPath']?.toString(),
      dnsServers: _strings(value['dnsServers']),
      replaceDnsServers: value['replaceDnsServers'] == true,
      cdnEndpointAddress: value['cdnEndpointAddress']?.toString(),
      cdnEndpointPort: parsedCdnEndpointPort,
      cdnEndpointPortRaw: rawCdnEndpointPort != null &&
              parsedCdnEndpointPort == null
          ? rawCdnEndpointPort : null,
      fragmentLength: value['fragmentLength']?.toString(),
      fragmentInterval: value['fragmentInterval']?.toString(),
      fragmentPackets: value['fragmentPackets']?.toString(),
      packetSegmentation: value['packetSegmentation'] is bool
          ? value['packetSegmentation'] as bool : null,
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
    );
  }

  static const _forbiddenSecretKeys = <String>{
    'privateKey', 'private_key', 'key', 'password', 'secret',
  };

  static Map<String, dynamic> _safeTlsParameters(Map<String, dynamic> source) {
    const allowed = {'minVersion', 'maxVersion', 'cipherSuites',
      'disableSystemRoot', 'enableSessionResumption', 'preferServerCipherSuites',
      'pinnedPeerCertSha256', 'verifyPeerCertByName'};
    return Map<String, dynamic>.fromEntries(source.entries.where(
        (e) => allowed.contains(e.key) && !_forbiddenSecretKeys.contains(e.key)));
  }

  static Map<String, dynamic> _safeRealityParameters(Map<String, dynamic> source) {
    const allowed = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
    return Map<String, dynamic>.fromEntries(source.entries.where(
        (e) => allowed.contains(e.key) && !_forbiddenSecretKeys.contains(e.key)));
  }

  static Map<String, String> _safeHeaders(Map<String, String> source) {
    const sensitive = {'authorization', 'proxy-authorization', 'cookie',
      'set-cookie', 'x-api-key', 'x-auth-token'};
    return Map<String, String>.fromEntries(source.entries.where(
        (e) => !sensitive.contains(e.key.toLowerCase())));
  }

  Map<String, dynamic> toJson() => {
    'endpointAddress': endpointAddress,
    'endpointPort': endpointPortRaw ?? endpointPort,
    'selectedIp': selectedIp,
    'ipPool': ipPool,
    'ipRanges': ipRanges,
    'ipRangeOffset': ipRangeOffset,
    'ipRangeLimit': ipRangeLimit,
    'ipRangeCursor': ipRangeCursor,
    'domainPool': domainPool,
    'host': host,
    'sni': sni,
    'fingerprint': fingerprint,
    'alpn': alpn,
    'echConfigList': echConfigList,
    'tlsParameters': _safeTlsParameters(tlsParameters),
    'realityParameters': _safeRealityParameters(realityParameters),
    'headers': _safeHeaders(headers),
    'wsPath': wsPath,
    'dnsServers': dnsServers,
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  List<String> get requestedKeys => [
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null) 'SNI Configuration',
    if (fingerprint != null) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
  ];
}
