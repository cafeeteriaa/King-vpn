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
  static const pending = 'PENDING';
  static const degraded = 'DEGRADED';
  static const experimental = 'EXPERIMENTAL';
  static const deprecated = 'DEPRECATED';
  static const requiresRestart = 'REQUIRES_RESTART';
  static const validationFailed = 'VALIDATION_FAILED';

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
    const recognized = {
      applied, verified, supported, unsupported, invalid, notApplied,
      pending, degraded, experimental, deprecated, requiresRestart,
      validationFailed,
    };
    // Status aggregation is a trust boundary: never silently downgrade an
    // unknown adapter/report state to NOT_APPLIED or a successful state.
    if (states.any((value) => !recognized.contains(value))) return invalid;
    if (states.contains(validationFailed)) return validationFailed;
    if (states.contains(invalid)) return invalid;
    if (states.contains(unsupported)) return unsupported;
    if (states.contains(degraded)) return degraded;
    if (states.contains(pending)) return pending;
    if (states.contains(requiresRestart)) return requiresRestart;
    if (states.contains(deprecated)) return deprecated;
    if (states.contains(experimental)) return experimental;
    if (states.contains(notApplied)) return notApplied;
    if (states.every((value) => value == verified)) return verified;
    if (states.every((value) => value == applied)) return applied;
    // A mixed family is not wholly applied or wholly verified. Keep it in
    // SUPPORTED until every requested member reaches the same proven level.
    if (states.contains(verified) && states.contains(applied)) return supported;
    if (states.contains(supported)) return supported;
    if (states.contains(applied)) return applied;
    return notApplied;
  }

  static String combineStatuses(
    Iterable<String> values, {bool ignoreNotApplied = true,}
  ) => _aggregateStatuses(values, ignoreNotApplied: ignoreNotApplied);
  /// Family-level aggregation treats a partially requested/applied family
  /// as SUPPORTED, while preserving INVALID/UNSUPPORTED precedence. A family
  /// is APPLIED only when every member is applied; it is VERIFIED only when
  /// every member has trusted runtime evidence.
  static String _aggregateFamilyStatuses(Iterable<String> values) {
    final states = values.toList(growable: false);
    if (states.isEmpty || states.every((value) => value == notApplied)) {
      return notApplied;
    }
    const recognized = {
      applied, verified, supported, unsupported, invalid, notApplied,
      pending, degraded, experimental, deprecated, requiresRestart,
      validationFailed,
    };
    if (states.any((value) => !recognized.contains(value))) return invalid;
    if (states.contains(validationFailed)) return validationFailed;
    if (states.contains(invalid)) return invalid;
    if (states.contains(unsupported)) return unsupported;
    if (states.contains(degraded)) return degraded;
    if (states.contains(pending)) return pending;
    if (states.contains(requiresRestart)) return requiresRestart;
    if (states.contains(deprecated)) return deprecated;
    if (states.contains(experimental)) return experimental;
    if (states.every((value) => value == verified)) return verified;
    if (states.every((value) => value == applied)) return applied;
    if (states.contains(supported) || states.contains(notApplied) ||
        (states.contains(verified) && states.contains(applied))) {
      return supported;
    }
    if (states.contains(applied)) return applied;
    return notApplied;
  }
  static Map<String, dynamic> clone(Map source) =>
      Map<String, dynamic>.from(jsonDecode(jsonEncode(source)) as Map);

  /// Compares the complete JSON value tree after an encode/decode cycle.
  /// This is structural round-trip evidence, not network/runtime verification.
  static bool _deepJsonEquals(Object? left, Object? right) {
    if (left is Map && right is Map) {
      if (left.length != right.length) return false;
      for (final key in left.keys) {
        if (!right.containsKey(key) ||
            !_deepJsonEquals(left[key], right[key])) return false;
      }
      return true;
    }
    if (left is List && right is List) {
      if (left.length != right.length) return false;
      for (var i = 0; i < left.length; i++) {
        if (!_deepJsonEquals(left[i], right[i])) return false;
      }
      return true;
    }
    return left == right;
  }

  static bool _jsonRoundTripPreserves(Object value) {
    try {
      final decoded = jsonDecode(jsonEncode(value));
      return _deepJsonEquals(value, decoded);
    } catch (_) {
      return false;
    }
  }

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

  static bool _validDnsIpRange(String value) {
  final candidate = value.trim();
  if (RegExp(r'^geoip:[a-z0-9_-]+
  if (address == null) return false;
  if (parts.length == 1) return true;
  final prefix = int.tryParse(parts.last);
  final maximum = address.type == InternetAddressType.IPv4 ? 32 : 128;
  return prefix != null && prefix >= 0 && prefix <= maximum;
}

bool _validDnsDomainMatcher(String value) {
  final candidate = value.trim();
  return candidate.isNotEmpty && candidate.length <= 256 &&
      !candidate.runes.any((r) => r < 32 || r == 127) &&
      !candidate.contains(RegExp(r'\s'));
}

bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty) return false;
    if (InternetAddress.tryParse(v) != null || _host(v)) return true;
    final uri = Uri.tryParse(v);
    const supportedSchemes = {'https', 'https+local', 'quic+local'};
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

  static bool _validMldsa65Verify(Object? value) {
    if (value is! String) return false;
    final raw = value.trim();
    if (raw.isEmpty) return true;
    if (raw.length > 4096) return false;
    try {
      final normalized = raw.replaceAll('-', '+').replaceAll('_', '/');
      // Xray REALITY mldsa65Verify is a byte-encoded ML-DSA-65 public key.
      return base64.decode(base64.normalize(normalized)).length == 1952;
    } catch (_) {
      return false;
    }
  }

  static bool _validRealityOverrides(
    Map<String, dynamic> overrides,
    Map<String, dynamic> current,
  ) {
    const allowed = {
      'serverName', 'fingerprint', 'publicKey', 'password',
      'shortId', 'spiderX', 'show', 'mldsa65Verify',
    };
    if (overrides.keys.any((key) => !allowed.contains(key))) return false;
    final merged = <String, dynamic>{...current, ...overrides};
    final serverName = merged['serverName'];
    if (serverName is! String || !_host(serverName) ||
        InternetAddress.tryParse(serverName) != null) return false;
    final legacyPublicKey = merged['publicKey'];
    final password = merged['password'];
    if (legacyPublicKey != null && password != null &&
        legacyPublicKey != password) return false;
    final publicKey = password ?? legacyPublicKey;
    if (publicKey is! String) return false;
    try {
      final normalized = publicKey.trim().replaceAll('-', '+').replaceAll('_', '/');
      if (base64.decode(base64.normalize(normalized)).length != 32) return false;
    } catch (_) { return false; }
    final mldsa65Verify = merged['mldsa65Verify'];
    if (mldsa65Verify != null && !_validMldsa65Verify(mldsa65Verify)) return false;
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

  /// Validate requested values before reporting an unavailable adapter.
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
    if (capability == 'IP/Domain Configuration') {
      return <String>[
        if (profile.endpointAddress != null) profile.endpointAddress!,
        if (profile.selectedIp != null) profile.selectedIp!,
      ].any((value) => !_host(value));
    }
    if (capability == 'IP Pool') {
      return profile.ipPool.any((value) =>
          InternetAddress.tryParse(value.trim()) == null);
    }
    if (capability == 'IP Range') {
      final offset = profile.effectiveIpRangeOffset;
      return profile.ipRanges.any((value) => !_cidr(value)) ||
          offset == null || offset < BigInt.zero ||
          profile.ipRangeLimit < 1;
    }
    if (capability == 'Domain Forgery/Configuration') {
      return profile.domainPool.any((value) =>
          !_host(value) || InternetAddress.tryParse(value.trim()) != null);
    }
    if (capability == 'Port Configuration' ||
        capability == 'CDN/Endpoint Configuration') {
      return (profile.endpointPort != null && !_port(profile.endpointPort)) ||
          (profile.endpointPortRaw != null && !_port(profile.endpointPortRaw)) ||
          (profile.cdnEndpointPort != null && !_port(profile.cdnEndpointPort)) ||
          (profile.cdnEndpointPortRaw != null && !_port(profile.cdnEndpointPortRaw)) ||
          (profile.cdnEndpointAddress != null &&
              !_host(profile.cdnEndpointAddress!));
    }
    if (capability == 'Host Forgery/Configuration') {
      return !_host(profile.host ?? '');
    }
    if (capability == 'SNI Configuration') {
      final requestedSni = profile.sni ??
          profile.realityParameters['serverName']?.toString() ?? '';
      return !_host(requestedSni) ||
          InternetAddress.tryParse(requestedSni.trim()) != null;
    }
    if (capability == 'TLS Fingerprint') {
      final requestedFingerprint = profile.fingerprint ??
          profile.realityParameters['fingerprint']?.toString() ?? '';
      return !fingerprints.contains(requestedFingerprint.trim().toLowerCase());
    }
    if (capability == 'ALPN Serialization') {
      final values = profile.alpn.map((value) => value.trim()).toList();
      return values.any((value) => !_validAlpnToken(value)) ||
          values.toSet().length != values.length;
    }
    if (capability == 'ECH Preservation') {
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
    }
    if (capability == 'TLS/Certificate Security Parameters') {
      const allowed = {
        'minVersion', 'maxVersion', 'cipherSuites', 'disableSystemRoot',
        'enableSessionResumption', 'preferServerCipherSuites',
        'pinnedPeerCertSha256', 'verifyPeerCertByName',
      };
      final recognized = Map<String, dynamic>.fromEntries(
        profile.tlsParameters.entries.where((entry) => allowed.contains(entry.key)),
      );
      return recognized.isNotEmpty &&
          !_validTlsOverrides(recognized, <String, dynamic>{});
    }
    if (capability == 'REALITY Parameters') {
      const allowed = {
        'serverName', 'fingerprint', 'publicKey', 'password',
        'shortId', 'spiderX', 'show', 'mldsa65Verify',
      };
      final values = Map<String, dynamic>.fromEntries(
        profile.realityParameters.entries.where((entry) => allowed.contains(entry.key)),
      );
      if (values.isEmpty) return false;
      final name = values['serverName'];
      if (name != null && (name is! String || !_host(name) ||
          InternetAddress.tryParse(name.trim()) != null)) return true;
      final fp = values['fingerprint'];
      if (fp != null && (fp is! String ||
          !fingerprints.contains(fp.trim().toLowerCase()))) return true;
      final legacyPublicKey = values['publicKey'];
      final password = values['password'];
      if (legacyPublicKey != null && password != null &&
          legacyPublicKey != password) return true;
      final key = password ?? legacyPublicKey;
      if (key != null) {
        if (key is! String) return true;
        try {
          final normalized = key.trim().replaceAll('-', '+').replaceAll('_', '/');
          if (base64.decode(base64.normalize(normalized)).length != 32) return true;
        } catch (_) { return true; }
      }
      if (values['mldsa65Verify'] != null &&
          !_validMldsa65Verify(values['mldsa65Verify'])) return true;
      final shortId = values['shortId'];
      if (shortId != null && (shortId is! String || shortId.length > 16 ||
          shortId.trim().length.isOdd || shortId.trim().runes.any((r) =>
            !((r >= 48 && r <= 57) || (r >= 65 && r <= 70) ||
              (r >= 97 && r <= 102))))) return true;
      final spiderX = values['spiderX'];
      if (spiderX != null && (spiderX is! String || spiderX.length > 2048 ||
          !spiderX.startsWith('/') || spiderX.runes.any((r) => r < 32 || r == 127))) return true;
      if (values['show'] != null && values['show'] is! bool) return true;
      return false;
    }
    if (capability == 'WebSocket Host/Path and HTTP Headers') {
      return profile.headers.entries.any((entry) =>
              !_validHeaderName(entry.key) || !_validHeaderValue(entry.value) ||
              (entry.key.toLowerCase() == 'host' && !_host(entry.value))) ||
          (profile.wsPath != null &&
              (!profile.wsPath!.startsWith('/') || !_validHeaderValue(profile.wsPath!))) ||
          (profile.host != null && profile.headers.entries.any((entry) =>
              entry.key.toLowerCase() == 'host' &&
              entry.value.trim().toLowerCase() != profile.host!.trim().toLowerCase()));
    }
    if (capability == 'DNS Configuration/Substitution') {
      return profile.dnsServers.any((value) => !_validDnsServer(value)) ||
          (profile.dnsQueryStrategy != null &&
              !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}
                  .contains(profile.dnsQueryStrategy!.trim())) ||
          (profile.dnsClientIp != null &&
              InternetAddress.tryParse(profile.dnsClientIp!.trim()) == null) ||
          (profile.dnsTag != null &&
              (profile.dnsTag!.trim().isEmpty || profile.dnsTag!.length > 128 ||
               profile.dnsTag!.runes.any((r) => r < 32 || r == 127))) ||
          profile.dnsServerRules.any((rule) {
            final address = rule['address']?.toString() ?? '';
            final domains = rule['domains'];
            final expected = rule['expectedIPs'];
            final unexpected = rule['unexpectedIPs'];
            final strategy = rule['queryStrategy']?.toString();
            final clientIp = rule['clientIP']?.toString();
            final timeout = rule['timeoutMs'];
            final port = rule['port'];
            final tag = rule['tag']?.toString();
            return !_validDnsServer(address) ||
                domains is! List || domains.isEmpty ||
                domains.any((value) => !_validDnsDomainMatcher(value.toString())) ||
                (expected != null && (expected is! List ||
                    expected.any((value) => !_validDnsIpRange(value.toString())))) ||
                (unexpected != null && (unexpected is! List ||
                    unexpected.any((value) => !_validDnsIpRange(value.toString())))) ||
                (strategy != null &&
                    !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}.contains(strategy)) ||
                (clientIp != null && InternetAddress.tryParse(clientIp) == null) ||
                (timeout != null && (timeout is! int || timeout < 1 || timeout > 60000)) ||
                (port != null && (port is! int || port < 1 || port > 65535)) ||
                (tag != null && (tag.trim().isEmpty || tag.length > 128 ||
                    tag.runes.any((r) => r < 32 || r == 127))) ||
                const ['skipFallback', 'finalQuery', 'disableCache'].any(
                    (key) => rule.containsKey(key) && rule[key] is! bool);
          });
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
    }
    if (capability == 'Transport Compatibility') {
      return profile.transportNetwork != null &&
          !_supportedXrayTransports.contains(profile.transportNetwork!.trim().toLowerCase());
    }
    if (capability == 'Security Configuration') {
      return profile.securityMode != null &&
          !const {'none', 'tls', 'reality'}.contains(profile.securityMode!.trim().toLowerCase());
    }
    if (capability == 'Multiplexing Configuration') {
      final value = profile.muxConcurrency;
      return value != null && (value == 0 || value < -1 || value > 1024);
    }
    if (capability == 'Socket Options') {
      return (profile.tcpKeepAliveInterval != null &&
              (profile.tcpKeepAliveInterval! < 0 || profile.tcpKeepAliveInterval! > 86400)) ||
          (profile.tcpKeepAliveIdle != null &&
              (profile.tcpKeepAliveIdle! < 0 || profile.tcpKeepAliveIdle! > 86400));
    }
    if (capability == 'Network Interface Configuration') {
      final value = profile.networkInterface?.trim() ?? '';
      return value.isEmpty || value.length > 128 ||
          value.contains(RegExp(r'[\r\n\x00]'));
    }
    return false;
  }
  static const _supportedXrayTransports = <String>{
    'tcp', 'kcp', 'ws', 'http', 'domainsocket', 'quic', 'grpc',
    'httpupgrade', 'xhttp', 'splithttp',
  };
  static const _supportedXrayProxyProtocols = <String>{
    'vmess', 'vless', 'trojan', 'shadowsocks', 'socks',
  };

  static bool _eligibleProxy(Object? item) {
    const protocols = _supportedXrayProxyProtocols;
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
      transportNetwork: requested.transportNetwork,
      securityMode: requested.securityMode,
      networkInterface: requested.networkInterface,
      muxEnabled: requested.muxEnabled,
      muxConcurrency: requested.muxConcurrency,
      tcpFastOpen: requested.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle,
      extensionFields: requested.extensionFields,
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
    final requestedComponentIds =
        (result['kingConfigRequestedComponentIds'] as List? ?? <int>[])
            .map((value) => int.tryParse(value.toString()))
            .whereType<int>()
            .toSet()
          ..add(146);
    result['kingConfigRequestedComponentIds'] =
        requestedComponentIds.toList()..sort();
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
      // The named profile status describes whether its concrete preset
      // transforms were serialized. DPI compatibility is a separate
      // network-path capability and remains independently verifiable.
      final keys = baseProfile.requestedKeys
          .where((key) => key != 'DPI Compatibility');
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
    root['kingConfigRequestedComponentIds'] = profile.requestedComponentIds;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
    void applyDnsConfiguration() {
      if (!profile.hasDnsChanges) {
        mark('DNS Configuration/Substitution', notApplied);
        return;
      }
      final invalidDnsServers =
          profile.dnsServers.where((value) => !_validDnsServer(value)).toList();
      final invalidQueryStrategy = profile.dnsQueryStrategy != null &&
          !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}
              .contains(profile.dnsQueryStrategy!.trim());
      final invalidClientIp = profile.dnsClientIp != null &&
          InternetAddress.tryParse(profile.dnsClientIp!.trim()) == null;
      final invalidTag = profile.dnsTag != null &&
          (profile.dnsTag!.trim().isEmpty || profile.dnsTag!.length > 128 ||
           profile.dnsTag!.runes.any((r) => r < 32 || r == 127));
      const dnsRuleKeys = {
        'address', 'domains', 'expectedIPs', 'unexpectedIPs',
        'skipFallback', 'finalQuery', 'timeoutMs', 'port',
        'queryStrategy', 'clientIP', 'disableCache', 'tag',
      };
      final hasUnsupportedRuleFields = profile.dnsServerRules.any(
          (rule) => rule.keys.any((key) => !dnsRuleKeys.contains(key)));
      final invalidRules = profile.dnsServerRules.any((rule) {
        final address = rule['address']?.toString() ?? '';
        final domains = rule['domains'];
        final expected = rule['expectedIPs'];
        final unexpected = rule['unexpectedIPs'];
        final strategy = rule['queryStrategy']?.toString();
        final clientIp = rule['clientIP']?.toString();
        final timeout = rule['timeoutMs'];
        final port = rule['port'];
        final tag = rule['tag']?.toString();
        return !_validDnsServer(address) ||
            domains is! List || domains.isEmpty ||
            domains.any((value) => !_validDnsDomainMatcher(value.toString())) ||
            (expected != null && (expected is! List ||
                expected.any((value) => !_validDnsIpRange(value.toString())))) ||
            (unexpected != null && (unexpected is! List ||
                unexpected.any((value) => !_validDnsIpRange(value.toString())))) ||
            (strategy != null &&
                !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}.contains(strategy)) ||
            (clientIp != null && InternetAddress.tryParse(clientIp) == null) ||
            (timeout != null && (timeout is! int || timeout < 1 || timeout > 60000)) ||
            (port != null && (port is! int || port < 1 || port > 65535)) ||
            (tag != null && (tag.trim().isEmpty || tag.length > 128 ||
                tag.runes.any((r) => r < 32 || r == 127))) ||
            const ['skipFallback', 'finalQuery', 'disableCache'].any(
                (key) => rule.containsKey(key) && rule[key] is! bool);
      });
      if (invalidDnsServers.isNotEmpty || invalidQueryStrategy ||
          invalidClientIp || invalidTag || invalidRules) {
        mark('DNS Configuration/Substitution', invalid,
            'Invalid DNS resolver, query strategy, client IP, tag, or scoped DNS rule; no DNS changes were applied');
        return;
      }
      final dns = _m(root['dns']);
      if (profile.dnsQueryStrategy != null) {
        dns['queryStrategy'] = profile.dnsQueryStrategy!.trim();
      }
      if (profile.dnsClientIp != null) dns['clientIp'] = profile.dnsClientIp!.trim();
      if (profile.dnsTag != null) dns['tag'] = profile.dnsTag!.trim();
      if (profile.dnsDisableCache != null) {
        dns['disableCache'] = profile.dnsDisableCache;
      }
      if (profile.dnsDisableFallback != null) {
        dns['disableFallback'] = profile.dnsDisableFallback;
      }
      if (profile.dnsDisableFallbackIfMatch != null) {
        dns['disableFallbackIfMatch'] = profile.dnsDisableFallbackIfMatch;
      }
      if (profile.dnsEnableParallelQuery != null) {
        dns['enableParallelQuery'] = profile.dnsEnableParallelQuery;
      }
      if (profile.dnsUseSystemHosts != null) {
        dns['useSystemHosts'] = profile.dnsUseSystemHosts;
      }
      final malformedServeExpiredTtl = profile.dnsServeExpiredTtl != null &&
          (profile.dnsServeExpiredTtl! < 0 || profile.dnsServeExpiredTtl! > 604800);
      final staleCacheConflict = profile.dnsDisableCache == true &&
          (profile.dnsServeStale == true ||
           (profile.dnsServeExpiredTtl != null && profile.dnsServeExpiredTtl! > 0));
      final ttlWithoutStale = profile.dnsServeExpiredTtl != null &&
          profile.dnsServeExpiredTtl! > 0 && profile.dnsServeStale != true;
      if (malformedServeExpiredTtl || staleCacheConflict || ttlWithoutStale) {
        mark('DNS Configuration/Substitution', invalid,
            'serveExpiredTTL must be 0..604800, requires serveStale=true, and cannot be used while DNS cache is disabled');
        return;
      }
      if (profile.dnsServeStale != null) {
        dns['serveStale'] = profile.dnsServeStale;
      }
      if (profile.dnsServeExpiredTtl != null) {
        dns['serveExpiredTTL'] = profile.dnsServeExpiredTtl;
      }
      final existing = _l(dns['servers']);
      final servers = profile.replaceDnsServers
          ? <dynamic>[] : List<dynamic>.from(existing);
      final existingStrings = servers.whereType<String>()
          .map((value) => value.trim().toLowerCase()).toSet();
      for (final server in profile.dnsServers) {
        final normalized = server.trim();
        if (existingStrings.add(normalized.toLowerCase())) servers.add(normalized);
      }
      for (final rule in profile.dnsServerRules) {
        final normalized = <String, dynamic>{
          for (final entry in rule.entries)
            if (dnsRuleKeys.contains(entry.key))
              entry.key: KingConfigTransformationProfile._cloneJsonValue(entry.value),
        };
        normalized['address'] = normalized['address'].toString().trim();
        normalized['domains'] = (normalized['domains'] as List)
            .map((value) => value.toString().trim()).toList();
        for (final key in const ['expectedIPs', 'unexpectedIPs']) {
          if (normalized[key] is List) {
            normalized[key] = (normalized[key] as List)
                .map((value) => value.toString().trim()).toList();
          }
        }
        if (normalized['clientIP'] is String) {
          normalized['clientIP'] = (normalized['clientIP'] as String).trim();
        }
        if (normalized['tag'] is String) {
          normalized['tag'] = (normalized['tag'] as String).trim();
        }
        final duplicate = servers.whereType<Map>().any(
            (server) => jsonEncode(server) == jsonEncode(normalized));
        if (!duplicate) servers.add(normalized);
      }
      if (profile.dnsServers.isNotEmpty || profile.dnsServerRules.isNotEmpty ||
          profile.replaceDnsServers) {
        dns['servers'] = servers;
      }
      root['dns'] = dns;
      mark('DNS Configuration/Substitution',
          hasUnsupportedRuleFields ? degraded : applied,
          hasUnsupportedRuleFields
              ? 'Recognized DNS settings applied; unknown scoped-rule keys were preserved in the saved profile but not sent to Xray'
              : 'Validated Xray DNS policy applied; existing resolvers and unrelated DNS fields preserved');
    }

    String aggregateStatus(List<String> keys) =>
        _aggregateFamilyStatuses(keys.map(
          (key) => report[key]?['status'] ?? notApplied,
        ));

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
    root.remove('kingConfigVerificationOutboundIndex');
    if (outboundIndex >= 0) {
      // Bind runtime observations to the exact outbound transformed above;
      // matching by protocol alone is ambiguous when sidecar proxies exist.
      root['kingConfigVerificationOutboundIndex'] = outboundIndex;
    }
    if (outbound == null) {
      // DNS is a root-level Xray setting, not a proxy-outbound transform.
      // Keep it independently usable in direct-only / DNS-only configs.
      for (final key in profile.requestedKeys) {
        if (key != 'DNS Configuration/Substitution') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
                  ? 'Malformed owner input; rejected before adapter capability checks'
                  : 'No compatible proxy outbound');
        }
      }
      applyDnsConfiguration();
      final roundTripOk = _jsonRoundTripPreserves(root);
      mark('Config Round-trip', roundTripOk ? applied : invalid,
          roundTripOk
              ? 'Complete JSON tree survived encode/decode without field loss or type changes'
              : 'JSON encode/decode changed or rejected part of the configuration tree');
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
    var network = (stream['network']?.toString() ?? 'tcp').toLowerCase();
    var security = (stream['security']?.toString() ?? 'none').toLowerCase();
    var tlsMode = security == 'tls';
    var realityMode = security == 'reality';
    final tls = _m(stream['tlsSettings']);
    final reality = _m(stream['realitySettings']);
    var streamChanged = false;
    var outboundChanged = false;

    if (profile.transportNetwork != null) {
      final requested = profile.transportNetwork!.trim().toLowerCase();
      if (!_supportedXrayTransports.contains(requested)) {
        mark('Transport Compatibility', invalid, 'Unsupported Xray transport network');
      } else {
        stream['network'] = requested;
        network = requested;
        streamChanged = true;
        mark('Transport Compatibility', applied,
            'Selected Xray transport network serialized; existing transport settings preserved');
      }
    } else {
      mark('Transport Compatibility', notApplied);
    }

    if (profile.securityMode != null) {
      final requested = profile.securityMode!.trim().toLowerCase();
      if (!const {'none', 'tls', 'reality'}.contains(requested)) {
        mark('Security Configuration', invalid, 'Security mode must be none, tls, or reality');
      } else if (requested == 'tls' &&
          tls.isEmpty && profile.sni == null && profile.fingerprint == null &&
          profile.alpn.isEmpty && profile.echConfigList == null &&
          profile.tlsParameters.isEmpty) {
        mark('Security Configuration', unsupported,
            'TLS mode requires existing TLS settings or explicit TLS parameters');
      } else if (requested == 'reality' &&
          reality.isEmpty && profile.realityParameters.isEmpty) {
        mark('Security Configuration', unsupported,
            'REALITY mode requires existing REALITY settings or explicit REALITY parameters');
      } else {
        stream['security'] = requested;
        security = requested;
        tlsMode = security == 'tls';
        realityMode = security == 'reality';
        streamChanged = true;
        mark('Security Configuration', applied,
            'Explicit security mode serialized without deleting preserved TLS/REALITY settings');
      }
    } else {
      mark('Security Configuration', notApplied);
    }

    if (profile.muxEnabled != null || profile.muxConcurrency != null) {
      final concurrency = profile.muxConcurrency;
      if (concurrency != null &&
          (concurrency == 0 || concurrency < -1 || concurrency > 1024)) {
        mark('Multiplexing Configuration', invalid,
            'Mux concurrency must be -1 or between 1 and 1024');
      } else {
        final mux = _m(outbound['mux']);
        if (profile.muxEnabled != null) mux['enabled'] = profile.muxEnabled;
        if (concurrency != null) mux['concurrency'] = concurrency;
        outbound['mux'] = mux;
        outboundChanged = true;
        mark('Multiplexing Configuration', applied,
            'Explicit Xray outbound mux settings applied while preserving other mux fields');
      }
    } else {
      mark('Multiplexing Configuration', notApplied);
    }

    final socketOptionsRequested = profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null || profile.tcpKeepAliveIdle != null;
    final networkInterfaceRequested = profile.networkInterface != null;
    if (socketOptionsRequested || networkInterfaceRequested) {
      final invalidTcpOptions =
          (profile.tcpKeepAliveInterval != null &&
              (profile.tcpKeepAliveInterval! < 0 || profile.tcpKeepAliveInterval! > 86400)) ||
          (profile.tcpKeepAliveIdle != null &&
              (profile.tcpKeepAliveIdle! < 0 || profile.tcpKeepAliveIdle! > 86400));
      final interfaceName = profile.networkInterface?.trim() ?? '';
      final invalidInterface = networkInterfaceRequested &&
          (interfaceName.isEmpty || interfaceName.length > 128 ||
           interfaceName.contains(RegExp(r'[\r\n\x00]')));
      if (invalidTcpOptions || invalidInterface) {
        mark('Socket Options',
            invalidTcpOptions ? invalid : notApplied,
            invalidTcpOptions ? 'TCP keepalive values must be between 0 and 86400 seconds' : '');
        mark('Network Interface Configuration',
            invalidInterface ? invalid : notApplied,
            invalidInterface ? 'Interface name is empty, too long, or contains control characters' : '');
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (networkInterfaceRequested) {
          sockopt['interface'] = interfaceName;
          mark('Network Interface Configuration', applied,
              'Explicit interface binding serialized into Xray sockopt');
        } else {
          mark('Network Interface Configuration', notApplied);
        }
        if (socketOptionsRequested) {
          mark('Socket Options', applied,
              'Supported TCP Fast Open/keepalive sockopt values serialized');
        } else {
          mark('Socket Options', notApplied);
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
      }
    } else {
      mark('Socket Options', notApplied);
      mark('Network Interface Configuration', notApplied);
    }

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
        profile.ipRangeLimit >= 1;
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
              'Consumed ${rangePage.length} CIDR entries; ${rangePage.toSet().length} unique addresses in this page; cursor $nextOffset/$rangeTotal');
          // Expose a durable continuation contract to the profile owner.
          // The caller can persist nextCursor into ipRangeCursor before the
          // next page; the metadata remains in the diagnostic report and is
          // stripped before the config is handed to Xray.
          report['IP Range'] = <String, String>{
            ...report['IP Range']!,
            'startCursor': rangeOffset.toString(),
            'nextCursor': nextOffset.toString(),
            'totalAddresses': rangeTotal.toString(),
            // pageSize counts source CIDR entries, including overlaps, so
            // nextCursor always advances in the same coordinate system.
            'pageSize': rangePage.length.toString(),
            'uniqueAddressesInPage': rangePage.toSet().length.toString(),
            'exhausted': (nextOffset >= rangeTotal).toString(),
          };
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
        final unsupportedKeys = supplied.keys
            .where((key) => !keys.contains(key)).toList()..sort();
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
        if (recognized.isEmpty) {
          mark('TLS/Certificate Security Parameters',
              unsupportedKeys.isEmpty ? invalid : unsupported,
              unsupportedKeys.isEmpty
                  ? 'No recognized TLS parameters were supplied'
                  : 'Preserved but did not apply unrecognized TLS parameters: ' + unsupportedKeys.join(', '));
        } else if (!_validTlsOverrides(recognized, tls)) {
          mark('TLS/Certificate Security Parameters', invalid,
              'Recognized TLS values do not match the selected Xray TLS schema');
        } else {
          if (tls['echConfigList'] != null && tls['minVersion'] == null) {
            tls['minVersion'] = '1.3';
          }
          tls.addAll(recognized);
          stream['tlsSettings'] = tls;
          streamChanged = true;
          mark('TLS/Certificate Security Parameters',
              unsupportedKeys.isEmpty ? applied : degraded,
              unsupportedKeys.isEmpty
                  ? 'Validated TLS parameters applied'
                  : 'Recognized TLS parameters applied; unrecognized fields preserved but not applied: ' + unsupportedKeys.join(', '));
        }
      }
    } else { mark('TLS/Certificate Security Parameters', notApplied); }

    if (profile.realityParameters.isNotEmpty) {
      const keys = {
        'serverName', 'fingerprint', 'publicKey', 'password',
        'shortId', 'spiderX', 'show', 'mldsa65Verify',
      };
      final supplied = Map<String, dynamic>.from(profile.realityParameters);
      final unsupportedKeys = supplied.keys
          .where((key) => !keys.contains(key)).toList()..sort();
      final recognized = Map<String, dynamic>.fromEntries(
          supplied.entries.where((entry) => keys.contains(entry.key)));
      for (final key in const {
        'serverName', 'fingerprint', 'publicKey', 'password',
        'shortId', 'spiderX', 'mldsa65Verify',
      }) {
        final value = recognized[key];
        if (value is String) {
          recognized[key] = key == 'fingerprint'
              ? value.trim().toLowerCase() : value.trim();
        }
      }
      final conflictingSni = profile.sni != null &&
          recognized['serverName'] is String &&
          (recognized['serverName'] as String).toLowerCase() !=
              profile.sni!.trim().toLowerCase();
      final conflictingFingerprint = profile.fingerprint != null &&
          recognized['fingerprint'] is String &&
          (recognized['fingerprint'] as String).toLowerCase() !=
              profile.fingerprint!.trim().toLowerCase();
      if (!realityMode) {
        mark('REALITY Parameters', unsupported);
        if (profile.sni == null && supplied.containsKey('serverName')) {
          mark('SNI Configuration', unsupported,
              'REALITY serverName requires a REALITY outbound');
        }
        if (profile.fingerprint == null && supplied.containsKey('fingerprint')) {
          mark('TLS Fingerprint', unsupported,
              'REALITY fingerprint requires a REALITY outbound');
        }
      } else if (recognized.isEmpty && unsupportedKeys.isNotEmpty) {
        mark('REALITY Parameters', unsupported,
            'Preserved but did not apply unrecognized REALITY parameters: ' + unsupportedKeys.join(', '));
      } else if (recognized.isEmpty || conflictingSni || conflictingFingerprint ||
          !_validRealityOverrides(recognized, reality)) {
        const detail = 'Recognized REALITY identity, public key, shortId, fingerprint, and typed fields must be valid and must not conflict with separate SNI/fingerprint overrides';
        mark('REALITY Parameters', invalid, detail);
        if (recognized.containsKey('serverName')) {
          mark('SNI Configuration', invalid, detail);
        }
        if (recognized.containsKey('fingerprint')) {
          mark('TLS Fingerprint', invalid, detail);
        }
      } else {
        reality.addAll(recognized);
        stream['realitySettings'] = reality;
        streamChanged = true;
        mark('REALITY Parameters',
            unsupportedKeys.isEmpty ? applied : degraded,
            unsupportedKeys.isEmpty
                ? 'Validated REALITY parameters applied'
                : 'Recognized REALITY parameters applied; unrecognized fields preserved but not applied: ' + unsupportedKeys.join(', '));
        if (recognized.containsKey('serverName')) {
          mark('SNI Configuration', applied,
              'REALITY serverName serialized as the selected SNI identity');
        }
        if (recognized.containsKey('fingerprint')) {
          mark('TLS Fingerprint', applied,
              'REALITY fingerprint serialized as the selected TLS fingerprint');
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

    applyDnsConfiguration();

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
          final existingFragment = existingHelper.isEmpty
              ? <String, dynamic>{}
              : _m(_m(existingHelper.first['settings'])['fragment']);
          // Fragment helpers are also created by the existing NPV pipeline
          // with tags such as `frag-out` / `king-frag-out-*`. Their tag is
          // not a capability signal: validate the referenced outbound and
          // its exact fragment tuple, while preserving the original route.
          final alreadyApplied = existingHelper.isNotEmpty &&
              existingHelper.first['protocol'] == 'freedom' &&
              existingFragment['packets'] == fragment['packets'] &&
              existingFragment['length']?.toString() == fragment['length'] &&
              existingFragment['interval']?.toString() == fragment['interval'];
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
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else if (profile.transportNetwork != null &&
          !_supportedXrayTransports.contains(profile.transportNetwork!.trim().toLowerCase())) {
        // Preserve the INVALID state recorded for the explicit network change.
      } else {
        mark('Transport Compatibility', requestedTransport == network
            ? (profile.transportNetwork != null ? applied : supported)
            : unsupported,
            requestedTransport == network
                ? 'Requested transport matches the serialized outbound transport'
                : 'Requested ' + requestedTransport + ' but outbound is configured for ' + network);
      }
    } else if (profile.transportNetwork == null) {
      mark('Transport Compatibility', notApplied);
    }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        mark('Protocol Compatibility', requestedProtocol == actualProtocol
            ? supported : unsupported,
            requestedProtocol == actualProtocol
                ? 'Requested protocol matches the serialized outbound protocol'
                : 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol);
      }
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', notApplied,
          'Profile label is preserved as metadata only; no named runtime preset is bound to the active Xray variant');
    } else { mark('Traffic Transformation Profile', notApplied); }
    if (profile.extensionFields.isNotEmpty) {
      final keys = profile.extensionFields.keys.toList()..sort();
      mark('Unknown Profile Extensions', unsupported,
          'Unknown profile fields are preserved for round-trip but are not injected into Xray: ' + keys.join(', '));
    } else {
      mark('Unknown Profile Extensions', notApplied);
    }

    final roundTripOk = _jsonRoundTripPreserves(root);
    mark('Config Round-trip', roundTripOk ? applied : invalid,
        roundTripOk
            ? 'Complete JSON tree survived encode/decode without field loss or type changes'
            : 'JSON encode/decode changed or rejected part of the configuration tree');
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
    final dpiTransformDegraded = dpiStates.contains(degraded);
    mark('DPI Compatibility',
        !dpiRelevantRequested ? notApplied :
        dpiTransformInvalid ? invalid :
        dpiTransformUnsupported ? unsupported :
        dpiTransformDegraded ? degraded :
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

  /// Resolve the exact configured TLS/REALITY identity to which runtime
  /// observations must be compared. Evidence supplied by a caller is not
  /// sufficient unless it matches the serialized config being verified.
  static Map<String, dynamic> _runtimeVerificationContext(Map config) {
    final outbounds = _l(config['outbounds']);
    final rawIndex = config['kingConfigVerificationOutboundIndex'];
    late final int index;
    if (config.containsKey('kingConfigVerificationOutboundIndex')) {
      // A stale or corrupted explicit binding must fail closed; never fall
      // back to a different proxy and accidentally verify the wrong session.
      if (rawIndex is! int || rawIndex < 0 || rawIndex >= outbounds.length ||
          !_eligibleProxy(outbounds[rawIndex])) {
        return <String, dynamic>{};
      }
      index = rawIndex;
    } else {
      index = _proxyIndex(outbounds, null);
    }
    if (index < 0) return <String, dynamic>{};
    final outbound = _m(outbounds[index]);
    final stream = _m(outbound['streamSettings']);
    final security = (stream['security']?.toString() ?? 'none').toLowerCase();
    final tls = _m(stream['tlsSettings']);
    final reality = _m(stream['realitySettings']);
    return <String, dynamic>{
      'security': security,
      'tls': tls,
      'reality': reality,
      'identity': security == 'reality' ? reality : tls,
    };
  }

  /// Upgrades only explicitly named, already serialized capabilities after
  /// caller-supplied runtime evidence proves bidirectional tunneled traffic.
  /// This method never performs a network test and never manufactures evidence.
  /// Fails closed until evidence is issued by an authenticated native tunnel
  /// telemetry source bound to this exact connection session and outbound.
  ///
  /// The current Android service exposes no authenticated byte counters,
  /// handshake observations, or session-bound evidence channel. A caller-
  /// supplied Map is therefore untrusted input, not runtime proof. Keep this
  /// compatibility entry point, but never promote a capability to VERIFIED.
  static Map<String, dynamic> withRuntimeVerificationEvidence(
    Map config,
    Map<String, dynamic> evidence,
  ) {
    final result = clone(config);
    final report = _m(result['kingConfigTransformationReport']);
    final supplied = evidence['verifiedCapabilities'];
    final rejected = <String>[];
    if (supplied is List) {
      rejected.addAll(supplied.whereType<String>().toSet());
      rejected.sort();
    }
    _downgradeUntrustedVerifiedStatuses(report);
    _recomputeUntrustedAggregates(result, report);
    report['Runtime Verification'] = <String, String>{
      'status': unsupported,
      if (rejected.isNotEmpty) 'rejectedCapabilities': rejected.join(','),
      'detail': 'Caller-supplied evidence is untrusted; authenticated native tunnel telemetry bound to this session is not available',
    };
    // Do not preserve a previously injected verification envelope. It is not
    // authoritative and must never be replayed as evidence for another run.
    result.remove('kingConfigRuntimeVerification');
    result['kingConfigTransformationReport'] = report;
    return result;
  }

  static const Map<String, String> capabilityReportAliases = {
    // Historical/user-facing spellings retained for saved reports and clients.
    'Config round-trip': 'Config Round-trip',
    'TLS Fingerprint validation': 'TLS Fingerprint Validation',
    'Domain Forgery / Domain Configuration': 'Domain Forgery/Configuration',
    'Host Forgery': 'Host Forgery/Configuration',
    'SNI Forgery': 'SNI Configuration',
    'DNS Configuration': 'DNS Configuration/Substitution',
    'TLS Fingerprint Forgery': 'TLS Fingerprint',
    'Certificate/Security Parameters': 'Certificate/Security Parameters',
    'Certificate and Security Parameters': 'Certificate/Security Parameters',
    'REALITY compatibility': 'REALITY Compatibility',
    'Fragment preservation': 'Fragment Preservation',
    'Header preservation': 'Header Preservation',
    // Complete public vocabulary aliases. Canonical report keys remain intact.
    'IP Forgery': 'IP Forgery / IP Configuration',
    'IP Configuration': 'IP/Domain Configuration',
    'IP Pool Configuration': 'IP Pool',
    'IP Range Configuration': 'IP Range',
    'Port Forgery': 'Port Configuration',
    'CDN and Endpoint Configuration': 'CDN/Endpoint Configuration',
    'TLS Fingerprint Profiles': 'TLS Fingerprint',
    'ALPN Selection': 'ALPN Serialization',
    'ECH Configuration': 'ECH Preservation',
    'TLS Handshake': 'TLS Handshake Configuration',
    'SNI and Host Transformation': 'SNI/Host Transformation',
    'Header Transformation': 'Header Configuration',
    'WebSocket Host and Path': 'WebSocket Host/Path',
    'HTTP Host and Header Parameters': 'HTTP Host/Header Parameters',
    'Fragment Configuration': 'Fragmentation Configuration',
    'REALITY Parameters Compatibility': 'REALITY Compatibility',
  };

  /// Returns a compatibility-complete view without inventing success states.
  /// Missing aliases inherit their source adapter result; absent capabilities
  /// remain NOT_APPLIED. Imported VERIFIED labels are never trusted.
  /// Report JSON is caller-controlled data, not proof of a live tunnel.
  /// Until native telemetry is authenticated and bound to a connection session,
  /// all imported VERIFIED labels must be downgraded before aliases are copied.
  static void _downgradeUntrustedVerifiedStatuses(
    Map<String, dynamic> report,
  ) {
    const recognizedStatuses = {
      applied,
      verified,
      supported,
      unsupported,
      invalid,
      notApplied,
      pending,
      degraded,
      experimental,
      deprecated,
      requiresRestart,
      validationFailed,
    };
    for (final entry in report.entries.toList(growable: false)) {
      if (entry.value is! Map) {
        report[entry.key] = <String, dynamic>{
          'status': invalid,
          'detail': 'Malformed capability report entry; expected an object',
        };
        continue;
      }
      final value = _m(entry.value);
      final rawStatus = value['status'];
      if (rawStatus is! String || !recognizedStatuses.contains(rawStatus)) {
        value['status'] = invalid;
        value['detail'] = [
          if (value['detail'] != null) value['detail'].toString(),
          'Unknown or malformed capability status rejected',
        ].join('; ');
        report[entry.key] = value;
        continue;
      }
      if (rawStatus != verified) continue;
      value['status'] = applied;
      value['detail'] = [
        if (value['detail'] != null) value['detail'].toString(),
        'Runtime verification discarded: no authenticated native evidence source',
      ].join('; ');
      report[entry.key] = value;
    }
  }

  /// Rebuilds the engine aggregate after imported VERIFIED labels are
  /// downgraded. The requested-key list is advisory only; missing report
  /// entries count as NOT_APPLIED and can never improve the aggregate.
  static void _recomputeUntrustedAggregates(
    Map config,
    Map<String, dynamic> report,
  ) {
    final requested = config['kingConfigRequestedCapabilities'];
    if (requested is! List) return;
    final keys = requested.whereType<String>().toSet();
    if (keys.isEmpty) return;
    final states = <String>[];
    for (final key in keys) {
      final value = report[key];
      final status = value is Map ? value['status'] : null;
      states.add(status is String ? status : notApplied);
    }
    report['Config Forgery Engine'] = <String, String>{
      'status': _aggregateStatuses(states, ignoreNotApplied: false),
      'detail': 'Recomputed after untrusted VERIFIED claims were downgraded',
    };
  }

  static Map<String, dynamic> reportFrom(Map config) {
    final rawReport = config['kingConfigTransformationReport'];
    // Report inspection is a read operation. Deep-clone the nested report
    // before normalizing untrusted VERIFIED labels or expanding aliases;
    // _m() alone would only copy the outer map and mutate the caller's data.
    final report = rawReport is Map
        ? clone(rawReport)
        : <String, dynamic>{};
    if (report.isEmpty) return report;
    _downgradeUntrustedVerifiedStatuses(report);
    _recomputeUntrustedAggregates(config, report);
    for (final entry in capabilityReportAliases.entries) {
      if (report.containsKey(entry.key)) continue;
      final source = report[entry.value];
      // Aliases are independent snapshots: mutating one display entry
      // must not silently rewrite its canonical adapter evidence.
      report[entry.key] = source is Map
          ? clone(source)
          : <String, String>{'status': notApplied};
    }
    return report;
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, transportNetwork,
      securityMode, networkInterface;
  final bool? muxEnabled, tcpFastOpen;
  final int? muxConcurrency, tcpKeepAliveInterval, tcpKeepAliveIdle;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final List<Map<String, dynamic>> dnsServerRules;
  final String? dnsQueryStrategy, dnsClientIp, dnsTag;
  final bool? dnsDisableCache, dnsDisableFallback,
      dnsDisableFallbackIfMatch, dnsEnableParallelQuery, dnsUseSystemHosts,
      dnsServeStale;
  final int? dnsServeExpiredTtl;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.dnsServerRules = const [],
    this.dnsQueryStrategy, this.dnsClientIp, this.dnsTag,
    this.dnsDisableCache, this.dnsDisableFallback,
    this.dnsDisableFallbackIfMatch, this.dnsEnableParallelQuery,
    this.dnsUseSystemHosts, this.dnsServeStale, this.dnsServeExpiredTtl,
    this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.transportNetwork, this.securityMode, this.networkInterface,
    this.muxEnabled, this.muxConcurrency, this.tcpFastOpen,
    this.tcpKeepAliveInterval, this.tcpKeepAliveIdle,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  /// Profiles are persisted as JSON. Deep-copy nested maps/lists at every
  /// serialization boundary so callers cannot mutate saved owner settings
  /// through a shared nested reference.
  static dynamic _cloneJsonValue(Object? value) {
    if (value is Map) return _cloneJsonMap(value);
    if (value is List) return value.map(_cloneJsonValue).toList();
    return value;
  }

  static Map<String, dynamic> _cloneJsonMap(Map source) => {
    for (final entry in source.entries)
      entry.key.toString(): _cloneJsonValue(entry.value),
  };

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? _cloneJsonMap(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    const knownProfileKeys = <String>{
      'endpointAddress', 'endpointPort', 'selectedIp', 'ipPool', 'ipRanges',
      'ipRangeOffset', 'ipRangeLimit', 'ipRangeCursor', 'domainPool', 'host',
      'sni', 'fingerprint', 'alpn', 'echConfigList', 'tlsParameters',
      'realityParameters', 'headers', 'wsPath', 'dnsServers',
      'dnsServerRules', 'dnsQueryStrategy', 'dnsClientIp', 'dnsTag',
      'dnsDisableCache', 'dnsDisableFallback', 'dnsDisableFallbackIfMatch',
      'dnsEnableParallelQuery', 'dnsUseSystemHosts',
      'dnsServeStale', 'dnsServeExpiredTtl',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'transportProfile', 'protocolProfile',
      'trafficProfile', 'transportNetwork', 'securityMode',
      'networkInterface', 'muxEnabled', 'muxConcurrency', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle',
    };
    final extensions = _cloneJsonMap(Map.fromEntries(
      value.entries.where(
        (entry) => !knownProfileKeys.contains(entry.key.toString()),
      ).map((entry) => MapEntry<String, dynamic>(entry.key.toString(), entry.value)),
    ));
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
      dnsServerRules: value['dnsServerRules'] is List
          ? (value['dnsServerRules'] as List)
              .whereType<Map>()
              .map((item) => _cloneJsonMap(item))
              .toList()
          : const [],
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      dnsClientIp: value['dnsClientIp']?.toString(),
      dnsTag: value['dnsTag']?.toString(),
      dnsDisableCache: value['dnsDisableCache'] is bool
          ? value['dnsDisableCache'] as bool : null,
      dnsDisableFallback: value['dnsDisableFallback'] is bool
          ? value['dnsDisableFallback'] as bool : null,
      dnsDisableFallbackIfMatch: value['dnsDisableFallbackIfMatch'] is bool
          ? value['dnsDisableFallbackIfMatch'] as bool : null,
      dnsEnableParallelQuery: value['dnsEnableParallelQuery'] is bool
          ? value['dnsEnableParallelQuery'] as bool : null,
      dnsUseSystemHosts: value['dnsUseSystemHosts'] is bool
          ? value['dnsUseSystemHosts'] as bool : null,
      dnsServeStale: value['dnsServeStale'] is bool
          ? value['dnsServeStale'] as bool : null,
      dnsServeExpiredTtl: value['dnsServeExpiredTtl'] == null
          ? null : (int.tryParse(value['dnsServeExpiredTtl'].toString()) ?? -1),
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
      transportNetwork: value['transportNetwork']?.toString(),
      securityMode: value['securityMode']?.toString(),
      networkInterface: value['networkInterface']?.toString(),
      muxEnabled: value['muxEnabled'] is bool ? value['muxEnabled'] as bool : null,
      muxConcurrency: value['muxConcurrency'] == null
          ? null : (int.tryParse(value['muxConcurrency'].toString()) ?? 0),
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] == null
          ? null : (int.tryParse(value['tcpKeepAliveInterval'].toString()) ?? -1),
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] == null
          ? null : (int.tryParse(value['tcpKeepAliveIdle'].toString()) ?? -1),
      extensionFields: extensions,
    );
  }

  static Map<String, dynamic> _safeTlsParameters(Map<String, dynamic> source) {
    // Owner-provided TLS fields survive profile round-trips. The profile is
    // stored with FlutterSecureStorage; unsupported secret/extension fields
    // remain visible to strict schema validation and are never applied blindly.
    return _cloneJsonMap(source);
  }

  static Map<String, dynamic> _safeRealityParameters(Map<String, dynamic> source) {
    // Preserve the complete REALITY profile, including owner credentials and
    // future fields. _validRealityOverrides remains the execution allow-list.
    return _cloneJsonMap(source);
  }

  static Map<String, String> _safeHeaders(Map<String, String> source) {
    // Header names and values are validated at the application boundary.
    // Authentication, cookies and provider-specific headers are legitimate
    // transport inputs; silently stripping them here breaks config round-trip
    // and makes the saved profile differ from the owner's explicit request.
    return Map<String, String>.from(source);
  }

  Map<String, dynamic> toJson() => {
    // Spread first: canonical known fields always win over extension collisions.
    ..._cloneJsonMap(extensionFields),
    'endpointAddress': endpointAddress,
    'endpointPort': endpointPortRaw ?? endpointPort,
    'selectedIp': selectedIp,
    'ipPool': List<String>.from(ipPool),
    'ipRanges': List<String>.from(ipRanges),
    'ipRangeOffset': ipRangeOffset,
    'ipRangeLimit': ipRangeLimit,
    'ipRangeCursor': ipRangeCursor,
    'domainPool': List<String>.from(domainPool),
    'host': host,
    'sni': sni,
    'fingerprint': fingerprint,
    'alpn': List<String>.from(alpn),
    'echConfigList': echConfigList,
    'tlsParameters': _safeTlsParameters(tlsParameters),
    'realityParameters': _safeRealityParameters(realityParameters),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'dnsServerRules': dnsServerRules.map(KingConfigTransformationProfile._cloneJsonMap).toList(),
    'dnsQueryStrategy': dnsQueryStrategy,
    'dnsClientIp': dnsClientIp,
    'dnsTag': dnsTag,
    'dnsDisableCache': dnsDisableCache,
    'dnsDisableFallback': dnsDisableFallback,
    'dnsDisableFallbackIfMatch': dnsDisableFallbackIfMatch,
    'dnsEnableParallelQuery': dnsEnableParallelQuery,
    'dnsUseSystemHosts': dnsUseSystemHosts,
    'dnsServeStale': dnsServeStale,
    'dnsServeExpiredTtl': dnsServeExpiredTtl,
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
    'transportNetwork': transportNetwork,
    'securityMode': securityMode,
    'networkInterface': networkInterface,
    'muxEnabled': muxEnabled,
    'muxConcurrency': muxConcurrency,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  /// Exact component-level request inventory. Family adapters are shared,
  /// but a request for one field must never mark every sibling component as
  /// requested/applied in the 190-row report.
  List<int> get requestedComponentIds {
    final ids = <int>{};
    bool hasHeader(String name) => headers.keys.any(
      (key) => key.toLowerCase() == name.toLowerCase(),
    );
    bool hasIp(Iterable<String> values, InternetAddressType type) =>
        values.any((value) =>
            InternetAddress.tryParse(value.trim())?.type == type);
    final endpointValues = <String>[
      if (endpointAddress != null) endpointAddress!,
      if (selectedIp != null) selectedIp!,
      ...ipPool,
    ];
    if (tlsParameters.containsKey('cipherSuites')) ids.add(8);
    if (endpointAddress != null) {
      ids.addAll(const [11, 23]);
      if (InternetAddress.tryParse(endpointAddress!) != null) ids.add(12);
    }
    if (selectedIp != null) { ids.add(12); ids.add(19); ids.add(23); }
    if (hasIp(endpointValues, InternetAddressType.IPv4)) ids.add(13);
    if (hasIp(endpointValues, InternetAddressType.IPv6)) ids.add(14);
    if (ipPool.isNotEmpty) ids.add(16);
    if (ipRanges.isNotEmpty) ids.add(17);
    if (endpointPort != null || endpointPortRaw != null ||
        cdnEndpointPort != null || cdnEndpointPortRaw != null) {
      ids.addAll(const [26, 27, 30]);
    }
    if (host != null) ids.addAll(const [41, 47, 53, 157]);
    if (host != null || hasHeader('host')) ids.add(42);
    if (domainPool.isNotEmpty) {
      ids.addAll(const [43, 55]);
      if (domainPool.any((value) => value.trim().split('.').length > 2)) {
        ids.add(44);
      }
    }
    if (wsPath != null) ids.add(49);
    if (headers.isNotEmpty) ids.addAll(const [52, 97]);
    if (hasHeader('user-agent')) ids.add(98);
    if (hasHeader('accept')) ids.add(99);
    if (hasHeader('accept-encoding')) ids.add(100);
    if (hasHeader('accept-language')) ids.add(101);
    if (hasHeader('cache-control')) ids.add(102);
    if (hasHeader('connection')) ids.add(103);
    if (hasHeader('content-type')) ids.add(104);
    if ((host != null && hasHeader('host')) ||
        (headers.containsKey('Host') && host != null)) ids.add(106);
    if (sni != null || realityParameters.containsKey('serverName')) {
      ids.addAll(const [45, 85]);
    }
    if (fingerprint != null ||
        realityParameters.containsKey('fingerprint')) ids.add(76);
    if (alpn.isNotEmpty) ids.add(84);
    if (echConfigList != null) ids.add(86);
    if (tlsParameters.containsKey('minVersion') ||
        tlsParameters.containsKey('maxVersion')) {
      ids.add(71);
      final versions = [
        tlsParameters['minVersion']?.toString(),
        tlsParameters['maxVersion']?.toString(),
      ];
      if (versions.contains('1.2')) ids.add(72);
      if (versions.contains('1.3')) ids.add(73);
    }
    if (tlsParameters['enableSessionResumption'] != null) ids.add(87);
    if (tlsParameters.containsKey('pinnedPeerCertSha256') ||
        tlsParameters.containsKey('verifyPeerCertByName')) ids.add(89);
    if (dnsServers.isNotEmpty || replaceDnsServers) {
      ids.add(56);
      final schemes = dnsServers.map((value) =>
          Uri.tryParse(value.trim())?.scheme.toLowerCase() ?? '').toSet();
      if (schemes.contains('https') || schemes.contains('https+local')) {
        ids.add(57);
      }
      if (schemes.contains('quic+local')) ids.add(59);
      if (schemes.contains('https') || schemes.contains('https+local') ||
          schemes.contains('quic+local')) {
        ids.add(61);
      }
    }
    if (dnsDisableCache != null ||
        dnsServerRules.any((rule) => rule['disableCache'] != null)) ids.add(62);
    if (dnsDisableFallback != null || dnsDisableFallbackIfMatch != null) ids.add(63);
    if (dnsEnableParallelQuery != null) ids.add(64);
    if (dnsTag != null || dnsQueryStrategy != null || dnsClientIp != null ||
        dnsServerRules.any((rule) =>
            rule['queryStrategy'] != null || rule['clientIP'] != null ||
            rule['tag'] != null)) ids.add(65);
    if (dnsUseSystemHosts != null) ids.add(66);
    if (dnsServeStale != null || dnsServeExpiredTtl != null) ids.add(62);
    if (dnsServerRules.any((rule) =>
        rule['skipFallback'] != null || rule['finalQuery'] != null)) ids.add(63);
    if (dnsServerRules.any((rule) =>
        (rule['expectedIPs'] is List && (rule['expectedIPs'] as List).isNotEmpty) ||
        (rule['unexpectedIPs'] is List && (rule['unexpectedIPs'] as List).isNotEmpty))) {
      ids.add(67);
    }
    if (dnsServerRules.any((rule) =>
        rule['domains'] is List && (rule['domains'] as List).isNotEmpty)) {
      ids.add(70);
    }
    if (transportNetwork != null) {
      ids.addAll(const [3, 4]);
      switch (transportNetwork!.trim().toLowerCase()) {
        case 'tcp': ids.add(31); break;
        case 'quic': ids.add(33); break;
        case 'http': ids.add(34); break;
        case 'ws': ids.add(37); break;
        case 'grpc': ids.add(38); break;
      }
    }
    if (securityMode != null) ids.add(5);
    if (muxEnabled != null || muxConcurrency != null) ids.add(40);
    if (tcpFastOpen != null) ids.add(123);
    if (tcpKeepAliveInterval != null || tcpKeepAliveIdle != null) ids.add(131);
    if (networkInterface != null) ids.add(175);
    if (trafficProfile != null) ids.add(146);
    if (transportProfile != null) ids.add(147);
    if (protocolProfile != null) ids.add(148);
    if (cdnEndpointAddress != null) {
      ids.addAll(const [152, 158, 165]);
      if (InternetAddress.tryParse(cdnEndpointAddress!) != null) ids.add(153);
    }
    if (fragmentLength != null || fragmentInterval != null ||
        fragmentPackets != null) ids.add(183);
    if (packetSegmentation == true) ids.addAll(const [124, 125]);
    if (endpointAddress != null || selectedIp != null || ipPool.isNotEmpty ||
        ipRanges.isNotEmpty || domainPool.isNotEmpty || host != null ||
        sni != null || fingerprint != null || alpn.isNotEmpty ||
        echConfigList != null || tlsParameters.isNotEmpty ||
        realityParameters.isNotEmpty || headers.isNotEmpty || wsPath != null ||
        dnsServers.isNotEmpty || dnsServerRules.isNotEmpty ||
        dnsQueryStrategy != null || dnsClientIp != null || dnsTag != null ||
        dnsDisableCache != null || dnsDisableFallback != null ||
        dnsDisableFallbackIfMatch != null || dnsEnableParallelQuery != null ||
        dnsUseSystemHosts != null || cdnEndpointAddress != null ||
        fragmentLength != null || fragmentInterval != null ||
        fragmentPackets != null || packetSegmentation == true ||
        transportProfile != null || protocolProfile != null ||
        trafficProfile != null) {
      ids.addAll(const [185, 186, 187]);
    }
    return ids.toList()..sort();
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      transportProfile != null || protocolProfile != null;

  bool get hasDnsChanges => dnsServers.isNotEmpty || dnsServerRules.isNotEmpty ||
      dnsQueryStrategy != null || dnsClientIp != null || dnsTag != null ||
      dnsDisableCache != null || dnsDisableFallback != null ||
      dnsDisableFallbackIfMatch != null || dnsEnableParallelQuery != null ||
      dnsUseSystemHosts != null || dnsServeStale != null ||
      dnsServeExpiredTtl != null || replaceDnsServers;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty || dnsServerRules.isNotEmpty ||
        dnsQueryStrategy != null || dnsClientIp != null || dnsTag != null ||
        dnsDisableCache != null || dnsDisableFallback != null ||
        dnsDisableFallbackIfMatch != null || dnsEnableParallelQuery != null ||
        dnsUseSystemHosts != null || dnsServeStale != null ||
        dnsServeExpiredTtl != null || replaceDnsServers) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (transportNetwork != null) 'Transport Compatibility',
    if (securityMode != null) 'Security Configuration',
    if (muxEnabled != null || muxConcurrency != null) 'Multiplexing Configuration',
    if (tcpFastOpen != null || tcpKeepAliveInterval != null ||
        tcpKeepAliveIdle != null) 'Socket Options',
    if (networkInterface != null) 'Network Interface Configuration',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
  ];
}


/// Unified, evidence-aware facade for the 190 requested configuration components.
/// It delegates actual Xray transformations to the existing loss-preserving
/// engine above; the catalog never pretends that an unimplemented Core/OS
/// capability is active. Runtime verification remains a separate evidence gate.
class KingUnifiedForgeryTrafficIdentityEngine {
  static const int componentCount = 190;
  static const String statusImplemented = 'IMPLEMENTED';
  static const String statusTested = 'TESTED';
  static const String statusVerified = 'VERIFIED';
  static const String statusUnavailable = 'UNAVAILABLE';
  static const String statusPlanned = 'PLANNED';

  static const List<String> _componentRows = [
    '1|Protocol',
    '2|Protocol Version',
    '3|Connection Type',
    '4|Network Type',
    '5|Security Mode',
    '6|Authentication Mode',
    '7|Encryption Mode',
    '8|Cipher Suite',
    '9|Key Exchange',
    '10|Session Mode',
    '11|Server Address',
    '12|Server IP',
    '13|IPv4',
    '14|IPv6',
    '15|Dual Stack',
    '16|IP Pool',
    '17|IP Range',
    '18|IP Rotation',
    '19|IP Selection',
    '20|IP Reputation',
    '21|IP Geolocation',
    '22|Source IP',
    '23|Destination IP',
    '24|Address Family',
    '25|Route Preference',
    '26|Server Port',
    '27|Destination Port',
    '28|Source Port',
    '29|Port Range',
    '30|Port Selection',
    '31|TCP',
    '32|UDP',
    '33|QUIC',
    '34|HTTP',
    '35|HTTP/2',
    '36|HTTP/3',
    '37|WebSocket',
    '38|gRPC',
    '39|Raw Transport',
    '40|Multiplexing',
    '41|Host',
    '42|Host Header',
    '43|Domain',
    '44|Subdomain',
    '45|Server Name',
    '46|Authority',
    '47|Destination Host',
    '48|Origin',
    '49|Path',
    '50|URL',
    '51|Query Parameters',
    '52|Header Compatibility',
    '53|Virtual Host',
    '54|Domain Resolution',
    '55|Domain Validation',
    '56|DNS Server',
    '57|DNS-over-HTTPS',
    '58|DNS-over-TLS',
    '59|DNS-over-QUIC',
    '60|DNS-over-HTTP/3',
    '61|Encrypted DNS',
    '62|DNS Cache',
    '63|DNS Fallback',
    '64|DNS Parallel Query',
    '65|DNS Routing Tag',
    '66|System Hosts Integration',
    '67|DNS Response Validation',
    '68|DNS Latency',
    '69|DNS Availability',
    '70|Split DNS',
    '71|TLS Version',
    '72|TLS 1.2',
    '73|TLS 1.3',
    '74|ClientHello',
    '75|ClientHello Profile',
    '76|TLS Fingerprint',
    '77|JA3 Compatibility',
    '78|JA4 Compatibility',
    '79|Cipher Ordering',
    '80|Extension Ordering',
    '81|Supported Groups',
    '82|Signature Algorithms',
    '83|Key Share',
    '84|ALPN',
    '85|SNI',
    '86|ECH Compatibility',
    '87|Session Resumption',
    '88|Session Tickets',
    '89|Certificate Validation',
    '90|Certificate Chain',
    '91|OCSP',
    '92|TLS Handshake',
    '93|Handshake Timing',
    '94|TLS Record Compatibility',
    '95|TLS Error Recovery',
    '96|HTTP Method',
    '97|HTTP Headers',
    '98|User-Agent',
    '99|Accept',
    '100|Accept-Encoding',
    '101|Accept-Language',
    '102|Cache-Control',
    '103|Connection Header',
    '104|Content-Type',
    '105|Content-Length',
    '106|Host Header Consistency',
    '107|HTTP Request Pattern',
    '108|HTTP Response Pattern',
    '109|Keep-Alive',
    '110|Cookie Handling',
    '111|Redirect Handling',
    '112|HTTP Status Validation',
    '113|HTTP/2 Settings',
    '114|HTTP/2 Stream Management',
    '115|HTTP/3 Settings',
    '116|MTU',
    '117|MSS',
    '118|PMTU Discovery',
    '119|TCP Window',
    '120|Window Scaling',
    '121|TCP Timestamp',
    '122|TCP Options',
    '123|TCP Fast Open',
    '124|TCP Segmentation',
    '125|Packet Fragmentation Compatibility',
    '126|Packet Size Distribution',
    '127|Packet Timing',
    '128|Retransmission',
    '129|Congestion Control',
    '130|Flow Control',
    '131|Keepalive',
    '132|Connection Timeout',
    '133|Idle Timeout',
    '134|UDP Behavior',
    '135|UDP Fragmentation Compatibility',
    '136|Traffic Pattern Analysis',
    '137|Traffic Classification',
    '138|Flow Metadata',
    '139|Packet Sequence Analysis',
    '140|Burst Pattern Analysis',
    '141|Inter-Packet Timing',
    '142|Directional Traffic Pattern',
    '143|Upload/Download Ratio',
    '144|Connection Duration',
    '145|Session Behavior',
    '146|Protocol Behavior Profile',
    '147|Transport Compatibility Profile',
    '148|Application Compatibility Profile',
    '149|Traffic Consistency Validation',
    '150|Anomaly Detection',
    '151|CDN Provider',
    '152|CDN Host',
    '153|CDN IP',
    '154|Edge Selection',
    '155|Edge Availability',
    '156|Origin Server',
    '157|Origin Host',
    '158|Origin Validation',
    '159|Reverse Proxy',
    '160|Proxy Compatibility',
    '161|Domain-to-CDN Mapping',
    '162|CDN Health',
    '163|CDN Latency',
    '164|CDN Failover',
    '165|Custom Domain Compatibility',
    '166|Routing Profile',
    '167|Default Gateway',
    '168|Static Route',
    '169|Split Tunneling',
    '170|Full Tunneling',
    '171|NAT Type',
    '172|NAT Traversal',
    '173|UDP Hole Punching Compatibility',
    '174|IPv4/IPv6 Route Selection',
    '175|Network Interface',
    '176|Wi-Fi Compatibility',
    '177|Mobile Network Compatibility',
    '178|MTU Path Compatibility',
    '179|Route Health',
    '180|Path Failover',
    '181|DPI Classification Analysis',
    '182|DPI Compatibility Profile',
    '183|Obfuscation Compatibility',
    '184|Protocol Adaptation',
    '185|Configuration Normalization',
    '186|Configuration Consistency',
    '187|Parameter Dependency Validation',
    '188|Real Tunnel Traffic Verification',
    '189|Leak and Privacy Verification',
    '190|Recovery and Failover Verification',
  ];

  // Only these components have concrete configuration adapters in the current
  // Xray transformation layer. This is implementation scope, not live proof.
  static const Set<int> _implementedIds = {3, 4, 5, 8, 11, 12, 13, 14, 16, 17, 19, 23, 24, 26, 27, 30, 31, 33, 34, 37, 38, 40, 41, 42, 43, 44, 45, 47, 49, 52, 53, 55, 56, 57, 59, 61, 62, 63, 64, 65, 66, 67, 70, 71, 72, 73, 76, 84, 85, 86, 87, 89, 97, 98, 99, 100, 101, 102, 103, 104, 106, 123, 131, 146, 152, 153, 156, 157, 158, 165, 175, 183, 185, 186, 187};
  // These require runtime/data-plane engines outside the current Xray config adapter.
  // They are explicitly unavailable here until those adapters are connected.
  static const Set<int> _unavailableIds = {181, 182, 188, 189, 190};
  // These have an identified implementation path but no complete adapter yet.
  static const Set<int> _plannedIds = {1, 2, 6, 7, 9, 10, 15, 18, 20, 21, 22, 25, 28, 29, 32, 35, 36, 39, 46, 48, 50, 51, 54, 58, 60, 68, 69, 74, 75, 77, 78, 79, 80, 81, 82, 83, 88, 90, 91, 92, 93, 94, 95, 96, 105, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 124, 125, 126, 127, 128, 129, 130, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 147, 148, 149, 150, 151, 154, 155, 159, 160, 161, 162, 163, 164, 166, 167, 168, 169, 170, 171, 172, 173, 174, 176, 177, 178, 179, 180, 184};

  static const Map<int, String> _adapterOverrides = {
    3: 'Transport Compatibility',
    4: 'Transport Compatibility',
    5: 'Security Configuration',
    8: 'TLS/Certificate Security Parameters',
    31: 'Transport Compatibility',
    33: 'Transport Compatibility',
    34: 'Transport Compatibility',
    38: 'Transport Compatibility',
    40: 'Multiplexing Configuration',
    123: 'Socket Options',
    131: 'Socket Options',
    175: 'Network Interface Configuration',
    11: 'IP/Domain Configuration',
    12: 'IP/Domain Configuration',
    13: 'IP/Domain Configuration',
    14: 'IP/Domain Configuration',
    16: 'IP Pool',
    17: 'IP Range',
    19: 'IP/Domain Configuration',
    23: 'IP/Domain Configuration',
    24: 'IP/Domain Configuration',
    26: 'Port Configuration',
    27: 'Port Configuration',
    30: 'Port Configuration',
    37: 'Transport Compatibility',
    41: 'Host Forgery/Configuration',
    42: 'Host Forgery/Configuration',
    43: 'Domain Forgery/Configuration',
    44: 'Domain Forgery/Configuration',
    45: 'SNI Configuration',
    47: 'Host Forgery/Configuration',
    49: 'WebSocket Host/Path and HTTP Headers',
    52: 'WebSocket Host/Path and HTTP Headers',
    53: 'Host Forgery/Configuration',
    55: 'Domain Forgery/Configuration',
    56: 'DNS Configuration/Substitution',
    57: 'DNS Configuration/Substitution',
    59: 'DNS Configuration/Substitution',
    61: 'DNS Configuration/Substitution',
    62: 'DNS Configuration/Substitution',
    63: 'DNS Configuration/Substitution',
    64: 'DNS Configuration/Substitution',
    65: 'DNS Configuration/Substitution',
    67: 'DNS Configuration/Substitution',
    70: 'DNS Configuration/Substitution',
    71: 'TLS/Certificate Security Parameters',
    72: 'TLS/Certificate Security Parameters',
    73: 'TLS/Certificate Security Parameters',
    76: 'TLS Fingerprint',
    84: 'ALPN Serialization',
    85: 'SNI Configuration',
    86: 'ECH Preservation',
    87: 'TLS/Certificate Security Parameters',
    89: 'TLS/Certificate Security Parameters',
    97: 'WebSocket Host/Path and HTTP Headers',
    98: 'WebSocket Host/Path and HTTP Headers',
    99: 'WebSocket Host/Path and HTTP Headers',
    100: 'WebSocket Host/Path and HTTP Headers',
    101: 'WebSocket Host/Path and HTTP Headers',
    102: 'WebSocket Host/Path and HTTP Headers',
    103: 'WebSocket Host/Path and HTTP Headers',
    104: 'WebSocket Host/Path and HTTP Headers',
    106: 'WebSocket Host/Path and HTTP Headers',
    146: 'Traffic Transformation Profile',
    152: 'CDN/Endpoint Configuration',
    153: 'CDN/Endpoint Configuration',
    156: 'IP/Domain Configuration',
    157: 'Host Forgery/Configuration',
    158: 'CDN/Endpoint Configuration',
    165: 'CDN/Endpoint Configuration',
    183: 'Fragmentation Configuration',
    185: 'Config Round-trip',
    186: 'Config Round-trip',
    187: 'Config Forgery Engine',
  };

  static const Map<int, String> _detailById = {
    3: 'Connection transport is explicitly selected on the Xray outbound; transport-specific settings are preserved, not fabricated.',
    4: 'The Xray transport network is applied only from its supported transport registry.',
    5: 'Security mode is applied only when the selected TLS/REALITY settings are already valid or explicitly configured.',
    8: 'Cipher-suite values are accepted only through the existing TLS parameter validator; wire-order control is not implied.',
    31: 'TCP transport selection is serialized into streamSettings.network.',
    33: 'QUIC transport selection is serialized into streamSettings.network; UDP reachability is separately verified.',
    34: 'HTTP transport selection is serialized; HTTP/2 or HTTP/3 negotiation is not inferred.',
    38: 'gRPC transport selection is serialized while existing service settings are preserved.',
    40: 'Xray outbound mux enabled/concurrency settings are applied with bounded validation.',
    123: 'TCP Fast Open is applied through the selected outbound sockopt when requested.',
    131: 'TCP keepalive interval/idle values are applied through Xray sockopt where supported by the runtime.',
    175: 'An explicit interface binding is applied through Xray sockopt.interface; OS acceptance is runtime-specific.',
    11: 'Explicit endpoint address is serialized into the selected Xray outbound.',
    12: 'An explicit IP endpoint is supported; reachability and reputation are not inferred.',
    13: 'IPv4 endpoint values are validated and serialized.',
    14: 'IPv6 endpoint values are validated and serialized; end-to-end IPv6 route health is not implied.',
    16: 'Explicit IP alternatives are serialized into the selected endpoint list.',
    17: 'CIDR ranges are validated and materialized through bounded, resumable pages.',
    19: 'Explicit owner-selected endpoint alternatives are serialized; automatic rotation is not implied.',
    23: 'Destination endpoint address is applied only when explicitly supplied.',
    24: 'Address family is inferred from a validated literal IP; dual-stack connectivity is not implied.',
    26: 'Explicit destination port is validated in the 1..65535 range and serialized.',
    27: 'Destination port is applied to the selected endpoint object.',
    30: 'A single explicit port can be applied; range scanning/rotation is not part of this adapter.',
    37: 'WebSocket transport selection is serialized into streamSettings.network; path and headers remain separately validated.',
    41: 'Host is applied only to supported transport settings.',
    42: 'Host header is merged case-insensitively while preserving unrelated headers.',
    43: 'Explicit domain alternatives are validated and serialized; DNS resolution is separate.',
    44: 'Subdomains are accepted as validated explicit domain alternatives.',
    45: 'SNI is applied only when TLS/REALITY and ECH constraints remain compatible.',
    47: 'Destination host uses the supported Host adapter; origin routing is not inferred.',
    49: 'Transport path is applied only to supported WebSocket/HTTP-compatible settings.',
    52: 'Header names/values are validated and merged without deleting unrelated user headers.',
    53: 'Virtual-host compatibility is represented by the supported Host header adapter.',
    55: 'Domain syntax is validated before an explicit domain is serialized.',
    56: 'DNS resolver entries are validated and merged while preserving existing DNS settings.',
    57: 'HTTPS DNS resolver URI input is accepted; actual DoH negotiation still depends on the selected core.',
    59: 'Xray DNS-over-QUIC local resolver URI is accepted only in the documented quic+local form.',
    61: 'Encrypted DNS is limited to documented HTTPS and QUIC-local resolver forms; DNS-over-TLS and HTTP/3 are not implied.',
    62: 'Global DNS cache disablement is serialized into the Xray DNS object.',
    63: 'Global DNS fallback and fallback-if-match controls are serialized into the Xray DNS object.',
    64: 'Xray parallel DNS query mode is enabled or disabled explicitly; this is not random rotation.',
    65: 'DNS query strategy, EDNS client subnet and DNS outbound tag are serialized as explicit Xray DNS policy.',
    66: 'Xray useSystemHosts is enabled or disabled explicitly; this does not prove DNS leak prevention.',
    67: 'DNS response validation uses explicit expectedIPs/unexpectedIPs filters on scoped upstreams.',
    70: 'Domain-scoped DNS upstream rules are serialized without replacing unrelated DNS servers.',
    71: 'TLS minVersion/maxVersion are validated against the existing Xray TLS schema.',
    72: 'TLS 1.2 can be selected through the validated TLS version fields.',
    73: 'TLS 1.3 can be selected; ECH enforces TLS 1.3 compatibility.',
    76: 'Supported Xray fingerprint labels are serialized; the emitted ClientHello is not independently verified.',
    84: 'ALPN tokens are validated and serialized into compatible TLS settings.',
    85: 'SNI is serialized only when TLS/REALITY and ECH identity constraints pass.',
    86: 'ECH configuration is validated and preserved; successful negotiation is not claimed.',
    87: 'The Xray TLS session-resumption toggle is supported when accepted by the selected TLS schema.',
    89: 'Peer-name validation and SHA-256 certificate pin fields are schema-validated.',
    97: 'User-supplied HTTP headers are applied only on supported transports.',
    98: 'User-Agent can be supplied as an ordinary header on supported transports.',
    99: 'Accept can be supplied as an ordinary header on supported transports.',
    100: 'Accept-Encoding can be supplied as an ordinary header on supported transports.',
    101: 'Accept-Language can be supplied as an ordinary header on supported transports.',
    102: 'Cache-Control can be supplied as an ordinary header on supported transports.',
    103: 'Connection can be supplied as an ordinary header on supported transports.',
    104: 'Content-Type can be supplied as an ordinary header on supported transports.',
    106: 'Host consistency is checked against the separately supplied host value.',
    146: 'Named traffic-profile labels resolve only to existing Xray strategies; this is not full application impersonation.',
    152: 'CDN endpoint host can be supplied explicitly; provider identity is not inferred.',
    153: 'An explicit CDN IP endpoint can be serialized; edge reachability is not inferred.',
    156: 'An explicit origin endpoint may be serialized without inventing origin details.',
    157: 'Origin host uses the supported Host adapter.',
    158: 'CDN endpoint syntax and port dependencies are validated before application.',
    165: 'Custom domain values are supported only through explicit host/domain adapters.',
    183: 'Xray TLS fragmentation configuration is available; it is not IP packet fragmentation.',
    185: 'JSON round-trip normalization preserves unknown nested keys and value types.',
    186: 'Known configuration dependencies and conflicting values are checked before application.',
    187: 'Parameter dependencies are validated by the existing transformation pipeline.',
  };

  static String _sectionFor(int id) {
    for (final row in _sectionBounds) {
      final parts = row.split('|');
      final start = int.parse(parts[0]);
      final end = int.parse(parts[1]);
      if (id >= start && id <= end) return parts[2];
    }
    return 'Unknown';
  }

  static const List<String> _sectionBounds = [
    '1|10|A', '11|25|B', '26|40|C', '41|55|D',
    '56|70|E', '71|95|F', '96|115|G', '116|135|H',
    '136|150|I', '151|165|J', '166|180|K', '181|190|L',
  ];

  static String _adapterFor(int id) {
    final override = _adapterOverrides[id];
    if (override != null) return override;
    if (id >= 1 && id <= 10) return 'Protocol Compatibility';
    if (id >= 11 && id <= 25) return 'IP/Domain Configuration';
    if (id >= 26 && id <= 30) return 'Port Configuration';
    if (id >= 31 && id <= 40) return 'Transport Compatibility';
    if (id >= 41 && id <= 55) return 'Domain Forgery/Configuration';
    if (id >= 56 && id <= 70) return 'DNS Configuration/Substitution';
    if (id >= 71 && id <= 95) return 'TLS Configuration';
    if (id >= 96 && id <= 115) return 'HTTP Host/Header Parameters';
    if (id >= 116 && id <= 135) return 'Packet Segmentation';
    if (id >= 136 && id <= 150) return 'Traffic Transformation Profile';
    if (id >= 151 && id <= 165) return 'CDN/Endpoint Configuration';
    if (id >= 166 && id <= 180) return 'Routing Profile';
    return 'DPI Compatibility';
  }

  static String _implementationStatus(int id) {
    if (_implementedIds.contains(id)) return statusImplemented;
    if (_unavailableIds.contains(id)) return statusUnavailable;
    if (_plannedIds.contains(id)) return statusPlanned;
    return statusUnavailable;
  }

  static List<Map<String, dynamic>> get catalog {
    return List<Map<String, dynamic>>.unmodifiable([
      for (var index = 0; index < _componentRows.length; index++)
        () {
          final parts = _componentRows[index].split('|');
          final id = index + 1;
          return <String, dynamic>{
            'id': id,
            'section': _sectionFor(id),
            'name': parts[1],
            'adapter': _adapterFor(id),
            'status': _implementationStatus(id),
            'detail': _detailById[id] ??
                'No dedicated executable adapter is currently connected for this component.',
          };
        }(),
    ]);
  }

  /// Executes the existing loss-preserving Xray transformation and returns
  /// its output together with a 190-row capability/evidence report.
  /// The envelope keeps diagnostics outside the core config payload.
  static Map<String, dynamic> transformAndInspect(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final transformed = KingConfigProfileTransformationEngine.apply(
      source, profile, outboundTag: outboundTag,
    );
    return <String, dynamic>{
      'config': transformed,
      'coverage': inspect(transformed),
      'adapterReport':
          KingConfigProfileTransformationEngine.reportFrom(transformed),
    };
  }

  /// Reports implementation readiness separately from per-config adapter
  /// evidence. Neither a catalog status nor serialized config can prove a
  /// successful handshake, tunneled traffic, leak-free routing, or DPI bypass.
  static Map<String, dynamic> inspect(Map config) {
    final adapterReport =
        KingConfigProfileTransformationEngine.reportFrom(config);
    final rawRequestedIds = config['kingConfigRequestedComponentIds'];
    final requestedIds = rawRequestedIds is List
        ? rawRequestedIds
            .map((value) => int.tryParse(value.toString()))
            .whereType<int>()
            .toSet()
        : <int>{};
    final rows = <Map<String, dynamic>>[];
    for (final component in catalog) {
      final id = component['id'] as int;
      final adapter = component['adapter'] as String;
      final evidence = adapterReport[adapter];
      final evidenceMap = evidence is Map
          ? Map<String, dynamic>.from(evidence)
          : <String, dynamic>{};
      rows.add(<String, dynamic>{
        ...component,
        'requested': requestedIds.contains(id),
        'configStatus': requestedIds.contains(id)
            ? evidenceMap['status'] ?? 'NOT_APPLIED'
            : 'NOT_APPLIED',
        if (requestedIds.contains(id) && evidenceMap['detail'] != null)
          'configDetail': evidenceMap['detail'].toString(),
        'runtimeVerified': false,
        if (_detailById.containsKey(id))
          'implementationNote': _detailById[id],
      });
    }
    final counts = <String, int>{
      statusImplemented: 0,
      statusTested: 0,
      statusVerified: 0,
      statusUnavailable: 0,
      statusPlanned: 0,
    };
    for (final row in rows) {
      final state = row['status'] as String;
      counts[state] = (counts[state] ?? 0) + 1;
    }
    return <String, dynamic>{
      'engine': 'KING Unified Forgery & Traffic Identity Simulation Engine',
      'schemaVersion': 1,
      'componentCount': rows.length,
      'counts': counts,
      'runtimeTrafficVerified': false,
      'dpiBypassVerified': false,
      'components': rows,
      'evidenceBoundary':
          'IMPLEMENTED describes code-path availability only. TESTED requires a passing test record. VERIFIED requires authenticated live tunnel evidence bound to this session. Config serialization is never runtime proof.',
    };
  }
}
, caseSensitive: false).hasMatch(candidate)) {
    return true;
  }
  final parts = candidate.split('/');
  if (parts.length > 2) return false;
  final address = InternetAddress.tryParse(parts.first);
  if (address == null) return false;
  if (parts.length == 1) return true;
  final prefix = int.tryParse(parts.last);
  final maximum = address.type == InternetAddressType.IPv4 ? 32 : 128;
  return prefix != null && prefix >= 0 && prefix <= maximum;
}

bool _validDnsDomainMatcher(String value) {
  final candidate = value.trim();
  return candidate.isNotEmpty && candidate.length <= 256 &&
      !candidate.runes.any((r) => r < 32 || r == 127) &&
      !candidate.contains(RegExp(r'\s'));
}

bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty) return false;
    if (InternetAddress.tryParse(v) != null || _host(v)) return true;
    final uri = Uri.tryParse(v);
    const supportedSchemes = {'https', 'https+local', 'quic+local'};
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

  static bool _validMldsa65Verify(Object? value) {
    if (value is! String) return false;
    final raw = value.trim();
    if (raw.isEmpty) return true;
    if (raw.length > 4096) return false;
    try {
      final normalized = raw.replaceAll('-', '+').replaceAll('_', '/');
      // Xray REALITY mldsa65Verify is a byte-encoded ML-DSA-65 public key.
      return base64.decode(base64.normalize(normalized)).length == 1952;
    } catch (_) {
      return false;
    }
  }

  static bool _validRealityOverrides(
    Map<String, dynamic> overrides,
    Map<String, dynamic> current,
  ) {
    const allowed = {
      'serverName', 'fingerprint', 'publicKey', 'password',
      'shortId', 'spiderX', 'show', 'mldsa65Verify',
    };
    if (overrides.keys.any((key) => !allowed.contains(key))) return false;
    final merged = <String, dynamic>{...current, ...overrides};
    final serverName = merged['serverName'];
    if (serverName is! String || !_host(serverName) ||
        InternetAddress.tryParse(serverName) != null) return false;
    final legacyPublicKey = merged['publicKey'];
    final password = merged['password'];
    if (legacyPublicKey != null && password != null &&
        legacyPublicKey != password) return false;
    final publicKey = password ?? legacyPublicKey;
    if (publicKey is! String) return false;
    try {
      final normalized = publicKey.trim().replaceAll('-', '+').replaceAll('_', '/');
      if (base64.decode(base64.normalize(normalized)).length != 32) return false;
    } catch (_) { return false; }
    final mldsa65Verify = merged['mldsa65Verify'];
    if (mldsa65Verify != null && !_validMldsa65Verify(mldsa65Verify)) return false;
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

  /// Validate requested values before reporting an unavailable adapter.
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
    if (capability == 'IP/Domain Configuration') {
      return <String>[
        if (profile.endpointAddress != null) profile.endpointAddress!,
        if (profile.selectedIp != null) profile.selectedIp!,
      ].any((value) => !_host(value));
    }
    if (capability == 'IP Pool') {
      return profile.ipPool.any((value) =>
          InternetAddress.tryParse(value.trim()) == null);
    }
    if (capability == 'IP Range') {
      final offset = profile.effectiveIpRangeOffset;
      return profile.ipRanges.any((value) => !_cidr(value)) ||
          offset == null || offset < BigInt.zero ||
          profile.ipRangeLimit < 1;
    }
    if (capability == 'Domain Forgery/Configuration') {
      return profile.domainPool.any((value) =>
          !_host(value) || InternetAddress.tryParse(value.trim()) != null);
    }
    if (capability == 'Port Configuration' ||
        capability == 'CDN/Endpoint Configuration') {
      return (profile.endpointPort != null && !_port(profile.endpointPort)) ||
          (profile.endpointPortRaw != null && !_port(profile.endpointPortRaw)) ||
          (profile.cdnEndpointPort != null && !_port(profile.cdnEndpointPort)) ||
          (profile.cdnEndpointPortRaw != null && !_port(profile.cdnEndpointPortRaw)) ||
          (profile.cdnEndpointAddress != null &&
              !_host(profile.cdnEndpointAddress!));
    }
    if (capability == 'Host Forgery/Configuration') {
      return !_host(profile.host ?? '');
    }
    if (capability == 'SNI Configuration') {
      final requestedSni = profile.sni ??
          profile.realityParameters['serverName']?.toString() ?? '';
      return !_host(requestedSni) ||
          InternetAddress.tryParse(requestedSni.trim()) != null;
    }
    if (capability == 'TLS Fingerprint') {
      final requestedFingerprint = profile.fingerprint ??
          profile.realityParameters['fingerprint']?.toString() ?? '';
      return !fingerprints.contains(requestedFingerprint.trim().toLowerCase());
    }
    if (capability == 'ALPN Serialization') {
      final values = profile.alpn.map((value) => value.trim()).toList();
      return values.any((value) => !_validAlpnToken(value)) ||
          values.toSet().length != values.length;
    }
    if (capability == 'ECH Preservation') {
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
    }
    if (capability == 'TLS/Certificate Security Parameters') {
      const allowed = {
        'minVersion', 'maxVersion', 'cipherSuites', 'disableSystemRoot',
        'enableSessionResumption', 'preferServerCipherSuites',
        'pinnedPeerCertSha256', 'verifyPeerCertByName',
      };
      final recognized = Map<String, dynamic>.fromEntries(
        profile.tlsParameters.entries.where((entry) => allowed.contains(entry.key)),
      );
      return recognized.isNotEmpty &&
          !_validTlsOverrides(recognized, <String, dynamic>{});
    }
    if (capability == 'REALITY Parameters') {
      const allowed = {
        'serverName', 'fingerprint', 'publicKey', 'password',
        'shortId', 'spiderX', 'show', 'mldsa65Verify',
      };
      final values = Map<String, dynamic>.fromEntries(
        profile.realityParameters.entries.where((entry) => allowed.contains(entry.key)),
      );
      if (values.isEmpty) return false;
      final name = values['serverName'];
      if (name != null && (name is! String || !_host(name) ||
          InternetAddress.tryParse(name.trim()) != null)) return true;
      final fp = values['fingerprint'];
      if (fp != null && (fp is! String ||
          !fingerprints.contains(fp.trim().toLowerCase()))) return true;
      final legacyPublicKey = values['publicKey'];
      final password = values['password'];
      if (legacyPublicKey != null && password != null &&
          legacyPublicKey != password) return true;
      final key = password ?? legacyPublicKey;
      if (key != null) {
        if (key is! String) return true;
        try {
          final normalized = key.trim().replaceAll('-', '+').replaceAll('_', '/');
          if (base64.decode(base64.normalize(normalized)).length != 32) return true;
        } catch (_) { return true; }
      }
      if (values['mldsa65Verify'] != null &&
          !_validMldsa65Verify(values['mldsa65Verify'])) return true;
      final shortId = values['shortId'];
      if (shortId != null && (shortId is! String || shortId.length > 16 ||
          shortId.trim().length.isOdd || shortId.trim().runes.any((r) =>
            !((r >= 48 && r <= 57) || (r >= 65 && r <= 70) ||
              (r >= 97 && r <= 102))))) return true;
      final spiderX = values['spiderX'];
      if (spiderX != null && (spiderX is! String || spiderX.length > 2048 ||
          !spiderX.startsWith('/') || spiderX.runes.any((r) => r < 32 || r == 127))) return true;
      if (values['show'] != null && values['show'] is! bool) return true;
      return false;
    }
    if (capability == 'WebSocket Host/Path and HTTP Headers') {
      return profile.headers.entries.any((entry) =>
              !_validHeaderName(entry.key) || !_validHeaderValue(entry.value) ||
              (entry.key.toLowerCase() == 'host' && !_host(entry.value))) ||
          (profile.wsPath != null &&
              (!profile.wsPath!.startsWith('/') || !_validHeaderValue(profile.wsPath!))) ||
          (profile.host != null && profile.headers.entries.any((entry) =>
              entry.key.toLowerCase() == 'host' &&
              entry.value.trim().toLowerCase() != profile.host!.trim().toLowerCase()));
    }
    if (capability == 'DNS Configuration/Substitution') {
      return profile.dnsServers.any((value) => !_validDnsServer(value)) ||
          (profile.dnsQueryStrategy != null &&
              !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}
                  .contains(profile.dnsQueryStrategy!.trim())) ||
          (profile.dnsClientIp != null &&
              InternetAddress.tryParse(profile.dnsClientIp!.trim()) == null) ||
          (profile.dnsTag != null &&
              (profile.dnsTag!.trim().isEmpty || profile.dnsTag!.length > 128 ||
               profile.dnsTag!.runes.any((r) => r < 32 || r == 127))) ||
          profile.dnsServerRules.any((rule) {
            final address = rule['address']?.toString() ?? '';
            final domains = rule['domains'];
            final expected = rule['expectedIPs'];
            final unexpected = rule['unexpectedIPs'];
            final strategy = rule['queryStrategy']?.toString();
            final clientIp = rule['clientIP']?.toString();
            final timeout = rule['timeoutMs'];
            final port = rule['port'];
            final tag = rule['tag']?.toString();
            return !_validDnsServer(address) ||
                domains is! List || domains.isEmpty ||
                domains.any((value) => !_validDnsDomainMatcher(value.toString())) ||
                (expected != null && (expected is! List ||
                    expected.any((value) => !_validDnsIpRange(value.toString())))) ||
                (unexpected != null && (unexpected is! List ||
                    unexpected.any((value) => !_validDnsIpRange(value.toString())))) ||
                (strategy != null &&
                    !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}.contains(strategy)) ||
                (clientIp != null && InternetAddress.tryParse(clientIp) == null) ||
                (timeout != null && (timeout is! int || timeout < 1 || timeout > 60000)) ||
                (port != null && (port is! int || port < 1 || port > 65535)) ||
                (tag != null && (tag.trim().isEmpty || tag.length > 128 ||
                    tag.runes.any((r) => r < 32 || r == 127))) ||
                const ['skipFallback', 'finalQuery', 'disableCache'].any(
                    (key) => rule.containsKey(key) && rule[key] is! bool);
          });
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
    }
    if (capability == 'Transport Compatibility') {
      return profile.transportNetwork != null &&
          !_supportedXrayTransports.contains(profile.transportNetwork!.trim().toLowerCase());
    }
    if (capability == 'Security Configuration') {
      return profile.securityMode != null &&
          !const {'none', 'tls', 'reality'}.contains(profile.securityMode!.trim().toLowerCase());
    }
    if (capability == 'Multiplexing Configuration') {
      final value = profile.muxConcurrency;
      return value != null && (value == 0 || value < -1 || value > 1024);
    }
    if (capability == 'Socket Options') {
      return (profile.tcpKeepAliveInterval != null &&
              (profile.tcpKeepAliveInterval! < 0 || profile.tcpKeepAliveInterval! > 86400)) ||
          (profile.tcpKeepAliveIdle != null &&
              (profile.tcpKeepAliveIdle! < 0 || profile.tcpKeepAliveIdle! > 86400));
    }
    if (capability == 'Network Interface Configuration') {
      final value = profile.networkInterface?.trim() ?? '';
      return value.isEmpty || value.length > 128 ||
          value.contains(RegExp(r'[\r\n\x00]'));
    }
    return false;
  }
  static const _supportedXrayTransports = <String>{
    'tcp', 'kcp', 'ws', 'http', 'domainsocket', 'quic', 'grpc',
    'httpupgrade', 'xhttp', 'splithttp',
  };
  static const _supportedXrayProxyProtocols = <String>{
    'vmess', 'vless', 'trojan', 'shadowsocks', 'socks',
  };

  static bool _eligibleProxy(Object? item) {
    const protocols = _supportedXrayProxyProtocols;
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
      transportNetwork: requested.transportNetwork,
      securityMode: requested.securityMode,
      networkInterface: requested.networkInterface,
      muxEnabled: requested.muxEnabled,
      muxConcurrency: requested.muxConcurrency,
      tcpFastOpen: requested.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle,
      extensionFields: requested.extensionFields,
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
    final requestedComponentIds =
        (result['kingConfigRequestedComponentIds'] as List? ?? <int>[])
            .map((value) => int.tryParse(value.toString()))
            .whereType<int>()
            .toSet()
          ..add(146);
    result['kingConfigRequestedComponentIds'] =
        requestedComponentIds.toList()..sort();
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
      // The named profile status describes whether its concrete preset
      // transforms were serialized. DPI compatibility is a separate
      // network-path capability and remains independently verifiable.
      final keys = baseProfile.requestedKeys
          .where((key) => key != 'DPI Compatibility');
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
    root['kingConfigRequestedComponentIds'] = profile.requestedComponentIds;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
    void applyDnsConfiguration() {
      if (!profile.hasDnsChanges) {
        mark('DNS Configuration/Substitution', notApplied);
        return;
      }
      final invalidDnsServers =
          profile.dnsServers.where((value) => !_validDnsServer(value)).toList();
      final invalidQueryStrategy = profile.dnsQueryStrategy != null &&
          !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}
              .contains(profile.dnsQueryStrategy!.trim());
      final invalidClientIp = profile.dnsClientIp != null &&
          InternetAddress.tryParse(profile.dnsClientIp!.trim()) == null;
      final invalidTag = profile.dnsTag != null &&
          (profile.dnsTag!.trim().isEmpty || profile.dnsTag!.length > 128 ||
           profile.dnsTag!.runes.any((r) => r < 32 || r == 127));
      const dnsRuleKeys = {
        'address', 'domains', 'expectedIPs', 'unexpectedIPs',
        'skipFallback', 'finalQuery', 'timeoutMs', 'port',
        'queryStrategy', 'clientIP', 'disableCache', 'tag',
      };
      final hasUnsupportedRuleFields = profile.dnsServerRules.any(
          (rule) => rule.keys.any((key) => !dnsRuleKeys.contains(key)));
      final invalidRules = profile.dnsServerRules.any((rule) {
        final address = rule['address']?.toString() ?? '';
        final domains = rule['domains'];
        final expected = rule['expectedIPs'];
        final unexpected = rule['unexpectedIPs'];
        final strategy = rule['queryStrategy']?.toString();
        final clientIp = rule['clientIP']?.toString();
        final timeout = rule['timeoutMs'];
        final port = rule['port'];
        final tag = rule['tag']?.toString();
        return !_validDnsServer(address) ||
            domains is! List || domains.isEmpty ||
            domains.any((value) => !_validDnsDomainMatcher(value.toString())) ||
            (expected != null && (expected is! List ||
                expected.any((value) => !_validDnsIpRange(value.toString())))) ||
            (unexpected != null && (unexpected is! List ||
                unexpected.any((value) => !_validDnsIpRange(value.toString())))) ||
            (strategy != null &&
                !const {'UseIP', 'UseIPv4', 'UseIPv6', 'UseSystem'}.contains(strategy)) ||
            (clientIp != null && InternetAddress.tryParse(clientIp) == null) ||
            (timeout != null && (timeout is! int || timeout < 1 || timeout > 60000)) ||
            (port != null && (port is! int || port < 1 || port > 65535)) ||
            (tag != null && (tag.trim().isEmpty || tag.length > 128 ||
                tag.runes.any((r) => r < 32 || r == 127))) ||
            const ['skipFallback', 'finalQuery', 'disableCache'].any(
                (key) => rule.containsKey(key) && rule[key] is! bool);
      });
      if (invalidDnsServers.isNotEmpty || invalidQueryStrategy ||
          invalidClientIp || invalidTag || invalidRules) {
        mark('DNS Configuration/Substitution', invalid,
            'Invalid DNS resolver, query strategy, client IP, tag, or scoped DNS rule; no DNS changes were applied');
        return;
      }
      final dns = _m(root['dns']);
      if (profile.dnsQueryStrategy != null) {
        dns['queryStrategy'] = profile.dnsQueryStrategy!.trim();
      }
      if (profile.dnsClientIp != null) dns['clientIp'] = profile.dnsClientIp!.trim();
      if (profile.dnsTag != null) dns['tag'] = profile.dnsTag!.trim();
      if (profile.dnsDisableCache != null) {
        dns['disableCache'] = profile.dnsDisableCache;
      }
      if (profile.dnsDisableFallback != null) {
        dns['disableFallback'] = profile.dnsDisableFallback;
      }
      if (profile.dnsDisableFallbackIfMatch != null) {
        dns['disableFallbackIfMatch'] = profile.dnsDisableFallbackIfMatch;
      }
      if (profile.dnsEnableParallelQuery != null) {
        dns['enableParallelQuery'] = profile.dnsEnableParallelQuery;
      }
      if (profile.dnsUseSystemHosts != null) {
        dns['useSystemHosts'] = profile.dnsUseSystemHosts;
      }
      final malformedServeExpiredTtl = profile.dnsServeExpiredTtl != null &&
          (profile.dnsServeExpiredTtl! < 0 || profile.dnsServeExpiredTtl! > 604800);
      final staleCacheConflict = profile.dnsDisableCache == true &&
          (profile.dnsServeStale == true ||
           (profile.dnsServeExpiredTtl != null && profile.dnsServeExpiredTtl! > 0));
      final ttlWithoutStale = profile.dnsServeExpiredTtl != null &&
          profile.dnsServeExpiredTtl! > 0 && profile.dnsServeStale != true;
      if (malformedServeExpiredTtl || staleCacheConflict || ttlWithoutStale) {
        mark('DNS Configuration/Substitution', invalid,
            'serveExpiredTTL must be 0..604800, requires serveStale=true, and cannot be used while DNS cache is disabled');
        return;
      }
      if (profile.dnsServeStale != null) {
        dns['serveStale'] = profile.dnsServeStale;
      }
      if (profile.dnsServeExpiredTtl != null) {
        dns['serveExpiredTTL'] = profile.dnsServeExpiredTtl;
      }
      final existing = _l(dns['servers']);
      final servers = profile.replaceDnsServers
          ? <dynamic>[] : List<dynamic>.from(existing);
      final existingStrings = servers.whereType<String>()
          .map((value) => value.trim().toLowerCase()).toSet();
      for (final server in profile.dnsServers) {
        final normalized = server.trim();
        if (existingStrings.add(normalized.toLowerCase())) servers.add(normalized);
      }
      for (final rule in profile.dnsServerRules) {
        final normalized = <String, dynamic>{
          for (final entry in rule.entries)
            if (dnsRuleKeys.contains(entry.key))
              entry.key: KingConfigTransformationProfile._cloneJsonValue(entry.value),
        };
        normalized['address'] = normalized['address'].toString().trim();
        normalized['domains'] = (normalized['domains'] as List)
            .map((value) => value.toString().trim()).toList();
        for (final key in const ['expectedIPs', 'unexpectedIPs']) {
          if (normalized[key] is List) {
            normalized[key] = (normalized[key] as List)
                .map((value) => value.toString().trim()).toList();
          }
        }
        if (normalized['clientIP'] is String) {
          normalized['clientIP'] = (normalized['clientIP'] as String).trim();
        }
        if (normalized['tag'] is String) {
          normalized['tag'] = (normalized['tag'] as String).trim();
        }
        final duplicate = servers.whereType<Map>().any(
            (server) => jsonEncode(server) == jsonEncode(normalized));
        if (!duplicate) servers.add(normalized);
      }
      if (profile.dnsServers.isNotEmpty || profile.dnsServerRules.isNotEmpty ||
          profile.replaceDnsServers) {
        dns['servers'] = servers;
      }
      root['dns'] = dns;
      mark('DNS Configuration/Substitution',
          hasUnsupportedRuleFields ? degraded : applied,
          hasUnsupportedRuleFields
              ? 'Recognized DNS settings applied; unknown scoped-rule keys were preserved in the saved profile but not sent to Xray'
              : 'Validated Xray DNS policy applied; existing resolvers and unrelated DNS fields preserved');
    }

    String aggregateStatus(List<String> keys) =>
        _aggregateFamilyStatuses(keys.map(
          (key) => report[key]?['status'] ?? notApplied,
        ));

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
    root.remove('kingConfigVerificationOutboundIndex');
    if (outboundIndex >= 0) {
      // Bind runtime observations to the exact outbound transformed above;
      // matching by protocol alone is ambiguous when sidecar proxies exist.
      root['kingConfigVerificationOutboundIndex'] = outboundIndex;
    }
    if (outbound == null) {
      // DNS is a root-level Xray setting, not a proxy-outbound transform.
      // Keep it independently usable in direct-only / DNS-only configs.
      for (final key in profile.requestedKeys) {
        if (key != 'DNS Configuration/Substitution') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
                  ? 'Malformed owner input; rejected before adapter capability checks'
                  : 'No compatible proxy outbound');
        }
      }
      applyDnsConfiguration();
      final roundTripOk = _jsonRoundTripPreserves(root);
      mark('Config Round-trip', roundTripOk ? applied : invalid,
          roundTripOk
              ? 'Complete JSON tree survived encode/decode without field loss or type changes'
              : 'JSON encode/decode changed or rejected part of the configuration tree');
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
    var network = (stream['network']?.toString() ?? 'tcp').toLowerCase();
    var security = (stream['security']?.toString() ?? 'none').toLowerCase();
    var tlsMode = security == 'tls';
    var realityMode = security == 'reality';
    final tls = _m(stream['tlsSettings']);
    final reality = _m(stream['realitySettings']);
    var streamChanged = false;
    var outboundChanged = false;

    if (profile.transportNetwork != null) {
      final requested = profile.transportNetwork!.trim().toLowerCase();
      if (!_supportedXrayTransports.contains(requested)) {
        mark('Transport Compatibility', invalid, 'Unsupported Xray transport network');
      } else {
        stream['network'] = requested;
        network = requested;
        streamChanged = true;
        mark('Transport Compatibility', applied,
            'Selected Xray transport network serialized; existing transport settings preserved');
      }
    } else {
      mark('Transport Compatibility', notApplied);
    }

    if (profile.securityMode != null) {
      final requested = profile.securityMode!.trim().toLowerCase();
      if (!const {'none', 'tls', 'reality'}.contains(requested)) {
        mark('Security Configuration', invalid, 'Security mode must be none, tls, or reality');
      } else if (requested == 'tls' &&
          tls.isEmpty && profile.sni == null && profile.fingerprint == null &&
          profile.alpn.isEmpty && profile.echConfigList == null &&
          profile.tlsParameters.isEmpty) {
        mark('Security Configuration', unsupported,
            'TLS mode requires existing TLS settings or explicit TLS parameters');
      } else if (requested == 'reality' &&
          reality.isEmpty && profile.realityParameters.isEmpty) {
        mark('Security Configuration', unsupported,
            'REALITY mode requires existing REALITY settings or explicit REALITY parameters');
      } else {
        stream['security'] = requested;
        security = requested;
        tlsMode = security == 'tls';
        realityMode = security == 'reality';
        streamChanged = true;
        mark('Security Configuration', applied,
            'Explicit security mode serialized without deleting preserved TLS/REALITY settings');
      }
    } else {
      mark('Security Configuration', notApplied);
    }

    if (profile.muxEnabled != null || profile.muxConcurrency != null) {
      final concurrency = profile.muxConcurrency;
      if (concurrency != null &&
          (concurrency == 0 || concurrency < -1 || concurrency > 1024)) {
        mark('Multiplexing Configuration', invalid,
            'Mux concurrency must be -1 or between 1 and 1024');
      } else {
        final mux = _m(outbound['mux']);
        if (profile.muxEnabled != null) mux['enabled'] = profile.muxEnabled;
        if (concurrency != null) mux['concurrency'] = concurrency;
        outbound['mux'] = mux;
        outboundChanged = true;
        mark('Multiplexing Configuration', applied,
            'Explicit Xray outbound mux settings applied while preserving other mux fields');
      }
    } else {
      mark('Multiplexing Configuration', notApplied);
    }

    final socketOptionsRequested = profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null || profile.tcpKeepAliveIdle != null;
    final networkInterfaceRequested = profile.networkInterface != null;
    if (socketOptionsRequested || networkInterfaceRequested) {
      final invalidTcpOptions =
          (profile.tcpKeepAliveInterval != null &&
              (profile.tcpKeepAliveInterval! < 0 || profile.tcpKeepAliveInterval! > 86400)) ||
          (profile.tcpKeepAliveIdle != null &&
              (profile.tcpKeepAliveIdle! < 0 || profile.tcpKeepAliveIdle! > 86400));
      final interfaceName = profile.networkInterface?.trim() ?? '';
      final invalidInterface = networkInterfaceRequested &&
          (interfaceName.isEmpty || interfaceName.length > 128 ||
           interfaceName.contains(RegExp(r'[\r\n\x00]')));
      if (invalidTcpOptions || invalidInterface) {
        mark('Socket Options',
            invalidTcpOptions ? invalid : notApplied,
            invalidTcpOptions ? 'TCP keepalive values must be between 0 and 86400 seconds' : '');
        mark('Network Interface Configuration',
            invalidInterface ? invalid : notApplied,
            invalidInterface ? 'Interface name is empty, too long, or contains control characters' : '');
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (networkInterfaceRequested) {
          sockopt['interface'] = interfaceName;
          mark('Network Interface Configuration', applied,
              'Explicit interface binding serialized into Xray sockopt');
        } else {
          mark('Network Interface Configuration', notApplied);
        }
        if (socketOptionsRequested) {
          mark('Socket Options', applied,
              'Supported TCP Fast Open/keepalive sockopt values serialized');
        } else {
          mark('Socket Options', notApplied);
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
      }
    } else {
      mark('Socket Options', notApplied);
      mark('Network Interface Configuration', notApplied);
    }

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
        profile.ipRangeLimit >= 1;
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
              'Consumed ${rangePage.length} CIDR entries; ${rangePage.toSet().length} unique addresses in this page; cursor $nextOffset/$rangeTotal');
          // Expose a durable continuation contract to the profile owner.
          // The caller can persist nextCursor into ipRangeCursor before the
          // next page; the metadata remains in the diagnostic report and is
          // stripped before the config is handed to Xray.
          report['IP Range'] = <String, String>{
            ...report['IP Range']!,
            'startCursor': rangeOffset.toString(),
            'nextCursor': nextOffset.toString(),
            'totalAddresses': rangeTotal.toString(),
            // pageSize counts source CIDR entries, including overlaps, so
            // nextCursor always advances in the same coordinate system.
            'pageSize': rangePage.length.toString(),
            'uniqueAddressesInPage': rangePage.toSet().length.toString(),
            'exhausted': (nextOffset >= rangeTotal).toString(),
          };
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
        final unsupportedKeys = supplied.keys
            .where((key) => !keys.contains(key)).toList()..sort();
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
        if (recognized.isEmpty) {
          mark('TLS/Certificate Security Parameters',
              unsupportedKeys.isEmpty ? invalid : unsupported,
              unsupportedKeys.isEmpty
                  ? 'No recognized TLS parameters were supplied'
                  : 'Preserved but did not apply unrecognized TLS parameters: ' + unsupportedKeys.join(', '));
        } else if (!_validTlsOverrides(recognized, tls)) {
          mark('TLS/Certificate Security Parameters', invalid,
              'Recognized TLS values do not match the selected Xray TLS schema');
        } else {
          if (tls['echConfigList'] != null && tls['minVersion'] == null) {
            tls['minVersion'] = '1.3';
          }
          tls.addAll(recognized);
          stream['tlsSettings'] = tls;
          streamChanged = true;
          mark('TLS/Certificate Security Parameters',
              unsupportedKeys.isEmpty ? applied : degraded,
              unsupportedKeys.isEmpty
                  ? 'Validated TLS parameters applied'
                  : 'Recognized TLS parameters applied; unrecognized fields preserved but not applied: ' + unsupportedKeys.join(', '));
        }
      }
    } else { mark('TLS/Certificate Security Parameters', notApplied); }

    if (profile.realityParameters.isNotEmpty) {
      const keys = {
        'serverName', 'fingerprint', 'publicKey', 'password',
        'shortId', 'spiderX', 'show', 'mldsa65Verify',
      };
      final supplied = Map<String, dynamic>.from(profile.realityParameters);
      final unsupportedKeys = supplied.keys
          .where((key) => !keys.contains(key)).toList()..sort();
      final recognized = Map<String, dynamic>.fromEntries(
          supplied.entries.where((entry) => keys.contains(entry.key)));
      for (final key in const {
        'serverName', 'fingerprint', 'publicKey', 'password',
        'shortId', 'spiderX', 'mldsa65Verify',
      }) {
        final value = recognized[key];
        if (value is String) {
          recognized[key] = key == 'fingerprint'
              ? value.trim().toLowerCase() : value.trim();
        }
      }
      final conflictingSni = profile.sni != null &&
          recognized['serverName'] is String &&
          (recognized['serverName'] as String).toLowerCase() !=
              profile.sni!.trim().toLowerCase();
      final conflictingFingerprint = profile.fingerprint != null &&
          recognized['fingerprint'] is String &&
          (recognized['fingerprint'] as String).toLowerCase() !=
              profile.fingerprint!.trim().toLowerCase();
      if (!realityMode) {
        mark('REALITY Parameters', unsupported);
        if (profile.sni == null && supplied.containsKey('serverName')) {
          mark('SNI Configuration', unsupported,
              'REALITY serverName requires a REALITY outbound');
        }
        if (profile.fingerprint == null && supplied.containsKey('fingerprint')) {
          mark('TLS Fingerprint', unsupported,
              'REALITY fingerprint requires a REALITY outbound');
        }
      } else if (recognized.isEmpty && unsupportedKeys.isNotEmpty) {
        mark('REALITY Parameters', unsupported,
            'Preserved but did not apply unrecognized REALITY parameters: ' + unsupportedKeys.join(', '));
      } else if (recognized.isEmpty || conflictingSni || conflictingFingerprint ||
          !_validRealityOverrides(recognized, reality)) {
        const detail = 'Recognized REALITY identity, public key, shortId, fingerprint, and typed fields must be valid and must not conflict with separate SNI/fingerprint overrides';
        mark('REALITY Parameters', invalid, detail);
        if (recognized.containsKey('serverName')) {
          mark('SNI Configuration', invalid, detail);
        }
        if (recognized.containsKey('fingerprint')) {
          mark('TLS Fingerprint', invalid, detail);
        }
      } else {
        reality.addAll(recognized);
        stream['realitySettings'] = reality;
        streamChanged = true;
        mark('REALITY Parameters',
            unsupportedKeys.isEmpty ? applied : degraded,
            unsupportedKeys.isEmpty
                ? 'Validated REALITY parameters applied'
                : 'Recognized REALITY parameters applied; unrecognized fields preserved but not applied: ' + unsupportedKeys.join(', '));
        if (recognized.containsKey('serverName')) {
          mark('SNI Configuration', applied,
              'REALITY serverName serialized as the selected SNI identity');
        }
        if (recognized.containsKey('fingerprint')) {
          mark('TLS Fingerprint', applied,
              'REALITY fingerprint serialized as the selected TLS fingerprint');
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

    applyDnsConfiguration();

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
          final existingFragment = existingHelper.isEmpty
              ? <String, dynamic>{}
              : _m(_m(existingHelper.first['settings'])['fragment']);
          // Fragment helpers are also created by the existing NPV pipeline
          // with tags such as `frag-out` / `king-frag-out-*`. Their tag is
          // not a capability signal: validate the referenced outbound and
          // its exact fragment tuple, while preserving the original route.
          final alreadyApplied = existingHelper.isNotEmpty &&
              existingHelper.first['protocol'] == 'freedom' &&
              existingFragment['packets'] == fragment['packets'] &&
              existingFragment['length']?.toString() == fragment['length'] &&
              existingFragment['interval']?.toString() == fragment['interval'];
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
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else if (profile.transportNetwork != null &&
          !_supportedXrayTransports.contains(profile.transportNetwork!.trim().toLowerCase())) {
        // Preserve the INVALID state recorded for the explicit network change.
      } else {
        mark('Transport Compatibility', requestedTransport == network
            ? (profile.transportNetwork != null ? applied : supported)
            : unsupported,
            requestedTransport == network
                ? 'Requested transport matches the serialized outbound transport'
                : 'Requested ' + requestedTransport + ' but outbound is configured for ' + network);
      }
    } else if (profile.transportNetwork == null) {
      mark('Transport Compatibility', notApplied);
    }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        mark('Protocol Compatibility', requestedProtocol == actualProtocol
            ? supported : unsupported,
            requestedProtocol == actualProtocol
                ? 'Requested protocol matches the serialized outbound protocol'
                : 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol);
      }
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', notApplied,
          'Profile label is preserved as metadata only; no named runtime preset is bound to the active Xray variant');
    } else { mark('Traffic Transformation Profile', notApplied); }
    if (profile.extensionFields.isNotEmpty) {
      final keys = profile.extensionFields.keys.toList()..sort();
      mark('Unknown Profile Extensions', unsupported,
          'Unknown profile fields are preserved for round-trip but are not injected into Xray: ' + keys.join(', '));
    } else {
      mark('Unknown Profile Extensions', notApplied);
    }

    final roundTripOk = _jsonRoundTripPreserves(root);
    mark('Config Round-trip', roundTripOk ? applied : invalid,
        roundTripOk
            ? 'Complete JSON tree survived encode/decode without field loss or type changes'
            : 'JSON encode/decode changed or rejected part of the configuration tree');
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
    final dpiTransformDegraded = dpiStates.contains(degraded);
    mark('DPI Compatibility',
        !dpiRelevantRequested ? notApplied :
        dpiTransformInvalid ? invalid :
        dpiTransformUnsupported ? unsupported :
        dpiTransformDegraded ? degraded :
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

  /// Resolve the exact configured TLS/REALITY identity to which runtime
  /// observations must be compared. Evidence supplied by a caller is not
  /// sufficient unless it matches the serialized config being verified.
  static Map<String, dynamic> _runtimeVerificationContext(Map config) {
    final outbounds = _l(config['outbounds']);
    final rawIndex = config['kingConfigVerificationOutboundIndex'];
    late final int index;
    if (config.containsKey('kingConfigVerificationOutboundIndex')) {
      // A stale or corrupted explicit binding must fail closed; never fall
      // back to a different proxy and accidentally verify the wrong session.
      if (rawIndex is! int || rawIndex < 0 || rawIndex >= outbounds.length ||
          !_eligibleProxy(outbounds[rawIndex])) {
        return <String, dynamic>{};
      }
      index = rawIndex;
    } else {
      index = _proxyIndex(outbounds, null);
    }
    if (index < 0) return <String, dynamic>{};
    final outbound = _m(outbounds[index]);
    final stream = _m(outbound['streamSettings']);
    final security = (stream['security']?.toString() ?? 'none').toLowerCase();
    final tls = _m(stream['tlsSettings']);
    final reality = _m(stream['realitySettings']);
    return <String, dynamic>{
      'security': security,
      'tls': tls,
      'reality': reality,
      'identity': security == 'reality' ? reality : tls,
    };
  }

  /// Upgrades only explicitly named, already serialized capabilities after
  /// caller-supplied runtime evidence proves bidirectional tunneled traffic.
  /// This method never performs a network test and never manufactures evidence.
  /// Fails closed until evidence is issued by an authenticated native tunnel
  /// telemetry source bound to this exact connection session and outbound.
  ///
  /// The current Android service exposes no authenticated byte counters,
  /// handshake observations, or session-bound evidence channel. A caller-
  /// supplied Map is therefore untrusted input, not runtime proof. Keep this
  /// compatibility entry point, but never promote a capability to VERIFIED.
  static Map<String, dynamic> withRuntimeVerificationEvidence(
    Map config,
    Map<String, dynamic> evidence,
  ) {
    final result = clone(config);
    final report = _m(result['kingConfigTransformationReport']);
    final supplied = evidence['verifiedCapabilities'];
    final rejected = <String>[];
    if (supplied is List) {
      rejected.addAll(supplied.whereType<String>().toSet());
      rejected.sort();
    }
    _downgradeUntrustedVerifiedStatuses(report);
    _recomputeUntrustedAggregates(result, report);
    report['Runtime Verification'] = <String, String>{
      'status': unsupported,
      if (rejected.isNotEmpty) 'rejectedCapabilities': rejected.join(','),
      'detail': 'Caller-supplied evidence is untrusted; authenticated native tunnel telemetry bound to this session is not available',
    };
    // Do not preserve a previously injected verification envelope. It is not
    // authoritative and must never be replayed as evidence for another run.
    result.remove('kingConfigRuntimeVerification');
    result['kingConfigTransformationReport'] = report;
    return result;
  }

  static const Map<String, String> capabilityReportAliases = {
    // Historical/user-facing spellings retained for saved reports and clients.
    'Config round-trip': 'Config Round-trip',
    'TLS Fingerprint validation': 'TLS Fingerprint Validation',
    'Domain Forgery / Domain Configuration': 'Domain Forgery/Configuration',
    'Host Forgery': 'Host Forgery/Configuration',
    'SNI Forgery': 'SNI Configuration',
    'DNS Configuration': 'DNS Configuration/Substitution',
    'TLS Fingerprint Forgery': 'TLS Fingerprint',
    'Certificate/Security Parameters': 'Certificate/Security Parameters',
    'Certificate and Security Parameters': 'Certificate/Security Parameters',
    'REALITY compatibility': 'REALITY Compatibility',
    'Fragment preservation': 'Fragment Preservation',
    'Header preservation': 'Header Preservation',
    // Complete public vocabulary aliases. Canonical report keys remain intact.
    'IP Forgery': 'IP Forgery / IP Configuration',
    'IP Configuration': 'IP/Domain Configuration',
    'IP Pool Configuration': 'IP Pool',
    'IP Range Configuration': 'IP Range',
    'Port Forgery': 'Port Configuration',
    'CDN and Endpoint Configuration': 'CDN/Endpoint Configuration',
    'TLS Fingerprint Profiles': 'TLS Fingerprint',
    'ALPN Selection': 'ALPN Serialization',
    'ECH Configuration': 'ECH Preservation',
    'TLS Handshake': 'TLS Handshake Configuration',
    'SNI and Host Transformation': 'SNI/Host Transformation',
    'Header Transformation': 'Header Configuration',
    'WebSocket Host and Path': 'WebSocket Host/Path',
    'HTTP Host and Header Parameters': 'HTTP Host/Header Parameters',
    'Fragment Configuration': 'Fragmentation Configuration',
    'REALITY Parameters Compatibility': 'REALITY Compatibility',
  };

  /// Returns a compatibility-complete view without inventing success states.
  /// Missing aliases inherit their source adapter result; absent capabilities
  /// remain NOT_APPLIED. Imported VERIFIED labels are never trusted.
  /// Report JSON is caller-controlled data, not proof of a live tunnel.
  /// Until native telemetry is authenticated and bound to a connection session,
  /// all imported VERIFIED labels must be downgraded before aliases are copied.
  static void _downgradeUntrustedVerifiedStatuses(
    Map<String, dynamic> report,
  ) {
    const recognizedStatuses = {
      applied,
      verified,
      supported,
      unsupported,
      invalid,
      notApplied,
      pending,
      degraded,
      experimental,
      deprecated,
      requiresRestart,
      validationFailed,
    };
    for (final entry in report.entries.toList(growable: false)) {
      if (entry.value is! Map) {
        report[entry.key] = <String, dynamic>{
          'status': invalid,
          'detail': 'Malformed capability report entry; expected an object',
        };
        continue;
      }
      final value = _m(entry.value);
      final rawStatus = value['status'];
      if (rawStatus is! String || !recognizedStatuses.contains(rawStatus)) {
        value['status'] = invalid;
        value['detail'] = [
          if (value['detail'] != null) value['detail'].toString(),
          'Unknown or malformed capability status rejected',
        ].join('; ');
        report[entry.key] = value;
        continue;
      }
      if (rawStatus != verified) continue;
      value['status'] = applied;
      value['detail'] = [
        if (value['detail'] != null) value['detail'].toString(),
        'Runtime verification discarded: no authenticated native evidence source',
      ].join('; ');
      report[entry.key] = value;
    }
  }

  /// Rebuilds the engine aggregate after imported VERIFIED labels are
  /// downgraded. The requested-key list is advisory only; missing report
  /// entries count as NOT_APPLIED and can never improve the aggregate.
  static void _recomputeUntrustedAggregates(
    Map config,
    Map<String, dynamic> report,
  ) {
    final requested = config['kingConfigRequestedCapabilities'];
    if (requested is! List) return;
    final keys = requested.whereType<String>().toSet();
    if (keys.isEmpty) return;
    final states = <String>[];
    for (final key in keys) {
      final value = report[key];
      final status = value is Map ? value['status'] : null;
      states.add(status is String ? status : notApplied);
    }
    report['Config Forgery Engine'] = <String, String>{
      'status': _aggregateStatuses(states, ignoreNotApplied: false),
      'detail': 'Recomputed after untrusted VERIFIED claims were downgraded',
    };
  }

  static Map<String, dynamic> reportFrom(Map config) {
    final rawReport = config['kingConfigTransformationReport'];
    // Report inspection is a read operation. Deep-clone the nested report
    // before normalizing untrusted VERIFIED labels or expanding aliases;
    // _m() alone would only copy the outer map and mutate the caller's data.
    final report = rawReport is Map
        ? clone(rawReport)
        : <String, dynamic>{};
    if (report.isEmpty) return report;
    _downgradeUntrustedVerifiedStatuses(report);
    _recomputeUntrustedAggregates(config, report);
    for (final entry in capabilityReportAliases.entries) {
      if (report.containsKey(entry.key)) continue;
      final source = report[entry.value];
      // Aliases are independent snapshots: mutating one display entry
      // must not silently rewrite its canonical adapter evidence.
      report[entry.key] = source is Map
          ? clone(source)
          : <String, String>{'status': notApplied};
    }
    return report;
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, transportNetwork,
      securityMode, networkInterface;
  final bool? muxEnabled, tcpFastOpen;
  final int? muxConcurrency, tcpKeepAliveInterval, tcpKeepAliveIdle;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final List<Map<String, dynamic>> dnsServerRules;
  final String? dnsQueryStrategy, dnsClientIp, dnsTag;
  final bool? dnsDisableCache, dnsDisableFallback,
      dnsDisableFallbackIfMatch, dnsEnableParallelQuery, dnsUseSystemHosts,
      dnsServeStale;
  final int? dnsServeExpiredTtl;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.dnsServerRules = const [],
    this.dnsQueryStrategy, this.dnsClientIp, this.dnsTag,
    this.dnsDisableCache, this.dnsDisableFallback,
    this.dnsDisableFallbackIfMatch, this.dnsEnableParallelQuery,
    this.dnsUseSystemHosts, this.dnsServeStale, this.dnsServeExpiredTtl,
    this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.transportNetwork, this.securityMode, this.networkInterface,
    this.muxEnabled, this.muxConcurrency, this.tcpFastOpen,
    this.tcpKeepAliveInterval, this.tcpKeepAliveIdle,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  /// Profiles are persisted as JSON. Deep-copy nested maps/lists at every
  /// serialization boundary so callers cannot mutate saved owner settings
  /// through a shared nested reference.
  static dynamic _cloneJsonValue(Object? value) {
    if (value is Map) return _cloneJsonMap(value);
    if (value is List) return value.map(_cloneJsonValue).toList();
    return value;
  }

  static Map<String, dynamic> _cloneJsonMap(Map source) => {
    for (final entry in source.entries)
      entry.key.toString(): _cloneJsonValue(entry.value),
  };

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? _cloneJsonMap(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    const knownProfileKeys = <String>{
      'endpointAddress', 'endpointPort', 'selectedIp', 'ipPool', 'ipRanges',
      'ipRangeOffset', 'ipRangeLimit', 'ipRangeCursor', 'domainPool', 'host',
      'sni', 'fingerprint', 'alpn', 'echConfigList', 'tlsParameters',
      'realityParameters', 'headers', 'wsPath', 'dnsServers',
      'dnsServerRules', 'dnsQueryStrategy', 'dnsClientIp', 'dnsTag',
      'dnsDisableCache', 'dnsDisableFallback', 'dnsDisableFallbackIfMatch',
      'dnsEnableParallelQuery', 'dnsUseSystemHosts',
      'dnsServeStale', 'dnsServeExpiredTtl',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'transportProfile', 'protocolProfile',
      'trafficProfile', 'transportNetwork', 'securityMode',
      'networkInterface', 'muxEnabled', 'muxConcurrency', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle',
    };
    final extensions = _cloneJsonMap(Map.fromEntries(
      value.entries.where(
        (entry) => !knownProfileKeys.contains(entry.key.toString()),
      ).map((entry) => MapEntry<String, dynamic>(entry.key.toString(), entry.value)),
    ));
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
      dnsServerRules: value['dnsServerRules'] is List
          ? (value['dnsServerRules'] as List)
              .whereType<Map>()
              .map((item) => _cloneJsonMap(item))
              .toList()
          : const [],
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      dnsClientIp: value['dnsClientIp']?.toString(),
      dnsTag: value['dnsTag']?.toString(),
      dnsDisableCache: value['dnsDisableCache'] is bool
          ? value['dnsDisableCache'] as bool : null,
      dnsDisableFallback: value['dnsDisableFallback'] is bool
          ? value['dnsDisableFallback'] as bool : null,
      dnsDisableFallbackIfMatch: value['dnsDisableFallbackIfMatch'] is bool
          ? value['dnsDisableFallbackIfMatch'] as bool : null,
      dnsEnableParallelQuery: value['dnsEnableParallelQuery'] is bool
          ? value['dnsEnableParallelQuery'] as bool : null,
      dnsUseSystemHosts: value['dnsUseSystemHosts'] is bool
          ? value['dnsUseSystemHosts'] as bool : null,
      dnsServeStale: value['dnsServeStale'] is bool
          ? value['dnsServeStale'] as bool : null,
      dnsServeExpiredTtl: value['dnsServeExpiredTtl'] == null
          ? null : (int.tryParse(value['dnsServeExpiredTtl'].toString()) ?? -1),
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
      transportNetwork: value['transportNetwork']?.toString(),
      securityMode: value['securityMode']?.toString(),
      networkInterface: value['networkInterface']?.toString(),
      muxEnabled: value['muxEnabled'] is bool ? value['muxEnabled'] as bool : null,
      muxConcurrency: value['muxConcurrency'] == null
          ? null : (int.tryParse(value['muxConcurrency'].toString()) ?? 0),
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] == null
          ? null : (int.tryParse(value['tcpKeepAliveInterval'].toString()) ?? -1),
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] == null
          ? null : (int.tryParse(value['tcpKeepAliveIdle'].toString()) ?? -1),
      extensionFields: extensions,
    );
  }

  static Map<String, dynamic> _safeTlsParameters(Map<String, dynamic> source) {
    // Owner-provided TLS fields survive profile round-trips. The profile is
    // stored with FlutterSecureStorage; unsupported secret/extension fields
    // remain visible to strict schema validation and are never applied blindly.
    return _cloneJsonMap(source);
  }

  static Map<String, dynamic> _safeRealityParameters(Map<String, dynamic> source) {
    // Preserve the complete REALITY profile, including owner credentials and
    // future fields. _validRealityOverrides remains the execution allow-list.
    return _cloneJsonMap(source);
  }

  static Map<String, String> _safeHeaders(Map<String, String> source) {
    // Header names and values are validated at the application boundary.
    // Authentication, cookies and provider-specific headers are legitimate
    // transport inputs; silently stripping them here breaks config round-trip
    // and makes the saved profile differ from the owner's explicit request.
    return Map<String, String>.from(source);
  }

  Map<String, dynamic> toJson() => {
    // Spread first: canonical known fields always win over extension collisions.
    ..._cloneJsonMap(extensionFields),
    'endpointAddress': endpointAddress,
    'endpointPort': endpointPortRaw ?? endpointPort,
    'selectedIp': selectedIp,
    'ipPool': List<String>.from(ipPool),
    'ipRanges': List<String>.from(ipRanges),
    'ipRangeOffset': ipRangeOffset,
    'ipRangeLimit': ipRangeLimit,
    'ipRangeCursor': ipRangeCursor,
    'domainPool': List<String>.from(domainPool),
    'host': host,
    'sni': sni,
    'fingerprint': fingerprint,
    'alpn': List<String>.from(alpn),
    'echConfigList': echConfigList,
    'tlsParameters': _safeTlsParameters(tlsParameters),
    'realityParameters': _safeRealityParameters(realityParameters),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'dnsServerRules': dnsServerRules.map(KingConfigTransformationProfile._cloneJsonMap).toList(),
    'dnsQueryStrategy': dnsQueryStrategy,
    'dnsClientIp': dnsClientIp,
    'dnsTag': dnsTag,
    'dnsDisableCache': dnsDisableCache,
    'dnsDisableFallback': dnsDisableFallback,
    'dnsDisableFallbackIfMatch': dnsDisableFallbackIfMatch,
    'dnsEnableParallelQuery': dnsEnableParallelQuery,
    'dnsUseSystemHosts': dnsUseSystemHosts,
    'dnsServeStale': dnsServeStale,
    'dnsServeExpiredTtl': dnsServeExpiredTtl,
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
    'transportNetwork': transportNetwork,
    'securityMode': securityMode,
    'networkInterface': networkInterface,
    'muxEnabled': muxEnabled,
    'muxConcurrency': muxConcurrency,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  /// Exact component-level request inventory. Family adapters are shared,
  /// but a request for one field must never mark every sibling component as
  /// requested/applied in the 190-row report.
  List<int> get requestedComponentIds {
    final ids = <int>{};
    bool hasHeader(String name) => headers.keys.any(
      (key) => key.toLowerCase() == name.toLowerCase(),
    );
    bool hasIp(Iterable<String> values, InternetAddressType type) =>
        values.any((value) =>
            InternetAddress.tryParse(value.trim())?.type == type);
    final endpointValues = <String>[
      if (endpointAddress != null) endpointAddress!,
      if (selectedIp != null) selectedIp!,
      ...ipPool,
    ];
    if (tlsParameters.containsKey('cipherSuites')) ids.add(8);
    if (endpointAddress != null) {
      ids.addAll(const [11, 23]);
      if (InternetAddress.tryParse(endpointAddress!) != null) ids.add(12);
    }
    if (selectedIp != null) { ids.add(12); ids.add(19); ids.add(23); }
    if (hasIp(endpointValues, InternetAddressType.IPv4)) ids.add(13);
    if (hasIp(endpointValues, InternetAddressType.IPv6)) ids.add(14);
    if (ipPool.isNotEmpty) ids.add(16);
    if (ipRanges.isNotEmpty) ids.add(17);
    if (endpointPort != null || endpointPortRaw != null ||
        cdnEndpointPort != null || cdnEndpointPortRaw != null) {
      ids.addAll(const [26, 27, 30]);
    }
    if (host != null) ids.addAll(const [41, 47, 53, 157]);
    if (host != null || hasHeader('host')) ids.add(42);
    if (domainPool.isNotEmpty) {
      ids.addAll(const [43, 55]);
      if (domainPool.any((value) => value.trim().split('.').length > 2)) {
        ids.add(44);
      }
    }
    if (wsPath != null) ids.add(49);
    if (headers.isNotEmpty) ids.addAll(const [52, 97]);
    if (hasHeader('user-agent')) ids.add(98);
    if (hasHeader('accept')) ids.add(99);
    if (hasHeader('accept-encoding')) ids.add(100);
    if (hasHeader('accept-language')) ids.add(101);
    if (hasHeader('cache-control')) ids.add(102);
    if (hasHeader('connection')) ids.add(103);
    if (hasHeader('content-type')) ids.add(104);
    if ((host != null && hasHeader('host')) ||
        (headers.containsKey('Host') && host != null)) ids.add(106);
    if (sni != null || realityParameters.containsKey('serverName')) {
      ids.addAll(const [45, 85]);
    }
    if (fingerprint != null ||
        realityParameters.containsKey('fingerprint')) ids.add(76);
    if (alpn.isNotEmpty) ids.add(84);
    if (echConfigList != null) ids.add(86);
    if (tlsParameters.containsKey('minVersion') ||
        tlsParameters.containsKey('maxVersion')) {
      ids.add(71);
      final versions = [
        tlsParameters['minVersion']?.toString(),
        tlsParameters['maxVersion']?.toString(),
      ];
      if (versions.contains('1.2')) ids.add(72);
      if (versions.contains('1.3')) ids.add(73);
    }
    if (tlsParameters['enableSessionResumption'] != null) ids.add(87);
    if (tlsParameters.containsKey('pinnedPeerCertSha256') ||
        tlsParameters.containsKey('verifyPeerCertByName')) ids.add(89);
    if (dnsServers.isNotEmpty || replaceDnsServers) {
      ids.add(56);
      final schemes = dnsServers.map((value) =>
          Uri.tryParse(value.trim())?.scheme.toLowerCase() ?? '').toSet();
      if (schemes.contains('https') || schemes.contains('https+local')) {
        ids.add(57);
      }
      if (schemes.contains('quic+local')) ids.add(59);
      if (schemes.contains('https') || schemes.contains('https+local') ||
          schemes.contains('quic+local')) {
        ids.add(61);
      }
    }
    if (dnsDisableCache != null ||
        dnsServerRules.any((rule) => rule['disableCache'] != null)) ids.add(62);
    if (dnsDisableFallback != null || dnsDisableFallbackIfMatch != null) ids.add(63);
    if (dnsEnableParallelQuery != null) ids.add(64);
    if (dnsTag != null || dnsQueryStrategy != null || dnsClientIp != null ||
        dnsServerRules.any((rule) =>
            rule['queryStrategy'] != null || rule['clientIP'] != null ||
            rule['tag'] != null)) ids.add(65);
    if (dnsUseSystemHosts != null) ids.add(66);
    if (dnsServeStale != null || dnsServeExpiredTtl != null) ids.add(62);
    if (dnsServerRules.any((rule) =>
        rule['skipFallback'] != null || rule['finalQuery'] != null)) ids.add(63);
    if (dnsServerRules.any((rule) =>
        (rule['expectedIPs'] is List && (rule['expectedIPs'] as List).isNotEmpty) ||
        (rule['unexpectedIPs'] is List && (rule['unexpectedIPs'] as List).isNotEmpty))) {
      ids.add(67);
    }
    if (dnsServerRules.any((rule) =>
        rule['domains'] is List && (rule['domains'] as List).isNotEmpty)) {
      ids.add(70);
    }
    if (transportNetwork != null) {
      ids.addAll(const [3, 4]);
      switch (transportNetwork!.trim().toLowerCase()) {
        case 'tcp': ids.add(31); break;
        case 'quic': ids.add(33); break;
        case 'http': ids.add(34); break;
        case 'ws': ids.add(37); break;
        case 'grpc': ids.add(38); break;
      }
    }
    if (securityMode != null) ids.add(5);
    if (muxEnabled != null || muxConcurrency != null) ids.add(40);
    if (tcpFastOpen != null) ids.add(123);
    if (tcpKeepAliveInterval != null || tcpKeepAliveIdle != null) ids.add(131);
    if (networkInterface != null) ids.add(175);
    if (trafficProfile != null) ids.add(146);
    if (transportProfile != null) ids.add(147);
    if (protocolProfile != null) ids.add(148);
    if (cdnEndpointAddress != null) {
      ids.addAll(const [152, 158, 165]);
      if (InternetAddress.tryParse(cdnEndpointAddress!) != null) ids.add(153);
    }
    if (fragmentLength != null || fragmentInterval != null ||
        fragmentPackets != null) ids.add(183);
    if (packetSegmentation == true) ids.addAll(const [124, 125]);
    if (endpointAddress != null || selectedIp != null || ipPool.isNotEmpty ||
        ipRanges.isNotEmpty || domainPool.isNotEmpty || host != null ||
        sni != null || fingerprint != null || alpn.isNotEmpty ||
        echConfigList != null || tlsParameters.isNotEmpty ||
        realityParameters.isNotEmpty || headers.isNotEmpty || wsPath != null ||
        dnsServers.isNotEmpty || dnsServerRules.isNotEmpty ||
        dnsQueryStrategy != null || dnsClientIp != null || dnsTag != null ||
        dnsDisableCache != null || dnsDisableFallback != null ||
        dnsDisableFallbackIfMatch != null || dnsEnableParallelQuery != null ||
        dnsUseSystemHosts != null || cdnEndpointAddress != null ||
        fragmentLength != null || fragmentInterval != null ||
        fragmentPackets != null || packetSegmentation == true ||
        transportProfile != null || protocolProfile != null ||
        trafficProfile != null) {
      ids.addAll(const [185, 186, 187]);
    }
    return ids.toList()..sort();
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      transportProfile != null || protocolProfile != null;

  bool get hasDnsChanges => dnsServers.isNotEmpty || dnsServerRules.isNotEmpty ||
      dnsQueryStrategy != null || dnsClientIp != null || dnsTag != null ||
      dnsDisableCache != null || dnsDisableFallback != null ||
      dnsDisableFallbackIfMatch != null || dnsEnableParallelQuery != null ||
      dnsUseSystemHosts != null || dnsServeStale != null ||
      dnsServeExpiredTtl != null || replaceDnsServers;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty || dnsServerRules.isNotEmpty ||
        dnsQueryStrategy != null || dnsClientIp != null || dnsTag != null ||
        dnsDisableCache != null || dnsDisableFallback != null ||
        dnsDisableFallbackIfMatch != null || dnsEnableParallelQuery != null ||
        dnsUseSystemHosts != null || dnsServeStale != null ||
        dnsServeExpiredTtl != null || replaceDnsServers) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (transportNetwork != null) 'Transport Compatibility',
    if (securityMode != null) 'Security Configuration',
    if (muxEnabled != null || muxConcurrency != null) 'Multiplexing Configuration',
    if (tcpFastOpen != null || tcpKeepAliveInterval != null ||
        tcpKeepAliveIdle != null) 'Socket Options',
    if (networkInterface != null) 'Network Interface Configuration',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
  ];
}


/// Unified, evidence-aware facade for the 190 requested configuration components.
/// It delegates actual Xray transformations to the existing loss-preserving
/// engine above; the catalog never pretends that an unimplemented Core/OS
/// capability is active. Runtime verification remains a separate evidence gate.
class KingUnifiedForgeryTrafficIdentityEngine {
  static const int componentCount = 190;
  static const String statusImplemented = 'IMPLEMENTED';
  static const String statusTested = 'TESTED';
  static const String statusVerified = 'VERIFIED';
  static const String statusUnavailable = 'UNAVAILABLE';
  static const String statusPlanned = 'PLANNED';

  static const List<String> _componentRows = [
    '1|Protocol',
    '2|Protocol Version',
    '3|Connection Type',
    '4|Network Type',
    '5|Security Mode',
    '6|Authentication Mode',
    '7|Encryption Mode',
    '8|Cipher Suite',
    '9|Key Exchange',
    '10|Session Mode',
    '11|Server Address',
    '12|Server IP',
    '13|IPv4',
    '14|IPv6',
    '15|Dual Stack',
    '16|IP Pool',
    '17|IP Range',
    '18|IP Rotation',
    '19|IP Selection',
    '20|IP Reputation',
    '21|IP Geolocation',
    '22|Source IP',
    '23|Destination IP',
    '24|Address Family',
    '25|Route Preference',
    '26|Server Port',
    '27|Destination Port',
    '28|Source Port',
    '29|Port Range',
    '30|Port Selection',
    '31|TCP',
    '32|UDP',
    '33|QUIC',
    '34|HTTP',
    '35|HTTP/2',
    '36|HTTP/3',
    '37|WebSocket',
    '38|gRPC',
    '39|Raw Transport',
    '40|Multiplexing',
    '41|Host',
    '42|Host Header',
    '43|Domain',
    '44|Subdomain',
    '45|Server Name',
    '46|Authority',
    '47|Destination Host',
    '48|Origin',
    '49|Path',
    '50|URL',
    '51|Query Parameters',
    '52|Header Compatibility',
    '53|Virtual Host',
    '54|Domain Resolution',
    '55|Domain Validation',
    '56|DNS Server',
    '57|DNS-over-HTTPS',
    '58|DNS-over-TLS',
    '59|DNS-over-QUIC',
    '60|DNS-over-HTTP/3',
    '61|Encrypted DNS',
    '62|DNS Cache',
    '63|DNS Fallback',
    '64|DNS Parallel Query',
    '65|DNS Routing Tag',
    '66|System Hosts Integration',
    '67|DNS Response Validation',
    '68|DNS Latency',
    '69|DNS Availability',
    '70|Split DNS',
    '71|TLS Version',
    '72|TLS 1.2',
    '73|TLS 1.3',
    '74|ClientHello',
    '75|ClientHello Profile',
    '76|TLS Fingerprint',
    '77|JA3 Compatibility',
    '78|JA4 Compatibility',
    '79|Cipher Ordering',
    '80|Extension Ordering',
    '81|Supported Groups',
    '82|Signature Algorithms',
    '83|Key Share',
    '84|ALPN',
    '85|SNI',
    '86|ECH Compatibility',
    '87|Session Resumption',
    '88|Session Tickets',
    '89|Certificate Validation',
    '90|Certificate Chain',
    '91|OCSP',
    '92|TLS Handshake',
    '93|Handshake Timing',
    '94|TLS Record Compatibility',
    '95|TLS Error Recovery',
    '96|HTTP Method',
    '97|HTTP Headers',
    '98|User-Agent',
    '99|Accept',
    '100|Accept-Encoding',
    '101|Accept-Language',
    '102|Cache-Control',
    '103|Connection Header',
    '104|Content-Type',
    '105|Content-Length',
    '106|Host Header Consistency',
    '107|HTTP Request Pattern',
    '108|HTTP Response Pattern',
    '109|Keep-Alive',
    '110|Cookie Handling',
    '111|Redirect Handling',
    '112|HTTP Status Validation',
    '113|HTTP/2 Settings',
    '114|HTTP/2 Stream Management',
    '115|HTTP/3 Settings',
    '116|MTU',
    '117|MSS',
    '118|PMTU Discovery',
    '119|TCP Window',
    '120|Window Scaling',
    '121|TCP Timestamp',
    '122|TCP Options',
    '123|TCP Fast Open',
    '124|TCP Segmentation',
    '125|Packet Fragmentation Compatibility',
    '126|Packet Size Distribution',
    '127|Packet Timing',
    '128|Retransmission',
    '129|Congestion Control',
    '130|Flow Control',
    '131|Keepalive',
    '132|Connection Timeout',
    '133|Idle Timeout',
    '134|UDP Behavior',
    '135|UDP Fragmentation Compatibility',
    '136|Traffic Pattern Analysis',
    '137|Traffic Classification',
    '138|Flow Metadata',
    '139|Packet Sequence Analysis',
    '140|Burst Pattern Analysis',
    '141|Inter-Packet Timing',
    '142|Directional Traffic Pattern',
    '143|Upload/Download Ratio',
    '144|Connection Duration',
    '145|Session Behavior',
    '146|Protocol Behavior Profile',
    '147|Transport Compatibility Profile',
    '148|Application Compatibility Profile',
    '149|Traffic Consistency Validation',
    '150|Anomaly Detection',
    '151|CDN Provider',
    '152|CDN Host',
    '153|CDN IP',
    '154|Edge Selection',
    '155|Edge Availability',
    '156|Origin Server',
    '157|Origin Host',
    '158|Origin Validation',
    '159|Reverse Proxy',
    '160|Proxy Compatibility',
    '161|Domain-to-CDN Mapping',
    '162|CDN Health',
    '163|CDN Latency',
    '164|CDN Failover',
    '165|Custom Domain Compatibility',
    '166|Routing Profile',
    '167|Default Gateway',
    '168|Static Route',
    '169|Split Tunneling',
    '170|Full Tunneling',
    '171|NAT Type',
    '172|NAT Traversal',
    '173|UDP Hole Punching Compatibility',
    '174|IPv4/IPv6 Route Selection',
    '175|Network Interface',
    '176|Wi-Fi Compatibility',
    '177|Mobile Network Compatibility',
    '178|MTU Path Compatibility',
    '179|Route Health',
    '180|Path Failover',
    '181|DPI Classification Analysis',
    '182|DPI Compatibility Profile',
    '183|Obfuscation Compatibility',
    '184|Protocol Adaptation',
    '185|Configuration Normalization',
    '186|Configuration Consistency',
    '187|Parameter Dependency Validation',
    '188|Real Tunnel Traffic Verification',
    '189|Leak and Privacy Verification',
    '190|Recovery and Failover Verification',
  ];

  // Only these components have concrete configuration adapters in the current
  // Xray transformation layer. This is implementation scope, not live proof.
  static const Set<int> _implementedIds = {3, 4, 5, 8, 11, 12, 13, 14, 16, 17, 19, 23, 24, 26, 27, 30, 31, 33, 34, 37, 38, 40, 41, 42, 43, 44, 45, 47, 49, 52, 53, 55, 56, 57, 59, 61, 62, 63, 64, 65, 66, 67, 70, 71, 72, 73, 76, 84, 85, 86, 87, 89, 97, 98, 99, 100, 101, 102, 103, 104, 106, 123, 131, 146, 152, 153, 156, 157, 158, 165, 175, 183, 185, 186, 187};
  // These require runtime/data-plane engines outside the current Xray config adapter.
  // They are explicitly unavailable here until those adapters are connected.
  static const Set<int> _unavailableIds = {181, 182, 188, 189, 190};
  // These have an identified implementation path but no complete adapter yet.
  static const Set<int> _plannedIds = {1, 2, 6, 7, 9, 10, 15, 18, 20, 21, 22, 25, 28, 29, 32, 35, 36, 39, 46, 48, 50, 51, 54, 58, 60, 68, 69, 74, 75, 77, 78, 79, 80, 81, 82, 83, 88, 90, 91, 92, 93, 94, 95, 96, 105, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 124, 125, 126, 127, 128, 129, 130, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 147, 148, 149, 150, 151, 154, 155, 159, 160, 161, 162, 163, 164, 166, 167, 168, 169, 170, 171, 172, 173, 174, 176, 177, 178, 179, 180, 184};

  static const Map<int, String> _adapterOverrides = {
    3: 'Transport Compatibility',
    4: 'Transport Compatibility',
    5: 'Security Configuration',
    8: 'TLS/Certificate Security Parameters',
    31: 'Transport Compatibility',
    33: 'Transport Compatibility',
    34: 'Transport Compatibility',
    38: 'Transport Compatibility',
    40: 'Multiplexing Configuration',
    123: 'Socket Options',
    131: 'Socket Options',
    175: 'Network Interface Configuration',
    11: 'IP/Domain Configuration',
    12: 'IP/Domain Configuration',
    13: 'IP/Domain Configuration',
    14: 'IP/Domain Configuration',
    16: 'IP Pool',
    17: 'IP Range',
    19: 'IP/Domain Configuration',
    23: 'IP/Domain Configuration',
    24: 'IP/Domain Configuration',
    26: 'Port Configuration',
    27: 'Port Configuration',
    30: 'Port Configuration',
    37: 'Transport Compatibility',
    41: 'Host Forgery/Configuration',
    42: 'Host Forgery/Configuration',
    43: 'Domain Forgery/Configuration',
    44: 'Domain Forgery/Configuration',
    45: 'SNI Configuration',
    47: 'Host Forgery/Configuration',
    49: 'WebSocket Host/Path and HTTP Headers',
    52: 'WebSocket Host/Path and HTTP Headers',
    53: 'Host Forgery/Configuration',
    55: 'Domain Forgery/Configuration',
    56: 'DNS Configuration/Substitution',
    57: 'DNS Configuration/Substitution',
    59: 'DNS Configuration/Substitution',
    61: 'DNS Configuration/Substitution',
    62: 'DNS Configuration/Substitution',
    63: 'DNS Configuration/Substitution',
    64: 'DNS Configuration/Substitution',
    65: 'DNS Configuration/Substitution',
    67: 'DNS Configuration/Substitution',
    70: 'DNS Configuration/Substitution',
    71: 'TLS/Certificate Security Parameters',
    72: 'TLS/Certificate Security Parameters',
    73: 'TLS/Certificate Security Parameters',
    76: 'TLS Fingerprint',
    84: 'ALPN Serialization',
    85: 'SNI Configuration',
    86: 'ECH Preservation',
    87: 'TLS/Certificate Security Parameters',
    89: 'TLS/Certificate Security Parameters',
    97: 'WebSocket Host/Path and HTTP Headers',
    98: 'WebSocket Host/Path and HTTP Headers',
    99: 'WebSocket Host/Path and HTTP Headers',
    100: 'WebSocket Host/Path and HTTP Headers',
    101: 'WebSocket Host/Path and HTTP Headers',
    102: 'WebSocket Host/Path and HTTP Headers',
    103: 'WebSocket Host/Path and HTTP Headers',
    104: 'WebSocket Host/Path and HTTP Headers',
    106: 'WebSocket Host/Path and HTTP Headers',
    146: 'Traffic Transformation Profile',
    152: 'CDN/Endpoint Configuration',
    153: 'CDN/Endpoint Configuration',
    156: 'IP/Domain Configuration',
    157: 'Host Forgery/Configuration',
    158: 'CDN/Endpoint Configuration',
    165: 'CDN/Endpoint Configuration',
    183: 'Fragmentation Configuration',
    185: 'Config Round-trip',
    186: 'Config Round-trip',
    187: 'Config Forgery Engine',
  };

  static const Map<int, String> _detailById = {
    3: 'Connection transport is explicitly selected on the Xray outbound; transport-specific settings are preserved, not fabricated.',
    4: 'The Xray transport network is applied only from its supported transport registry.',
    5: 'Security mode is applied only when the selected TLS/REALITY settings are already valid or explicitly configured.',
    8: 'Cipher-suite values are accepted only through the existing TLS parameter validator; wire-order control is not implied.',
    31: 'TCP transport selection is serialized into streamSettings.network.',
    33: 'QUIC transport selection is serialized into streamSettings.network; UDP reachability is separately verified.',
    34: 'HTTP transport selection is serialized; HTTP/2 or HTTP/3 negotiation is not inferred.',
    38: 'gRPC transport selection is serialized while existing service settings are preserved.',
    40: 'Xray outbound mux enabled/concurrency settings are applied with bounded validation.',
    123: 'TCP Fast Open is applied through the selected outbound sockopt when requested.',
    131: 'TCP keepalive interval/idle values are applied through Xray sockopt where supported by the runtime.',
    175: 'An explicit interface binding is applied through Xray sockopt.interface; OS acceptance is runtime-specific.',
    11: 'Explicit endpoint address is serialized into the selected Xray outbound.',
    12: 'An explicit IP endpoint is supported; reachability and reputation are not inferred.',
    13: 'IPv4 endpoint values are validated and serialized.',
    14: 'IPv6 endpoint values are validated and serialized; end-to-end IPv6 route health is not implied.',
    16: 'Explicit IP alternatives are serialized into the selected endpoint list.',
    17: 'CIDR ranges are validated and materialized through bounded, resumable pages.',
    19: 'Explicit owner-selected endpoint alternatives are serialized; automatic rotation is not implied.',
    23: 'Destination endpoint address is applied only when explicitly supplied.',
    24: 'Address family is inferred from a validated literal IP; dual-stack connectivity is not implied.',
    26: 'Explicit destination port is validated in the 1..65535 range and serialized.',
    27: 'Destination port is applied to the selected endpoint object.',
    30: 'A single explicit port can be applied; range scanning/rotation is not part of this adapter.',
    37: 'WebSocket transport selection is serialized into streamSettings.network; path and headers remain separately validated.',
    41: 'Host is applied only to supported transport settings.',
    42: 'Host header is merged case-insensitively while preserving unrelated headers.',
    43: 'Explicit domain alternatives are validated and serialized; DNS resolution is separate.',
    44: 'Subdomains are accepted as validated explicit domain alternatives.',
    45: 'SNI is applied only when TLS/REALITY and ECH constraints remain compatible.',
    47: 'Destination host uses the supported Host adapter; origin routing is not inferred.',
    49: 'Transport path is applied only to supported WebSocket/HTTP-compatible settings.',
    52: 'Header names/values are validated and merged without deleting unrelated user headers.',
    53: 'Virtual-host compatibility is represented by the supported Host header adapter.',
    55: 'Domain syntax is validated before an explicit domain is serialized.',
    56: 'DNS resolver entries are validated and merged while preserving existing DNS settings.',
    57: 'HTTPS DNS resolver URI input is accepted; actual DoH negotiation still depends on the selected core.',
    59: 'Xray DNS-over-QUIC local resolver URI is accepted only in the documented quic+local form.',
    61: 'Encrypted DNS is limited to documented HTTPS and QUIC-local resolver forms; DNS-over-TLS and HTTP/3 are not implied.',
    62: 'Global DNS cache disablement is serialized into the Xray DNS object.',
    63: 'Global DNS fallback and fallback-if-match controls are serialized into the Xray DNS object.',
    64: 'Xray parallel DNS query mode is enabled or disabled explicitly; this is not random rotation.',
    65: 'DNS query strategy, EDNS client subnet and DNS outbound tag are serialized as explicit Xray DNS policy.',
    66: 'Xray useSystemHosts is enabled or disabled explicitly; this does not prove DNS leak prevention.',
    67: 'DNS response validation uses explicit expectedIPs/unexpectedIPs filters on scoped upstreams.',
    70: 'Domain-scoped DNS upstream rules are serialized without replacing unrelated DNS servers.',
    71: 'TLS minVersion/maxVersion are validated against the existing Xray TLS schema.',
    72: 'TLS 1.2 can be selected through the validated TLS version fields.',
    73: 'TLS 1.3 can be selected; ECH enforces TLS 1.3 compatibility.',
    76: 'Supported Xray fingerprint labels are serialized; the emitted ClientHello is not independently verified.',
    84: 'ALPN tokens are validated and serialized into compatible TLS settings.',
    85: 'SNI is serialized only when TLS/REALITY and ECH identity constraints pass.',
    86: 'ECH configuration is validated and preserved; successful negotiation is not claimed.',
    87: 'The Xray TLS session-resumption toggle is supported when accepted by the selected TLS schema.',
    89: 'Peer-name validation and SHA-256 certificate pin fields are schema-validated.',
    97: 'User-supplied HTTP headers are applied only on supported transports.',
    98: 'User-Agent can be supplied as an ordinary header on supported transports.',
    99: 'Accept can be supplied as an ordinary header on supported transports.',
    100: 'Accept-Encoding can be supplied as an ordinary header on supported transports.',
    101: 'Accept-Language can be supplied as an ordinary header on supported transports.',
    102: 'Cache-Control can be supplied as an ordinary header on supported transports.',
    103: 'Connection can be supplied as an ordinary header on supported transports.',
    104: 'Content-Type can be supplied as an ordinary header on supported transports.',
    106: 'Host consistency is checked against the separately supplied host value.',
    146: 'Named traffic-profile labels resolve only to existing Xray strategies; this is not full application impersonation.',
    152: 'CDN endpoint host can be supplied explicitly; provider identity is not inferred.',
    153: 'An explicit CDN IP endpoint can be serialized; edge reachability is not inferred.',
    156: 'An explicit origin endpoint may be serialized without inventing origin details.',
    157: 'Origin host uses the supported Host adapter.',
    158: 'CDN endpoint syntax and port dependencies are validated before application.',
    165: 'Custom domain values are supported only through explicit host/domain adapters.',
    183: 'Xray TLS fragmentation configuration is available; it is not IP packet fragmentation.',
    185: 'JSON round-trip normalization preserves unknown nested keys and value types.',
    186: 'Known configuration dependencies and conflicting values are checked before application.',
    187: 'Parameter dependencies are validated by the existing transformation pipeline.',
  };

  static String _sectionFor(int id) {
    for (final row in _sectionBounds) {
      final parts = row.split('|');
      final start = int.parse(parts[0]);
      final end = int.parse(parts[1]);
      if (id >= start && id <= end) return parts[2];
    }
    return 'Unknown';
  }

  static const List<String> _sectionBounds = [
    '1|10|A', '11|25|B', '26|40|C', '41|55|D',
    '56|70|E', '71|95|F', '96|115|G', '116|135|H',
    '136|150|I', '151|165|J', '166|180|K', '181|190|L',
  ];

  static String _adapterFor(int id) {
    final override = _adapterOverrides[id];
    if (override != null) return override;
    if (id >= 1 && id <= 10) return 'Protocol Compatibility';
    if (id >= 11 && id <= 25) return 'IP/Domain Configuration';
    if (id >= 26 && id <= 30) return 'Port Configuration';
    if (id >= 31 && id <= 40) return 'Transport Compatibility';
    if (id >= 41 && id <= 55) return 'Domain Forgery/Configuration';
    if (id >= 56 && id <= 70) return 'DNS Configuration/Substitution';
    if (id >= 71 && id <= 95) return 'TLS Configuration';
    if (id >= 96 && id <= 115) return 'HTTP Host/Header Parameters';
    if (id >= 116 && id <= 135) return 'Packet Segmentation';
    if (id >= 136 && id <= 150) return 'Traffic Transformation Profile';
    if (id >= 151 && id <= 165) return 'CDN/Endpoint Configuration';
    if (id >= 166 && id <= 180) return 'Routing Profile';
    return 'DPI Compatibility';
  }

  static String _implementationStatus(int id) {
    if (_implementedIds.contains(id)) return statusImplemented;
    if (_unavailableIds.contains(id)) return statusUnavailable;
    if (_plannedIds.contains(id)) return statusPlanned;
    return statusUnavailable;
  }

  static List<Map<String, dynamic>> get catalog {
    return List<Map<String, dynamic>>.unmodifiable([
      for (var index = 0; index < _componentRows.length; index++)
        () {
          final parts = _componentRows[index].split('|');
          final id = index + 1;
          return <String, dynamic>{
            'id': id,
            'section': _sectionFor(id),
            'name': parts[1],
            'adapter': _adapterFor(id),
            'status': _implementationStatus(id),
            'detail': _detailById[id] ??
                'No dedicated executable adapter is currently connected for this component.',
          };
        }(),
    ]);
  }

  /// Executes the existing loss-preserving Xray transformation and returns
  /// its output together with a 190-row capability/evidence report.
  /// The envelope keeps diagnostics outside the core config payload.
  static Map<String, dynamic> transformAndInspect(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final transformed = KingConfigProfileTransformationEngine.apply(
      source, profile, outboundTag: outboundTag,
    );
    return <String, dynamic>{
      'config': transformed,
      'coverage': inspect(transformed),
      'adapterReport':
          KingConfigProfileTransformationEngine.reportFrom(transformed),
    };
  }

  /// Reports implementation readiness separately from per-config adapter
  /// evidence. Neither a catalog status nor serialized config can prove a
  /// successful handshake, tunneled traffic, leak-free routing, or DPI bypass.
  static Map<String, dynamic> inspect(Map config) {
    final adapterReport =
        KingConfigProfileTransformationEngine.reportFrom(config);
    final rawRequestedIds = config['kingConfigRequestedComponentIds'];
    final requestedIds = rawRequestedIds is List
        ? rawRequestedIds
            .map((value) => int.tryParse(value.toString()))
            .whereType<int>()
            .toSet()
        : <int>{};
    final rows = <Map<String, dynamic>>[];
    for (final component in catalog) {
      final id = component['id'] as int;
      final adapter = component['adapter'] as String;
      final evidence = adapterReport[adapter];
      final evidenceMap = evidence is Map
          ? Map<String, dynamic>.from(evidence)
          : <String, dynamic>{};
      rows.add(<String, dynamic>{
        ...component,
        'requested': requestedIds.contains(id),
        'configStatus': requestedIds.contains(id)
            ? evidenceMap['status'] ?? 'NOT_APPLIED'
            : 'NOT_APPLIED',
        if (requestedIds.contains(id) && evidenceMap['detail'] != null)
          'configDetail': evidenceMap['detail'].toString(),
        'runtimeVerified': false,
        if (_detailById.containsKey(id))
          'implementationNote': _detailById[id],
      });
    }
    final counts = <String, int>{
      statusImplemented: 0,
      statusTested: 0,
      statusVerified: 0,
      statusUnavailable: 0,
      statusPlanned: 0,
    };
    for (final row in rows) {
      final state = row['status'] as String;
      counts[state] = (counts[state] ?? 0) + 1;
    }
    return <String, dynamic>{
      'engine': 'KING Unified Forgery & Traffic Identity Simulation Engine',
      'schemaVersion': 1,
      'componentCount': rows.length,
      'counts': counts,
      'runtimeTrafficVerified': false,
      'dpiBypassVerified': false,
      'components': rows,
      'evidenceBoundary':
          'IMPLEMENTED describes code-path availability only. TESTED requires a passing test record. VERIFIED requires authenticated live tunnel evidence bound to this session. Config serialization is never runtime proof.',
    };
  }
}
