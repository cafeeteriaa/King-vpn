import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

/// Deterministic, fail-closed configuration pipeline for supported Xray
/// transport, DNS and routing settings. This module deliberately does not
/// synthesize client fingerprints, impersonate third-party services, or
/// claim DPI bypass. APPLIED means the JSON was safely composed only.
class KingTransportCompatibilityPipeline {
  static const String applied = 'APPLIED';
  static const String unchanged = 'UNCHANGED';
  static const String invalid = 'INVALID';
  static const String unsupported = 'UNSUPPORTED';
  static const String pending = 'PENDING';

  static const Set<String> _transports = {
    'tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp', 'splithttp'
  };
  static const Map<String, String> _transportSections = {
    'ws': 'wsSettings',
    'grpc': 'grpcSettings',
    'tcp': 'tcpSettings',
    'httpupgrade': 'httpupgradeSettings',
    'xhttp': 'xhttpSettings',
    'splithttp': 'splithttpSettings',
  };

  static Map<String, dynamic> _cloneMap(Map source) =>
      Map<String, dynamic>.from(jsonDecode(jsonEncode(source)) as Map);

  static dynamic _cloneValue(Object? value) => jsonDecode(jsonEncode(value));

  static Map<String, dynamic> _deepMerge(Map current, Map patch) {
    final result = _cloneMap(current);
    for (final entry in patch.entries) {
      final key = entry.key.toString();
      final old = result[key];
      result[key] = old is Map && entry.value is Map
          ? _deepMerge(old, entry.value as Map)
          : _cloneValue(entry.value);
    }
    return result;
  }

  static bool _validHost(String value) {
    // Validate the exact serialized value; trimming only for validation can
    // mark a config APPLIED while the runtime receives an invalid host.
    if (value != value.trim()) return false;
    final host = value;
    if (host.isEmpty || host.length > 253 ||
        host.contains(RegExp(r'[\s/@?#]'))) return false;
    final labels = host.split('.');
    return labels.length >= 2 && labels.every((label) =>
        label.isNotEmpty && label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
            .hasMatch(label));
  }

  static bool _validDnsServer(Object? value) {
    if (value is! String || value.isEmpty ||
        value.runes.any((r) => r < 32 || r == 127 || r == 92)) return false;
    // Do not validate a normalized copy and then serialize the unnormalized
    // input. Leading/trailing whitespace is invalid for DNS endpoints too.
    if (value != value.trim()) return false;
    final text = value;
    if (text.isEmpty || RegExp(r'\s').hasMatch(text)) return false;
    if (InternetAddressLike.isIp(text)) return true;
    if (!text.contains('://')) return _validHost(text);
    final uri = Uri.tryParse(text);
    if (uri == null ||
        (uri.scheme != 'https' && uri.scheme != 'https+local') ||
        !(_validHost(uri.host) || InternetAddressLike.isIp(uri.host)) ||
        uri.userInfo.isNotEmpty || uri.hasFragment) return false;
    try {
      return !uri.hasPort || (uri.port > 0 && uri.port <= 65535);
    } catch (_) {
      return false;
    }
  }

  static bool _validTlsHost(String value) {
    if (value != value.trim()) return false;
    final candidate = value;
    if (candidate.isEmpty) return false;
    if (InternetAddress.tryParse(candidate) != null) return true;
    if (candidate.startsWith('[') && candidate.endsWith(']') &&
        InternetAddress.tryParse(candidate.substring(1, candidate.length - 1))
            ?.type == InternetAddressType.IPv6) return true;
    return _validHost(candidate);
  }

  static bool _validTlsName(String value) {
    return value.isEmpty || value == 'FromMitM' || _validTlsHost(value);
  }

  static bool _validEchConfigList(String value) {
    if (value != value.trim()) return false;
    if (value.runes.any((r) => r < 32 || r == 127 || r == 92)) return false;
    final candidate = value.trim();
    if (candidate.isEmpty) return true;
    if (RegExp(r'\s').hasMatch(candidate)) return false;
    var lookup = candidate;
    final plus = lookup.indexOf('+');
    final hasDomainPrefix = plus > 0 &&
        const ['https://', 'h2c://', 'udp://'].any(
          (scheme) => lookup.substring(plus + 1).startsWith(scheme),
        );
    if (hasDomainPrefix) {
      final domain = lookup.substring(0, plus);
      if (!_validTlsHost(domain)) return false;
      lookup = lookup.substring(plus + 1);
    }
    final uri = Uri.tryParse(lookup);
    if (uri != null && uri.hasScheme) {
      if (!const {'https', 'h2c', 'udp'}.contains(uri.scheme) ||
          !(_validHost(uri.host) || InternetAddress.tryParse(uri.host) != null) ||
          uri.userInfo.isNotEmpty || uri.hasFragment) return false;
      try {
        return !uri.hasPort || (uri.port > 0 && uri.port <= 65535);
      } catch (_) {
        return false;
      }
    }
    try {
      return base64.decode(base64.normalize(
          candidate.replaceAll('-', '+').replaceAll('_', '/'))).isNotEmpty;
    } catch (_) {
      return false;
    }
  }

  /// Validates common Xray DNS policy fields and preserves unknown extensions.
  static bool _validDnsProfile(Map dns) {
    final servers = dns['servers'];
    if (servers is! List || servers.isEmpty ||
        servers.any((server) => !_validDnsServer(server))) return false;
    final strategy = dns['queryStrategy'];
    if (strategy != null &&
        !const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy)) return false;
    for (final key in const [
      'disableCache', 'disableFallback', 'disableFallbackIfMatch',
    ]) {
      if (dns[key] != null && dns[key] is! bool) return false;
    }
    final clientIp = dns['clientIp'];
    if (clientIp != null &&
        (clientIp is! String || InternetAddress.tryParse(clientIp) == null)) {
      return false;
    }
    final tag = dns['tag'];
    if (tag != null && (tag is! String || tag.isEmpty || tag.length > 256 ||
        tag.runes.any((r) => r < 32 || r == 127))) return false;
    final hosts = dns['hosts'];
    if (hosts != null) {
      if (hosts is! Map) return false;
      for (final entry in hosts.entries) {
        if (entry.key is! String || (entry.key as String).isEmpty ||
            (entry.key as String).length > 253 ||
            (entry.value is! String && entry.value is! List)) return false;
        final values = entry.value is List ? entry.value as List : [entry.value];
        if (values.isEmpty || values.any((value) =>
            value is! String || value.isEmpty || value.length > 253 ||
            value.runes.any((r) => r < 32 || r == 127))) return false;
      }
    }
    return true;
  }

  /// Checks common Xray routing fields while retaining forward-compatible
  /// extension keys and rule payloads unknown to this bridge.
  static bool _validRouting(Map routing) {
    final strategy = routing['domainStrategy'];
    if (strategy != null &&
        !const {'AsIs', 'IPIfNonMatch', 'IPOnDemand'}.contains(strategy)) {
      return false;
    }
    final matcher = routing['domainMatcher'];
    if (matcher != null && !const {'linear', 'hybrid'}.contains(matcher)) {
      return false;
    }
    final rules = routing['rules'];
    if (rules != null) {
      if (rules is! List) return false;
      for (final rule in rules) {
        if (rule is! Map) return false;
        for (final key in const ['type', 'outboundTag', 'balancerTag']) {
          final value = rule[key];
          if (value != null && (value is! String || value.isEmpty ||
              value.length > 256 ||
              value.runes.any((r) => r < 32 || r == 127))) return false;
        }
        for (final key in const [
          'domain', 'ip', 'port', 'network', 'protocol', 'inboundTag',
          'attrs', 'source', 'user',
        ]) {
          final value = rule[key];
          if (value != null && value is! List && value is! String) return false;
          if (value is List && value.any((item) =>
              item is! String || item.isEmpty || item.length > 2048 ||
              item.runes.any((r) => r < 32 || r == 127))) return false;
          if (value is String && (value.length > 8192 ||
              value.runes.any((r) => r < 32 || r == 127))) return false;
        }
      }
    }
    return true;
  }

  /// Validates Xray outbound mux controls while preserving unknown fields.
  static bool _validMux(Map mux) {
    final enabled = mux['enabled'];
    if (enabled != null && enabled is! bool) return false;
    for (final key in const ['concurrency', 'xudpConcurrency']) {
      final value = mux[key];
      if (value != null &&
          (value is! int || value < -1 || value > 1024)) return false;
    }
    final udp443 = mux['xudpProxyUDP443'];
    if (udp443 != null &&
        !const {'reject', 'allow', 'skip'}.contains(udp443)) return false;
    return true;
  }

  /// Validates Xray socket options without discarding unknown extension keys.
  /// These options tune the existing outbound dialer; they do not claim that a
  /// route is reachable or that a network filter has been bypassed.
  static bool _validSockopt(Map sockopt) {
    const boolFields = {
      'tcpFastOpen', 'tcpNoDelay', 'tcpKeepAlive', 'tcpMptcp',
      'acceptProxyProtocol', 'v6only',
    };
    for (final key in boolFields) {
      if (sockopt[key] != null && sockopt[key] is! bool) return false;
    }
    const integerFields = {
      'mark', 'tcpKeepAliveInterval', 'tcpKeepAliveIdle',
      'tcpKeepAliveCount', 'tcpUserTimeout',
    };
    for (final key in integerFields) {
      final value = sockopt[key];
      if (value != null && (value is! int || value < 0 || value > 0x7fffffff)) {
        return false;
      }
    }
    for (final key in const ['interface', 'dialerProxy', 'domainStrategy', 'tproxy']) {
      final value = sockopt[key];
      if (value != null && (value is! String || value.length > 256 ||
          value.runes.any((r) => r < 32 || r == 127))) return false;
    }
    final happyEyeballs = sockopt['happyEyeballs'];
    if (happyEyeballs != null) {
      if (happyEyeballs is! Map) return false;
      for (final key in const ['tryDelayMs', 'prioritizeIPv6', 'interleave']) {
        final value = happyEyeballs[key];
        if (value != null && value is! int && value is! bool) return false;
        if (value is int && (value < 0 || value > 60000)) return false;
      }
    }
    return true;
  }

  static bool _validReality(Map reality) {
    final serverName = reality['serverName'];
    if (serverName != null && (serverName is! String || !_validTlsHost(serverName))) return false;
    final fingerprint = reality['fingerprint'];
    if (fingerprint != null && (fingerprint is! String || fingerprint.isEmpty || fingerprint.length > 64 || !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(fingerprint))) return false;
    final publicKey = reality['publicKey'];
    if (publicKey != null && (publicKey is! String || publicKey.isEmpty || publicKey.length > 256 || RegExp(r'\s').hasMatch(publicKey))) return false;
    final shortId = reality['shortId'];
    if (shortId != null && (shortId is! String || shortId.length > 16 || shortId.length.isOdd || !RegExp(r'^[A-Fa-f0-9]*$').hasMatch(shortId))) return false;
    final spiderX = reality['spiderX'];
    if (spiderX != null && (spiderX is! String || !spiderX.startsWith('/') || spiderX.length > 2048 || spiderX.runes.any((r) => r < 32 || r == 127))) return false;
    return true;
  }

  static bool _validTls(Map tls) {
    final serverName = tls['serverName'];
    if (serverName != null &&
        (serverName is! String || !_validTlsName(serverName))) return false;

    const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
    final min = tls['minVersion'];
    final max = tls['maxVersion'];
    if (min != null && (min is! String || !versions.containsKey(min))) {
      return false;
    }
    if (max != null && (max is! String || !versions.containsKey(max))) {
      return false;
    }
    if (min is String && max is String &&
        versions[min]! > versions[max]!) return false;

    final alpn = tls['alpn'];
    if (alpn != null && (alpn is! List ||
        alpn.any((v) => v is! String || v.isEmpty || v.length > 255 ||
            !RegExp(r'^[A-Za-z0-9._/-]+$').hasMatch(v)))) return false;

    for (final key in const [
      'allowInsecure', 'disableSystemRoot', 'useSystemCA',
      'enableSessionResumption', 'rejectUnknownSni',
    ]) {
      if (tls[key] != null && tls[key] is! bool) return false;
    }
    if (tls['allowInsecure'] == true) return false;

    final verifyName = tls['verifyPeerCertByName'];
    if (verifyName != null &&
        (verifyName is! String ||
         (verifyName.isNotEmpty &&
          (verifyName != verifyName.trim() ||
           verifyName.split(',').any((name) =>
               name.trim().isEmpty || !_validTlsHost(name.trim())))))) return false;

    final pins = tls['pinnedPeerCertSha256'];
    if (pins != null &&
        (pins is! String ||
         (pins.isNotEmpty && !pins.split(',').every((pin) =>
             RegExp(r'^(?:[A-Fa-f0-9]{2}:?){32}$').hasMatch(pin.trim()))))) {
      return false;
    }

    final ech = tls['echConfigList'];
    if (ech != null && (ech is! String || !_validEchConfigList(ech))) {
      return false;
    }
    if (ech is String && ech.isNotEmpty &&
        max is String && versions[max]! < 13) return false;

    final fingerprint = tls['fingerprint'];
    if (fingerprint != null &&
        (fingerprint is! String ||
         (fingerprint.isNotEmpty &&
          (fingerprint.length > 64 ||
           !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(fingerprint))))) return false;

    final cipherSuites = tls['cipherSuites'];
    if (cipherSuites != null &&
        (cipherSuites is! String || cipherSuites.length > 2048 ||
         cipherSuites.contains(RegExp(r'[\r\n\x00]')))) return false;

    return true;
  }

  /// Validates the typed fields of a selected Xray transport section.
  /// Unknown extension fields are deliberately preserved for forward compatibility.
  static bool _validTransportSection(String network, Map section) {
    bool validText(Object? value, {int maxLength = 2048, bool allowEmpty = true}) {
      if (value is! String || value.length > maxLength ||
          (!allowEmpty && value.isEmpty)) return false;
      return !value.runes.any((r) => r < 32 || r == 127);
    }

    switch (network) {
      case 'ws':
      case 'httpupgrade':
      case 'xhttp':
      case 'splithttp':
        for (final key in const ['path', 'host']) {
          final value = section[key];
          if (value != null && !validText(value,
              maxLength: key == 'path' ? 4096 : 253)) return false;
        }
        final headers = section['headers'];
        if (headers != null) {
          if (headers is! Map) return false;
          for (final entry in headers.entries) {
            if (!validText(entry.key, maxLength: 256, allowEmpty: false) ||
                !validText(entry.value, maxLength: 8192)) return false;
          }
        }
        if (network == 'xhttp' || network == 'splithttp') {
          final mode = section['mode'];
          if (mode != null && !validText(mode, maxLength: 64, allowEmpty: false)) {
            return false;
          }
        }
        return true;
      case 'grpc':
        final serviceName = section['serviceName'];
        final multiMode = section['multiMode'];
        return (serviceName == null ||
                validText(serviceName, maxLength: 256)) &&
            (multiMode == null || multiMode is bool);
      case 'tcp':
        final header = section['header'];
        if (header == null) return true;
        if (header is! Map) return false;
        final type = header['type'];
        return type == null || type == 'none' || type == 'http';
      default:
        return false;
    }
  }

  static Map<String, dynamic> run(
    Map source,
    Map<String, dynamic> profile, {
    String? outboundTag,
  }) {
    late final Map<String, dynamic> original;
    late final String baselineHash;
    try {
      original = _cloneMap(source);
      baselineHash =
          sha256.convert(utf8.encode(jsonEncode(original))).toString();
    } catch (error) {
      // A caller can supply a cyclic tree, non-JSON value or non-string map
      // key. Treat it as invalid input instead of throwing through the VPN
      // profile path. No candidate or runtime callback is created here.
      return <String, dynamic>{
        'config': source,
        'status': invalid,
        'reason': 'Source configuration is not a valid JSON object: $error',
        'baselineSha256': '',
        'resultSha256': '',
        'stages': <String, String>{
          'input': invalid,
          'schema': pending,
          'transport': pending,
          'tls_trust': pending,
          'dns': pending,
          'routing': pending,
          'serialization': pending,
        },
        'runtimeVerified': false,
      };
    }
    final stages = <String, String>{
      'input': applied,
      'schema': pending,
      'transport': pending,
      'tls_trust': pending,
      'dns': pending,
      'routing': pending,
      'serialization': pending,
    };

    Map<String, dynamic> fail(String stage, String status, String reason) =>
        <String, dynamic>{
          'config': original,
          'status': status,
          'reason': reason,
          'baselineSha256': baselineHash,
          'resultSha256': baselineHash,
          'stages': {...stages, stage: status},
          'runtimeVerified': false,
        };

    // This compatibility bridge has an explicit, narrow contract. Never
    // return APPLIED while silently ignoring a requested top-level capability.
    const supportedProfileKeys = {'transport', 'tls', 'reality', 'sockopt', 'mux', 'dns', 'routing'};
    final unsupportedKeys = profile.keys
        .where((key) => key is! String || !supportedProfileKeys.contains(key))
        .map((key) => key.toString())
        .toList()
      ..sort();
    if (unsupportedKeys.isNotEmpty) {
      return fail(
        'schema',
        unsupported,
        'Unsupported profile fields were not applied: ${unsupportedKeys.join(', ')}',
      );
    }

    // Validate and normalize the entire profile before merging any part of it.
    // Cycles, unsupported values and non-string nested keys must fail closed.
    late final Map<String, dynamic> safeProfile;
    try {
      final profileJson = jsonEncode(profile);
      final decodedProfile = jsonDecode(profileJson);
      if (decodedProfile is! Map) {
        return fail('schema', invalid, 'Transformation profile must be a JSON object');
      }
      safeProfile = Map<String, dynamic>.from(decodedProfile);
    } catch (error) {
      return fail('schema', invalid,
          'Transformation profile is not a valid JSON object: $error');
    }

    final candidate = _cloneMap(original);
    final outbounds = candidate['outbounds'];
    if (outbounds is! List || outbounds.isEmpty ||
        outbounds.any((item) => item is! Map ||
            item['protocol'] is! String || (item['protocol'] as String).isEmpty)) {
      return fail('schema', invalid, 'A non-empty, structurally valid outbounds list is required');
    }
    stages['schema'] = applied;

    final selectedIndex = outbounds.indexWhere((item) =>
        item is Map && (outboundTag == null || item['tag'] == outboundTag));
    if (selectedIndex < 0) {
      return fail('transport', unsupported, 'The requested outbound tag was not found');
    }
    final selected = _cloneMap(outbounds[selectedIndex] as Map);
    final stream = selected['streamSettings'] is Map
        ? _cloneMap(selected['streamSettings'] as Map)
        : <String, dynamic>{};

    final transport = safeProfile['transport'];
    if (transport != null) {
      if (transport is! Map || transport['network'] is! String ||
          !_transports.contains(transport['network'])) {
        return fail('transport', invalid, 'Unsupported or malformed transport profile');
      }
      final network = transport['network'] as String;
      final sectionName = _transportSections[network]!;
      final section = transport[sectionName];
      if (section != null && section is! Map) {
        return fail('transport', invalid, '$sectionName must be an object');
      }
      if (section is Map && !_validTransportSection(network, section)) {
        return fail('transport', invalid,
            '$sectionName contains malformed typed fields or control characters');
      }
      stream['network'] = network;
      if (section is Map) stream[sectionName] = _deepMerge(
          stream[sectionName] is Map ? stream[sectionName] as Map : <String, dynamic>{},
          section);
      // Keep inactive transport blocks intact. Only the network selector and
      // selected block are updated; switching profiles must not erase saved
      // settings that may be needed when the user switches back.
    }
    stages['transport'] = applied;

    final tlsPatch = safeProfile['tls'];
    if (tlsPatch != null) {
      if (tlsPatch is! Map || !_validTls(tlsPatch)) {
        return fail('tls_trust', invalid,
            'TLS settings failed strict validation; certificate verification cannot be disabled');
      }
      final security = stream['security']?.toString();
      if (security != 'tls') {
        return fail('tls_trust', unsupported,
            'TLS options require an outbound whose stream security is already TLS');
      }
      final currentTls = stream['tlsSettings'] is Map
          ? stream['tlsSettings'] as Map
          : <String, dynamic>{};
      final mergedTls = _deepMerge(currentTls, tlsPatch);
      if (!_validTls(mergedTls)) {
        return fail('tls_trust', invalid, 'Merged TLS settings are invalid');
      }
      stream['tlsSettings'] = mergedTls;
    }
    final realityPatch = safeProfile['reality'];
    if (realityPatch != null) {
      if (realityPatch is! Map || !_validReality(realityPatch)) {
        return fail('tls_trust', invalid, 'Reality settings failed strict validation');
      }
      if (stream['security']?.toString() != 'reality') {
        return fail('tls_trust', unsupported, 'Reality options require an outbound whose stream security is already reality');
      }
      final currentReality = stream['realitySettings'] is Map ? stream['realitySettings'] as Map : <String, dynamic>{};
      final mergedReality = _deepMerge(currentReality, realityPatch);
      if (!_validReality(mergedReality)) return fail('tls_trust', invalid, 'Merged Reality settings are invalid');
      stream['realitySettings'] = mergedReality;
    }
    stages['tls_trust'] = applied;

    final sockoptPatch = safeProfile['sockopt'];
    if (sockoptPatch != null) {
      if (sockoptPatch is! Map || !_validSockopt(sockoptPatch)) {
        return fail('transport', invalid, 'Socket options failed strict type or range validation');
      }
      final currentSockopt = stream['sockopt'] is Map
          ? stream['sockopt'] as Map
          : <String, dynamic>{};
      final mergedSockopt = _deepMerge(currentSockopt, sockoptPatch);
      if (!_validSockopt(mergedSockopt)) {
        return fail('transport', invalid, 'Merged socket options are invalid');
      }
      stream['sockopt'] = mergedSockopt;
    }
    stages['transport'] = applied;

    final muxPatch = safeProfile['mux'];
    if (muxPatch != null) {
      if (muxPatch is! Map || !_validMux(muxPatch)) {
        return fail('transport', invalid, 'Mux settings failed strict type or range validation');
      }
      final currentMux = selected['mux'] is Map
          ? selected['mux'] as Map
          : <String, dynamic>{};
      final mergedMux = _deepMerge(currentMux, muxPatch);
      if (!_validMux(mergedMux)) {
        return fail('transport', invalid, 'Merged mux settings are invalid');
      }
      selected['mux'] = mergedMux;
    }

    final dns = safeProfile['dns'];
    if (dns != null) {
      if (dns is! Map || !_validDnsProfile(dns)) {
        return fail('dns', invalid, 'DNS policy contains invalid servers or malformed typed fields');
      }
      candidate['dns'] = _deepMerge(
          candidate['dns'] is Map ? candidate['dns'] as Map : <String, dynamic>{},
          dns);
    }
    stages['dns'] = applied;

    final routing = safeProfile['routing'];
    if (routing != null) {
      if (routing is! Map || !_validRouting(routing)) {
        return fail('routing', invalid, 'Routing must be an object with an optional rules list');
      }
      candidate['routing'] = _deepMerge(
          candidate['routing'] is Map ? candidate['routing'] as Map : <String, dynamic>{},
          routing);
    }
    stages['routing'] = applied;

    selected['streamSettings'] = stream;
    outbounds[selectedIndex] = selected;
    candidate['outbounds'] = outbounds;

    try {
      final encoded = jsonEncode(candidate);
      final decoded = jsonDecode(encoded);
      if (decoded is! Map || jsonEncode(decoded) != encoded) {
        return fail('serialization', invalid, 'JSON serialization did not preserve the composed tree');
      }
      stages['serialization'] = applied;
      final resultHash = sha256.convert(utf8.encode(encoded)).toString();
      return <String, dynamic>{
        'config': Map<String, dynamic>.from(decoded),
        'status': applied,
        'reason': 'Validated configuration composition only; native-core and live-network verification remain separate',
        'baselineSha256': baselineHash,
        'resultSha256': resultHash,
        'stages': stages,
        'runtimeVerified': false,
      };
    } catch (_) {
      return fail('serialization', invalid, 'Configuration is not JSON serializable');
    }
  }
}

/// Minimal IP-literal recognition without introducing a second networking
/// dependency into this configuration-only pipeline.
class InternetAddressLike {
  static bool isIp(String value) {
    // Regex-only IPv6 checks accept malformed literals such as "2001:::1".
    // Use the platform parser so IPv4 and IPv6 are validated consistently.
    return InternetAddress.tryParse(value) != null;
  }
}
