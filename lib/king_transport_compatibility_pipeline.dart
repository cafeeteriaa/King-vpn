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
    final host = value.trim();
    if (host.isEmpty || host.length > 253 ||
        host.contains(RegExp(r'[\s/@?#]'))) return false;
    final labels = host.split('.');
    return labels.length >= 2 && labels.every((label) =>
        label.isNotEmpty && label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
            .hasMatch(label));
  }

  static bool _validDnsServer(Object? value) {
    if (value is! String || value.trim().isEmpty) return false;
    final text = value.trim();
    if (InternetAddressLike.isIp(text)) return true;
    if (!text.contains('://')) return _validHost(text);
    final uri = Uri.tryParse(text);
    if (uri == null) return false;
    return (uri.scheme == 'https' || uri.scheme == 'https+local') &&
        _validHost(uri.host) && uri.userInfo.isEmpty &&
        !uri.hasFragment && (!uri.hasPort || (uri.port > 0 && uri.port <= 65535));
  }

  static bool _validTlsHost(String value) {
    final candidate = value.trim();
    if (candidate.isEmpty) return false;
    if (InternetAddress.tryParse(candidate) != null) return true;
    if (candidate.startsWith('[') && candidate.endsWith(']') &&
        InternetAddress.tryParse(candidate.substring(1, candidate.length - 1))
            ?.type == InternetAddressType.IPv6) return true;
    return _validHost(candidate);
  }

  static bool _validTlsName(String value) {
    final candidate = value.trim();
    // Xray treats empty optional names as unset and has a special inbound
    // FromMitM sentinel for serverName.
    return candidate.isEmpty || candidate == 'FromMitM' ||
        _validTlsHost(candidate);
  }

  static bool _validEchConfigList(String value) {
    final candidate = value.trim();
    if (candidate.isEmpty) return false;
    // Xray accepts either a base64 ECHConfigList or a DNS-discovery URL.
    // DNS discovery may be prefixed with "domain+" to override the lookup name.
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
      return const {'https', 'h2c', 'udp'}.contains(uri.scheme) &&
          (_validHost(uri.host) || InternetAddress.tryParse(uri.host) != null) && uri.userInfo.isEmpty &&
          !uri.hasFragment &&
          (!uri.hasPort || (uri.port > 0 && uri.port <= 65535));
    }
    try {
      return base64.decode(base64.normalize(
          candidate.replaceAll('-', '+').replaceAll('_', '/'))).isNotEmpty;
    } catch (_) {
      return false;
    }
  }

  static bool _validTls(Map tls) {
    // Match Xray's JSON schema for TLS trust fields. Unknown/future TLS
    // extensions remain untouched for forward compatibility.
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
            !RegExp(r'^[A-Za-z0-9._/-]+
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

    final transport = profile['transport'];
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
      stream['network'] = network;
      if (section is Map) stream[sectionName] = _deepMerge(
          stream[sectionName] is Map ? stream[sectionName] as Map : <String, dynamic>{},
          section);
      // Keep inactive transport blocks intact. Only the network selector and
      // selected block are updated; switching profiles must not erase saved
      // settings that may be needed when the user switches back.
    }
    stages['transport'] = applied;

    final tlsPatch = profile['tls'];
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
    stages['tls_trust'] = applied;

    final dns = profile['dns'];
    if (dns != null) {
      if (dns is! Map || dns['servers'] is! List ||
          (dns['servers'] as List).isEmpty ||
          (dns['servers'] as List).any((server) => !_validDnsServer(server))) {
        return fail('dns', invalid, 'DNS servers must be valid IP, hostname, or HTTPS resolver entries');
      }
      candidate['dns'] = _deepMerge(
          candidate['dns'] is Map ? candidate['dns'] as Map : <String, dynamic>{},
          dns);
    }
    stages['dns'] = applied;

    final routing = profile['routing'];
    if (routing != null) {
      if (routing is! Map || routing['rules'] != null && routing['rules'] is! List) {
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
).hasMatch(v)))) return false;

    for (final key in const [
      'allowInsecure', 'disableSystemRoot', 'useSystemCA',
      'enableSessionResumption', 'rejectUnknownSni',
    ]) {
      if (tls[key] != null && tls[key] is! bool) return false;
    }
    // Never let this compatibility pipeline turn off peer certificate checks.
    if (tls['allowInsecure'] == true) return false;

    final verifyName = tls['verifyPeerCertByName'];
    if (verifyName != null &&
        (verifyName is! String ||
         (verifyName.isNotEmpty && verifyName.split(',').any((name) =>
             name.trim().isEmpty || !_validTlsHost(name.trim()))))) return false;

    final pins = tls['pinnedPeerCertSha256'];
    if (pins != null &&
        (pins is! String || pins.trim().isEmpty ||
         !pins.split(',').every((pin) =>
             RegExp(r'^(?:[A-Fa-f0-9]{2}:?){32}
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

    final transport = profile['transport'];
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
      stream['network'] = network;
      if (section is Map) stream[sectionName] = _deepMerge(
          stream[sectionName] is Map ? stream[sectionName] as Map : <String, dynamic>{},
          section);
      // Keep inactive transport blocks intact. Only the network selector and
      // selected block are updated; switching profiles must not erase saved
      // settings that may be needed when the user switches back.
    }
    stages['transport'] = applied;

    final tlsPatch = profile['tls'];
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
    stages['tls_trust'] = applied;

    final dns = profile['dns'];
    if (dns != null) {
      if (dns is! Map || dns['servers'] is! List ||
          (dns['servers'] as List).isEmpty ||
          (dns['servers'] as List).any((server) => !_validDnsServer(server))) {
        return fail('dns', invalid, 'DNS servers must be valid IP, hostname, or HTTPS resolver entries');
      }
      candidate['dns'] = _deepMerge(
          candidate['dns'] is Map ? candidate['dns'] as Map : <String, dynamic>{},
          dns);
    }
    stages['dns'] = applied;

    final routing = profile['routing'];
    if (routing != null) {
      if (routing is! Map || routing['rules'] != null && routing['rules'] is! List) {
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
).hasMatch(pin.trim())))) {
      return false;
    }

    final ech = tls['echConfigList'];
    if (ech != null && (ech is! String || !_validEchConfigList(ech))) {
      return false;
    }
    // ECH is TLS 1.3. An omitted version lets Xray apply its TLS 1.3 default;
    // only explicit incompatible bounds are rejected.
    if (ech != null &&
        ((min is String && min != '1.3') ||
         (max is String && max != '1.3'))) return false;

    final fingerprint = tls['fingerprint'];
    if (fingerprint != null &&
        (fingerprint is! String || fingerprint.trim().isEmpty ||
         fingerprint.length > 64 ||
         !RegExp(r'^[A-Za-z0-9_-]+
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

    final transport = profile['transport'];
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
      stream['network'] = network;
      if (section is Map) stream[sectionName] = _deepMerge(
          stream[sectionName] is Map ? stream[sectionName] as Map : <String, dynamic>{},
          section);
      // Keep inactive transport blocks intact. Only the network selector and
      // selected block are updated; switching profiles must not erase saved
      // settings that may be needed when the user switches back.
    }
    stages['transport'] = applied;

    final tlsPatch = profile['tls'];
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
    stages['tls_trust'] = applied;

    final dns = profile['dns'];
    if (dns != null) {
      if (dns is! Map || dns['servers'] is! List ||
          (dns['servers'] as List).isEmpty ||
          (dns['servers'] as List).any((server) => !_validDnsServer(server))) {
        return fail('dns', invalid, 'DNS servers must be valid IP, hostname, or HTTPS resolver entries');
      }
      candidate['dns'] = _deepMerge(
          candidate['dns'] is Map ? candidate['dns'] as Map : <String, dynamic>{},
          dns);
    }
    stages['dns'] = applied;

    final routing = profile['routing'];
    if (routing != null) {
      if (routing is! Map || routing['rules'] != null && routing['rules'] is! List) {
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
).hasMatch(fingerprint))) return false;

    final cipherSuites = tls['cipherSuites'];
    if (cipherSuites != null &&
        (cipherSuites is! String || cipherSuites.length > 2048 ||
         cipherSuites.contains(RegExp(r'[\r\n\x00]')))) return false;

    return true;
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

    final transport = profile['transport'];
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
      stream['network'] = network;
      if (section is Map) stream[sectionName] = _deepMerge(
          stream[sectionName] is Map ? stream[sectionName] as Map : <String, dynamic>{},
          section);
      // Keep inactive transport blocks intact. Only the network selector and
      // selected block are updated; switching profiles must not erase saved
      // settings that may be needed when the user switches back.
    }
    stages['transport'] = applied;

    final tlsPatch = profile['tls'];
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
    stages['tls_trust'] = applied;

    final dns = profile['dns'];
    if (dns != null) {
      if (dns is! Map || dns['servers'] is! List ||
          (dns['servers'] as List).isEmpty ||
          (dns['servers'] as List).any((server) => !_validDnsServer(server))) {
        return fail('dns', invalid, 'DNS servers must be valid IP, hostname, or HTTPS resolver entries');
      }
      candidate['dns'] = _deepMerge(
          candidate['dns'] is Map ? candidate['dns'] as Map : <String, dynamic>{},
          dns);
    }
    stages['dns'] = applied;

    final routing = profile['routing'];
    if (routing != null) {
      if (routing is! Map || routing['rules'] != null && routing['rules'] is! List) {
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
