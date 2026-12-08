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
    return candidate.isEmpty || candidate == 'FromMitM' ||
        _validTlsHost(candidate);
  }

  static bool _validEchConfigList(String value) {
    final candidate = value.trim();
    if (candidate.isEmpty) return true;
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
          (_validHost(uri.host) || InternetAddress.tryParse(uri.host) != null) &&
          uri.userInfo.isEmpty && !uri.hasFragment &&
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
         (verifyName.isNotEmpty && verifyName.split(',').any((name) =>
             name.trim().isEmpty || !_validTlsHost(name.trim()))))) return false;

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
        ((min is String && min != '1.3') ||
         (max is String && max != '1.3'))) return false;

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
