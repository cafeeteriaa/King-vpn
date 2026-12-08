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

  static dynamic _cloneJsonValue(Object? value) =>
      jsonDecode(jsonEncode(value));

  static Map<String, dynamic> _deepMergeJsonMaps(Map base, Map patch) {
    final result = clone(base);
    for (final entry in patch.entries) {
      final key = entry.key.toString();
      final previous = result[key];
      final next = entry.value;
      result[key] = previous is Map && next is Map
          ? _deepMergeJsonMaps(previous, next)
          : _cloneJsonValue(next);
    }
    return result;
  }

  static const Set<String> _fullConfigObjectSections = {
    'log', 'dns', 'routing', 'policy', 'api', 'stats', 'metrics',
    'reverse', 'observatory', 'burstObservatory', 'transport',
  };

  static bool _validFullConfigSection(String key, Object? value) {
    if (key.isEmpty || key.startsWith('king') || key == 'outbounds') {
      return false;
    }
    if (_fullConfigObjectSections.contains(key) && value is! Map) {
      return false;
    }
    if (key == 'inbounds' && value is! List) return false;
    if (value is Map) {
      if (key == 'dns') {
        final servers = value['servers'];
        if (servers != null &&
            (servers is! List || servers.any((server) =>
                server is! String && server is! Map ||
                server is String && !_validDnsServer(server)))) {
          return false;
        }
        for (final flag in const ['disableCache', 'disableFallback',
          'disableFallbackIfMatch']) {
          if (value[flag] != null && value[flag] is! bool) return false;
        }
        for (final field in const ['queryStrategy', 'clientIp',
          'tag', 'fallbackStrategy']) {
          if (value[field] != null && value[field] is! String) return false;
        }
      } else if (key == 'routing') {
        if (value['rules'] != null &&
            (value['rules'] is! List ||
             (value['rules'] as List).any((rule) => rule is! Map))) {
          return false;
        }
        for (final field in const ['domainStrategy', 'domainMatcher']) {
          if (value[field] != null && value[field] is! String) return false;
        }
      } else if (key == 'policy') {
        for (final field in const ['levels', 'system']) {
          if (value[field] != null && value[field] is! Map) return false;
        }
      }
    }
    return value != null && _jsonRoundTripPreserves(value);
  }

  static bool _validBase64ByteLength(Object? value, int expectedLength) {
    if (value is! String || value.trim().isEmpty) return false;
    try {
      final normalized = value.trim().replaceAll('-', '+').replaceAll('_', '/');
      return base64.decode(base64.normalize(normalized)).length == expectedLength;
    } catch (_) {
      return false;
    }
  }

  static bool _validFullSockopt(Object? raw) {
    if (raw == null) return true;
    if (raw is! Map || !_jsonRoundTripPreserves(raw)) return false;

    // Validate known Xray sockopt fields without stripping forward-compatible
    // extension keys. Unknown fields remain round-trippable.
    for (final key in const [
      'tcpFastOpen', 'tcpMptcp', 'acceptProxyProtocol', 'v6Only',
    ]) {
      if (raw[key] != null && raw[key] is! bool) return false;
    }
    for (final key in const [
      'mark', 'tcpKeepAliveInterval', 'tcpKeepAliveIdle',
      'tcpUserTimeout', 'tcpMaxSeg', 'tcpWindowClamp',
    ]) {
      final item = raw[key];
      if (item != null && item is! int) return false;
    }
    final mark = raw['mark'];
    if (mark is int && (mark < 0 || mark > 2147483647)) return false;
    final keepAliveInterval = raw['tcpKeepAliveInterval'];
    if (keepAliveInterval is int &&
        (keepAliveInterval < 0 || keepAliveInterval > 86400)) return false;
    final keepAliveIdle = raw['tcpKeepAliveIdle'];
    if (keepAliveIdle is int &&
        (keepAliveIdle < 0 || keepAliveIdle > 86400)) return false;
    final userTimeout = raw['tcpUserTimeout'];
    if (userTimeout is int &&
        (userTimeout < 0 || userTimeout > 2147483647)) return false;
    final maxSeg = raw['tcpMaxSeg'];
    if (maxSeg is int && (maxSeg < 536 || maxSeg > 65535)) return false;
    final windowClamp = raw['tcpWindowClamp'];
    if (windowClamp is int &&
        (windowClamp < 1 || windowClamp > 2147483647)) return false;

    for (final key in const [
      'tproxy', 'domainStrategy', 'dialerProxy', 'interface',
      'tcpcongestion', 'tcpCongestion',
    ]) {
      final item = raw[key];
      if (item != null && item is! String) return false;
    }
    final tproxy = raw['tproxy'];
    if (tproxy is String &&
        !const {'redirect', 'tproxy'}.contains(tproxy.toLowerCase())) {
      return false;
    }
    final dialerProxy = raw['dialerProxy'];
    if (dialerProxy is String &&
        (dialerProxy.trim().isEmpty || !_validHeaderValue(dialerProxy))) {
      return false;
    }
    for (final key in const ['tcpcongestion', 'tcpCongestion']) {
      final item = raw[key];
      if (item is String &&
          !RegExp(r'^[A-Za-z0-9_-]{1,64}
    final protocol = value['protocol'];
    if (protocol is! String || protocol.trim().isEmpty) return false;
    if (value['settings'] != null && value['settings'] is! Map) return false;
    if (value['streamSettings'] != null && value['streamSettings'] is! Map) {
      return false;
    }
    if (value['mux'] != null && value['mux'] is! Map) return false;

    final stream = value['streamSettings'];
    if (stream is Map) {
      if (!_validFullSockopt(stream['sockopt'])) return false;
      final network = stream['network'];
      if (network != null &&
          (network is! String ||
           !_supportedXrayTransports.contains(network.trim().toLowerCase()))) {
        return false;
      }
      final security = stream['security'];
      if (security != null &&
          (security is! String ||
           !const {'none', 'tls', 'reality'}.contains(security.toLowerCase()))) {
        return false;
      }
      final ws = stream['wsSettings'];
      if (ws != null) {
        if (ws is! Map) return false;
        final path = ws['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        final headers = ws['headers'];
        if (headers != null) {
          if (headers is! Map || headers.entries.any((entry) =>
              entry.key is! String || entry.value is! String ||
              !_validHeaderName(entry.key as String) ||
              !_validHeaderValue(entry.value as String))) return false;
          for (final entry in headers.entries) {
            if ((entry.key as String).toLowerCase() == 'host' &&
                !_host(entry.value as String)) return false;
          }
        }
      }
      final grpc = stream['grpcSettings'];
      if (grpc != null) {
        if (grpc is! Map) return false;
        final serviceName = grpc['serviceName'];
        if (serviceName != null &&
            (serviceName is! String || serviceName.trim().isEmpty ||
             !_validHeaderValue(serviceName))) {
          return false;
        }
        final authority = grpc['authority'];
        if (authority != null &&
            (authority is! String || !_host(authority))) return false;
        final multiMode = grpc['multiMode'];
        if (multiMode != null && multiMode is! bool) return false;
      }
      // Validate every recognized transport block, including inactive
      // alternatives. Inactive blocks are preserved, not silently trusted.
      const transportKeys = <String>[
        'tcpSettings', 'kcpSettings', 'httpSettings', 'quicSettings',
        'dsSettings', 'httpupgradeSettings', 'xhttpSettings',
        'splithttpSettings',
      ];
      for (final key in transportKeys) {
        final settings = stream[key];
        if (settings != null && !_validFullTransportSettings(key, settings)) {
          return false;
        }
      }
      final tls = stream['tlsSettings'];
      if (tls != null) {
        if (tls is! Map) return false;
        final serverName = tls['serverName'];
        if (serverName != null &&
            (serverName is! String || !_validTlsServerName(serverName))) return false;
        final alpn = tls['alpn'];
        if (alpn != null &&
            (alpn is! List || alpn.any((item) =>
                item is! String || !_validAlpnToken(item)))) return false;
        final fingerprint = tls['fingerprint'];
        if (fingerprint != null &&
            (fingerprint is! String ||
             (fingerprint.isNotEmpty &&
              !fingerprints.contains(fingerprint.toLowerCase())))) return false;
        for (final key in const [
          'allowInsecure', 'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'disableSNI',
        ]) {
          if (tls[key] != null && tls[key] is! bool) return false;
        }
        const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
        final minVersion = tls['minVersion'];
        final maxVersion = tls['maxVersion'];
        if (minVersion != null &&
            (minVersion is! String || !versions.containsKey(minVersion))) {
          return false;
        }
        if (maxVersion != null &&
            (maxVersion is! String || !versions.containsKey(maxVersion))) {
          return false;
        }
        if (minVersion is String && maxVersion is String &&
            versions[minVersion]! > versions[maxVersion]!) return false;
        final echConfigList = tls['echConfigList'];
        if (echConfigList != null &&
            echConfigList is! String) {
          return false;
        }
        // ECH is a TLS 1.3 extension. Do not silently downgrade an explicitly
        // configured ECH profile; absent version fields remain core-defaulted.
        if (echConfigList is String && echConfigList.isNotEmpty &&
            ((minVersion is String && minVersion != '1.3') ||
             (maxVersion is String && maxVersion != '1.3'))) return false;
        final cipherSuites = tls['cipherSuites'];
        if (cipherSuites != null &&
            (cipherSuites is! String || cipherSuites.length > 2048 ||
             !_validHeaderValue(cipherSuites))) return false;
        final verifyName = tls['verifyPeerCertByName'];
        if (verifyName != null &&
            (verifyName is! String ||
             (verifyName.isNotEmpty && verifyName.split(',').any((name) =>
                 !_validTlsHostName(name) || !_validHeaderValue(name))))) return false;
        final pins = tls['pinnedPeerCertSha256'];
        if (pins != null &&
            (pins is! String ||
             (pins.isNotEmpty && !pins.split(',').every((pin) =>
                 RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}) {
          return false;
        }
      }
      final reality = stream['realitySettings'];
      if (reality != null) {
        if (reality is! Map) return false;
        for (final key in const [
          'serverName', 'publicKey', 'password', 'shortId',
          'spiderX', 'fingerprint', 'mldsa65Verify',
        ]) {
          if (reality[key] != null && reality[key] is! String) return false;
        }
        final serverName = reality['serverName'];
        if (serverName != null &&
            (!_host(serverName as String) ||
             InternetAddress.tryParse(serverName) != null)) return false;
        final publicKey = reality['publicKey'];
        final password = reality['password'];
        if (publicKey != null && password != null && publicKey != password) {
          return false;
        }
        final keyMaterial = password ?? publicKey;
        if (keyMaterial != null && !_validBase64ByteLength(keyMaterial, 32)) {
          return false;
        }
        final shortId = reality['shortId'];
        if (shortId != null &&
            ((shortId as String).length > 16 ||
             shortId.length.isOdd ||
             !RegExp(r'^[0-9a-fA-F]*$').hasMatch(shortId))) return false;
        final spiderX = reality['spiderX'];
        if (spiderX != null &&
            (!(spiderX as String).startsWith('/') ||
             spiderX.length > 2048 ||
             spiderX.contains(RegExp(r'[\r\n\x00]')))) return false;
        final fingerprint = reality['fingerprint'];
        if (fingerprint != null &&
            !fingerprints.contains((fingerprint as String).toLowerCase())) {
          return false;
        }
        if (reality['show'] != null && reality['show'] is! bool) return false;
        final mldsa = reality['mldsa65Verify'];
        if (mldsa != null && !_validMldsa65Verify(mldsa)) return false;
      }
    }
    return _jsonRoundTripPreserves(value);
  }

  static bool _validStringOrStringList(Object? value) =>
      value is String ||
      value is List && value.every((item) => item is String);

  static bool _validOptionalMap(Map value, String key) =>
      value[key] == null || value[key] is Map;

  /// Conservative shape checks for Xray transport blocks. Unknown extension
  /// keys remain untouched; known fields are type-checked without imposing
  /// transport exclusivity on a stored full configuration.
  static bool _validFullTransportSettings(String key, Object? raw) {
    if (raw is! Map || !_jsonRoundTripPreserves(raw)) return false;
    switch (key) {
      case 'tcpSettings':
        if (!_validOptionalMap(raw, 'header')) return false;
        final header = raw['header'];
        if (header is Map) {
          final type = header['type'];
          if (type != null &&
              (type is! String ||
               !const {'none', 'http'}.contains(type.toLowerCase()))) {
            return false;
          }
          if (!_validOptionalMap(header, 'request') ||
              !_validOptionalMap(header, 'response')) return false;
          for (final field in const ['request', 'response']) {
            final message = header[field];
            if (message is! Map) continue;
            for (final scalar in const ['version', 'method', 'status', 'reason']) {
              final value = message[scalar];
              if (value != null &&
                  (value is! String || !_validHeaderValue(value))) return false;
            }
            final paths = message['path'];
            if (paths != null &&
                (paths is! List || paths.isEmpty ||
                 paths.any((path) => path is! String ||
                     !path.startsWith('/') || !_validHeaderValue(path)))) {
              return false;
            }
            final headers = message['headers'];
            if (headers != null) {
              if (headers is! Map) return false;
              for (final entry in headers.entries) {
                if (entry.key is! String ||
                    !_validHeaderName(entry.key as String)) return false;
                final values = entry.value;
                if (values is! List || values.isEmpty ||
                    values.any((value) => value is! String ||
                        !_validHeaderValue(value))) return false;
              }
            }
          }
        }
        return true;
      case 'kcpSettings':
        for (final field in const [
          'mtu', 'tti', 'uplinkCapacity', 'downlinkCapacity',
          'readBufferSize', 'writeBufferSize',
        ]) {
          final value = raw[field];
          if (value != null && (value is! int || value <= 0)) return false;
        }
        if (raw['congestion'] != null && raw['congestion'] is! bool) {
          return false;
        }
        if (raw['seed'] != null &&
            (raw['seed'] is! String ||
             !_validHeaderValue(raw['seed'] as String))) return false;
        if (!_validOptionalMap(raw, 'header')) return false;
        final kcpHeader = raw['header'];
        if (kcpHeader is Map && kcpHeader['type'] != null &&
            (kcpHeader['type'] is! String ||
             !_validHeaderValue(kcpHeader['type'] as String))) return false;
        return true;
      case 'httpSettings':
        final host = raw['host'];
        if (host != null) {
          if (!_validStringOrStringList(host)) return false;
          final hosts = host is String ? <String>[host] : host as List;
          if (hosts.any((item) => !_host(item as String))) return false;
        }
        final path = raw['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        return true;
      case 'quicSettings':
        for (final field in const ['security', 'key']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        if (!_validOptionalMap(raw, 'header')) return false;
        final quicHeader = raw['header'];
        if (quicHeader is Map && quicHeader['type'] != null &&
            (quicHeader['type'] is! String ||
             !_validHeaderValue(quicHeader['type'] as String))) return false;
        return true;
      case 'dsSettings':
        return raw['path'] == null || raw['path'] is String;
      case 'httpupgradeSettings':
      case 'xhttpSettings':
      case 'splithttpSettings':
        for (final field in const ['host', 'path', 'mode']) {
          if (raw[field] != null && raw[field] is! String) return false;
        }
        final path = raw['path'];
        if (path is String &&
            (!path.startsWith('/') || !_validHeaderValue(path))) return false;
        final headers = raw['headers'];
        if (headers != null) {
          if (headers is! Map) return false;
          for (final entry in headers.entries) {
            if (entry.key is! String || entry.value is! String ||
                !_validHeaderName(entry.key as String) ||
                !_validHeaderValue(entry.value as String)) return false;
            // Xray's HTTPUpgrade and SplitHTTP builders reject Host in the
            // custom headers map; the dedicated host field owns that value.
            if (const {'httpupgradeSettings', 'xhttpSettings', 'splithttpSettings'}
                .contains(key) &&
                (entry.key as String).toLowerCase() == 'host') return false;
          }
        }
        return true;
      default:
        return false;
    }
  }

  static Map<String, dynamic> _mergeFullStreamSettings(
    Map current,
    Map patch,
  ) {
    final result = _deepMergeJsonMaps(current, patch);
    final oldNetwork = current['network']?.toString().toLowerCase();
    final newNetwork = patch['network']?.toString().toLowerCase();
    if (newNetwork != null && newNetwork != oldNetwork) {
      const transportSections = <String, String>{
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'http': 'httpSettings',
        'quic': 'quicSettings',
        'domainsocket': 'dsSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selected = transportSections[newNetwork];
      for (final section in transportSections.values.toSet()) {
        if (section != selected) result.remove(section);
      }
    }
    final oldSecurity = current['security']?.toString().toLowerCase();
    final newSecurity = patch['security']?.toString().toLowerCase();
    if (newSecurity != null && newSecurity != oldSecurity) {
      if (newSecurity == 'tls') {
        result.remove('realitySettings');
      } else if (newSecurity == 'reality') {
        result.remove('tlsSettings');
      } else if (newSecurity == 'none') {
        result.remove('tlsSettings');
        result.remove('realitySettings');
      }
    }
    return result;
  }

  static bool _validFullConfigTree(Map candidate) {
    final outbounds = candidate['outbounds'];
    if (outbounds is! List || outbounds.any((item) => !_validFullOutbound(item))) {
      return false;
    }
    final inbounds = candidate['inbounds'];
    if (inbounds != null && (inbounds is! List || inbounds.any((item) {
      if (item is! Map || item['protocol'] is! String ||
          (item['protocol'] as String).trim().isEmpty) return true;
      return item['settings'] != null && item['settings'] is! Map;
    }))) return false;
    return _jsonRoundTripPreserves(candidate);
  }

  static Map<String, dynamic> _composeFullConfig(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final original = clone(source);
    final candidate = clone(source);
    final sections = profile.rootSections;
    final outboundPatch = profile.outboundComponents;
    final additions = profile.outboundAdditions;
    if (sections.isEmpty && outboundPatch.isEmpty && additions.isEmpty) {
      return <String, dynamic>{
        'config': candidate, 'status': notApplied,
        'detail': 'No full-config sections requested',
      };
    }
    for (final entry in sections.entries) {
      if (!_validFullConfigSection(entry.key, entry.value)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Rejected invalid or reserved root section: ${entry.key}',
        };
      }
    }
    for (final entry in sections.entries) {
      final previous = candidate[entry.key];
      final value = entry.value;
      candidate[entry.key] = previous is Map && value is Map
          ? _deepMergeJsonMaps(previous, value)
          : _cloneJsonValue(value);
    }
    if (outboundPatch.isNotEmpty) {
      if (outboundPatch.containsKey('tag')) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Outbound identity tag is selected by outboundTag and cannot be overwritten',
        };
      }
      final outbounds = _l(candidate['outbounds']);
      final index = _proxyIndex(outbounds, outboundTag);
      if (index < 0 || outbounds[index] is! Map) {
        return <String, dynamic>{
          'config': original, 'status': unsupported,
          'detail': 'No matching proxy outbound is available for full component composition',
        };
      }
      final current = clone(outbounds[index] as Map);
      final protocol = outboundPatch['protocol'];
      final settings = outboundPatch['settings'];
      if (protocol != null && protocol.toString() != current['protocol'] &&
          settings is! Map) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Changing outbound protocol requires its complete settings object',
        };
      }
      final patch = Map<String, dynamic>.from(outboundPatch);
      final streamPatch = patch.remove('streamSettings');
      if (streamPatch != null) {
        if (streamPatch is! Map) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'streamSettings must be a complete JSON object',
          };
        }
        final currentStream = current['streamSettings'];
        current['streamSettings'] = currentStream is Map
            ? _mergeFullStreamSettings(currentStream, streamPatch)
            : _deepMergeJsonMaps(<String, dynamic>{}, streamPatch);
      }
      if (protocol != null && protocol.toString() != current['protocol']) {
        current['settings'] = _cloneJsonValue(settings);
        patch.remove('settings');
      }
      final merged = _deepMergeJsonMaps(current, patch);
      if (!_validFullOutbound(merged)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Composed outbound failed structural validation',
        };
      }
      outbounds[index] = merged;
      candidate['outbounds'] = outbounds;
    }
    if (additions.isNotEmpty) {
      final outbounds = _l(candidate['outbounds']);
      final tags = outbounds.whereType<Map>()
          .map((item) => item['tag']?.toString())
          .whereType<String>().where((tag) => tag.isNotEmpty).toSet();
      for (final addition in additions) {
        if (!_validFullOutbound(addition)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'An appended outbound failed structural validation',
          };
        }
        final tag = addition['tag']?.toString();
        if (tag != null && tag.isNotEmpty && !tags.add(tag)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'Duplicate outbound tag: ' + tag,
          };
        }
        outbounds.add(_cloneJsonValue(addition));
      }
      candidate['outbounds'] = outbounds;
    }
    if (!_validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'config': original, 'status': invalid,
        'detail': 'Composed Xray tree failed structural/JSON validation',
      };
    }
    return <String, dynamic>{
      'config': candidate, 'status': applied,
      'detail': 'Root sections, selected outbound components and appended outbounds were composed atomically; native Xray runtime compatibility remains a separate validation',
    };
  }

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
  static bool _validTlsHostName(String value) {
    final name = value.trim();
    if (name.isEmpty) return false;
    if (name.startsWith('[') && name.endsWith(']')) {
      return InternetAddress.tryParse(name.substring(1, name.length - 1))
              ?.type == InternetAddressType.IPv6;
    }
    return _host(name);
  }

  static bool _validTlsServerName(String value) {
    final name = value.trim();
    // Xray's empty default means infer from the outbound address; FromMitM
    // is a documented sentinel for the tunnel inbound.
    return name.isEmpty || name == 'FromMitM' || _validTlsHostName(name);
  }


  static bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty ||
        v.runes.any((r) => r <= 32 || r == 127 || r == 92)) return false;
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
    if (serverName is! String || !_validTlsServerName(serverName) ||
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
      return profile.dnsServers.any((value) => !_validDnsServer(value));
    }
    if (capability == 'DNS Query Strategy') {
      return !const {'UseIP', 'UseIPv4', 'UseIPv6'}
          .contains(profile.dnsQueryStrategy);
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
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
      sniMode: requested.sniMode,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      transportSettings: requested.transportSettings.isNotEmpty
          ? requested.transportSettings : preset.transportSettings,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      dnsQueryStrategy: requested.dnsQueryStrategy ?? preset.dnsQueryStrategy,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      tcpMaxSeg: requested.tcpMaxSeg ?? preset.tcpMaxSeg,
      tcpFastOpen: requested.tcpFastOpen ?? preset.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval ?? preset.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle ?? preset.tcpKeepAliveIdle,
      tcpUserTimeout: requested.tcpUserTimeout ?? preset.tcpUserTimeout,
      tcpWindowClamp: requested.tcpWindowClamp ?? preset.tcpWindowClamp,
      tcpMptcp: requested.tcpMptcp ?? preset.tcpMptcp,
      tcpCongestion: requested.tcpCongestion ?? preset.tcpCongestion,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
      extensionFields: requested.extensionFields,
      rootSections: requested.rootSections,
      outboundComponents: requested.outboundComponents,
      outboundAdditions: requested.outboundAdditions,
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

  /// Applies a serialized full profile in one atomic transformation pass.
  /// Root sections, selected outbound components and traffic presets are
  /// composed together; INVALID composition returns the untouched source
  /// (apart from an explicit diagnostic report).
  static Map<String, dynamic> applyFullProfile(
    Map source,
    Map<String, dynamic> fullProfile, {
    String? outboundTag,
  }) {
    final profile = KingConfigTransformationProfile.fromJson(fullProfile);
    return apply(source, profile, outboundTag: outboundTag);
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    var root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }
    // DNS query strategy is a root-level Xray policy. Keep it independent
    // from resolver-list edits and proxy-outbound availability.
    void applyDnsQueryStrategy() {
      final requested = profile.dnsQueryStrategy;
      if (requested == null) {
        mark('DNS Query Strategy', notApplied);
        return;
      }
      final strategy = requested.trim();
      if (!const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy)) {
        mark('DNS Query Strategy', invalid, 'Unsupported Xray DNS queryStrategy');
        return;
      }
      final rawDns = root['dns'];
      if (rawDns != null && rawDns is! Map) {
        mark('DNS Query Strategy', invalid, 'Existing root dns section is not an object');
        return;
      }
      final dns = rawDns is Map
          ? Map<String, dynamic>.from(rawDns)
          : <String, dynamic>{};
      dns['queryStrategy'] = strategy;
      root['dns'] = dns;
      mark('DNS Query Strategy', applied, 'Applied root-level Xray DNS queryStrategy');
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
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

    final fullComposition = _composeFullConfig(
      root, profile, outboundTag: outboundTag,
    );
    root = Map<String, dynamic>.from(fullComposition['config'] as Map);
    mark('Full Configuration Composition',
        fullComposition['status'] as String,
        fullComposition['detail']?.toString() ?? '');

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
        if (key != 'DNS Configuration/Substitution' && key != 'DNS Query Strategy' &&
            key != 'Full Configuration Composition') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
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
      applyDnsQueryStrategy();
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

    final selectedSniMode = profile.sniMode?.trim().toLowerCase();
    final cloudflareHost = profile.sni?.trim().toLowerCase() ?? '';
    final cloudflareHostMismatch =
        (profile.host != null &&
            profile.host!.trim().toLowerCase() != cloudflareHost) ||
        profile.headers.entries.any((entry) =>
            entry.key.toLowerCase() == 'host' &&
            entry.value.trim().toLowerCase() != cloudflareHost);
    final cloudflarePort = profile.cdnEndpointPort ?? profile.endpointPort;
    final cloudflarePortValid = profile.cdnEndpointPortRaw == null &&
        profile.endpointPortRaw == null &&
        (cloudflarePort == null || _port(cloudflarePort));
    final cloudflareEchCompatible = !tlsMode ||
        tls['echConfigList'] == null ||
        tls['serverName']?.toString().trim() == cloudflareHost ||
        (profile.echConfigList != null &&
            profile.echConfigList!.contains('://') &&
            _validEchConfigList(
              profile.echConfigList!,
              <String, dynamic>{...tls, 'serverName': cloudflareHost},
            ));
    final cloudflareModeValid = (tlsMode || realityMode) &&
        profile.sni != null &&
        _host(profile.sni!.trim()) &&
        InternetAddress.tryParse(profile.sni!.trim()) == null &&
        profile.cdnEndpointAddress != null &&
        _host(profile.cdnEndpointAddress!.trim()) &&
        cloudflarePortValid &&
        cloudflareEchCompatible &&
        !cloudflareHostMismatch;
    final effectiveHost = selectedSniMode == 'cloudflare'
        ? (cloudflareModeValid ? profile.host ?? profile.sni : null)
        : profile.host;
    if (effectiveHost != null) {
      final host = effectiveHost.trim();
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

    if (profile.sniMode != null &&
        !const {'simple', 'cloudflare'}.contains(selectedSniMode)) {
      mark('SNI Configuration', invalid,
          'Unknown SNI mode; supported modes are simple and cloudflare');
    } else if (selectedSniMode == 'cloudflare' && !cloudflareModeValid) {
      mark('SNI Configuration', invalid,
          'Cloudflare mode requires an explicit Cloudflare-proxied hostname, matching Host value, and explicit CDN endpoint; ownership/edge routing is not inferred');
    } else if (profile.sni != null) {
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
        mark('SNI Configuration', applied,
            selectedSniMode == 'cloudflare'
                ? 'Cloudflare custom-host SNI serialized; CDN endpoint is separately explicit and not independently verified'
                : 'Simple explicit SNI serialized');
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

    if (profile.transportSettings.isNotEmpty) {
      const transportSections = <String, String>{
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'ws': 'wsSettings',
        'http': 'httpSettings',
        'domainsocket': 'dsSettings',
        'quic': 'quicSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selectedSection = transportSections[network];
      final requestedSections = profile.transportSettings.keys.toList()..sort();
      final validShape = requestedSections.length == 1 &&
          selectedSection != null &&
          requestedSections.single == selectedSection &&
          profile.transportSettings[selectedSection] is Map &&
          _jsonRoundTripPreserves(profile.transportSettings);
      if (!validShape) {
        mark('Transport-specific Settings', invalid,
            'Supply exactly one JSON object matching the selected Xray network section: ' +
                (selectedSection ?? 'unsupported transport'));
      } else {
        final patch = profile.transportSettings[selectedSection] as Map;
        final current = _m(stream[selectedSection]);
        stream[selectedSection] = _deepMergeJsonMaps(current, patch);
        streamChanged = true;
        mark('Transport-specific Settings', applied,
            'Selected transport settings merged losslessly; native Xray validation remains separate');
      }
    } else {
      mark('Transport-specific Settings', notApplied);
    }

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
    applyDnsQueryStrategy();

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
          'True packet-boundary segmentation is not exposed by the Xray JSON API; TCP MSS is configured separately when requested');
    } else { mark('Packet Segmentation', notApplied); }

    final tcpSocketRequested = profile.tcpMaxSeg != null ||
        profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null ||
        profile.tcpKeepAliveIdle != null ||
        profile.tcpUserTimeout != null ||
        profile.tcpWindowClamp != null ||
        profile.tcpMptcp != null ||
        profile.tcpCongestion != null;
    if (tcpSocketRequested) {
      const tcpCarriers = <String>{
        'tcp', 'ws', 'http', 'grpc', 'httpupgrade', 'xhttp',
        'splithttp', 'domainsocket',
      };
      final valid = (profile.tcpMaxSeg == null ||
              (profile.tcpMaxSeg! >= 536 && profile.tcpMaxSeg! <= 65535)) &&
          (profile.tcpKeepAliveInterval == null ||
              (profile.tcpKeepAliveInterval! >= 0 &&
                  profile.tcpKeepAliveInterval! <= 86400)) &&
          (profile.tcpKeepAliveIdle == null ||
              (profile.tcpKeepAliveIdle! >= 0 &&
                  profile.tcpKeepAliveIdle! <= 86400)) &&
          (profile.tcpUserTimeout == null ||
              (profile.tcpUserTimeout! >= 0 &&
                  profile.tcpUserTimeout! <= 2147483647)) &&
          (profile.tcpWindowClamp == null ||
              (profile.tcpWindowClamp! >= 1 &&
                  profile.tcpWindowClamp! <= 2147483647)) &&
          (profile.tcpCongestion == null ||
              RegExp(r'^[A-Za-z0-9_-]{1,64}$')
                  .hasMatch(profile.tcpCongestion!));
      if (!valid) {
        mark('TCP Socket Options', invalid,
            'TCP socket values are outside the accepted Xray ranges');
      } else if (!tcpCarriers.contains(network)) {
        mark('TCP Socket Options', unsupported,
            'The selected transport does not use a supported TCP carrier: ' + network);
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpMaxSeg != null) sockopt['tcpMaxSeg'] = profile.tcpMaxSeg;
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (profile.tcpUserTimeout != null) {
          sockopt['tcpUserTimeout'] = profile.tcpUserTimeout;
        }
        if (profile.tcpWindowClamp != null) {
          sockopt['tcpWindowClamp'] = profile.tcpWindowClamp;
        }
        if (profile.tcpMptcp != null) sockopt['tcpMptcp'] = profile.tcpMptcp;
        if (profile.tcpCongestion != null) {
          sockopt['tcpcongestion'] = profile.tcpCongestion!.trim().toLowerCase();
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
        mark('TCP Socket Options', applied,
            'Serialized validated TCP MSS, Fast Open, keepalive, timeout, window, MPTCP and congestion controls into the selected outbound sockopt; kernel support remains platform-dependent');
      }
    } else {
      mark('TCP Socket Options', notApplied);
    }

    if (profile.transportProfile != null) {
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalStream = originalIndex < 0
          ? <String, dynamic>{}
          : _m(_m(_l(source['outbounds'])[originalIndex])['streamSettings']);
      final originalNetwork = originalStream['network']?.toString().trim().toLowerCase() ?? '';
      final streamPatch = profile.outboundComponents['streamSettings'];
      final explicitlyTransformed = streamPatch is Map &&
          streamPatch['network']?.toString().trim().toLowerCase() == requestedTransport &&
          originalNetwork != requestedTransport;
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else {
        final matches = requestedTransport == network;
        mark('Transport Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedTransport + ' but outbound is configured for ' + network
                : explicitlyTransformed
                    ? 'Complete streamSettings transport subtree was serialized into the selected outbound'
                    : 'Requested transport matches the serialized outbound transport');
      }
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalProtocol = originalIndex < 0
          ? ''
          : _m(_l(source['outbounds'])[originalIndex])['protocol']
              ?.toString().trim().toLowerCase() ?? '';
      final explicitlyTransformed = profile.outboundComponents.containsKey('protocol') &&
          profile.outboundComponents.containsKey('settings') &&
          originalProtocol != requestedProtocol;
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        final matches = requestedProtocol == actualProtocol;
        mark('Protocol Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol
                : explicitlyTransformed
                    ? 'Complete protocol and settings subtree was serialized into the selected outbound'
                    : 'Requested protocol matches the serialized outbound protocol');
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
      report['TCP Socket Options']?['status'],
      report['Transport Compatibility']?['status'],
      report['Transport-specific Settings']?['status'],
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


/// Runtime bridge for applying a prepared Xray config transformation atomically.
///
/// The transformation engine only serializes a candidate. This bridge is the
/// explicit boundary that asks the active core to reload it, preserves the
/// previous serialized config for rollback, and never labels a successful
/// reload as network-verified traffic.
typedef KingConfigRuntimeApplier = Future<bool> Function(
  String serializedConfig,
);

class KingConfigRuntimeTransaction {
  static const String runtimeApplied = 'RUNTIME_APPLIED';
  static const String rolledBack = 'ROLLED_BACK';
  static const String rollbackFailed = 'ROLLBACK_FAILED';
  static const String rejected = 'REJECTED';
  static const String staleSource = 'STALE_SOURCE';
  static const String noChange = 'NO_CHANGE';

  static const Set<String> _engineMetadataKeys = <String>{
    'kingConfigRequestedCapabilities',
    'kingConfigTransformationReport',
    'kingConfigVerificationOutboundIndex',
    'kingTrafficTransformationProfile',
  };

  /// Stable FNV-1a 64-bit fingerprint for optimistic concurrency checks.
  /// This is an identity checksum, not a cryptographic security primitive.
  static String fingerprint(String serializedConfig) {
    final mask = (BigInt.one << 64) - BigInt.one;
    const prime = 1099511628211;
    var hash = BigInt.parse('14695981039346656037');
    for (final byte in utf8.encode(serializedConfig)) {
      hash = ((hash ^ BigInt.from(byte)) * BigInt.from(prime)) & mask;
    }
    return hash.toRadixString(16).padLeft(16, '0');
  }

  static Map<String, dynamic> _runtimeProjection(Map source) {
    final value = KingConfigProfileTransformationEngine.clone(source);
    for (final key in _engineMetadataKeys) {
      value.remove(key);
    }
    return value;
  }

  static Future<Map<String, dynamic>> apply({
    required Map sourceConfig,
    required KingConfigTransformationProfile profile,
    required KingConfigRuntimeApplier applyToRuntime,
    String? outboundTag,
    String? expectedSourceFingerprint,
  }) async {
    final source = KingConfigProfileTransformationEngine.clone(sourceConfig);
    final sourceSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(source));
    final sourceFingerprint = fingerprint(sourceSerialized);
    if (expectedSourceFingerprint != null &&
        expectedSourceFingerprint != sourceFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'The active config changed after the caller inspected it',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final requested = profile.requestedKeys
        .where((key) =>
            key != 'DPI Compatibility' &&
            key != 'Unknown Profile Extensions')
        .toList(growable: false);
    if (requested.isEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'No executable config transformation was requested',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final candidate = KingConfigProfileTransformationEngine.apply(
      source,
      profile,
      outboundTag: outboundTag,
    );
    final report = KingConfigProfileTransformationEngine.reportFrom(candidate);
    final states = <String, String>{};
    for (final key in requested) {
      final item = report[key];
      final state = item is Map ? item['status']?.toString() : null;
      states[key] = state ?? KingConfigProfileTransformationEngine.notApplied;
    }
    final failed = states.entries
        .where((entry) => entry.value !=
            KingConfigProfileTransformationEngine.applied)
        .map((entry) => '${entry.key}=${entry.value}')
        .toList(growable: false);
    if (failed.isNotEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Atomic apply refused; every requested config component must be APPLIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    if (!KingConfigProfileTransformationEngine._validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Transformed Xray config failed structural validation',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final beforeRuntime = _runtimeProjection(source);
    final afterRuntime = _runtimeProjection(candidate);
    if (KingConfigProfileTransformationEngine._deepJsonEquals(
      beforeRuntime,
      afterRuntime,
    )) {
      return <String, dynamic>{
        'status': noChange,
        'detail': 'No runtime config fields changed; core reload was skipped',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final candidateSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(candidate));
    final appliedFingerprint = fingerprint(candidateSerialized);
    var runtimeAccepted = false;
    Object? applyError;
    try {
      runtimeAccepted = await applyToRuntime(candidateSerialized);
    } catch (error) {
      applyError = error;
    }
    if (runtimeAccepted) {
      return <String, dynamic>{
        'status': runtimeApplied,
        'detail': 'The active-core apply callback accepted the serialized config; tunnel traffic is not yet VERIFIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'appliedFingerprint': appliedFingerprint,
        'rollbackConfig': sourceSerialized,
        'rollbackFingerprint': sourceFingerprint,
        'appliedConfig': candidateSerialized,
        'transformationReport': report,
      };
    }

    var restored = false;
    Object? rollbackError;
    try {
      restored = await applyToRuntime(sourceSerialized);
    } catch (error) {
      rollbackError = error;
    }
    return <String, dynamic>{
      'status': restored ? rolledBack : rollbackFailed,
      'detail': restored
          ? 'Core rejected the candidate; previous config was reapplied'
          : 'Core rejected the candidate and automatic restoration failed',
      'capabilities': states,
      'sourceFingerprint': sourceFingerprint,
      'appliedFingerprint': appliedFingerprint,
      'rollbackFingerprint': sourceFingerprint,
      'rollbackAttempted': true,
      'rollbackSucceeded': restored,
      if (applyError != null) 'applyError': applyError.toString(),
      if (rollbackError != null) 'rollbackError': rollbackError.toString(),
      'transformationReport': report,
    };
  }

  /// Restores a prior snapshot only if the caller confirms the current runtime
  /// config still matches the fingerprint produced by the transaction.
  static Future<Map<String, dynamic>> rollback({
    required String rollbackConfig,
    required String currentSerializedConfig,
    required String expectedCurrentFingerprint,
    required KingConfigRuntimeApplier applyToRuntime,
  }) async {
    // Parse and validate both sides before invoking the runtime callback.
    // A rollback snapshot is executable configuration, not merely a JSON
    // string; accepting a syntactically valid but structurally invalid tree
    // could replace a working tunnel with a broken core configuration.
    late final String normalizedCurrent;
    late final String previous;
    try {
      normalizedCurrent =
          KingConfigProfileTransformationEngine.roundTrip(
        currentSerializedConfig,
      );
      previous = KingConfigProfileTransformationEngine.roundTrip(
        rollbackConfig,
      );
      final currentValue = jsonDecode(normalizedCurrent);
      final previousValue = jsonDecode(previous);
      if (currentValue is! Map || previousValue is! Map ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            currentValue,
          ) ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            previousValue,
          )) {
        return <String, dynamic>{
          'status': rejected,
          'detail': 'Rollback refused because current or snapshot config is structurally invalid',
        };
      }
    } catch (error) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Rollback refused because current or snapshot config is not valid JSON',
        'error': error.toString(),
      };
    }
    final currentFingerprint = fingerprint(normalizedCurrent);
    if (currentFingerprint != expectedCurrentFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'Rollback refused because the active config has changed',
        'currentFingerprint': currentFingerprint,
      };
    }
    try {
      final restored = await applyToRuntime(previous);
      return <String, dynamic>{
        'status': restored ? rolledBack : rollbackFailed,
        'detail': restored
            ? 'Previous config snapshot was accepted by the active core'
            : 'Active core did not accept the previous config snapshot',
        'currentFingerprint': currentFingerprint,
        'restoredFingerprint': fingerprint(previous),
      };
    } catch (error) {
      return <String, dynamic>{
        'status': rollbackFailed,
        'detail': 'Rollback callback threw an error',
        'currentFingerprint': currentFingerprint,
        'error': error.toString(),
      };
    }
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, dnsQueryStrategy, sniMode;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters, transportSettings;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  /// Xray socket-level TCP controls. tcpMaxSeg configures MSS; it is not a
  /// user-space packet splitter and is reported separately from segmentation.
  final int? tcpMaxSeg, tcpKeepAliveInterval, tcpKeepAliveIdle,
      tcpUserTimeout, tcpWindowClamp;
  final bool? tcpFastOpen, tcpMptcp;
  final String? tcpCongestion;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;
  final Map<String, dynamic> rootSections;
  final Map<String, dynamic> outboundComponents;
  final List<Map<String, dynamic>> outboundAdditions;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.transportSettings = const {},
    this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation,
    this.tcpMaxSeg, this.tcpFastOpen, this.tcpKeepAliveInterval,
    this.tcpKeepAliveIdle, this.tcpUserTimeout, this.tcpWindowClamp,
    this.tcpMptcp, this.tcpCongestion,
    this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.dnsQueryStrategy, this.sniMode,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
    this.rootSections = const {},
    this.outboundComponents = const {},
    this.outboundAdditions = const [],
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
      'realityParameters', 'transportSettings', 'headers', 'wsPath', 'dnsServers',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'tcpMaxSeg', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle', 'tcpUserTimeout',
      'tcpWindowClamp', 'tcpMptcp', 'tcpcongestion',
      'transportProfile', 'protocolProfile', 'trafficProfile',
      'dnsQueryStrategy', 'sniMode', 'rootSections',
      'outboundComponents', 'outboundAdditions',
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
      transportSettings: _object(value['transportSettings']),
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
      tcpMaxSeg: value['tcpMaxSeg'] is num ? (value['tcpMaxSeg'] as num).toInt() : null,
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] is num
          ? (value['tcpKeepAliveInterval'] as num).toInt() : null,
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] is num
          ? (value['tcpKeepAliveIdle'] as num).toInt() : null,
      tcpUserTimeout: value['tcpUserTimeout'] is num
          ? (value['tcpUserTimeout'] as num).toInt() : null,
      tcpWindowClamp: value['tcpWindowClamp'] is num
          ? (value['tcpWindowClamp'] as num).toInt() : null,
      tcpMptcp: value['tcpMptcp'] is bool ? value['tcpMptcp'] as bool : null,
      tcpCongestion: value['tcpcongestion']?.toString(),
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      sniMode: value['sniMode']?.toString(),
      extensionFields: extensions,
      rootSections: _object(value['rootSections']),
      outboundComponents: _object(value['outboundComponents']),
      outboundAdditions: value['outboundAdditions'] is List
          ? (value['outboundAdditions'] as List)
              .whereType<Map>().map(_cloneJsonMap).toList()
          : <Map<String, dynamic>>[],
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
    'transportSettings': _cloneJsonMap(transportSettings),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'tcpMaxSeg': tcpMaxSeg,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
    'tcpUserTimeout': tcpUserTimeout,
    'tcpWindowClamp': tcpWindowClamp,
    'tcpMptcp': tcpMptcp,
    'tcpcongestion': tcpCongestion,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
    'dnsQueryStrategy': dnsQueryStrategy,
    'sniMode': sniMode,
    'rootSections': _cloneJsonMap(rootSections),
    'outboundComponents': _cloneJsonMap(outboundComponents),
    'outboundAdditions': outboundAdditions.map(_cloneJsonMap).toList(),
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || sniMode != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || transportSettings.isNotEmpty ||
      host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      tcpMaxSeg != null || tcpFastOpen != null ||
      tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
      tcpUserTimeout != null || tcpWindowClamp != null ||
      tcpMptcp != null || tcpCongestion != null ||
      transportProfile != null || protocolProfile != null ||
      outboundComponents.isNotEmpty;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || sniMode != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (transportSettings.isNotEmpty) 'Transport-specific Settings',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (tcpMaxSeg != null || tcpFastOpen != null ||
        tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
        tcpUserTimeout != null || tcpWindowClamp != null ||
        tcpMptcp != null || tcpCongestion != null) 'TCP Socket Options',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (dnsQueryStrategy != null) 'DNS Query Strategy',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
    if (rootSections.isNotEmpty || outboundComponents.isNotEmpty ||
        outboundAdditions.isNotEmpty) 'Full Configuration Composition',
  ];
}
).hasMatch(item)) return false;
    }
    return true;
  }

  static bool _validFullOutbound(Object? value) {
    if (value is! Map) return false;
    final protocol = value['protocol'];
    if (protocol is! String || protocol.trim().isEmpty) return false;
    if (value['settings'] != null && value['settings'] is! Map) return false;
    if (value['streamSettings'] != null && value['streamSettings'] is! Map) {
      return false;
    }
    if (value['mux'] != null && value['mux'] is! Map) return false;

    final stream = value['streamSettings'];
    if (stream is Map) {
      final network = stream['network'];
      if (network != null &&
          (network is! String ||
           !_supportedXrayTransports.contains(network.trim().toLowerCase()))) {
        return false;
      }
      final security = stream['security'];
      if (security != null &&
          (security is! String ||
           !const {'none', 'tls', 'reality'}.contains(security.toLowerCase()))) {
        return false;
      }
      final ws = stream['wsSettings'];
      if (ws != null) {
        if (ws is! Map) return false;
        final path = ws['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        final headers = ws['headers'];
        if (headers != null) {
          if (headers is! Map || headers.entries.any((entry) =>
              entry.key is! String || entry.value is! String ||
              !_validHeaderName(entry.key as String) ||
              !_validHeaderValue(entry.value as String))) return false;
        }
      }
      final grpc = stream['grpcSettings'];
      if (grpc != null) {
        if (grpc is! Map) return false;
        final serviceName = grpc['serviceName'];
        if (serviceName != null &&
            (serviceName is! String || !_validHeaderValue(serviceName))) {
          return false;
        }
        final multiMode = grpc['multiMode'];
        if (multiMode != null && multiMode is! bool) return false;
      }
      // Validate every recognized transport block, including inactive
      // alternatives. Inactive blocks are preserved, not silently trusted.
      const transportKeys = <String>[
        'tcpSettings', 'kcpSettings', 'httpSettings', 'quicSettings',
        'dsSettings', 'httpupgradeSettings', 'xhttpSettings',
        'splithttpSettings',
      ];
      for (final key in transportKeys) {
        final settings = stream[key];
        if (settings != null && !_validFullTransportSettings(key, settings)) {
          return false;
        }
      }
      final tls = stream['tlsSettings'];
      if (tls != null) {
        if (tls is! Map) return false;
        final serverName = tls['serverName'];
        if (serverName != null &&
            (serverName is! String || !_validTlsServerName(serverName))) return false;
        final alpn = tls['alpn'];
        if (alpn != null &&
            (alpn is! List || alpn.any((item) =>
                item is! String || !_validAlpnToken(item)))) return false;
        final fingerprint = tls['fingerprint'];
        if (fingerprint != null &&
            (fingerprint is! String ||
             (fingerprint.isNotEmpty &&
              !fingerprints.contains(fingerprint.toLowerCase())))) return false;
        for (final key in const [
          'allowInsecure', 'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'disableSNI',
        ]) {
          if (tls[key] != null && tls[key] is! bool) return false;
        }
        const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
        final minVersion = tls['minVersion'];
        final maxVersion = tls['maxVersion'];
        if (minVersion != null &&
            (minVersion is! String || !versions.containsKey(minVersion))) {
          return false;
        }
        if (maxVersion != null &&
            (maxVersion is! String || !versions.containsKey(maxVersion))) {
          return false;
        }
        if (minVersion is String && maxVersion is String &&
            versions[minVersion]! > versions[maxVersion]!) return false;
        final echConfigList = tls['echConfigList'];
        if (echConfigList != null &&
            echConfigList is! String) {
          return false;
        }
        // ECH is a TLS 1.3 extension. Do not silently downgrade an explicitly
        // configured ECH profile; absent version fields remain core-defaulted.
        if (echConfigList is String && echConfigList.isNotEmpty &&
            ((minVersion is String && minVersion != '1.3') ||
             (maxVersion is String && maxVersion != '1.3'))) return false;
        final cipherSuites = tls['cipherSuites'];
        if (cipherSuites != null &&
            (cipherSuites is! String || cipherSuites.length > 2048 ||
             !_validHeaderValue(cipherSuites))) return false;
        final verifyName = tls['verifyPeerCertByName'];
        if (verifyName != null &&
            (verifyName is! String ||
             (verifyName.isNotEmpty && verifyName.split(',').any((name) =>
                 !_validTlsHostName(name) || !_validHeaderValue(name))))) return false;
        final pins = tls['pinnedPeerCertSha256'];
        if (pins != null &&
            (pins is! String || pins.trim().isEmpty ||
             !pins.split(',').every((pin) =>
                 RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}$').hasMatch(pin.trim())))) {
          return false;
        }
      }
      final reality = stream['realitySettings'];
      if (reality != null) {
        if (reality is! Map) return false;
        for (final key in const [
          'serverName', 'publicKey', 'password', 'shortId',
          'spiderX', 'fingerprint', 'mldsa65Verify',
        ]) {
          if (reality[key] != null && reality[key] is! String) return false;
        }
        final serverName = reality['serverName'];
        if (serverName != null &&
            (!_host(serverName as String) ||
             InternetAddress.tryParse(serverName) != null)) return false;
        final publicKey = reality['publicKey'];
        final password = reality['password'];
        if (publicKey != null && password != null && publicKey != password) {
          return false;
        }
        final keyMaterial = password ?? publicKey;
        if (keyMaterial != null && !_validBase64ByteLength(keyMaterial, 32)) {
          return false;
        }
        final shortId = reality['shortId'];
        if (shortId != null &&
            ((shortId as String).length > 16 ||
             shortId.length.isOdd ||
             !RegExp(r'^[0-9a-fA-F]*$').hasMatch(shortId))) return false;
        final spiderX = reality['spiderX'];
        if (spiderX != null &&
            (!(spiderX as String).startsWith('/') ||
             spiderX.length > 2048 ||
             spiderX.contains(RegExp(r'[\r\n\x00]')))) return false;
        final fingerprint = reality['fingerprint'];
        if (fingerprint != null &&
            !fingerprints.contains((fingerprint as String).toLowerCase())) {
          return false;
        }
        if (reality['show'] != null && reality['show'] is! bool) return false;
        final mldsa = reality['mldsa65Verify'];
        if (mldsa != null && !_validMldsa65Verify(mldsa)) return false;
      }
    }
    return _jsonRoundTripPreserves(value);
  }

  static bool _validStringOrStringList(Object? value) =>
      value is String ||
      value is List && value.every((item) => item is String);

  static bool _validOptionalMap(Map value, String key) =>
      value[key] == null || value[key] is Map;

  /// Conservative shape checks for Xray transport blocks. Unknown extension
  /// keys remain untouched; known fields are type-checked without imposing
  /// transport exclusivity on a stored full configuration.
  static bool _validFullTransportSettings(String key, Object? raw) {
    if (raw is! Map || !_jsonRoundTripPreserves(raw)) return false;
    switch (key) {
      case 'tcpSettings':
        if (!_validOptionalMap(raw, 'header')) return false;
        final header = raw['header'];
        if (header is Map) {
          final type = header['type'];
          if (type != null &&
              (type is! String ||
               !const {'none', 'http'}.contains(type.toLowerCase()))) return false;
          for (final field in const ['request', 'response']) {
            if (!_validOptionalMap(header, field)) return false;
            final message = header[field];
            if (message is! Map) continue;
            for (final scalar in const ['version', 'method', 'status', 'reason']) {
              final value = message[scalar];
              if (value != null &&
                  (value is! String || !_validHeaderValue(value))) return false;
            }
            final paths = message['path'];
            if (paths != null &&
                (paths is! List || paths.isEmpty ||
                 paths.any((path) => path is! String ||
                     !path.startsWith('/') || !_validHeaderValue(path)))) return false;
            final headers = message['headers'];
            if (headers != null) {
              if (headers is! Map) return false;
              for (final entry in headers.entries) {
                if (entry.key is! String ||
                    !_validHeaderName(entry.key as String)) return false;
                final values = entry.value;
                if (values is! List || values.isEmpty ||
                    values.any((value) => value is! String ||
                        !_validHeaderValue(value))) return false;
              }
            }
          }
        }
        return true;
      case 'kcpSettings':
        for (final field in const [
          'mtu', 'tti', 'uplinkCapacity', 'downlinkCapacity',
          'readBufferSize', 'writeBufferSize',
        ]) {
          final value = raw[field];
          if (value != null && (value is! int || value <= 0)) return false;
        }
        if (raw['congestion'] != null && raw['congestion'] is! bool) return false;
        if (raw['seed'] != null &&
            (raw['seed'] is! String ||
             !_validHeaderValue(raw['seed'] as String))) return false;
        if (!_validOptionalMap(raw, 'header')) return false;
        final kcpHeader = raw['header'];
        if (kcpHeader is Map && kcpHeader['type'] != null &&
            (kcpHeader['type'] is! String ||
             !_validHeaderValue(kcpHeader['type'] as String))) return false;
        return true;
      case 'httpSettings':
        final host = raw['host'];
        if (host != null) {
          if (!_validStringOrStringList(host)) return false;
          final hosts = host is String ? <String>[host] : host as List;
          if (hosts.any((item) => !_host(item as String))) return false;
        }
        final path = raw['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        return true;
      case 'quicSettings':
        for (final field in const ['security', 'key']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        if (!_validOptionalMap(raw, 'header')) return false;
        final quicHeader = raw['header'];
        if (quicHeader is Map && quicHeader['type'] != null &&
            (quicHeader['type'] is! String ||
             !_validHeaderValue(quicHeader['type'] as String))) return false;
        return true;
      case 'dsSettings':
        return raw['path'] == null ||
            (raw['path'] is String && _validHeaderValue(raw['path'] as String));
      case 'httpupgradeSettings':
      case 'xhttpSettings':
      case 'splithttpSettings':
        for (final field in const ['host', 'path', 'mode']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        final host = raw['host'];
        if (host is String && host.isNotEmpty && !_host(host)) return false;
        final path = raw['path'];
        if (path is String && !path.startsWith('/')) return false;
        final headers = raw['headers'];
        if (headers != null &&
            (headers is! Map || headers.entries.any((entry) =>
                entry.key is! String || entry.value is! String ||
                !_validHeaderName(entry.key as String) ||
                !_validHeaderValue(entry.value as String)))) return false;
        return true;
      default:
        return false;
    }
  }
  static Map<String, dynamic> _mergeFullStreamSettings(
    Map current,
    Map patch,
  ) {
    final result = _deepMergeJsonMaps(current, patch);
    final oldNetwork = current['network']?.toString().toLowerCase();
    final newNetwork = patch['network']?.toString().toLowerCase();
    if (newNetwork != null && newNetwork != oldNetwork) {
      const transportSections = <String, String>{
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'http': 'httpSettings',
        'quic': 'quicSettings',
        'domainsocket': 'dsSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selected = transportSections[newNetwork];
      for (final section in transportSections.values.toSet()) {
        if (section != selected) result.remove(section);
      }
    }
    final oldSecurity = current['security']?.toString().toLowerCase();
    final newSecurity = patch['security']?.toString().toLowerCase();
    if (newSecurity != null && newSecurity != oldSecurity) {
      if (newSecurity == 'tls') {
        result.remove('realitySettings');
      } else if (newSecurity == 'reality') {
        result.remove('tlsSettings');
      } else if (newSecurity == 'none') {
        result.remove('tlsSettings');
        result.remove('realitySettings');
      }
    }
    return result;
  }

  static bool _validFullConfigTree(Map candidate) {
    final outbounds = candidate['outbounds'];
    if (outbounds is! List || outbounds.any((item) => !_validFullOutbound(item))) {
      return false;
    }
    final inbounds = candidate['inbounds'];
    if (inbounds != null && (inbounds is! List || inbounds.any((item) {
      if (item is! Map || item['protocol'] is! String ||
          (item['protocol'] as String).trim().isEmpty) return true;
      return item['settings'] != null && item['settings'] is! Map;
    }))) return false;
    return _jsonRoundTripPreserves(candidate);
  }

  static Map<String, dynamic> _composeFullConfig(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final original = clone(source);
    final candidate = clone(source);
    final sections = profile.rootSections;
    final outboundPatch = profile.outboundComponents;
    final additions = profile.outboundAdditions;
    if (sections.isEmpty && outboundPatch.isEmpty && additions.isEmpty) {
      return <String, dynamic>{
        'config': candidate, 'status': notApplied,
        'detail': 'No full-config sections requested',
      };
    }
    for (final entry in sections.entries) {
      if (!_validFullConfigSection(entry.key, entry.value)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Rejected invalid or reserved root section: ${entry.key}',
        };
      }
    }
    for (final entry in sections.entries) {
      final previous = candidate[entry.key];
      final value = entry.value;
      candidate[entry.key] = previous is Map && value is Map
          ? _deepMergeJsonMaps(previous, value)
          : _cloneJsonValue(value);
    }
    if (outboundPatch.isNotEmpty) {
      if (outboundPatch.containsKey('tag')) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Outbound identity tag is selected by outboundTag and cannot be overwritten',
        };
      }
      final outbounds = _l(candidate['outbounds']);
      final index = _proxyIndex(outbounds, outboundTag);
      if (index < 0 || outbounds[index] is! Map) {
        return <String, dynamic>{
          'config': original, 'status': unsupported,
          'detail': 'No matching proxy outbound is available for full component composition',
        };
      }
      final current = clone(outbounds[index] as Map);
      final protocol = outboundPatch['protocol'];
      final settings = outboundPatch['settings'];
      if (protocol != null && protocol.toString() != current['protocol'] &&
          settings is! Map) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Changing outbound protocol requires its complete settings object',
        };
      }
      final patch = Map<String, dynamic>.from(outboundPatch);
      final streamPatch = patch.remove('streamSettings');
      if (streamPatch != null) {
        if (streamPatch is! Map) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'streamSettings must be a complete JSON object',
          };
        }
        final currentStream = current['streamSettings'];
        current['streamSettings'] = currentStream is Map
            ? _mergeFullStreamSettings(currentStream, streamPatch)
            : _deepMergeJsonMaps(<String, dynamic>{}, streamPatch);
      }
      if (protocol != null && protocol.toString() != current['protocol']) {
        current['settings'] = _cloneJsonValue(settings);
        patch.remove('settings');
      }
      final merged = _deepMergeJsonMaps(current, patch);
      if (!_validFullOutbound(merged)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Composed outbound failed structural validation',
        };
      }
      outbounds[index] = merged;
      candidate['outbounds'] = outbounds;
    }
    if (additions.isNotEmpty) {
      final outbounds = _l(candidate['outbounds']);
      final tags = outbounds.whereType<Map>()
          .map((item) => item['tag']?.toString())
          .whereType<String>().where((tag) => tag.isNotEmpty).toSet();
      for (final addition in additions) {
        if (!_validFullOutbound(addition)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'An appended outbound failed structural validation',
          };
        }
        final tag = addition['tag']?.toString();
        if (tag != null && tag.isNotEmpty && !tags.add(tag)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'Duplicate outbound tag: ' + tag,
          };
        }
        outbounds.add(_cloneJsonValue(addition));
      }
      candidate['outbounds'] = outbounds;
    }
    if (!_validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'config': original, 'status': invalid,
        'detail': 'Composed Xray tree failed structural/JSON validation',
      };
    }
    return <String, dynamic>{
      'config': candidate, 'status': applied,
      'detail': 'Root sections, selected outbound components and appended outbounds were composed atomically; native Xray runtime compatibility remains a separate validation',
    };
  }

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
  static bool _validTlsHostName(String value) {
    final name = value.trim();
    if (name.isEmpty) return false;
    if (name.startsWith('[') && name.endsWith(']')) {
      return InternetAddress.tryParse(name.substring(1, name.length - 1))
              ?.type == InternetAddressType.IPv6;
    }
    return _host(name);
  }

  static bool _validTlsServerName(String value) {
    final name = value.trim();
    // Xray's empty default means infer from the outbound address; FromMitM
    // is a documented sentinel for the tunnel inbound.
    return name.isEmpty || name == 'FromMitM' || _validTlsHostName(name);
  }


  static bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty ||
        v.runes.any((r) => r <= 32 || r == 127 || r == 92)) return false;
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
    if (serverName is! String || !_validTlsServerName(serverName) ||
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
      return profile.dnsServers.any((value) => !_validDnsServer(value));
    }
    if (capability == 'DNS Query Strategy') {
      return !const {'UseIP', 'UseIPv4', 'UseIPv6'}
          .contains(profile.dnsQueryStrategy);
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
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
      sniMode: requested.sniMode,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      transportSettings: requested.transportSettings.isNotEmpty
          ? requested.transportSettings : preset.transportSettings,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      dnsQueryStrategy: requested.dnsQueryStrategy ?? preset.dnsQueryStrategy,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      tcpMaxSeg: requested.tcpMaxSeg ?? preset.tcpMaxSeg,
      tcpFastOpen: requested.tcpFastOpen ?? preset.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval ?? preset.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle ?? preset.tcpKeepAliveIdle,
      tcpUserTimeout: requested.tcpUserTimeout ?? preset.tcpUserTimeout,
      tcpWindowClamp: requested.tcpWindowClamp ?? preset.tcpWindowClamp,
      tcpMptcp: requested.tcpMptcp ?? preset.tcpMptcp,
      tcpCongestion: requested.tcpCongestion ?? preset.tcpCongestion,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
      extensionFields: requested.extensionFields,
      rootSections: requested.rootSections,
      outboundComponents: requested.outboundComponents,
      outboundAdditions: requested.outboundAdditions,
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

  /// Applies a serialized full profile in one atomic transformation pass.
  /// Root sections, selected outbound components and traffic presets are
  /// composed together; INVALID composition returns the untouched source
  /// (apart from an explicit diagnostic report).
  static Map<String, dynamic> applyFullProfile(
    Map source,
    Map<String, dynamic> fullProfile, {
    String? outboundTag,
  }) {
    final profile = KingConfigTransformationProfile.fromJson(fullProfile);
    return apply(source, profile, outboundTag: outboundTag);
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    var root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }
    // DNS query strategy is a root-level Xray policy. Keep it independent
    // from resolver-list edits and proxy-outbound availability.
    void applyDnsQueryStrategy() {
      final requested = profile.dnsQueryStrategy;
      if (requested == null) {
        mark('DNS Query Strategy', notApplied);
        return;
      }
      final strategy = requested.trim();
      if (!const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy)) {
        mark('DNS Query Strategy', invalid, 'Unsupported Xray DNS queryStrategy');
        return;
      }
      final rawDns = root['dns'];
      if (rawDns != null && rawDns is! Map) {
        mark('DNS Query Strategy', invalid, 'Existing root dns section is not an object');
        return;
      }
      final dns = rawDns is Map
          ? Map<String, dynamic>.from(rawDns)
          : <String, dynamic>{};
      dns['queryStrategy'] = strategy;
      root['dns'] = dns;
      mark('DNS Query Strategy', applied, 'Applied root-level Xray DNS queryStrategy');
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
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

    final fullComposition = _composeFullConfig(
      root, profile, outboundTag: outboundTag,
    );
    root = Map<String, dynamic>.from(fullComposition['config'] as Map);
    mark('Full Configuration Composition',
        fullComposition['status'] as String,
        fullComposition['detail']?.toString() ?? '');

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
        if (key != 'DNS Configuration/Substitution' && key != 'DNS Query Strategy' &&
            key != 'Full Configuration Composition') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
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
      applyDnsQueryStrategy();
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

    final selectedSniMode = profile.sniMode?.trim().toLowerCase();
    final cloudflareHost = profile.sni?.trim().toLowerCase() ?? '';
    final cloudflareHostMismatch =
        (profile.host != null &&
            profile.host!.trim().toLowerCase() != cloudflareHost) ||
        profile.headers.entries.any((entry) =>
            entry.key.toLowerCase() == 'host' &&
            entry.value.trim().toLowerCase() != cloudflareHost);
    final cloudflarePort = profile.cdnEndpointPort ?? profile.endpointPort;
    final cloudflarePortValid = profile.cdnEndpointPortRaw == null &&
        profile.endpointPortRaw == null &&
        (cloudflarePort == null || _port(cloudflarePort));
    final cloudflareEchCompatible = !tlsMode ||
        tls['echConfigList'] == null ||
        tls['serverName']?.toString().trim() == cloudflareHost ||
        (profile.echConfigList != null &&
            profile.echConfigList!.contains('://') &&
            _validEchConfigList(
              profile.echConfigList!,
              <String, dynamic>{...tls, 'serverName': cloudflareHost},
            ));
    final cloudflareModeValid = (tlsMode || realityMode) &&
        profile.sni != null &&
        _host(profile.sni!.trim()) &&
        InternetAddress.tryParse(profile.sni!.trim()) == null &&
        profile.cdnEndpointAddress != null &&
        _host(profile.cdnEndpointAddress!.trim()) &&
        cloudflarePortValid &&
        cloudflareEchCompatible &&
        !cloudflareHostMismatch;
    final effectiveHost = selectedSniMode == 'cloudflare'
        ? (cloudflareModeValid ? profile.host ?? profile.sni : null)
        : profile.host;
    if (effectiveHost != null) {
      final host = effectiveHost.trim();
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

    if (profile.sniMode != null &&
        !const {'simple', 'cloudflare'}.contains(selectedSniMode)) {
      mark('SNI Configuration', invalid,
          'Unknown SNI mode; supported modes are simple and cloudflare');
    } else if (selectedSniMode == 'cloudflare' && !cloudflareModeValid) {
      mark('SNI Configuration', invalid,
          'Cloudflare mode requires an explicit Cloudflare-proxied hostname, matching Host value, and explicit CDN endpoint; ownership/edge routing is not inferred');
    } else if (profile.sni != null) {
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
        mark('SNI Configuration', applied,
            selectedSniMode == 'cloudflare'
                ? 'Cloudflare custom-host SNI serialized; CDN endpoint is separately explicit and not independently verified'
                : 'Simple explicit SNI serialized');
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

    if (profile.transportSettings.isNotEmpty) {
      const transportSections = <String, String>{
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'ws': 'wsSettings',
        'http': 'httpSettings',
        'domainsocket': 'dsSettings',
        'quic': 'quicSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selectedSection = transportSections[network];
      final requestedSections = profile.transportSettings.keys.toList()..sort();
      final validShape = requestedSections.length == 1 &&
          selectedSection != null &&
          requestedSections.single == selectedSection &&
          profile.transportSettings[selectedSection] is Map &&
          _jsonRoundTripPreserves(profile.transportSettings);
      if (!validShape) {
        mark('Transport-specific Settings', invalid,
            'Supply exactly one JSON object matching the selected Xray network section: ' +
                (selectedSection ?? 'unsupported transport'));
      } else {
        final patch = profile.transportSettings[selectedSection] as Map;
        final current = _m(stream[selectedSection]);
        stream[selectedSection] = _deepMergeJsonMaps(current, patch);
        streamChanged = true;
        mark('Transport-specific Settings', applied,
            'Selected transport settings merged losslessly; native Xray validation remains separate');
      }
    } else {
      mark('Transport-specific Settings', notApplied);
    }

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
    applyDnsQueryStrategy();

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
          'True packet-boundary segmentation is not exposed by the Xray JSON API; TCP MSS is configured separately when requested');
    } else { mark('Packet Segmentation', notApplied); }

    final tcpSocketRequested = profile.tcpMaxSeg != null ||
        profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null ||
        profile.tcpKeepAliveIdle != null ||
        profile.tcpUserTimeout != null ||
        profile.tcpWindowClamp != null ||
        profile.tcpMptcp != null ||
        profile.tcpCongestion != null;
    if (tcpSocketRequested) {
      const tcpCarriers = <String>{
        'tcp', 'ws', 'http', 'grpc', 'httpupgrade', 'xhttp',
        'splithttp', 'domainsocket',
      };
      final valid = (profile.tcpMaxSeg == null ||
              (profile.tcpMaxSeg! >= 536 && profile.tcpMaxSeg! <= 65535)) &&
          (profile.tcpKeepAliveInterval == null ||
              (profile.tcpKeepAliveInterval! >= 0 &&
                  profile.tcpKeepAliveInterval! <= 86400)) &&
          (profile.tcpKeepAliveIdle == null ||
              (profile.tcpKeepAliveIdle! >= 0 &&
                  profile.tcpKeepAliveIdle! <= 86400)) &&
          (profile.tcpUserTimeout == null ||
              (profile.tcpUserTimeout! >= 0 &&
                  profile.tcpUserTimeout! <= 2147483647)) &&
          (profile.tcpWindowClamp == null ||
              (profile.tcpWindowClamp! >= 1 &&
                  profile.tcpWindowClamp! <= 2147483647)) &&
          (profile.tcpCongestion == null ||
              RegExp(r'^[A-Za-z0-9_-]{1,64}$')
                  .hasMatch(profile.tcpCongestion!));
      if (!valid) {
        mark('TCP Socket Options', invalid,
            'TCP socket values are outside the accepted Xray ranges');
      } else if (!tcpCarriers.contains(network)) {
        mark('TCP Socket Options', unsupported,
            'The selected transport does not use a supported TCP carrier: ' + network);
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpMaxSeg != null) sockopt['tcpMaxSeg'] = profile.tcpMaxSeg;
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (profile.tcpUserTimeout != null) {
          sockopt['tcpUserTimeout'] = profile.tcpUserTimeout;
        }
        if (profile.tcpWindowClamp != null) {
          sockopt['tcpWindowClamp'] = profile.tcpWindowClamp;
        }
        if (profile.tcpMptcp != null) sockopt['tcpMptcp'] = profile.tcpMptcp;
        if (profile.tcpCongestion != null) {
          sockopt['tcpcongestion'] = profile.tcpCongestion!.trim().toLowerCase();
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
        mark('TCP Socket Options', applied,
            'Serialized validated TCP MSS, Fast Open, keepalive, timeout, window, MPTCP and congestion controls into the selected outbound sockopt; kernel support remains platform-dependent');
      }
    } else {
      mark('TCP Socket Options', notApplied);
    }

    if (profile.transportProfile != null) {
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalStream = originalIndex < 0
          ? <String, dynamic>{}
          : _m(_m(_l(source['outbounds'])[originalIndex])['streamSettings']);
      final originalNetwork = originalStream['network']?.toString().trim().toLowerCase() ?? '';
      final streamPatch = profile.outboundComponents['streamSettings'];
      final explicitlyTransformed = streamPatch is Map &&
          streamPatch['network']?.toString().trim().toLowerCase() == requestedTransport &&
          originalNetwork != requestedTransport;
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else {
        final matches = requestedTransport == network;
        mark('Transport Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedTransport + ' but outbound is configured for ' + network
                : explicitlyTransformed
                    ? 'Complete streamSettings transport subtree was serialized into the selected outbound'
                    : 'Requested transport matches the serialized outbound transport');
      }
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalProtocol = originalIndex < 0
          ? ''
          : _m(_l(source['outbounds'])[originalIndex])['protocol']
              ?.toString().trim().toLowerCase() ?? '';
      final explicitlyTransformed = profile.outboundComponents.containsKey('protocol') &&
          profile.outboundComponents.containsKey('settings') &&
          originalProtocol != requestedProtocol;
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        final matches = requestedProtocol == actualProtocol;
        mark('Protocol Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol
                : explicitlyTransformed
                    ? 'Complete protocol and settings subtree was serialized into the selected outbound'
                    : 'Requested protocol matches the serialized outbound protocol');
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
      report['TCP Socket Options']?['status'],
      report['Transport Compatibility']?['status'],
      report['Transport-specific Settings']?['status'],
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


/// Runtime bridge for applying a prepared Xray config transformation atomically.
///
/// The transformation engine only serializes a candidate. This bridge is the
/// explicit boundary that asks the active core to reload it, preserves the
/// previous serialized config for rollback, and never labels a successful
/// reload as network-verified traffic.
typedef KingConfigRuntimeApplier = Future<bool> Function(
  String serializedConfig,
);

class KingConfigRuntimeTransaction {
  static const String runtimeApplied = 'RUNTIME_APPLIED';
  static const String rolledBack = 'ROLLED_BACK';
  static const String rollbackFailed = 'ROLLBACK_FAILED';
  static const String rejected = 'REJECTED';
  static const String staleSource = 'STALE_SOURCE';
  static const String noChange = 'NO_CHANGE';

  static const Set<String> _engineMetadataKeys = <String>{
    'kingConfigRequestedCapabilities',
    'kingConfigTransformationReport',
    'kingConfigVerificationOutboundIndex',
    'kingTrafficTransformationProfile',
  };

  /// Stable FNV-1a 64-bit fingerprint for optimistic concurrency checks.
  /// This is an identity checksum, not a cryptographic security primitive.
  static String fingerprint(String serializedConfig) {
    final mask = (BigInt.one << 64) - BigInt.one;
    const prime = 1099511628211;
    var hash = BigInt.parse('14695981039346656037');
    for (final byte in utf8.encode(serializedConfig)) {
      hash = ((hash ^ BigInt.from(byte)) * BigInt.from(prime)) & mask;
    }
    return hash.toRadixString(16).padLeft(16, '0');
  }

  static Map<String, dynamic> _runtimeProjection(Map source) {
    final value = KingConfigProfileTransformationEngine.clone(source);
    for (final key in _engineMetadataKeys) {
      value.remove(key);
    }
    return value;
  }

  static Future<Map<String, dynamic>> apply({
    required Map sourceConfig,
    required KingConfigTransformationProfile profile,
    required KingConfigRuntimeApplier applyToRuntime,
    String? outboundTag,
    String? expectedSourceFingerprint,
  }) async {
    final source = KingConfigProfileTransformationEngine.clone(sourceConfig);
    final sourceSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(source));
    final sourceFingerprint = fingerprint(sourceSerialized);
    if (expectedSourceFingerprint != null &&
        expectedSourceFingerprint != sourceFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'The active config changed after the caller inspected it',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final requested = profile.requestedKeys
        .where((key) =>
            key != 'DPI Compatibility' &&
            key != 'Unknown Profile Extensions')
        .toList(growable: false);
    if (requested.isEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'No executable config transformation was requested',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final candidate = KingConfigProfileTransformationEngine.apply(
      source,
      profile,
      outboundTag: outboundTag,
    );
    final report = KingConfigProfileTransformationEngine.reportFrom(candidate);
    final states = <String, String>{};
    for (final key in requested) {
      final item = report[key];
      final state = item is Map ? item['status']?.toString() : null;
      states[key] = state ?? KingConfigProfileTransformationEngine.notApplied;
    }
    final failed = states.entries
        .where((entry) => entry.value !=
            KingConfigProfileTransformationEngine.applied)
        .map((entry) => '${entry.key}=${entry.value}')
        .toList(growable: false);
    if (failed.isNotEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Atomic apply refused; every requested config component must be APPLIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    if (!KingConfigProfileTransformationEngine._validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Transformed Xray config failed structural validation',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final beforeRuntime = _runtimeProjection(source);
    final afterRuntime = _runtimeProjection(candidate);
    if (KingConfigProfileTransformationEngine._deepJsonEquals(
      beforeRuntime,
      afterRuntime,
    )) {
      return <String, dynamic>{
        'status': noChange,
        'detail': 'No runtime config fields changed; core reload was skipped',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final candidateSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(candidate));
    final appliedFingerprint = fingerprint(candidateSerialized);
    var runtimeAccepted = false;
    Object? applyError;
    try {
      runtimeAccepted = await applyToRuntime(candidateSerialized);
    } catch (error) {
      applyError = error;
    }
    if (runtimeAccepted) {
      return <String, dynamic>{
        'status': runtimeApplied,
        'detail': 'The active-core apply callback accepted the serialized config; tunnel traffic is not yet VERIFIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'appliedFingerprint': appliedFingerprint,
        'rollbackConfig': sourceSerialized,
        'rollbackFingerprint': sourceFingerprint,
        'appliedConfig': candidateSerialized,
        'transformationReport': report,
      };
    }

    var restored = false;
    Object? rollbackError;
    try {
      restored = await applyToRuntime(sourceSerialized);
    } catch (error) {
      rollbackError = error;
    }
    return <String, dynamic>{
      'status': restored ? rolledBack : rollbackFailed,
      'detail': restored
          ? 'Core rejected the candidate; previous config was reapplied'
          : 'Core rejected the candidate and automatic restoration failed',
      'capabilities': states,
      'sourceFingerprint': sourceFingerprint,
      'appliedFingerprint': appliedFingerprint,
      'rollbackFingerprint': sourceFingerprint,
      'rollbackAttempted': true,
      'rollbackSucceeded': restored,
      if (applyError != null) 'applyError': applyError.toString(),
      if (rollbackError != null) 'rollbackError': rollbackError.toString(),
      'transformationReport': report,
    };
  }

  /// Restores a prior snapshot only if the caller confirms the current runtime
  /// config still matches the fingerprint produced by the transaction.
  static Future<Map<String, dynamic>> rollback({
    required String rollbackConfig,
    required String currentSerializedConfig,
    required String expectedCurrentFingerprint,
    required KingConfigRuntimeApplier applyToRuntime,
  }) async {
    // Parse and validate both sides before invoking the runtime callback.
    // A rollback snapshot is executable configuration, not merely a JSON
    // string; accepting a syntactically valid but structurally invalid tree
    // could replace a working tunnel with a broken core configuration.
    late final String normalizedCurrent;
    late final String previous;
    try {
      normalizedCurrent =
          KingConfigProfileTransformationEngine.roundTrip(
        currentSerializedConfig,
      );
      previous = KingConfigProfileTransformationEngine.roundTrip(
        rollbackConfig,
      );
      final currentValue = jsonDecode(normalizedCurrent);
      final previousValue = jsonDecode(previous);
      if (currentValue is! Map || previousValue is! Map ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            currentValue,
          ) ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            previousValue,
          )) {
        return <String, dynamic>{
          'status': rejected,
          'detail': 'Rollback refused because current or snapshot config is structurally invalid',
        };
      }
    } catch (error) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Rollback refused because current or snapshot config is not valid JSON',
        'error': error.toString(),
      };
    }
    final currentFingerprint = fingerprint(normalizedCurrent);
    if (currentFingerprint != expectedCurrentFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'Rollback refused because the active config has changed',
        'currentFingerprint': currentFingerprint,
      };
    }
    try {
      final restored = await applyToRuntime(previous);
      return <String, dynamic>{
        'status': restored ? rolledBack : rollbackFailed,
        'detail': restored
            ? 'Previous config snapshot was accepted by the active core'
            : 'Active core did not accept the previous config snapshot',
        'currentFingerprint': currentFingerprint,
        'restoredFingerprint': fingerprint(previous),
      };
    } catch (error) {
      return <String, dynamic>{
        'status': rollbackFailed,
        'detail': 'Rollback callback threw an error',
        'currentFingerprint': currentFingerprint,
        'error': error.toString(),
      };
    }
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, dnsQueryStrategy, sniMode;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters, transportSettings;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  /// Xray socket-level TCP controls. tcpMaxSeg configures MSS; it is not a
  /// user-space packet splitter and is reported separately from segmentation.
  final int? tcpMaxSeg, tcpKeepAliveInterval, tcpKeepAliveIdle,
      tcpUserTimeout, tcpWindowClamp;
  final bool? tcpFastOpen, tcpMptcp;
  final String? tcpCongestion;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;
  final Map<String, dynamic> rootSections;
  final Map<String, dynamic> outboundComponents;
  final List<Map<String, dynamic>> outboundAdditions;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.transportSettings = const {},
    this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation,
    this.tcpMaxSeg, this.tcpFastOpen, this.tcpKeepAliveInterval,
    this.tcpKeepAliveIdle, this.tcpUserTimeout, this.tcpWindowClamp,
    this.tcpMptcp, this.tcpCongestion,
    this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.dnsQueryStrategy, this.sniMode,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
    this.rootSections = const {},
    this.outboundComponents = const {},
    this.outboundAdditions = const [],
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
      'realityParameters', 'transportSettings', 'headers', 'wsPath', 'dnsServers',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'tcpMaxSeg', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle', 'tcpUserTimeout',
      'tcpWindowClamp', 'tcpMptcp', 'tcpcongestion',
      'transportProfile', 'protocolProfile', 'trafficProfile',
      'dnsQueryStrategy', 'sniMode', 'rootSections',
      'outboundComponents', 'outboundAdditions',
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
      transportSettings: _object(value['transportSettings']),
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
      tcpMaxSeg: value['tcpMaxSeg'] is num ? (value['tcpMaxSeg'] as num).toInt() : null,
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] is num
          ? (value['tcpKeepAliveInterval'] as num).toInt() : null,
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] is num
          ? (value['tcpKeepAliveIdle'] as num).toInt() : null,
      tcpUserTimeout: value['tcpUserTimeout'] is num
          ? (value['tcpUserTimeout'] as num).toInt() : null,
      tcpWindowClamp: value['tcpWindowClamp'] is num
          ? (value['tcpWindowClamp'] as num).toInt() : null,
      tcpMptcp: value['tcpMptcp'] is bool ? value['tcpMptcp'] as bool : null,
      tcpCongestion: value['tcpcongestion']?.toString(),
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      sniMode: value['sniMode']?.toString(),
      extensionFields: extensions,
      rootSections: _object(value['rootSections']),
      outboundComponents: _object(value['outboundComponents']),
      outboundAdditions: value['outboundAdditions'] is List
          ? (value['outboundAdditions'] as List)
              .whereType<Map>().map(_cloneJsonMap).toList()
          : <Map<String, dynamic>>[],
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
    'transportSettings': _cloneJsonMap(transportSettings),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'tcpMaxSeg': tcpMaxSeg,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
    'tcpUserTimeout': tcpUserTimeout,
    'tcpWindowClamp': tcpWindowClamp,
    'tcpMptcp': tcpMptcp,
    'tcpcongestion': tcpCongestion,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
    'dnsQueryStrategy': dnsQueryStrategy,
    'sniMode': sniMode,
    'rootSections': _cloneJsonMap(rootSections),
    'outboundComponents': _cloneJsonMap(outboundComponents),
    'outboundAdditions': outboundAdditions.map(_cloneJsonMap).toList(),
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || sniMode != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || transportSettings.isNotEmpty ||
      host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      tcpMaxSeg != null || tcpFastOpen != null ||
      tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
      tcpUserTimeout != null || tcpWindowClamp != null ||
      tcpMptcp != null || tcpCongestion != null ||
      transportProfile != null || protocolProfile != null ||
      outboundComponents.isNotEmpty;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || sniMode != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (transportSettings.isNotEmpty) 'Transport-specific Settings',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (tcpMaxSeg != null || tcpFastOpen != null ||
        tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
        tcpUserTimeout != null || tcpWindowClamp != null ||
        tcpMptcp != null || tcpCongestion != null) 'TCP Socket Options',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (dnsQueryStrategy != null) 'DNS Query Strategy',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
    if (rootSections.isNotEmpty || outboundComponents.isNotEmpty ||
        outboundAdditions.isNotEmpty) 'Full Configuration Composition',
  ];
}
).hasMatch(pin.trim()))))) {
          return false;
        }
      }
      final reality = stream['realitySettings'];
      if (reality != null) {
        if (reality is! Map) return false;
        for (final key in const [
          'serverName', 'publicKey', 'password', 'shortId',
          'spiderX', 'fingerprint', 'mldsa65Verify',
        ]) {
          if (reality[key] != null && reality[key] is! String) return false;
        }
        final serverName = reality['serverName'];
        if (serverName != null &&
            (!_host(serverName as String) ||
             InternetAddress.tryParse(serverName) != null)) return false;
        final publicKey = reality['publicKey'];
        final password = reality['password'];
        if (publicKey != null && password != null && publicKey != password) {
          return false;
        }
        final keyMaterial = password ?? publicKey;
        if (keyMaterial != null && !_validBase64ByteLength(keyMaterial, 32)) {
          return false;
        }
        final shortId = reality['shortId'];
        if (shortId != null &&
            ((shortId as String).length > 16 ||
             shortId.length.isOdd ||
             !RegExp(r'^[0-9a-fA-F]*$').hasMatch(shortId))) return false;
        final spiderX = reality['spiderX'];
        if (spiderX != null &&
            (!(spiderX as String).startsWith('/') ||
             spiderX.length > 2048 ||
             spiderX.contains(RegExp(r'[\r\n\x00]')))) return false;
        final fingerprint = reality['fingerprint'];
        if (fingerprint != null &&
            !fingerprints.contains((fingerprint as String).toLowerCase())) {
          return false;
        }
        if (reality['show'] != null && reality['show'] is! bool) return false;
        final mldsa = reality['mldsa65Verify'];
        if (mldsa != null && !_validMldsa65Verify(mldsa)) return false;
      }
    }
    return _jsonRoundTripPreserves(value);
  }

  static bool _validStringOrStringList(Object? value) =>
      value is String ||
      value is List && value.every((item) => item is String);

  static bool _validOptionalMap(Map value, String key) =>
      value[key] == null || value[key] is Map;

  /// Conservative shape checks for Xray transport blocks. Unknown extension
  /// keys remain untouched; known fields are type-checked without imposing
  /// transport exclusivity on a stored full configuration.
  static bool _validFullTransportSettings(String key, Object? raw) {
    if (raw is! Map || !_jsonRoundTripPreserves(raw)) return false;
    switch (key) {
      case 'tcpSettings':
        if (!_validOptionalMap(raw, 'header')) return false;
        final header = raw['header'];
        if (header is Map) {
          final type = header['type'];
          if (type != null &&
              (type is! String ||
               !const {'none', 'http'}.contains(type.toLowerCase()))) {
            return false;
          }
          if (!_validOptionalMap(header, 'request') ||
              !_validOptionalMap(header, 'response')) return false;
          for (final field in const ['request', 'response']) {
            final message = header[field];
            if (message is! Map) continue;
            for (final scalar in const ['version', 'method', 'status', 'reason']) {
              final value = message[scalar];
              if (value != null &&
                  (value is! String || !_validHeaderValue(value))) return false;
            }
            final paths = message['path'];
            if (paths != null &&
                (paths is! List || paths.isEmpty ||
                 paths.any((path) => path is! String ||
                     !path.startsWith('/') || !_validHeaderValue(path)))) {
              return false;
            }
            final headers = message['headers'];
            if (headers != null) {
              if (headers is! Map) return false;
              for (final entry in headers.entries) {
                if (entry.key is! String ||
                    !_validHeaderName(entry.key as String)) return false;
                final values = entry.value;
                if (values is! List || values.isEmpty ||
                    values.any((value) => value is! String ||
                        !_validHeaderValue(value))) return false;
              }
            }
          }
        }
        return true;
      case 'kcpSettings':
        for (final field in const [
          'mtu', 'tti', 'uplinkCapacity', 'downlinkCapacity',
          'readBufferSize', 'writeBufferSize',
        ]) {
          final value = raw[field];
          if (value != null && (value is! int || value <= 0)) return false;
        }
        if (raw['congestion'] != null && raw['congestion'] is! bool) {
          return false;
        }
        if (raw['seed'] != null &&
            (raw['seed'] is! String ||
             !_validHeaderValue(raw['seed'] as String))) return false;
        if (!_validOptionalMap(raw, 'header')) return false;
        final kcpHeader = raw['header'];
        if (kcpHeader is Map && kcpHeader['type'] != null &&
            (kcpHeader['type'] is! String ||
             !_validHeaderValue(kcpHeader['type'] as String))) return false;
        return true;
      case 'httpSettings':
        final host = raw['host'];
        if (host != null) {
          if (!_validStringOrStringList(host)) return false;
          final hosts = host is String ? <String>[host] : host as List;
          if (hosts.any((item) => !_host(item as String))) return false;
        }
        final path = raw['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        return true;
      case 'quicSettings':
        for (final field in const ['security', 'key']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        if (!_validOptionalMap(raw, 'header')) return false;
        final quicHeader = raw['header'];
        if (quicHeader is Map && quicHeader['type'] != null &&
            (quicHeader['type'] is! String ||
             !_validHeaderValue(quicHeader['type'] as String))) return false;
        return true;
      case 'dsSettings':
        return raw['path'] == null || raw['path'] is String;
      case 'httpupgradeSettings':
      case 'xhttpSettings':
      case 'splithttpSettings':
        for (final field in const ['host', 'path', 'mode']) {
          if (raw[field] != null && raw[field] is! String) return false;
        }
        final path = raw['path'];
        if (path is String &&
            (!path.startsWith('/') || !_validHeaderValue(path))) return false;
        final headers = raw['headers'];
        if (headers != null) {
          if (headers is! Map) return false;
          for (final entry in headers.entries) {
            if (entry.key is! String || entry.value is! String ||
                !_validHeaderName(entry.key as String) ||
                !_validHeaderValue(entry.value as String)) return false;
            // Xray's HTTPUpgrade and SplitHTTP builders reject Host in the
            // custom headers map; the dedicated host field owns that value.
            if (const {'httpupgradeSettings', 'xhttpSettings', 'splithttpSettings'}
                .contains(key) &&
                (entry.key as String).toLowerCase() == 'host') return false;
          }
        }
        return true;
      default:
        return false;
    }
  }

  static Map<String, dynamic> _mergeFullStreamSettings(
    Map current,
    Map patch,
  ) {
    final result = _deepMergeJsonMaps(current, patch);
    final oldNetwork = current['network']?.toString().toLowerCase();
    final newNetwork = patch['network']?.toString().toLowerCase();
    if (newNetwork != null && newNetwork != oldNetwork) {
      const transportSections = <String, String>{
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'http': 'httpSettings',
        'quic': 'quicSettings',
        'domainsocket': 'dsSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selected = transportSections[newNetwork];
      for (final section in transportSections.values.toSet()) {
        if (section != selected) result.remove(section);
      }
    }
    final oldSecurity = current['security']?.toString().toLowerCase();
    final newSecurity = patch['security']?.toString().toLowerCase();
    if (newSecurity != null && newSecurity != oldSecurity) {
      if (newSecurity == 'tls') {
        result.remove('realitySettings');
      } else if (newSecurity == 'reality') {
        result.remove('tlsSettings');
      } else if (newSecurity == 'none') {
        result.remove('tlsSettings');
        result.remove('realitySettings');
      }
    }
    return result;
  }

  static bool _validFullConfigTree(Map candidate) {
    final outbounds = candidate['outbounds'];
    if (outbounds is! List || outbounds.any((item) => !_validFullOutbound(item))) {
      return false;
    }
    final inbounds = candidate['inbounds'];
    if (inbounds != null && (inbounds is! List || inbounds.any((item) {
      if (item is! Map || item['protocol'] is! String ||
          (item['protocol'] as String).trim().isEmpty) return true;
      return item['settings'] != null && item['settings'] is! Map;
    }))) return false;
    return _jsonRoundTripPreserves(candidate);
  }

  static Map<String, dynamic> _composeFullConfig(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final original = clone(source);
    final candidate = clone(source);
    final sections = profile.rootSections;
    final outboundPatch = profile.outboundComponents;
    final additions = profile.outboundAdditions;
    if (sections.isEmpty && outboundPatch.isEmpty && additions.isEmpty) {
      return <String, dynamic>{
        'config': candidate, 'status': notApplied,
        'detail': 'No full-config sections requested',
      };
    }
    for (final entry in sections.entries) {
      if (!_validFullConfigSection(entry.key, entry.value)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Rejected invalid or reserved root section: ${entry.key}',
        };
      }
    }
    for (final entry in sections.entries) {
      final previous = candidate[entry.key];
      final value = entry.value;
      candidate[entry.key] = previous is Map && value is Map
          ? _deepMergeJsonMaps(previous, value)
          : _cloneJsonValue(value);
    }
    if (outboundPatch.isNotEmpty) {
      if (outboundPatch.containsKey('tag')) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Outbound identity tag is selected by outboundTag and cannot be overwritten',
        };
      }
      final outbounds = _l(candidate['outbounds']);
      final index = _proxyIndex(outbounds, outboundTag);
      if (index < 0 || outbounds[index] is! Map) {
        return <String, dynamic>{
          'config': original, 'status': unsupported,
          'detail': 'No matching proxy outbound is available for full component composition',
        };
      }
      final current = clone(outbounds[index] as Map);
      final protocol = outboundPatch['protocol'];
      final settings = outboundPatch['settings'];
      if (protocol != null && protocol.toString() != current['protocol'] &&
          settings is! Map) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Changing outbound protocol requires its complete settings object',
        };
      }
      final patch = Map<String, dynamic>.from(outboundPatch);
      final streamPatch = patch.remove('streamSettings');
      if (streamPatch != null) {
        if (streamPatch is! Map) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'streamSettings must be a complete JSON object',
          };
        }
        final currentStream = current['streamSettings'];
        current['streamSettings'] = currentStream is Map
            ? _mergeFullStreamSettings(currentStream, streamPatch)
            : _deepMergeJsonMaps(<String, dynamic>{}, streamPatch);
      }
      if (protocol != null && protocol.toString() != current['protocol']) {
        current['settings'] = _cloneJsonValue(settings);
        patch.remove('settings');
      }
      final merged = _deepMergeJsonMaps(current, patch);
      if (!_validFullOutbound(merged)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Composed outbound failed structural validation',
        };
      }
      outbounds[index] = merged;
      candidate['outbounds'] = outbounds;
    }
    if (additions.isNotEmpty) {
      final outbounds = _l(candidate['outbounds']);
      final tags = outbounds.whereType<Map>()
          .map((item) => item['tag']?.toString())
          .whereType<String>().where((tag) => tag.isNotEmpty).toSet();
      for (final addition in additions) {
        if (!_validFullOutbound(addition)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'An appended outbound failed structural validation',
          };
        }
        final tag = addition['tag']?.toString();
        if (tag != null && tag.isNotEmpty && !tags.add(tag)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'Duplicate outbound tag: ' + tag,
          };
        }
        outbounds.add(_cloneJsonValue(addition));
      }
      candidate['outbounds'] = outbounds;
    }
    if (!_validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'config': original, 'status': invalid,
        'detail': 'Composed Xray tree failed structural/JSON validation',
      };
    }
    return <String, dynamic>{
      'config': candidate, 'status': applied,
      'detail': 'Root sections, selected outbound components and appended outbounds were composed atomically; native Xray runtime compatibility remains a separate validation',
    };
  }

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
  static bool _validTlsHostName(String value) {
    final name = value.trim();
    if (name.isEmpty) return false;
    if (name.startsWith('[') && name.endsWith(']')) {
      return InternetAddress.tryParse(name.substring(1, name.length - 1))
              ?.type == InternetAddressType.IPv6;
    }
    return _host(name);
  }

  static bool _validTlsServerName(String value) {
    final name = value.trim();
    // Xray's empty default means infer from the outbound address; FromMitM
    // is a documented sentinel for the tunnel inbound.
    return name.isEmpty || name == 'FromMitM' || _validTlsHostName(name);
  }


  static bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty ||
        v.runes.any((r) => r <= 32 || r == 127 || r == 92)) return false;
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
    if (serverName is! String || !_validTlsServerName(serverName) ||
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
      return profile.dnsServers.any((value) => !_validDnsServer(value));
    }
    if (capability == 'DNS Query Strategy') {
      return !const {'UseIP', 'UseIPv4', 'UseIPv6'}
          .contains(profile.dnsQueryStrategy);
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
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
      sniMode: requested.sniMode,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      transportSettings: requested.transportSettings.isNotEmpty
          ? requested.transportSettings : preset.transportSettings,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      dnsQueryStrategy: requested.dnsQueryStrategy ?? preset.dnsQueryStrategy,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      tcpMaxSeg: requested.tcpMaxSeg ?? preset.tcpMaxSeg,
      tcpFastOpen: requested.tcpFastOpen ?? preset.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval ?? preset.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle ?? preset.tcpKeepAliveIdle,
      tcpUserTimeout: requested.tcpUserTimeout ?? preset.tcpUserTimeout,
      tcpWindowClamp: requested.tcpWindowClamp ?? preset.tcpWindowClamp,
      tcpMptcp: requested.tcpMptcp ?? preset.tcpMptcp,
      tcpCongestion: requested.tcpCongestion ?? preset.tcpCongestion,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
      extensionFields: requested.extensionFields,
      rootSections: requested.rootSections,
      outboundComponents: requested.outboundComponents,
      outboundAdditions: requested.outboundAdditions,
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

  /// Applies a serialized full profile in one atomic transformation pass.
  /// Root sections, selected outbound components and traffic presets are
  /// composed together; INVALID composition returns the untouched source
  /// (apart from an explicit diagnostic report).
  static Map<String, dynamic> applyFullProfile(
    Map source,
    Map<String, dynamic> fullProfile, {
    String? outboundTag,
  }) {
    final profile = KingConfigTransformationProfile.fromJson(fullProfile);
    return apply(source, profile, outboundTag: outboundTag);
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    var root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }
    // DNS query strategy is a root-level Xray policy. Keep it independent
    // from resolver-list edits and proxy-outbound availability.
    void applyDnsQueryStrategy() {
      final requested = profile.dnsQueryStrategy;
      if (requested == null) {
        mark('DNS Query Strategy', notApplied);
        return;
      }
      final strategy = requested.trim();
      if (!const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy)) {
        mark('DNS Query Strategy', invalid, 'Unsupported Xray DNS queryStrategy');
        return;
      }
      final rawDns = root['dns'];
      if (rawDns != null && rawDns is! Map) {
        mark('DNS Query Strategy', invalid, 'Existing root dns section is not an object');
        return;
      }
      final dns = rawDns is Map
          ? Map<String, dynamic>.from(rawDns)
          : <String, dynamic>{};
      dns['queryStrategy'] = strategy;
      root['dns'] = dns;
      mark('DNS Query Strategy', applied, 'Applied root-level Xray DNS queryStrategy');
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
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

    final fullComposition = _composeFullConfig(
      root, profile, outboundTag: outboundTag,
    );
    root = Map<String, dynamic>.from(fullComposition['config'] as Map);
    mark('Full Configuration Composition',
        fullComposition['status'] as String,
        fullComposition['detail']?.toString() ?? '');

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
        if (key != 'DNS Configuration/Substitution' && key != 'DNS Query Strategy' &&
            key != 'Full Configuration Composition') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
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
      applyDnsQueryStrategy();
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

    final selectedSniMode = profile.sniMode?.trim().toLowerCase();
    final cloudflareHost = profile.sni?.trim().toLowerCase() ?? '';
    final cloudflareHostMismatch =
        (profile.host != null &&
            profile.host!.trim().toLowerCase() != cloudflareHost) ||
        profile.headers.entries.any((entry) =>
            entry.key.toLowerCase() == 'host' &&
            entry.value.trim().toLowerCase() != cloudflareHost);
    final cloudflarePort = profile.cdnEndpointPort ?? profile.endpointPort;
    final cloudflarePortValid = profile.cdnEndpointPortRaw == null &&
        profile.endpointPortRaw == null &&
        (cloudflarePort == null || _port(cloudflarePort));
    final cloudflareEchCompatible = !tlsMode ||
        tls['echConfigList'] == null ||
        tls['serverName']?.toString().trim() == cloudflareHost ||
        (profile.echConfigList != null &&
            profile.echConfigList!.contains('://') &&
            _validEchConfigList(
              profile.echConfigList!,
              <String, dynamic>{...tls, 'serverName': cloudflareHost},
            ));
    final cloudflareModeValid = (tlsMode || realityMode) &&
        profile.sni != null &&
        _host(profile.sni!.trim()) &&
        InternetAddress.tryParse(profile.sni!.trim()) == null &&
        profile.cdnEndpointAddress != null &&
        _host(profile.cdnEndpointAddress!.trim()) &&
        cloudflarePortValid &&
        cloudflareEchCompatible &&
        !cloudflareHostMismatch;
    final effectiveHost = selectedSniMode == 'cloudflare'
        ? (cloudflareModeValid ? profile.host ?? profile.sni : null)
        : profile.host;
    if (effectiveHost != null) {
      final host = effectiveHost.trim();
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

    if (profile.sniMode != null &&
        !const {'simple', 'cloudflare'}.contains(selectedSniMode)) {
      mark('SNI Configuration', invalid,
          'Unknown SNI mode; supported modes are simple and cloudflare');
    } else if (selectedSniMode == 'cloudflare' && !cloudflareModeValid) {
      mark('SNI Configuration', invalid,
          'Cloudflare mode requires an explicit Cloudflare-proxied hostname, matching Host value, and explicit CDN endpoint; ownership/edge routing is not inferred');
    } else if (profile.sni != null) {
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
        mark('SNI Configuration', applied,
            selectedSniMode == 'cloudflare'
                ? 'Cloudflare custom-host SNI serialized; CDN endpoint is separately explicit and not independently verified'
                : 'Simple explicit SNI serialized');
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

    if (profile.transportSettings.isNotEmpty) {
      const transportSections = <String, String>{
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'ws': 'wsSettings',
        'http': 'httpSettings',
        'domainsocket': 'dsSettings',
        'quic': 'quicSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selectedSection = transportSections[network];
      final requestedSections = profile.transportSettings.keys.toList()..sort();
      final validShape = requestedSections.length == 1 &&
          selectedSection != null &&
          requestedSections.single == selectedSection &&
          profile.transportSettings[selectedSection] is Map &&
          _jsonRoundTripPreserves(profile.transportSettings);
      if (!validShape) {
        mark('Transport-specific Settings', invalid,
            'Supply exactly one JSON object matching the selected Xray network section: ' +
                (selectedSection ?? 'unsupported transport'));
      } else {
        final patch = profile.transportSettings[selectedSection] as Map;
        final current = _m(stream[selectedSection]);
        stream[selectedSection] = _deepMergeJsonMaps(current, patch);
        streamChanged = true;
        mark('Transport-specific Settings', applied,
            'Selected transport settings merged losslessly; native Xray validation remains separate');
      }
    } else {
      mark('Transport-specific Settings', notApplied);
    }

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
    applyDnsQueryStrategy();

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
          'True packet-boundary segmentation is not exposed by the Xray JSON API; TCP MSS is configured separately when requested');
    } else { mark('Packet Segmentation', notApplied); }

    final tcpSocketRequested = profile.tcpMaxSeg != null ||
        profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null ||
        profile.tcpKeepAliveIdle != null ||
        profile.tcpUserTimeout != null ||
        profile.tcpWindowClamp != null ||
        profile.tcpMptcp != null ||
        profile.tcpCongestion != null;
    if (tcpSocketRequested) {
      const tcpCarriers = <String>{
        'tcp', 'ws', 'http', 'grpc', 'httpupgrade', 'xhttp',
        'splithttp', 'domainsocket',
      };
      final valid = (profile.tcpMaxSeg == null ||
              (profile.tcpMaxSeg! >= 536 && profile.tcpMaxSeg! <= 65535)) &&
          (profile.tcpKeepAliveInterval == null ||
              (profile.tcpKeepAliveInterval! >= 0 &&
                  profile.tcpKeepAliveInterval! <= 86400)) &&
          (profile.tcpKeepAliveIdle == null ||
              (profile.tcpKeepAliveIdle! >= 0 &&
                  profile.tcpKeepAliveIdle! <= 86400)) &&
          (profile.tcpUserTimeout == null ||
              (profile.tcpUserTimeout! >= 0 &&
                  profile.tcpUserTimeout! <= 2147483647)) &&
          (profile.tcpWindowClamp == null ||
              (profile.tcpWindowClamp! >= 1 &&
                  profile.tcpWindowClamp! <= 2147483647)) &&
          (profile.tcpCongestion == null ||
              RegExp(r'^[A-Za-z0-9_-]{1,64}$')
                  .hasMatch(profile.tcpCongestion!));
      if (!valid) {
        mark('TCP Socket Options', invalid,
            'TCP socket values are outside the accepted Xray ranges');
      } else if (!tcpCarriers.contains(network)) {
        mark('TCP Socket Options', unsupported,
            'The selected transport does not use a supported TCP carrier: ' + network);
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpMaxSeg != null) sockopt['tcpMaxSeg'] = profile.tcpMaxSeg;
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (profile.tcpUserTimeout != null) {
          sockopt['tcpUserTimeout'] = profile.tcpUserTimeout;
        }
        if (profile.tcpWindowClamp != null) {
          sockopt['tcpWindowClamp'] = profile.tcpWindowClamp;
        }
        if (profile.tcpMptcp != null) sockopt['tcpMptcp'] = profile.tcpMptcp;
        if (profile.tcpCongestion != null) {
          sockopt['tcpcongestion'] = profile.tcpCongestion!.trim().toLowerCase();
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
        mark('TCP Socket Options', applied,
            'Serialized validated TCP MSS, Fast Open, keepalive, timeout, window, MPTCP and congestion controls into the selected outbound sockopt; kernel support remains platform-dependent');
      }
    } else {
      mark('TCP Socket Options', notApplied);
    }

    if (profile.transportProfile != null) {
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalStream = originalIndex < 0
          ? <String, dynamic>{}
          : _m(_m(_l(source['outbounds'])[originalIndex])['streamSettings']);
      final originalNetwork = originalStream['network']?.toString().trim().toLowerCase() ?? '';
      final streamPatch = profile.outboundComponents['streamSettings'];
      final explicitlyTransformed = streamPatch is Map &&
          streamPatch['network']?.toString().trim().toLowerCase() == requestedTransport &&
          originalNetwork != requestedTransport;
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else {
        final matches = requestedTransport == network;
        mark('Transport Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedTransport + ' but outbound is configured for ' + network
                : explicitlyTransformed
                    ? 'Complete streamSettings transport subtree was serialized into the selected outbound'
                    : 'Requested transport matches the serialized outbound transport');
      }
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalProtocol = originalIndex < 0
          ? ''
          : _m(_l(source['outbounds'])[originalIndex])['protocol']
              ?.toString().trim().toLowerCase() ?? '';
      final explicitlyTransformed = profile.outboundComponents.containsKey('protocol') &&
          profile.outboundComponents.containsKey('settings') &&
          originalProtocol != requestedProtocol;
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        final matches = requestedProtocol == actualProtocol;
        mark('Protocol Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol
                : explicitlyTransformed
                    ? 'Complete protocol and settings subtree was serialized into the selected outbound'
                    : 'Requested protocol matches the serialized outbound protocol');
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
      report['TCP Socket Options']?['status'],
      report['Transport Compatibility']?['status'],
      report['Transport-specific Settings']?['status'],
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


/// Runtime bridge for applying a prepared Xray config transformation atomically.
///
/// The transformation engine only serializes a candidate. This bridge is the
/// explicit boundary that asks the active core to reload it, preserves the
/// previous serialized config for rollback, and never labels a successful
/// reload as network-verified traffic.
typedef KingConfigRuntimeApplier = Future<bool> Function(
  String serializedConfig,
);

class KingConfigRuntimeTransaction {
  static const String runtimeApplied = 'RUNTIME_APPLIED';
  static const String rolledBack = 'ROLLED_BACK';
  static const String rollbackFailed = 'ROLLBACK_FAILED';
  static const String rejected = 'REJECTED';
  static const String staleSource = 'STALE_SOURCE';
  static const String noChange = 'NO_CHANGE';

  static const Set<String> _engineMetadataKeys = <String>{
    'kingConfigRequestedCapabilities',
    'kingConfigTransformationReport',
    'kingConfigVerificationOutboundIndex',
    'kingTrafficTransformationProfile',
  };

  /// Stable FNV-1a 64-bit fingerprint for optimistic concurrency checks.
  /// This is an identity checksum, not a cryptographic security primitive.
  static String fingerprint(String serializedConfig) {
    final mask = (BigInt.one << 64) - BigInt.one;
    const prime = 1099511628211;
    var hash = BigInt.parse('14695981039346656037');
    for (final byte in utf8.encode(serializedConfig)) {
      hash = ((hash ^ BigInt.from(byte)) * BigInt.from(prime)) & mask;
    }
    return hash.toRadixString(16).padLeft(16, '0');
  }

  static Map<String, dynamic> _runtimeProjection(Map source) {
    final value = KingConfigProfileTransformationEngine.clone(source);
    for (final key in _engineMetadataKeys) {
      value.remove(key);
    }
    return value;
  }

  static Future<Map<String, dynamic>> apply({
    required Map sourceConfig,
    required KingConfigTransformationProfile profile,
    required KingConfigRuntimeApplier applyToRuntime,
    String? outboundTag,
    String? expectedSourceFingerprint,
  }) async {
    final source = KingConfigProfileTransformationEngine.clone(sourceConfig);
    final sourceSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(source));
    final sourceFingerprint = fingerprint(sourceSerialized);
    if (expectedSourceFingerprint != null &&
        expectedSourceFingerprint != sourceFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'The active config changed after the caller inspected it',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final requested = profile.requestedKeys
        .where((key) =>
            key != 'DPI Compatibility' &&
            key != 'Unknown Profile Extensions')
        .toList(growable: false);
    if (requested.isEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'No executable config transformation was requested',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final candidate = KingConfigProfileTransformationEngine.apply(
      source,
      profile,
      outboundTag: outboundTag,
    );
    final report = KingConfigProfileTransformationEngine.reportFrom(candidate);
    final states = <String, String>{};
    for (final key in requested) {
      final item = report[key];
      final state = item is Map ? item['status']?.toString() : null;
      states[key] = state ?? KingConfigProfileTransformationEngine.notApplied;
    }
    final failed = states.entries
        .where((entry) => entry.value !=
            KingConfigProfileTransformationEngine.applied)
        .map((entry) => '${entry.key}=${entry.value}')
        .toList(growable: false);
    if (failed.isNotEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Atomic apply refused; every requested config component must be APPLIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    if (!KingConfigProfileTransformationEngine._validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Transformed Xray config failed structural validation',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final beforeRuntime = _runtimeProjection(source);
    final afterRuntime = _runtimeProjection(candidate);
    if (KingConfigProfileTransformationEngine._deepJsonEquals(
      beforeRuntime,
      afterRuntime,
    )) {
      return <String, dynamic>{
        'status': noChange,
        'detail': 'No runtime config fields changed; core reload was skipped',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final candidateSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(candidate));
    final appliedFingerprint = fingerprint(candidateSerialized);
    var runtimeAccepted = false;
    Object? applyError;
    try {
      runtimeAccepted = await applyToRuntime(candidateSerialized);
    } catch (error) {
      applyError = error;
    }
    if (runtimeAccepted) {
      return <String, dynamic>{
        'status': runtimeApplied,
        'detail': 'The active-core apply callback accepted the serialized config; tunnel traffic is not yet VERIFIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'appliedFingerprint': appliedFingerprint,
        'rollbackConfig': sourceSerialized,
        'rollbackFingerprint': sourceFingerprint,
        'appliedConfig': candidateSerialized,
        'transformationReport': report,
      };
    }

    var restored = false;
    Object? rollbackError;
    try {
      restored = await applyToRuntime(sourceSerialized);
    } catch (error) {
      rollbackError = error;
    }
    return <String, dynamic>{
      'status': restored ? rolledBack : rollbackFailed,
      'detail': restored
          ? 'Core rejected the candidate; previous config was reapplied'
          : 'Core rejected the candidate and automatic restoration failed',
      'capabilities': states,
      'sourceFingerprint': sourceFingerprint,
      'appliedFingerprint': appliedFingerprint,
      'rollbackFingerprint': sourceFingerprint,
      'rollbackAttempted': true,
      'rollbackSucceeded': restored,
      if (applyError != null) 'applyError': applyError.toString(),
      if (rollbackError != null) 'rollbackError': rollbackError.toString(),
      'transformationReport': report,
    };
  }

  /// Restores a prior snapshot only if the caller confirms the current runtime
  /// config still matches the fingerprint produced by the transaction.
  static Future<Map<String, dynamic>> rollback({
    required String rollbackConfig,
    required String currentSerializedConfig,
    required String expectedCurrentFingerprint,
    required KingConfigRuntimeApplier applyToRuntime,
  }) async {
    // Parse and validate both sides before invoking the runtime callback.
    // A rollback snapshot is executable configuration, not merely a JSON
    // string; accepting a syntactically valid but structurally invalid tree
    // could replace a working tunnel with a broken core configuration.
    late final String normalizedCurrent;
    late final String previous;
    try {
      normalizedCurrent =
          KingConfigProfileTransformationEngine.roundTrip(
        currentSerializedConfig,
      );
      previous = KingConfigProfileTransformationEngine.roundTrip(
        rollbackConfig,
      );
      final currentValue = jsonDecode(normalizedCurrent);
      final previousValue = jsonDecode(previous);
      if (currentValue is! Map || previousValue is! Map ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            currentValue,
          ) ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            previousValue,
          )) {
        return <String, dynamic>{
          'status': rejected,
          'detail': 'Rollback refused because current or snapshot config is structurally invalid',
        };
      }
    } catch (error) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Rollback refused because current or snapshot config is not valid JSON',
        'error': error.toString(),
      };
    }
    final currentFingerprint = fingerprint(normalizedCurrent);
    if (currentFingerprint != expectedCurrentFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'Rollback refused because the active config has changed',
        'currentFingerprint': currentFingerprint,
      };
    }
    try {
      final restored = await applyToRuntime(previous);
      return <String, dynamic>{
        'status': restored ? rolledBack : rollbackFailed,
        'detail': restored
            ? 'Previous config snapshot was accepted by the active core'
            : 'Active core did not accept the previous config snapshot',
        'currentFingerprint': currentFingerprint,
        'restoredFingerprint': fingerprint(previous),
      };
    } catch (error) {
      return <String, dynamic>{
        'status': rollbackFailed,
        'detail': 'Rollback callback threw an error',
        'currentFingerprint': currentFingerprint,
        'error': error.toString(),
      };
    }
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, dnsQueryStrategy, sniMode;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters, transportSettings;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  /// Xray socket-level TCP controls. tcpMaxSeg configures MSS; it is not a
  /// user-space packet splitter and is reported separately from segmentation.
  final int? tcpMaxSeg, tcpKeepAliveInterval, tcpKeepAliveIdle,
      tcpUserTimeout, tcpWindowClamp;
  final bool? tcpFastOpen, tcpMptcp;
  final String? tcpCongestion;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;
  final Map<String, dynamic> rootSections;
  final Map<String, dynamic> outboundComponents;
  final List<Map<String, dynamic>> outboundAdditions;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.transportSettings = const {},
    this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation,
    this.tcpMaxSeg, this.tcpFastOpen, this.tcpKeepAliveInterval,
    this.tcpKeepAliveIdle, this.tcpUserTimeout, this.tcpWindowClamp,
    this.tcpMptcp, this.tcpCongestion,
    this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.dnsQueryStrategy, this.sniMode,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
    this.rootSections = const {},
    this.outboundComponents = const {},
    this.outboundAdditions = const [],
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
      'realityParameters', 'transportSettings', 'headers', 'wsPath', 'dnsServers',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'tcpMaxSeg', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle', 'tcpUserTimeout',
      'tcpWindowClamp', 'tcpMptcp', 'tcpcongestion',
      'transportProfile', 'protocolProfile', 'trafficProfile',
      'dnsQueryStrategy', 'sniMode', 'rootSections',
      'outboundComponents', 'outboundAdditions',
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
      transportSettings: _object(value['transportSettings']),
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
      tcpMaxSeg: value['tcpMaxSeg'] is num ? (value['tcpMaxSeg'] as num).toInt() : null,
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] is num
          ? (value['tcpKeepAliveInterval'] as num).toInt() : null,
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] is num
          ? (value['tcpKeepAliveIdle'] as num).toInt() : null,
      tcpUserTimeout: value['tcpUserTimeout'] is num
          ? (value['tcpUserTimeout'] as num).toInt() : null,
      tcpWindowClamp: value['tcpWindowClamp'] is num
          ? (value['tcpWindowClamp'] as num).toInt() : null,
      tcpMptcp: value['tcpMptcp'] is bool ? value['tcpMptcp'] as bool : null,
      tcpCongestion: value['tcpcongestion']?.toString(),
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      sniMode: value['sniMode']?.toString(),
      extensionFields: extensions,
      rootSections: _object(value['rootSections']),
      outboundComponents: _object(value['outboundComponents']),
      outboundAdditions: value['outboundAdditions'] is List
          ? (value['outboundAdditions'] as List)
              .whereType<Map>().map(_cloneJsonMap).toList()
          : <Map<String, dynamic>>[],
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
    'transportSettings': _cloneJsonMap(transportSettings),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'tcpMaxSeg': tcpMaxSeg,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
    'tcpUserTimeout': tcpUserTimeout,
    'tcpWindowClamp': tcpWindowClamp,
    'tcpMptcp': tcpMptcp,
    'tcpcongestion': tcpCongestion,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
    'dnsQueryStrategy': dnsQueryStrategy,
    'sniMode': sniMode,
    'rootSections': _cloneJsonMap(rootSections),
    'outboundComponents': _cloneJsonMap(outboundComponents),
    'outboundAdditions': outboundAdditions.map(_cloneJsonMap).toList(),
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || sniMode != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || transportSettings.isNotEmpty ||
      host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      tcpMaxSeg != null || tcpFastOpen != null ||
      tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
      tcpUserTimeout != null || tcpWindowClamp != null ||
      tcpMptcp != null || tcpCongestion != null ||
      transportProfile != null || protocolProfile != null ||
      outboundComponents.isNotEmpty;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || sniMode != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (transportSettings.isNotEmpty) 'Transport-specific Settings',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (tcpMaxSeg != null || tcpFastOpen != null ||
        tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
        tcpUserTimeout != null || tcpWindowClamp != null ||
        tcpMptcp != null || tcpCongestion != null) 'TCP Socket Options',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (dnsQueryStrategy != null) 'DNS Query Strategy',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
    if (rootSections.isNotEmpty || outboundComponents.isNotEmpty ||
        outboundAdditions.isNotEmpty) 'Full Configuration Composition',
  ];
}
).hasMatch(item)) return false;
    }
    return true;
  }

  static bool _validFullOutbound(Object? value) {
    if (value is! Map) return false;
    final protocol = value['protocol'];
    if (protocol is! String || protocol.trim().isEmpty) return false;
    if (value['settings'] != null && value['settings'] is! Map) return false;
    if (value['streamSettings'] != null && value['streamSettings'] is! Map) {
      return false;
    }
    if (value['mux'] != null && value['mux'] is! Map) return false;

    final stream = value['streamSettings'];
    if (stream is Map) {
      final network = stream['network'];
      if (network != null &&
          (network is! String ||
           !_supportedXrayTransports.contains(network.trim().toLowerCase()))) {
        return false;
      }
      final security = stream['security'];
      if (security != null &&
          (security is! String ||
           !const {'none', 'tls', 'reality'}.contains(security.toLowerCase()))) {
        return false;
      }
      final ws = stream['wsSettings'];
      if (ws != null) {
        if (ws is! Map) return false;
        final path = ws['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        final headers = ws['headers'];
        if (headers != null) {
          if (headers is! Map || headers.entries.any((entry) =>
              entry.key is! String || entry.value is! String ||
              !_validHeaderName(entry.key as String) ||
              !_validHeaderValue(entry.value as String))) return false;
        }
      }
      final grpc = stream['grpcSettings'];
      if (grpc != null) {
        if (grpc is! Map) return false;
        final serviceName = grpc['serviceName'];
        if (serviceName != null &&
            (serviceName is! String || !_validHeaderValue(serviceName))) {
          return false;
        }
        final multiMode = grpc['multiMode'];
        if (multiMode != null && multiMode is! bool) return false;
      }
      // Validate every recognized transport block, including inactive
      // alternatives. Inactive blocks are preserved, not silently trusted.
      const transportKeys = <String>[
        'tcpSettings', 'kcpSettings', 'httpSettings', 'quicSettings',
        'dsSettings', 'httpupgradeSettings', 'xhttpSettings',
        'splithttpSettings',
      ];
      for (final key in transportKeys) {
        final settings = stream[key];
        if (settings != null && !_validFullTransportSettings(key, settings)) {
          return false;
        }
      }
      final tls = stream['tlsSettings'];
      if (tls != null) {
        if (tls is! Map) return false;
        final serverName = tls['serverName'];
        if (serverName != null &&
            (serverName is! String || !_validTlsServerName(serverName))) return false;
        final alpn = tls['alpn'];
        if (alpn != null &&
            (alpn is! List || alpn.any((item) =>
                item is! String || !_validAlpnToken(item)))) return false;
        final fingerprint = tls['fingerprint'];
        if (fingerprint != null &&
            (fingerprint is! String ||
             (fingerprint.isNotEmpty &&
              !fingerprints.contains(fingerprint.toLowerCase())))) return false;
        for (final key in const [
          'allowInsecure', 'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'disableSNI',
        ]) {
          if (tls[key] != null && tls[key] is! bool) return false;
        }
        const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
        final minVersion = tls['minVersion'];
        final maxVersion = tls['maxVersion'];
        if (minVersion != null &&
            (minVersion is! String || !versions.containsKey(minVersion))) {
          return false;
        }
        if (maxVersion != null &&
            (maxVersion is! String || !versions.containsKey(maxVersion))) {
          return false;
        }
        if (minVersion is String && maxVersion is String &&
            versions[minVersion]! > versions[maxVersion]!) return false;
        final echConfigList = tls['echConfigList'];
        if (echConfigList != null &&
            echConfigList is! String) {
          return false;
        }
        // ECH is a TLS 1.3 extension. Do not silently downgrade an explicitly
        // configured ECH profile; absent version fields remain core-defaulted.
        if (echConfigList is String && echConfigList.isNotEmpty &&
            ((minVersion is String && minVersion != '1.3') ||
             (maxVersion is String && maxVersion != '1.3'))) return false;
        final cipherSuites = tls['cipherSuites'];
        if (cipherSuites != null &&
            (cipherSuites is! String || cipherSuites.length > 2048 ||
             !_validHeaderValue(cipherSuites))) return false;
        final verifyName = tls['verifyPeerCertByName'];
        if (verifyName != null &&
            (verifyName is! String ||
             (verifyName.isNotEmpty && verifyName.split(',').any((name) =>
                 !_validTlsHostName(name) || !_validHeaderValue(name))))) return false;
        final pins = tls['pinnedPeerCertSha256'];
        if (pins != null &&
            (pins is! String ||
             (pins.isNotEmpty && !pins.split(',').every((pin) =>
                 RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}) {
          return false;
        }
      }
      final reality = stream['realitySettings'];
      if (reality != null) {
        if (reality is! Map) return false;
        for (final key in const [
          'serverName', 'publicKey', 'password', 'shortId',
          'spiderX', 'fingerprint', 'mldsa65Verify',
        ]) {
          if (reality[key] != null && reality[key] is! String) return false;
        }
        final serverName = reality['serverName'];
        if (serverName != null &&
            (!_host(serverName as String) ||
             InternetAddress.tryParse(serverName) != null)) return false;
        final publicKey = reality['publicKey'];
        final password = reality['password'];
        if (publicKey != null && password != null && publicKey != password) {
          return false;
        }
        final keyMaterial = password ?? publicKey;
        if (keyMaterial != null && !_validBase64ByteLength(keyMaterial, 32)) {
          return false;
        }
        final shortId = reality['shortId'];
        if (shortId != null &&
            ((shortId as String).length > 16 ||
             shortId.length.isOdd ||
             !RegExp(r'^[0-9a-fA-F]*$').hasMatch(shortId))) return false;
        final spiderX = reality['spiderX'];
        if (spiderX != null &&
            (!(spiderX as String).startsWith('/') ||
             spiderX.length > 2048 ||
             spiderX.contains(RegExp(r'[\r\n\x00]')))) return false;
        final fingerprint = reality['fingerprint'];
        if (fingerprint != null &&
            !fingerprints.contains((fingerprint as String).toLowerCase())) {
          return false;
        }
        if (reality['show'] != null && reality['show'] is! bool) return false;
        final mldsa = reality['mldsa65Verify'];
        if (mldsa != null && !_validMldsa65Verify(mldsa)) return false;
      }
    }
    return _jsonRoundTripPreserves(value);
  }

  static bool _validStringOrStringList(Object? value) =>
      value is String ||
      value is List && value.every((item) => item is String);

  static bool _validOptionalMap(Map value, String key) =>
      value[key] == null || value[key] is Map;

  /// Conservative shape checks for Xray transport blocks. Unknown extension
  /// keys remain untouched; known fields are type-checked without imposing
  /// transport exclusivity on a stored full configuration.
  static bool _validFullTransportSettings(String key, Object? raw) {
    if (raw is! Map || !_jsonRoundTripPreserves(raw)) return false;
    switch (key) {
      case 'tcpSettings':
        if (!_validOptionalMap(raw, 'header')) return false;
        final header = raw['header'];
        if (header is Map) {
          final type = header['type'];
          if (type != null &&
              (type is! String ||
               !const {'none', 'http'}.contains(type.toLowerCase()))) return false;
          for (final field in const ['request', 'response']) {
            if (!_validOptionalMap(header, field)) return false;
            final message = header[field];
            if (message is! Map) continue;
            for (final scalar in const ['version', 'method', 'status', 'reason']) {
              final value = message[scalar];
              if (value != null &&
                  (value is! String || !_validHeaderValue(value))) return false;
            }
            final paths = message['path'];
            if (paths != null &&
                (paths is! List || paths.isEmpty ||
                 paths.any((path) => path is! String ||
                     !path.startsWith('/') || !_validHeaderValue(path)))) return false;
            final headers = message['headers'];
            if (headers != null) {
              if (headers is! Map) return false;
              for (final entry in headers.entries) {
                if (entry.key is! String ||
                    !_validHeaderName(entry.key as String)) return false;
                final values = entry.value;
                if (values is! List || values.isEmpty ||
                    values.any((value) => value is! String ||
                        !_validHeaderValue(value))) return false;
              }
            }
          }
        }
        return true;
      case 'kcpSettings':
        for (final field in const [
          'mtu', 'tti', 'uplinkCapacity', 'downlinkCapacity',
          'readBufferSize', 'writeBufferSize',
        ]) {
          final value = raw[field];
          if (value != null && (value is! int || value <= 0)) return false;
        }
        if (raw['congestion'] != null && raw['congestion'] is! bool) return false;
        if (raw['seed'] != null &&
            (raw['seed'] is! String ||
             !_validHeaderValue(raw['seed'] as String))) return false;
        if (!_validOptionalMap(raw, 'header')) return false;
        final kcpHeader = raw['header'];
        if (kcpHeader is Map && kcpHeader['type'] != null &&
            (kcpHeader['type'] is! String ||
             !_validHeaderValue(kcpHeader['type'] as String))) return false;
        return true;
      case 'httpSettings':
        final host = raw['host'];
        if (host != null) {
          if (!_validStringOrStringList(host)) return false;
          final hosts = host is String ? <String>[host] : host as List;
          if (hosts.any((item) => !_host(item as String))) return false;
        }
        final path = raw['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        return true;
      case 'quicSettings':
        for (final field in const ['security', 'key']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        if (!_validOptionalMap(raw, 'header')) return false;
        final quicHeader = raw['header'];
        if (quicHeader is Map && quicHeader['type'] != null &&
            (quicHeader['type'] is! String ||
             !_validHeaderValue(quicHeader['type'] as String))) return false;
        return true;
      case 'dsSettings':
        return raw['path'] == null ||
            (raw['path'] is String && _validHeaderValue(raw['path'] as String));
      case 'httpupgradeSettings':
      case 'xhttpSettings':
      case 'splithttpSettings':
        for (final field in const ['host', 'path', 'mode']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        final host = raw['host'];
        if (host is String && host.isNotEmpty && !_host(host)) return false;
        final path = raw['path'];
        if (path is String && !path.startsWith('/')) return false;
        final headers = raw['headers'];
        if (headers != null &&
            (headers is! Map || headers.entries.any((entry) =>
                entry.key is! String || entry.value is! String ||
                !_validHeaderName(entry.key as String) ||
                !_validHeaderValue(entry.value as String)))) return false;
        return true;
      default:
        return false;
    }
  }
  static Map<String, dynamic> _mergeFullStreamSettings(
    Map current,
    Map patch,
  ) {
    final result = _deepMergeJsonMaps(current, patch);
    final oldNetwork = current['network']?.toString().toLowerCase();
    final newNetwork = patch['network']?.toString().toLowerCase();
    if (newNetwork != null && newNetwork != oldNetwork) {
      const transportSections = <String, String>{
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'http': 'httpSettings',
        'quic': 'quicSettings',
        'domainsocket': 'dsSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selected = transportSections[newNetwork];
      for (final section in transportSections.values.toSet()) {
        if (section != selected) result.remove(section);
      }
    }
    final oldSecurity = current['security']?.toString().toLowerCase();
    final newSecurity = patch['security']?.toString().toLowerCase();
    if (newSecurity != null && newSecurity != oldSecurity) {
      if (newSecurity == 'tls') {
        result.remove('realitySettings');
      } else if (newSecurity == 'reality') {
        result.remove('tlsSettings');
      } else if (newSecurity == 'none') {
        result.remove('tlsSettings');
        result.remove('realitySettings');
      }
    }
    return result;
  }

  static bool _validFullConfigTree(Map candidate) {
    final outbounds = candidate['outbounds'];
    if (outbounds is! List || outbounds.any((item) => !_validFullOutbound(item))) {
      return false;
    }
    final inbounds = candidate['inbounds'];
    if (inbounds != null && (inbounds is! List || inbounds.any((item) {
      if (item is! Map || item['protocol'] is! String ||
          (item['protocol'] as String).trim().isEmpty) return true;
      return item['settings'] != null && item['settings'] is! Map;
    }))) return false;
    return _jsonRoundTripPreserves(candidate);
  }

  static Map<String, dynamic> _composeFullConfig(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final original = clone(source);
    final candidate = clone(source);
    final sections = profile.rootSections;
    final outboundPatch = profile.outboundComponents;
    final additions = profile.outboundAdditions;
    if (sections.isEmpty && outboundPatch.isEmpty && additions.isEmpty) {
      return <String, dynamic>{
        'config': candidate, 'status': notApplied,
        'detail': 'No full-config sections requested',
      };
    }
    for (final entry in sections.entries) {
      if (!_validFullConfigSection(entry.key, entry.value)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Rejected invalid or reserved root section: ${entry.key}',
        };
      }
    }
    for (final entry in sections.entries) {
      final previous = candidate[entry.key];
      final value = entry.value;
      candidate[entry.key] = previous is Map && value is Map
          ? _deepMergeJsonMaps(previous, value)
          : _cloneJsonValue(value);
    }
    if (outboundPatch.isNotEmpty) {
      if (outboundPatch.containsKey('tag')) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Outbound identity tag is selected by outboundTag and cannot be overwritten',
        };
      }
      final outbounds = _l(candidate['outbounds']);
      final index = _proxyIndex(outbounds, outboundTag);
      if (index < 0 || outbounds[index] is! Map) {
        return <String, dynamic>{
          'config': original, 'status': unsupported,
          'detail': 'No matching proxy outbound is available for full component composition',
        };
      }
      final current = clone(outbounds[index] as Map);
      final protocol = outboundPatch['protocol'];
      final settings = outboundPatch['settings'];
      if (protocol != null && protocol.toString() != current['protocol'] &&
          settings is! Map) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Changing outbound protocol requires its complete settings object',
        };
      }
      final patch = Map<String, dynamic>.from(outboundPatch);
      final streamPatch = patch.remove('streamSettings');
      if (streamPatch != null) {
        if (streamPatch is! Map) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'streamSettings must be a complete JSON object',
          };
        }
        final currentStream = current['streamSettings'];
        current['streamSettings'] = currentStream is Map
            ? _mergeFullStreamSettings(currentStream, streamPatch)
            : _deepMergeJsonMaps(<String, dynamic>{}, streamPatch);
      }
      if (protocol != null && protocol.toString() != current['protocol']) {
        current['settings'] = _cloneJsonValue(settings);
        patch.remove('settings');
      }
      final merged = _deepMergeJsonMaps(current, patch);
      if (!_validFullOutbound(merged)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Composed outbound failed structural validation',
        };
      }
      outbounds[index] = merged;
      candidate['outbounds'] = outbounds;
    }
    if (additions.isNotEmpty) {
      final outbounds = _l(candidate['outbounds']);
      final tags = outbounds.whereType<Map>()
          .map((item) => item['tag']?.toString())
          .whereType<String>().where((tag) => tag.isNotEmpty).toSet();
      for (final addition in additions) {
        if (!_validFullOutbound(addition)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'An appended outbound failed structural validation',
          };
        }
        final tag = addition['tag']?.toString();
        if (tag != null && tag.isNotEmpty && !tags.add(tag)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'Duplicate outbound tag: ' + tag,
          };
        }
        outbounds.add(_cloneJsonValue(addition));
      }
      candidate['outbounds'] = outbounds;
    }
    if (!_validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'config': original, 'status': invalid,
        'detail': 'Composed Xray tree failed structural/JSON validation',
      };
    }
    return <String, dynamic>{
      'config': candidate, 'status': applied,
      'detail': 'Root sections, selected outbound components and appended outbounds were composed atomically; native Xray runtime compatibility remains a separate validation',
    };
  }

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
  static bool _validTlsHostName(String value) {
    final name = value.trim();
    if (name.isEmpty) return false;
    if (name.startsWith('[') && name.endsWith(']')) {
      return InternetAddress.tryParse(name.substring(1, name.length - 1))
              ?.type == InternetAddressType.IPv6;
    }
    return _host(name);
  }

  static bool _validTlsServerName(String value) {
    final name = value.trim();
    // Xray's empty default means infer from the outbound address; FromMitM
    // is a documented sentinel for the tunnel inbound.
    return name.isEmpty || name == 'FromMitM' || _validTlsHostName(name);
  }


  static bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty ||
        v.runes.any((r) => r <= 32 || r == 127 || r == 92)) return false;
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
    if (serverName is! String || !_validTlsServerName(serverName) ||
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
      return profile.dnsServers.any((value) => !_validDnsServer(value));
    }
    if (capability == 'DNS Query Strategy') {
      return !const {'UseIP', 'UseIPv4', 'UseIPv6'}
          .contains(profile.dnsQueryStrategy);
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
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
      sniMode: requested.sniMode,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      transportSettings: requested.transportSettings.isNotEmpty
          ? requested.transportSettings : preset.transportSettings,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      dnsQueryStrategy: requested.dnsQueryStrategy ?? preset.dnsQueryStrategy,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      tcpMaxSeg: requested.tcpMaxSeg ?? preset.tcpMaxSeg,
      tcpFastOpen: requested.tcpFastOpen ?? preset.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval ?? preset.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle ?? preset.tcpKeepAliveIdle,
      tcpUserTimeout: requested.tcpUserTimeout ?? preset.tcpUserTimeout,
      tcpWindowClamp: requested.tcpWindowClamp ?? preset.tcpWindowClamp,
      tcpMptcp: requested.tcpMptcp ?? preset.tcpMptcp,
      tcpCongestion: requested.tcpCongestion ?? preset.tcpCongestion,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
      extensionFields: requested.extensionFields,
      rootSections: requested.rootSections,
      outboundComponents: requested.outboundComponents,
      outboundAdditions: requested.outboundAdditions,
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

  /// Applies a serialized full profile in one atomic transformation pass.
  /// Root sections, selected outbound components and traffic presets are
  /// composed together; INVALID composition returns the untouched source
  /// (apart from an explicit diagnostic report).
  static Map<String, dynamic> applyFullProfile(
    Map source,
    Map<String, dynamic> fullProfile, {
    String? outboundTag,
  }) {
    final profile = KingConfigTransformationProfile.fromJson(fullProfile);
    return apply(source, profile, outboundTag: outboundTag);
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    var root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }
    // DNS query strategy is a root-level Xray policy. Keep it independent
    // from resolver-list edits and proxy-outbound availability.
    void applyDnsQueryStrategy() {
      final requested = profile.dnsQueryStrategy;
      if (requested == null) {
        mark('DNS Query Strategy', notApplied);
        return;
      }
      final strategy = requested.trim();
      if (!const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy)) {
        mark('DNS Query Strategy', invalid, 'Unsupported Xray DNS queryStrategy');
        return;
      }
      final rawDns = root['dns'];
      if (rawDns != null && rawDns is! Map) {
        mark('DNS Query Strategy', invalid, 'Existing root dns section is not an object');
        return;
      }
      final dns = rawDns is Map
          ? Map<String, dynamic>.from(rawDns)
          : <String, dynamic>{};
      dns['queryStrategy'] = strategy;
      root['dns'] = dns;
      mark('DNS Query Strategy', applied, 'Applied root-level Xray DNS queryStrategy');
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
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

    final fullComposition = _composeFullConfig(
      root, profile, outboundTag: outboundTag,
    );
    root = Map<String, dynamic>.from(fullComposition['config'] as Map);
    mark('Full Configuration Composition',
        fullComposition['status'] as String,
        fullComposition['detail']?.toString() ?? '');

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
        if (key != 'DNS Configuration/Substitution' && key != 'DNS Query Strategy' &&
            key != 'Full Configuration Composition') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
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
      applyDnsQueryStrategy();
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

    final selectedSniMode = profile.sniMode?.trim().toLowerCase();
    final cloudflareHost = profile.sni?.trim().toLowerCase() ?? '';
    final cloudflareHostMismatch =
        (profile.host != null &&
            profile.host!.trim().toLowerCase() != cloudflareHost) ||
        profile.headers.entries.any((entry) =>
            entry.key.toLowerCase() == 'host' &&
            entry.value.trim().toLowerCase() != cloudflareHost);
    final cloudflarePort = profile.cdnEndpointPort ?? profile.endpointPort;
    final cloudflarePortValid = profile.cdnEndpointPortRaw == null &&
        profile.endpointPortRaw == null &&
        (cloudflarePort == null || _port(cloudflarePort));
    final cloudflareEchCompatible = !tlsMode ||
        tls['echConfigList'] == null ||
        tls['serverName']?.toString().trim() == cloudflareHost ||
        (profile.echConfigList != null &&
            profile.echConfigList!.contains('://') &&
            _validEchConfigList(
              profile.echConfigList!,
              <String, dynamic>{...tls, 'serverName': cloudflareHost},
            ));
    final cloudflareModeValid = (tlsMode || realityMode) &&
        profile.sni != null &&
        _host(profile.sni!.trim()) &&
        InternetAddress.tryParse(profile.sni!.trim()) == null &&
        profile.cdnEndpointAddress != null &&
        _host(profile.cdnEndpointAddress!.trim()) &&
        cloudflarePortValid &&
        cloudflareEchCompatible &&
        !cloudflareHostMismatch;
    final effectiveHost = selectedSniMode == 'cloudflare'
        ? (cloudflareModeValid ? profile.host ?? profile.sni : null)
        : profile.host;
    if (effectiveHost != null) {
      final host = effectiveHost.trim();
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

    if (profile.sniMode != null &&
        !const {'simple', 'cloudflare'}.contains(selectedSniMode)) {
      mark('SNI Configuration', invalid,
          'Unknown SNI mode; supported modes are simple and cloudflare');
    } else if (selectedSniMode == 'cloudflare' && !cloudflareModeValid) {
      mark('SNI Configuration', invalid,
          'Cloudflare mode requires an explicit Cloudflare-proxied hostname, matching Host value, and explicit CDN endpoint; ownership/edge routing is not inferred');
    } else if (profile.sni != null) {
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
        mark('SNI Configuration', applied,
            selectedSniMode == 'cloudflare'
                ? 'Cloudflare custom-host SNI serialized; CDN endpoint is separately explicit and not independently verified'
                : 'Simple explicit SNI serialized');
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

    if (profile.transportSettings.isNotEmpty) {
      const transportSections = <String, String>{
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'ws': 'wsSettings',
        'http': 'httpSettings',
        'domainsocket': 'dsSettings',
        'quic': 'quicSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selectedSection = transportSections[network];
      final requestedSections = profile.transportSettings.keys.toList()..sort();
      final validShape = requestedSections.length == 1 &&
          selectedSection != null &&
          requestedSections.single == selectedSection &&
          profile.transportSettings[selectedSection] is Map &&
          _jsonRoundTripPreserves(profile.transportSettings);
      if (!validShape) {
        mark('Transport-specific Settings', invalid,
            'Supply exactly one JSON object matching the selected Xray network section: ' +
                (selectedSection ?? 'unsupported transport'));
      } else {
        final patch = profile.transportSettings[selectedSection] as Map;
        final current = _m(stream[selectedSection]);
        stream[selectedSection] = _deepMergeJsonMaps(current, patch);
        streamChanged = true;
        mark('Transport-specific Settings', applied,
            'Selected transport settings merged losslessly; native Xray validation remains separate');
      }
    } else {
      mark('Transport-specific Settings', notApplied);
    }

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
    applyDnsQueryStrategy();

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
          'True packet-boundary segmentation is not exposed by the Xray JSON API; TCP MSS is configured separately when requested');
    } else { mark('Packet Segmentation', notApplied); }

    final tcpSocketRequested = profile.tcpMaxSeg != null ||
        profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null ||
        profile.tcpKeepAliveIdle != null ||
        profile.tcpUserTimeout != null ||
        profile.tcpWindowClamp != null ||
        profile.tcpMptcp != null ||
        profile.tcpCongestion != null;
    if (tcpSocketRequested) {
      const tcpCarriers = <String>{
        'tcp', 'ws', 'http', 'grpc', 'httpupgrade', 'xhttp',
        'splithttp', 'domainsocket',
      };
      final valid = (profile.tcpMaxSeg == null ||
              (profile.tcpMaxSeg! >= 536 && profile.tcpMaxSeg! <= 65535)) &&
          (profile.tcpKeepAliveInterval == null ||
              (profile.tcpKeepAliveInterval! >= 0 &&
                  profile.tcpKeepAliveInterval! <= 86400)) &&
          (profile.tcpKeepAliveIdle == null ||
              (profile.tcpKeepAliveIdle! >= 0 &&
                  profile.tcpKeepAliveIdle! <= 86400)) &&
          (profile.tcpUserTimeout == null ||
              (profile.tcpUserTimeout! >= 0 &&
                  profile.tcpUserTimeout! <= 2147483647)) &&
          (profile.tcpWindowClamp == null ||
              (profile.tcpWindowClamp! >= 1 &&
                  profile.tcpWindowClamp! <= 2147483647)) &&
          (profile.tcpCongestion == null ||
              RegExp(r'^[A-Za-z0-9_-]{1,64}$')
                  .hasMatch(profile.tcpCongestion!));
      if (!valid) {
        mark('TCP Socket Options', invalid,
            'TCP socket values are outside the accepted Xray ranges');
      } else if (!tcpCarriers.contains(network)) {
        mark('TCP Socket Options', unsupported,
            'The selected transport does not use a supported TCP carrier: ' + network);
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpMaxSeg != null) sockopt['tcpMaxSeg'] = profile.tcpMaxSeg;
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (profile.tcpUserTimeout != null) {
          sockopt['tcpUserTimeout'] = profile.tcpUserTimeout;
        }
        if (profile.tcpWindowClamp != null) {
          sockopt['tcpWindowClamp'] = profile.tcpWindowClamp;
        }
        if (profile.tcpMptcp != null) sockopt['tcpMptcp'] = profile.tcpMptcp;
        if (profile.tcpCongestion != null) {
          sockopt['tcpcongestion'] = profile.tcpCongestion!.trim().toLowerCase();
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
        mark('TCP Socket Options', applied,
            'Serialized validated TCP MSS, Fast Open, keepalive, timeout, window, MPTCP and congestion controls into the selected outbound sockopt; kernel support remains platform-dependent');
      }
    } else {
      mark('TCP Socket Options', notApplied);
    }

    if (profile.transportProfile != null) {
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalStream = originalIndex < 0
          ? <String, dynamic>{}
          : _m(_m(_l(source['outbounds'])[originalIndex])['streamSettings']);
      final originalNetwork = originalStream['network']?.toString().trim().toLowerCase() ?? '';
      final streamPatch = profile.outboundComponents['streamSettings'];
      final explicitlyTransformed = streamPatch is Map &&
          streamPatch['network']?.toString().trim().toLowerCase() == requestedTransport &&
          originalNetwork != requestedTransport;
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else {
        final matches = requestedTransport == network;
        mark('Transport Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedTransport + ' but outbound is configured for ' + network
                : explicitlyTransformed
                    ? 'Complete streamSettings transport subtree was serialized into the selected outbound'
                    : 'Requested transport matches the serialized outbound transport');
      }
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalProtocol = originalIndex < 0
          ? ''
          : _m(_l(source['outbounds'])[originalIndex])['protocol']
              ?.toString().trim().toLowerCase() ?? '';
      final explicitlyTransformed = profile.outboundComponents.containsKey('protocol') &&
          profile.outboundComponents.containsKey('settings') &&
          originalProtocol != requestedProtocol;
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        final matches = requestedProtocol == actualProtocol;
        mark('Protocol Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol
                : explicitlyTransformed
                    ? 'Complete protocol and settings subtree was serialized into the selected outbound'
                    : 'Requested protocol matches the serialized outbound protocol');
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
      report['TCP Socket Options']?['status'],
      report['Transport Compatibility']?['status'],
      report['Transport-specific Settings']?['status'],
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


/// Runtime bridge for applying a prepared Xray config transformation atomically.
///
/// The transformation engine only serializes a candidate. This bridge is the
/// explicit boundary that asks the active core to reload it, preserves the
/// previous serialized config for rollback, and never labels a successful
/// reload as network-verified traffic.
typedef KingConfigRuntimeApplier = Future<bool> Function(
  String serializedConfig,
);

class KingConfigRuntimeTransaction {
  static const String runtimeApplied = 'RUNTIME_APPLIED';
  static const String rolledBack = 'ROLLED_BACK';
  static const String rollbackFailed = 'ROLLBACK_FAILED';
  static const String rejected = 'REJECTED';
  static const String staleSource = 'STALE_SOURCE';
  static const String noChange = 'NO_CHANGE';

  static const Set<String> _engineMetadataKeys = <String>{
    'kingConfigRequestedCapabilities',
    'kingConfigTransformationReport',
    'kingConfigVerificationOutboundIndex',
    'kingTrafficTransformationProfile',
  };

  /// Stable FNV-1a 64-bit fingerprint for optimistic concurrency checks.
  /// This is an identity checksum, not a cryptographic security primitive.
  static String fingerprint(String serializedConfig) {
    final mask = (BigInt.one << 64) - BigInt.one;
    const prime = 1099511628211;
    var hash = BigInt.parse('14695981039346656037');
    for (final byte in utf8.encode(serializedConfig)) {
      hash = ((hash ^ BigInt.from(byte)) * BigInt.from(prime)) & mask;
    }
    return hash.toRadixString(16).padLeft(16, '0');
  }

  static Map<String, dynamic> _runtimeProjection(Map source) {
    final value = KingConfigProfileTransformationEngine.clone(source);
    for (final key in _engineMetadataKeys) {
      value.remove(key);
    }
    return value;
  }

  static Future<Map<String, dynamic>> apply({
    required Map sourceConfig,
    required KingConfigTransformationProfile profile,
    required KingConfigRuntimeApplier applyToRuntime,
    String? outboundTag,
    String? expectedSourceFingerprint,
  }) async {
    final source = KingConfigProfileTransformationEngine.clone(sourceConfig);
    final sourceSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(source));
    final sourceFingerprint = fingerprint(sourceSerialized);
    if (expectedSourceFingerprint != null &&
        expectedSourceFingerprint != sourceFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'The active config changed after the caller inspected it',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final requested = profile.requestedKeys
        .where((key) =>
            key != 'DPI Compatibility' &&
            key != 'Unknown Profile Extensions')
        .toList(growable: false);
    if (requested.isEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'No executable config transformation was requested',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final candidate = KingConfigProfileTransformationEngine.apply(
      source,
      profile,
      outboundTag: outboundTag,
    );
    final report = KingConfigProfileTransformationEngine.reportFrom(candidate);
    final states = <String, String>{};
    for (final key in requested) {
      final item = report[key];
      final state = item is Map ? item['status']?.toString() : null;
      states[key] = state ?? KingConfigProfileTransformationEngine.notApplied;
    }
    final failed = states.entries
        .where((entry) => entry.value !=
            KingConfigProfileTransformationEngine.applied)
        .map((entry) => '${entry.key}=${entry.value}')
        .toList(growable: false);
    if (failed.isNotEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Atomic apply refused; every requested config component must be APPLIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    if (!KingConfigProfileTransformationEngine._validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Transformed Xray config failed structural validation',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final beforeRuntime = _runtimeProjection(source);
    final afterRuntime = _runtimeProjection(candidate);
    if (KingConfigProfileTransformationEngine._deepJsonEquals(
      beforeRuntime,
      afterRuntime,
    )) {
      return <String, dynamic>{
        'status': noChange,
        'detail': 'No runtime config fields changed; core reload was skipped',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final candidateSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(candidate));
    final appliedFingerprint = fingerprint(candidateSerialized);
    var runtimeAccepted = false;
    Object? applyError;
    try {
      runtimeAccepted = await applyToRuntime(candidateSerialized);
    } catch (error) {
      applyError = error;
    }
    if (runtimeAccepted) {
      return <String, dynamic>{
        'status': runtimeApplied,
        'detail': 'The active-core apply callback accepted the serialized config; tunnel traffic is not yet VERIFIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'appliedFingerprint': appliedFingerprint,
        'rollbackConfig': sourceSerialized,
        'rollbackFingerprint': sourceFingerprint,
        'appliedConfig': candidateSerialized,
        'transformationReport': report,
      };
    }

    var restored = false;
    Object? rollbackError;
    try {
      restored = await applyToRuntime(sourceSerialized);
    } catch (error) {
      rollbackError = error;
    }
    return <String, dynamic>{
      'status': restored ? rolledBack : rollbackFailed,
      'detail': restored
          ? 'Core rejected the candidate; previous config was reapplied'
          : 'Core rejected the candidate and automatic restoration failed',
      'capabilities': states,
      'sourceFingerprint': sourceFingerprint,
      'appliedFingerprint': appliedFingerprint,
      'rollbackFingerprint': sourceFingerprint,
      'rollbackAttempted': true,
      'rollbackSucceeded': restored,
      if (applyError != null) 'applyError': applyError.toString(),
      if (rollbackError != null) 'rollbackError': rollbackError.toString(),
      'transformationReport': report,
    };
  }

  /// Restores a prior snapshot only if the caller confirms the current runtime
  /// config still matches the fingerprint produced by the transaction.
  static Future<Map<String, dynamic>> rollback({
    required String rollbackConfig,
    required String currentSerializedConfig,
    required String expectedCurrentFingerprint,
    required KingConfigRuntimeApplier applyToRuntime,
  }) async {
    // Parse and validate both sides before invoking the runtime callback.
    // A rollback snapshot is executable configuration, not merely a JSON
    // string; accepting a syntactically valid but structurally invalid tree
    // could replace a working tunnel with a broken core configuration.
    late final String normalizedCurrent;
    late final String previous;
    try {
      normalizedCurrent =
          KingConfigProfileTransformationEngine.roundTrip(
        currentSerializedConfig,
      );
      previous = KingConfigProfileTransformationEngine.roundTrip(
        rollbackConfig,
      );
      final currentValue = jsonDecode(normalizedCurrent);
      final previousValue = jsonDecode(previous);
      if (currentValue is! Map || previousValue is! Map ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            currentValue,
          ) ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            previousValue,
          )) {
        return <String, dynamic>{
          'status': rejected,
          'detail': 'Rollback refused because current or snapshot config is structurally invalid',
        };
      }
    } catch (error) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Rollback refused because current or snapshot config is not valid JSON',
        'error': error.toString(),
      };
    }
    final currentFingerprint = fingerprint(normalizedCurrent);
    if (currentFingerprint != expectedCurrentFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'Rollback refused because the active config has changed',
        'currentFingerprint': currentFingerprint,
      };
    }
    try {
      final restored = await applyToRuntime(previous);
      return <String, dynamic>{
        'status': restored ? rolledBack : rollbackFailed,
        'detail': restored
            ? 'Previous config snapshot was accepted by the active core'
            : 'Active core did not accept the previous config snapshot',
        'currentFingerprint': currentFingerprint,
        'restoredFingerprint': fingerprint(previous),
      };
    } catch (error) {
      return <String, dynamic>{
        'status': rollbackFailed,
        'detail': 'Rollback callback threw an error',
        'currentFingerprint': currentFingerprint,
        'error': error.toString(),
      };
    }
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, dnsQueryStrategy, sniMode;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters, transportSettings;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  /// Xray socket-level TCP controls. tcpMaxSeg configures MSS; it is not a
  /// user-space packet splitter and is reported separately from segmentation.
  final int? tcpMaxSeg, tcpKeepAliveInterval, tcpKeepAliveIdle,
      tcpUserTimeout, tcpWindowClamp;
  final bool? tcpFastOpen, tcpMptcp;
  final String? tcpCongestion;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;
  final Map<String, dynamic> rootSections;
  final Map<String, dynamic> outboundComponents;
  final List<Map<String, dynamic>> outboundAdditions;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.transportSettings = const {},
    this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation,
    this.tcpMaxSeg, this.tcpFastOpen, this.tcpKeepAliveInterval,
    this.tcpKeepAliveIdle, this.tcpUserTimeout, this.tcpWindowClamp,
    this.tcpMptcp, this.tcpCongestion,
    this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.dnsQueryStrategy, this.sniMode,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
    this.rootSections = const {},
    this.outboundComponents = const {},
    this.outboundAdditions = const [],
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
      'realityParameters', 'transportSettings', 'headers', 'wsPath', 'dnsServers',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'tcpMaxSeg', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle', 'tcpUserTimeout',
      'tcpWindowClamp', 'tcpMptcp', 'tcpcongestion',
      'transportProfile', 'protocolProfile', 'trafficProfile',
      'dnsQueryStrategy', 'sniMode', 'rootSections',
      'outboundComponents', 'outboundAdditions',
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
      transportSettings: _object(value['transportSettings']),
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
      tcpMaxSeg: value['tcpMaxSeg'] is num ? (value['tcpMaxSeg'] as num).toInt() : null,
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] is num
          ? (value['tcpKeepAliveInterval'] as num).toInt() : null,
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] is num
          ? (value['tcpKeepAliveIdle'] as num).toInt() : null,
      tcpUserTimeout: value['tcpUserTimeout'] is num
          ? (value['tcpUserTimeout'] as num).toInt() : null,
      tcpWindowClamp: value['tcpWindowClamp'] is num
          ? (value['tcpWindowClamp'] as num).toInt() : null,
      tcpMptcp: value['tcpMptcp'] is bool ? value['tcpMptcp'] as bool : null,
      tcpCongestion: value['tcpcongestion']?.toString(),
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      sniMode: value['sniMode']?.toString(),
      extensionFields: extensions,
      rootSections: _object(value['rootSections']),
      outboundComponents: _object(value['outboundComponents']),
      outboundAdditions: value['outboundAdditions'] is List
          ? (value['outboundAdditions'] as List)
              .whereType<Map>().map(_cloneJsonMap).toList()
          : <Map<String, dynamic>>[],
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
    'transportSettings': _cloneJsonMap(transportSettings),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'tcpMaxSeg': tcpMaxSeg,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
    'tcpUserTimeout': tcpUserTimeout,
    'tcpWindowClamp': tcpWindowClamp,
    'tcpMptcp': tcpMptcp,
    'tcpcongestion': tcpCongestion,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
    'dnsQueryStrategy': dnsQueryStrategy,
    'sniMode': sniMode,
    'rootSections': _cloneJsonMap(rootSections),
    'outboundComponents': _cloneJsonMap(outboundComponents),
    'outboundAdditions': outboundAdditions.map(_cloneJsonMap).toList(),
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || sniMode != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || transportSettings.isNotEmpty ||
      host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      tcpMaxSeg != null || tcpFastOpen != null ||
      tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
      tcpUserTimeout != null || tcpWindowClamp != null ||
      tcpMptcp != null || tcpCongestion != null ||
      transportProfile != null || protocolProfile != null ||
      outboundComponents.isNotEmpty;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || sniMode != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (transportSettings.isNotEmpty) 'Transport-specific Settings',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (tcpMaxSeg != null || tcpFastOpen != null ||
        tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
        tcpUserTimeout != null || tcpWindowClamp != null ||
        tcpMptcp != null || tcpCongestion != null) 'TCP Socket Options',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (dnsQueryStrategy != null) 'DNS Query Strategy',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
    if (rootSections.isNotEmpty || outboundComponents.isNotEmpty ||
        outboundAdditions.isNotEmpty) 'Full Configuration Composition',
  ];
}
).hasMatch(pin.trim()))))) {
          return false;
        }
      }
      final reality = stream['realitySettings'];
      if (reality != null) {
        if (reality is! Map) return false;
        for (final key in const [
          'serverName', 'publicKey', 'password', 'shortId',
          'spiderX', 'fingerprint', 'mldsa65Verify',
        ]) {
          if (reality[key] != null && reality[key] is! String) return false;
        }
        final serverName = reality['serverName'];
        if (serverName != null &&
            (!_host(serverName as String) ||
             InternetAddress.tryParse(serverName) != null)) return false;
        final publicKey = reality['publicKey'];
        final password = reality['password'];
        if (publicKey != null && password != null && publicKey != password) {
          return false;
        }
        final keyMaterial = password ?? publicKey;
        if (keyMaterial != null && !_validBase64ByteLength(keyMaterial, 32)) {
          return false;
        }
        final shortId = reality['shortId'];
        if (shortId != null &&
            ((shortId as String).length > 16 ||
             shortId.length.isOdd ||
             !RegExp(r'^[0-9a-fA-F]*$').hasMatch(shortId))) return false;
        final spiderX = reality['spiderX'];
        if (spiderX != null &&
            (!(spiderX as String).startsWith('/') ||
             spiderX.length > 2048 ||
             spiderX.contains(RegExp(r'[\r\n\x00]')))) return false;
        final fingerprint = reality['fingerprint'];
        if (fingerprint != null &&
            !fingerprints.contains((fingerprint as String).toLowerCase())) {
          return false;
        }
        if (reality['show'] != null && reality['show'] is! bool) return false;
        final mldsa = reality['mldsa65Verify'];
        if (mldsa != null && !_validMldsa65Verify(mldsa)) return false;
      }
    }
    return _jsonRoundTripPreserves(value);
  }

  static bool _validStringOrStringList(Object? value) =>
      value is String ||
      value is List && value.every((item) => item is String);

  static bool _validOptionalMap(Map value, String key) =>
      value[key] == null || value[key] is Map;

  /// Conservative shape checks for Xray transport blocks. Unknown extension
  /// keys remain untouched; known fields are type-checked without imposing
  /// transport exclusivity on a stored full configuration.
  static bool _validFullTransportSettings(String key, Object? raw) {
    if (raw is! Map || !_jsonRoundTripPreserves(raw)) return false;
    switch (key) {
      case 'tcpSettings':
        if (!_validOptionalMap(raw, 'header')) return false;
        final header = raw['header'];
        if (header is Map) {
          final type = header['type'];
          if (type != null &&
              (type is! String ||
               !const {'none', 'http'}.contains(type.toLowerCase()))) return false;
          for (final field in const ['request', 'response']) {
            if (!_validOptionalMap(header, field)) return false;
            final message = header[field];
            if (message is! Map) continue;
            for (final scalar in const ['version', 'method', 'status', 'reason']) {
              final value = message[scalar];
              if (value != null &&
                  (value is! String || !_validHeaderValue(value))) return false;
            }
            final paths = message['path'];
            if (paths != null &&
                (paths is! List || paths.isEmpty ||
                 paths.any((path) => path is! String ||
                     !path.startsWith('/') || !_validHeaderValue(path)))) return false;
            final headers = message['headers'];
            if (headers != null) {
              if (headers is! Map) return false;
              for (final entry in headers.entries) {
                if (entry.key is! String ||
                    !_validHeaderName(entry.key as String)) return false;
                final values = entry.value;
                if (values is! List || values.isEmpty ||
                    values.any((value) => value is! String ||
                        !_validHeaderValue(value))) return false;
              }
            }
          }
        }
        return true;
      case 'kcpSettings':
        for (final field in const [
          'mtu', 'tti', 'uplinkCapacity', 'downlinkCapacity',
          'readBufferSize', 'writeBufferSize',
        ]) {
          final value = raw[field];
          if (value != null && (value is! int || value <= 0)) return false;
        }
        if (raw['congestion'] != null && raw['congestion'] is! bool) return false;
        if (raw['seed'] != null &&
            (raw['seed'] is! String ||
             !_validHeaderValue(raw['seed'] as String))) return false;
        if (!_validOptionalMap(raw, 'header')) return false;
        final kcpHeader = raw['header'];
        if (kcpHeader is Map && kcpHeader['type'] != null &&
            (kcpHeader['type'] is! String ||
             !_validHeaderValue(kcpHeader['type'] as String))) return false;
        return true;
      case 'httpSettings':
        final host = raw['host'];
        if (host != null) {
          if (!_validStringOrStringList(host)) return false;
          final hosts = host is String ? <String>[host] : host as List;
          if (hosts.any((item) => !_host(item as String))) return false;
        }
        final path = raw['path'];
        if (path != null &&
            (path is! String || !path.startsWith('/') ||
             !_validHeaderValue(path))) return false;
        return true;
      case 'quicSettings':
        for (final field in const ['security', 'key']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        if (!_validOptionalMap(raw, 'header')) return false;
        final quicHeader = raw['header'];
        if (quicHeader is Map && quicHeader['type'] != null &&
            (quicHeader['type'] is! String ||
             !_validHeaderValue(quicHeader['type'] as String))) return false;
        return true;
      case 'dsSettings':
        return raw['path'] == null ||
            (raw['path'] is String && _validHeaderValue(raw['path'] as String));
      case 'httpupgradeSettings':
      case 'xhttpSettings':
      case 'splithttpSettings':
        for (final field in const ['host', 'path', 'mode']) {
          if (raw[field] != null &&
              (raw[field] is! String ||
               !_validHeaderValue(raw[field] as String))) return false;
        }
        final host = raw['host'];
        if (host is String && host.isNotEmpty && !_host(host)) return false;
        final path = raw['path'];
        if (path is String && !path.startsWith('/')) return false;
        final headers = raw['headers'];
        if (headers != null &&
            (headers is! Map || headers.entries.any((entry) =>
                entry.key is! String || entry.value is! String ||
                !_validHeaderName(entry.key as String) ||
                !_validHeaderValue(entry.value as String)))) return false;
        return true;
      default:
        return false;
    }
  }
  static Map<String, dynamic> _mergeFullStreamSettings(
    Map current,
    Map patch,
  ) {
    final result = _deepMergeJsonMaps(current, patch);
    final oldNetwork = current['network']?.toString().toLowerCase();
    final newNetwork = patch['network']?.toString().toLowerCase();
    if (newNetwork != null && newNetwork != oldNetwork) {
      const transportSections = <String, String>{
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'http': 'httpSettings',
        'quic': 'quicSettings',
        'domainsocket': 'dsSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selected = transportSections[newNetwork];
      for (final section in transportSections.values.toSet()) {
        if (section != selected) result.remove(section);
      }
    }
    final oldSecurity = current['security']?.toString().toLowerCase();
    final newSecurity = patch['security']?.toString().toLowerCase();
    if (newSecurity != null && newSecurity != oldSecurity) {
      if (newSecurity == 'tls') {
        result.remove('realitySettings');
      } else if (newSecurity == 'reality') {
        result.remove('tlsSettings');
      } else if (newSecurity == 'none') {
        result.remove('tlsSettings');
        result.remove('realitySettings');
      }
    }
    return result;
  }

  static bool _validFullConfigTree(Map candidate) {
    final outbounds = candidate['outbounds'];
    if (outbounds is! List || outbounds.any((item) => !_validFullOutbound(item))) {
      return false;
    }
    final inbounds = candidate['inbounds'];
    if (inbounds != null && (inbounds is! List || inbounds.any((item) {
      if (item is! Map || item['protocol'] is! String ||
          (item['protocol'] as String).trim().isEmpty) return true;
      return item['settings'] != null && item['settings'] is! Map;
    }))) return false;
    return _jsonRoundTripPreserves(candidate);
  }

  static Map<String, dynamic> _composeFullConfig(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final original = clone(source);
    final candidate = clone(source);
    final sections = profile.rootSections;
    final outboundPatch = profile.outboundComponents;
    final additions = profile.outboundAdditions;
    if (sections.isEmpty && outboundPatch.isEmpty && additions.isEmpty) {
      return <String, dynamic>{
        'config': candidate, 'status': notApplied,
        'detail': 'No full-config sections requested',
      };
    }
    for (final entry in sections.entries) {
      if (!_validFullConfigSection(entry.key, entry.value)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Rejected invalid or reserved root section: ${entry.key}',
        };
      }
    }
    for (final entry in sections.entries) {
      final previous = candidate[entry.key];
      final value = entry.value;
      candidate[entry.key] = previous is Map && value is Map
          ? _deepMergeJsonMaps(previous, value)
          : _cloneJsonValue(value);
    }
    if (outboundPatch.isNotEmpty) {
      if (outboundPatch.containsKey('tag')) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Outbound identity tag is selected by outboundTag and cannot be overwritten',
        };
      }
      final outbounds = _l(candidate['outbounds']);
      final index = _proxyIndex(outbounds, outboundTag);
      if (index < 0 || outbounds[index] is! Map) {
        return <String, dynamic>{
          'config': original, 'status': unsupported,
          'detail': 'No matching proxy outbound is available for full component composition',
        };
      }
      final current = clone(outbounds[index] as Map);
      final protocol = outboundPatch['protocol'];
      final settings = outboundPatch['settings'];
      if (protocol != null && protocol.toString() != current['protocol'] &&
          settings is! Map) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Changing outbound protocol requires its complete settings object',
        };
      }
      final patch = Map<String, dynamic>.from(outboundPatch);
      final streamPatch = patch.remove('streamSettings');
      if (streamPatch != null) {
        if (streamPatch is! Map) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'streamSettings must be a complete JSON object',
          };
        }
        final currentStream = current['streamSettings'];
        current['streamSettings'] = currentStream is Map
            ? _mergeFullStreamSettings(currentStream, streamPatch)
            : _deepMergeJsonMaps(<String, dynamic>{}, streamPatch);
      }
      if (protocol != null && protocol.toString() != current['protocol']) {
        current['settings'] = _cloneJsonValue(settings);
        patch.remove('settings');
      }
      final merged = _deepMergeJsonMaps(current, patch);
      if (!_validFullOutbound(merged)) {
        return <String, dynamic>{
          'config': original, 'status': invalid,
          'detail': 'Composed outbound failed structural validation',
        };
      }
      outbounds[index] = merged;
      candidate['outbounds'] = outbounds;
    }
    if (additions.isNotEmpty) {
      final outbounds = _l(candidate['outbounds']);
      final tags = outbounds.whereType<Map>()
          .map((item) => item['tag']?.toString())
          .whereType<String>().where((tag) => tag.isNotEmpty).toSet();
      for (final addition in additions) {
        if (!_validFullOutbound(addition)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'An appended outbound failed structural validation',
          };
        }
        final tag = addition['tag']?.toString();
        if (tag != null && tag.isNotEmpty && !tags.add(tag)) {
          return <String, dynamic>{
            'config': original, 'status': invalid,
            'detail': 'Duplicate outbound tag: ' + tag,
          };
        }
        outbounds.add(_cloneJsonValue(addition));
      }
      candidate['outbounds'] = outbounds;
    }
    if (!_validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'config': original, 'status': invalid,
        'detail': 'Composed Xray tree failed structural/JSON validation',
      };
    }
    return <String, dynamic>{
      'config': candidate, 'status': applied,
      'detail': 'Root sections, selected outbound components and appended outbounds were composed atomically; native Xray runtime compatibility remains a separate validation',
    };
  }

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
  static bool _validTlsHostName(String value) {
    final name = value.trim();
    if (name.isEmpty) return false;
    if (name.startsWith('[') && name.endsWith(']')) {
      return InternetAddress.tryParse(name.substring(1, name.length - 1))
              ?.type == InternetAddressType.IPv6;
    }
    return _host(name);
  }

  static bool _validTlsServerName(String value) {
    final name = value.trim();
    // Xray's empty default means infer from the outbound address; FromMitM
    // is a documented sentinel for the tunnel inbound.
    return name.isEmpty || name == 'FromMitM' || _validTlsHostName(name);
  }


  static bool _validDnsServer(String value) {
    final v = value.trim();
    if (v.isEmpty ||
        v.runes.any((r) => r <= 32 || r == 127 || r == 92)) return false;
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
    if (serverName is! String || !_validTlsServerName(serverName) ||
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
      return profile.dnsServers.any((value) => !_validDnsServer(value));
    }
    if (capability == 'DNS Query Strategy') {
      return !const {'UseIP', 'UseIPv4', 'UseIPv6'}
          .contains(profile.dnsQueryStrategy);
    }
    if (capability == 'Fragmentation Configuration') {
      return (profile.fragmentLength != null && !validRange(profile.fragmentLength!)) ||
          (profile.fragmentInterval != null &&
              !validRange(profile.fragmentInterval!, minimum: 0)) ||
          (profile.fragmentPackets != null &&
              !_validFragmentPackets(profile.fragmentPackets!));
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
      sniMode: requested.sniMode,
      fingerprint: requested.fingerprint ?? preset.fingerprint,
      alpn: requested.alpn.isNotEmpty ? requested.alpn : preset.alpn,
      echConfigList: requested.echConfigList,
      tlsParameters: requested.tlsParameters.isNotEmpty
          ? requested.tlsParameters : preset.tlsParameters,
      realityParameters: requested.realityParameters.isNotEmpty
          ? requested.realityParameters : preset.realityParameters,
      transportSettings: requested.transportSettings.isNotEmpty
          ? requested.transportSettings : preset.transportSettings,
      headers: requested.headers.isNotEmpty ? requested.headers : preset.headers,
      wsPath: requested.wsPath,
      dnsServers: requested.dnsServers.isNotEmpty
          ? requested.dnsServers : preset.dnsServers,
      replaceDnsServers: requested.replaceDnsServers,
      dnsQueryStrategy: requested.dnsQueryStrategy ?? preset.dnsQueryStrategy,
      cdnEndpointAddress: requested.cdnEndpointAddress,
      cdnEndpointPort: requested.cdnEndpointPort,
      cdnEndpointPortRaw: requested.cdnEndpointPortRaw,
      fragmentLength: requested.fragmentLength ?? preset.fragmentLength,
      fragmentInterval: requested.fragmentInterval ?? preset.fragmentInterval,
      fragmentPackets: requested.fragmentPackets ?? preset.fragmentPackets,
      packetSegmentation: requested.packetSegmentation ?? preset.packetSegmentation,
      tcpMaxSeg: requested.tcpMaxSeg ?? preset.tcpMaxSeg,
      tcpFastOpen: requested.tcpFastOpen ?? preset.tcpFastOpen,
      tcpKeepAliveInterval: requested.tcpKeepAliveInterval ?? preset.tcpKeepAliveInterval,
      tcpKeepAliveIdle: requested.tcpKeepAliveIdle ?? preset.tcpKeepAliveIdle,
      tcpUserTimeout: requested.tcpUserTimeout ?? preset.tcpUserTimeout,
      tcpWindowClamp: requested.tcpWindowClamp ?? preset.tcpWindowClamp,
      tcpMptcp: requested.tcpMptcp ?? preset.tcpMptcp,
      tcpCongestion: requested.tcpCongestion ?? preset.tcpCongestion,
      transportProfile: requested.transportProfile,
      protocolProfile: requested.protocolProfile,
      trafficProfile: null,
      extensionFields: requested.extensionFields,
      rootSections: requested.rootSections,
      outboundComponents: requested.outboundComponents,
      outboundAdditions: requested.outboundAdditions,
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

  /// Applies a serialized full profile in one atomic transformation pass.
  /// Root sections, selected outbound components and traffic presets are
  /// composed together; INVALID composition returns the untouched source
  /// (apart from an explicit diagnostic report).
  static Map<String, dynamic> applyFullProfile(
    Map source,
    Map<String, dynamic> fullProfile, {
    String? outboundTag,
  }) {
    final profile = KingConfigTransformationProfile.fromJson(fullProfile);
    return apply(source, profile, outboundTag: outboundTag);
  }

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    if (profile.trafficProfile != null) {
      return _applyNamedTrafficPreset(
        source, profile, outboundTag: outboundTag,
      );
    }
    var root = clone(source);
    root['kingConfigRequestedCapabilities'] = profile.requestedKeys;
    final dpiRelevantRequested = profile.dpiRelevantRequested;
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }
    // DNS query strategy is a root-level Xray policy. Keep it independent
    // from resolver-list edits and proxy-outbound availability.
    void applyDnsQueryStrategy() {
      final requested = profile.dnsQueryStrategy;
      if (requested == null) {
        mark('DNS Query Strategy', notApplied);
        return;
      }
      final strategy = requested.trim();
      if (!const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy)) {
        mark('DNS Query Strategy', invalid, 'Unsupported Xray DNS queryStrategy');
        return;
      }
      final rawDns = root['dns'];
      if (rawDns != null && rawDns is! Map) {
        mark('DNS Query Strategy', invalid, 'Existing root dns section is not an object');
        return;
      }
      final dns = rawDns is Map
          ? Map<String, dynamic>.from(rawDns)
          : <String, dynamic>{};
      dns['queryStrategy'] = strategy;
      root['dns'] = dns;
      mark('DNS Query Strategy', applied, 'Applied root-level Xray DNS queryStrategy');
    }

    // This layer only serializes JSON; it never creates runtime VERIFIED evidence.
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

    final fullComposition = _composeFullConfig(
      root, profile, outboundTag: outboundTag,
    );
    root = Map<String, dynamic>.from(fullComposition['config'] as Map);
    mark('Full Configuration Composition',
        fullComposition['status'] as String,
        fullComposition['detail']?.toString() ?? '');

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
        if (key != 'DNS Configuration/Substitution' && key != 'DNS Query Strategy' &&
            key != 'Full Configuration Composition') {
          final malformed = _invalidWithoutOutbound(profile, key);
          mark(key, malformed ? invalid : unsupported,
              malformed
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
      applyDnsQueryStrategy();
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

    final selectedSniMode = profile.sniMode?.trim().toLowerCase();
    final cloudflareHost = profile.sni?.trim().toLowerCase() ?? '';
    final cloudflareHostMismatch =
        (profile.host != null &&
            profile.host!.trim().toLowerCase() != cloudflareHost) ||
        profile.headers.entries.any((entry) =>
            entry.key.toLowerCase() == 'host' &&
            entry.value.trim().toLowerCase() != cloudflareHost);
    final cloudflarePort = profile.cdnEndpointPort ?? profile.endpointPort;
    final cloudflarePortValid = profile.cdnEndpointPortRaw == null &&
        profile.endpointPortRaw == null &&
        (cloudflarePort == null || _port(cloudflarePort));
    final cloudflareEchCompatible = !tlsMode ||
        tls['echConfigList'] == null ||
        tls['serverName']?.toString().trim() == cloudflareHost ||
        (profile.echConfigList != null &&
            profile.echConfigList!.contains('://') &&
            _validEchConfigList(
              profile.echConfigList!,
              <String, dynamic>{...tls, 'serverName': cloudflareHost},
            ));
    final cloudflareModeValid = (tlsMode || realityMode) &&
        profile.sni != null &&
        _host(profile.sni!.trim()) &&
        InternetAddress.tryParse(profile.sni!.trim()) == null &&
        profile.cdnEndpointAddress != null &&
        _host(profile.cdnEndpointAddress!.trim()) &&
        cloudflarePortValid &&
        cloudflareEchCompatible &&
        !cloudflareHostMismatch;
    final effectiveHost = selectedSniMode == 'cloudflare'
        ? (cloudflareModeValid ? profile.host ?? profile.sni : null)
        : profile.host;
    if (effectiveHost != null) {
      final host = effectiveHost.trim();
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

    if (profile.sniMode != null &&
        !const {'simple', 'cloudflare'}.contains(selectedSniMode)) {
      mark('SNI Configuration', invalid,
          'Unknown SNI mode; supported modes are simple and cloudflare');
    } else if (selectedSniMode == 'cloudflare' && !cloudflareModeValid) {
      mark('SNI Configuration', invalid,
          'Cloudflare mode requires an explicit Cloudflare-proxied hostname, matching Host value, and explicit CDN endpoint; ownership/edge routing is not inferred');
    } else if (profile.sni != null) {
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
        mark('SNI Configuration', applied,
            selectedSniMode == 'cloudflare'
                ? 'Cloudflare custom-host SNI serialized; CDN endpoint is separately explicit and not independently verified'
                : 'Simple explicit SNI serialized');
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

    if (profile.transportSettings.isNotEmpty) {
      const transportSections = <String, String>{
        'tcp': 'tcpSettings',
        'kcp': 'kcpSettings',
        'ws': 'wsSettings',
        'http': 'httpSettings',
        'domainsocket': 'dsSettings',
        'quic': 'quicSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final selectedSection = transportSections[network];
      final requestedSections = profile.transportSettings.keys.toList()..sort();
      final validShape = requestedSections.length == 1 &&
          selectedSection != null &&
          requestedSections.single == selectedSection &&
          profile.transportSettings[selectedSection] is Map &&
          _jsonRoundTripPreserves(profile.transportSettings);
      if (!validShape) {
        mark('Transport-specific Settings', invalid,
            'Supply exactly one JSON object matching the selected Xray network section: ' +
                (selectedSection ?? 'unsupported transport'));
      } else {
        final patch = profile.transportSettings[selectedSection] as Map;
        final current = _m(stream[selectedSection]);
        stream[selectedSection] = _deepMergeJsonMaps(current, patch);
        streamChanged = true;
        mark('Transport-specific Settings', applied,
            'Selected transport settings merged losslessly; native Xray validation remains separate');
      }
    } else {
      mark('Transport-specific Settings', notApplied);
    }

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
    applyDnsQueryStrategy();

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
          'True packet-boundary segmentation is not exposed by the Xray JSON API; TCP MSS is configured separately when requested');
    } else { mark('Packet Segmentation', notApplied); }

    final tcpSocketRequested = profile.tcpMaxSeg != null ||
        profile.tcpFastOpen != null ||
        profile.tcpKeepAliveInterval != null ||
        profile.tcpKeepAliveIdle != null ||
        profile.tcpUserTimeout != null ||
        profile.tcpWindowClamp != null ||
        profile.tcpMptcp != null ||
        profile.tcpCongestion != null;
    if (tcpSocketRequested) {
      const tcpCarriers = <String>{
        'tcp', 'ws', 'http', 'grpc', 'httpupgrade', 'xhttp',
        'splithttp', 'domainsocket',
      };
      final valid = (profile.tcpMaxSeg == null ||
              (profile.tcpMaxSeg! >= 536 && profile.tcpMaxSeg! <= 65535)) &&
          (profile.tcpKeepAliveInterval == null ||
              (profile.tcpKeepAliveInterval! >= 0 &&
                  profile.tcpKeepAliveInterval! <= 86400)) &&
          (profile.tcpKeepAliveIdle == null ||
              (profile.tcpKeepAliveIdle! >= 0 &&
                  profile.tcpKeepAliveIdle! <= 86400)) &&
          (profile.tcpUserTimeout == null ||
              (profile.tcpUserTimeout! >= 0 &&
                  profile.tcpUserTimeout! <= 2147483647)) &&
          (profile.tcpWindowClamp == null ||
              (profile.tcpWindowClamp! >= 1 &&
                  profile.tcpWindowClamp! <= 2147483647)) &&
          (profile.tcpCongestion == null ||
              RegExp(r'^[A-Za-z0-9_-]{1,64}$')
                  .hasMatch(profile.tcpCongestion!));
      if (!valid) {
        mark('TCP Socket Options', invalid,
            'TCP socket values are outside the accepted Xray ranges');
      } else if (!tcpCarriers.contains(network)) {
        mark('TCP Socket Options', unsupported,
            'The selected transport does not use a supported TCP carrier: ' + network);
      } else {
        final sockopt = _m(stream['sockopt']);
        if (profile.tcpMaxSeg != null) sockopt['tcpMaxSeg'] = profile.tcpMaxSeg;
        if (profile.tcpFastOpen != null) sockopt['tcpFastOpen'] = profile.tcpFastOpen;
        if (profile.tcpKeepAliveInterval != null) {
          sockopt['tcpKeepAliveInterval'] = profile.tcpKeepAliveInterval;
        }
        if (profile.tcpKeepAliveIdle != null) {
          sockopt['tcpKeepAliveIdle'] = profile.tcpKeepAliveIdle;
        }
        if (profile.tcpUserTimeout != null) {
          sockopt['tcpUserTimeout'] = profile.tcpUserTimeout;
        }
        if (profile.tcpWindowClamp != null) {
          sockopt['tcpWindowClamp'] = profile.tcpWindowClamp;
        }
        if (profile.tcpMptcp != null) sockopt['tcpMptcp'] = profile.tcpMptcp;
        if (profile.tcpCongestion != null) {
          sockopt['tcpcongestion'] = profile.tcpCongestion!.trim().toLowerCase();
        }
        stream['sockopt'] = sockopt;
        streamChanged = true;
        mark('TCP Socket Options', applied,
            'Serialized validated TCP MSS, Fast Open, keepalive, timeout, window, MPTCP and congestion controls into the selected outbound sockopt; kernel support remains platform-dependent');
      }
    } else {
      mark('TCP Socket Options', notApplied);
    }

    if (profile.transportProfile != null) {
      final requestedTransport = profile.transportProfile!.trim().toLowerCase();
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalStream = originalIndex < 0
          ? <String, dynamic>{}
          : _m(_m(_l(source['outbounds'])[originalIndex])['streamSettings']);
      final originalNetwork = originalStream['network']?.toString().trim().toLowerCase() ?? '';
      final streamPatch = profile.outboundComponents['streamSettings'];
      final explicitlyTransformed = streamPatch is Map &&
          streamPatch['network']?.toString().trim().toLowerCase() == requestedTransport &&
          originalNetwork != requestedTransport;
      if (!_supportedXrayTransports.contains(requestedTransport)) {
        mark('Transport Compatibility', invalid,
            'Unknown Xray transport profile; accepted values: ' +
                _supportedXrayTransports.join(', '));
      } else if (!_supportedXrayTransports.contains(network)) {
        mark('Transport Compatibility', unsupported,
            'The selected outbound uses an unrecognized transport: ' + network);
      } else {
        final matches = requestedTransport == network;
        mark('Transport Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedTransport + ' but outbound is configured for ' + network
                : explicitlyTransformed
                    ? 'Complete streamSettings transport subtree was serialized into the selected outbound'
                    : 'Requested transport matches the serialized outbound transport');
      }
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      final requestedProtocol = profile.protocolProfile!.trim().toLowerCase();
      final actualProtocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      final originalIndex = _proxyIndex(_l(source['outbounds']), outboundTag);
      final originalProtocol = originalIndex < 0
          ? ''
          : _m(_l(source['outbounds'])[originalIndex])['protocol']
              ?.toString().trim().toLowerCase() ?? '';
      final explicitlyTransformed = profile.outboundComponents.containsKey('protocol') &&
          profile.outboundComponents.containsKey('settings') &&
          originalProtocol != requestedProtocol;
      if (!_supportedXrayProxyProtocols.contains(requestedProtocol)) {
        mark('Protocol Compatibility', invalid,
            'Unknown Xray proxy protocol profile: ' + requestedProtocol);
      } else if (!_supportedXrayProxyProtocols.contains(actualProtocol)) {
        mark('Protocol Compatibility', unsupported,
            'The selected outbound protocol is not supported by this adapter: ' + actualProtocol);
      } else {
        final matches = requestedProtocol == actualProtocol;
        mark('Protocol Compatibility',
            !matches ? unsupported : explicitlyTransformed ? applied : supported,
            !matches
                ? 'Requested ' + requestedProtocol + ' but outbound is ' + actualProtocol
                : explicitlyTransformed
                    ? 'Complete protocol and settings subtree was serialized into the selected outbound'
                    : 'Requested protocol matches the serialized outbound protocol');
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
      report['TCP Socket Options']?['status'],
      report['Transport Compatibility']?['status'],
      report['Transport-specific Settings']?['status'],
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


/// Runtime bridge for applying a prepared Xray config transformation atomically.
///
/// The transformation engine only serializes a candidate. This bridge is the
/// explicit boundary that asks the active core to reload it, preserves the
/// previous serialized config for rollback, and never labels a successful
/// reload as network-verified traffic.
typedef KingConfigRuntimeApplier = Future<bool> Function(
  String serializedConfig,
);

class KingConfigRuntimeTransaction {
  static const String runtimeApplied = 'RUNTIME_APPLIED';
  static const String rolledBack = 'ROLLED_BACK';
  static const String rollbackFailed = 'ROLLBACK_FAILED';
  static const String rejected = 'REJECTED';
  static const String staleSource = 'STALE_SOURCE';
  static const String noChange = 'NO_CHANGE';

  static const Set<String> _engineMetadataKeys = <String>{
    'kingConfigRequestedCapabilities',
    'kingConfigTransformationReport',
    'kingConfigVerificationOutboundIndex',
    'kingTrafficTransformationProfile',
  };

  /// Stable FNV-1a 64-bit fingerprint for optimistic concurrency checks.
  /// This is an identity checksum, not a cryptographic security primitive.
  static String fingerprint(String serializedConfig) {
    final mask = (BigInt.one << 64) - BigInt.one;
    const prime = 1099511628211;
    var hash = BigInt.parse('14695981039346656037');
    for (final byte in utf8.encode(serializedConfig)) {
      hash = ((hash ^ BigInt.from(byte)) * BigInt.from(prime)) & mask;
    }
    return hash.toRadixString(16).padLeft(16, '0');
  }

  static Map<String, dynamic> _runtimeProjection(Map source) {
    final value = KingConfigProfileTransformationEngine.clone(source);
    for (final key in _engineMetadataKeys) {
      value.remove(key);
    }
    return value;
  }

  static Future<Map<String, dynamic>> apply({
    required Map sourceConfig,
    required KingConfigTransformationProfile profile,
    required KingConfigRuntimeApplier applyToRuntime,
    String? outboundTag,
    String? expectedSourceFingerprint,
  }) async {
    final source = KingConfigProfileTransformationEngine.clone(sourceConfig);
    final sourceSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(source));
    final sourceFingerprint = fingerprint(sourceSerialized);
    if (expectedSourceFingerprint != null &&
        expectedSourceFingerprint != sourceFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'The active config changed after the caller inspected it',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final requested = profile.requestedKeys
        .where((key) =>
            key != 'DPI Compatibility' &&
            key != 'Unknown Profile Extensions')
        .toList(growable: false);
    if (requested.isEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'No executable config transformation was requested',
        'sourceFingerprint': sourceFingerprint,
      };
    }

    final candidate = KingConfigProfileTransformationEngine.apply(
      source,
      profile,
      outboundTag: outboundTag,
    );
    final report = KingConfigProfileTransformationEngine.reportFrom(candidate);
    final states = <String, String>{};
    for (final key in requested) {
      final item = report[key];
      final state = item is Map ? item['status']?.toString() : null;
      states[key] = state ?? KingConfigProfileTransformationEngine.notApplied;
    }
    final failed = states.entries
        .where((entry) => entry.value !=
            KingConfigProfileTransformationEngine.applied)
        .map((entry) => '${entry.key}=${entry.value}')
        .toList(growable: false);
    if (failed.isNotEmpty) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Atomic apply refused; every requested config component must be APPLIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    if (!KingConfigProfileTransformationEngine._validFullConfigTree(candidate)) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Transformed Xray config failed structural validation',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final beforeRuntime = _runtimeProjection(source);
    final afterRuntime = _runtimeProjection(candidate);
    if (KingConfigProfileTransformationEngine._deepJsonEquals(
      beforeRuntime,
      afterRuntime,
    )) {
      return <String, dynamic>{
        'status': noChange,
        'detail': 'No runtime config fields changed; core reload was skipped',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'transformationReport': report,
      };
    }

    final candidateSerialized =
        KingConfigProfileTransformationEngine.roundTrip(jsonEncode(candidate));
    final appliedFingerprint = fingerprint(candidateSerialized);
    var runtimeAccepted = false;
    Object? applyError;
    try {
      runtimeAccepted = await applyToRuntime(candidateSerialized);
    } catch (error) {
      applyError = error;
    }
    if (runtimeAccepted) {
      return <String, dynamic>{
        'status': runtimeApplied,
        'detail': 'The active-core apply callback accepted the serialized config; tunnel traffic is not yet VERIFIED',
        'capabilities': states,
        'sourceFingerprint': sourceFingerprint,
        'appliedFingerprint': appliedFingerprint,
        'rollbackConfig': sourceSerialized,
        'rollbackFingerprint': sourceFingerprint,
        'appliedConfig': candidateSerialized,
        'transformationReport': report,
      };
    }

    var restored = false;
    Object? rollbackError;
    try {
      restored = await applyToRuntime(sourceSerialized);
    } catch (error) {
      rollbackError = error;
    }
    return <String, dynamic>{
      'status': restored ? rolledBack : rollbackFailed,
      'detail': restored
          ? 'Core rejected the candidate; previous config was reapplied'
          : 'Core rejected the candidate and automatic restoration failed',
      'capabilities': states,
      'sourceFingerprint': sourceFingerprint,
      'appliedFingerprint': appliedFingerprint,
      'rollbackFingerprint': sourceFingerprint,
      'rollbackAttempted': true,
      'rollbackSucceeded': restored,
      if (applyError != null) 'applyError': applyError.toString(),
      if (rollbackError != null) 'rollbackError': rollbackError.toString(),
      'transformationReport': report,
    };
  }

  /// Restores a prior snapshot only if the caller confirms the current runtime
  /// config still matches the fingerprint produced by the transaction.
  static Future<Map<String, dynamic>> rollback({
    required String rollbackConfig,
    required String currentSerializedConfig,
    required String expectedCurrentFingerprint,
    required KingConfigRuntimeApplier applyToRuntime,
  }) async {
    // Parse and validate both sides before invoking the runtime callback.
    // A rollback snapshot is executable configuration, not merely a JSON
    // string; accepting a syntactically valid but structurally invalid tree
    // could replace a working tunnel with a broken core configuration.
    late final String normalizedCurrent;
    late final String previous;
    try {
      normalizedCurrent =
          KingConfigProfileTransformationEngine.roundTrip(
        currentSerializedConfig,
      );
      previous = KingConfigProfileTransformationEngine.roundTrip(
        rollbackConfig,
      );
      final currentValue = jsonDecode(normalizedCurrent);
      final previousValue = jsonDecode(previous);
      if (currentValue is! Map || previousValue is! Map ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            currentValue,
          ) ||
          !KingConfigProfileTransformationEngine._validFullConfigTree(
            previousValue,
          )) {
        return <String, dynamic>{
          'status': rejected,
          'detail': 'Rollback refused because current or snapshot config is structurally invalid',
        };
      }
    } catch (error) {
      return <String, dynamic>{
        'status': rejected,
        'detail': 'Rollback refused because current or snapshot config is not valid JSON',
        'error': error.toString(),
      };
    }
    final currentFingerprint = fingerprint(normalizedCurrent);
    if (currentFingerprint != expectedCurrentFingerprint) {
      return <String, dynamic>{
        'status': staleSource,
        'detail': 'Rollback refused because the active config has changed',
        'currentFingerprint': currentFingerprint,
      };
    }
    try {
      final restored = await applyToRuntime(previous);
      return <String, dynamic>{
        'status': restored ? rolledBack : rollbackFailed,
        'detail': restored
            ? 'Previous config snapshot was accepted by the active core'
            : 'Active core did not accept the previous config snapshot',
        'currentFingerprint': currentFingerprint,
        'restoredFingerprint': fingerprint(previous),
      };
    } catch (error) {
      return <String, dynamic>{
        'status': rollbackFailed,
        'detail': 'Rollback callback threw an error',
        'currentFingerprint': currentFingerprint,
        'error': error.toString(),
      };
    }
  }
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile, dnsQueryStrategy, sniMode;
  final int? endpointPort, cdnEndpointPort;
  final String? endpointPortRaw, cdnEndpointPortRaw;
  final List<String> ipPool, ipRanges, domainPool, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters, transportSettings;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  /// Xray socket-level TCP controls. tcpMaxSeg configures MSS; it is not a
  /// user-space packet splitter and is reported separately from segmentation.
  final int? tcpMaxSeg, tcpKeepAliveInterval, tcpKeepAliveIdle,
      tcpUserTimeout, tcpWindowClamp;
  final bool? tcpFastOpen, tcpMptcp;
  final String? tcpCongestion;
  final bool replaceDnsServers;
  final int ipRangeOffset, ipRangeLimit;
  final String ipRangeCursor;

  /// Unknown non-secret profile fields are retained for forward-compatible
  /// save/load cycles. The transformation adapter only applies fields it knows.
  final Map<String, dynamic> extensionFields;
  final Map<String, dynamic> rootSections;
  final Map<String, dynamic> outboundComponents;
  final List<Map<String, dynamic>> outboundAdditions;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.endpointPortRaw,
    this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [], this.domainPool = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.transportSettings = const {},
    this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.cdnEndpointPortRaw,
    this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation,
    this.tcpMaxSeg, this.tcpFastOpen, this.tcpKeepAliveInterval,
    this.tcpKeepAliveIdle, this.tcpUserTimeout, this.tcpWindowClamp,
    this.tcpMptcp, this.tcpCongestion,
    this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
    this.dnsQueryStrategy, this.sniMode,
    this.ipRangeOffset = 0, this.ipRangeLimit = 256,
    this.ipRangeCursor = '',
    this.extensionFields = const {},
    this.rootSections = const {},
    this.outboundComponents = const {},
    this.outboundAdditions = const [],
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
      'realityParameters', 'transportSettings', 'headers', 'wsPath', 'dnsServers',
      'replaceDnsServers', 'cdnEndpointAddress', 'cdnEndpointPort',
      'fragmentLength', 'fragmentInterval', 'fragmentPackets',
      'packetSegmentation', 'tcpMaxSeg', 'tcpFastOpen',
      'tcpKeepAliveInterval', 'tcpKeepAliveIdle', 'tcpUserTimeout',
      'tcpWindowClamp', 'tcpMptcp', 'tcpcongestion',
      'transportProfile', 'protocolProfile', 'trafficProfile',
      'dnsQueryStrategy', 'sniMode', 'rootSections',
      'outboundComponents', 'outboundAdditions',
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
      transportSettings: _object(value['transportSettings']),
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
      tcpMaxSeg: value['tcpMaxSeg'] is num ? (value['tcpMaxSeg'] as num).toInt() : null,
      tcpFastOpen: value['tcpFastOpen'] is bool ? value['tcpFastOpen'] as bool : null,
      tcpKeepAliveInterval: value['tcpKeepAliveInterval'] is num
          ? (value['tcpKeepAliveInterval'] as num).toInt() : null,
      tcpKeepAliveIdle: value['tcpKeepAliveIdle'] is num
          ? (value['tcpKeepAliveIdle'] as num).toInt() : null,
      tcpUserTimeout: value['tcpUserTimeout'] is num
          ? (value['tcpUserTimeout'] as num).toInt() : null,
      tcpWindowClamp: value['tcpWindowClamp'] is num
          ? (value['tcpWindowClamp'] as num).toInt() : null,
      tcpMptcp: value['tcpMptcp'] is bool ? value['tcpMptcp'] as bool : null,
      tcpCongestion: value['tcpcongestion']?.toString(),
      transportProfile: value['transportProfile']?.toString(),
      protocolProfile: value['protocolProfile']?.toString(),
      trafficProfile: value['trafficProfile']?.toString(),
      dnsQueryStrategy: value['dnsQueryStrategy']?.toString(),
      sniMode: value['sniMode']?.toString(),
      extensionFields: extensions,
      rootSections: _object(value['rootSections']),
      outboundComponents: _object(value['outboundComponents']),
      outboundAdditions: value['outboundAdditions'] is List
          ? (value['outboundAdditions'] as List)
              .whereType<Map>().map(_cloneJsonMap).toList()
          : <Map<String, dynamic>>[],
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
    'transportSettings': _cloneJsonMap(transportSettings),
    'headers': Map<String, String>.from(_safeHeaders(headers)),
    'wsPath': wsPath,
    'dnsServers': List<String>.from(dnsServers),
    'replaceDnsServers': replaceDnsServers,
    'cdnEndpointAddress': cdnEndpointAddress,
    'cdnEndpointPort': cdnEndpointPortRaw ?? cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'tcpMaxSeg': tcpMaxSeg,
    'tcpFastOpen': tcpFastOpen,
    'tcpKeepAliveInterval': tcpKeepAliveInterval,
    'tcpKeepAliveIdle': tcpKeepAliveIdle,
    'tcpUserTimeout': tcpUserTimeout,
    'tcpWindowClamp': tcpWindowClamp,
    'tcpMptcp': tcpMptcp,
    'tcpcongestion': tcpCongestion,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
    'dnsQueryStrategy': dnsQueryStrategy,
    'sniMode': sniMode,
    'rootSections': _cloneJsonMap(rootSections),
    'outboundComponents': _cloneJsonMap(outboundComponents),
    'outboundAdditions': outboundAdditions.map(_cloneJsonMap).toList(),
  };

  BigInt? get effectiveIpRangeOffset {
    final cursor = ipRangeCursor.trim();
    if (cursor.isEmpty) return BigInt.from(ipRangeOffset);
    if (cursor.runes.any((rune) => rune < 48 || rune > 57)) return null;
    return BigInt.tryParse(cursor);
  }

  bool get dpiRelevantRequested =>
      fragmentLength != null || fragmentInterval != null ||
      fragmentPackets != null || fingerprint != null || alpn.isNotEmpty ||
      echConfigList != null || sni != null || sniMode != null || tlsParameters.isNotEmpty ||
      realityParameters.isNotEmpty || transportSettings.isNotEmpty ||
      host != null || headers.isNotEmpty ||
      wsPath != null || packetSegmentation == true ||
      tcpMaxSeg != null || tcpFastOpen != null ||
      tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
      tcpUserTimeout != null || tcpWindowClamp != null ||
      tcpMptcp != null || tcpCongestion != null ||
      transportProfile != null || protocolProfile != null ||
      outboundComponents.isNotEmpty;

  List<String> get requestedKeys => [
    if (dpiRelevantRequested) 'DPI Compatibility',
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (domainPool.isNotEmpty) 'Domain Forgery/Configuration',
    if (endpointPort != null || endpointPortRaw != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'Port Configuration',
    if (cdnEndpointAddress != null || cdnEndpointPort != null || cdnEndpointPortRaw != null) 'CDN/Endpoint Configuration',
    if (host != null) 'Host Forgery/Configuration',
    if (sni != null || sniMode != null || realityParameters.containsKey('serverName')) 'SNI Configuration',
    if (fingerprint != null || realityParameters.containsKey('fingerprint')) 'TLS Fingerprint',
    if (alpn.isNotEmpty) 'ALPN Serialization',
    if (echConfigList != null) 'ECH Preservation',
    if (tlsParameters.isNotEmpty) 'TLS/Certificate Security Parameters',
    if (realityParameters.isNotEmpty) 'REALITY Parameters',
    if (transportSettings.isNotEmpty) 'Transport-specific Settings',
    if (headers.isNotEmpty || wsPath != null) 'WebSocket Host/Path and HTTP Headers',
    if (dnsServers.isNotEmpty) 'DNS Configuration/Substitution',
    if (fragmentLength != null || fragmentInterval != null || fragmentPackets != null) 'Fragmentation Configuration',
    if (packetSegmentation == true) 'Packet Segmentation',
    if (tcpMaxSeg != null || tcpFastOpen != null ||
        tcpKeepAliveInterval != null || tcpKeepAliveIdle != null ||
        tcpUserTimeout != null || tcpWindowClamp != null ||
        tcpMptcp != null || tcpCongestion != null) 'TCP Socket Options',
    if (transportProfile != null) 'Transport Compatibility',
    if (protocolProfile != null) 'Protocol Compatibility',
    if (trafficProfile != null) 'Traffic Transformation Profile',
    if (dnsQueryStrategy != null) 'DNS Query Strategy',
    if (extensionFields.isNotEmpty) 'Unknown Profile Extensions',
    if (rootSections.isNotEmpty || outboundComponents.isNotEmpty ||
        outboundAdditions.isNotEmpty) 'Full Configuration Composition',
  ];
}
