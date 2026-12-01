import 'dart:convert';
import 'dart:io';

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
      value.isNotEmpty && value.length <= 32 &&
      RegExp(r'^[A-Za-z0-9._/-]+$').hasMatch(value);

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
    return uri != null && uri.scheme == 'https' && _host(uri.host) &&
        uri.userInfo.isEmpty && !uri.hasFragment;
  }

  static bool _validEchConfigList(String value, Map<String, dynamic> tls) {
    final raw = value.trim();
    if (raw.isEmpty) return false;
    if (!raw.contains('://')) {
      try {
        final normalized = raw.replaceAll('-', '+').replaceAll('_', '/');
        return base64.decode(base64.normalize(normalized)).isNotEmpty;
      } catch (_) {
        return false;
      }
    }
    var resolver = raw;
    final plus = raw.indexOf('+');
    if (plus >= 0) {
      final queryName = raw.substring(0, plus);
      if (!_host(queryName) || InternetAddress.tryParse(queryName) != null) {
        return false;
      }
      resolver = raw.substring(plus + 1);
    } else {
      final serverName = tls['serverName']?.toString() ?? '';
      if (!_host(serverName) || InternetAddress.tryParse(serverName) != null) {
        return false;
      }
    }
    final uri = Uri.tryParse(resolver);
    return uri != null && uri.scheme == 'https' && _host(uri.host) &&
        uri.userInfo.isEmpty && !uri.hasFragment &&
        (!uri.hasPort || uri.port == 443);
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
    if (minText != null && maxText != null &&
        versions[minText]! > versions[maxText]!) return false;
    if (currentTls['echConfigList'] != null &&
        (minText != '1.3' || (maxText != null && maxText != '1.3'))) {
      return false;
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
              RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}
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

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    final root = clone(source);
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    final outs = _l(root['outbounds']);
    final outboundIndex = _proxyIndex(outs, outboundTag);
    final outbound = outboundIndex < 0
        ? null
        : Map<String, dynamic>.from(outs[outboundIndex] as Map);
    if (outbound == null) {
      for (final key in profile.requestedKeys) {
        mark(key, unsupported, 'No compatible proxy outbound');
      }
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

    // Explicit endpoint selection only: IP pools/ranges are never guessed.
    final address = profile.endpointAddress ?? profile.selectedIp ??
        profile.cdnEndpointAddress;
    if (address != null) {
      if (!_host(address)) {
        mark('IP/Domain Configuration', invalid, 'Invalid IP or hostname');
      } else {
        final settings = _m(outbound['settings']);
        final vn = _l(settings['vnext']);
        final servers = _l(settings['servers']);
        final endpoints = vn.isNotEmpty ? vn : servers;
        if (endpoints.isEmpty || endpoints.first is! Map) {
          mark('IP/Domain Configuration', unsupported, 'No endpoint object');
        } else {
          final ep = Map<String, dynamic>.from(endpoints.first as Map);
          ep['address'] = address.trim();
          final port = profile.cdnEndpointPort ?? profile.endpointPort;
          if (port != null && _port(port)) {
            ep['port'] = port;
            mark('Port Configuration', applied);
          } else if (port != null) {
            mark('Port Configuration', invalid, 'Port must be 1..65535');
          }
          endpoints[0] = ep;
          settings[vn.isNotEmpty ? 'vnext' : 'servers'] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('IP/Domain Configuration', applied);
          if (profile.cdnEndpointAddress != null) mark('CDN/Endpoint Configuration', applied);
        }
      }
    } else {
      mark('IP/Domain Configuration',
          profile.ipPool.isNotEmpty || profile.ipRanges.isNotEmpty ? supported : notApplied,
          'Pool/ranges retained; no implicit IP selection');
    }
    if (profile.ipPool.isNotEmpty) {
      final bad = profile.ipPool.where((e) => InternetAddress.tryParse(e) == null).toList();
      mark('IP Pool', bad.isEmpty ? supported : invalid,
          bad.isEmpty ? 'All pool entries are IP literals' : 'Invalid entries: ' + bad.join(','));
    }
    if (profile.ipRanges.isNotEmpty) {
      final bad = profile.ipRanges.where((e) => !_cidr(e)).toList();
      mark('IP Range', bad.isEmpty ? supported : invalid,
          bad.isEmpty ? 'All ranges are valid CIDRs' : 'Invalid ranges: ' + bad.join(','));
    }
    if ((profile.endpointPort != null || profile.cdnEndpointPort != null) && address == null) {
      final requestedPort = profile.cdnEndpointPort ?? profile.endpointPort;
      if (!_port(requestedPort)) {
        mark('Port Configuration', invalid, 'Port must be 1..65535');
      } else {
        final settings = _m(outbound['settings']);
        final vn = _l(settings['vnext']);
        final servers = _l(settings['servers']);
        final endpoints = vn.isNotEmpty ? vn : servers;
        if (endpoints.isNotEmpty && endpoints.first is Map) {
          final ep = Map<String, dynamic>.from(endpoints.first as Map);
          ep['port'] = requestedPort;
          endpoints[0] = ep;
          settings[vn.isNotEmpty ? 'vnext' : 'servers'] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('Port Configuration', applied);
        } else {
          mark('Port Configuration', unsupported);
        }
      }
    }

    if (profile.host != null) {
      if (!_host(profile.host!)) {
        mark('Host Forgery/Configuration', invalid);
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        tr['headers'] = _mergeHeaders(
          tr['headers'],
          <String, String>{'Host': profile.host!},
        );
        tr['host'] = profile.host;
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
        if (!hosts.contains(profile.host)) hosts.add(profile.host!);
        http['host'] = hosts;
        stream['httpSettings'] = http;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'tcp') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final request = _m(header['request']);
        request['headers'] = _mergeHeaders(
          request['headers'],
          <String, String>{'Host': profile.host!},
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
      final sni = profile.sni!;
      if (!_host(sni) || InternetAddress.tryParse(sni) != null) {
        mark('SNI Configuration', invalid, 'SNI must be a DNS hostname');
      } else if (tlsMode && (tls['echConfigList'] == null ||
          tls['echConfigList'].toString().isEmpty ||
          tls['serverName']?.toString() == sni)) {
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
      final fp = profile.fingerprint!.toLowerCase();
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
      if (profile.alpn.any((e) => !_validAlpnToken(e.trim())) ||
          profile.alpn.map((e) => e.trim()).toSet().length != profile.alpn.length) {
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
        tls['echConfigList'] = profile.echConfigList;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ECH Preservation', applied, 'Validated ECH payload preserved; TLS 1.3 enforced');
      } else if (tlsMode) {
        mark('ECH Preservation', invalid, 'ECH requires a valid base64/HTTPS ECHConfigList and TLS 1.3');
      } else { mark('ECH Preservation', unsupported, 'ECH requires TLS'); }
    } else { mark('ECH Preservation', notApplied); }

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
        if (recognized.isEmpty || recognized.length != supplied.length ||
            !_validTlsOverrides(recognized, tls)) {
          mark('TLS/Certificate Security Parameters', invalid,
              'TLS versions, certificate pins, names, and typed options must match the pinned Xray schema');
        } else {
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
      if (invalidHeader || invalidPath) {
        mark('WebSocket Host/Path and HTTP Headers', invalid,
            'Invalid header name/value or WebSocket path');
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
      } else if (network == 'tcp' && profile.headers.isNotEmpty) {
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
            : existing.whereType<String>().toSet();
        final merged = profile.replaceDnsServers
            ? <dynamic>[]
            : List<dynamic>.from(existing);
        for (final server in profile.dnsServers) {
          if (knownStrings.add(server)) merged.add(server);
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
        bool validRange(String value) {
          final parts = value.split('-');
          if (parts.length != 2) return false;
          final low = int.tryParse(parts[0]);
          final high = int.tryParse(parts[1]);
          return low != null && high != null && low > 0 && high >= low && high <= 65535;
        }
        final length = profile.fragmentLength ?? '100-200';
        final interval = profile.fragmentInterval ?? '10-20';
        if (!validRange(length) || !validRange(interval) ||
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
          profile.transportProfile == network ? supported : unsupported);
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      mark('Protocol Compatibility',
          profile.protocolProfile == outbound['protocol'] ? supported : unsupported);
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', supported,
          'Profile label retained; explicit parameters above are applied individually');
    } else { mark('Traffic Transformation Profile', notApplied); }

    mark('Config Round-trip', supported,
        'Unknown JSON fields are deep-copied and retained');
    mark('SNI/Host Preservation', supported,
        'Source values are retained unless a validated override is requested');
    mark('Fragment Preservation', supported,
        'Existing fragment and transport fields are not removed');
    mark('Header Preservation', supported,
        'Existing header maps are copied before any explicit merge');
    mark('REALITY Compatibility',
        realityMode ? supported :
            (profile.realityParameters.isEmpty ? notApplied : unsupported));
    final handshakeStates = [
      report['TLS/Certificate Security Parameters']?['status'],
      report['TLS Fingerprint']?['status'],
      report['ALPN Serialization']?['status'],
      report['ECH Preservation']?['status'],
    ];
    final handshakeApplied = handshakeStates.contains(applied);
    final handshakeInvalid = handshakeStates.contains(invalid);
    mark('TLS Handshake Configuration',
        handshakeInvalid ? invalid : handshakeApplied ? applied :
        (!tlsMode && (profile.tlsParameters.isNotEmpty ||
            profile.fingerprint != null || profile.alpn.isNotEmpty ||
            profile.echConfigList != null) ? unsupported : notApplied));
    final dpiTransformApplied = [
      report['Fragmentation Configuration']?['status'],
      report['TLS Fingerprint']?['status'],
      report['ALPN Serialization']?['status'],
      report['ECH Preservation']?['status'],
    ].contains(applied);
    mark('DPI Compatibility',
        profile.requestedKeys.isEmpty ? notApplied :
        dpiTransformApplied ? supported : unsupported,
        'Structural transforms are supported where reported; live handshake, tunneled traffic, and network-path evidence are still required for verification');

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

  static Map<String, dynamic> reportFrom(Map config) =>
      _m(config['kingConfigTransformationReport']);
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile;
  final int? endpointPort, cdnEndpointPort;
  final List<String> ipPool, ipRanges, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    final rawHeaders = _object(value['headers']);
    final headers = _safeHeaders(rawHeaders.map((key, item) =>
        MapEntry(key, item.toString())));
    return KingConfigTransformationProfile(
      endpointAddress: value['endpointAddress']?.toString(),
      endpointPort: int.tryParse(value['endpointPort']?.toString() ?? ''),
      selectedIp: value['selectedIp']?.toString(),
      ipPool: _strings(value['ipPool']),
      ipRanges: _strings(value['ipRanges']),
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
      cdnEndpointPort: int.tryParse(value['cdnEndpointPort']?.toString() ?? ''),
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
    'endpointPort': endpointPort,
    'selectedIp': selectedIp,
    'ipPool': ipPool,
    'ipRanges': ipRanges,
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
    'cdnEndpointPort': cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
  };

  List<String> get requestedKeys => [
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (endpointPort != null || cdnEndpointPort != null) 'Port Configuration',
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
).hasMatch(pin.trim()))) {
        return false;
      }
    }
    if (overrides.containsKey('verifyPeerCertByName')) {
      final names = overrides['verifyPeerCertByName'];
      if (names is! String || names.trim().isEmpty ||
          names.split(',').any((name) =>
              !_host(name.trim()) || name.contains(RegExp(r'[\\r\\n\\x00]')))) {
        return false;
      }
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
    if (serverName != null &&
        (serverName is! String || !_host(serverName) ||
         InternetAddress.tryParse(serverName) != null)) return false;
    final publicKey = merged['publicKey'];
    if (publicKey != null) {
      if (publicKey is! String) return false;
      try {
        final normalized = publicKey.replaceAll('-', '+').replaceAll('_', '/');
        if (base64.decode(base64.normalize(normalized)).length != 32) return false;
      } catch (_) {
        return false;
      }
    }
    final fingerprint = merged['fingerprint'];
    if (fingerprint != null &&
        (fingerprint is! String || !fingerprints.contains(fingerprint.toLowerCase()))) {
      return false;
    }
    final shortId = merged['shortId'];
    if (shortId != null &&
        (shortId is! String || shortId.length > 16 || shortId.length.isOdd ||
         !RegExp(r'^[0-9a-fA-F]*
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

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    final root = clone(source);
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    final outs = _l(root['outbounds']);
    final outboundIndex = _proxyIndex(outs, outboundTag);
    final outbound = outboundIndex < 0
        ? null
        : Map<String, dynamic>.from(outs[outboundIndex] as Map);
    if (outbound == null) {
      for (final key in profile.requestedKeys) {
        mark(key, unsupported, 'No compatible proxy outbound');
      }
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

    // Explicit endpoint selection only: IP pools/ranges are never guessed.
    final address = profile.endpointAddress ?? profile.selectedIp ??
        profile.cdnEndpointAddress;
    if (address != null) {
      if (!_host(address)) {
        mark('IP/Domain Configuration', invalid, 'Invalid IP or hostname');
      } else {
        final settings = _m(outbound['settings']);
        final vn = _l(settings['vnext']);
        final servers = _l(settings['servers']);
        final endpoints = vn.isNotEmpty ? vn : servers;
        if (endpoints.isEmpty || endpoints.first is! Map) {
          mark('IP/Domain Configuration', unsupported, 'No endpoint object');
        } else {
          final ep = Map<String, dynamic>.from(endpoints.first as Map);
          ep['address'] = address.trim();
          final port = profile.cdnEndpointPort ?? profile.endpointPort;
          if (port != null && _port(port)) {
            ep['port'] = port;
            mark('Port Configuration', applied);
          } else if (port != null) {
            mark('Port Configuration', invalid, 'Port must be 1..65535');
          }
          endpoints[0] = ep;
          settings[vn.isNotEmpty ? 'vnext' : 'servers'] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('IP/Domain Configuration', applied);
          if (profile.cdnEndpointAddress != null) mark('CDN/Endpoint Configuration', applied);
        }
      }
    } else {
      mark('IP/Domain Configuration',
          profile.ipPool.isNotEmpty || profile.ipRanges.isNotEmpty ? supported : notApplied,
          'Pool/ranges retained; no implicit IP selection');
    }
    if (profile.ipPool.isNotEmpty) {
      final bad = profile.ipPool.where((e) => InternetAddress.tryParse(e) == null).toList();
      mark('IP Pool', bad.isEmpty ? supported : invalid,
          bad.isEmpty ? 'All pool entries are IP literals' : 'Invalid entries: ' + bad.join(','));
    }
    if (profile.ipRanges.isNotEmpty) {
      final bad = profile.ipRanges.where((e) => !_cidr(e)).toList();
      mark('IP Range', bad.isEmpty ? supported : invalid,
          bad.isEmpty ? 'All ranges are valid CIDRs' : 'Invalid ranges: ' + bad.join(','));
    }
    if ((profile.endpointPort != null || profile.cdnEndpointPort != null) && address == null) {
      final requestedPort = profile.cdnEndpointPort ?? profile.endpointPort;
      if (!_port(requestedPort)) {
        mark('Port Configuration', invalid, 'Port must be 1..65535');
      } else {
        final settings = _m(outbound['settings']);
        final vn = _l(settings['vnext']);
        final servers = _l(settings['servers']);
        final endpoints = vn.isNotEmpty ? vn : servers;
        if (endpoints.isNotEmpty && endpoints.first is Map) {
          final ep = Map<String, dynamic>.from(endpoints.first as Map);
          ep['port'] = requestedPort;
          endpoints[0] = ep;
          settings[vn.isNotEmpty ? 'vnext' : 'servers'] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('Port Configuration', applied);
        } else {
          mark('Port Configuration', unsupported);
        }
      }
    }

    if (profile.host != null) {
      if (!_host(profile.host!)) {
        mark('Host Forgery/Configuration', invalid);
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        tr['headers'] = _mergeHeaders(
          tr['headers'],
          <String, String>{'Host': profile.host!},
        );
        tr['host'] = profile.host;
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
        if (!hosts.contains(profile.host)) hosts.add(profile.host!);
        http['host'] = hosts;
        stream['httpSettings'] = http;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'tcp') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final request = _m(header['request']);
        request['headers'] = _mergeHeaders(
          request['headers'],
          <String, String>{'Host': profile.host!},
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
      final sni = profile.sni!;
      if (!_host(sni) || InternetAddress.tryParse(sni) != null) {
        mark('SNI Configuration', invalid, 'SNI must be a DNS hostname');
      } else if (tlsMode && (tls['echConfigList'] == null ||
          tls['echConfigList'].toString().isEmpty ||
          tls['serverName']?.toString() == sni)) {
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
      final fp = profile.fingerprint!.toLowerCase();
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
      if (profile.alpn.any((e) => !_validAlpnToken(e.trim())) ||
          profile.alpn.map((e) => e.trim()).toSet().length != profile.alpn.length) {
        mark('ALPN Serialization', invalid, 'Unsupported ALPN token');
      } else if (tlsMode) {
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
          (tls['maxVersion'] == null || tls['maxVersion'].toString() == '1.3')) {
        tls['minVersion'] = '1.3';
        tls['echConfigList'] = profile.echConfigList;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ECH Preservation', applied, 'ECH payload preserved; TLS 1.3 enforced');
      } else if (tlsMode) {
        mark('ECH Preservation', invalid, 'ECH requires TLS 1.3 min/max version compatibility');
      } else { mark('ECH Preservation', unsupported, 'ECH requires TLS'); }
    } else { mark('ECH Preservation', notApplied); }

    if (profile.tlsParameters.isNotEmpty) {
      if (!tlsMode) {
        mark('TLS/Certificate Security Parameters', unsupported);
      } else {
        const keys = {'minVersion', 'maxVersion', 'cipherSuites',
          'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'pinnedPeerCertSha256',
          'verifyPeerCertByName'};
        var wroteTlsParameter = false;
        for (final e in profile.tlsParameters.entries) {
          if (keys.contains(e.key)) {
            tls[e.key] = e.value;
            wroteTlsParameter = true;
          }
        }
        if (wroteTlsParameter) {
          stream['tlsSettings'] = tls;
          streamChanged = true;
          mark('TLS/Certificate Security Parameters', applied);
        } else {
          mark('TLS/Certificate Security Parameters', invalid,
              'No recognized TLS/certificate parameter was supplied');
        }
      }
    } else { mark('TLS/Certificate Security Parameters', notApplied); }

    if (profile.realityParameters.isNotEmpty) {
      if (!realityMode) {
        mark('REALITY Parameters', unsupported);
      } else {
        const keys = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
        var wroteRealityParameter = false;
        for (final e in profile.realityParameters.entries) {
          if (keys.contains(e.key)) {
            reality[e.key] = e.value;
            wroteRealityParameter = true;
          }
        }
        if (wroteRealityParameter) {
          stream['realitySettings'] = reality;
          streamChanged = true;
          mark('REALITY Parameters', applied);
        } else {
          mark('REALITY Parameters', invalid, 'No recognized REALITY parameter was supplied');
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
      if (invalidHeader || invalidPath) {
        mark('WebSocket Host/Path and HTTP Headers', invalid,
            'Invalid header name/value or WebSocket path');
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
      } else if (network == 'tcp' && profile.headers.isNotEmpty) {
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
            : existing.whereType<String>().toSet();
        final merged = profile.replaceDnsServers
            ? <dynamic>[]
            : List<dynamic>.from(existing);
        for (final server in profile.dnsServers) {
          if (knownStrings.add(server)) merged.add(server);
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
        bool validRange(String value) {
          final parts = value.split('-');
          if (parts.length != 2) return false;
          final low = int.tryParse(parts[0]);
          final high = int.tryParse(parts[1]);
          return low != null && high != null && low > 0 && high >= low && high <= 65535;
        }
        final length = profile.fragmentLength ?? '100-200';
        final interval = profile.fragmentInterval ?? '10-20';
        if (!validRange(length) || !validRange(interval)) {
          mark('Fragmentation Configuration', invalid,
              'Length and interval must be positive low-high ranges');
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
          profile.transportProfile == network ? supported : unsupported);
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      mark('Protocol Compatibility',
          profile.protocolProfile == outbound['protocol'] ? supported : unsupported);
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', supported,
          'Profile label retained; explicit parameters above are applied individually');
    } else { mark('Traffic Transformation Profile', notApplied); }

    mark('Config Round-trip', supported,
        'Unknown JSON fields are deep-copied and retained');
    mark('SNI/Host Preservation', supported,
        'Source values are retained unless a validated override is requested');
    mark('Fragment Preservation', supported,
        'Existing fragment and transport fields are not removed');
    mark('Header Preservation', supported,
        'Existing header maps are copied before any explicit merge');
    mark('REALITY Compatibility',
        realityMode ? supported :
            (profile.realityParameters.isEmpty ? notApplied : unsupported));
    final tlsParametersStatus =
        report['TLS/Certificate Security Parameters']?['status'] ?? notApplied;
    mark('TLS Handshake Configuration',
        !tlsMode && profile.tlsParameters.isNotEmpty
            ? unsupported
            : tlsParametersStatus);
    mark('DPI Compatibility',
        profile.requestedKeys.isEmpty ? notApplied : unsupported,
        'Requires live TLS handshake, tunnel traffic, and network-path evidence; JSON alone cannot verify DPI compatibility');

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

  static Map<String, dynamic> reportFrom(Map config) =>
      _m(config['kingConfigTransformationReport']);
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile;
  final int? endpointPort, cdnEndpointPort;
  final List<String> ipPool, ipRanges, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    final rawHeaders = _object(value['headers']);
    final headers = _safeHeaders(rawHeaders.map((key, item) =>
        MapEntry(key, item.toString())));
    return KingConfigTransformationProfile(
      endpointAddress: value['endpointAddress']?.toString(),
      endpointPort: int.tryParse(value['endpointPort']?.toString() ?? ''),
      selectedIp: value['selectedIp']?.toString(),
      ipPool: _strings(value['ipPool']),
      ipRanges: _strings(value['ipRanges']),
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
      cdnEndpointPort: int.tryParse(value['cdnEndpointPort']?.toString() ?? ''),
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
    'endpointPort': endpointPort,
    'selectedIp': selectedIp,
    'ipPool': ipPool,
    'ipRanges': ipRanges,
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
    'cdnEndpointPort': cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
  };

  List<String> get requestedKeys => [
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (endpointPort != null || cdnEndpointPort != null) 'Port Configuration',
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
).hasMatch(shortId))) return false;
    final spiderX = merged['spiderX'];
    if (spiderX != null &&
        (spiderX is! String || spiderX.length > 2048 || !spiderX.startsWith('/') ||
         spiderX.contains(RegExp(r'[\\r\\n\\x00]')))) return false;
    if (merged['show'] != null && merged['show'] is! bool) return false;
    return true;
  }

  static bool _validFragmentPackets(String value) {
    final packets = value.toLowerCase();
    if (packets.isEmpty || packets == 'tlshello') return true;
    final parts = packets.split('-');
    if (parts.length > 2) return false;
    final values = parts.map((part) => int.tryParse(part)).toList();
    if (values.any((value) => value == null || value < 1 || value > 2147483647)) {
      return false;
    }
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

  static Map<String, dynamic> apply(Map source,
      KingConfigTransformationProfile profile, {String? outboundTag}) {
    final root = clone(source);
    final report = <String, Map<String, String>>{};
    void mark(String key, String state, [String detail = '']) {
      report[key] = {'status': state, if (detail.isNotEmpty) 'detail': detail};
    }

    final outs = _l(root['outbounds']);
    final outboundIndex = _proxyIndex(outs, outboundTag);
    final outbound = outboundIndex < 0
        ? null
        : Map<String, dynamic>.from(outs[outboundIndex] as Map);
    if (outbound == null) {
      for (final key in profile.requestedKeys) {
        mark(key, unsupported, 'No compatible proxy outbound');
      }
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

    // Explicit endpoint selection only: IP pools/ranges are never guessed.
    final address = profile.endpointAddress ?? profile.selectedIp ??
        profile.cdnEndpointAddress;
    if (address != null) {
      if (!_host(address)) {
        mark('IP/Domain Configuration', invalid, 'Invalid IP or hostname');
      } else {
        final settings = _m(outbound['settings']);
        final vn = _l(settings['vnext']);
        final servers = _l(settings['servers']);
        final endpoints = vn.isNotEmpty ? vn : servers;
        if (endpoints.isEmpty || endpoints.first is! Map) {
          mark('IP/Domain Configuration', unsupported, 'No endpoint object');
        } else {
          final ep = Map<String, dynamic>.from(endpoints.first as Map);
          ep['address'] = address.trim();
          final port = profile.cdnEndpointPort ?? profile.endpointPort;
          if (port != null && _port(port)) {
            ep['port'] = port;
            mark('Port Configuration', applied);
          } else if (port != null) {
            mark('Port Configuration', invalid, 'Port must be 1..65535');
          }
          endpoints[0] = ep;
          settings[vn.isNotEmpty ? 'vnext' : 'servers'] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('IP/Domain Configuration', applied);
          if (profile.cdnEndpointAddress != null) mark('CDN/Endpoint Configuration', applied);
        }
      }
    } else {
      mark('IP/Domain Configuration',
          profile.ipPool.isNotEmpty || profile.ipRanges.isNotEmpty ? supported : notApplied,
          'Pool/ranges retained; no implicit IP selection');
    }
    if (profile.ipPool.isNotEmpty) {
      final bad = profile.ipPool.where((e) => InternetAddress.tryParse(e) == null).toList();
      mark('IP Pool', bad.isEmpty ? supported : invalid,
          bad.isEmpty ? 'All pool entries are IP literals' : 'Invalid entries: ' + bad.join(','));
    }
    if (profile.ipRanges.isNotEmpty) {
      final bad = profile.ipRanges.where((e) => !_cidr(e)).toList();
      mark('IP Range', bad.isEmpty ? supported : invalid,
          bad.isEmpty ? 'All ranges are valid CIDRs' : 'Invalid ranges: ' + bad.join(','));
    }
    if ((profile.endpointPort != null || profile.cdnEndpointPort != null) && address == null) {
      final requestedPort = profile.cdnEndpointPort ?? profile.endpointPort;
      if (!_port(requestedPort)) {
        mark('Port Configuration', invalid, 'Port must be 1..65535');
      } else {
        final settings = _m(outbound['settings']);
        final vn = _l(settings['vnext']);
        final servers = _l(settings['servers']);
        final endpoints = vn.isNotEmpty ? vn : servers;
        if (endpoints.isNotEmpty && endpoints.first is Map) {
          final ep = Map<String, dynamic>.from(endpoints.first as Map);
          ep['port'] = requestedPort;
          endpoints[0] = ep;
          settings[vn.isNotEmpty ? 'vnext' : 'servers'] = endpoints;
          outbound['settings'] = settings;
          outboundChanged = true;
          mark('Port Configuration', applied);
        } else {
          mark('Port Configuration', unsupported);
        }
      }
    }

    if (profile.host != null) {
      if (!_host(profile.host!)) {
        mark('Host Forgery/Configuration', invalid);
      } else if (const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
        final key = network == 'ws' ? 'wsSettings' :
            network == 'httpupgrade' ? 'httpupgradeSettings' :
            network == 'splithttp' ? 'splithttpSettings' : 'xhttpSettings';
        final tr = _m(stream[key]);
        tr['headers'] = _mergeHeaders(
          tr['headers'],
          <String, String>{'Host': profile.host!},
        );
        tr['host'] = profile.host;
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
        if (!hosts.contains(profile.host)) hosts.add(profile.host!);
        http['host'] = hosts;
        stream['httpSettings'] = http;
        streamChanged = true;
        mark('Host Forgery/Configuration', applied);
      } else if (network == 'tcp') {
        final tcp = _m(stream['tcpSettings']);
        final header = _m(tcp['header']);
        final request = _m(header['request']);
        request['headers'] = _mergeHeaders(
          request['headers'],
          <String, String>{'Host': profile.host!},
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
      final sni = profile.sni!;
      if (!_host(sni) || InternetAddress.tryParse(sni) != null) {
        mark('SNI Configuration', invalid, 'SNI must be a DNS hostname');
      } else if (tlsMode && (tls['echConfigList'] == null ||
          tls['echConfigList'].toString().isEmpty ||
          tls['serverName']?.toString() == sni)) {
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
      final fp = profile.fingerprint!.toLowerCase();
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
      if (profile.alpn.any((e) => !_validAlpnToken(e.trim())) ||
          profile.alpn.map((e) => e.trim()).toSet().length != profile.alpn.length) {
        mark('ALPN Serialization', invalid, 'Unsupported ALPN token');
      } else if (tlsMode) {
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
          (tls['maxVersion'] == null || tls['maxVersion'].toString() == '1.3')) {
        tls['minVersion'] = '1.3';
        tls['echConfigList'] = profile.echConfigList;
        stream['tlsSettings'] = tls;
        streamChanged = true;
        mark('ECH Preservation', applied, 'ECH payload preserved; TLS 1.3 enforced');
      } else if (tlsMode) {
        mark('ECH Preservation', invalid, 'ECH requires TLS 1.3 min/max version compatibility');
      } else { mark('ECH Preservation', unsupported, 'ECH requires TLS'); }
    } else { mark('ECH Preservation', notApplied); }

    if (profile.tlsParameters.isNotEmpty) {
      if (!tlsMode) {
        mark('TLS/Certificate Security Parameters', unsupported);
      } else {
        const keys = {'minVersion', 'maxVersion', 'cipherSuites',
          'disableSystemRoot', 'enableSessionResumption',
          'preferServerCipherSuites', 'pinnedPeerCertSha256',
          'verifyPeerCertByName'};
        var wroteTlsParameter = false;
        for (final e in profile.tlsParameters.entries) {
          if (keys.contains(e.key)) {
            tls[e.key] = e.value;
            wroteTlsParameter = true;
          }
        }
        if (wroteTlsParameter) {
          stream['tlsSettings'] = tls;
          streamChanged = true;
          mark('TLS/Certificate Security Parameters', applied);
        } else {
          mark('TLS/Certificate Security Parameters', invalid,
              'No recognized TLS/certificate parameter was supplied');
        }
      }
    } else { mark('TLS/Certificate Security Parameters', notApplied); }

    if (profile.realityParameters.isNotEmpty) {
      if (!realityMode) {
        mark('REALITY Parameters', unsupported);
      } else {
        const keys = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX', 'show'};
        var wroteRealityParameter = false;
        for (final e in profile.realityParameters.entries) {
          if (keys.contains(e.key)) {
            reality[e.key] = e.value;
            wroteRealityParameter = true;
          }
        }
        if (wroteRealityParameter) {
          stream['realitySettings'] = reality;
          streamChanged = true;
          mark('REALITY Parameters', applied);
        } else {
          mark('REALITY Parameters', invalid, 'No recognized REALITY parameter was supplied');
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
      if (invalidHeader || invalidPath) {
        mark('WebSocket Host/Path and HTTP Headers', invalid,
            'Invalid header name/value or WebSocket path');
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
      } else if (network == 'tcp' && profile.headers.isNotEmpty) {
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
            : existing.whereType<String>().toSet();
        final merged = profile.replaceDnsServers
            ? <dynamic>[]
            : List<dynamic>.from(existing);
        for (final server in profile.dnsServers) {
          if (knownStrings.add(server)) merged.add(server);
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
        bool validRange(String value) {
          final parts = value.split('-');
          if (parts.length != 2) return false;
          final low = int.tryParse(parts[0]);
          final high = int.tryParse(parts[1]);
          return low != null && high != null && low > 0 && high >= low && high <= 65535;
        }
        final length = profile.fragmentLength ?? '100-200';
        final interval = profile.fragmentInterval ?? '10-20';
        if (!validRange(length) || !validRange(interval)) {
          mark('Fragmentation Configuration', invalid,
              'Length and interval must be positive low-high ranges');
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
          profile.transportProfile == network ? supported : unsupported);
    } else { mark('Transport Compatibility', notApplied); }
    if (profile.protocolProfile != null) {
      mark('Protocol Compatibility',
          profile.protocolProfile == outbound['protocol'] ? supported : unsupported);
    } else { mark('Protocol Compatibility', notApplied); }
    if (profile.trafficProfile != null) {
      root['kingTrafficTransformationProfile'] = profile.trafficProfile;
      mark('Traffic Transformation Profile', supported,
          'Profile label retained; explicit parameters above are applied individually');
    } else { mark('Traffic Transformation Profile', notApplied); }

    mark('Config Round-trip', supported,
        'Unknown JSON fields are deep-copied and retained');
    mark('SNI/Host Preservation', supported,
        'Source values are retained unless a validated override is requested');
    mark('Fragment Preservation', supported,
        'Existing fragment and transport fields are not removed');
    mark('Header Preservation', supported,
        'Existing header maps are copied before any explicit merge');
    mark('REALITY Compatibility',
        realityMode ? supported :
            (profile.realityParameters.isEmpty ? notApplied : unsupported));
    final tlsParametersStatus =
        report['TLS/Certificate Security Parameters']?['status'] ?? notApplied;
    mark('TLS Handshake Configuration',
        !tlsMode && profile.tlsParameters.isNotEmpty
            ? unsupported
            : tlsParametersStatus);
    mark('DPI Compatibility',
        profile.requestedKeys.isEmpty ? notApplied : unsupported,
        'Requires live TLS handshake, tunnel traffic, and network-path evidence; JSON alone cannot verify DPI compatibility');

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

  static Map<String, dynamic> reportFrom(Map config) =>
      _m(config['kingConfigTransformationReport']);
}

class KingConfigTransformationProfile {
  final String? endpointAddress, selectedIp, host, sni, fingerprint, echConfigList,
      wsPath, cdnEndpointAddress, fragmentLength, fragmentInterval, fragmentPackets,
      transportProfile, protocolProfile, trafficProfile;
  final int? endpointPort, cdnEndpointPort;
  final List<String> ipPool, ipRanges, alpn, dnsServers;
  final Map<String, dynamic> tlsParameters, realityParameters;
  final Map<String, String> headers;
  final bool? packetSegmentation;
  final bool replaceDnsServers;

  const KingConfigTransformationProfile({
    this.endpointAddress, this.endpointPort, this.selectedIp,
    this.ipPool = const [], this.ipRanges = const [],
    this.host, this.sni, this.fingerprint, this.alpn = const [],
    this.echConfigList, this.tlsParameters = const {},
    this.realityParameters = const {}, this.headers = const {},
    this.wsPath, this.dnsServers = const [], this.cdnEndpointAddress,
    this.cdnEndpointPort, this.fragmentLength, this.fragmentInterval,
    this.fragmentPackets, this.packetSegmentation, this.replaceDnsServers = false,
    this.transportProfile, this.protocolProfile, this.trafficProfile,
  });

  static List<String> _strings(Object? value) =>
      value is List ? value.map((e) => e.toString()).toList() : <String>[];

  static Map<String, dynamic> _object(Object? value) =>
      value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};

  factory KingConfigTransformationProfile.fromJson(Map value) {
    final rawHeaders = _object(value['headers']);
    final headers = _safeHeaders(rawHeaders.map((key, item) =>
        MapEntry(key, item.toString())));
    return KingConfigTransformationProfile(
      endpointAddress: value['endpointAddress']?.toString(),
      endpointPort: int.tryParse(value['endpointPort']?.toString() ?? ''),
      selectedIp: value['selectedIp']?.toString(),
      ipPool: _strings(value['ipPool']),
      ipRanges: _strings(value['ipRanges']),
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
      cdnEndpointPort: int.tryParse(value['cdnEndpointPort']?.toString() ?? ''),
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
    'endpointPort': endpointPort,
    'selectedIp': selectedIp,
    'ipPool': ipPool,
    'ipRanges': ipRanges,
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
    'cdnEndpointPort': cdnEndpointPort,
    'fragmentLength': fragmentLength,
    'fragmentInterval': fragmentInterval,
    'fragmentPackets': fragmentPackets,
    'packetSegmentation': packetSegmentation,
    'transportProfile': transportProfile,
    'protocolProfile': protocolProfile,
    'trafficProfile': trafficProfile,
  };

  List<String> get requestedKeys => [
    if (endpointAddress != null || selectedIp != null || cdnEndpointAddress != null) 'IP/Domain Configuration',
    if (ipPool.isNotEmpty) 'IP Pool',
    if (ipRanges.isNotEmpty) 'IP Range',
    if (endpointPort != null || cdnEndpointPort != null) 'Port Configuration',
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
