import 'dart:convert';
import 'dart:io';

/// Strict WireGuard/AmneziaWG parser for KING's single-TUN native bridge.
/// Unknown directives and shell hooks are rejected, never executed.
class KingWireGuardProfile {
  KingWireGuardProfile._({
    required List<String> addresses,
    required List<String> dns,
    required this.mtu,
    required this.listenPort,
    required this.table,
    required this.fwmark,
    required List<Map<String, Object?>> peers,
    required Map<String, String> extensions,
    required String privateKey,
  })  : addresses = List<String>.unmodifiable(addresses),
        dns = List<String>.unmodifiable(dns),
        _peers = List<Map<String, Object?>>.unmodifiable(
          peers.map((peer) {
            final snapshot = Map<String, Object?>.of(peer);
            final allowedIps = snapshot['allowedIps'];
            if (allowedIps is List<String>) {
              snapshot['allowedIps'] = List<String>.unmodifiable(allowedIps);
            }
            return Map<String, Object?>.unmodifiable(snapshot);
          }),
        ),
        extensions = Map<String, String>.unmodifiable(extensions),
        _privateKey = privateKey;

  /// Validated interface metadata is exposed as immutable snapshots.
  final List<String> addresses, dns;
  final int? mtu, listenPort, fwmark;
  final String? table;
  final List<Map<String, Object?>> _peers;
  final Map<String, String> extensions;

  // Secret key material stays private to this library and out of diagnostics.
  final String _privateKey;

  static KingWireGuardProfile? parse(String raw, {required bool amnezia}) {
    // Match the protocol normalizer's input ceiling before allocating section maps.
    if (raw.isEmpty || raw.length > 1024 * 1024) return null;
    final lines = raw.split(RegExp(r'\r?\n'));
    // Bound parser work independently of byte length: a megabyte of tiny
    // lines can otherwise allocate a disproportionately large section graph.
    if (lines.length > 4096 || lines.any((line) => line.length > 16384)) {
      return null;
    }
    final sections = <Map<String, Object?>>[];
    Map<String, String>? current;
    for (final rawLine in lines) {
      if (RegExp(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]').hasMatch(rawLine)) {
        return null;
      }
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      final section = RegExp(r'^\[(Interface|Peer)\]$', caseSensitive: false).firstMatch(line);
      if (section != null) {
        final sectionName = section.group(1)!.toLowerCase();
        // WireGuard grammar has one Interface section followed by Peer sections.
        // Reject reordering/duplicate interfaces rather than merging ambiguous metadata.
        if (sections.length >= 257 ||
            (sectionName == 'interface' && sections.isNotEmpty) ||
            (sectionName == 'peer' &&
                (sections.isEmpty || sections.first['name'] != 'interface'))) {
          return null;
        }
        current = <String, String>{};
        sections.add(<String, Object?>{'name': sectionName, 'values': current});
        continue;
      }
      if (current == null) return null;
      final separator = line.indexOf('=');
      if (separator <= 0) return null;
      final key = line.substring(0, separator).trim().toLowerCase();
      final value = line.substring(separator + 1).trim();
      if (key.isEmpty || value.isEmpty) return null;
      if (current.containsKey(key)) {
        // wg-quick treats these as list-valued directives; preserve every entry.
        if (!const {'address', 'dns', 'allowedips'}.contains(key)) return null;
        current[key] = '${current[key]},$value';
      } else {
        current[key] = value;
      }
    }
    final interfaces = sections.where((s) => s['name'] == 'interface')
        .map((s) => s['values'] as Map<String, String>).toList();
    final peerSections = sections.where((s) => s['name'] == 'peer')
        .map((s) => s['values'] as Map<String, String>).toList();
    if (interfaces.length != 1 ||
        peerSections.isEmpty ||
        peerSections.length > 256) return null;
    final iface = interfaces.single;
    const interfaceKeys = <String>{
      'privatekey','address','dns','mtu','listenport','table','fwmark',
      'jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4',
      'i1','i2','i3','i4','i5','headerprotectionkey',
      'contentpaddingaddition','rekeyaftertime','rekeytimeout',
      'rejectaftertime','keepalivetimeout','maxhandshakeattempts',
      'randomtrailers','disablecookies',
    };
    if (iface.keys.any((key) => !interfaceKeys.contains(key))) return null;
    final privateKey = _decodeKey(iface['privatekey']);
    final addresses = _csv(iface['address'], maxEntries: 64);
    if (privateKey == null || addresses.isEmpty || addresses.any((v) => !_validCidr(v))) return null;
    final dns = _csv(iface['dns'], maxEntries: 32);
    // A missing DNS directive is optional; a present directive containing an
    // empty list member (for example `DNS = 1.1.1.1,,8.8.8.8`) is malformed.
    if (iface.containsKey('dns') && dns.isEmpty) return null;
    if (dns.any((v) => InternetAddress.tryParse(v) == null && !_validHostname(v))) return null;
    final mtu = iface['mtu'] == null ? null : int.tryParse(iface['mtu']!);
    if (iface.containsKey('mtu') && (mtu == null || mtu < 576 || mtu > 9000)) return null;
    final listenPort = iface['listenport'] == null ? null : int.tryParse(iface['listenport']!);
    if (iface.containsKey('listenport') && (listenPort == null || listenPort < 0 || listenPort > 65535)) return null;
    final table = iface['table'];
    final numericTable = table == null || table == 'auto' || table == 'off' ? null : int.tryParse(table);
    if (table != null && table != 'auto' && table != 'off' &&
        (numericTable == null || numericTable < 0 || numericTable > 0xffffffff)) return null;
    final rawFwmark = iface['fwmark'];
    final normalizedFwmark = rawFwmark?.toLowerCase();
    final fwmark = normalizedFwmark == null ? null : (normalizedFwmark.startsWith('0x')
        ? int.tryParse(normalizedFwmark.substring(2), radix: 16)
        : int.tryParse(normalizedFwmark));
    if (iface.containsKey('fwmark') && (fwmark == null || fwmark < 0 || fwmark > 0xffffffff)) return null;
    final extensions = <String, String>{};
    if (amnezia) {
      const numericKeys = <String>[
        'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4',
        'h1', 'h2', 'h3', 'h4', 'contentpaddingaddition',
        'rekeyaftertime', 'rekeytimeout', 'rejectaftertime',
        'keepalivetimeout', 'maxhandshakeattempts',
      ];
      for (final key in numericKeys) {
        final rawValue = iface[key];
        if (rawValue == null) continue;
        final normalized = _normalizeAwgNumeric(key, rawValue);
        if (normalized == null) return null;
        extensions[key] = normalized;
      }
      for (final key in const ['i1', 'i2', 'i3', 'i4', 'i5']) {
        final rawValue = iface[key];
        if (rawValue == null) continue;
        if (!_validObfuscationChain(rawValue)) return null;
        extensions[key] = rawValue;
      }
      final headerKey = iface['headerprotectionkey'];
      if (headerKey != null) {
        final normalized = _normalizeHeaderProtectionKey(headerKey);
        if (normalized == null) return null;
        extensions['header_protection_key'] = normalized;
      }
      for (final entry in const <String, String>{
        'randomtrailers': 'random_trailers',
        'disablecookies': 'disable_cookies',
      }.entries) {
        final rawValue = iface[entry.key];
        if (rawValue == null) continue;
        final normalized = _normalizeBool(rawValue);
        if (normalized == null) return null;
        extensions[entry.value] = normalized;
      }
      if (extensions.containsKey('jmin') != extensions.containsKey('jmax')) {
        return null;
      }
      if (extensions.containsKey('jmin') &&
          int.parse(extensions['jmin']!) > int.parse(extensions['jmax']!)) {
        return null;
      }
      if (extensions.containsKey('header_protection_key')) {
        for (final key in const ['s1', 's2', 's3', 's4']) {
          final padding = int.tryParse(extensions[key] ?? '');
          if (padding == null || padding < 12) return null;
        }
      }
    } else if (iface.keys.any((key) => const {
      'jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4',
      'i1','i2','i3','i4','i5','headerprotectionkey',
      'contentpaddingaddition','rekeyaftertime','rekeytimeout',
      'rejectaftertime','keepalivetimeout','maxhandshakeattempts',
      'randomtrailers','disablecookies',
    }.contains(key))) {
      return null;
    }
    if (amnezia && extensions.isEmpty) return null;

    const peerKeys = <String>{
      'publickey','presharedkey','endpoint','allowedips','persistentkeepalive',
    };
    final peers = <Map<String, Object?>>[];
    final seenPublicKeys = <String>{};
    for (final peer in peerSections) {
      if (peer.keys.any((key) => !peerKeys.contains(key))) return null;
      final publicKey = _decodeKey(peer['publickey']);
      final psk = peer['presharedkey'] == null ? null : _decodeKey(peer['presharedkey']);
      final endpoint = peer['endpoint'];
      final allowed = _csv(peer['allowedips'], maxEntries: 256);
      final rawKeepalive = peer['persistentkeepalive'];
      final keepalive = rawKeepalive == null ? null : (rawKeepalive.toLowerCase() == 'off' ? 0 : int.tryParse(rawKeepalive));
      if (publicKey == null || !seenPublicKeys.add(publicKey) ||
          (peer.containsKey('presharedkey') && psk == null) ||
          endpoint == null || !_validEndpoint(endpoint) || allowed.isEmpty ||
          allowed.any((v) => !_validCidr(v)) ||
          (peer.containsKey('persistentkeepalive') && (keepalive == null || keepalive < 0 || keepalive > 65535))) return null;
      peers.add(<String, Object?>{
        'publicKey': publicKey, if (psk != null) 'presharedKey': psk,
        'endpoint': endpoint, 'allowedIps': allowed,
        if (keepalive != null) 'persistentKeepalive': keepalive,
      });
    }
    return KingWireGuardProfile._(
      addresses: addresses, dns: dns, mtu: mtu, listenPort: listenPort,
      peers: peers, extensions: extensions, privateKey: privateKey,
      table: table, fwmark: fwmark,
    );
  }

  Map<String, Object?> toNativeBundle() {
    final ipc = StringBuffer()
      ..writeln('private_key=' + _hex(_privateKey))
      ..writeln('replace_peers=true');
    if (listenPort != null) ipc.writeln('listen_port=' + listenPort.toString());
    if (fwmark != null) ipc.writeln('fwmark=' + fwmark.toString());
    const ipcNames = <String, String>{
      'contentpaddingaddition': 'content_padding_addition',
      'rekeyaftertime': 'rekey_after_time',
      'rekeytimeout': 'rekey_timeout',
      'rejectaftertime': 'reject_after_time',
      'keepalivetimeout': 'keepalive_timeout',
      'maxhandshakeattempts': 'max_handshake_attempts',
    };
    for (final entry in extensions.entries) {
      ipc.writeln((ipcNames[entry.key] ?? entry.key) + '=' + entry.value);
    }
    for (final peer in _peers) {
      ipc
        ..writeln('public_key=' + _hex(peer['publicKey'] as String))
        ..writeln('replace_allowed_ips=true');
      final psk = peer['presharedKey'];
      if (psk is String) ipc.writeln('preshared_key=' + _hex(psk));
      ipc.writeln('endpoint=' + (peer['endpoint'] as String));
      for (final cidr in peer['allowedIps'] as List<String>) {
        ipc.writeln('allowed_ip=' + cidr);
      }
      final keepalive = peer['persistentKeepalive'];
      if (keepalive is int) ipc.writeln('persistent_keepalive_interval=' + keepalive.toString());
    }
    return Map<String, Object?>.unmodifiable(<String, Object?>{
      'format': 'king_amneziawg_profile_v1',
      'protocol': extensions.isEmpty ? 'wireguard' : 'amneziawg',
      'interface': Map<String, Object?>.unmodifiable(<String, Object?>{
        'addresses': addresses,
        'dns': dns,
        if (mtu != null) 'mtu': mtu,
        if (table != null) 'table': table,
        if (fwmark != null) 'fwmark': fwmark,
      }),
      'ipc': ipc.toString(),
    });
  }


  static String? _normalizeAwgNumeric(String key, String value) {
    final maximum = switch (key) {
      'h1' || 'h2' || 'h3' || 'h4' => 0xffffffff,
      _ => 65535,
    };
    if (key == 'h1' || key == 'h2' || key == 'h3' || key == 'h4' ||
        key == 'contentpaddingaddition' || key == 'rekeyaftertime' ||
        key == 'rekeytimeout' || key == 'rejectaftertime' ||
        key == 'keepalivetimeout' || key == 'maxhandshakeattempts') {
      return _validUintRange(value, maximum) ? value : null;
    }
    final number = int.tryParse(value);
    return number != null && number >= 0 && number <= maximum
        ? number.toString() : null;
  }

  static bool _validUintRange(String value, int maximum) {
    final parts = value.split('-');
    if (parts.length == 1) {
      final number = int.tryParse(parts.single);
      return number != null && number >= 0 && number <= maximum;
    }
    if (parts.length != 2) return false;
    final lower = int.tryParse(parts[0]);
    final upper = int.tryParse(parts[1]);
    return lower != null && upper != null && lower >= 0 &&
        upper >= lower && upper <= maximum;
  }

  static String? _normalizeBool(String value) {
    switch (value.trim().toLowerCase()) {
      case '1':
      case 'true':
        return 'true';
      case '0':
      case 'false':
        return 'false';
      default:
        return null;
    }
  }

  static String? _normalizeHeaderProtectionKey(String value) {
    final trimmed = value.trim();
    try {
      final List<int> bytes;
      if (trimmed.length == 64 &&
          RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(trimmed)) {
        bytes = List<int>.generate(32, (i) =>
            int.parse(trimmed.substring(i * 2, i * 2 + 2), radix: 16));
      } else {
        bytes = base64.decode(base64.normalize(trimmed));
      }
      if (bytes.length != 32) return null;
      return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    } catch (_) {
      return null;
    }
  }

  static bool _validObfuscationChain(String value) {
    final matches = RegExp(r'<([^<>]*)>').allMatches(value).toList();
    if (matches.isEmpty) return false;
    final residue = value.replaceAll(RegExp(r'<[^<>]*>'), '').trim();
    if (residue.isNotEmpty) return false;
    for (final match in matches) {
      final parts = match.group(1)!.trim().split(RegExp(r'\s+'));
      if (parts.isEmpty || parts.first.isEmpty || parts.length > 2) return false;
      final kind = parts.first;
      final argument = parts.length == 2 ? parts[1] : '';
      switch (kind) {
        case 'b':
          final bytes = argument.startsWith('0x')
              ? argument.substring(2) : argument;
          if (bytes.isEmpty || bytes.length.isOdd || bytes.length > 131014 ||
              !RegExp(r'^[0-9a-fA-F]+$').hasMatch(bytes)) return false;
          break;
        case 't':
        case 'd':
        case 'ds':
          if (parts.length != 1) return false;
          break;
        case 'r':
        case 'rc':
        case 'rd':
        case 'dz':
          if (parts.length != 2) return false;
          final length = int.tryParse(argument);
          if (length == null || length < 0 || length > 65507) return false;
          break;
        default:
          return false;
      }
    }
    return true;
  }

  static List<String> _csv(String? value, {int maxEntries = 256}) {
    if (value == null) return <String>[];
    // Bound per-directive fan-out as well as total input size. A hostile
    // profile must not turn a single list directive into unbounded native
    // route/DNS allocation.
    final rawEntries = value.split(',');
    if (rawEntries.isEmpty || rawEntries.length > maxEntries) return <String>[];
    final entries = rawEntries.map((entry) => entry.trim()).toList();
    // Never silently discard malformed empty addresses, DNS entries or routes.
    if (entries.any((entry) => entry.isEmpty)) return <String>[];
    return entries;
  }

  static String? _decodeKey(String? value) {
    if (value == null) return null;
    try {
      final bytes = base64.decode(base64.normalize(value));
      return bytes.length == 32 ? base64Encode(bytes) : null;
    } catch (_) {
      return null;
    }
  }

  static String _hex(String key) => base64.decode(base64.normalize(key))
      .map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  static bool _validCidr(String value) {
    final parts = value.split('/');
    if (parts.length != 2) return false;
    final ip = InternetAddress.tryParse(parts[0]);
    final prefix = int.tryParse(parts[1]);
    return ip != null && prefix != null &&
        (ip.type == InternetAddressType.IPv4
            ? prefix >= 0 && prefix <= 32
            : prefix >= 0 && prefix <= 128);
  }

  static bool _validHostname(String value) {
    final host = value.endsWith('.') ? value.substring(0, value.length - 1) : value;
    if (host.isEmpty || host.length > 253) return false;
    // A dotted numeric literal that is not a valid IP must not be reinterpreted
    // as a DNS hostname (for example, 999.999.999.999).
    if (RegExp(r'^[0-9.]+$').hasMatch(host) &&
        InternetAddress.tryParse(host) == null) return false;
    final labels = host.split('.');
    return labels.every((label) =>
        label.isNotEmpty &&
        label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
            .hasMatch(label));
  }

  static bool _validEndpoint(String value) {
    final match = RegExp(r'^(?:\[([^\[\]\s]+)\]|([^\s:]+)):(\d+)$')
        .firstMatch(value);
    if (match == null) return false;

    final bracketedHost = match.group(1);
    final host = bracketedHost ?? match.group(2)!;
    final parsedAddress = InternetAddress.tryParse(host);

    // WireGuard endpoint syntax reserves brackets for IPv6 literals. Accepting
    // bracketed DNS names or IPv4 addresses can pass a malformed profile into
    // the native UAPI parser, where it fails later and less transparently.
    final validHost = bracketedHost != null
        ? parsedAddress?.type == InternetAddressType.IPv6
        : parsedAddress != null || _validHostname(host);
    final port = int.tryParse(match.group(3)!);
    return validHost && port != null && port > 0 && port <= 65535;
  }
}
