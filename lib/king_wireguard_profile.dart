import 'dart:convert';
import 'dart:io';

/// Strict WireGuard/AmneziaWG parser for KING's single-TUN native bridge.
/// Unknown directives and shell hooks are rejected, never executed.
class KingWireGuardProfile {
  KingWireGuardProfile._({
    required this.addresses, required this.dns, required this.mtu,
    required this.listenPort, required this.table, required this.fwmark,
    required this.peers, required this.extensions, required this.privateKey,
  });
  final List<String> addresses, dns;
  final int? mtu, listenPort, fwmark;
  final String? table;
  final List<Map<String, Object?>> peers;
  final Map<String, int> extensions;
  final String privateKey;

  static KingWireGuardProfile? parse(String raw, {required bool amnezia}) {
    final sections = <Map<String, Object?>>[];
    Map<String, String>? current;
    for (final rawLine in raw.split(RegExp(r'\r?\n'))) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      final section = RegExp(r'^\[(Interface|Peer)\]$', caseSensitive: false).firstMatch(line);
      if (section != null) {
        current = <String, String>{};
        sections.add(<String, Object?>{'name': section.group(1)!.toLowerCase(), 'values': current});
        continue;
      }
      if (current == null) return null;
      final separator = line.indexOf('=');
      if (separator <= 0) return null;
      final key = line.substring(0, separator).trim().toLowerCase();
      final value = line.substring(separator + 1).trim();
      if (key.isEmpty || value.isEmpty || current.containsKey(key)) return null;
      current[key] = value;
    }
    final interfaces = sections.where((s) => s['name'] == 'interface')
        .map((s) => s['values'] as Map<String, String>).toList();
    final peerSections = sections.where((s) => s['name'] == 'peer')
        .map((s) => s['values'] as Map<String, String>).toList();
    if (interfaces.length != 1 || peerSections.isEmpty) return null;
    final iface = interfaces.single;
    const interfaceKeys = <String>{
      'privatekey','address','dns','mtu','listenport','table','fwmark',
      'jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4',
    };
    if (iface.keys.any((key) => !interfaceKeys.contains(key))) return null;
    final privateKey = _decodeKey(iface['privatekey']);
    final addresses = _csv(iface['address']);
    if (privateKey == null || addresses.isEmpty || addresses.any((v) => !_validCidr(v))) return null;
    final dns = _csv(iface['dns']);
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
    final fwmark = rawFwmark == null ? null : (rawFwmark.toLowerCase().startsWith('0x')
        ? int.tryParse(rawFwmark.substring(2), radix: 16)
        : int.tryParse(rawFwmark));
    if (iface.containsKey('fwmark') && (fwmark == null || fwmark < 0 || fwmark > 0xffffffff)) return null;
    final extensions = <String, int>{};
    for (final key in const ['jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4']) {
      if (iface[key] == null) continue;
      final n = int.tryParse(iface[key]!);
      if (n == null || n < 0 || n > 0xffffffff) return null;
      extensions[key] = n;
    }
    if (!amnezia && extensions.isNotEmpty) return null;
    if (amnezia && extensions.isEmpty) return null;
    if (extensions.containsKey('jmin') != extensions.containsKey('jmax')) return null;
    if (extensions.containsKey('jmin') && extensions['jmin']! > extensions['jmax']!) return null;
    if ((extensions['jc'] ?? 0) > 128 || (extensions['jmin'] ?? 0) > 1280 ||
        (extensions['jmax'] ?? 0) > 1280) return null;

    const peerKeys = <String>{
      'publickey','presharedkey','endpoint','allowedips','persistentkeepalive',
    };
    final peers = <Map<String, Object?>>[];
    for (final peer in peerSections) {
      if (peer.keys.any((key) => !peerKeys.contains(key))) return null;
      final publicKey = _decodeKey(peer['publickey']);
      final psk = peer['presharedkey'] == null ? null : _decodeKey(peer['presharedkey']);
      final endpoint = peer['endpoint'];
      final allowed = _csv(peer['allowedips']);
      final rawKeepalive = peer['persistentkeepalive'];
      final keepalive = rawKeepalive == null ? null : (rawKeepalive.toLowerCase() == 'off' ? 0 : int.tryParse(rawKeepalive));
      if (publicKey == null || (peer.containsKey('presharedkey') && psk == null) ||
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
      ..writeln('private_key=' + _hex(privateKey))
      ..writeln('replace_peers=true');
    if (listenPort != null) ipc.writeln('listen_port=' + listenPort.toString());
    for (final entry in extensions.entries) {
      ipc.writeln(entry.key + '=' + entry.value.toString());
    }
    for (final peer in peers) {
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
    return <String, Object?>{
      'format': 'king_amneziawg_profile_v1',
      'protocol': extensions.isEmpty ? 'wireguard' : 'amneziawg',
      'interface': <String, Object?>{
        'addresses': addresses, 'dns': dns, if (mtu != null) 'mtu': mtu,
        if (table != null) 'table': table, if (fwmark != null) 'fwmark': fwmark,
      },
      'ipc': ipc.toString(),
    };
  }

  static List<String> _csv(String? value) => value == null ? <String>[] :
      value.split(',').map((v) => v.trim()).where((v) => v.isNotEmpty).toList();
  static String? _decodeKey(String? value) {
    if (value == null) return null;
    try {
      final bytes = base64.decode(base64.normalize(value));
      return bytes.length == 32 ? base64Encode(bytes) : null;
    } catch (_) { return null; }
  }
  static String _hex(String key) => base64.decode(base64.normalize(key))
      .map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  static bool _validCidr(String value) {
    final parts = value.split('/');
    if (parts.length != 2) return false;
    final ip = InternetAddress.tryParse(parts[0]);
    final prefix = int.tryParse(parts[1]);
    return ip != null && prefix != null &&
        (ip.type == InternetAddressType.IPv4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128);
  }
  static bool _validHostname(String value) {
    final host = value.endsWith('.') ? value.substring(0, value.length - 1) : value;
    if (host.isEmpty || host.length > 253) return false;
    final labels = host.split('.');
    return labels.every((label) =>
        label.isNotEmpty &&
        label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?
    final match = RegExp(r'^(?:\[([0-9a-fA-F:]+)\]|([^\s:]+)):(\d+)$')
        .firstMatch(value);
    if (match == null) return false;
    final host = match.group(1) ?? match.group(2)!;
    final parsedAddress = InternetAddress.tryParse(host);
    final validHost = parsedAddress != null || _validHostname(host);
    final port = int.tryParse(match.group(3)!);
    return validHost && port != null && port > 0 && port <= 65535;
  }
}
)
            .hasMatch(label));
  }
  static bool _validEndpoint(String value) {
    final match = RegExp(r'^(?:\[([0-9a-fA-F:]+)\]|([^\s:]+)):(\d+)$')
        .firstMatch(value);
    if (match == null) return false;
    final host = match.group(1) ?? match.group(2)!;
    final parsedAddress = InternetAddress.tryParse(host);
    final validHost = parsedAddress != null || _validHostname(host);
    final port = int.tryParse(match.group(3)!);
    return validHost && port != null && port > 0 && port <= 65535;
  }
}
