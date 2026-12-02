import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'king_auto_switch.dart';
import 'king_proxy_sources.dart';

enum KingServerSourceKind {
  publicSubscription,
  generatedDirectory,
  providerProvisioning,
  manualEndpoint,
  offlineImport,
  localModule,
}

enum KingServerConfigFormat {
  xraySubscription,
  singBoxJson,
  mixedShareLinks,
  hysteria2Uri,
  shadowsocksUri,
  openVpnProfile,
  wireGuardConfig,
  amneziaWgConfig,
  openConnectEndpoint,
  socksOrHttpProxy,
  providerManaged,
  none,
}

enum KingOfflineImportKind {
  androidDocumentPicker,
  localFile,
  clipboardText,
  qrCode,
  manualShareLink,
  base64Subscription,
  singBoxJson,
  xrayJson,
  openVpnOvpn,
  wireGuardConf,
  amneziaWgConf,
  openConnectUrl,
  shadowsocksUri,
  providerProfile,
}

class KingEngineServerSource {
  const KingEngineServerSource({
    required this.id,
    required this.name,
    required this.url,
    required this.kind,
    required this.formats,
    required this.engineIds,
    this.updateCadence,
    this.notes = '',
  });

  final String id;
  final String name;
  final String url;
  final KingServerSourceKind kind;
  final Set<KingServerConfigFormat> formats;
  final Set<String> engineIds;
  /// Publisher-stated cadence; null means unknown, never inferred.
  final String? updateCadence;
  final String notes;
}

/// Converts only publisher-declared refresh cadence into a duration.
/// Unknown or malformed values stay unscheduled; no cadence is inferred.
class KingServerProfile {
  const KingServerProfile({required this.sourceId, required this.format, required this.raw});
  final String sourceId;
  final KingServerConfigFormat format;
  final String raw;
}

class KingServerSourceFailure {
  const KingServerSourceFailure({required this.sourceId, required this.message});
  final String sourceId;
  final String message;
}

class KingServerSourceSyncResult {
  const KingServerSourceSyncResult({required this.profiles, required this.failures});
  final List<KingServerProfile> profiles;
  final List<KingServerSourceFailure> failures;
}

class KingServerPayloadParser {
  List<KingServerProfile> parse({
    required String engineId,
    required String payload,
    String sourceId = 'manual',
  }) => _parse(engineId: engineId, payload: payload, sourceId: sourceId);

  List<KingServerProfile> _parse({
    required String engineId,
    required String payload,
    required String sourceId,
  }) {
    var text = payload.trim();
    if (text.isEmpty) return const [];
    text = _decodeBase64(text) ?? text;
    if (engineId == KingEngineId.hysteria2) {
      if (text.startsWith('{')) {
        return _parseSingBox(text, sourceId, allowedTypes: const {'hysteria2'});
      }
      return _parseLinks(text, sourceId, (uri) {
        if (!const {'hy2', 'hysteria2', 'hysteria'}.contains(uri.scheme)) return null;
        if (uri.host.isEmpty || uri.port < 1 || uri.port > 65535 || uri.userInfo.isEmpty) return null;
        return KingServerConfigFormat.hysteria2Uri;
      });
    }
    if (engineId == KingEngineId.singBox) {
      final jsonProfiles = _parseSingBox(text, sourceId);
      if (jsonProfiles.isNotEmpty) return jsonProfiles;
      return _parseLinks(text, sourceId, (uri) {
        if (uri.host.isEmpty || uri.port < 1 || uri.port > 65535) return null;
        if (const {'hy2', 'hysteria2', 'hysteria'}.contains(uri.scheme)) return KingServerConfigFormat.hysteria2Uri;
        if (uri.scheme == 'ss' || uri.scheme == 'shadowsocks') return KingServerConfigFormat.shadowsocksUri;
        if (const {'vless', 'vmess', 'trojan'}.contains(uri.scheme)) return KingServerConfigFormat.mixedShareLinks;
        return null;
      });
    }
    if (engineId == KingEngineId.openVpn) {
      if (RegExp(r'^\s*client\s*$', caseSensitive: false, multiLine: true).hasMatch(text) &&
          RegExp(r'^\s*remote\s+\S+\s+\d{1,5}\s*$', caseSensitive: false, multiLine: true).hasMatch(text) &&
          RegExp(r'^\s*proto\s+(udp|tcp)(4|6)?\s*$', caseSensitive: false, multiLine: true).hasMatch(text)) {
        return [KingServerProfile(sourceId: sourceId, format: KingServerConfigFormat.openVpnProfile, raw: text)];
      }
      return const [];
    }
    if (engineId == KingEngineId.wireGuard || engineId == KingEngineId.amneziaWg) {
      final link = Uri.tryParse(text);
      if (engineId == KingEngineId.wireGuard && link != null &&
          const {'wireguard', 'wg'}.contains(link.scheme)) {
        final profile = _parseWireGuardUri(text, sourceId);
        return profile == null ? const [] : [profile];
      }
      final profile = _parseWireGuard(text, sourceId);
      if (profile == null) return const [];
      if (engineId == KingEngineId.amneziaWg && profile.format != KingServerConfigFormat.amneziaWgConfig) return const [];
      return [profile];
    }
    if (engineId == KingEngineId.openConnect) {
      final uri = Uri.tryParse(text);
      if (uri != null && const {'https', 'http'}.contains(uri.scheme) && uri.host.isNotEmpty) {
        return [KingServerProfile(sourceId: sourceId, format: KingServerConfigFormat.openConnectEndpoint, raw: text)];
      }
      return const [];
    }
    if (engineId == KingEngineId.shroudly || engineId == KingEngineId.byeDpi || engineId == KingEngineId.powerTunnel) {
      return _parseLinks(text, sourceId, (uri) {
        if (const {'socks5', 'socks5h', 'socks4', 'http', 'https'}.contains(uri.scheme) &&
            uri.host.isNotEmpty && uri.port > 0 && uri.port <= 65535) {
          return KingServerConfigFormat.socksOrHttpProxy;
        }
        return null;
      });
    }
    return const [];
  }

  String? _decodeBase64(String value) {
    final compact = value.replaceAll(RegExp(r'\s+'), '');
    if (compact.length < 16 || !RegExp(r'^[A-Za-z0-9+/=_-]+$').hasMatch(compact)) return null;
    try {
      final normalized = compact.replaceAll('-', '+').replaceAll('_', '/');
      final decoded = utf8.decode(base64.decode(base64.normalize(normalized)), allowMalformed: false).trim();
      if (decoded.isEmpty || (!decoded.contains('://') && !decoded.contains('[Interface]') && !decoded.startsWith('{'))) return null;
      return decoded;
    } catch (_) {
      return null;
    }
  }

  List<KingServerProfile> _parseLinks(String text, String sourceId, KingServerConfigFormat? Function(Uri) classify) {
    final output = <KingServerProfile>[];
    final seen = <String>{};
    for (final rawLine in text.split(RegExp(r'[\r\n]+'))) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      final uri = Uri.tryParse(line);
      if (uri == null) continue;
      final format = classify(uri);
      if (format != null && seen.add(line)) {
        output.add(KingServerProfile(sourceId: sourceId, format: format, raw: line));
      }
    }
    return List.unmodifiable(output);
  }

  List<KingServerProfile> _parseSingBox(String text, String sourceId, {Set<String>? allowedTypes}) {
    try {
      final decoded = jsonDecode(text);
      if (decoded is! Map || decoded['outbounds'] is! List) return const [];
      final profiles = <KingServerProfile>[];
      for (final item in decoded['outbounds'] as List) {
        if (item is! Map) continue;
        final type = item['type']?.toString().toLowerCase();
        final server = item['server']?.toString().trim() ?? '';
        final portValue = item['server_port'];
        final port = portValue is int ? portValue : int.tryParse('$portValue');
        final endpointValid = server.isNotEmpty && port != null && port >= 1 && port <= 65535;
        if (type == 'wireguard') {
          final peers = item['peers'];
          if (peers is List && peers.isNotEmpty) {
            if (!_validSingBoxWireGuardPeers(peers)) continue;
          } else if (!endpointValid || (item['peer_public_key']?.toString().trim().isEmpty ?? true)) {
            continue;
          }
        } else if (!endpointValid) {
          continue;
        }
        if (!const {'hysteria2', 'shadowsocks', 'vless', 'vmess', 'trojan', 'tuic', 'wireguard', 'http', 'socks'}.contains(type)) continue;
        if (allowedTypes != null && !allowedTypes.contains(type)) continue;
        profiles.add(KingServerProfile(sourceId: sourceId, format: KingServerConfigFormat.singBoxJson, raw: jsonEncode(item)));
      }
      return List.unmodifiable(profiles);
    } catch (_) {
      return const [];
    }
  }

  bool _validSingBoxWireGuardPeers(List peers) {
    if (peers.isEmpty) return false;
    for (final item in peers) {
      if (item is! Map) return false;
      final server = item['server']?.toString().trim() ?? '';
      final portValue = item['server_port'];
      final port = portValue is int ? portValue : int.tryParse('$portValue');
      final publicKey = item['public_key']?.toString().trim() ?? '';
      final allowed = item['allowed_ips'];
      if (server.isEmpty || port == null || port < 1 || port > 65535 ||
          publicKey.isEmpty || allowed is! List || allowed.isEmpty ||
          allowed.any((entry) => entry is! String || !_validAllowedIps(entry))) {
        return false;
      }
    }
    return true;
  }

  KingServerProfile? _parseWireGuardUri(String text, String sourceId) {
    final uri = Uri.tryParse(text);
    if (uri == null || uri.host.isEmpty || !uri.hasPort ||
        uri.port < 1 || uri.port > 65535 || uri.userInfo.isEmpty) return null;
    final query = uri.queryParameters;
    final privateKey = uri.userInfo;
    final publicKey = query['publicKey'] ?? query['public_key'] ?? query['publickey'];
    final address = query['address'];
    final allowedIps = query['allowedIPs'] ?? query['allowed_ips'] ?? query['allowedips'];
    bool validKey(String? key) {
      if (key == null) return false;
      try { return base64.decode(key).length == 32; } catch (_) { return false; }
    }
    final endpointHost = uri.host.contains(':') ? '[${uri.host}]' : uri.host;
    if (!validKey(privateKey) || !validKey(publicKey) ||
        address == null || !_validAllowedIps(address) ||
        allowedIps == null || !_validAllowedIps(allowedIps) ||
        !_validEndpoint('$endpointHost:${uri.port}')) return null;
    final psk = query['presharedKey'] ?? query['preshared_key'] ?? query['psk'];
    if (psk != null && psk.isNotEmpty && !validKey(psk)) return null;
    final mtu = query['mtu'];
    if (mtu != null && (int.tryParse(mtu) == null ||
        int.parse(mtu) < 576 || int.parse(mtu) > 9000)) return null;
    final keepalive = query['persistentKeepalive'] ??
        query['persistent_keepalive'] ?? query['keepalive'];
    if (keepalive != null && (int.tryParse(keepalive) == null ||
        int.parse(keepalive) < 0 || int.parse(keepalive) > 65535)) return null;
    return KingServerProfile(sourceId: sourceId,
        format: KingServerConfigFormat.wireGuardConfig, raw: text);
  }

  KingServerProfile? _parseWireGuard(String text, String sourceId) {
    final normalized = text.replaceAll(r'\r\n', '\n').replaceAll(r'\n', '\n');
    if (!RegExp(r'^\s*\[Interface\]\s*$', caseSensitive: false, multiLine: true).hasMatch(normalized)) {
      return null;
    }
    final interfaceValues = <String, String>{};
    final peers = <Map<String, String>>[];
    Map<String, String>? currentPeer;
    var section = '';
    for (final rawLine in normalized.split('\n')) {
      final line = rawLine.split('#').first.trim();
      if (line.isEmpty) continue;
      final sectionMatch = RegExp(r'^\[(.+)\]$').firstMatch(line);
      if (sectionMatch != null) {
        section = sectionMatch.group(1)!.toLowerCase();
        currentPeer = section == 'peer' ? <String, String>{} : null;
        if (currentPeer != null) peers.add(currentPeer);
        continue;
      }
      final split = line.indexOf('=');
      if (split <= 0) continue;
      final key = line.substring(0, split).trim().toLowerCase();
      final value = line.substring(split + 1).trim();
      if (section == 'interface') interfaceValues[key] = value;
      if (section == 'peer' && currentPeer != null) currentPeer[key] = value;
    }
    if (peers.isEmpty) return null;
    bool validKey(String? key) {
      if (key == null) return false;
      try { return base64.decode(key).length == 32; } catch (_) { return false; }
    }
    if (!validKey(interfaceValues['privatekey']) ||
        interfaceValues['address'] == null ||
        !_validAllowedIps(interfaceValues['address']!)) return null;
    for (final peer in peers) {
      if (!validKey(peer['publickey']) ||
          peer['endpoint'] == null || !_validEndpoint(peer['endpoint']!) ||
          peer['allowedips'] == null || !_validAllowedIps(peer['allowedips']!)) {
        return null;
      }
    }
    final awg = RegExp(r'^\s*(S[1-4]|Jc|Jmin|Jmax|H[1-4]|I[1-5])\s*=',
        caseSensitive: false, multiLine: true).hasMatch(normalized);
    return KingServerProfile(sourceId: sourceId,
        format: awg ? KingServerConfigFormat.amneziaWgConfig : KingServerConfigFormat.wireGuardConfig,
        raw: text);
  }

  bool _validEndpoint(String value) {
    final uri = Uri.tryParse('udp://$value');
    return uri != null && uri.host.isNotEmpty && uri.port > 0 && uri.port <= 65535;
  }

  bool _validAllowedIps(String value) {
    for (final item in value.split(',')) {
      final parts = item.trim().split('/');
      if (parts.length != 2) return false;
      final prefix = int.tryParse(parts[1]);
      final address = InternetAddress.tryParse(parts[0]);
      if (address == null || prefix == null || prefix < 0 ||
          prefix > (address.type == InternetAddressType.IPv4 ? 32 : 128)) return false;
    }
    return value.trim().isNotEmpty;
  }
}

/// Rejects non-public destinations before a source request is opened.
/// This protects source refresh from literal private hosts and DNS names that
/// resolve to loopback, private, link-local, multicast, or reserved ranges.
class KingSourceAddressPolicy {
  static bool isPublic(InternetAddress address) {
    final b = address.rawAddress;
    if (address.type == InternetAddressType.IPv4) {
      final a = b[0], c = b[1], d = b[2];
      if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
      if (a == 100 && c >= 64 && c <= 127) return false;
      if (a == 169 && c == 254) return false;
      if (a == 172 && c >= 16 && c <= 31) return false;
      if (a == 192 && (c == 0 || c == 168)) return false;
      if (a == 192 && c == 0 && d == 2) return false;
      if (a == 198 && (c == 18 || c == 19 || (c == 51 && d == 100))) return false;
      if (a == 203 && c == 0 && d == 113) return false;
      return true;
    }
    if (b.length != 16) return false;
    final allZero = b.every((value) => value == 0);
    if (allZero || (b.take(15).every((value) => value == 0) && b[15] == 1)) return false;
    if (b[0] == 0xff || (b[0] & 0xfe) == 0xfc) return false;
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return false;
    if (b.take(10).every((value) => value == 0) && b[10] == 0xff && b[11] == 0xff) {
      return isPublic(InternetAddress.fromRawAddress(b.sublist(12)));
    }
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false;
    return true;
  }
}

class KingHttpSourceFetcher {
  KingHttpSourceFetcher({HttpClient? client}) : _client = client ?? HttpClient() {
    _client
      ..connectionTimeout = const Duration(seconds: 15)
      ..idleTimeout = const Duration(seconds: 10)
      // Do not let ambient proxy configuration bypass the address policy.
      ..findProxy = (_) => 'DIRECT';
    // Resolve and validate at the socket boundary, then connect to that exact
    // IP literal. HttpClient still performs TLS using the original URI host,
    // preserving SNI and certificate hostname verification while closing the
    // DNS-check / later-resolution rebinding window.
    _client.connectionFactory = (uri, proxyHost, proxyPort) async {
      if (proxyHost != null || proxyPort != null) {
        throw const FormatException('Proxy connections are not allowed for public source fetches');
      }
      final addresses = await _resolvePublicAddresses(uri);
      return Socket.startConnect(addresses.first.address, uri.port);
    };
  }
  final HttpClient _client;
  static const int _maxBytes = 2 * 1024 * 1024;
  static const Duration _requestTimeout = Duration(seconds: 20);
  static const Duration _bodyTimeout = Duration(seconds: 30);

  Future<List<InternetAddress>> _resolvePublicAddresses(Uri uri) async {
    if (uri.scheme != 'https' || uri.host.isEmpty || uri.userInfo.isNotEmpty ||
        uri.port != 443) {
      throw const FormatException('Only public HTTPS sources on port 443 are allowed');
    }
    final literal = InternetAddress.tryParse(uri.host);
    final addresses = literal == null
        ? await InternetAddress.lookup(uri.host).timeout(_requestTimeout)
        : <InternetAddress>[literal];
    if (addresses.isEmpty ||
        addresses.any((address) => !KingSourceAddressPolicy.isPublic(address))) {
      throw const FormatException('Source resolved to a non-public network address');
    }
    return addresses;
  }

  Future<void> _validateDestination(Uri uri) async {
    await _resolvePublicAddresses(uri);
  }

  Future<String> fetch(String url) async {
    final uri = Uri.tryParse(url);
    if (uri == null) throw const FormatException('Invalid source URL');
    await _validateDestination(uri);
    var effectiveUri = uri;
    late HttpClientResponse response;
    for (var redirectCount = 0;; redirectCount++) {
      await _validateDestination(effectiveUri);
      final request = await _client.getUrl(effectiveUri).timeout(_requestTimeout);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, '*/*');
      response = await request.close().timeout(
        _requestTimeout,
        onTimeout: () {
          request.abort(TimeoutException('Source request timed out'));
          throw TimeoutException('Source request timed out', _requestTimeout);
        },
      );
      final status = response.statusCode;
      final isRedirect = status == HttpStatus.movedPermanently ||
          status == HttpStatus.found || status == HttpStatus.seeOther ||
          status == HttpStatus.temporaryRedirect ||
          status == HttpStatus.permanentRedirect;
      if (!isRedirect) break;
      if (redirectCount >= 5) {
        await response.drain<void>().timeout(_bodyTimeout);
        throw const FormatException('Source exceeded the five-redirect safety limit');
      }
      final location = response.headers.value(HttpHeaders.locationHeader);
      await response.drain<void>().timeout(_bodyTimeout);
      if (location == null || location.trim().isEmpty) {
        throw const FormatException('Source redirect is missing a Location header');
      }
      final nextUri = effectiveUri.resolve(location);
      await _validateDestination(nextUri);
      effectiveUri = nextUri;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw HttpException('Source returned HTTP ' + response.statusCode.toString(), uri: effectiveUri);
    }
    final bytes = await response.fold<List<int>>(<int>[], (buffer, chunk) {
      if (buffer.length + chunk.length > _maxBytes) throw const FormatException('Source payload exceeds the 2 MiB safety limit');
      buffer.addAll(chunk);
      return buffer;
    }).timeout(_bodyTimeout);
    return utf8.decode(bytes, allowMalformed: false);
  }

  void close({bool force = false}) => _client.close(force: force);
}

class KingServerSourceSync {
  KingServerSourceSync({required Future<String> Function(String url) fetchText, KingServerPayloadParser? parser})
      : _fetchText = fetchText, _parser = parser ?? KingServerPayloadParser();
  final Future<String> Function(String url) _fetchText;
  final KingServerPayloadParser _parser;

  Future<List<KingServerProfile>> _parseOpenVpnDirectory(
      String payload, String sourceId) async {
    final decoded = jsonDecode(payload);
    if (decoded is! List) {
      throw const FormatException('OpenVPN directory response must be a JSON array');
    }
    final profiles = <KingServerProfile>[];
    final seen = <String>{};
    for (final entry in decoded) {
      if (entry is! Map) continue;
      final name = entry['name']?.toString() ?? '';
      final downloadUrl = entry['download_url']?.toString() ?? '';
      if (!name.toLowerCase().endsWith('.ovpn') || downloadUrl.isEmpty) continue;
      final uri = Uri.tryParse(downloadUrl);
      if (uri == null || uri.scheme != 'https' || uri.host.isEmpty ||
          uri.userInfo.isNotEmpty || uri.port != 443) {
        continue;
      }
      if (!seen.add(uri.toString())) continue;
      try {
        final profileText = await _fetchText(uri.toString());
        profiles.addAll(_parser.parse(
          engineId: KingEngineId.openVpn,
          payload: profileText,
          sourceId: sourceId,
        ));
      } catch (_) {
        // One stale or unavailable profile must not discard healthy siblings.
      }
    }
    return List.unmodifiable(profiles);
  }

  Future<KingServerSourceSyncResult> refresh(String engineId) async {
    final profiles = <KingServerProfile>[];
    final failures = <KingServerSourceFailure>[];
    final seenProfiles = <String>{};
    for (final source in KingEngineServerSourceCatalog.forEngine(engineId)) {
      try {
        final payload = await _fetchText(source.url);
        final parsed = engineId == KingEngineId.openVpn &&
                source.kind == KingServerSourceKind.generatedDirectory
            ? await _parseOpenVpnDirectory(payload, source.id)
            : _parser.parse(engineId: engineId,
                payload: payload, sourceId: source.id);
        final acceptsMixedLinks = source.formats.contains(KingServerConfigFormat.mixedShareLinks);
        for (final profile in parsed) {
          if (!acceptsMixedLinks && !source.formats.contains(profile.format)) continue;
          final fingerprint = profile.format.name + '|' + profile.raw;
          if (seenProfiles.add(fingerprint)) profiles.add(profile);
        }
      } catch (error) {
        failures.add(KingServerSourceFailure(sourceId: source.id, message: error.toString()));
      }
    }
    return KingServerSourceSyncResult(profiles: List.unmodifiable(profiles), failures: List.unmodifiable(failures));
  }
}

class KingServerSourceRefreshScheduler {
  KingServerSourceRefreshScheduler({required this.sync, required this.onResult});
  final KingServerSourceSync sync;
  final FutureOr<void> Function(KingServerSourceSyncResult result) onResult;
  final Map<String, Future<KingServerSourceSyncResult>> _inFlight = {};
  bool _disposed = false;

  static Duration? intervalForSource(KingEngineServerSource source) {
    final cadence = source.updateCadence?.trim().toLowerCase();
    if (cadence == null || cadence.isEmpty) return null;
    switch (cadence) {
      case 'hourly':
      case '1h': return const Duration(hours: 1);
      case 'daily':
      case '24h': return const Duration(days: 1);
      case 'weekly':
      case '7d': return const Duration(days: 7);
    }
    final match = RegExp(r'^([1-9][0-9]{0,5})(m|h|d)$').firstMatch(cadence);
    if (match == null) return null;
    final amount = int.tryParse(match.group(1)!);
    if (amount == null) return null;
    switch (match.group(2)) {
      case 'm': return amount <= 525600 ? Duration(minutes: amount) : null;
      case 'h': return amount <= 8760 ? Duration(hours: amount) : null;
      case 'd': return amount <= 365 ? Duration(days: amount) : null;
    }
    return null;
  }

  Future<KingServerSourceSyncResult> refreshNow(String engineId) {
    if (_disposed) return Future.error(StateError('Refresh scheduler is disposed'));
    final current = _inFlight[engineId];
    if (current != null) return current;
    late final Future<KingServerSourceSyncResult> tracked;
    tracked = sync.refresh(engineId).then((result) async {
      await onResult(result);
      return result;
    }).whenComplete(() {
      if (identical(_inFlight[engineId], tracked)) _inFlight.remove(engineId);
    });
    _inFlight[engineId] = tracked;
    return tracked;
  }

  void dispose() { _disposed = true; }
}

/// Protocol-aware sources. A source is never assigned to an engine merely
/// because its URL is reachable; its published formats must match.
class KingEngineServerSourceCatalog {
  static const List<KingEngineServerSource> online = [
    KingEngineServerSource(
      id: 'au1rxx_singbox',
      name: 'Au1rxx Free VPN Subscriptions',
      url: 'https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/singbox.json',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.singBoxJson},
      engineIds: {'sing_box', 'hysteria2', 'shadowsocks'},
      updateCadence: 'hourly',
      notes: 'Publisher reports hourly refresh and recent HTTP-over-proxy checks; nodes are third-party and untrusted.',
    ),
    KingEngineServerSource(
      id: 'parsabrg_mixed',
      name: 'Parsabrg Free Sub',
      url: 'https://parsabrg.github.io/free_sub/sub.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks},
      engineIds: {'xray', 'hysteria2', 'shadowsocks', 'sing_box'},
      notes: 'Publisher reports VLESS, VMess, Trojan, Shadowsocks, Hysteria2 and SOCKS5 links; refresh cadence not asserted here.',
    ),
    KingEngineServerSource(
      id: 'morpheusadam_hysteria2',
      name: 'morpheusadam v2ray-config',
      url: 'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/all.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks},
      engineIds: {'xray', 'hysteria2', 'shadowsocks', 'sing_box'},
      updateCadence: 'daily',
      notes: 'Mixed-protocol public feed; protocol must be parsed and filtered locally.',
    ),
    KingEngineServerSource(
      id: 'morpheusadam_shadowsocks',
      name: 'morpheusadam Shadowsocks feed',
      url: 'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/shadowsocks.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.shadowsocksUri},
      engineIds: {'shadowsocks', 'sing_box'},
      updateCadence: 'daily',
      notes: 'Only Shadowsocks-compatible entries should be retained by the parser.',
    ),
    KingEngineServerSource(
      id: 'auto_ovpn_directory',
      name: '9xN auto-ovpn',
      url: 'https://api.github.com/repos/9xN/auto-ovpn/contents/configs',
      kind: KingServerSourceKind.generatedDirectory,
      formats: {KingServerConfigFormat.openVpnProfile},
      engineIds: {'openvpn'},
      notes: 'Auto-generated public OpenVPN profile directory. Parse the GitHub contents API and fetch individual .ovpn files; server availability is not guaranteed.',
    ),
    KingEngineServerSource(
      id: '10dream_hysteria2', name: '10Dream HiN VPN Hysteria2',
      url: 'https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-HiN-VPN-hysteria2',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.hysteria2Uri}, engineIds: {'hysteria2'},
      notes: 'Protocol-specific public Hysteria2 feed; entries require end-to-end tunnel verification.',
    ),
    KingEngineServerSource(
      id: '10dream_hin_mix', name: '10Dream HiN VPN mixed',
      url: 'https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-HiN-VPN-mix',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed share links; protocol is parsed per entry.',
    ),
    KingEngineServerSource(
      id: '10ium_v2hub3_merged', name: '10ium V2Hub3 merged',
      url: 'https://raw.githubusercontent.com/10ium/V2Hub3/main/merged',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; only parsed supported entries are retained.',
    ),
    KingEngineServerSource(
      id: '10ium_v2raycollectorlite_mixed', name: '10ium V2rayCollectorLite mixed',
      url: 'https://raw.githubusercontent.com/10ium/V2rayCollectorLite/main/mixed_iran.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; protocol is determined from each share link.',
    ),
    KingEngineServerSource(
      id: '10ium_v2raycollector_mixed', name: '10ium V2rayCollector mixed',
      url: 'https://raw.githubusercontent.com/10ium/V2rayCollector/main/mixed_iran.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; protocol is determined from each share link.',
    ),
    KingEngineServerSource(
      id: 'solispirit_all', name: 'SoliSpirit all configs',
      url: 'https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed share links; every record is parsed and filtered by protocol.',
    ),
    KingEngineServerSource(
      id: 'peasoft_no_more_walls', name: 'Peasoft NoMoreWalls',
      url: 'https://raw.githubusercontent.com/peasoft/NoMoreWalls/refs/heads/master/list_raw.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; only parsed supported entries are retained.',
    ),
    KingEngineServerSource(
      id: 'fastnodes_wireguard', name: 'FastNodes WireGuard',
      url: 'https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/wireguard.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.wireGuardConfig}, engineIds: {'wireguard'},
      notes: 'Public WireGuard feed; profiles remain untrusted until configuration and real tunnel verification.',
    ),
  ];

  static const List<KingOfflineImportKind> offline = KingOfflineImportKind.values;

  static List<KingEngineServerSource> forEngine(String engineId) =>
      List.unmodifiable(online.where((source) => source.engineIds.contains(engineId)));

  static List<KingProxySource> xrayFeeds() => KingProxySourceCatalog.online;

  static List<KingEngineServerSource> forProtocol(String engineId) =>
      forEngine(engineId);

  static bool needsUserOrProviderServer(String engineId) => const {
    'nthlink', 'amneziawg', 'openconnect', 'wireguard',
  }.contains(engineId);

  static bool isLocalOnly(String engineId) => const {
    'shroudly', 'byedpi', 'powertunnel',
  }.contains(engineId);
}
).firstMatch(line);
      if (sectionMatch != null) {
        section = sectionMatch.group(1)!.toLowerCase();
        currentPeer = section == 'peer' ? <String, String>{} : null;
        if (currentPeer != null) peers.add(currentPeer);
        continue;
      }
      final split = line.indexOf('=');
      if (split <= 0) continue;
      final key = line.substring(0, split).trim().toLowerCase();
      final value = line.substring(split + 1).trim();
      if (section == 'interface') interfaceValues[key] = value;
      if (section == 'peer') currentPeer?[key] = value;
    }
    if (peers.isEmpty) return null;
    bool validKey(String? key) {
      if (key == null) return false;
      try { return base64.decode(key).length == 32; } catch (_) { return false; }
    }
    if (!validKey(interfaceValues['privatekey']) ||
        interfaceValues['address'] == null ||
        !_validAllowedIps(interfaceValues['address']!)) return null;
    for (final peer in peers) {
      if (!validKey(peer['publickey']) ||
          peer['endpoint'] == null || !_validEndpoint(peer['endpoint']!) ||
          peer['allowedips'] == null || !_validAllowedIps(peer['allowedips']!)) {
        return null;
      }
    }
    final awg = RegExp(r'^\s*(S[1-4]|Jc|Jmin|Jmax|H[1-4]|I1)\s*=',
        caseSensitive: false, multiLine: true).hasMatch(normalized);
    return KingServerProfile(sourceId: sourceId,
        format: awg ? KingServerConfigFormat.amneziaWgConfig : KingServerConfigFormat.wireGuardConfig,
        raw: text);
  }

  bool _validEndpoint(String value) {
    final uri = Uri.tryParse('udp://$value');
    return uri != null && uri.host.isNotEmpty && uri.port > 0 && uri.port <= 65535;
  }

  bool _validAllowedIps(String value) {
    for (final item in value.split(',')) {
      final parts = item.trim().split('/');
      if (parts.length != 2) return false;
      final prefix = int.tryParse(parts[1]);
      final address = InternetAddress.tryParse(parts[0]);
      if (address == null || prefix == null || prefix < 0 ||
          prefix > (address.type == InternetAddressType.IPv4 ? 32 : 128)) return false;
    }
    return value.trim().isNotEmpty;
  }
}

/// Rejects non-public destinations before a source request is opened.
/// This protects source refresh from literal private hosts and DNS names that
/// resolve to loopback, private, link-local, multicast, or reserved ranges.
class KingSourceAddressPolicy {
  static bool isPublic(InternetAddress address) {
    final b = address.rawAddress;
    if (address.type == InternetAddressType.IPv4) {
      final a = b[0], c = b[1], d = b[2];
      if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
      if (a == 100 && c >= 64 && c <= 127) return false;
      if (a == 169 && c == 254) return false;
      if (a == 172 && c >= 16 && c <= 31) return false;
      if (a == 192 && (c == 0 || c == 168)) return false;
      if (a == 192 && c == 0 && d == 2) return false;
      if (a == 198 && (c == 18 || c == 19 || (c == 51 && d == 100))) return false;
      if (a == 203 && c == 0 && d == 113) return false;
      return true;
    }
    if (b.length != 16) return false;
    final allZero = b.every((value) => value == 0);
    if (allZero || (b.take(15).every((value) => value == 0) && b[15] == 1)) return false;
    if (b[0] == 0xff || (b[0] & 0xfe) == 0xfc) return false;
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return false;
    if (b.take(10).every((value) => value == 0) && b[10] == 0xff && b[11] == 0xff) {
      return isPublic(InternetAddress.fromRawAddress(b.sublist(12)));
    }
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false;
    return true;
  }
}

class KingHttpSourceFetcher {
  KingHttpSourceFetcher({HttpClient? client}) : _client = client ?? HttpClient() {
    _client
      ..connectionTimeout = const Duration(seconds: 15)
      ..idleTimeout = const Duration(seconds: 10)
      // Do not let ambient proxy configuration bypass the address policy.
      ..findProxy = (_) => 'DIRECT';
    // Resolve and validate at the socket boundary, then connect to that exact
    // IP literal. HttpClient still performs TLS using the original URI host,
    // preserving SNI and certificate hostname verification while closing the
    // DNS-check / later-resolution rebinding window.
    _client.connectionFactory = (uri, proxyHost, proxyPort) async {
      if (proxyHost != null || proxyPort != null) {
        throw const FormatException('Proxy connections are not allowed for public source fetches');
      }
      final addresses = await _resolvePublicAddresses(uri);
      return Socket.startConnect(addresses.first.address, uri.port);
    };
  }
  final HttpClient _client;
  static const int _maxBytes = 2 * 1024 * 1024;
  static const Duration _requestTimeout = Duration(seconds: 20);
  static const Duration _bodyTimeout = Duration(seconds: 30);

  Future<List<InternetAddress>> _resolvePublicAddresses(Uri uri) async {
    if (uri.scheme != 'https' || uri.host.isEmpty || uri.userInfo.isNotEmpty ||
        uri.port != 443) {
      throw const FormatException('Only public HTTPS sources on port 443 are allowed');
    }
    final literal = InternetAddress.tryParse(uri.host);
    final addresses = literal == null
        ? await InternetAddress.lookup(uri.host).timeout(_requestTimeout)
        : <InternetAddress>[literal];
    if (addresses.isEmpty ||
        addresses.any((address) => !KingSourceAddressPolicy.isPublic(address))) {
      throw const FormatException('Source resolved to a non-public network address');
    }
    return addresses;
  }

  Future<void> _validateDestination(Uri uri) async {
    await _resolvePublicAddresses(uri);
  }

  Future<String> fetch(String url) async {
    final uri = Uri.tryParse(url);
    if (uri == null) throw const FormatException('Invalid source URL');
    await _validateDestination(uri);
    var effectiveUri = uri;
    late HttpClientResponse response;
    for (var redirectCount = 0;; redirectCount++) {
      await _validateDestination(effectiveUri);
      final request = await _client.getUrl(effectiveUri).timeout(_requestTimeout);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, '*/*');
      response = await request.close().timeout(
        _requestTimeout,
        onTimeout: () {
          request.abort(TimeoutException('Source request timed out'));
          throw TimeoutException('Source request timed out', _requestTimeout);
        },
      );
      final status = response.statusCode;
      final isRedirect = status == HttpStatus.movedPermanently ||
          status == HttpStatus.found || status == HttpStatus.seeOther ||
          status == HttpStatus.temporaryRedirect ||
          status == HttpStatus.permanentRedirect;
      if (!isRedirect) break;
      if (redirectCount >= 5) {
        await response.drain<void>().timeout(_bodyTimeout);
        throw const FormatException('Source exceeded the five-redirect safety limit');
      }
      final location = response.headers.value(HttpHeaders.locationHeader);
      await response.drain<void>().timeout(_bodyTimeout);
      if (location == null || location.trim().isEmpty) {
        throw const FormatException('Source redirect is missing a Location header');
      }
      final nextUri = effectiveUri.resolve(location);
      await _validateDestination(nextUri);
      effectiveUri = nextUri;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw HttpException('Source returned HTTP ' + response.statusCode.toString(), uri: effectiveUri);
    }
    final bytes = await response.fold<List<int>>(<int>[], (buffer, chunk) {
      if (buffer.length + chunk.length > _maxBytes) throw const FormatException('Source payload exceeds the 2 MiB safety limit');
      buffer.addAll(chunk);
      return buffer;
    }).timeout(_bodyTimeout);
    return utf8.decode(bytes, allowMalformed: false);
  }

  void close({bool force = false}) => _client.close(force: force);
}

class KingServerSourceSync {
  KingServerSourceSync({required Future<String> Function(String url) fetchText, KingServerPayloadParser? parser})
      : _fetchText = fetchText, _parser = parser ?? KingServerPayloadParser();
  final Future<String> Function(String url) _fetchText;
  final KingServerPayloadParser _parser;

  Future<List<KingServerProfile>> _parseOpenVpnDirectory(
      String payload, String sourceId) async {
    final decoded = jsonDecode(payload);
    if (decoded is! List) {
      throw const FormatException('OpenVPN directory response must be a JSON array');
    }
    final profiles = <KingServerProfile>[];
    final seen = <String>{};
    for (final entry in decoded) {
      if (entry is! Map) continue;
      final name = entry['name']?.toString() ?? '';
      final downloadUrl = entry['download_url']?.toString() ?? '';
      if (!name.toLowerCase().endsWith('.ovpn') || downloadUrl.isEmpty) continue;
      final uri = Uri.tryParse(downloadUrl);
      if (uri == null || uri.scheme != 'https' || uri.host.isEmpty ||
          uri.userInfo.isNotEmpty || uri.port != 443) {
        continue;
      }
      if (!seen.add(uri.toString())) continue;
      try {
        final profileText = await _fetchText(uri.toString());
        profiles.addAll(_parser.parse(
          engineId: KingEngineId.openVpn,
          payload: profileText,
          sourceId: sourceId,
        ));
      } catch (_) {
        // One stale or unavailable profile must not discard healthy siblings.
      }
    }
    return List.unmodifiable(profiles);
  }

  Future<KingServerSourceSyncResult> refresh(String engineId) async {
    final profiles = <KingServerProfile>[];
    final failures = <KingServerSourceFailure>[];
    final seenProfiles = <String>{};
    for (final source in KingEngineServerSourceCatalog.forEngine(engineId)) {
      try {
        final payload = await _fetchText(source.url);
        final parsed = engineId == KingEngineId.openVpn &&
                source.kind == KingServerSourceKind.generatedDirectory
            ? await _parseOpenVpnDirectory(payload, source.id)
            : _parser.parse(engineId: engineId,
                payload: payload, sourceId: source.id);
        final acceptsMixedLinks = source.formats.contains(KingServerConfigFormat.mixedShareLinks);
        for (final profile in parsed) {
          if (!acceptsMixedLinks && !source.formats.contains(profile.format)) continue;
          final fingerprint = profile.format.name + '|' + profile.raw;
          if (seenProfiles.add(fingerprint)) profiles.add(profile);
        }
      } catch (error) {
        failures.add(KingServerSourceFailure(sourceId: source.id, message: error.toString()));
      }
    }
    return KingServerSourceSyncResult(profiles: List.unmodifiable(profiles), failures: List.unmodifiable(failures));
  }
}

class KingServerSourceRefreshScheduler {
  KingServerSourceRefreshScheduler({required this.sync, required this.onResult});
  final KingServerSourceSync sync;
  final FutureOr<void> Function(KingServerSourceSyncResult result) onResult;
  final Map<String, Future<KingServerSourceSyncResult>> _inFlight = {};
  bool _disposed = false;

  static Duration? intervalForSource(KingEngineServerSource source) {
    final cadence = source.updateCadence?.trim().toLowerCase();
    if (cadence == null || cadence.isEmpty) return null;
    switch (cadence) {
      case 'hourly':
      case '1h': return const Duration(hours: 1);
      case 'daily':
      case '24h': return const Duration(days: 1);
      case 'weekly':
      case '7d': return const Duration(days: 7);
    }
    final match = RegExp(r'^([1-9][0-9]{0,5})(m|h|d)$').firstMatch(cadence);
    if (match == null) return null;
    final amount = int.tryParse(match.group(1)!);
    if (amount == null) return null;
    switch (match.group(2)) {
      case 'm': return amount <= 525600 ? Duration(minutes: amount) : null;
      case 'h': return amount <= 8760 ? Duration(hours: amount) : null;
      case 'd': return amount <= 365 ? Duration(days: amount) : null;
    }
    return null;
  }

  Future<KingServerSourceSyncResult> refreshNow(String engineId) {
    if (_disposed) return Future.error(StateError('Refresh scheduler is disposed'));
    final current = _inFlight[engineId];
    if (current != null) return current;
    late final Future<KingServerSourceSyncResult> tracked;
    tracked = sync.refresh(engineId).then((result) async {
      await onResult(result);
      return result;
    }).whenComplete(() {
      if (identical(_inFlight[engineId], tracked)) _inFlight.remove(engineId);
    });
    _inFlight[engineId] = tracked;
    return tracked;
  }

  void dispose() { _disposed = true; }
}

/// Protocol-aware sources. A source is never assigned to an engine merely
/// because its URL is reachable; its published formats must match.
class KingEngineServerSourceCatalog {
  static const List<KingEngineServerSource> online = [
    KingEngineServerSource(
      id: 'au1rxx_singbox',
      name: 'Au1rxx Free VPN Subscriptions',
      url: 'https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/singbox.json',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.singBoxJson},
      engineIds: {'sing_box', 'hysteria2', 'shadowsocks'},
      updateCadence: 'hourly',
      notes: 'Publisher reports hourly refresh and recent HTTP-over-proxy checks; nodes are third-party and untrusted.',
    ),
    KingEngineServerSource(
      id: 'parsabrg_mixed',
      name: 'Parsabrg Free Sub',
      url: 'https://parsabrg.github.io/free_sub/sub.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks},
      engineIds: {'xray', 'hysteria2', 'shadowsocks', 'sing_box'},
      notes: 'Publisher reports VLESS, VMess, Trojan, Shadowsocks, Hysteria2 and SOCKS5 links; refresh cadence not asserted here.',
    ),
    KingEngineServerSource(
      id: 'morpheusadam_hysteria2',
      name: 'morpheusadam v2ray-config',
      url: 'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/all.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks},
      engineIds: {'xray', 'hysteria2', 'shadowsocks', 'sing_box'},
      updateCadence: 'daily',
      notes: 'Mixed-protocol public feed; protocol must be parsed and filtered locally.',
    ),
    KingEngineServerSource(
      id: 'morpheusadam_shadowsocks',
      name: 'morpheusadam Shadowsocks feed',
      url: 'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/shadowsocks.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.shadowsocksUri},
      engineIds: {'shadowsocks', 'sing_box'},
      updateCadence: 'daily',
      notes: 'Only Shadowsocks-compatible entries should be retained by the parser.',
    ),
    KingEngineServerSource(
      id: 'auto_ovpn_directory',
      name: '9xN auto-ovpn',
      url: 'https://api.github.com/repos/9xN/auto-ovpn/contents/configs',
      kind: KingServerSourceKind.generatedDirectory,
      formats: {KingServerConfigFormat.openVpnProfile},
      engineIds: {'openvpn'},
      notes: 'Auto-generated public OpenVPN profile directory. Parse the GitHub contents API and fetch individual .ovpn files; server availability is not guaranteed.',
    ),
    KingEngineServerSource(
      id: '10dream_hysteria2', name: '10Dream HiN VPN Hysteria2',
      url: 'https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-HiN-VPN-hysteria2',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.hysteria2Uri}, engineIds: {'hysteria2'},
      notes: 'Protocol-specific public Hysteria2 feed; entries require end-to-end tunnel verification.',
    ),
    KingEngineServerSource(
      id: '10dream_hin_mix', name: '10Dream HiN VPN mixed',
      url: 'https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-HiN-VPN-mix',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed share links; protocol is parsed per entry.',
    ),
    KingEngineServerSource(
      id: '10ium_v2hub3_merged', name: '10ium V2Hub3 merged',
      url: 'https://raw.githubusercontent.com/10ium/V2Hub3/main/merged',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; only parsed supported entries are retained.',
    ),
    KingEngineServerSource(
      id: '10ium_v2raycollectorlite_mixed', name: '10ium V2rayCollectorLite mixed',
      url: 'https://raw.githubusercontent.com/10ium/V2rayCollectorLite/main/mixed_iran.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; protocol is determined from each share link.',
    ),
    KingEngineServerSource(
      id: '10ium_v2raycollector_mixed', name: '10ium V2rayCollector mixed',
      url: 'https://raw.githubusercontent.com/10ium/V2rayCollector/main/mixed_iran.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; protocol is determined from each share link.',
    ),
    KingEngineServerSource(
      id: 'solispirit_all', name: 'SoliSpirit all configs',
      url: 'https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed share links; every record is parsed and filtered by protocol.',
    ),
    KingEngineServerSource(
      id: 'peasoft_no_more_walls', name: 'Peasoft NoMoreWalls',
      url: 'https://raw.githubusercontent.com/peasoft/NoMoreWalls/refs/heads/master/list_raw.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.mixedShareLinks}, engineIds: {'sing_box'},
      notes: 'Mixed public feed; only parsed supported entries are retained.',
    ),
    KingEngineServerSource(
      id: 'fastnodes_wireguard', name: 'FastNodes WireGuard',
      url: 'https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/wireguard.txt',
      kind: KingServerSourceKind.publicSubscription,
      formats: {KingServerConfigFormat.wireGuardConfig}, engineIds: {'wireguard'},
      notes: 'Public WireGuard feed; profiles remain untrusted until configuration and real tunnel verification.',
    ),
  ];

  static const List<KingOfflineImportKind> offline = KingOfflineImportKind.values;

  static List<KingEngineServerSource> forEngine(String engineId) =>
      List.unmodifiable(online.where((source) => source.engineIds.contains(engineId)));

  static List<KingProxySource> xrayFeeds() => KingProxySourceCatalog.online;

  static List<KingEngineServerSource> forProtocol(String engineId) =>
      forEngine(engineId);

  static bool needsUserOrProviderServer(String engineId) => const {
    'nthlink', 'amneziawg', 'openconnect', 'wireguard',
  }.contains(engineId);

  static bool isLocalOnly(String engineId) => const {
    'shroudly', 'byedpi', 'powertunnel',
  }.contains(engineId);
}
