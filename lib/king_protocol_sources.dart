import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'king_protocol_adapters.dart';
import 'king_wireguard_profile.dart';

enum KingServerSourceKind { publicSubscription, providerManaged }
enum KingServerConfigFormat {
  xrayUri,
  hysteria2Uri,
  singBoxJson,
  shadowsocksUri,
  wireGuardConfig,
  amneziaWgConfig,
  openConnectEndpoint,
  socksOrHttpProxy,
}
enum KingOfflineImportKind {
  androidDocumentPicker,
  localFile,
  clipboardText,
  qrCode,
  amneziaWgConf,
  wireGuardConf,
  openConnectUrl,
  shadowsocksUri,
}

class KingProtocolServerSource {
  const KingProtocolServerSource({
    required this.id,
    required this.name,
    required this.url,
    required this.kind,
    required this.formats,
    required this.adapterIds,
    this.updateCadence,
  });
  final String id, name, url;
  final KingServerSourceKind kind;
  final Set<KingServerConfigFormat> formats;
  final Set<String> adapterIds;
  final String? updateCadence;
}

class KingServerProfile {
  const KingServerProfile({
    required this.raw,
    required this.format,
    this.sourceId,
  });
  final String raw;
  final KingServerConfigFormat format;
  final String? sourceId;
}

class KingServerSourceFailure {
  const KingServerSourceFailure({required this.sourceId, required this.message});
  final String sourceId, message;
}

class KingServerSourceRefreshResult {
  const KingServerSourceRefreshResult({required this.profiles, required this.failures});
  final List<KingServerProfile> profiles;
  final List<KingServerSourceFailure> failures;
}

class KingProtocolServerSourceCatalog {
  static const List<String> _xrayUrls = <String>[
    'https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/vless_configs.txt',
    'https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/vmess_configs.txt',
    'https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/trojan_configs.txt',
    'https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/ss_configs.txt',
    'https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/all_extracted_configs.txt',
    'https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha-All-Type.txt',
    'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt',
    'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs.txt',
    'https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt',
    'https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt',
    'https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt',
    'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt',
    'https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vless.txt',
    'https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vmess.txt',
    'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt',
    'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt',
    'https://raw.githubusercontent.com/HosseinKoofi/GO_V2rayCollector/main/mixed_iran.txt',
    'https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/mixed_iran.txt',
    'https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless',
    'https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vmess',
    'https://raw.githubusercontent.com/3inker/v2ray-subscription/main/subs/all_not_ru.txt',
    'https://raw.githubusercontent.com/3inker/v2ray-subscription/main/subs/all_ru.txt',
    'https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub',
    'https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt',
    'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt',
    'https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/sub_merge.txt',
    'https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/sub_merge_base64.txt',
    'https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/sub_merge_raw.txt',
    'https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt',
    'https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt',
    'https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_base64.txt',
    'https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub',
    'https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub/all',
    'https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/ndoe.txt',
    'https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/clashmeta.yaml',
    'https://raw.githubusercontent.com/ts-sf/fly/main/v2',
    'https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2',
    'https://raw.githubusercontent.com/learnhard-cn/free_proxy_ss/main/v2ray.txt',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/v2',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/v2ray',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/ss',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/trojan',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vmess',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/hysteria2',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/tuic',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/socks',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/http',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/ss2022',
    'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/trojan-go',
  ];

  static List<KingProtocolServerSource> xrayFeeds() => List<KingProtocolServerSource>.unmodifiable(
    List<KingProtocolServerSource>.generate(_xrayUrls.length, (index) => KingProtocolServerSource(
      id: 'xray-public-${index + 1}',
      name: 'Xray public feed ${index + 1}',
      url: _xrayUrls[index],
      kind: KingServerSourceKind.publicSubscription,
      formats: const {
        KingServerConfigFormat.xrayUri,
        KingServerConfigFormat.hysteria2Uri,
        KingServerConfigFormat.shadowsocksUri,
      },
      adapterIds: const {
        KingProtocolAdapterId.xray,
        KingProtocolAdapterId.hysteria2,
        KingProtocolAdapterId.shadowsocks,
      },
    )),
  );

  static final List<KingProtocolServerSource> _sources = <KingProtocolServerSource>[
    ...List<KingProtocolServerSource>.generate(4, (i) => KingProtocolServerSource(
      id: 'hysteria2-${i + 1}',
      name: 'Hysteria 2 source ${i + 1}',
      url: i == 0
          ? 'https://raw.githubusercontent.com/10dream/vpn-configs/main/hysteria2.txt'
          : _xrayUrls[35 + i],
      kind: KingServerSourceKind.publicSubscription,
      formats: const {KingServerConfigFormat.hysteria2Uri},
      adapterIds: const {KingProtocolAdapterId.hysteria2},
      updateCadence: 'hourly',
    )),
    ...List<KingProtocolServerSource>.generate(10, (i) => KingProtocolServerSource(
      id: 'singbox-${i + 1}',
      name: 'sing-box source ${i + 1}',
      url: _xrayUrls[25 + i],
      kind: KingServerSourceKind.publicSubscription,
      formats: const {KingServerConfigFormat.singBoxJson},
      adapterIds: const {KingProtocolAdapterId.singBox},
      updateCadence: 'hourly',
    )),
    ...List<KingProtocolServerSource>.generate(4, (i) => KingProtocolServerSource(
      id: 'shadowsocks-${i + 1}',
      name: 'Shadowsocks source ${i + 1}',
      url: _xrayUrls[25 + i],
      kind: KingServerSourceKind.publicSubscription,
      formats: const {KingServerConfigFormat.shadowsocksUri},
      adapterIds: const {KingProtocolAdapterId.shadowsocks},
      updateCadence: 'hourly',
    )),
    KingProtocolServerSource(
      id: 'wireguard-provider',
      name: 'WireGuard provider feed',
      url: 'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/wireguard',
      kind: KingServerSourceKind.publicSubscription,
      formats: const {KingServerConfigFormat.wireGuardConfig},
      adapterIds: const {KingProtocolAdapterId.wireGuard},
      updateCadence: 'hourly',
    ),
  ];

  static List<KingProtocolServerSource> get all => List.unmodifiable([...xrayFeeds(), ..._sources]);
  static List<KingProtocolServerSource> forAdapter(String adapterId) {
    // Shared public feeds can carry multiple wire formats. Include them for
    // every adapter explicitly declared by the feed, rather than treating the
    // legacy Xray list as Xray-exclusive. Keep adapter-specific feeds alongside
    // the shared catalog and preserve deterministic ordering.
    final shared = xrayFeeds().where(
      (source) => source.adapterIds.contains(adapterId),
    );
    final dedicated = _sources.where(
      (source) => source.adapterIds.contains(adapterId),
    );
    return List<KingProtocolServerSource>.unmodifiable([
      ...shared,
      ...dedicated,
    ]);
  }

  static List<KingOfflineImportKind> get offline => const [
    KingOfflineImportKind.androidDocumentPicker,
    KingOfflineImportKind.localFile,
    KingOfflineImportKind.clipboardText,
    KingOfflineImportKind.qrCode,
    KingOfflineImportKind.amneziaWgConf,
    KingOfflineImportKind.wireGuardConf,
    KingOfflineImportKind.openConnectUrl,
    KingOfflineImportKind.shadowsocksUri,
  ];

  static bool needsUserOrProviderServer(String adapterId) =>
      adapterId == KingProtocolAdapterId.nthLink;
  static bool isLocalOnly(String adapterId) =>
      KingProtocolAdapterId.localTransportIds.contains(adapterId);
}

class KingServerPayloadParser {
  const KingServerPayloadParser();

  List<KingServerProfile> parse({
    required String adapterId,
    required String payload,
    String? sourceId,
  }) {
    if (payload.isEmpty || payload.length > 1024 * 1024) return const [];
    var text = payload.trim().replaceAll(r'\n', '\n').replaceAll(r'\r', '\r');
    if (text.isEmpty || text.length > 1024 * 1024) return const [];
    final direct = _parseText(adapterId, text, sourceId);
    if (direct.isNotEmpty) return direct;
    if (!text.contains('://') && !text.startsWith('{') && !text.startsWith('[')) {
      final compact = text.replaceAll(RegExp(r'\s+'), '');
      try {
        final bytes = base64.decode(base64.normalize(compact));
        final decoded = utf8.decode(bytes);
        if (decoded.length <= 1024 * 1024) {
          final normalized = decoded.trim()
              .replaceAll(r'\n', '\n')
              .replaceAll(r'\r', '\r');
          return _parseText(adapterId, normalized, sourceId);
        }
      } catch (_) {
        try {
          final bytes = base64Url.decode(base64Url.normalize(compact));
          final decoded = utf8.decode(bytes);
          if (decoded.length <= 1024 * 1024) {
            final normalized = decoded.trim()
                .replaceAll(r'\n', '\n')
                .replaceAll(r'\r', '\r');
            return _parseText(adapterId, normalized, sourceId);
          }
        } catch (_) {
          // Invalid base64/UTF-8 is not a profile and must not escape parsing.
        }
      }
    }
    return const [];
  }

  List<KingServerProfile> _parseText(String adapterId, String text, String? sourceId) {
    final out = <KingServerProfile>[];
    // Profile formats are multi-line documents. Validate the complete payload
    // before splitting feed lines; otherwise WireGuard sections are
    // fragmented and can never satisfy their structural validators.
    if (adapterId == KingProtocolAdapterId.wireGuard) {
      if (_validWireGuard(text)) {
        return <KingServerProfile>[
          KingServerProfile(raw: text.trim(), format: KingServerConfigFormat.wireGuardConfig, sourceId: sourceId),
        ];
      }
      final documents = _splitWireGuardDocuments(text, sourceId, amnezia: false);
      if (documents.isNotEmpty) return documents;
    }
    if (adapterId == KingProtocolAdapterId.amneziaWg) {
      if (_validWireGuard(text, amnezia: true)) {
        return <KingServerProfile>[
          KingServerProfile(raw: text.trim(), format: KingServerConfigFormat.amneziaWgConfig, sourceId: sourceId),
        ];
      }
      final documents = _splitWireGuardDocuments(text, sourceId, amnezia: true);
      if (documents.isNotEmpty) return documents;
    }
    final seen = <String>{};
    for (final line in text.split(RegExp(r'[\r\n]+'))) {
      final value = line.trim();
      if (value.isEmpty || !seen.add(value)) continue;
      if (adapterId == KingProtocolAdapterId.hysteria2 &&
          _validUri(value, const {'hy2', 'hysteria2'}, requireUserInfo: true)) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.hysteria2Uri, sourceId: sourceId));
      } else if (adapterId == KingProtocolAdapterId.singBox) {
        final parsed = _parseSingBox(value, sourceId);
        if (parsed != null) out.add(parsed);
      } else if (adapterId == KingProtocolAdapterId.shadowsocks &&
          _validUri(value, const {'ss'}, requireUserInfo: true)) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.shadowsocksUri, sourceId: sourceId));
      } else if (adapterId == KingProtocolAdapterId.wireGuard && _validWireGuard(value)) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.wireGuardConfig, sourceId: sourceId));
      } else if (adapterId == KingProtocolAdapterId.amneziaWg && _validWireGuard(value, amnezia: true)) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.amneziaWgConfig, sourceId: sourceId));
      } else if (adapterId == KingProtocolAdapterId.openConnect && _validHttpsEndpoint(value)) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.openConnectEndpoint, sourceId: sourceId));
      } else if (adapterId == KingProtocolAdapterId.shroudly && _validProxy(value)) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.socksOrHttpProxy, sourceId: sourceId));
      } else if (adapterId == KingProtocolAdapterId.xray &&
          _validUri(value, const {'vless','vmess','trojan','ss','socks','http'})) {
        out.add(KingServerProfile(raw: value, format: KingServerConfigFormat.xrayUri, sourceId: sourceId));
      }
    }
    return List.unmodifiable(out);
  }

  List<KingServerProfile> _splitWireGuardDocuments(
    String text,
    String? sourceId, {
    required bool amnezia,
  }) {
    // A subscription may contain several concatenated .conf profiles. Keep
    // leading Peer sections with the first Interface (the canonical parser
    // accepts legal section reordering), then split only when a later
    // Interface starts a new profile. Invalid documents do not poison valid
    // neighboring entries from the same feed.
    final documents = <String>[];
    var current = StringBuffer();
    var sawInterface = false;
    for (final line in text.split(RegExp(r'\r?\n'))) {
      final isInterface = line.trim().toLowerCase() == '[interface]';
      if (isInterface && sawInterface) {
        documents.add(current.toString());
        current = StringBuffer();
        sawInterface = false;
      }
      current.writeln(line);
      if (isInterface) sawInterface = true;
    }
    if (current.isNotEmpty) documents.add(current.toString());

    final format = amnezia
        ? KingServerConfigFormat.amneziaWgConfig
        : KingServerConfigFormat.wireGuardConfig;
    final profiles = <KingServerProfile>[];
    final seen = <String>{};
    for (final document in documents) {
      final normalized = document.trim();
      if (normalized.isEmpty || normalized.length > 1024 * 1024 ||
          !seen.add(normalized) ||
          !_validWireGuard(normalized, amnezia: amnezia)) {
        continue;
      }
      profiles.add(KingServerProfile(
        raw: normalized,
        format: format,
        sourceId: sourceId,
      ));
    }
    return List<KingServerProfile>.unmodifiable(profiles);
  }

  KingServerProfile? _parseSingBox(String value, String? sourceId) {
    if (!value.startsWith('{')) return null;
    try {
      final decoded = jsonDecode(value);
      if (decoded is! Map || decoded['outbounds'] is! List) return null;
      final outbounds = decoded['outbounds'] as List;
      final valid = outbounds.any((item) {
        if (item is! Map) return false;
        final server = item['server'];
        final port = item['server_port'];
        final type = item['type']?.toString();
        return server is String && server.trim().isNotEmpty &&
            port is int && port > 0 && port <= 65535 &&
            type != null && type.isNotEmpty;
      });
      return valid ? KingServerProfile(raw: value, format: KingServerConfigFormat.singBoxJson, sourceId: sourceId) : null;
    } catch (_) {
      return null;
    }
  }

  bool _validUri(
    String value,
    Set<String> schemes, {
    bool requireUserInfo = false,
  }) {
    try {
      final uri = Uri.parse(value);
      return schemes.contains(uri.scheme.toLowerCase()) &&
          uri.host.isNotEmpty &&
          (!requireUserInfo || uri.userInfo.isNotEmpty) &&
          uri.hasPort &&
          uri.port > 0 &&
          uri.port <= 65535;
    } catch (_) {
      return false;
    }
  }

  bool _validHttpsEndpoint(String value) {
    final uri = Uri.tryParse(value);
    return uri != null && uri.scheme == 'https' && uri.host.isNotEmpty;
  }

  bool _validProxy(String value) {
    final uri = Uri.tryParse(value);
    return uri != null && const {'socks5','socks5h','http','https'}.contains(uri.scheme) &&
        uri.host.isNotEmpty && uri.hasPort && uri.port > 0 && uri.port <= 65535;
  }

  bool _validWireGuard(String value, {bool amnezia = false}) {
    // Preserve the legacy URI import form with strict host, credential and port checks.
    if (value.startsWith('wireguard://')) {
      final uri = Uri.tryParse(value);
      return uri != null &&
          uri.scheme == 'wireguard' &&
          uri.host.isNotEmpty &&
          uri.userInfo.isNotEmpty &&
          uri.hasPort &&
          uri.port > 0 &&
          uri.port <= 65535;
    }

    // Reuse the canonical parser so imports and native normalization enforce
    // identical section placement, key, route, DNS, endpoint and AWG rules.
    return KingWireGuardProfile.parse(value, amnezia: amnezia) != null;
  }

}

typedef KingSourceFetchText = Future<String> Function(String url);

class KingServerSourceSync {
  KingServerSourceSync({
    required this.fetchText,
    KingServerPayloadParser parser = const KingServerPayloadParser(),
    this.maxConcurrentFetches = 4,
    this.sourceTimeout = const Duration(seconds: 35),
  }) : parser = parser {
    if (maxConcurrentFetches < 1) {
      throw ArgumentError.value(maxConcurrentFetches, 'maxConcurrentFetches');
    }
    if (sourceTimeout <= Duration.zero) {
      throw ArgumentError.value(sourceTimeout, 'sourceTimeout');
    }
  }

  final KingSourceFetchText fetchText;
  final KingServerPayloadParser parser;

  /// Bounds concurrent publisher requests so a large catalog does not create
  /// an unbounded socket/task burst on mobile networks.
  final int maxConcurrentFetches;

  /// A stalled publisher must not hold the complete adapter refresh forever.
  final Duration sourceTimeout;

  Future<KingServerSourceRefreshResult> refresh(String adapterId) async {
    final sources = KingProtocolServerSourceCatalog.forAdapter(adapterId);
    final parsedBySource = List<List<KingServerProfile>>.generate(
      sources.length,
      (_) => const <KingServerProfile>[],
    );
    final failuresBySource = List<KingServerSourceFailure?>.filled(
      sources.length,
      null,
    );
    var nextIndex = 0;

    Future<void> worker() async {
      while (true) {
        // Dart executes this index reservation synchronously on the current
        // isolate, so workers cannot claim the same source.
        final index = nextIndex++;
        if (index >= sources.length) return;
        final source = sources[index];
        try {
          final body = await fetchText(source.url).timeout(sourceTimeout);
          parsedBySource[index] = parser.parse(
            adapterId: adapterId,
            payload: body,
            sourceId: source.id,
          );
        } catch (error) {
          failuresBySource[index] = KingServerSourceFailure(
            sourceId: source.id,
            message: error.toString(),
          );
        }
      }
    }

    final workerCount = sources.length < maxConcurrentFetches
        ? sources.length
        : maxConcurrentFetches;
    await Future.wait(List<Future<void>>.generate(workerCount, (_) => worker()));

    // Merge in catalog order, not response-completion order. This keeps
    // refresh output reproducible while still allowing bounded parallel I/O.
    final profiles = <KingServerProfile>[];
    final failures = <KingServerSourceFailure>[];
    final seen = <String>{};
    for (var index = 0; index < sources.length; index++) {
      for (final profile in parsedBySource[index]) {
        if (seen.add(profile.raw)) profiles.add(profile);
      }
      final failure = failuresBySource[index];
      if (failure != null) failures.add(failure);
    }
    return KingServerSourceRefreshResult(
      profiles: List<KingServerProfile>.unmodifiable(profiles),
      failures: List<KingServerSourceFailure>.unmodifiable(failures),
    );
  }
}

class KingHttpSourceFetcher {
  KingHttpSourceFetcher({HttpClient? client}) : _client = client ?? HttpClient();
  final HttpClient _client;

  static const int maxResponseBytes = 1024 * 1024;
  static const int maxRedirects = 5;

  Future<String> fetch(String value) async {
    final parsed = Uri.tryParse(value);
    if (!_isSafeSourceUri(parsed)) {
      throw const FormatException('Only credential-free HTTPS source URLs are accepted.');
    }
    var uri = parsed!;
    final visited = <String>{};
    for (var redirects = 0; redirects <= maxRedirects; redirects++) {
      if (!visited.add(uri.toString())) {
        throw HttpException('Source redirect loop detected.', uri: uri);
      }
      final request = await _client.getUrl(uri).timeout(const Duration(seconds: 20));
      // Never let HttpClient follow an HTTPS-to-HTTP downgrade implicitly.
      request.followRedirects = false;
      final response = await request.close().timeout(const Duration(seconds: 30));
      final status = response.statusCode;
      if (status >= 300 && status < 400) {
        final location = response.headers.value(HttpHeaders.locationHeader);
        await response.timeout(const Duration(seconds: 30)).drain<void>();
        if (location == null || redirects == maxRedirects) {
          throw HttpException('Source redirect is missing a location or exceeds the redirect limit.', uri: uri);
        }
        final next = uri.resolve(location);
        if (!_isSafeSourceUri(next)) {
          throw HttpException('Source redirect must remain credential-free HTTPS.', uri: next);
        }
        uri = next;
        continue;
      }
      if (status < 200 || status >= 300) {
        await response.timeout(const Duration(seconds: 30)).drain<void>();
        throw HttpException('Source returned HTTP $status', uri: uri);
      }
      if (response.contentLength > maxResponseBytes) {
        await response.timeout(const Duration(seconds: 30)).drain<void>();
        throw HttpException('Source response exceeds the 1 MiB import limit.', uri: uri);
      }
      final bytes = <int>[];
      await for (final chunk in response.timeout(const Duration(seconds: 30))) {
        if (bytes.length + chunk.length > maxResponseBytes) {
          throw HttpException('Source response exceeds the 1 MiB import limit.', uri: uri);
        }
        bytes.addAll(chunk);
      }
      try {
        return utf8.decode(bytes);
      } on FormatException {
        throw const FormatException('Source response is not valid UTF-8.');
      }
    }
    throw HttpException('Source exceeded the redirect limit.', uri: uri);
  }

  static bool _isSafeSourceUri(Uri? uri) =>
      uri != null &&
      uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty;

  void close({bool force = false}) => _client.close(force: force);
}

class KingServerSourceRefreshScheduler {
  KingServerSourceRefreshScheduler({required this.sync, required this.onResult});
  final KingServerSourceSync sync;
  final Future<void> Function(KingServerSourceRefreshResult result) onResult;
  final Map<String, Future<KingServerSourceRefreshResult>> _inFlight = {};
  bool _disposed = false;

  static Duration? intervalForSource(KingProtocolServerSource source) {
    final cadence = source.updateCadence?.trim().toLowerCase();
    if (cadence == null || cadence.isEmpty) return null;
    if (cadence == 'hourly' || cadence == '1h') return const Duration(hours: 1);
    if (cadence == 'daily' || cadence == '24h') return const Duration(hours: 24);
    final match = RegExp(r'^(\d+)(m|h|d)$').firstMatch(cadence);
    if (match == null) return null;
    final value = int.tryParse(match.group(1)!);
    if (value == null || value <= 0) return null;
    switch (match.group(2)) {
      case 'm': return Duration(minutes: value);
      case 'h': return Duration(hours: value);
      case 'd': return Duration(days: value);
    }
    return null;
  }

  Future<KingServerSourceRefreshResult> refreshNow(String adapterId) {
    if (_disposed) return Future.error(StateError('Refresh scheduler is disposed.'));
    final existing = _inFlight[adapterId];
    if (existing != null) return existing;
    late final Future<KingServerSourceRefreshResult> operation;
    operation = sync.refresh(adapterId).then((result) async {
      // A disposed scheduler may let an in-flight fetch finish, but must not
      // publish stale results into a lifecycle that no longer owns the work.
      if (!_disposed) await onResult(result);
      return result;
    }).whenComplete(() {
      if (identical(_inFlight[adapterId], operation)) _inFlight.remove(adapterId);
    });
    _inFlight[adapterId] = operation;
    return operation;
  }

  void dispose() {
    _disposed = true;
    _inFlight.clear();
  }
}
