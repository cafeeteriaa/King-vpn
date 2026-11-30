part of 'main.dart';

// NIP SCAN ===================================================================
const Set<String> kResearchedIranianSeedAsns = <String>{
  '43754',  // Asiatech
  '62229',  // Fars News Agency
  '48159',  // TIC backbone
  '12880',  // Information Technology Company
  '16322',  // Pars Online
  '44244',  // Irancell
  '58224',  // TCI / MCI
  '24631',  // Fanava
  '25184',  // Afranet
  '31549',  // Aria Shatel
  '197207', // Mobile Telecommunications Company of Iran
  '205585', // ArvanCloud
  '56402',  // Chapar Khane Pardazesh Dadeh
  '42337',  // Respina Networks
  '47262',  // Iran Internet Exchange
  '49666',  // Mobin Net
  '51695',  // Pishgaman
  '57218',  // RighTel
  '59587',  // Shatel Mobile
  '39501',  // Shabakeh Gostar Mehr
  // Additional Iranian-origin networks documented in Internet Society Pulse
  // route observations. These remain discovery seeds; current BGP is rechecked.
  '6736',   // IRANET / IPM
  '39200',  // IRNIC Anycast
  '35285',  // IRNIC
  '60423',  // Derak Cloud
  '58192',  // DDoS Protection / Gajnet
  '201691', // WEIDE
  '205415', // Iranian-origin network
  '216110', // Soren
  '215154', // Fardin Network
  '212248', // AB network
  '200436', // TehranGaming
  // Curated Iranian operator and ISP directory (cross-checked against
  // independent provider/ASN inventories; dynamic RIR/BGP feeds remain primary).
  '58224',
  '197207',
  '44244',
  '57218',
  '50810',
  '31549',
  '34369',
  '43754',
  '42337',
  '49100',
  '51695',
  '39501',
  '16322',
  '25184',
  '24631',
  '41881',
  '49666',
  '12880',
  '6736',
  '25124',
  '51074',
  '39074',
  '56548',
  '206065',
  '50749',
  '59882',
  '201150',
  '39650',
  '47262',
  '59573',
  '48944',
  '48359',
  '60631',
  '59441',
  '48147',
  '49556',
  '202468',
  '60423',
  '61173',
  '48715',
  '202391',
  '56503',
  '44208',
  '39074',
};

// پیدا کردن IP های باز در ایران با TCP (بدون دانلود، حجم تقریباً صفر)،
// و امتحان کانفیگ‌های خود کاربر روی آن IP ها (روش IP تمیز).

/// Refresh the Iranian registry inventory. Registry allocations are retained
/// as metadata only; active scans use announced BGP prefixes.
Future<List<String>> nipIranCidrs() async {
  final prefs = await SharedPreferences.getInstance();
  const cacheKey = 'plus_ir_cidr';
  const fetchedAtKey = 'plus_ir_cidr_fetched_at';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  // Independently researched Iranian networks supplement (never replace) the
  // live RIR country inventory. These are ASN discovery seeds, not VPN servers.
  final knownAsns = <String>{
    ...(prefs.getStringList('king_ir_asns_v1') ?? const <String>[]),
    ...kResearchedIranianSeedAsns,
  };
  await prefs.setStringList('king_ir_asns_v1', knownAsns.toList(growable: false));
  final fetchedAt = prefs.getInt(fetchedAtKey) ?? 0;
  final cacheFresh = cached.isNotEmpty && fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  // Domestic routing preference changes probe order only; it must not freeze
  // the registry/ASN inventory or keep stale allocations indefinitely.
  if (cacheFresh) return cached;
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
  try {
    final request = await client.getUrl(Uri.parse(
      'https://stat.ripe.net/data/country-resource-list/data.json?resource=IR&v4_format=prefix&sourceapp=king-vpn',
    )).timeout(const Duration(seconds: 15));
    final response = await request.close().timeout(const Duration(seconds: 20));
    if (response.statusCode != HttpStatus.ok) return cached;
    final body = await response.transform(utf8.decoder).join();
    final decoded = jsonDecode(body);
    if (decoded is! Map || decoded['data'] is! Map) return cached;
    final resources = (decoded['data'] as Map)['resources'];
    if (resources is! Map) return cached;
    final rawAsns = (resources['asn'] as List?) ?? const <Object?>[];
    knownAsns.addAll(rawAsns
        .map((value) => '$value'.trim().replaceFirst(RegExp(r'^AS', caseSensitive: false), ''))
        .where((value) => int.tryParse(value) != null));
    await prefs.setStringList('king_ir_asns_v1', knownAsns.toList(growable: false));
    final raw = <Object?>[
      ...((resources['ipv4'] as List?) ?? const <Object?>[]),
      ...((resources['ipv6'] as List?) ?? const <Object?>[]),
    ];
    final inventory = raw
        .map((value) => '$value'.trim())
        .where((value) => value.contains('/'))
        .toSet()
        .toList(growable: false);
    if (inventory.isEmpty) return cached;
    await prefs.setStringList(cacheKey, inventory);
    await prefs.setInt(fetchedAtKey, DateTime.now().millisecondsSinceEpoch);
    return inventory;
  } catch (_) {
    return cached;
  } finally {
    client.close(force: true);
  }
}

/// Fetch every announced BGP prefix for every Iranian ASN. The cursor is
/// committed per ASN, and transient failures remain retryable.
Future<List<String>> nipIranAllAnnouncedPrefixes() async {
  final prefs = await SharedPreferences.getInstance();
  final asns = prefs.getStringList('king_ir_asns_v1') ?? const <String>[];
  if (asns.isEmpty) return const <String>[];
  const cursorKey = 'king_ir_asn_prefix_cursor_v1';
  const retryKey = 'king_ir_asn_prefix_retry_v1';
  const ttl = Duration(hours: 12);
  final cursor = (prefs.getInt(cursorKey) ?? 0).clamp(0, asns.length).toInt();
  final now = DateTime.now().millisecondsSinceEpoch;
  final allPrefixes = <String>{};
  final failedAsns = <String>{
    ...(prefs.getStringList(retryKey) ?? const <String>[]),
  };
  for (var index = 0; index < asns.length; index++) {
    final asn = asns[index].replaceFirst(RegExp(r'^AS', caseSensitive: false), '');
    final cacheKey = 'king_ir_asn_prefixes_v1_$asn';
    final cached = prefs.getStringList(cacheKey) ?? const <String>[];
    final fetchedAt = prefs.getInt('${cacheKey}_fetched_at') ?? 0;
    allPrefixes.addAll(cached);
    final fresh = fetchedAt > 0 && now - fetchedAt < ttl.inMilliseconds;
    // Domestic preference must never suppress source refresh. It controls scan
    // ordering, not whether new announced routes are ingested. Resume completed
    // ASN work from the durable cursor while always retrying failed entries.
    if (fresh || (index < cursor && !failedAsns.contains(asn))) {
      continue;
    }
    try {
      final response = await http.get(Uri.parse(
        'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=king-vpn',
      )).timeout(const Duration(seconds: 20));
      if (response.statusCode != HttpStatus.ok) {
        failedAsns.add(asn);
      } else {
        final decoded = jsonDecode(response.body);
        final data = decoded is Map ? decoded['data'] : null;
        final rawPrefixes = data is Map ? data['prefixes'] : null;
        final prefixes = <String>{
          if (rawPrefixes is List)
            for (final item in rawPrefixes)
              if (item is Map && item['prefix'] is String)
                (item['prefix'] as String).trim(),
        }.where((prefix) => prefix.contains('/')).toList(growable: false);
        if (prefixes.isNotEmpty) {
          await prefs.setStringList(cacheKey, prefixes);
          await prefs.setInt('${cacheKey}_fetched_at', now);
          failedAsns.remove(asn);
          allPrefixes.addAll(prefixes);
        } else if (cached.isEmpty) {
          failedAsns.add(asn);
        }
      }
    } catch (_) {
      failedAsns.add(asn);
    }
    await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
    await prefs.setInt(cursorKey, index + 1);
  }
  await prefs.setInt(cursorKey, 0);
  await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
  return allPrefixes.toList(growable: false);
}

/// Resolve every known hostname to its exact AAAA endpoints. Broad IPv6
/// prefixes stay in the inventory; this scanner probes exact endpoints.
Future<List<String>> nipResolveIpv6Inventory(Iterable<String> hosts) async {
  final endpoints = <String>{};
  for (final rawHost in hosts) {
    final host = rawHost.trim();
    if (host.isEmpty) continue;
    final parsed = InternetAddress.tryParse(host);
    if (parsed != null) {
      if (parsed.type == InternetAddressType.IPv6) endpoints.add(parsed.address);
      continue;
    }
    try {
      final addresses = await InternetAddress.lookup(host, type: InternetAddressType.IPv6)
          .timeout(const Duration(seconds: 6));
      for (final address in addresses) {
        if (address.type == InternetAddressType.IPv6) endpoints.add(address.address);
      }
    } catch (_) {
      // Transient DNS failures do not blacklist hostnames.
    }
  }
  return endpoints.toList(growable: false);
}
/// همان کانفیگ سرور [t] را روی IP دیگری می‌سازد؛ SNI و Host اصلی حفظ می‌شوند.
String? nipSwapLink(Server t, String ip) {
  final l = t.link;
  final lower = l.toLowerCase();
  if (lower.startsWith('ss://')) return null;
  try {
    if (lower.startsWith('vmess://')) {
      var b = natB64Normalize(l.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j['add'] = ip;
      if ((j['sni'] ?? '').toString().isEmpty) j['sni'] = t.host;
      if ((j['host'] ?? '').toString().isEmpty && j['net'] == 'ws') {
        j['host'] = t.host;
      }
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    final u = Uri.parse(l);
    final q = Map<String, String>.from(u.queryParameters);
    if ((q['sni'] ?? '').isEmpty) q['sni'] = t.host;
    if (q['type'] == 'ws' && (q['host'] ?? '').isEmpty) q['host'] = t.host;
    return u.replace(host: ip, queryParameters: q).toString();
  } catch (_) {
    return null;
  }
}

// CHAINHUNT: کمک‌های جستجوی IP (پشت هم، هرکدام جواب داد همان استفاده می‌شود)
// آدرس واسط (relay) که خودت اضافه می‌کنی: IP سرور داخلی/واسط با همان پورت سرور.
// مثال: const natRelayHosts = <String>['1.2.3.4'];
List<String> natRelayHosts = <String>[];

// RELAYHOSTS: واسط‌های IP که کاربر اضافه می‌کند
Future<void> natRelayHostsLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    natRelayHosts = p.getStringList('nat_relay_hosts') ?? <String>[];
  } catch (e, st) {
    logError(e, st);
  }
}

Future<void> natRelayHostsSave(String text) async {
  natRelayHosts = text
      .split(RegExp(r'[\r\n\s]+'))
      .where((x) => InternetAddress.tryParse(x) != null)
      .toList();
  try {
    final p = await SharedPreferences.getInstance();
    await p.setStringList('nat_relay_hosts', natRelayHosts);
  } catch (e, st) {
    logError(e, st);
  }
}

Future<String?> nipResolve(String host) async {
  // NATOPT: وقتی جهانی قطع است، DoH (سرویس خارجی) بی‌فایده و کند است؛ مستقیم DNS سیستم.
  if (!NatNetworkDiagnosis.preferDomestic) {
    // DNSDOH: اول DoH (در نت ملی DNS معمولی جواب بسته می‌دهد)
    final d = await dohResolve(host);
    if (d != null) return d;
  }
  try {
    final l = await InternetAddress.lookup(host).timeout(const Duration(seconds: 5));
    return l.isEmpty ? null : l.first.address;
  } catch (_) {
    return null;
  }
}

/// Prefetch every distinct non-CDN server's ASN inventory; no top-N cap.
Future<void> natPrefetchAsn(List<Server> list) async {
  final seen = <String>{};
  for (final server in list) {
    if (server.cdn) continue;
    final ip = server.isIp ? server.host : await nipResolve(server.host);
    if (ip == null || !seen.add(ip)) continue;
    await nipAsnPrefixes(ip);
  }
}

/// Announced prefixes for all origin ASNs attached to an IP.
Future<List<String>> nipAsnPrefixes(String ip) async {
  final prefs = await SharedPreferences.getInstance();
  final cacheKey = 'nip_asn_v2_$ip';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  final fetchedAt = prefs.getInt('${cacheKey}_fetched_at') ?? 0;
  final fresh = fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  // Domestic preference is not a source-access policy. Always refresh stale
  // origin-ASN metadata when possible, while retaining cache on transient errors.
  if (cached.isNotEmpty && fresh) return cached;
  try {
    final response = await http.get(Uri.parse(
      'https://stat.ripe.net/data/network-info/data.json?resource=$ip&sourceapp=king-vpn',
    )).timeout(const Duration(seconds: 12));
    if (response.statusCode != HttpStatus.ok) return cached;
    final decoded = jsonDecode(response.body);
    final data = decoded is Map ? decoded['data'] : null;
    final rawAsns = data is Map ? data['asns'] : null;
    final asns = rawAsns is List ? rawAsns : const <Object?>[];
    final prefixes = <String>{};
    for (final rawAsn in asns) {
      final asn = '$rawAsn'.replaceFirst(RegExp(r'^AS', caseSensitive: false), '');
      if (int.tryParse(asn) == null) continue;
      final result = await http.get(Uri.parse(
        'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=king-vpn',
      )).timeout(const Duration(seconds: 20));
      if (result.statusCode != HttpStatus.ok) continue;
      final payload = jsonDecode(result.body);
      final payloadData = payload is Map ? payload['data'] : null;
      final rawPrefixes = payloadData is Map ? payloadData['prefixes'] : null;
      if (rawPrefixes is! List) continue;
      for (final item in rawPrefixes) {
        if (item is Map && item['prefix'] is String) {
          final prefix = (item['prefix'] as String).trim();
          if (prefix.contains('/')) prefixes.add(prefix);
        }
      }
    }
    if (prefixes.isEmpty) return cached;
    final result = prefixes.toList(growable: false);
    await prefs.setStringList(cacheKey, result);
    await prefs.setInt('${cacheKey}_fetched_at', DateTime.now().millisecondsSinceEpoch);
    return result;
  } catch (_) {
    return cached;
  }
}
// FRONTSNI: کانفیگ‌های CDN: اگر SNI اصلی فیلتر شده باشد، SNI را به یک دامنه‌ی دیگر
// روی همان Cloudflare تغییر می‌دهیم و Host را همان سرور نگه می‌داریم.
// لیست کاندید؛ هر کدام که TLS روی IP باز کامل شد نگه داشته می‌شود.
// خودت می‌توانی دامنه‌های بیشتری به این لیست اضافه کنی.
// Front-SNI inventory is additive; all configured SNI sources are checked.
const natFrontSnis = <String>[
  'cdnjs.cloudflare.com',    // 0
  'www.cloudflare.com',      // 1
  'speed.cloudflare.com',    // 2  ← قبلاً 3 بود، حالا 2
  'one.one.one.one',         // 3  ← قبلاً 16 بود
  '1.1.1.1',                 // 4  ← قبلاً 17 بود
  'www.aparat.com',          // 5
  'www.digikala.com',        // 6
  'divar.ir',                // 7
];

/// روی IP:port یک TLS با SNI داده‌شده کامل شود؟ برمی‌گرداند همان SNI یا null.
Future<String?> nipFrontProbe(String ip, int port, String sni) async {
  Socket? raw;
  SecureSocket? sec;
  try {
    raw = await Socket.connect(ip, port, timeout: const Duration(milliseconds: 2000));
    sec = await SecureSocket.secure(raw, host: sni, onBadCertificate: (_) => true)
        .timeout(const Duration(seconds: 3));
    return sni;
  } catch (_) {
    return null;
  } finally {
    try { sec?.destroy(); } catch (e, st) { logError(e, st); }
    try { raw?.destroy(); } catch (e, st) { logError(e, st); }
  }
}

Future<String?> nipFindFrontSni(String ip, int port) async {
  for (final sni in <String>{...natFrontSnis, ...kAutoSniDomains}) {
    final ok = await nipFrontProbe(ip, port, sni);
    if (ok != null) return ok;
  }
  return null;
}

/// همان کانفیگ را با IP و SNI جدید می‌سازد؛ Host اصلی سرور حفظ می‌شود.
String? nipSwapSni(Server t, String ip, String sni) {
  final l = t.link;
  final lower = l.toLowerCase();
  if (lower.startsWith('ss://')) return null;
  if (echFromLink(l).isNotEmpty) return null; // ECH: SNI جایگزین ممنوع
  try {
    if (lower.startsWith('vmess://')) {
      var b = natB64Normalize(l.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      final oldSni = (j['sni'] ?? '').toString().isNotEmpty ? j['sni'].toString() : t.host;
      if ((j['host'] ?? '').toString().isEmpty) j['host'] = oldSni;
      j['add'] = ip;
      j['sni'] = sni;
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    final u = Uri.parse(l);
    final q = Map<String, String>.from(u.queryParameters);
    final oldSni = (q['sni'] ?? '').isNotEmpty ? q['sni']! : t.host;
    if ((q['host'] ?? '').isEmpty) q['host'] = oldSni;
    q['sni'] = sni;
    return u.replace(host: ip, queryParameters: q).toString();
  } catch (_) {
    return null;
  }
}

extension NipHunt on _HomePageState {
  /// Complete Net Melli source traversal. Pages bound instantaneous resource
  /// use only; no total source, prefix, IP or result count is capped.
  Future<bool> _natIpHunt() async {
    if (!nationalMode || connected || abort || KingNationalScannerCapability.isScanning) return false;
    final templates = <Server>[];
    final seen = <String>{};
    final pool = <Server>[];
    pool.addAll(good);
    pool.addAll(pending);
    for (final entry in _resMap.values) {
      if (!pool.any((server) => server.link == entry.link)) pool.add(entry.s);
    }
    for (final server in pool) {
      if (server.link.toLowerCase().startsWith('ss://')) continue;
      if (seen.add(server.link)) templates.add(server);
    }
    if (templates.isEmpty) {
      _set('برای جستجوی IP سرور نمونه نداریم؛ یک بار با سرورهای پوشه وصل شو');
      return false;
    }

    final cdnTemplates = templates.where((server) => server.cdn).toList();
    final directTemplates = templates.where((server) => !server.cdn).toList();
    if (cdnTemplates.isNotEmpty && _liveCdnRanges.isNotEmpty) {
      if (await _natTryScan(
        cdnTemplates,
        List<String>.of(_liveCdnRanges),
        port: cdnTemplates.first.port,
        label: 'تمام بازه‌های CDN',
        front: true,
      )) return true;
      if (abort) return false;
    }
    if (directTemplates.isEmpty) return false;

    if (natRelayHosts.isNotEmpty) {
      final relayCandidates = <Server>[];
      for (final ip in natRelayHosts) {
        for (final template in directTemplates) {
          final link = nipSwapLink(template, ip);
          if (link == null) continue;
          final parsed = Server.parse(link);
          if (parsed != null) relayCandidates.add(parsed);
        }
      }
      if (relayCandidates.isNotEmpty) {
        _set('نت ملی: امتحان ${relayCandidates.length} واسط…');
        if (await _connectLoop(relayCandidates, trust: false)) {
          final working = current;
          if (working != null) _natAdd(working);
          return true;
        }
        if (abort) return false;
      }
    }

    // Refresh ASN metadata, but never probe registry-only allocations.
    final registryOnlyRanges = (await nipIranCidrs()).toSet();
    final activeIranPrefixes = (await nipIranAllAnnouncedPrefixes()).toSet();
    final knownHosts = <String>{
      ...kAutoSniDomains,
      ...natFrontSnis,
      for (final template in templates)
        if (!template.isIp) template.host,
    };
    final iranRanges = <String>{
      ...natRanges.where((range) =>
          !registryOnlyRanges.contains(range) ||
          activeIranPrefixes.contains(range) ||
          kIrIspRanges.contains(range)),
      ...kIrIspRanges,
      ...activeIranPrefixes,
      ...await nipResolveIpv6Inventory(knownHosts),
    }.toList(growable: false);

    for (final template in directTemplates) {
      if (abort) return false;
      if (await _natTryScan(
        <Server>[template],
        iranRanges,
        port: template.port,
        label: 'تمام بازه‌های ایران برای ${template.host}',
      )) return true;
    }
    _set('نت ملی: پیمایش منابع و بازه‌های موجود انجام شد؛ endpoint عبوردهنده پیدا نشد');
    return false;
  }

  Future<bool> _natTryScan(
    List<Server> templates,
    List<String> ranges, {
    required int port,
    required String label,
    bool front = false,
  }) async {
    if (ranges.isEmpty || templates.isEmpty || port < 1 || port > 65535) return false;
    final inventoryKey = sha256
        .convert(utf8.encode('${label}|${port}|${templates.map((server) => server.link).join('|')}|${ranges.join('|')}'))
        .toString();
    final cursorKey = 'king_netmelli_cursor_$inventoryKey';
    final prefs = await SharedPreferences.getInstance();
    final startRange = prefs.getInt('${cursorKey}_range') ?? 0;
    final startOffset = prefs.getInt('${cursorKey}_offset') ?? 0;
    _set('نت ملی: پیمایش دسته‌ای $label؛ ادامه از موقعیت ذخیره‌شده');

    var connectedCandidate = false;
    final scanned = await natScanAddressRanges(
      ranges,
      port: port,
      sliceSize: max(64, natAdaptiveConcurrency(16) * 8),
      cancelled: () => abort || connectedCandidate,
      collectHits: false,
      startRangeIndex: startRange,
      startOffset: startOffset,
      randomizeWithinSlice: false,
      onCursor: (rangeIndex, nextOffset) async {
        final nextRange = nextOffset < 0 ? rangeIndex + 1 : rangeIndex;
        final safeOffset = nextOffset < 0 ? 0 : nextOffset;
        await prefs.setInt('${cursorKey}_range', nextRange);
        await prefs.setInt('${cursorKey}_offset', safeOffset);
      },
      onHits: (hits) async {
        if (abort || connectedCandidate || hits.isEmpty) return;
        final candidates = <Server>[];
        for (var index = 0; index < hits.length; index++) {
          final hit = hits[index];
          final template = templates[index % templates.length];
          final link = nipSwapLink(template, hit.ip);
          if (link != null) {
            final parsed = Server.parse(link);
            if (parsed != null) candidates.add(parsed);
          }
          if (front) {
            final sni = await nipFindFrontSni(hit.ip, port);
            if (sni != null) {
              final frontLink = nipSwapSni(template, hit.ip, sni);
              if (frontLink != null) {
                final parsed = Server.parse(frontLink);
                if (parsed != null) candidates.add(parsed);
              }
            }
          }
        }
        if (candidates.isEmpty || abort) return;
        _set('نت ملی: بررسی واقعی تونل برای ${candidates.length} endpoint از $label…');
        if (await _connectLoop(candidates, trust: false)) {
          connectedCandidate = true;
          final working = current;
          if (working != null) _natAdd(working);
        }
      },
    );
    if (abort || connectedCandidate) return connectedCandidate;
    if (scanned.isEmpty) {
      final savedRange = prefs.getInt('${cursorKey}_range') ?? 0;
      if (savedRange >= ranges.length) {
        await prefs.remove('${cursorKey}_range');
        await prefs.remove('${cursorKey}_offset');
      }
    }
    return false;
  }
}
// HOTFOLDER UI ==============================================================
// وضعیت پوشه‌ی منابع تازه و ساخت دستی آن (در هر حالتی، نه فقط نت ملی).
extension HotFolderUi on _HomePageState {
  String hotFolderInfo() {
    try {
      final f = File(_hotPath());
      if (!f.existsSync()) {
        return 'هنوز ساخته نشده؛ با زدن همین ردیف ساخته می‌شود';
      }
      final age = DateTime.now().difference(f.lastModifiedSync());
      final mb = (f.lengthSync() / 1048576).toStringAsFixed(1);
      return '$mb MB • ${age.inHours} ساعت پیش ساخته شده • با زدن این ردیف تازه می‌شود';
    } catch (_) {
      return 'خطا در خواندن وضعیت پوشه';
    }
  }

  Future<void> hotFolderRebuild() async {
    if (_hotBusy) {
      _set('پوشه‌ی منابع تازه هم‌اکنون در حال ساخت است؛ کمی صبر کن');
      return;
    }
    _set('پوشه‌ی منابع تازه: در حال دریافت از منبع‌ها...');
    _hotFailAt = null;
    await natHotEnsure(force: true);
    final ok = _hotFailAt == null && File(_hotPath()).existsSync();
    _set(ok
        ? 'پوشه‌ی منابع تازه آماده شد (${hotFolderInfo()})'
        : 'ساخته نشد: منبع‌ها دریافت نشدند؛ اینترنت یا دسترسی به GitHub و میرورها را چک کن');
  }
}
