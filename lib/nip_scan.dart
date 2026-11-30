part of 'main.dart';

// NIP SCAN ===================================================================
// پیدا کردن IP های باز در ایران با TCP (بدون دانلود، حجم تقریباً صفر)،
// و امتحان کانفیگ‌های خود کاربر روی آن IP ها (روش IP تمیز).

/// موجودی کامل prefixهای تخصیص‌یافتهٔ ایران از RIPE؛ با cache تازه‌شونده.
Future<List<String>> nipIranCidrs() async {
  final prefs = await SharedPreferences.getInstance();
  const cacheKey = 'plus_ir_cidr';
  const fetchedAtKey = 'plus_ir_cidr_fetched_at';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  final cachedAsns = prefs.getStringList('king_ir_asns_v1') ?? const <String>[];
  final fetchedAt = prefs.getInt(fetchedAtKey) ?? 0;
  final cacheFresh = cachedAsns.isNotEmpty && fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  if (cached.isNotEmpty && cacheFresh) return cached;

  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 10);
  try {
    final request = await client
        .getUrl(Uri.parse(
            'https://stat.ripe.net/data/country-resource-list/data.json?resource=IR&v4_format=prefix&sourceapp=king-vpn'))
        .timeout(const Duration(seconds: 15));
    final response = await request.close().timeout(const Duration(seconds: 20));
    if (response.statusCode != HttpStatus.ok) {
      return cached;
    }
    final body = await response.transform(utf8.decoder).join();
    final decoded = jsonDecode(body);
    if (decoded is! Map || decoded['data'] is! Map) return cached;
    final resources = (decoded['data'] as Map)['resources'];
    if (resources is! Map) return cached;
    final rawAsns = (resources['asn'] as List?) ?? const [];
    final asns = rawAsns
        .map((value) => '$value'.trim().replaceFirst(RegExp(r'^AS', caseSensitive: false), ''))
        .where((value) => RegExp(r'^\d+$').hasMatch(value))
        .toSet()
        .toList(growable: false);
    if (asns.isNotEmpty) {
      await prefs.setStringList('king_ir_asns_v1', asns);
    }
    final raw = <Object?>[
      ...((resources['ipv4'] as List?) ?? const []),
      ...((resources['ipv6'] as List?) ?? const []),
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
    // Preserve stale data and retry on the next scheduled pass.
    return cached;
  } finally {
    client.close(force: true);
  }
}

/// Fetches every announced prefix for every ASN in Iran. Results are
/// cached per ASN, the cursor is persisted after each completed ASN, and
/// failed sources are retried on later passes instead of being discarded.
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
    if (fresh || NatNetworkDiagnosis.preferDomestic ||
        (index < cursor && !failedAsns.contains(asn))) {
      continue;
    }

    try {
      final response = await http
          .get(Uri.parse(
              'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 20));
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

    // Commit progress only after this ASN's response/cache has been handled.
    await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
    await prefs.setInt(cursorKey, index + 1);
  }

  await prefs.setInt(cursorKey, 0);
  await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
  return allPrefixes.toList(growable: false);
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

/// Resolves every available AAAA address for the known Iranian/global
/// service host inventory. Exact IPv6 endpoints are fed into the same
/// protocol-specific tunnel validation path; broad IPv6 prefixes are retained
/// in the source inventory rather than expanded into an impossible eager list.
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
      final addresses = await InternetAddress.lookup(
        host,
        type: InternetAddressType.IPv6,
      ).timeout(const Duration(seconds: 6));
      for (final address in addresses) {
        if (address.type == InternetAddressType.IPv6) {
          endpoints.add(address.address);
        }
      }
    } catch (_) {
      // A transient AAAA failure does not blacklist this hostname.
    }
  }
  return endpoints.toList(growable: false);
}

/// بلوک‌های هاست یک IP را برای نت ملی ذخیره می‌کند (کلید: IP).
Future<void> natPrefetchAsn(List<Server> list) async {
  for (final s in list) {
    if (s.cdn) continue;
    final ip = s.isIp ? s.host : await nipResolve(s.host);
    if (ip == null) continue;
    await nipAsnPrefixes(ip); // نتیجه خودکار در کش ذخیره می‌شود
  }
}

/// بلوک‌های IPv4 اعلام‌شده‌ی شرکت هاست همان IP (از RIPE Stat).
Future<List<String>> nipAsnPrefixes(String ip) async {
  final prefs = await SharedPreferences.getInstance();
  final cacheKey = 'nip_asn_v1_$ip';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  final fetchedAt = prefs.getInt('${cacheKey}_fetched_at') ?? 0;
  final cacheFresh = fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  if (cached.isNotEmpty && cacheFresh) return cached;
  // NATOPT: RIPE خارج از کشور است. وقتی جهانی قطع است فقط کش معتبر است؛ شبکه نمی‌زنیم.
  if (NatNetworkDiagnosis.preferDomestic) return cached;
  // A transient source failure never removes this ASN/IP from future passes.
  try {
    final r = await http
        .get(Uri.parse('https://stat.ripe.net/data/network-info/data.json?resource=$ip&sourceapp=king-vpn'))
        .timeout(const Duration(seconds: 12));
    if (r.statusCode != 200) return cached;
    final asns = ((jsonDecode(r.body)['data']?['asns']) as List?) ?? const [];
    final out = <String>[];
    for (final a in asns) {
      final rr = await http
          .get(Uri.parse('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$a&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 12));
      if (rr.statusCode != 200) continue;
      final prefixes = ((jsonDecode(rr.body)['data']?['prefixes']) as List?) ?? const [];
      for (final pe in prefixes) {
        final pr = '${pe['prefix']}';
        if (pr.contains('/')) out.add(pr);
      }
    }
    if (out.isNotEmpty) {
      await prefs.setStringList(cacheKey, out);
      await prefs.setInt('${cacheKey}_fetched_at', DateTime.now().millisecondsSinceEpoch);
      return out;
    }
    return cached;
  } catch (_) {
    return cached;
  }
}

// FRONTSNI: کانفیگ‌های CDN: اگر SNI اصلی فیلتر شده باشد، SNI را به یک دامنه‌ی دیگر
// روی همان Cloudflare تغییر می‌دهیم و Host را همان سرور نگه می‌داریم.
// لیست کاندید؛ هر کدام که TLS روی IP باز کامل شد نگه داشته می‌شود.
// خودت می‌توانی دامنه‌های بیشتری به این لیست اضافه کنی.
// Front-SNI inventory is extensible; every configured hostname is checked.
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
  /// Net Melli discovery traverses every configured CDN and ASN prefix lazily.
  /// A small in-memory page controls instantaneous device load; no address,
  /// prefix, source, or result-count ceiling is applied.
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

    // Traverse every configured CDN range without eager CIDR expansion.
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

    // Relay endpoints are all examined; no fixed top-N selection.
    if (natRelayHosts.isNotEmpty) {
      final relayCandidates = <Server>[];
      for (final ip in natRelayHosts) {
        for (final template in directTemplates) {
          final link = nipSwapLink(template, ip);
          if (link == null) continue;
          final candidate = Server.parse(link);
          if (candidate != null) relayCandidates.add(candidate);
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

    // Iran's complete published IPv4 allocation inventory is a discovery
    // input, not a claim that every address is a VPN server. Every reachable
    // endpoint is subsequently tested with the user's real protocol config.
    final knownHosts = <String>{
      ...kAutoSniDomains,
      ...natFrontSnis,
      for (final template in templates)
        if (!template.isIp) template.host,
    };
    final iranRanges = <String>{
      ...kIrIspRanges,
      ...await nipIranCidrs(),
      ...await nipIranAllAnnouncedPrefixes(),
      ...await nipResolveIpv6Inventory(knownHosts),
    }.toList(growable: false);

    // Per-template traversal prevents one protocol/port from suppressing
    // another. Every ISP/hosting prefix is paged until exhausted or cancelled.
    for (final template in directTemplates) {
      if (abort) return false;
      if (await _natTryScan(
        <Server>[template],
        iranRanges,
        port: template.port,
        label: 'تمام بازه‌های ایران برای ${template.host}',
      )) return true;
    }

    // Expand the search to every ASN attached to every known server template.
    final discoveredPrefixes = <String>{};
    for (final template in directTemplates) {
      if (abort) return false;
      final serverIp = template.isIp ? template.host : await nipResolve(template.host);
      if (serverIp == null) continue;
      discoveredPrefixes.addAll(await nipAsnPrefixes(serverIp));
    }
    if (discoveredPrefixes.isNotEmpty) {
      final ranges = discoveredPrefixes.toList(growable: false);
      for (final template in directTemplates) {
        if (abort) return false;
        if (await _natTryScan(
          <Server>[template],
          ranges,
          port: template.port,
          label: 'تمام prefixهای ASN برای ${template.host}',
        )) return true;
      }
    }

    _set('نت ملی: پیمایش منابع و بازه‌های موجود انجام شد؛ endpoint عبوردهنده پیدا نشد');
    return false;
  }

  /// Page-based, resumable endpoint discovery. TCP reachability only creates
  /// a test input; acceptance still requires the existing VPN connection flow.
  Future<bool> _natTryScan(
    List<Server> templates,
    List<String> ranges, {
    required int port,
    required String label,
    bool front = false,
  }) async {
    if (ranges.isEmpty || templates.isEmpty || port < 1 || port > 65535) {
      return false;
    }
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
      // Batch size affects transient memory/socket pressure, never coverage.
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

    if (abort) return false;
    if (connectedCandidate) return true;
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
).hasMatch(value))
        .toSet()
        .toList(growable: false);
    if (asns.isNotEmpty) {
      await prefs.setStringList('king_ir_asns_v1', asns);
    }
    final raw = <Object?>[
      ...((resources['ipv4'] as List?) ?? const []),
      ...((resources['ipv6'] as List?) ?? const []),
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
    // Preserve stale data and retry on the next scheduled pass.
    return cached;
  } finally {
    client.close(force: true);
  }
}

/// Fetches every announced prefix for every ASN in Iran. Results are
/// cached per ASN, the cursor is persisted after each completed ASN, and
/// failed sources are retried on later passes instead of being discarded.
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
    if (fresh || NatNetworkDiagnosis.preferDomestic ||
        (index < cursor && !failedAsns.contains(asn))) {
      continue;
    }

    try {
      final response = await http
          .get(Uri.parse(
              'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 20));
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

    // Commit progress only after this ASN's response/cache has been handled.
    await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
    await prefs.setInt(cursorKey, index + 1);
  }

  await prefs.setInt(cursorKey, 0);
  await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
  return allPrefixes.toList(growable: false);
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

/// بلوک‌های هاست یک IP را برای نت ملی ذخیره می‌کند (کلید: IP).
Future<void> natPrefetchAsn(List<Server> list) async {
  for (final s in list) {
    if (s.cdn) continue;
    final ip = s.isIp ? s.host : await nipResolve(s.host);
    if (ip == null) continue;
    await nipAsnPrefixes(ip); // نتیجه خودکار در کش ذخیره می‌شود
  }
}

/// بلوک‌های IPv4 اعلام‌شده‌ی شرکت هاست همان IP (از RIPE Stat).
Future<List<String>> nipAsnPrefixes(String ip) async {
  final prefs = await SharedPreferences.getInstance();
  final cacheKey = 'nip_asn_v1_$ip';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  final fetchedAt = prefs.getInt('${cacheKey}_fetched_at') ?? 0;
  final cacheFresh = fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  if (cached.isNotEmpty && cacheFresh) return cached;
  // NATOPT: RIPE خارج از کشور است. وقتی جهانی قطع است فقط کش معتبر است؛ شبکه نمی‌زنیم.
  if (NatNetworkDiagnosis.preferDomestic) return cached;
  // A transient source failure never removes this ASN/IP from future passes.
  try {
    final r = await http
        .get(Uri.parse('https://stat.ripe.net/data/network-info/data.json?resource=$ip&sourceapp=king-vpn'))
        .timeout(const Duration(seconds: 12));
    if (r.statusCode != 200) return cached;
    final asns = ((jsonDecode(r.body)['data']?['asns']) as List?) ?? const [];
    final out = <String>[];
    for (final a in asns) {
      final rr = await http
          .get(Uri.parse('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$a&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 12));
      if (rr.statusCode != 200) continue;
      final prefixes = ((jsonDecode(rr.body)['data']?['prefixes']) as List?) ?? const [];
      for (final pe in prefixes) {
        final pr = '${pe['prefix']}';
        if (pr.contains('/')) out.add(pr);
      }
    }
    if (out.isNotEmpty) {
      await prefs.setStringList(cacheKey, out);
      await prefs.setInt('${cacheKey}_fetched_at', DateTime.now().millisecondsSinceEpoch);
      return out;
    }
    return cached;
  } catch (_) {
    return cached;
  }
}

// FRONTSNI: کانفیگ‌های CDN: اگر SNI اصلی فیلتر شده باشد، SNI را به یک دامنه‌ی دیگر
// روی همان Cloudflare تغییر می‌دهیم و Host را همان سرور نگه می‌داریم.
// لیست کاندید؛ هر کدام که TLS روی IP باز کامل شد نگه داشته می‌شود.
// خودت می‌توانی دامنه‌های بیشتری به این لیست اضافه کنی.
// Front-SNI inventory is extensible; every configured hostname is checked.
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
  /// Net Melli discovery traverses every configured CDN and ASN prefix lazily.
  /// A small in-memory page controls instantaneous device load; no address,
  /// prefix, source, or result-count ceiling is applied.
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

    // Traverse every configured CDN range without eager CIDR expansion.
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

    // Relay endpoints are all examined; no fixed top-N selection.
    if (natRelayHosts.isNotEmpty) {
      final relayCandidates = <Server>[];
      for (final ip in natRelayHosts) {
        for (final template in directTemplates) {
          final link = nipSwapLink(template, ip);
          if (link == null) continue;
          final candidate = Server.parse(link);
          if (candidate != null) relayCandidates.add(candidate);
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

    // Iran's complete published IPv4 allocation inventory is a discovery
    // input, not a claim that every address is a VPN server. Every reachable
    // endpoint is subsequently tested with the user's real protocol config.
    final iranRanges = <String>{
      ...kIrIspRanges,
      ...await nipIranCidrs(),
      ...await nipIranAllAnnouncedPrefixes(),
    }.toList(growable: false);

    // Per-template traversal prevents one protocol/port from suppressing
    // another. Every ISP/hosting prefix is paged until exhausted or cancelled.
    for (final template in directTemplates) {
      if (abort) return false;
      if (await _natTryScan(
        <Server>[template],
        iranRanges,
        port: template.port,
        label: 'تمام بازه‌های ایران برای ${template.host}',
      )) return true;
    }

    // Expand the search to every ASN attached to every known server template.
    final discoveredPrefixes = <String>{};
    for (final template in directTemplates) {
      if (abort) return false;
      final serverIp = template.isIp ? template.host : await nipResolve(template.host);
      if (serverIp == null) continue;
      discoveredPrefixes.addAll(await nipAsnPrefixes(serverIp));
    }
    if (discoveredPrefixes.isNotEmpty) {
      final ranges = discoveredPrefixes.toList(growable: false);
      for (final template in directTemplates) {
        if (abort) return false;
        if (await _natTryScan(
          <Server>[template],
          ranges,
          port: template.port,
          label: 'تمام prefixهای ASN برای ${template.host}',
        )) return true;
      }
    }

    _set('نت ملی: پیمایش منابع و بازه‌های موجود انجام شد؛ endpoint عبوردهنده پیدا نشد');
    return false;
  }

  /// Page-based, resumable endpoint discovery. TCP reachability only creates
  /// a test input; acceptance still requires the existing VPN connection flow.
  Future<bool> _natTryScan(
    List<Server> templates,
    List<String> ranges, {
    required int port,
    required String label,
    bool front = false,
  }) async {
    if (ranges.isEmpty || templates.isEmpty || port < 1 || port > 65535) {
      return false;
    }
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
      // Batch size affects transient memory/socket pressure, never coverage.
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

    if (abort) return false;
    if (connectedCandidate) return true;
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
).hasMatch(value))
        .toSet()
        .toList(growable: false);
    if (asns.isNotEmpty) {
      await prefs.setStringList('king_ir_asns_v1', asns);
    }
    final raw = <Object?>[
      ...((resources['ipv4'] as List?) ?? const []),
      ...((resources['ipv6'] as List?) ?? const []),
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
    // Preserve stale data and retry on the next scheduled pass.
    return cached;
  } finally {
    client.close(force: true);
  }
}

/// Fetches every announced prefix for every ASN in Iran. Results are
/// cached per ASN, the cursor is persisted after each completed ASN, and
/// failed sources are retried on later passes instead of being discarded.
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
    if (fresh || NatNetworkDiagnosis.preferDomestic ||
        (index < cursor && !failedAsns.contains(asn))) {
      continue;
    }

    try {
      final response = await http
          .get(Uri.parse(
              'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 20));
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

    // Commit progress only after this ASN's response/cache has been handled.
    await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
    await prefs.setInt(cursorKey, index + 1);
  }

  await prefs.setInt(cursorKey, 0);
  await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
  return allPrefixes.toList(growable: false);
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

/// بلوک‌های هاست یک IP را برای نت ملی ذخیره می‌کند (کلید: IP).
Future<void> natPrefetchAsn(List<Server> list) async {
  for (final s in list) {
    if (s.cdn) continue;
    final ip = s.isIp ? s.host : await nipResolve(s.host);
    if (ip == null) continue;
    await nipAsnPrefixes(ip); // نتیجه خودکار در کش ذخیره می‌شود
  }
}

/// بلوک‌های IPv4 اعلام‌شده‌ی شرکت هاست همان IP (از RIPE Stat).
Future<List<String>> nipAsnPrefixes(String ip) async {
  final prefs = await SharedPreferences.getInstance();
  final cacheKey = 'nip_asn_v1_$ip';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  final fetchedAt = prefs.getInt('${cacheKey}_fetched_at') ?? 0;
  final cacheFresh = fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  if (cached.isNotEmpty && cacheFresh) return cached;
  // NATOPT: RIPE خارج از کشور است. وقتی جهانی قطع است فقط کش معتبر است؛ شبکه نمی‌زنیم.
  if (NatNetworkDiagnosis.preferDomestic) return cached;
  // A transient source failure never removes this ASN/IP from future passes.
  try {
    final r = await http
        .get(Uri.parse('https://stat.ripe.net/data/network-info/data.json?resource=$ip&sourceapp=king-vpn'))
        .timeout(const Duration(seconds: 12));
    if (r.statusCode != 200) return cached;
    final asns = ((jsonDecode(r.body)['data']?['asns']) as List?) ?? const [];
    final out = <String>[];
    for (final a in asns) {
      final rr = await http
          .get(Uri.parse('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$a&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 12));
      if (rr.statusCode != 200) continue;
      final prefixes = ((jsonDecode(rr.body)['data']?['prefixes']) as List?) ?? const [];
      for (final pe in prefixes) {
        final pr = '${pe['prefix']}';
        if (pr.contains('/')) out.add(pr);
      }
    }
    if (out.isNotEmpty) {
      await prefs.setStringList(cacheKey, out);
      await prefs.setInt('${cacheKey}_fetched_at', DateTime.now().millisecondsSinceEpoch);
      return out;
    }
    return cached;
  } catch (_) {
    return cached;
  }
}

// FRONTSNI: کانفیگ‌های CDN: اگر SNI اصلی فیلتر شده باشد، SNI را به یک دامنه‌ی دیگر
// روی همان Cloudflare تغییر می‌دهیم و Host را همان سرور نگه می‌داریم.
// لیست کاندید؛ هر کدام که TLS روی IP باز کامل شد نگه داشته می‌شود.
// خودت می‌توانی دامنه‌های بیشتری به این لیست اضافه کنی.
// Front-SNI inventory is extensible; every configured hostname is checked.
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
  /// Net Melli discovery traverses every configured CDN and ASN prefix lazily.
  /// A small in-memory page controls instantaneous device load; no address,
  /// prefix, source, or result-count ceiling is applied.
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

    // Traverse every configured CDN range without eager CIDR expansion.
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

    // Relay endpoints are all examined; no fixed top-N selection.
    if (natRelayHosts.isNotEmpty) {
      final relayCandidates = <Server>[];
      for (final ip in natRelayHosts) {
        for (final template in directTemplates) {
          final link = nipSwapLink(template, ip);
          if (link == null) continue;
          final candidate = Server.parse(link);
          if (candidate != null) relayCandidates.add(candidate);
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

    // Iran's complete published IPv4 allocation inventory is a discovery
    // input, not a claim that every address is a VPN server. Every reachable
    // endpoint is subsequently tested with the user's real protocol config.
    final iranRanges = <String>{
      ...kIrIspRanges,
      ...await nipIranCidrs(),
      ...await nipIranAllAnnouncedPrefixes(),
    }.toList(growable: false);

    // Per-template traversal prevents one protocol/port from suppressing
    // another. Every ISP/hosting prefix is paged until exhausted or cancelled.
    for (final template in directTemplates) {
      if (abort) return false;
      if (await _natTryScan(
        <Server>[template],
        iranRanges,
        port: template.port,
        label: 'تمام بازه‌های ایران برای ${template.host}',
      )) return true;
    }

    // Expand the search to every ASN attached to every known server template.
    final discoveredPrefixes = <String>{};
    for (final template in directTemplates) {
      if (abort) return false;
      final serverIp = template.isIp ? template.host : await nipResolve(template.host);
      if (serverIp == null) continue;
      discoveredPrefixes.addAll(await nipAsnPrefixes(serverIp));
    }
    if (discoveredPrefixes.isNotEmpty) {
      final ranges = discoveredPrefixes.toList(growable: false);
      for (final template in directTemplates) {
        if (abort) return false;
        if (await _natTryScan(
          <Server>[template],
          ranges,
          port: template.port,
          label: 'تمام prefixهای ASN برای ${template.host}',
        )) return true;
      }
    }

    _set('نت ملی: پیمایش منابع و بازه‌های موجود انجام شد؛ endpoint عبوردهنده پیدا نشد');
    return false;
  }

  /// Page-based, resumable endpoint discovery. TCP reachability only creates
  /// a test input; acceptance still requires the existing VPN connection flow.
  Future<bool> _natTryScan(
    List<Server> templates,
    List<String> ranges, {
    required int port,
    required String label,
    bool front = false,
  }) async {
    if (ranges.isEmpty || templates.isEmpty || port < 1 || port > 65535) {
      return false;
    }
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
      // Batch size affects transient memory/socket pressure, never coverage.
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

    if (abort) return false;
    if (connectedCandidate) return true;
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
).hasMatch(value))
        .toSet()
        .toList(growable: false);
    if (asns.isNotEmpty) {
      await prefs.setStringList('king_ir_asns_v1', asns);
    }
    final raw = <Object?>[
      ...((resources['ipv4'] as List?) ?? const []),
      ...((resources['ipv6'] as List?) ?? const []),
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
    // Preserve stale data and retry on the next scheduled pass.
    return cached;
  } finally {
    client.close(force: true);
  }
}

/// Fetches every announced prefix for every ASN in Iran. Results are
/// cached per ASN, the cursor is persisted after each completed ASN, and
/// failed sources are retried on later passes instead of being discarded.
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
    if (fresh || NatNetworkDiagnosis.preferDomestic ||
        (index < cursor && !failedAsns.contains(asn))) {
      continue;
    }

    try {
      final response = await http
          .get(Uri.parse(
              'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 20));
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

    // Commit progress only after this ASN's response/cache has been handled.
    await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
    await prefs.setInt(cursorKey, index + 1);
  }

  await prefs.setInt(cursorKey, 0);
  await prefs.setStringList(retryKey, failedAsns.toList(growable: false));
  return allPrefixes.toList(growable: false);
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

/// بلوک‌های هاست یک IP را برای نت ملی ذخیره می‌کند (کلید: IP).
Future<void> natPrefetchAsn(List<Server> list) async {
  for (final s in list) {
    if (s.cdn) continue;
    final ip = s.isIp ? s.host : await nipResolve(s.host);
    if (ip == null) continue;
    await nipAsnPrefixes(ip); // نتیجه خودکار در کش ذخیره می‌شود
  }
}

/// بلوک‌های IPv4 اعلام‌شده‌ی شرکت هاست همان IP (از RIPE Stat).
Future<List<String>> nipAsnPrefixes(String ip) async {
  final prefs = await SharedPreferences.getInstance();
  final cacheKey = 'nip_asn_v1_$ip';
  final cached = prefs.getStringList(cacheKey) ?? const <String>[];
  final fetchedAt = prefs.getInt('${cacheKey}_fetched_at') ?? 0;
  final cacheFresh = fetchedAt > 0 &&
      DateTime.now().millisecondsSinceEpoch - fetchedAt <
          const Duration(hours: 12).inMilliseconds;
  if (cached.isNotEmpty && cacheFresh) return cached;
  // NATOPT: RIPE خارج از کشور است. وقتی جهانی قطع است فقط کش معتبر است؛ شبکه نمی‌زنیم.
  if (NatNetworkDiagnosis.preferDomestic) return cached;
  // A transient source failure never removes this ASN/IP from future passes.
  try {
    final r = await http
        .get(Uri.parse('https://stat.ripe.net/data/network-info/data.json?resource=$ip&sourceapp=king-vpn'))
        .timeout(const Duration(seconds: 12));
    if (r.statusCode != 200) return cached;
    final asns = ((jsonDecode(r.body)['data']?['asns']) as List?) ?? const [];
    final out = <String>[];
    for (final a in asns) {
      final rr = await http
          .get(Uri.parse('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$a&sourceapp=king-vpn'))
          .timeout(const Duration(seconds: 12));
      if (rr.statusCode != 200) continue;
      final prefixes = ((jsonDecode(rr.body)['data']?['prefixes']) as List?) ?? const [];
      for (final pe in prefixes) {
        final pr = '${pe['prefix']}';
        if (pr.contains('/')) out.add(pr);
      }
    }
    if (out.isNotEmpty) {
      await prefs.setStringList(cacheKey, out);
      await prefs.setInt('${cacheKey}_fetched_at', DateTime.now().millisecondsSinceEpoch);
      return out;
    }
    return cached;
  } catch (_) {
    return cached;
  }
}

// FRONTSNI: کانفیگ‌های CDN: اگر SNI اصلی فیلتر شده باشد، SNI را به یک دامنه‌ی دیگر
// روی همان Cloudflare تغییر می‌دهیم و Host را همان سرور نگه می‌داریم.
// لیست کاندید؛ هر کدام که TLS روی IP باز کامل شد نگه داشته می‌شود.
// خودت می‌توانی دامنه‌های بیشتری به این لیست اضافه کنی.
// Front-SNI inventory is extensible; every configured hostname is checked.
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
  /// Net Melli discovery traverses every configured CDN and ASN prefix lazily.
  /// A small in-memory page controls instantaneous device load; no address,
  /// prefix, source, or result-count ceiling is applied.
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

    // Traverse every configured CDN range without eager CIDR expansion.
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

    // Relay endpoints are all examined; no fixed top-N selection.
    if (natRelayHosts.isNotEmpty) {
      final relayCandidates = <Server>[];
      for (final ip in natRelayHosts) {
        for (final template in directTemplates) {
          final link = nipSwapLink(template, ip);
          if (link == null) continue;
          final candidate = Server.parse(link);
          if (candidate != null) relayCandidates.add(candidate);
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

    // Iran's complete published IPv4 allocation inventory is a discovery
    // input, not a claim that every address is a VPN server. Every reachable
    // endpoint is subsequently tested with the user's real protocol config.
    final iranRanges = <String>{
      ...kIrIspRanges,
      ...await nipIranCidrs(),
      ...await nipIranAllAnnouncedPrefixes(),
    }.toList(growable: false);

    // Per-template traversal prevents one protocol/port from suppressing
    // another. Every ISP/hosting prefix is paged until exhausted or cancelled.
    for (final template in directTemplates) {
      if (abort) return false;
      if (await _natTryScan(
        <Server>[template],
        iranRanges,
        port: template.port,
        label: 'تمام بازه‌های ایران برای ${template.host}',
      )) return true;
    }

    // Expand the search to every ASN attached to every known server template.
    final discoveredPrefixes = <String>{};
    for (final template in directTemplates) {
      if (abort) return false;
      final serverIp = template.isIp ? template.host : await nipResolve(template.host);
      if (serverIp == null) continue;
      discoveredPrefixes.addAll(await nipAsnPrefixes(serverIp));
    }
    if (discoveredPrefixes.isNotEmpty) {
      final ranges = discoveredPrefixes.toList(growable: false);
      for (final template in directTemplates) {
        if (abort) return false;
        if (await _natTryScan(
          <Server>[template],
          ranges,
          port: template.port,
          label: 'تمام prefixهای ASN برای ${template.host}',
        )) return true;
      }
    }

    _set('نت ملی: پیمایش منابع و بازه‌های موجود انجام شد؛ endpoint عبوردهنده پیدا نشد');
    return false;
  }

  /// Page-based, resumable endpoint discovery. TCP reachability only creates
  /// a test input; acceptance still requires the existing VPN connection flow.
  Future<bool> _natTryScan(
    List<Server> templates,
    List<String> ranges, {
    required int port,
    required String label,
    bool front = false,
  }) async {
    if (ranges.isEmpty || templates.isEmpty || port < 1 || port > 65535) {
      return false;
    }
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
      // Batch size affects transient memory/socket pressure, never coverage.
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

    if (abort) return false;
    if (connectedCandidate) return true;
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
