part of 'main.dart';

// NIP SCAN ===================================================================
// پیدا کردن IP های باز در ایران با TCP (بدون دانلود، حجم تقریباً صفر)،
// و امتحان کانفیگ‌های خود کاربر روی آن IP ها (روش IP تمیز).

class NipHit {
  final String ip;
  final int ms;
  const NipHit(this.ip, this.ms);
}

/// بلوک CIDR مثل «5.160.0.0/16» را به فهرست IP تبدیل می‌کند.
/// برای بلوک‌های بزرگ فقط [maxPerBlock] آدرس پراکنده برمی‌گرداند.
List<String> nipExpandCidr(String cidr, {int maxPerBlock = 4096}) {
  final parts = cidr.trim().split('/');
  if (parts.length != 2) return const [];
  final octets = parts[0].split('.');
  final prefix = int.tryParse(parts[1].trim());
  if (octets.length != 4 || prefix == null || prefix < 8 || prefix > 32) {
    return const [];
  }
  int base = 0;
  for (final o in octets) {
    final v = int.tryParse(o.trim());
    if (v == null || v < 0 || v > 255) return const [];
    base = (base << 8) | v;
  }
  final size = 1 << (32 - prefix);
  final start = base & ~(size - 1) & 0xFFFFFFFF;
  final step = size > maxPerBlock ? size ~/ maxPerBlock : 1;
  final out = <String>[];
  for (var i = 0; i < size; i += step) {
    final v = start + i;
    out.add('${(v >> 24) & 255}.${(v >> 16) & 255}.${(v >> 8) & 255}.${v & 255}');
  }
  return out;
}

/// اتصال TCP به ip:port. اگر جواب داد زمان پاسخ (ms) را برمی‌گرداند، وگرنه null.
Future<int?> nipTcpProbe(String ip, int port, Duration timeout) async {
  final sw = Stopwatch()..start();
  try {
    final s = await Socket.connect(ip, port, timeout: timeout);
    sw.stop();
    s.destroy();
    return sw.elapsedMilliseconds;
  } catch (_) {
    return null;
  }
}

/// اسکن هم‌زمان. با رسیدن به [want] نتیجه، یا پایان [budget]، یا [cancelled] = true متوقف می‌شود.
Future<List<NipHit>> nipScan(
  List<String> ips, {
  int port = 443,
  int concurrency = 16,
  int want = 12,
  Duration budget = const Duration(minutes: 2),
  Duration timeout = const Duration(milliseconds: 1500),
  bool Function()? cancelled,
}) async {
  final hits = <NipHit>[];
  final deadline = DateTime.now().add(budget);
  var next = 0;

  Future<void> worker() async {
    while (true) {
      if (hits.length >= want) return;
      if (cancelled != null && cancelled()) return;
      if (DateTime.now().isAfter(deadline)) return;
      if (next >= ips.length) return;
      final ip = ips[next++];
      final ms = await nipTcpProbe(ip, port, timeout);
      if (ms != null) hits.add(NipHit(ip, ms));
    }
  }

  final n = min(concurrency.clamp(1, 16), max(ips.length, 1));
  await Future.wait(List.generate(n, (_) => worker()));
  natStableSort(hits, (a, b) => a.ms.compareTo(b.ms));
  return hits;
}

/// فهرست بلوک‌های IPv4 ایران از RIPE (یک بار دانلود و بعد کش).
Future<List<String>> nipIranCidrs() async {
  final p = await SharedPreferences.getInstance();
  final cached = p.getStringList('plus_ir_cidr');
  if (cached != null && cached.isNotEmpty) return cached;
  final c = HttpClient()..connectionTimeout = const Duration(seconds: 10);
  try {
    final req = await c
        .getUrl(Uri.parse(
            'https://stat.ripe.net/data/country-resource-list/data.json?resource=IR'))
        .timeout(const Duration(seconds: 15));
    final res = await req.close().timeout(const Duration(seconds: 20));
    final body = await res.transform(utf8.decoder).join();
    final j = jsonDecode(body);
    final raw = (j['data']['resources']['ipv4'] as List?) ?? const [];
    final list = raw.map((e) => '$e').where((e) => e.contains('/')).toList();
    if (list.isNotEmpty) await p.setStringList('plus_ir_cidr', list);
    return list;
  } catch (_) {
    return const [];
  } finally {
    c.close(force: true);
  }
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
  var n = 0;
  for (final s in list) {
    if (n >= 20) break;
    if (s.cdn) continue;
    final ip = s.isIp ? s.host : await nipResolve(s.host);
    if (ip == null) continue;
    n++;
    await nipAsnPrefixes(ip); // نتیجه خودکار در کش ذخیره می‌شود
  }
}

/// آخرین شکست RIPE برای هر IP (حافظه‌ی موقت، جدا از کش دائمی).
final Map<String, DateTime> _asnFailAt = <String, DateTime>{};

/// بلوک‌های IPv4 اعلام‌شده‌ی شرکت هاست همان IP (از RIPE Stat).
Future<List<String>> nipAsnPrefixes(String ip) async {
  final prefs = await SharedPreferences.getInstance();
  final cacheKey = 'nip_asn_v1_$ip';
  final cached = prefs.getStringList(cacheKey);
  if (cached != null && cached.isNotEmpty) return cached;
  // NATOPT: RIPE خارج از کشور است. وقتی جهانی قطع است فقط کش معتبر است؛ شبکه نمی‌زنیم.
  if (NatNetworkDiagnosis.preferDomestic) return const [];
  // NATOPT: شکست اخیر را ۱۵ دقیقه به خاطر می‌سپاریم تا هر دور جستجو ۳ بار ۱۲ ثانیه تایم‌اوت نخورد.
  final failAt = _asnFailAt[ip];
  if (failAt != null && DateTime.now().difference(failAt) < const Duration(minutes: 15)) {
    return const [];
  }
  try {
    final r = await http
        .get(Uri.parse('https://stat.ripe.net/data/network-info/data.json?resource=$ip'))
        .timeout(const Duration(seconds: 12));
    if (r.statusCode != 200) {
      _asnFailAt[ip] = DateTime.now();
      return const [];
    }
    final asns = ((jsonDecode(r.body)['data']?['asns']) as List?) ?? const [];
    final out = <String>[];
    for (final a in asns.take(2)) {
      final rr = await http
          .get(Uri.parse('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$a'))
          .timeout(const Duration(seconds: 12));
      if (rr.statusCode != 200) continue;
      final prefixes = ((jsonDecode(rr.body)['data']?['prefixes']) as List?) ?? const [];
      for (final pe in prefixes) {
        final pr = '${pe['prefix']}';
        if (pr.contains('/') && !pr.contains(':')) out.add(pr);
      }
    }
    if (out.isNotEmpty) {
      await prefs.setStringList(cacheKey, out);
    } else {
      _asnFailAt[ip] = DateTime.now();
    }
    return out;
  } catch (_) {
    _asnFailAt[ip] = DateTime.now();
    return const [];
  }
}

// FRONTSNI: کانفیگ‌های CDN: اگر SNI اصلی فیلتر شده باشد، SNI را به یک دامنه‌ی دیگر
// روی همان Cloudflare تغییر می‌دهیم و Host را همان سرور نگه می‌داریم.
// لیست کاندید؛ هر کدام که TLS روی IP باز کامل شد نگه داشته می‌شود.
// خودت می‌توانی دامنه‌های بیشتری به این لیست اضافه کنی.
// FRONTSNI: کاهش از ۱۹ به ۸ دامنه برای سرعت بیشتر nipFindFrontSni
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
  for (final sni in natFrontSnis) {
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
  static DateTime? _nipLastHunt;

  /// Net Melli discovery traverses every configured CDN and ASN prefix lazily.
  /// A small in-memory page controls instantaneous device load; no address,
  /// prefix, source, or result-count ceiling is applied.
  Future<bool> _natIpHunt() async {
    if (!nationalMode || connected || abort || KingNationalScannerCapability.isScanning) return false;
    final last = _nipLastHunt;
    if (last != null &&
        DateTime.now().difference(last) < const Duration(minutes: 4)) {
      return false;
    }
    _nipLastHunt = DateTime.now();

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
      if (seen.add(server.host)) templates.add(server);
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

    // Discover every ASN associated with each available server template,
    // then traverse every announced prefix.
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
          label: 'تمام prefixهای ASN سرور',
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
        .convert(utf8.encode('${label}|${port}|${ranges.join('|')}'))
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
