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
  int concurrency = 0,
  int? want,
  Duration? budget,
  Duration timeout = const Duration(milliseconds: 1500),
  bool Function()? cancelled,
}) async {
  if (ips.isEmpty || (want != null && want <= 0)) return <NipHit>[];
  if (port < 1 || port > 65535 || timeout <= Duration.zero ||
      (budget != null && budget <= Duration.zero)) {
    return <NipHit>[];
  }
  final hits = <NipHit>[];
  final elapsed = Stopwatch()..start();
  var next = 0;

  Future<void> worker() async {
    while (true) {
      if (want != null && hits.length >= want) return;
      if (cancelled?.call() ?? false) return;
      if (budget != null && elapsed.elapsed >= budget) return;
      if (next >= ips.length) return;
      final ip = ips[next++];
      final ms = await nipTcpProbe(ip, port, timeout);
      if (cancelled?.call() ?? false) return;
      if (budget != null && elapsed.elapsed >= budget) return;
      if (ms != null && (want == null || hits.length < want)) {
        hits.add(NipHit(ip, ms));
      }
    }
  }

  final n = min(natAdaptiveConcurrency(concurrency), ips.length);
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
  final visited = <String>{};
  for (final s in list) {
    if (s.cdn) continue;
    final ip = s.isIp ? s.host : await nipResolve(s.host);
    if (ip == null || !visited.add(ip)) continue;
    await nipAsnPrefixes(ip); // همهٔ سرورهای ورودی بررسی می‌شوند؛ نتیجه در کش می‌ماند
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
    for (final a in asns) {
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

  /// نت ملی: وقتی سرورهای شناخته‌شده جواب ندادند، IP های باز ایران را پیدا
  /// می‌کند و کانفیگ‌های خود کاربر را روی آن‌ها امتحان می‌کند.
  /// موفق‌ها ذخیره می‌شوند تا دفعه‌ی بعد اول امتحان شوند.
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
    for (final e in _resMap.values) {
      if (!pool.any((x) => x.link == e.link)) pool.add(e.s);
    }
    for (final s in pool) {
      if (s.link.toLowerCase().startsWith('ss://')) continue;
      if (!seen.add(s.host)) continue;
      templates.add(s);
    }
    if (templates.isEmpty) {
      _set('برای جستجوی IP سرور نمونه نداریم؛ یک بار با سرورهای پوشه وصل شو');
      return false;
    }
    final cdnT = templates.where((s) => s.cdn).toList();
    final direct = templates.where((s) => !s.cdn).toList();

    // مرحله ۱: کانفیگ‌های CDN (SNI/Host) ← لبه‌های باز چند CDN
    // CDNDIV: Cloudflare + Fastly + AWS CloudFront + Google، نه فقط Cloudflare
    if (cdnT.isNotEmpty) {
      final ranges = _liveCdnRanges.toSet().toList()..sort();
      if (await _natTryScanRanges(cdnT, ranges,
          port: cdnT.first.port, label: 'لبه‌ی CDN', front: true)) {
        return true;
      }
      if (abort) return false;
    }
    if (direct.isEmpty) return false;

    // مرحله ۲: واسط‌های تعریف‌شده (natRelayHosts) — مستقیم امتحان می‌شوند
    if (natRelayHosts.isNotEmpty) {
      _set('نت ملی: بررسی همهٔ واسط‌های تعریف‌شده…');
      if (await _natTryScanRanges(
        direct,
        const <String>[],
        additionalAddresses: List<String>.of(natRelayHosts),
        port: direct.first.port,
        label: 'واسط‌های تعریف‌شده',
      )) return true;
      if (abort) return false;
    }
    // مرحله ۳: IP های همان شرکت هاست سرور (ASN) روی همان پورت
    final prefixes = <String>{};
    final visitedHosts = <String>{};
    for (final server in direct) {
      if (abort) return false;
      final ip = server.isIp ? server.host : await nipResolve(server.host);
      if (ip == null || !visitedHosts.add(ip)) continue;
      prefixes.addAll(await nipAsnPrefixes(ip));
    }
    if (prefixes.isNotEmpty) {
      final allPrefixes = prefixes.toList()..sort();
      if (await _natTryScanRanges(
        direct,
        allPrefixes,
        port: direct.first.port,
        label: 'IP هم‌شرکت همهٔ سرورها',
      )) return true;
      if (abort) return false;
    }

    // مرحله ۴ (IP های باز ایران) حذف شد: یک IP باز ایران فوروارد نمی‌کند،
    // پس برای REALITY/TCP وقت تلف می‌کرد و هیچ‌وقت وصل نمی‌شد.
    _set('نت ملی: واسط یا IP هم‌شرکت سالم پیدا نشد');
    return false;
  }

  /// اسکن IP ها و امتحان نتیجه‌ها با همان کانفیگ‌ها (فقط IP عوض می‌شود).
  /// front = true (CDN): برای IP های باز، SNI دامنه‌ی باز هم امتحان می‌شود.
  /// Streams every address in every supplied CIDR/range through resumable
  /// bounded slices. The slice is a memory/scheduling unit, never an inventory
  /// ceiling; hits are validated against the user's actual tunnel in each slice.
  Future<bool> _natTryScanRanges(
    List<Server> templates,
    List<String> ranges, {
    List<String> additionalAddresses = const <String>[],
    required int port,
    required String label,
    bool front = false,
  }) async {
    if (templates.isEmpty || (ranges.isEmpty && additionalAddresses.isEmpty)) {
      return false;
    }
    final normalizedRanges = ranges.map((value) => value.trim())
        .where((value) => value.isNotEmpty).toSet().toList()..sort();
    final cursorDigest = sha256.convert(
      utf8.encode(normalizedRanges.join('\n')),
    ).toString().substring(0, 20);
    final cursorKey = 'nip_range_cursor_v2_$cursorDigest';
    final prefs = normalizedRanges.isEmpty
        ? null
        : await SharedPreferences.getInstance();
    var startRange = prefs?.getInt('${cursorKey}_range') ?? 0;
    var startOffset = prefs?.getInt('${cursorKey}_offset') ?? 0;
    if (startRange < 0 || startRange >= normalizedRanges.length) {
      startRange = 0;
      startOffset = 0;
    }
    var connectedSuccessfully = false;
    var processedHits = 0;
    final modeSnapshot = nationalMode;
    bool shouldStop() => abort || connectedSuccessfully || nationalMode != modeSnapshot;
    Future<void> persistCursor(int rangeIndex, int nextOffset) async {
      final store = prefs;
      if (store == null) return;
      var nextRange = rangeIndex;
      var offset = nextOffset;
      if (offset < 0) {
        nextRange++;
        offset = 0;
      }
      if (nextRange >= normalizedRanges.length) {
        nextRange = 0;
        offset = 0;
      }
      await store.setInt('${cursorKey}_range', nextRange);
      await store.setInt('${cursorKey}_offset', offset);
    }
    _set('نت ملی: پیمایش کامل $label؛ ${normalizedRanges.length} بازه و ${additionalAddresses.length} آدرس…');

    await natScanAddressRanges(
      normalizedRanges,
      additionalAddresses: additionalAddresses,
      port: port,
      concurrency: natAdaptiveConcurrency(0),
      timeout: const Duration(milliseconds: 1500),
      cancelled: shouldStop,
      startRangeIndex: startRange,
      startOffset: startOffset,
      randomizeWithinSlice: true,
      collectHits: false,
      onCursor: prefs == null ? null : persistCursor,
      onHits: (batch) async {
        if (abort || connectedSuccessfully || batch.isEmpty) return;
        final candidates = <Server>[];
        for (final hit in batch) {
          if (abort || connectedSuccessfully) break;
          final template = templates[processedHits++ % templates.length];
          final link = nipSwapLink(template, hit.ip);
          if (link != null) {
            final candidate = Server.parse(link);
            if (candidate != null) candidates.add(candidate);
          }
          if (front) {
            final sni = await nipFindFrontSni(hit.ip, port);
            if (sni != null) {
              final frontLink = nipSwapSni(template, hit.ip, sni);
              if (frontLink != null) {
                final candidate = Server.parse(frontLink);
                if (candidate != null) candidates.add(candidate);
              }
            }
          }
        }
        if (abort || candidates.isEmpty) return;
        _set('نت ملی: اعتبارسنجی ${candidates.length} کانفیگ از $label…');
        connectedSuccessfully = await _connectLoop(candidates, trust: false);
        if (connectedSuccessfully) {
          final winner = current;
          if (winner != null) _natAdd(winner);
        }
      },
    );
    return connectedSuccessfully;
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
