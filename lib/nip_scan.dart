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
  if (cached.isNotEmpty && (cacheFresh || NatNetworkDiagnosis.preferDomestic)) return cached;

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
        .where((value) => RegExp(r'^\d+$'