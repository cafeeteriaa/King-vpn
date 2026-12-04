part of 'main.dart';

// NPVAMPATCH ===============================================================
// بخش‌های مشترک V2Ray برای King-vpn: خواندن لینک، IP تمیز، Fragment / Mux / DNS
// ===========================================================================

bool npvParse = true;
String relayServerUrl = ''; // RELAY: لینک سرور واسط (Multi-hop)
bool cleanIpMode = true;
bool fragEnabled = false;
bool muxEnabled = false; // off by default: enable only when a server is verified compatible
bool secureDns = true;
bool blockQuic = true;
bool lanDirect = true;
bool routeOnly = false;
String fragLen = '100-200';
String fragInt = '10-20';
int muxConc = 32; // default Mux concurrency = 32 (۱۲۸ باعث HOL blocking می‌شد)
String dnsProv = 'auto';
String dnsProvActive = 'cloudflare';
DateTime? _dnsPickAt;
String? _dnsPickNetworkKey;

Future<String> _dnsNetworkKey() async {
  try {
    final interfaces = await NetworkInterface.list(includeLoopback: false);
    final rows = <String>[];
    for (final iface in interfaces) {
      final ips = iface.addresses.map((a) => a.address).toList()..sort();
      if (ips.isNotEmpty) rows.add('${iface.name}:${ips.join(',')}');
    }
    rows.sort();
    return '${nationalMode ? 'nat' : 'global'}|${rows.join('|')}';
  } catch (_) {
    return '${nationalMode ? 'nat' : 'global'}|unknown';
  }
}
const _fragLenOpts = <String>['100-200', '50-100', '10-30'];
const _fragIntOpts = <String>['10-20', '1-5', '20-40'];
const _muxOpts = <int>[4, 8, 16, 32, 64, 128];
const _dnsOpts = <String>[
  'auto',
  'cloudflare',
  'google',
  'quad9',
  'opendns',
  'adguard',
  'shecan',
  'electro',
  'radar',
  'custom',
];
const _dnsUrls = <String, List<String>>{
  'cloudflare': [
    'https://1.1.1.1/dns-query',
    '1.1.1.1',
    '1.0.0.1',
    '2606:4700:4700::1111',
  ],
  'google': [
    'https://8.8.8.8/dns-query',
    '8.8.8.8',
    '8.8.4.4',
    '2001:4860:4860::8888',
  ],
  'quad9': [
    'https://9.9.9.9/dns-query',
    '9.9.9.9',
    '149.112.112.112',
    '2620:fe::fe',
  ],
  'opendns': [
    '208.67.222.222',
    '208.67.220.220',
    '2620:119:35::35',
  ],
  'adguard': [
    'https://dns.adguard-dns.com/dns-query',
    '94.140.14.14',
    '94.140.15.15',
    '2a10:50c0::ad1:ff',
  ],
  'shecan': [
    '178.22.122.100',
    '185.51.200.2',
  ],
  'electro': [
    '78.157.42.100',
    '78.157.42.101',
  ],
  'radar': [
    '10.202.10.10',
    '10.202.10.11',
  ],
};

String effectiveDnsProv() =>
    dnsProv == 'auto' ? dnsProvActive : dnsProv;

String customDnsAddr = '';

List<String>? customDnsList() {
  if (effectiveDnsProv() != 'custom') return null;
  final a = customDnsAddr.trim();
  final parsedIp = InternetAddress.tryParse(a);
  final ipOk = parsedIp != null && parsedIp.type == InternetAddressType.IPv4;
  if (a.startsWith('https://') || ipOk) return [a];
  return null;
}

Future<int?> _probeDoh(String url, {String expectedDomain = 'google.com'}) async {
  final sw = Stopwatch()..start();
  final cl = HttpClient()..connectionTimeout = const Duration(seconds: 2);
  try {
    final req = await cl.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 2));
    req.headers.set('accept', 'application/dns-json');
    final res = await req.close().timeout(const Duration(seconds: 2));
    if (res.statusCode != 200) {
      await res.drain().timeout(const Duration(seconds: 2));
      return null;
    }
    final body = await utf8.decoder.bind(res).join().timeout(const Duration(seconds: 2));
    final decoded = jsonDecode(body);
    if (decoded is! Map || (decoded['Status'] as num?)?.toInt() != 0) return null;
    final question = decoded['Question'];
    if (question is! List || !question.any((q) => q is Map &&
        (q['name']?.toString().toLowerCase() == expectedDomain.toLowerCase() ||
         q['name']?.toString().toLowerCase() == '${expectedDomain.toLowerCase()}.') &&
        (q['type'] as num?)?.toInt() == 1)) return null;
    final answers = decoded['Answer'];
    if (answers is! List) return null;
    final valid = answers.any((a) {
      if (a is! Map || (a['type'] as num?)?.toInt() != 1) return false;
      final ip = InternetAddress.tryParse(a['data']?.toString() ?? '');
      if (ip == null || ip.type != InternetAddressType.IPv4) return false;
      final octets = ip.rawAddress;
      return NatDnsWireProbe.publicV4(octets, 0);
    });
    return valid ? sw.elapsedMilliseconds : null;
  } catch (e, stk) {
    logError(e, stk);
    return null;
  } finally {
    cl.close(force: true);
  }
}

Future<int?> _probeDnsIp(String ip) async {
  final domain = nationalMode ? 'nic.ir' : 'google.com';
  final result = await NatDnsWireProbe.probe(
    ip,
    domain,
    timeout: const Duration(seconds: 2),
  );
  return result.ok ? result.elapsedMs : null;
}

Future<String> pickBestDns({bool force = false}) async {
  if (dnsProv != 'auto') {
    dnsProvActive = dnsProv;
    return dnsProv;
  }
  final networkKey = await _dnsNetworkKey();
  if (_dnsPickNetworkKey != networkKey) {
    _dnsPickAt = null;
    _dnsPickNetworkKey = networkKey;
  }
  if (!force &&
      _dnsPickAt != null &&
      DateTime.now().difference(_dnsPickAt!) < const Duration(minutes: 10)) {
    return dnsProvActive;
  }

  const dohProbes = <String, String>{
    'cloudflare': 'https://1.1.1.1/dns-query?name=google.com&type=A',
    'google': 'https://8.8.8.8/resolve?name=google.com&type=A',
    'quad9': 'https://9.9.9.9:5053/dns-query?name=google.com&type=A',
    'adguard':
        'https://94.140.14.14/dns-query?name=google.com&type=A',
  };
  const ipProbes = <String, String>{
    'opendns': '208.67.222.222',
    'shecan': '178.22.122.100',
    'electro': '78.157.42.100',
    'radar': '10.202.10.10',
  };

  String best = dnsProvActive.isNotEmpty ? dnsProvActive : 'cloudflare';
  var bestMs = 1 << 30;
  var foundValidResolver = false;
  // During a domestic-only outage do not spend the first DNS-selection window
  // on global DoH endpoints. Probe only domestic resolvers with a real .ir query.
  final selectedDohProbes = nationalMode
      ? const <String, String>{}
      : dohProbes;
  final selectedIpProbes = nationalMode
      ? const <String, String>{
          'shecan': '178.22.122.100',
          'electro': '78.157.42.100',
          'radar': '10.202.10.10',
        }
      : ipProbes;

  await Future.wait([
    ...selectedDohProbes.entries.map((e) async {
      final ms = await _probeDoh(e.value, expectedDomain: 'google.com');
      if (ms != null && ms < bestMs) {
        bestMs = ms;
        best = e.key;
        foundValidResolver = true;
      }
    }),
    ...selectedIpProbes.entries.map((e) async {
      final ms = await _probeDnsIp(e.value);
      if (ms != null && ms < bestMs) {
        bestMs = ms;
        best = e.key;
        foundValidResolver = true;
      }
    }),
  ]);

  if (foundValidResolver) dnsProvActive = best;
  else dbg('DNS auto: no resolver returned a validated answer; keeping previous provider=$dnsProvActive');
  _dnsPickNetworkKey = networkKey;
  _dnsPickAt = DateTime.now();
  return dnsProvActive;
}

const _lanCidrs = <String>[
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '127.0.0.0/8',
  '169.254.0.0/16',
];
bool iranMore = true;

// KING CONFIG FORGERY: default profile is intentionally empty; existing behavior
// is unchanged until an explicit profile is supplied by settings or an owner action.
KingConfigTransformationProfile kingConfigTransformationProfile =
    const KingConfigTransformationProfile();
Map<String, Map<String, String>> kingConfigLastReport = <String, Map<String, String>>{};

const String _kingConfigProfileStorageKey = 'king_config_forgery_profile_v1';
const FlutterSecureStorage _kingConfigProfileSecureStorage = FlutterSecureStorage();

void setKingConfigTransformationProfile(KingConfigTransformationProfile profile) {
  kingConfigTransformationProfile = profile;
}

Future<void> saveKingConfigTransformationProfile(
    KingConfigTransformationProfile profile) async {
  try {
    final safeProfile =
        KingConfigTransformationProfile.fromJson(profile.toJson());
    final encoded = jsonEncode(safeProfile.toJson());

    // Profiles can contain owner-supplied TLS/REALITY credentials and HTTP
    // authentication headers. Store the complete profile in encrypted storage,
    // verify the write, and only then retire the legacy plaintext preference.
    await _kingConfigProfileSecureStorage.write(
      key: _kingConfigProfileStorageKey,
      value: encoded,
    );
    final persisted = await _kingConfigProfileSecureStorage.read(
      key: _kingConfigProfileStorageKey,
    );
    if (persisted != encoded) {
      dbg('KING Config Forgery: encrypted profile write was not verified');
      return;
    }

    final prefs = await SharedPreferences.getInstance();
    final legacyRemoved = await prefs.remove(_kingConfigProfileStorageKey);
    kingConfigTransformationProfile = safeProfile;
    dbg(legacyRemoved
        ? 'KING Config Forgery: encrypted transformation profile saved'
        : 'KING Config Forgery: encrypted profile saved; legacy plaintext copy could not be retired');
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> loadKingConfigTransformationProfile() async {
  try {
    final prefs = await SharedPreferences.getInstance();
    String? secureRaw;
    try {
      secureRaw = await _kingConfigProfileSecureStorage.read(
        key: _kingConfigProfileStorageKey,
      );
    } catch (e, stk) {
      // Keep legacy profile loading available if secure storage is temporarily
      // unavailable; never delete the legacy copy unless migration verifies.
      logError(e, stk);
    }

    String? raw;
    Map? decoded;
    var secureProfileLoaded = false;
    if (secureRaw != null && secureRaw.trim().isNotEmpty) {
      try {
        final candidate = jsonDecode(secureRaw);
        if (candidate is Map) {
          raw = secureRaw;
          decoded = candidate;
          secureProfileLoaded = true;
        }
      } catch (e, stk) {
        // A corrupt encrypted value must not hide a valid legacy profile.
        logError(e, stk);
      }
    }

    if (decoded == null) {
      raw = prefs.getString(_kingConfigProfileStorageKey);
      if (raw == null || raw.trim().isEmpty) return;
      final candidate = jsonDecode(raw);
      if (candidate is! Map) return;
      decoded = candidate;
    }

    kingConfigTransformationProfile =
        KingConfigTransformationProfile.fromJson(decoded);
    dbg(secureProfileLoaded
        ? 'KING Config Forgery: encrypted transformation profile loaded'
        : 'KING Config Forgery: legacy transformation profile loaded');

    if (!secureProfileLoaded && raw != null) {
      try {
        await _kingConfigProfileSecureStorage.write(
          key: _kingConfigProfileStorageKey,
          value: raw,
        );
        final persisted = await _kingConfigProfileSecureStorage.read(
          key: _kingConfigProfileStorageKey,
        );
        if (persisted == raw) {
          final legacyRemoved = await prefs.remove(_kingConfigProfileStorageKey);
          dbg(legacyRemoved
              ? 'KING Config Forgery: legacy profile migrated to encrypted storage'
              : 'KING Config Forgery: encrypted migration verified; legacy plaintext copy could not be retired');
        } else {
          dbg('KING Config Forgery: legacy profile retained; migration not verified');
        }
      } catch (e, stk) {
        // Legacy data remains intact so a transient keystore failure cannot
        // destroy the user's saved profile.
        logError(e, stk);
      }
    }
  } catch (e, stk) {
    logError(e, stk);
  }
}

String _kingApplyConfigTransformations(String cfg) {
  if (kingConfigTransformationProfile.requestedKeys.isEmpty) {
    kingConfigLastReport = <String, Map<String, String>>{};
    return _kingStripRuntimeTrafficProfileEvidence(cfg);
  }
  kingConfigLastReport = <String, Map<String, String>>{};
  try {
    final decoded = jsonDecode(cfg);
    if (decoded is! Map) {
      kingConfigLastReport = <String, Map<String, String>>{
        'Config Round-trip': <String, String>{
          'status': KingConfigProfileTransformationEngine.invalid,
          'detail': 'Config root must be a JSON object',
        },
      };
      return cfg;
    }
    // Runtime evidence travels with the exact config produced by natCfg.
    // Consume it once, preventing cross-server/scanner state leakage.
    final runtimeEvidence = decoded.remove('kingRuntimeTrafficProfileEvidence');
    Map<String, String>? runtimeTrafficReport;
    if (runtimeEvidence is String) {
      // Only a live, process-local nonce created by natCfg can yield a report.
      // Consume it once; arbitrary or replayed JSON metadata is ignored.
      final pending = _kingPendingTrafficProfileReports.remove(runtimeEvidence);
      if (pending != null) {
        runtimeTrafficReport = Map<String, String>.from(pending);
      }
    }
    final transformed = KingConfigProfileTransformationEngine.apply(
        decoded, kingConfigTransformationProfile);
    kingConfigLastReport = KingConfigProfileTransformationEngine.reportFrom(transformed)
        .map((key, value) => MapEntry(key, Map<String, String>.from(value as Map)));
    if (runtimeTrafficReport != null) {
      kingConfigLastReport['Traffic Transformation Profile'] =
          Map<String, String>.from(runtimeTrafficReport);
      kingConfigLastReport['Traffic Transformation Profiles'] =
          Map<String, String>.from(runtimeTrafficReport);
      final aggregate = kingConfigLastReport['Config Forgery Engine'];
      if (aggregate != null) {
        aggregate['status'] =
            KingConfigProfileTransformationEngine.combineStatuses(
          <String>[
            aggregate['status'] ?? KingConfigProfileTransformationEngine.notApplied,
            runtimeTrafficReport['status'] ??
                KingConfigProfileTransformationEngine.notApplied,
          ],
          ignoreNotApplied: false,
        );
      }
    }
    // Keep diagnostic metadata outside the JSON passed to Xray.
    transformed.remove('kingConfigTransformationReport');
    transformed.remove('kingConfigRequestedCapabilities');
      transformed.remove('kingConfigRequestedComponentIds');
    transformed.remove('kingConfigRuntimeVerification');
    transformed.remove('kingConfigVerificationOutboundIndex');
    transformed.remove('kingTrafficTransformationProfile');
    transformed.remove('kingRuntimeTrafficProfileEvidence');
    return jsonEncode(transformed);
  } catch (e, stk) {
    logError(e, stk);
    kingConfigLastReport = <String, Map<String, String>>{
      'Config Round-trip': <String, String>{
        'status': KingConfigProfileTransformationEngine.invalid,
        'detail': 'Config transformation failed safely',
      },
    };
    return _kingStripRuntimeTrafficProfileEvidence(cfg);
  }
}

String _kingStripRuntimeTrafficProfileEvidence(String cfg) {
  try {
    final decoded = jsonDecode(cfg);
    if (decoded is! Map) return cfg;
    decoded.remove('kingRuntimeTrafficProfileEvidence');
    decoded.remove('kingConfigTransformationReport');
    decoded.remove('kingConfigRequestedCapabilities');
      decoded.remove('kingConfigRequestedComponentIds');
    decoded.remove('kingConfigRuntimeVerification');
    decoded.remove('kingConfigVerificationOutboundIndex');
    decoded.remove('kingTrafficTransformationProfile');
    return jsonEncode(decoded);
  } catch (_) {
    return cfg;
  }
}

final List<String> _npvUrls = [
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
];

final RegExp _zeroWidth =
    RegExp('[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]');
final RegExp _pctScheme =
    RegExp(r'^(vmess|vless|trojan|ss)%3a%2f%2f', caseSensitive: false);
final RegExp _anyScheme = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.\-]{1,12})://(.+)$');
final RegExp _b64Body = RegExp(r'^[A-Za-z0-9+/_\-=\s]+$');

String npvClean(String s) {
  if (!npvParse) return s;
  var t = s.replaceAll(_zeroWidth, '').trim();
  if (t.contains('&amp;')) t = t.replaceAll('&amp;', '&');
  if (t.contains(r'\/')) t = t.replaceAll(r'\/', '/');
  if (t.contains('%3') || t.contains('%3A')) {
    final m = _pctScheme.firstMatch(t);
    if (m != null) t = '${m.group(1)}://${t.substring(m.end)}';
  }
  while (t.isNotEmpty && (t.endsWith(',') || t.endsWith(';') || t.endsWith("'"))) {
    t = t.substring(0, t.length - 1);
  }
  return t;
}

String? _b64Text(String raw) {
  try {
    final c = raw.replaceAll(RegExp(r'\s'), '').replaceAll('-', '+').replaceAll('_', '/');
    if (c.length < 16) return null;
    return utf8.decode(base64.decode(base64.normalize(c)), allowMalformed: true);
  } catch (e, stk) {
    logError(e, stk);
    return null;
  }
}

String? npvNormalizeLink(String line) {
  if (!npvParse) return null;
  final t = npvClean(line);
  String payload;
  final m = _anyScheme.firstMatch(t);
  if (m != null) {
    payload = m.group(2)!;
    final h = payload.indexOf('#');
    if (h >= 0) payload = payload.substring(0, h);
    try {
      payload = Uri.decodeComponent(payload);
    } catch (e, st) { logError(e, st); }
  } else {
    payload = t;
  }
  if (!_b64Body.hasMatch(payload)) return null;
  final txt = _b64Text(payload);
  if (txt == null) return null;
  final lm = _linkRe.firstMatch(txt);
  if (lm != null) return lm.group(0);
  final tt = txt.trimLeft();
  if (tt.startsWith('{') || tt.startsWith('[')) {
    try {
      final l = npvJsonToLinks(jsonDecode(tt));
      if (l.isNotEmpty) return l.first;
    } catch (e, stk) { logError(e, stk); }
  }
  return null;
}

List<String> npvSplit(String text) {
  final plain = text.split(RegExp(r'[\r\n]+'));
  if (!npvParse) return plain;
  final out = <String>[];
  final t = text.replaceAll(_zeroWidth, '').trim();
  if (t.isEmpty) return out;
  if (t.startsWith('{') || t.startsWith('[')) {
    try {
      out.addAll(npvJsonToLinks(jsonDecode(t)));
      if (out.isNotEmpty) return out;
    } catch (e, stk) { logError(e, stk); }
  }
  if (!t.contains('://') && _b64Body.hasMatch(t)) {
    final d = _b64Text(t);
    if (d != null && d.contains('://')) return npvSplit(d);
  }
  for (final raw in plain) {
    final line = npvClean(raw);
    if (line.isEmpty) continue;
    final ms = _linkRe.allMatches(line).toList();
    if (ms.isNotEmpty) {
      for (final m in ms) {
        out.add(npvClean(m.group(0)!));
      }
      continue;
    }
    final alt = npvNormalizeLink(line);
    if (alt != null) out.add(alt);
  }
  return out;
}

List<String> npvJsonToLinks(dynamic j, {int depth = 0}) {
  final out = <String>[];
  if (depth > 3) return out;
  if (j is List) {
    for (final e in j) {
      out.addAll(npvJsonToLinks(e, depth: depth + 1));
    }
    return out;
  }
  if (j is! Map) return out;
  final remark = (j['remarks'] ?? j['ps'] ?? j['remark'] ?? '').toString();
  if (j['outbounds'] is List) {
    for (final o in (j['outbounds'] as List)) {
      final l = _npvOutboundLink(o, remark);
      if (l != null) out.add(l);
    }
    return out;
  }
  final l = _npvOutboundLink(j, remark);
  if (l != null) out.add(l);
  return out;
}

String? _npvOutboundLink(dynamic o, String remark) {
  try {
    if (o is! Map) return null;
    final proto = (o['protocol'] ?? '').toString().toLowerCase();
    if (!const {'vmess', 'vless', 'trojan', 'shadowsocks'}.contains(proto)) {
      return null;
    }
    final st = (o['streamSettings'] is Map) ? o['streamSettings'] as Map : const {};
    final net = (st['network'] ?? 'tcp').toString();
    final sec = (st['security'] ?? 'none').toString();
    final tag = (o['tag'] ?? '').toString();
    final name = remark.isNotEmpty
        ? remark
        : ((tag.isEmpty || tag == 'proxy') ? 'V2Ray' : tag);
    final settings = (o['settings'] is Map) ? o['settings'] as Map : const {};

    final q = <String, String>{'type': net, 'security': sec};
    if (net == 'ws' && st['wsSettings'] is Map) {
      final w = st['wsSettings'] as Map;
      if (w['path'] != null) q['path'] = w['path'].toString();
      final h = (w['headers'] is Map ? (w['headers'] as Map)['Host'] : null) ?? w['host'];
      if (h != null) q['host'] = h.toString();
    } else if (net == 'grpc' && st['grpcSettings'] is Map) {
      final g = st['grpcSettings'] as Map;
      if (g['serviceName'] != null) q['serviceName'] = g['serviceName'].toString();
    } else if ((net == 'httpupgrade' || net == 'xhttp' || net == 'splithttp') &&
        st['${net}Settings'] is Map) {
      final w = st['${net}Settings'] as Map;
      if (w['path'] != null) q['path'] = w['path'].toString();
      if (w['host'] != null) q['host'] = w['host'].toString();
    }
    if (sec == 'tls' && st['tlsSettings'] is Map) {
      final t = st['tlsSettings'] as Map;
      if (t['serverName'] != null) q['sni'] = t['serverName'].toString();
      if (t['fingerprint'] != null) q['fp'] = t['fingerprint'].toString();
      if (t['alpn'] is List) q['alpn'] = (t['alpn'] as List).join(',');
    } else if (sec == 'reality' && st['realitySettings'] is Map) {
      final r = st['realitySettings'] as Map;
      if (r['serverName'] != null) q['sni'] = r['serverName'].toString();
      if (r['fingerprint'] != null) q['fp'] = r['fingerprint'].toString();
      if (r['publicKey'] != null) q['pbk'] = r['publicKey'].toString();
      if (r['shortId'] != null) q['sid'] = r['shortId'].toString();
      if (r['spiderX'] != null) q['spx'] = r['spiderX'].toString();
    }

    if (proto == 'vmess' || proto == 'vless') {
      final vnl = settings['vnext'];
      // SAFE: آرایه‌ی خالی از یک منبع خارجی نباید با first استثنا بیندازد
      final vn = (vnl is List && vnl.isNotEmpty && vnl.first is Map) ? vnl.first as Map : null;
      if (vn == null) return null;
      final users = vn['users'];
      if (users is! List || users.isEmpty) return null;
      final u = users.first;
      if (u is! Map) return null;
      final addr = vn['address']?.toString() ?? '';
      if (addr.isEmpty) return null;
      final port = int.tryParse('${vn['port']}') ?? 0;
      if (port <= 0 || port > 65535) return null;
      if (proto == 'vless') {
        q['encryption'] = (u['encryption'] ?? 'none').toString();
        if ((u['flow'] ?? '').toString().isNotEmpty) q['flow'] = u['flow'].toString();
        return Uri(
                scheme: 'vless',
                userInfo: u['id'].toString(),
                host: addr,
                port: port,
                queryParameters: q,
                fragment: name)
            .toString();
      }
      final m = <String, dynamic>{
        'v': '2',
        'ps': name,
        'add': addr,
        'port': port.toString(),
        'id': u['id'].toString(),
        'aid': (u['alterId'] ?? 0).toString(),
        'scy': (u['security'] ?? 'auto').toString(),
        'net': net,
        'type': 'none',
        'host': q['host'] ?? '',
        'path': net == 'grpc' ? (q['serviceName'] ?? '') : (q['path'] ?? ''),
        'tls': sec == 'tls' ? 'tls' : '',
        'sni': q['sni'] ?? '',
        'alpn': q['alpn'] ?? '',
        'fp': q['fp'] ?? '',
      };
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(m)))}';
    }
    final svl = settings['servers'];
    final sv = (svl is List && svl.isNotEmpty && svl.first is Map) ? svl.first as Map : null;
    if (sv == null) return null;
    final addr = sv['address']?.toString() ?? '';
    if (addr.isEmpty) return null;
    final port = int.tryParse('${sv['port']}') ?? 0;
    if (port <= 0 || port > 65535) return null;
    if (proto == 'trojan') {
      return Uri(
              scheme: 'trojan',
              userInfo: sv['password'].toString(),
              host: addr,
              port: port,
              queryParameters: q,
              fragment: name)
          .toString();
    }
    final ui = base64
        .encode(utf8.encode('${sv['method']}:${sv['password']}'))
        .replaceAll('=', '');
    return 'ss://$ui@$addr:$port#${Uri.encodeComponent(name)}';
  } catch (e, stk) {
    logError(e, stk);
    return null;
  }
}

class CleanIp {
  final String ip;
  final int ms;
  final int port;
  CleanIp(this.ip, this.ms, [this.port = 443]);
}

List<CleanIp> cleanIps = [];
DateTime? cleanIpsAt;
String cleanIpStatus = '';
Future<void>? _cleanBusy;
bool _cleanLoaded = false;
String _cleanOp = '';
int _cleanRot = 0;

const _cfRanges = <String>[
  '104.16.0.0/13',
  '172.64.0.0/13',
  '162.158.0.0/15',
  '188.114.96.0/20',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '198.41.128.0/17',
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '131.0.72.0/22',
];

// CDNDIV: Fastly's published anycast ranges — a second CDN pool so a
// block of Cloudflare's ranges doesn't take out all CDN-fronted servers.
const _fastlyRanges = <String>[
  '151.101.0.0/16',
  '199.232.0.0/16',
  '23.235.32.0/20',
  '43.249.72.0/22',
  '103.244.50.0/24',
  '104.156.80.0/20',
  '140.248.64.0/18',
  '146.75.0.0/17',
];

// CDNDIV: Amazon CloudFront's published edge ranges (subset of
// ip-ranges.amazonaws.com filtered to the CLOUDFRONT service).
const _awsCfRanges = <String>[
  '13.32.0.0/15',
  '13.224.0.0/14',
  '52.84.0.0/15',
  '54.182.0.0/16',
  '54.192.0.0/16',
  '54.230.0.0/16',
  '54.239.128.0/18',
  '204.246.164.0/22',
  '205.251.192.0/19',
];

// CDNDIV: Google's published edge/anycast ranges used by Google Cloud
// CDN / Google Front (subset of goog.json).
const _gcpCdnRanges = <String>[
  '34.96.0.0/20',
  '34.104.0.0/20',
  '142.250.0.0/15',
  '172.217.0.0/16',
  '172.253.0.0/16',
  '108.177.0.0/17',
];

// CDNDIV: static multi-CDN pool used as the safe fallback (and initial
// value) whenever the live range fetch below has not run yet or fails.
const _allCdnRanges = <String>[
  ..._cfRanges,
  ..._fastlyRanges,
  ..._awsCfRanges,
  ..._gcpCdnRanges,
];

// CDNDIV: the pool actually used for national-mode CDN-IP scanning.
// Starts as the static multi-CDN list above; refreshCdnRanges() below
// swaps it for a live-fetched version when one succeeds, so a change on
// any single CDN's side never has to wait for an app update.
List<String> _liveCdnRanges = List<String>.of(_allCdnRanges);
DateTime? _cdnRangesFetchedAt;
DateTime? _cdnRangesTriedAt;
bool _cdnRangesBusy = false;

// PERFFIX: decoding the multi-MB AWS/Google JSON on the UI isolate froze the app.
// این تابع سراسری است تا compute() بتواند آن را در isolate پس‌زمینه اجرا کند.
dynamic cdnJsonDecodeBg(String body) => jsonDecode(body);

// CDNDIV: pulls each CDN's own published range list and merges whatever
// succeeds into _liveCdnRanges. Safe to call repeatedly (it no-ops while
// already running, and keeps the previous working list on any failure).
Future<void> refreshCdnRanges() async {
  if (_cdnRangesBusy) return;
  final last = _cdnRangesFetchedAt;
  if (last != null && DateTime.now().difference(last) < const Duration(hours: 6)) return;
  // اگر آخرین تلاش ناموفق بود، تا ۱۰ دقیقه دوباره تلاش نکن (نت ملی = endpoint ها بسته)
  final tried = _cdnRangesTriedAt;
  if (tried != null && DateTime.now().difference(tried) < const Duration(minutes: 10)) return;
  _cdnRangesTriedAt = DateTime.now();
  _cdnRangesBusy = true;
  try {
    final merged = <String>{};
    var liveOk = 0;
    // هر CDN جدا: اگر دریافتش شکست خورد، لیست استاتیک خودش جایگزین می‌شود
    // (قبلاً فقط CDNهای موفق می‌ماندند و بقیه از استخر حذف می‌شدند).
    Future<void> pull(String label, List<String> fallback, int cap,
        Future<List<String>> Function() fetch) async {
      var got = const <String>[];
      try {
        got = await fetch().timeout(const Duration(seconds: 8));
      } catch (e, stk) {
        logError(e, stk);
      }
      if (got.length < 3) {
        merged.addAll(fallback);
        return;
      }
      // رنج‌های استاتیک همیشه می‌مانند؛ رنج‌های زنده تا سقف cap اضافه می‌شوند
      merged.addAll(fallback);
      merged.addAll(got.take(cap));
      liveOk++;
    }

    await pull('cloudflare', _cfRanges, 64, () async {
      final res = await http.get(Uri.parse('https://www.cloudflare.com/ips-v4'));
      if (res.statusCode != 200) return const <String>[];
      return res.body
          .split(RegExp(r'[\r\n]+'))
          .map((e) => e.trim())
          .where((e) => e.contains('/'))
          .toList();
    });

    await pull('fastly', _fastlyRanges, 48, () async {
      final res = await http.get(Uri.parse('https://api.fastly.com/public-ip-list'));
      if (res.statusCode != 200) return const <String>[];
      final j = await compute(cdnJsonDecodeBg, res.body);
      final addrs = j is Map ? j['addresses'] : null;
      if (addrs is! List) return const <String>[];
      return addrs.whereType<String>().toList();
    });

    await pull('aws-cloudfront', _awsCfRanges, 96, () async {
      final res = await http.get(Uri.parse('https://ip-ranges.amazonaws.com/ip-ranges.json'));
      if (res.statusCode != 200) return const <String>[];
      final j = await compute(cdnJsonDecodeBg, res.body);
      final list = j is Map ? j['prefixes'] : null;
      if (list is! List) return const <String>[];
      return list
          .whereType<Map>()
          .where((p) => p['service'] == 'CLOUDFRONT')
          .map((p) => (p['ip_prefix'] ?? '').toString())
          .where((s) => s.contains('/'))
          .toList();
    });

    await pull('google', _gcpCdnRanges, 48, () async {
      final res = await http.get(Uri.parse('https://www.gstatic.com/ipranges/goog.json'));
      if (res.statusCode != 200) return const <String>[];
      final j = await compute(cdnJsonDecodeBg, res.body);
      final list = j is Map ? j['prefixes'] : null;
      if (list is! List) return const <String>[];
      return list
          .whereType<Map>()
          .map((p) => (p['ipv4Prefix'] ?? '').toString())
          .where((s) => s.contains('/'))
          .toList();
    });

    if (merged.length >= 10) {
      _liveCdnRanges = merged.toList();
      if (liveOk > 0) _cdnRangesFetchedAt = DateTime.now();
      dbg('CDNDIV: live CDN ranges refreshed (${_liveCdnRanges.length} blocks)');
    }
  } catch (e, stk) {
    logError(e, stk);
  } finally {
    _cdnRangesBusy = false;
  }
}

// ECH: Encrypted Client Hello (اختیاری). فقط وقتی لینک پارامتر `ech=` داشته باشد
// (و security=tls باشد، نه reality) به tlsSettings همان outbound اضافه می‌شود:
//   ech=<ECHConfigList بیس۶۴>  یا  ech=example.com+udp://1.1.1.1  (جستجوی DNS)
// بدون پارامتر ech، کانفیگ دقیقاً همان قبلی برمی‌گردد. هر خطایی => کانفیگ بدون تغییر.
String echFromLink(String link) {
  try {
    final low = link.trim().toLowerCase();
    if (low.startsWith('vless://') ||
        low.startsWith('trojan://') ||
        low.startsWith('ss://')) {
      final u = Uri.tryParse(link.trim());
      return (u?.queryParameters['ech'] ?? '').replaceAll(' ', '+').trim();
    } else if (low.startsWith('vmess://')) {
      var b = link.trim().substring(8).split('#').first;
      b = b.replaceAll('-', '+').replaceAll('_', '/');
      while (b.length % 4 != 0) {
        b += '=';
      }
      final m = jsonDecode(utf8.decode(base64.decode(b)));
      if (m is Map) return (m['ech'] ?? '').toString().trim();
    }
  } catch (e, st) {
    logError(e, st);
  }
  return '';
}

// ECH فعال است ⇒ serverName داخلی (SNI واقعی) است و نباید توسط سوییچ‌های
// SNI نت ملی (cdnjs و ...) عوض شود، وگرنه هندشیک ECH خراب می‌شود.
bool tlsHasEch(Map tls) => (tls['echConfigList'] ?? '').toString().isNotEmpty;

String echApply(String link, String cfg) {
  try {
    final ech = echFromLink(link);
    if (ech.isEmpty) return cfg;
    final j = jsonDecode(cfg);
    if (j is! Map) return cfg;
    final outs = j['outbounds'] ?? j['outbound'];
    if (outs is! List) return cfg;
    var changed = false;
    for (final o in outs) {
      if (o is! Map) continue;
      final st = o['streamSettings'];
      if (st is! Map || st['security'] != 'tls') continue;
      final tls = st['tlsSettings'];
      if (tls is! Map) continue;
      tls['echConfigList'] = ech;
      changed = true;
      break; // فقط outbound اصلی پروکسی (اولین outbound با TLS)
    }
    if (changed) dbg('ECH: echConfigList روی کانفیگ اعمال شد');
    return changed ? jsonEncode(j) : cfg;
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

bool _cleanOk(String ip) {
  final a = InternetAddress.tryParse(ip);
  return a != null && a.type == InternetAddressType.IPv4 && !_privateIp(a);
}

List<String> _cidrSample(String cidr, int n, Random r) {
  final p = cidr.split('/');
  if (p.length != 2) return const [];
  final a = InternetAddress.tryParse(p[0]);
  final bits = int.tryParse(p[1]);
  if (a == null ||
      a.type != InternetAddressType.IPv4 ||
      bits == null ||
      bits < 8 ||
      bits > 32) {
    return const [];
  }
  final b = a.rawAddress;
  final base = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
  final span = 1 << (32 - bits);
  final mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF;
  final net = base & mask;
  final out = <String>[];
  for (var i = 0; i < n; i++) {
    final off = span <= 2 ? 0 : 1 + r.nextInt(span - 2);
    final v = net + off;
    out.add('${(v >> 24) & 255}.${(v >> 16) & 255}.${(v >> 8) & 255}.${v & 255}');
  }
  return out;
}

Future<List<String>> _cleanCandidates() async {
  final r = Random();
  final set = <String>{};
  var ranges = List<String>.of(_cfRanges);
  try {
    final res = await http
        .get(Uri.parse('https://www.cloudflare.com/ips-v4'))
        .timeout(const Duration(seconds: 8));
    if (res.statusCode == 200) {
      final live = res.body
          .split(RegExp(r'[\r\n]+'))
          .map((e) => e.trim())
          .where((e) => e.contains('/'))
          .toList();
      if (live.length >= 5) ranges = live;
    }
  } catch (e, stk) { logError(e, stk); }
  for (final c in ranges) {
    set.addAll(_cidrSample(c, 28, r).where(_cleanOk));
  }
  final l = set.toList()..shuffle(r);
  return l.take(240).toList();
}

Future<String> _cfRead(Socket k, Duration t) async {
  final data = <int>[];
  try {
    await for (final c in k.timeout(t, onTimeout: (sink) => sink.close())) {
      data.addAll(c);
      if (data.length > 1500) break;
    }
  } catch (e, stk) { logError(e, stk); }
  return utf8.decode(data, allowMalformed: true).toLowerCase();
}

Future<int?> _cfProbeMs(String ip, Duration t) async {
  final sw = Stopwatch()..start();
  Socket? raw;
  Socket? k;
  try {
    raw = await Socket.connect(ip, 443, timeout: t);
    k = await SecureSocket.secure(raw,
            host: 'cloudflare.com',
            onBadCertificate: (_) => true,
            supportedProtocols: const ['http/1.1'])
        .timeout(t);
    k.write(
        'GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n');
    await k.flush();
    final txt = await _cfRead(k, t);
    sw.stop();
    if (txt.contains('cloudflare')) return sw.elapsedMilliseconds;
  } catch (e, stk) {
    logError(e, stk);
  } finally {
    k?.destroy();
    raw?.destroy();
  }
  Socket? h;
  try {
    final sw2 = Stopwatch()..start();
    h = await Socket.connect(ip, 80, timeout: t);
    h.write(
        'GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n');
    await h.flush();
    final txt = await _cfRead(h, t);
    sw2.stop();
    if (txt.contains('cloudflare')) return sw2.elapsedMilliseconds + 40;
  } catch (e, stk) {
    logError(e, stk);
  } finally {
    h?.destroy();
  }
  return null;
}

final ValueNotifier<int> cleanTick = ValueNotifier<int>(0);

Future<void> _doRefreshClean() async {
  try {
    cleanIpStatus = 'در حال جمع‌آوری IP...';
    cleanTick.value++;
    final c = await _cleanCandidates();
    final res = <CleanIp>[];
    var done = 0;
    await pool<String>(c, 20, (ip) async {
      if (res.length >= 20) return;
      final ms = await _cfProbeMs(ip, const Duration(milliseconds: 3500));
      done++;
      if (ms != null) res.add(CleanIp(ip, ms));
      if (done % 5 == 0) {
        cleanIpStatus = 'در حال تست... $done از ${c.length} • ${res.length} سالم';
        cleanTick.value++;
      }
      await Future.delayed(const Duration(milliseconds: 20));
    }).timeout(const Duration(seconds: 40), onTimeout: () {});
    res.sort((a, b) => a.ms.compareTo(b.ms));
    cleanIps = res.take(20).toList();
    cleanIpsAt = DateTime.now();
    cleanIpStatus = '${cleanIps.length} IP سالم از ${c.length} تست';
    await _saveCleanIps();
    await goldMergeIps(res);
  } catch (e, stk) {
    logError(e, stk);
    cleanIpStatus = 'خطا در دریافت IP';
  }
  cleanTick.value++;
}

Future<void> refreshCleanIps() {
  final cur = _cleanBusy;
  if (cur != null) return cur;
  final f = _doRefreshClean().whenComplete(() {
    _cleanBusy = null;
    cleanTick.value++;
  });
  _cleanBusy = f;
  return f;
}

Future<void> _saveCleanIps() async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(
        'cip_list_$natOpKey', jsonEncode(cleanIps.map((e) => [e.ip, e.ms, e.port]).toList()));
    await p.setInt('cip_at_$natOpKey', DateTime.now().millisecondsSinceEpoch);
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> _loadCleanIps() async {
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString('cip_list_$natOpKey');
    if (s == null) return;
    cleanIps = (jsonDecode(s) as List).map<CleanIp>((e) {
      final x = e as List;
      return CleanIp(x[0].toString(), (x[1] as num).toInt(),
          x.length > 2 ? (x[2] as num).toInt() : 443);
    }).toList();
    final at = p.getInt('cip_at_$natOpKey');
    if (at != null) cleanIpsAt = DateTime.fromMillisecondsSinceEpoch(at);
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<String?> pickCleanIp() async {
  if (!_cleanLoaded || _cleanOp != natOpKey) {
    _cleanLoaded = true;
    if (_cleanOp != natOpKey) {
      cleanIps = [];
      cleanIpsAt = null;
    }
    _cleanOp = natOpKey;
    await _loadCleanIps();
  }
  await goldLoad();
  if (nationalMode) {
    final g = goldIpList();
    if (g.isNotEmpty) {
      cleanIps = g;
      final n = min(5, cleanIps.length);
      return cleanIps[_cleanRot++ % n].ip;
    }
  }
  final stale = cleanIpsAt == null ||
      DateTime.now().difference(cleanIpsAt!) > const Duration(hours: 6);
  if (cleanIps.isEmpty) {
    await refreshCleanIps();
  } else if (stale) {
    refreshCleanIps();
  }
  if (cleanIps.isEmpty) return null;
  final n = min(5, cleanIps.length);
  return cleanIps[_cleanRot++ % n].ip;
}

const _iranMoreDomains = <String>[
  'domain:sheypoor.com',
  'domain:ninisite.com',
  'domain:zoodfood.com',
  'domain:bamilo.com',
  'domain:okala.com',
  'domain:varzesh3.com',
  'domain:tgju.org',
];

String withNpvAmCore(String cfg) {
  final moreIr = iranRoute && iranMore;
  if (!fragEnabled &&
      !muxEnabled &&
      !secureDns &&
      !moreIr &&
      !blockQuic &&
      !lanDirect &&
      !routeOnly) {
    return _kingApplyConfigTransformations(cfg);
  }
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final outs = (j['outbounds'] as List?) ?? <dynamic>[];

    String directTag() {
      for (final o in outs) {
        if (o is Map &&
            o['protocol'] == 'freedom' &&
            o['tag'] != null &&
            o['tag'] != 'frag-out') {
          return o['tag'].toString();
        }
      }
      outs.add({'tag': 'npv-direct', 'protocol': 'freedom', 'settings': {}});
      return 'npv-direct';
    }

    String blockTag() {
      for (final o in outs) {
        if (o is Map && o['protocol'] == 'blackhole' && o['tag'] != null) {
          return o['tag'].toString();
        }
      }
      outs.add({'tag': 'npv-block', 'protocol': 'blackhole', 'settings': {}});
      return 'npv-block';
    }

    final pre = <dynamic>[];
    if (blockQuic) {
      pre.add({
        'type': 'field',
        'network': 'udp',
        'port': '443',
        'outboundTag': blockTag(),
      });
    }
    if (lanDirect) {
      pre.add({'type': 'field', 'ip': _lanCidrs, 'outboundTag': directTag()});
    }
    if (moreIr) {
      pre.add({
        'type': 'field',
        'domain': _iranMoreDomains,
        'outboundTag': directTag(),
      });
    }
    if (pre.isNotEmpty) {
      final rt = j['routing'] is Map ? j['routing'] as Map : <String, dynamic>{};
      rt['rules'] = [...pre, ...((rt['rules'] as List?) ?? <dynamic>[])];
      j['routing'] = rt;
    }

    if (routeOnly) {
      for (final ib in (j['inbounds'] as List?) ?? <dynamic>[]) {
        if (ib is! Map) continue;
        final sniffing = ib['sniffing'] is Map
            ? Map<String, dynamic>.from(ib['sniffing'] as Map)
            : <String, dynamic>{};
        sniffing['enabled'] = true;
        sniffing['destOverride'] = sniffing['destOverride'] is List
            ? sniffing['destOverride']
            : <String>['http', 'tls'];
        sniffing['routeOnly'] = true;
        ib['sniffing'] = sniffing;
      }
    }

    final proxy = _natProxyOut(j);
    if (proxy != null) {
      final st = proxy['streamSettings'];
      final sec = st is Map ? (st['security'] ?? 'none').toString() : 'none';
      final net = st is Map ? (st['network'] ?? 'tcp').toString() : 'tcp';
      if (fragEnabled && st is Map && (sec == 'tls' || sec == 'reality')) {
        Map? fragmentOutbound;
        for (final candidate in outs) {
          if (candidate is! Map || candidate['protocol'] != 'freedom') continue;
          final settings = candidate['settings'];
          if (settings is Map && settings['fragment'] is Map) {
            fragmentOutbound = candidate;
            break;
          }
        }
        if (fragmentOutbound == null) {
          var fragmentTag = 'frag-out';
          var suffix = 2;
          while (outs.any((o) => o is Map && o['tag'] == fragmentTag)) {
            fragmentTag = 'king-frag-out-$suffix';
            suffix++;
          }
          fragmentOutbound = {
            'tag': fragmentTag,
            'protocol': 'freedom',
            'settings': {
              'fragment': {
                'packets': 'tlshello',
                'length': fragLen,
                'interval': fragInt,
              }
            },
          };
          outs.add(fragmentOutbound);
        }
        final fragmentTag = (fragmentOutbound['tag'] ?? '').toString();
        if (fragmentTag.isNotEmpty) {
          final so = st['sockopt'] is Map
              ? Map<String, dynamic>.from(st['sockopt'] as Map)
              : <String, dynamic>{};
          so['dialerProxy'] = fragmentTag;
          st['sockopt'] = so;
        }
      }
      // MUXWORKER: کلودفلر (workers.dev) mux را نمی‌پذیرد؛ برای آن mux خاموش است
      if (muxEnabled && (net == 'tcp' || net == 'ws') && !_isWorkerOutbound(proxy)) {
        var flow = '';
        try {
          final s = proxy['settings'] as Map;
          flow = ((s['vnext'] as List).first['users'] as List).first['flow']
                  ?.toString() ??
              '';
        } catch (e, stk) { logError(e, stk); }
        if (flow.isEmpty) {
          proxy['mux'] = {'enabled': true, 'concurrency': muxConc};
        }
      }
    }
    j['outbounds'] = outs;
    if (secureDns) {
      final d = j['dns'] is Map ? j['dns'] as Map : <String, dynamic>{};
      final first = nationalMode
          ? (_dnsUrls['shecan'] ?? _dnsUrls['electro']!)
          : (customDnsList() ?? _dnsUrls[effectiveDnsProv()] ?? _dnsUrls['cloudflare']!);
      final ips = <dynamic>[];
      final doh = <dynamic>[];
      void addResolver(String value) {
        if (value.startsWith('https://')) {
          if (!doh.contains(value)) doh.add(value);
        } else if (!ips.contains(value)) {
          ips.add(value);
        }
      }
      // National: Iranian resolvers first, imported/custom and global fallback later.
      for (final value in first) { addResolver(value.toString()); }
      final existingServers = d['servers'];
      if (existingServers is List) {
        for (final value in existingServers) { addResolver(value.toString()); }
      }
      for (final entry in _dnsUrls.entries) {
        for (final value in entry.value) { addResolver(value); }
      }
      d['servers'] = [...ips, ...doh];
      d['queryStrategy'] = 'UseIP';
      j['dns'] = d;
      final rt = j['routing'] is Map ? j['routing'] as Map : <String, dynamic>{};
      rt['domainStrategy'] = rt['domainStrategy'] ?? 'AsIs';
      j['routing'] = rt;
    }
    return _kingApplyConfigTransformations(jsonEncode(j));
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

List<Widget> npvAmSettingsItems(
  Widget Function(String) head,
  Widget Function(String, bool, void Function(bool), {String? sub}) sw,
  void Function() forceIpMode,
) =>
    [
      head('🧩 تنظیمات V2Ray'),
      sw('خواندن کانفیگ‌های غیراستاندارد', npvParse,
          (v) => npvParse = v,
          sub:
              'لینک‌های اسکیپ‌شده، npv://، base64 خالی و JSON کامل v2ray در «افزودن کانفیگ» و لیست‌ها خوانده می‌شوند'),
      sw('ترافیک داخلی بیشتر مستقیم (سایت‌های ایرانی غیر .ir)', iranMore,
          (v) => iranMore = v,
          sub:
              'بعد از «سایت‌های ایرانی مستقیم بروند» کار می‌کند؛ چند سایت ایرانی دیگر هم بدون VPN باز می‌شوند'),
      sw('مسدود کردن QUIC (UDP 443)', blockQuic, (v) => blockQuic = v,
          sub:
              'مرورگرها و برنامه‌ها به TCP/TLS برمی‌گردند و روی VPN پایدارترند'),
      sw('شبکه‌ی محلی (LAN) مستقیم', lanDirect, (v) { _markUserTouched(const ['lanDirect']); lanDirect = v; },
          sub: 'آدرس‌های ۱۰.x و ۱۷۲.۱۶.x و ۱۹۲.۱۶۸.x از تونل رد نمی‌شوند'),
      sw('RouteOnly برای تشخیص دامنه', routeOnly, (v) { _markUserTouched(const ['routeOnly']); routeOnly = v; },
          sub:
              'دامنه‌ی تشخیص‌داده‌شده فقط برای مسیریابی است و مقصد IP تغییر نمی‌کند؛ اگر برنامه‌ای خراب شد خاموشش کن'),
      sw('IP تمیز برای سرورهای Cloudflare', cleanIpMode, (v) {
        _markUserTouched(const ['cleanIpMode']);
        cleanIpMode = v;
        if (v) forceIpMode();
      },
          sub:
              'اپ خودش رنج‌های Cloudflare را اسکن می‌کند (TLS واقعی) و برای سرورهای پشت Cloudflare سریع‌ترین IP را به‌جای دامنه می‌گذارد (اتصال با IP خودکار روشن می‌شود). منوی ⋮ ← IP تمیز'),
      sw('Fragment (تکه‌کردن TLS Hello)', fragEnabled, (v) { _markUserTouched(const ['fragEnabled']); fragEnabled = v; },
          sub:
              'برای عبور از DPI؛ فقط روی اتصال واقعی و فقط سرورهای TLS/Reality. اگر اتصال برقرار نشد خاموشش کن'),
      sw('Mux (چند اتصال روی یک کانال)', muxEnabled, (v) { _markUserTouched(const ['muxEnabled']); muxEnabled = v; },
          sub: 'روی سرورهای tcp/ws بدون flow؛ گاهی ثبات را بهتر و گاهی بدتر می‌کند'),
      sw('DNS امن (DoH)', secureDns, (v) => secureDns = v,
          sub: 'پرسش DNS از طریق https://1.1.1.1 و 8.8.8.8 انجام می‌شود'),
      ListTile(
        leading: const Icon(Icons.shield_outlined),
        title: const Text('Kill switch (قطع نت اگر VPN افتاد)'),
        subtitle: const Text(
            'تنظیمات VPN اندروید باز می‌شود؛ برای این اپ «Always-on VPN» و «Block connections without VPN» را روشن کن'),
        onTap: () async {
          try {
            await bgChannel.invokeMethod<void>('vpnSettings');
          } catch (e, stk) {
            logError(e, stk);
          }
        },
      ),
    ];

extension NpvAmExtras on _HomePageState {
  void showKingConfigProfileEditor() {
    final controller = TextEditingController(
      text: const JsonEncoder.withIndent('  ').convert(
          kingConfigTransformationProfile.toJson()),
    );
    showDialog<void>(
      context: context,
      builder: (ctx) => Directionality(
        textDirection: TextDirection.rtl,
        child: AlertDialog(
          title: const Text('KING Config Forgery / Transformation Profile'),
          content: SizedBox(
            width: 560,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'پروفایل JSON برای IP/Domain، Host/SNI، TLS/REALITY، ALPN/ECH، DNS، Header، WebSocket و Fragment. '
                    'فقط فیلدهای صریح تغییر می‌کنند؛ کلیدهای ناشناخته کانفیگ اصلی حفظ می‌شوند.',
                    style: TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: controller,
                    minLines: 12,
                    maxLines: 22,
                    keyboardType: TextInputType.multiline,
                    textDirection: TextDirection.ltr,
                    style: const TextStyle(
                        fontFamily: 'monospace', fontSize: 12),
                    decoration: const InputDecoration(
                      border: OutlineInputBorder(),
                      hintText: '{ "host": "cdn.example.com", "sni": "edge.example.com" }',
                      helperText: 'نمونه و همه کلیدهای مجاز در JSON فعلی پروفایل نمایش داده می‌شوند.',
                    ),
                  ),
                  if (kingConfigLastReport.isNotEmpty) ...[
                    const SizedBox(height: 12),
                    const Divider(),
                    const Text('آخرین گزارش اعمال پروفایل'),
                    for (final entry in kingConfigLastReport.entries)
                      ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        title: Text(entry.key),
                        subtitle: entry.value['detail'] == null
                            ? null
                            : Text(entry.value['detail']!),
                        trailing: Text(entry.value['status'] ?? 'UNKNOWN'),
                      ),
                    const Text(
                      'APPLIED فقط ثبت ساختاری در کانفیگ است؛ VERIFIED به شواهد واقعی تونل نیاز دارد.',
                      style: TextStyle(fontSize: 11),
                    ),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: controller.text));
                if (ctx.mounted) {
                  ScaffoldMessenger.of(ctx).showSnackBar(
                    const SnackBar(content: Text('JSON پروفایل کپی شد')),
                  );
                }
              },
              child: const Text('کپی JSON'),
            ),
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('انصراف'),
            ),
            FilledButton(
              onPressed: () async {
                try {
                  final decoded = jsonDecode(controller.text);
                  if (decoded is! Map) {
                    throw const FormatException('ریشه JSON باید object باشد');
                  }
                  final profile =
                      KingConfigTransformationProfile.fromJson(decoded);
                  await saveKingConfigTransformationProfile(profile);
                  if (!mounted || !ctx.mounted) return;
                  Navigator.pop(ctx);
                  _set('پروفایل ذخیره شد؛ در اتصال بعدی اعمال می‌شود');
                } catch (e, stk) {
                  logError(e, stk);
                  if (ctx.mounted) {
                    ScaffoldMessenger.of(ctx).showSnackBar(
                      SnackBar(content: Text('پروفایل نامعتبر است: $e')),
                    );
                  }
                }
              },
              child: const Text('اعتبارسنجی و ذخیره'),
            ),
          ],
        ),
      ),
    ).whenComplete(controller.dispose);
  }

  void npvAdvDialog() {
    final customDnsC = TextEditingController(text: customDnsAddr);
    showDialog(
      context: context,
      builder: (ctx) => Directionality(
        textDirection: TextDirection.rtl,
        child: StatefulBuilder(
          builder: (ctx, setD) {
            Widget row<T>(
                String title, T value, List<T> opts, void Function(T) on) {
              return Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(
                  children: [
                    Expanded(child: Text(title)),
                    DropdownButton<T>(
                      value: opts.contains(value) ? value : opts.first,
                      items: [
                        for (final o in opts)
                          DropdownMenuItem<T>(value: o, child: Text('$o')),
                      ],
                      onChanged: (v) {
                        if (v != null) setD(() => on(v));
                      },
                    ),
                  ],
                ),
              );
            }

            return AlertDialog(
              title: const Text('⚙️ تنظیمات پیشرفته V2Ray'),
              content: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    row<String>('طول تکه‌های Fragment', fragLen, _fragLenOpts,
                        (v) => fragLen = v),
                    row<String>('فاصله‌ی تکه‌ها (ms)', fragInt, _fragIntOpts,
                        (v) => fragInt = v),
                    row<int>('اتصال همزمان Mux', muxConc, _muxOpts,
                        (v) => muxConc = v),
                    row<String>('DNS امن (DoH)', dnsProv, _dnsOpts,
                        (v) => dnsProv = v),
                    if (dnsProv == 'custom')
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: TextField(
                          controller: customDnsC,
                          decoration: const InputDecoration(
                              hintText: 'مثلاً 1.1.1.1 یا https://dns.example/dns-query',
                              isDense: true),
                          onChanged: (v) => customDnsAddr = v,
                        ),
                      ),
                    const SizedBox(height: 8),
                    OutlinedButton.icon(
                      onPressed: showKingConfigProfileEditor,
                      icon: const Icon(Icons.tune),
                      label: const Text('پروفایل کامل Config Forgery / TLS / ECH'),
                    ),
                    const Text(
                        'این مقدارها فقط وقتی اثر دارند که سوئیچ مربوطه در تنظیمات روشن باشد.',
                        style: TextStyle(fontSize: 12)),
                  ],
                ),
              ),
              actions: [
                FilledButton(
                    onPressed: () => Navigator.pop(ctx),
                    child: const Text('تأیید')),
              ],
            );
          },
        ),
      ),
    ).then((_) async {
      customDnsC.dispose();
      await _saveSettings();
    });
  }

  // RELAY: UI dialog for the relay server (Multi-hop)
  void showRelayDialog(BuildContext context) {
    final c = TextEditingController(text: relayServerUrl);
    showDialog(
      context: context,
      builder: (ctx) => Directionality(
        textDirection: TextDirection.rtl,
        child: AlertDialog(
          title: const Text('🔗 سرور واسط (دور زدن نت ملی)'),
          content: TextField(
            controller: c,
            maxLines: 4,
            minLines: 1,
            textDirection: TextDirection.ltr,
            decoration: const InputDecoration(
              hintText: 'vless://... یا vmess://...',
              helperText: 'خالی بگذارید تا واسط به‌صورت خودکار از سرورهای سالم شما انتخاب شود. '
                  'اگر لینک بگذارید، در نت ملی اتصال از پشت همین سرور رد می‌شود.',
              helperMaxLines: 2,
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('انصراف'),
            ),
            FilledButton(
              onPressed: () async {
                relayServerUrl = c.text.trim();
                await _saveSettings();
                if (!mounted || !ctx.mounted) return;
                Navigator.pop(ctx);
                _set(relayServerUrl.isEmpty ? 'سرور واسط پاک شد' : 'سرور واسط ذخیره شد');
              },
              child: const Text('ذخیره'),
            ),
          ],
        ),
      ),
    ).whenComplete(c.dispose);
  }

  void cleanIpDialog() {
    if (_cleanBusy == null &&
        (cleanIps.isEmpty ||
            cleanIpsAt == null ||
            DateTime.now().difference(cleanIpsAt!) >
                const Duration(minutes: 30))) {
      cleanIpStatus = 'در حال جمع‌آوری IP...';
      unawaited(() async {
        await _loadCleanIps();
        final fresh = cleanIps.isNotEmpty &&
            cleanIpsAt != null &&
            DateTime.now().difference(cleanIpsAt!) < const Duration(minutes: 30);
        if (fresh) {
          cleanIpStatus = '${cleanIps.length} IP ذخیره‌شده';
          cleanTick.value++;
        } else {
          await refreshCleanIps();
        }
      }());
    }
    showDialog(
      context: context,
      builder: (ctx) => Directionality(
        textDirection: TextDirection.rtl,
        child: ValueListenableBuilder<int>(
          valueListenable: cleanTick,
          builder: (ctx, _, __) => AlertDialog(
            title: const Text('🌐 IP تمیز'),
            content: SizedBox(
              width: double.maxFinite,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    cleanIpStatus.isNotEmpty
                        ? cleanIpStatus
                        : (cleanIps.isEmpty
                            ? 'هنوز تست نشده'
                            : '${cleanIps.length} IP ذخیره‌شده'),
                    style: const TextStyle(fontSize: 12),
                  ),
                  if (_cleanBusy != null)
                    const Padding(
                      padding: EdgeInsets.only(top: 6),
                      child: LinearProgressIndicator(),
                    ),
                  const SizedBox(height: 8),
                  Flexible(
                    child: ListView(
                      shrinkWrap: true,
                      children: [
                        for (final e in cleanIps.take(10))
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text('${e.ip}    ${e.ms} ms'),
                          ),
                      ],
                    ),
                  ),
                  if (cleanIps.isEmpty && _cleanBusy == null)
                    const Padding(
                      padding: EdgeInsets.only(top: 8),
                      child: Text(
                          'اگر چیزی پیدا نشد، VPN را قطع کن و دوباره «تست دوباره» را بزن (تست با اینترنت مستقیم دقیق‌تر است).',
                          style: TextStyle(fontSize: 12)),
                    ),
                  if (!cleanIpMode)
                    const Padding(
                      padding: EdgeInsets.only(top: 8),
                      child: Text(
                          'برای استفاده، در تنظیمات «IP تمیز» را روشن کن.',
                          style: TextStyle(fontSize: 12)),
                    ),
                ],
              ),
            ),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(ctx), child: const Text('بستن')),
              if (cleanIps.isNotEmpty)
                TextButton(
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(
                        text: cleanIps.map((e) => e.ip).join('\n')));
                    if (ctx.mounted) {
                      ScaffoldMessenger.of(ctx).showSnackBar(const SnackBar(
                          content: Text('IPها کپی شد'),
                          duration: Duration(seconds: 2)));
                    }
                  },
                  child: const Text('کپی'),
                ),
              FilledButton(
                onPressed: _cleanBusy != null
                    ? null
                    : () {
                        cleanIpStatus = 'در حال تست...';
                        cleanTick.value++;
                        unawaited(refreshCleanIps());
                      },
                child: const Text('تست دوباره'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

const int kGoldIpCap = 100000;
const int kGoldSrvCap = 20000;
const int kGoldDailyProbes = 250000;
const int kGoldRetestBatch = 500;
const int kGoldEveryMin = 5;
const int kGoldRetestHours = 24;

class _GoldIp {
  final String ip;
  int ms, port, okAt, testAt;
  _GoldIp(this.ip, this.ms, this.port, this.okAt, this.testAt);
}

class _GoldSrv {
  final String link;
  int ping, okAt, testAt;
  _GoldSrv(this.link, this.ping, this.okAt, this.testAt);
}

final Map<String, _GoldIp> _goldIps = {};
final Map<String, _GoldSrv> _goldSrv = {};
// GOLDDNS: DNS سالم (ip -> میانگین ms) از اسکن DNS؛ جدا از IP تمیز چون پورت VPN ندارد
final Map<String, int> _goldDns = {};
// AUTOSCAN: نتیجه‌ی اسکنرهای خودکار (کلید: 'sni' یا 'port')
final Map<String, List<String>> _goldScan = {};
bool _goldRunning = false;
Timer? _goldTimer;
String _goldDay = '';
int _goldCnt = 0;

String _goldToday() {
  final n = DateTime.now();
  return '${n.year}-${n.month}-${n.day}';
}

int _goldBudgetLeft() {
  final d = _goldToday();
  if (_goldDay != d) {
    _goldDay = d;
    _goldCnt = 0;
  }
  return kGoldDailyProbes - _goldCnt;
}

Future<void>? _goldLoadF;

Future<void> goldLoad() => _goldLoadF ??= _goldLoadOnce();

Future<void> _goldLoadOnce() async {
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString('gold_v1');
    if (s == null) return;
    final m = jsonDecode(s) as Map;
    for (final e in (m['ips'] as List? ?? const [])) {
      final x = e as List;
      final ip = x[0].toString();
      _goldIps[ip] = _GoldIp(ip, (x[1] as num).toInt(), (x[2] as num).toInt(),
          (x[3] as num).toInt(), (x[4] as num).toInt());
    }
    for (final e in (m['srv'] as List? ?? const [])) {
      final x = e as List;
      final link = x[0].toString();
      _goldSrv[link] = _GoldSrv(link, (x[1] as num).toInt(),
          (x[2] as num).toInt(), (x[3] as num).toInt());
    }
    for (final e in (m['dns'] as List? ?? const [])) {
      final x = e as List;
      _goldDns[x[0].toString()] = (x[1] as num).toInt();
    }
    for (final e in (m['scan'] as Map? ?? const {}).entries) {
      _goldScan[e.key.toString()] = [for (final x in (e.value as List)) x.toString()];
    }
    _goldDay = (m['day'] ?? '').toString();
    _goldCnt = (m['cnt'] as num? ?? 0).toInt();
  } catch (e, stk) {
    logError(e, stk);
    // GOLDRETRY: cache را پاک کن تا فراخوانی بعدی دوباره تلاش کند
    _goldLoadF = null;
  }
}

String _goldEncode() => jsonEncode({
      'ips': [
        for (final v in (_goldIps.values.toList()..sort((a, b) => a.ms.compareTo(b.ms))))
          [v.ip, v.ms, v.port, v.okAt, v.testAt]
      ],
      'srv': [
        for (final v in (_goldSrv.values.toList()..sort((a, b) => a.ping.compareTo(b.ping))))
          [v.link, v.ping, v.okAt, v.testAt]
      ],
      'dns': [for (final e in _goldDns.entries) [e.key, e.value]],
      'scan': _goldScan,
      'day': _goldDay,
      'cnt': _goldCnt,
    });

Future<bool> _goldWrite(SharedPreferences p) =>
    p.setString('gold_v1', _goldEncode());

Future<void> goldSave() async {
  await goldLoad();
  try {
    final p = await SharedPreferences.getInstance();
    await _goldWrite(p);
  } catch (e, stk) {
    logError(e, stk);
  }
}

void _goldTrimIps() {
  if (_goldIps.length <= kGoldIpCap) return;
  final keep = kGoldIpCap * 95 ~/ 100;
  final l = _goldIps.values.toList()..sort((a, b) => a.ms.compareTo(b.ms));
  for (final v in l.skip(keep)) {
    _goldIps.remove(v.ip);
  }
}

void _goldTrimSrv() {
  if (_goldSrv.length <= kGoldSrvCap) return;
  final l = _goldSrv.values.toList()..sort((a, b) => a.ping.compareTo(b.ping));
  for (final v in l.skip(kGoldSrvCap)) {
    _goldSrv.remove(v.link);
  }
}

List<CleanIp>? _goldTop;
List<CleanIp> goldIpList() {
  if (_goldTop != null) return _goldTop!;
  final best = <_GoldIp>[];
  for (final v in _goldIps.values) {
    if (best.length < 20) {
      best.add(v);
      best.sort((a, b) => a.ms.compareTo(b.ms));
    } else if (v.ms < best.last.ms) {
      best.removeLast();
      best.add(v);
      best.sort((a, b) => a.ms.compareTo(b.ms));
    }
  }
  return _goldTop = [for (final v in best) CleanIp(v.ip, v.ms, v.port)];
}

// NATHELP: نت ملی از IPهای تمیز پوشه‌ی جهانی کمک می‌گیرد (فقط خواندن). اسکنر دستی در نت ملی اجرا نمی‌شود، پس چیزی را خراب نمی‌کند.
void goldPrepareNational() {
  if (!nationalMode) return;
  final g = goldIpList();
  if (g.isNotEmpty) cleanIps = g;
}

// NATQUOTA: سهمیه‌ی اسکنرهای دستی در نت ملی. همزمانی کم، و هر بار قبل از شروع صبر می‌کنند
// تا جستجوی بازه‌ی نت ملی تمام شود، تا نت ملی همیشه اولویت داشته باشد.
const int kNatManualConc = 3;
// NATQUOTA-2: جستجوی عادی/آماده‌باش (busy/searching) هم اولویت دارد. _natKeep عمداً گوش داده نمی‌شود
// چون در نت ملی ساعت‌ها اجرا می‌شود و اسکن دستی را گرسنه نگه می‌دارد.
bool Function()? natSearchBusyProbe; // توسط State در initState تنظیم می‌شود
const Duration kNatYieldCap = Duration(minutes: 3); // هیچ اسکن دستی بیش از این صبر نمی‌کند
Future<void> natManualYield({bool Function()? shouldAbort}) async {
  final sw = Stopwatch()..start();
  while (!(shouldAbort?.call() ?? false) &&
      nationalMode &&
      (_natRangeScanBusy || (natSearchBusyProbe?.call() ?? false))) {
    if (sw.elapsed > kNatYieldCap) break;
    await Future.delayed(const Duration(milliseconds: 500));
  }
}

// FOLDERALL: همه‌ی اسکنرها (DNS، SNI/پورت، بازه، IP) در هر حالتی در پوشه‌ی جهانی ذخیره می‌شوند.
// DNS های پوشه برای اسکن DNS هر دو حالت استفاده می‌شوند.
Future<List<String>> goldDnsList() async {
  await goldLoad();
  return _goldDns.keys.toList();
}

Future<bool> goldAddScans(
  Map<String, List<String>> updates, {
  bool Function()? shouldAbort,
}) async {
  if (updates.isEmpty || (shouldAbort?.call() ?? false)) return false;
  await goldLoad();
  if (shouldAbort?.call() ?? false) return false;
  try {
    final p = await SharedPreferences.getInstance();
    // Last cancellation boundary: no shared state is changed before this check.
    if (shouldAbort?.call() ?? false) return false;
    for (final entry in updates.entries) {
      final merged = {...(_goldScan[entry.key] ?? const <String>[]), ...entry.value};
      _goldScan[entry.key] = merged.toList();
    }
    // Start persistence immediately after the synchronous cache update.
    final write = _goldWrite(p);
    return await write;
  } catch (e, stk) {
    logError(e, stk);
    return false;
  }
}

Future<void> goldAddScan(String kind, List<String> items) async {
  await goldLoad();
  final merged = {...(_goldScan[kind] ?? const <String>[]), ...items};
  _goldScan[kind] = merged.toList();
  await goldSave();
}

Future<bool> goldAddDns(List<DnsxHit> hits, {bool Function()? shouldAbort}) async {
  if (hits.isEmpty || (shouldAbort?.call() ?? false)) return false;
  await goldLoad();
  if (shouldAbort?.call() ?? false) return false;
  try {
    final p = await SharedPreferences.getInstance();
    // Last cancellation check before mutating shared DNS state.
    if (shouldAbort?.call() ?? false) return false;
    var changed = false;
    for (final h in hits) {
      if (h.okCount <= 0) continue;
      _goldDns[h.ip] = h.avgMs;
      changed = true;
    }
    if (!changed) return true;
    return await _goldWrite(p);
  } catch (e, stk) {
    logError(e, stk);
    return false;
  }
}

Future<void> goldMergeIps(
  List<CleanIp> res, {
  bool Function()? shouldAbort,
}) async {
  if (res.isEmpty || (shouldAbort?.call() ?? false)) return;
  await goldLoad();
  if (shouldAbort?.call() ?? false) return;
  final p = await SharedPreferences.getInstance();
  // Check again after the asynchronous preferences lookup, immediately before
  // mutating the shared cache so a closed dialog cannot persist stale results.
  if (shouldAbort?.call() ?? false) return;
  final now = DateTime.now().millisecondsSinceEpoch;
  for (final c in res) {
    _goldIps[c.ip] = _GoldIp(c.ip, c.ms, c.port, now, now);
  }
  _goldTrimIps();
  _goldTop = null;
  await _goldWrite(p);
}

Future<Map<String, int?>> _goldProbe(List<String> ips) async {
  final out = <String, int?>{};
  if (ips.isEmpty) return out;
  await pool<String>(ips, 20, (ip) async {
    out[ip] = await _cfProbeMs(ip, const Duration(milliseconds: 3500));
    await Future.delayed(const Duration(milliseconds: 20));
  }).timeout(const Duration(minutes: 2), onTimeout: () {});
  return out;
}

Future<void> _goldIpStep() async {
  if (nationalMode) return;
  final nowMs = DateTime.now().millisecondsSinceEpoch;
  var left = _goldBudgetLeft();
  if (left <= 0) return;
  final retestMs = kGoldRetestHours * 3600 * 1000;

  final due = _goldIps.values
      .where((v) => nowMs - v.testAt >= retestMs)
      .take(left < kGoldRetestBatch ? left : kGoldRetestBatch)
      .map((v) => v.ip)
      .toList();
  if (due.isNotEmpty) {
    final r = await _goldProbe(due);
    for (final ip in due) {
      final v = _goldIps[ip];
      if (v == null) continue;
      final ms = r[ip];
      if (ms == null) {
        _goldIps.remove(ip);
      } else {
        v.ms = ms;
        v.okAt = nowMs;
        v.testAt = nowMs;
      }
    }
    _goldCnt += due.length;
    left -= due.length;
    _goldTop = null;
  }

  if (left <= 0) return;
  final cands = await _cleanCandidates();
  final batch = cands
      .where((ip) => !_goldIps.containsKey(ip))
      .take(left < 240 ? left : 240)
      .toList();
  if (batch.isEmpty) return;
  final r = await _goldProbe(batch);
  var found = 0;
  for (final ip in batch) {
    final ms = r[ip];
    if (ms != null) {
      _goldIps[ip] = _GoldIp(ip, ms, 443, nowMs, nowMs);
      found++;
    }
  }
  _goldCnt += batch.length;
  _goldTrimIps();
  _goldTop = null;
  dbg('گلد: IP تازه $found از ${batch.length} • پوشه ${_goldIps.length} • امروز $_goldCnt/$kGoldDailyProbes');
}

Future<void> _goldSrvStep(_HomePageState h) async {
  final nowMs = DateTime.now().millisecondsSinceEpoch;
  var changed = false;

  for (final s in h.good) {
    final p = s.ping;
    if (p == null || h._bad(s)) continue;
    final link = s.useLink;
    final ex = _goldSrv[link];
    if (ex == null) {
      _goldSrv[link] = _GoldSrv(link, p, nowMs, nowMs);
    } else {
      ex.ping = p;
      ex.okAt = nowMs;
      ex.testAt = nowMs;
    }
    changed = true;
  }
  _goldTrimSrv();

  if (!nationalMode) {
    final retestMs = kGoldRetestHours * 3600 * 1000;
    final due = _goldSrv.values
        .where((v) => nowMs - v.testAt >= retestMs)
        .take(20)
        .toList();
    // GATEMAX: سقف گیت تست قبل از حلقه‌ی due
    // DSGETTER: از مقدار مؤثر
    _delayGate.max = nationalMode ? kNatDelayConcurrency : max(effFastWorkers, 8);
    for (final v in due) {
      if (!h.mounted || !h.connected || h.busy || h.switching) break;
      final sv = Server.parse(v.link);
      if (sv == null) {
        _goldSrv.remove(v.link);
        changed = true;
        continue;
      }
      final ms = await h._delayOf(sv);
      if (ms == null || ms <= 0) {
        _goldSrv.remove(v.link);
      } else {
        v.ping = ms;
        v.okAt = nowMs;
        v.testAt = nowMs;
      }
      changed = true;
    }
  }

  await _goldMergeGood(h);
  if (changed) await goldSave();
}

Future<void> _goldMergeGood(_HomePageState h) async {
  final keys = {for (final g in h.good) g.key};
  for (final v in _goldSrv.values) {
    if (v.ping <= 0) continue;
    final sv = Server.parse(v.link);
    if (sv == null || keys.contains(sv.key)) continue;
    sv.ping = v.ping;
    h.good.add(sv);
    keys.add(sv.key);
  }
}

Future<void> _goldTick(_HomePageState h) async {
  if (_goldRunning || !h.mounted || !h.connected || h.busy || h.switching) return;
  _goldRunning = true;
  try {
    await goldLoad();
    await _goldIpStep();
    await _goldSrvStep(h);
    await goldSave();
  } catch (e, stk) {
    logError(e, stk);
  } finally {
    _goldRunning = false;
  }
}

void startGoldLoop(_HomePageState h) {
  if (_goldTimer != null) return;
  _goldTimer = Timer.periodic(
      const Duration(minutes: kGoldEveryMin), (_) => _goldTick(h));
  unawaited(goldLoad().then((_) => _goldMergeGood(h)));
  unawaited(_goldTick(h));
}

String goldInfo() {
  var lastMs = 0;
  for (final v in _goldIps.values) {
    if (v.testAt > lastMs) lastMs = v.testAt;
  }
  final when = lastMs == 0
      ? 'هنوز تست نشده'
      : 'آخرین تست: ${DateTime.fromMillisecondsSinceEpoch(lastMs).toString().substring(0, 16)}';
  return 'IP تمیز: ${_goldIps.length} • سرور سالم: ${_goldSrv.length} • DNS: ${_goldDns.length} • $when';
}

Future<void> goldShowList(BuildContext context) async {
  await goldLoad();
  var open = true;
  var cancelled = false;
  var dnsBusy = false;
  var dnsStatus = '';
  await showDialog<void>(
    context: context,
    builder: (ctx) {
      StateSetter? setD;
      void upd(VoidCallback f) {
        if (open && setD != null) setD!(f);
      }
      return StatefulBuilder(builder: (ctx2, ss) {
        setD = ss;
        final ipL = _goldIps.values.toList()..sort((a, b) => a.ms.compareTo(b.ms));
        final srvL = _goldSrv.values.toList()..sort((a, b) => a.ping.compareTo(b.ping));
        final dnsL = _goldDns.entries.toList()..sort((a, b) => a.value.compareTo(b.value));
        return AlertDialog(
          title: const Text('پوشه‌ی جهانی'),
          content: SizedBox(
            width: double.maxFinite,
            child: ListView(
              shrinkWrap: true,
              children: [
                Text(goldInfo(), style: const TextStyle(fontSize: 12)),
                if (dnsStatus.isNotEmpty)
                  Text(dnsStatus,
                      style: const TextStyle(fontSize: 12, color: Color(0xFFD9AE55))),
                const Divider(),
                const Text('سرورهای سالم (سریع → کند):',
                    style: TextStyle(fontWeight: FontWeight.bold)),
                for (final v in srvL.take(200))
                  Text('${v.ping} ms  •  ${Server.parse(v.link)?.name ?? v.link}',
                      style: const TextStyle(fontSize: 12)),
                const Divider(),
                const Text('IP تمیز (سریع → کند):',
                    style: TextStyle(fontWeight: FontWeight.bold)),
                for (final v in ipL.take(200))
                  Text('${v.ms} ms  •  ${v.ip}:${v.port}',
                      style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
                const Divider(),
                const Text('DNS سالم (سریع → کند):',
                    style: TextStyle(fontWeight: FontWeight.bold)),
                for (final e in dnsL.take(200))
                  Text('${e.value} ms  •  ${e.key}',
                      style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
                for (final k in const ['sni', 'port', 'tls']) ...[
                  const Divider(),
                  Text(
                      {'sni': 'SNI سالم', 'port': 'پورت سالم', 'tls': 'پروتکل TLS سالم'}[k]! +
                          ' (${(_goldScan[k] ?? const []).length}):',
                      style: const TextStyle(fontWeight: FontWeight.bold)),
                  for (final x in (_goldScan[k] ?? const <String>[]).take(200))
                    Text(x, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
                ],
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: dnsBusy
                  ? null
                  : () async {
                      upd(() {
                        dnsBusy = true;
                        dnsStatus = 'اسکن DNS شروع شد...';
                      });
                      try {
                        final list = nationalMode ? kDnsxNationalDefaults : kDnsxDefaults;
                        final r = await dnsxScan(
                          list,
                          domains: dnsxFullDomains(),
                          gap: const Duration(milliseconds: 150),
                          manual: true,
                          onProgress: (d, t) => upd(() => dnsStatus = 'اسکن DNS: $d/$t'),
                          stop: () => cancelled || !open,
                        );
                        if (cancelled || !open) {
                          upd(() => dnsStatus = 'اسکن متوقف شد؛ نتایج ناقص ذخیره نشد');
                        } else {
                          final saved = await goldAddDns(
                            r,
                            shouldAbort: () => cancelled || !open,
                          );
                          if (!saved && (cancelled || !open)) {
                            upd(() => dnsStatus = 'اسکن متوقف شد؛ نتایج ناقص ذخیره نشد');
                          } else {
                            upd(() => dnsStatus =
                                '${r.where((h) => h.okCount > 0).length} DNS سالم پیدا و ذخیره شد');
                          }
                        }
                      } catch (e, stk) {
                        logError(e, stk);
                        upd(() => dnsStatus = 'خطا در اسکن DNS');
                      }
                      upd(() => dnsBusy = false);
                    },
              child: Text(dnsBusy ? 'در حال اسکن DNS...' : 'اسکن DNS الان'),
            ),
            TextButton(
              onPressed: () async {
                final t = ipL.map((v) => '${v.ip}:${v.port}').join('\n');
                await Clipboard.setData(ClipboardData(text: t));
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('${ipL.length} IP کپی شد')));
                }
              },
              child: const Text('کپی IPها'),
            ),
            TextButton(
              onPressed: () async {
                final t = dnsL.map((e) => e.key).join('\n');
                await Clipboard.setData(ClipboardData(text: t));
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('${dnsL.length} DNS کپی شد')));
                }
              },
              child: const Text('کپی DNSها'),
            ),
            TextButton(
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: (_goldScan['sni'] ?? const <String>[]).join('\n')));
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('SNI کپی شد')));
                }
              },
              child: const Text('کپی SNI'),
            ),
            TextButton(
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: (_goldScan['port'] ?? const <String>[]).join('\n')));
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('پورت‌ها کپی شد')));
                }
              },
              child: const Text('کپی پورت‌ها'),
            ),
            TextButton(
                onPressed: () => Navigator.pop(ctx), child: const Text('بستن')),
          ],
        );
      });
    },
  );
  open = false;
  cancelled = true;
}

Timer? _goldSaveT;

void goldNoteServer(Server srv) {
  unawaited(goldLoad());
  final p = srv.ping;
  if (p == null || p <= 0 || srv.personal) return;
  final link = srv.useLink;
  final now = DateTime.now().millisecondsSinceEpoch;
  final ex = _goldSrv[link];
  if (ex == null) {
    _goldSrv[link] = _GoldSrv(link, p, now, now);
  } else {
    ex.ping = p;
    ex.okAt = now;
    ex.testAt = now;
  }
  _goldTrimSrv();
  _goldSaveT ??= Timer(const Duration(seconds: 20), () {
    _goldSaveT = null;
    unawaited(goldSave());
  });
}

// MANUALSCAN: اسکن دستی بازه‌ها با پیشرفت و نتیجه داخل خود دیالوگ (نه پیام پشت دیالوگ)
Future<void> manualRangeScan(BuildContext context, List<String> userAddrs) async {
  // FOLDERHELP: IPهای تمیز پوشه اول تست می‌شوند (کمک پوشه به اسکن بازه، در نت ملی و عادی)
  await goldLoad();
  // RANGEFIX: بازه‌ی کاربر اول می‌آید تا با سقف زمان کوتاه هرگز کنار گذاشته نشود
  // RANGEFIX: بازه‌ی کاربر اول و با ترتیب تصادفی (تا بازه‌ی بزرگ در سقف زمان کل بازه را پوشش دهد)
  final shuffledUser = List<String>.of(userAddrs)..shuffle(Random());
  final addrs = {...shuffledUser, for (final c in goldIpList()) c.ip}.toList();
  var cancelled = false;
  var finished = false;
  var done = 0;
  var hitsCount = 0;
  var total = addrs.length;
  var result = <NatIpHit>[];
  var open = true;
  StateSetter? setS;

  void upd(VoidCallback f) {
    if (open && setS != null) setS!(f);
  }

  // ignore: unawaited_futures
  showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => StatefulBuilder(builder: (ctx2, ss) {
      setS = ss;
      return AlertDialog(
        title: Text(finished ? 'نتیجه‌ی اسکن بازه' : 'در حال اسکن بازه...'),
        content: SizedBox(
          width: double.maxFinite,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('آدرس‌ها: $done / $total   •   IP سالم: $hitsCount'),
              if (!finished) ...[
                const SizedBox(height: 10),
                const LinearProgressIndicator(),
              ],
              if (finished && result.isEmpty)
                const Padding(
                  padding: EdgeInsets.only(top: 10),
                  child: Text('هیچ IP سالمی پیدا نشد.'),
                ),
              if (finished && result.isNotEmpty)
                TextButton.icon(
                  onPressed: () => Clipboard.setData(ClipboardData(
                      text: result.map((h) => '${h.ip}:443').join('\n'))),
                  icon: const Icon(Icons.copy, size: 16),
                  label: Text('کپی ${result.length} IP'),
                ),
              if (finished && result.isNotEmpty)
                SizedBox(
                  height: 260,
                  child: ListView(
                    children: [
                      for (final h in result)
                        Text('${h.ms} ms  •  ${h.ip}:443',
                            style: const TextStyle(
                                fontSize: 12, fontFamily: 'monospace')),
                    ],
                  ),
                ),
            ],
          ),
        ),
        actions: [
          if (!finished)
            TextButton(
              onPressed: () => cancelled = true,
              child: const Text('توقف'),
            ),
          if (finished && result.isNotEmpty)
            TextButton(
              onPressed: () async {
                final t = result.map((h) => '${h.ip}:443').join('\n');
                await Clipboard.setData(ClipboardData(text: t));
                if (ctx.mounted) {
                  ScaffoldMessenger.of(ctx).showSnackBar(
                      SnackBar(content: Text('${result.length} IP کپی شد')));
                }
              },
              child: const Text('کپی IPها'),
            ),
          TextButton(
            onPressed: () {
              cancelled = true;
              Navigator.pop(ctx);
            },
            child: const Text('بستن'),
          ),
        ],
      );
    }),
  ).then((_) {
    open = false;
    cancelled = true;
  });

  try {
    if (nationalMode) {
      await natManualYield(shouldAbort: () => cancelled || !open);
    }
    // Do not start a scan if the user cancelled while waiting for the national scan.
    if (!cancelled) {
      result = await natScanIps(
        addrs,
        want: 1000,
        concurrency: nationalMode ? kNatManualConc : natAdaptiveWorkers(),
        // RANGEFIX: بازه‌ی کوچک ۲ دقیقه؛ بازه‌ی بزرگ (بیش از ۴۰۹۶ IP) ۸ دقیقه
        budget: Duration(minutes: userAddrs.length > 4096 ? 8 : 2),
        timeout: const Duration(milliseconds: 1500),
        cancelled: () => cancelled || !open,
        onProgress: (d, t, h) => upd(() {
          done = d;
          total = t;
          hitsCount = h;
        }),
      );
      // Partial results remain visible, but a cancelled scan must not enter shared storage.
      if (!cancelled && open) {
        await goldMergeIps(
          [for (final h in result) CleanIp(h.ip, h.ms, 443)],
          shouldAbort: () => cancelled || !open,
        );
      }
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  upd(() {
    finished = true;
    hitsCount = result.length;
  });
}
