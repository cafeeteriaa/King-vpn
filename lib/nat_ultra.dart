part of 'main.dart';

// NATULTRA ==================================================================
// نت ملی / اینترنت کند: هر سرور فقط با «یک» حالت تست نمی‌شود؛ حالت‌های مختلف
// (آدرس دامنه/IP، Fragment با اندازه‌های مختلف، fingerprint ها، ALPN، پورت CDN،
// IP تمیز، Mux، DNS-over-HTTPS، Noise، TCP FastOpen ...) پشت‌سرهم امتحان می‌شوند.
// حالتی که جواب داد برای اتصال واقعی هم همان استفاده می‌شود.
//
// V7: Port Hopping · Dynamic DNS Fallback · Aggressive TLS Fragment · IP-Scan=ON
// =============================================================================

int natLevel = 1;
int natRound = 1; // V12: 1 = pass 1 (skip failed), 2 = pass 2 (retry all)
int natFloor = 0;
List<Server> natRestPending = [];

const int _natCodeBase = 1 << 52; // Packed URL/variant namespace; generated variants are cursor-driven, not capped at 500k.
const int _natBaseCount = 54; // V13: +4 SNI swap
// V7: bumped to 3 because the meaning of the port-hopping index changed
// (port 80 added to the CF port list), so old saved generated variants
// no longer point at the same meaning.
const int _natGenVer = 10; // V20: null fingerprint/fragment slots change generated tuple identities.

final Map<String, int> natVar = {};
// NORMALCACHE: variant موفق در حالت عادی (جدا از natVar نت ملی).
// بعد از موفقیت ladder، اینجا ذخیره می‌شود تا اتصال بعدی
// مستقیم با همان variant شروع شود و ۱۵ ثانیه هدر نرود.
final Map<String, int> natVarNormal = {};

// ---------------------------------------------------------------------------
// جدول Fragment: [length, interval, packets]
const List<List<String>> _natFragBase = [
  ['10-30', '5-10', 'tlshello'], // 0
  ['100-200', '10-20', 'tlshello'], // 1
  ['50-100', '5-10', 'tlshello'], // 2
  ['1-5', '1-2', 'tlshello'], // 3
  ['50-100', '5-10', '1-3'], // 4
  ['20-50', '1-3', 'tlshello'], // 5
  ['5-15', '20-40', 'tlshello'], // 6
  ['200-400', '5-10', 'tlshello'], // 7
  ['30-60', '10-20', '1-2'], // 8
];

final List<List<String>> _natFrags = _natBuildFrags();

List<List<String>> _natBuildFrags() {
  final out = <List<String>>[..._natFragBase];
  final seen = <String>{
    for (final f in _natFragBase) '${f[0]}|${f[1]}|${f[2]}'
  };
  const lens = [
    '1-2', '1-3', '2-5', '2-8', '5-15', '10-30', '20-50', '30-60', '50-100',
    '100-200', '200-400', '400-800'
  ];
  const ints = ['1-1', '1-2', '2-5', '5-10', '10-20', '20-40', '40-80'];
  const pks = ['tlshello', '1-1', '1-2', '1-3', '1-5'];
  for (final pk in pks) {
    for (final l in lens) {
      for (final i in ints) {
        if (seen.add('$l|$i|$pk')) out.add([l, i, pk]);
      }
    }
  }
  return out;
}

const List<List<String>> _natNoises = [
  ['10-20', '10-16'],
  ['5-10', '5-10'],
  ['30-60', '20-40'],
  ['50-100', '10-30'],
  ['1-5', '1-5'],
];

const List<String> _natDnsList = [
  '178.22.122.100',
  '185.51.200.2',
  '78.157.42.100',
  '78.157.42.101',
  '10.202.10.10',
  '10.202.10.11',
  '10.202.10.202',
  'https+local://1.1.1.1/dns-query',
  'https+local://8.8.8.8/dns-query',
  'https+local://9.9.9.9/dns-query',
  'https+local://1.0.0.1/dns-query',
  'https+local://8.8.4.4/dns-query',
  'https+local://149.112.112.112/dns-query',
  'https+local://94.140.14.14/dns-query',
  'https+local://208.67.222.222/dns-query',
  'https+local://208.67.220.220/dns-query',
  '1.1.1.1',
  '8.8.8.8',
  '9.9.9.9',
  '94.140.14.14',
  '208.67.222.222',
];

// Resolver inventory is append-only and fed only by successful DNS probes.
final List<String> _natDiscoveredDnsResolvers = <String>[];
final Set<String> _natDiscoveredDnsResolverKeys = <String>{};
final Map<String, CleanIp> _natDiscoveredCleanIps = <String, CleanIp>{};

String _natCleanEndpointKey(String ip, int port) =>
    jsonEncode(<Object>[ip, port]);

bool natRegisterDiscoveredCleanIp(CleanIp entry) {
  final parsed = InternetAddress.tryParse(entry.ip.trim());
  if (parsed == null ||
      parsed.isLoopback ||
      parsed.isMulticast ||
      entry.port < 1 ||
      entry.port > 65535 ||
      entry.ms <= 0) {
    return false;
  }
  final ip = parsed.address;
  final key = _natCleanEndpointKey(ip, entry.port);
  final isNew = !_natDiscoveredCleanIps.containsKey(key);
  _natDiscoveredCleanIps[key] = CleanIp(ip, entry.ms, entry.port);
  return isNew;
}

void natRemoveDiscoveredCleanIp(String ip, int port) {
  final parsed = InternetAddress.tryParse(ip.trim());
  if (parsed == null) return;
  _natDiscoveredCleanIps.remove(_natCleanEndpointKey(parsed.address, port));
  cleanIps.removeWhere(
    (candidate) => candidate.ip == parsed.address && candidate.port == port,
  );
}

bool _natIsCleanIpVerified(String ip, int? port) {
  if (port == null) return false;
  final parsed = InternetAddress.tryParse(ip.trim());
  if (parsed == null) return false;
  final key = _natCleanEndpointKey(parsed.address, port);
  return _natDiscoveredCleanIps.containsKey(key) ||
      cleanIps.any((candidate) =>
          candidate.ip == parsed.address && candidate.port == port);
}

bool natRegisterDiscoveredDns(String raw) {
  final parsed = InternetAddress.tryParse(raw.trim());
  if (parsed == null || parsed.isLoopback || parsed.isMulticast) return false;
  final value = parsed.address;
  if (!_natDiscoveredDnsResolverKeys.add(value)) return false;
  _natDiscoveredDnsResolvers.add(value);
  return true;
}

class _NatSpec {
  final String name;
  final bool other;
  final String? fp, alpn;
  final int? frag;
  final bool port, clean, mux, sniHost, v4, tfo, ed, noise;
  final String? doh;
  final int muxN;
  final int noiseK;
  final bool nodelay;
  final String? mode;
  final int? edN;
  final int? portIdx;
  final int? cleanIdx;
  // Pin generated variants to the exact discovery result they were built from.
  // Index-only references drift when the live clean-IP pool is reordered.
  final String? cleanIp;
  final int? cleanPort;
  final int? keep;
  final int? mss;
  final int? sniSwap; // V13: swap SNI to natFrontSnis[idx] (CDN-only)

  // Nullable transport metadata: absent values preserve all legacy strategy behavior.
  final String? tlsVersion;
  final String? echConfigList;
  final List<String>? pinnedCertSha256;
  final bool? allowInsecure;
  final Map<String, String>? headers;
  final String? serviceName;
  final String? path;
  final String? host;
  final String? sni;
  final String? pbk;
  final String? sid;
  final String? spx;
  final String? realityFp;
  final String? network;
  final String? queryStrategy;
  final String? trafficProfile;

  const _NatSpec(this.name,
      {this.other = false,
      this.fp,
      this.alpn,
      this.frag,
      this.port = false,
      this.clean = false,
      this.mux = false,
      this.sniHost = false,
      this.v4 = false,
      this.tfo = false,
      this.ed = false,
      this.noise = false,
      this.doh,
      this.muxN = 0,
      this.noiseK = 0,
      this.nodelay = false,
      this.mode,
      this.edN,
      this.portIdx,
      this.cleanIdx,
      this.cleanIp,
      this.cleanPort,
      this.keep,
      this.mss,
      this.sniSwap,
      this.tlsVersion,
      this.echConfigList,
      this.pinnedCertSha256,
      this.allowInsecure,
      this.headers,
      this.serviceName,
      this.path,
      this.host,
      this.sni,
      this.pbk,
      this.sid,
      this.spx,
      this.realityFp,
      this.network,
      this.queryStrategy,
      this.trafficProfile});
}

const List<_NatSpec> _natBase = [
  _NatSpec('عادی'),
  _NatSpec('آدرس دیگر', other: true),
  _NatSpec('Fragment ریز', frag: 0),
  _NatSpec('Fragment متوسط', frag: 1),
  _NatSpec('fp=firefox', fp: 'firefox'),
  _NatSpec('fp=randomized + Fragment', fp: 'randomized', frag: 2),
  _NatSpec('fp=ios', fp: 'ios'),
  _NatSpec('alpn=http/1.1', alpn: 'http/1.1'),
  _NatSpec('Fragment خیلی ریز', frag: 3),
  _NatSpec('Fragment چندبسته‌ای', frag: 4),
  _NatSpec('پورت دیگر CDN', port: true),
  _NatSpec('IP تمیز Cloudflare', clean: true),
  _NatSpec('Mux', mux: true),
  _NatSpec('fp=chrome', fp: 'chrome'),
  _NatSpec('fp=safari', fp: 'safari'),
  _NatSpec('fp=edge', fp: 'edge'),
  _NatSpec('fp=android', fp: 'android'),
  _NatSpec('fp=random', fp: 'random'),
  _NatSpec('fp=qq', fp: 'qq'),
  _NatSpec('fp=360', fp: '360'),
  _NatSpec('alpn=h2', alpn: 'h2'),
  _NatSpec('alpn=h2,http/1.1', alpn: 'h2,http/1.1'),
  _NatSpec('Fragment 20-50', frag: 5),
  _NatSpec('Fragment ریز و کند', frag: 6),
  _NatSpec('Fragment درشت', frag: 7),
  _NatSpec('Fragment ۱-۲ بسته', frag: 8),
  _NatSpec('fp=chrome + Fragment', fp: 'chrome', frag: 0),
  _NatSpec('fp=firefox + Fragment خیلی ریز', fp: 'firefox', frag: 3),
  _NatSpec('fp=randomized + Fragment متوسط', fp: 'randomized', frag: 1),
  _NatSpec('fp=ios + Fragment', fp: 'ios', frag: 2),
  _NatSpec('Fragment + Mux', frag: 0, mux: true),
  _NatSpec('Fragment + IP تمیز', frag: 0, clean: true),
  _NatSpec('Fragment + پورت دیگر', frag: 0, port: true),
  _NatSpec('SNI = Host', sniHost: true),
  _NatSpec('SNI = Host + Fragment', sniHost: true, frag: 0),
  _NatSpec('DoH کلودفلر', doh: 'https+local://1.1.1.1/dns-query'),
  _NatSpec('DoH گوگل', doh: 'https+local://8.8.8.8/dns-query'),
  _NatSpec('DoH Quad9', doh: 'https+local://9.9.9.9/dns-query'),
  _NatSpec('فقط IPv4', v4: true),
  _NatSpec('Fragment + Noise', frag: 0, noise: true),
  _NatSpec('TCP FastOpen', tfo: true),
  _NatSpec('Fragment + TCP FastOpen', frag: 0, tfo: true),
  _NatSpec('WebSocket early-data', ed: true),
  _NatSpec('alpn=h2 + Fragment', alpn: 'h2', frag: 0),
  _NatSpec('fp=chrome + alpn=h2,http/1.1', fp: 'chrome', alpn: 'h2,http/1.1'),
  _NatSpec('DoH + Fragment', doh: 'https+local://1.1.1.1/dns-query', frag: 0),
  _NatSpec('WebSocket early-data + Fragment', ed: true, frag: 0),
  _NatSpec('آدرس دیگر + Fragment', other: true, frag: 0),
  _NatSpec('آدرس دیگر + fp=chrome', other: true, fp: 'chrome'),
  _NatSpec('آدرس دیگر + Fragment خیلی ریز', other: true, frag: 3),
  // V13: SNI swap variants (CDN bypass by masking SNI, keeping Host header).
  _NatSpec('SNI>cdnjs', sniSwap: 0),
  _NatSpec('SNI>cloudflare', sniSwap: 2),
  _NatSpec('SNI>speed', sniSwap: 3),
  _NatSpec('SNI>divar.ir', sniSwap: 7),
];

final List<_NatSpec> _natSpecs = [..._natBase, ..._natGenerate(), ..._natExtra];

const List<_NatSpec> _natExtra = [
  // Make every supported Config Forgery preset directly discoverable before
  // cursor-driven mixed-radix expansion. This avoids hiding named profiles
  // behind thousands of unrelated combinations while retaining the complete
  // generated strategy space below.
  _NatSpec('Traffic:tls-chrome', trafficProfile: 'tls-chrome'),
  _NatSpec('Traffic:tls-firefox', trafficProfile: 'tls-firefox'),
  _NatSpec('Traffic:tls-safari', trafficProfile: 'tls-safari'),
  _NatSpec('Traffic:tls-edge', trafficProfile: 'tls-edge'),
  _NatSpec('Traffic:tls-android', trafficProfile: 'tls-android'),
  _NatSpec('Traffic:tls-ios', trafficProfile: 'tls-ios'),
  _NatSpec('Traffic:tls-randomized', trafficProfile: 'tls-randomized'),
  _NatSpec('Traffic:hello-golang', trafficProfile: 'hello-golang'),
  _NatSpec('Traffic:hello-chrome', trafficProfile: 'hello-chrome'),
  _NatSpec('Traffic:hello-firefox', trafficProfile: 'hello-firefox'),
  _NatSpec('Traffic:hello-safari', trafficProfile: 'hello-safari'),
  _NatSpec('Traffic:hello-ios', trafficProfile: 'hello-ios'),
  _NatSpec('Traffic:hello-android', trafficProfile: 'hello-android'),
  _NatSpec('Traffic:hello-edge', trafficProfile: 'hello-edge'),
  _NatSpec('Traffic:hello-360', trafficProfile: 'hello-360'),
  _NatSpec('Traffic:hello-qq', trafficProfile: 'hello-qq'),
  _NatSpec('Traffic:hello-randomized', trafficProfile: 'hello-randomized'),
  _NatSpec('Traffic:hello-randomized-alpn', trafficProfile: 'hello-randomized-alpn'),
  _NatSpec('Traffic:hello-randomized-noalpn', trafficProfile: 'hello-randomized-noalpn'),
  _NatSpec('Traffic:randomized-noalpn', trafficProfile: 'randomized-noalpn'),
  _NatSpec('Traffic:fp-random', trafficProfile: 'fp-random'),
  _NatSpec('Traffic:fp-qq', trafficProfile: 'fp-qq'),
  _NatSpec('Traffic:fp-360', trafficProfile: 'fp-360'),
  _NatSpec('Traffic:alpn-h2', trafficProfile: 'alpn-h2'),
  _NatSpec('Traffic:alpn-http11', trafficProfile: 'alpn-http11'),
  _NatSpec('Traffic:alpn-modern', trafficProfile: 'alpn-modern'),
  _NatSpec('Traffic:fragment-small', trafficProfile: 'fragment-small'),
  _NatSpec('Traffic:fragment-medium', trafficProfile: 'fragment-medium'),
  _NatSpec('Traffic:fragment-tiny', trafficProfile: 'fragment-tiny'),
  _NatSpec('Traffic:fragment-multi-packet', trafficProfile: 'fragment-multi-packet'),
  _NatSpec('Traffic:fragment-20-50', trafficProfile: 'fragment-20-50'),
  _NatSpec('Traffic:fragment-slow', trafficProfile: 'fragment-slow'),
  _NatSpec('Traffic:fragment-coarse', trafficProfile: 'fragment-coarse'),
  _NatSpec('Traffic:fragment-1-2-packets', trafficProfile: 'fragment-1-2-packets'),
  _NatSpec('Traffic:fp-chrome-fragment', trafficProfile: 'fp-chrome-fragment'),
  _NatSpec('Traffic:fp-firefox-fragment-tiny', trafficProfile: 'fp-firefox-fragment-tiny'),
  _NatSpec('Traffic:fp-randomized-fragment-medium', trafficProfile: 'fp-randomized-fragment-medium'),
  _NatSpec('Traffic:fp-ios-fragment', trafficProfile: 'fp-ios-fragment'),
  _NatSpec('Traffic:alpn-h2-fragment', trafficProfile: 'alpn-h2-fragment'),
  _NatSpec('Traffic:fp-chrome-alpn-modern', trafficProfile: 'fp-chrome-alpn-modern'),
  _NatSpec('Traffic:doh-cloudflare', trafficProfile: 'doh-cloudflare'),
  _NatSpec('Traffic:doh-google', trafficProfile: 'doh-google'),
  _NatSpec('Traffic:doh-quad9', trafficProfile: 'doh-quad9'),
  _NatSpec('Traffic:doh-cloudflare-fragment', trafficProfile: 'doh-cloudflare-fragment'),
  _NatSpec('MTU 1280 (MSS 1240)', mss: 1240),
  _NatSpec('MTU 1320 (MSS 1280)', mss: 1280),
  _NatSpec('MTU 1360 (MSS 1320)', mss: 1320),
  _NatSpec('MTU 1400 (MSS 1360)', mss: 1360),
  _NatSpec('Keep-Alive 5s', keep: 5),
  _NatSpec('Keep-Alive 8s', keep: 8),
  _NatSpec('MSS 1240 + Fragment', frag: 0, mss: 1240),
  _NatSpec('MSS 1320 + Fragment', frag: 0, mss: 1320),
  _NatSpec('MSS 1320 + fp=chrome', fp: 'chrome', mss: 1320),
  _NatSpec('MSS 1320 + Mux', mux: true, mss: 1320),
  _NatSpec('Keep-Alive 5s + Fragment', frag: 0, keep: 5),
  _NatSpec('Keep-Alive 8s + fp=chrome', fp: 'chrome', keep: 8),
  _NatSpec('mKCP (UDP)', mode: 'kcp:none'),
  _NatSpec('fp=360', fp: '360'),
  _NatSpec('fp=qq', fp: 'qq'),
];

String _natSig(_NatSpec x) {
  // JSON encoding avoids collisions between user-supplied values containing separators.
  final headers = x.headers == null
      ? null
      : (x.headers!.entries.toList()
            ..sort((a, b) => a.key.compareTo(b.key)))
          .map((e) => [e.key, e.value])
          .toList(growable: false);
  return '${x.fp}|${x.alpn}|${x.frag}|${x.other}|${x.port}|${x.portIdx}|${x.clean}|'
      '${x.cleanIdx}|${x.cleanIp}|${x.cleanPort}|${x.mux}|${x.muxN}|${x.sniHost}|${x.v4}|${x.tfo}|${x.ed}|'
      '${x.edN}|${x.noise}|${x.noiseK}|${x.nodelay}|${x.doh}|${x.mode}|${x.keep}|${x.sniSwap}|'
      '${jsonEncode([
        x.tlsVersion,
        x.echConfigList,
        x.pinnedCertSha256,
        x.allowInsecure,
        headers,
        x.serviceName,
        x.path,
        x.host,
        x.sni,
        x.pbk,
        x.sid,
        x.spx,
        x.realityFp,
        x.network,
        x.queryStrategy,
        x.trafficProfile,
      ])}';
}

_NatSpec _natMk(
    {String? fp,
    String? alpn,
    int? frag,
    bool other = false,
    bool port = false,
    int? portIdx,
    bool clean = false,
    int? cleanIdx,
    String? cleanIp,
    int? cleanPort,
    bool mux = false,
    int muxN = 0,
    bool sniHost = false,
    bool v4 = false,
    bool tfo = false,
    bool ed = false,
    int? edN,
    bool noise = false,
    int noiseK = 0,
    bool nodelay = false,
    String? doh,
    String? mode,
    int? keep,
    int? mss,
    int? sniSwap,
    String? tlsVersion,
    String? echConfigList,
    List<String>? pinnedCertSha256,
    bool? allowInsecure,
    Map<String, String>? headers,
    String? serviceName,
    String? path,
    String? host,
    String? sni,
    String? pbk,
    String? sid,
    String? spx,
    String? realityFp,
    String? network,
    String? queryStrategy,
    String? trafficProfile}) {
  final n = <String>[];
  if (other) n.add('آدرس دیگر');
  if (fp != null) n.add('fp=$fp');
  if (alpn != null) n.add('alpn=$alpn');
  if (frag != null) {
    final f = _natFrags[frag];
    n.add('Fragment ${f[0]}/${f[1]}/${f[2]}');
  }
  if (noise) n.add('Noise${noiseK + 1}');
  if (mux) n.add('Mux${muxN > 0 ? muxN : 8}');
  if (sniHost) n.add('SNI=Host');
  if (v4) n.add('IPv4');
  if (tfo) n.add('TFO');
  if (nodelay) n.add('NoDelay');
  if (keep != null) n.add('KeepAlive$keep');
  if (mss != null) n.add('MSS$mss');
  if (ed) n.add('ED${edN ?? 2048}');
  if (port) {
    final pi = portIdx;
    n.add(pi == null ? 'پورت دیگر' : 'پورت ${_natStrategyPorts[pi % _natStrategyPorts.length]}');
  }
  if (clean) {
    final ci = cleanIdx;
    n.add(ci == null ? 'IP تمیز' : 'IP تمیز #${ci + 1}');
  }
  if (doh != null) {
    var dn = doh.replaceFirst('https+local://', '');
    dn = dn.replaceFirst('/dns-query', '');
    n.add('DNS $dn');
  }
  if (mode != null) n.add(mode);
  if (sniSwap != null) n.add('SNI>CF#${sniSwap + 1}');
  if (echConfigList != null) n.add('ECH TLS 1.3');
  if (trafficProfile != null) n.add('Traffic:$trafficProfile');
  return _NatSpec(n.isEmpty ? 'عادی+' : n.join(' + '),
      other: other,
      fp: fp,
      alpn: alpn,
      frag: frag,
      port: port,
      portIdx: portIdx,
      clean: clean,
      cleanIdx: cleanIdx,
      cleanIp: cleanIp,
      cleanPort: cleanPort,
      mux: mux,
      muxN: muxN,
      sniHost: sniHost,
      v4: v4,
      tfo: tfo,
      ed: ed,
      edN: edN,
      noise: noise,
      noiseK: noiseK,
      nodelay: nodelay,
      doh: doh,
      mode: mode,
      keep: keep,
      mss: mss,
      sniSwap: sniSwap,
      tlsVersion: tlsVersion,
      echConfigList: echConfigList,
      pinnedCertSha256: pinnedCertSha256,
      allowInsecure: allowInsecure,
      headers: headers,
      serviceName: serviceName,
      path: path,
      host: host,
      sni: sni,
      pbk: pbk,
      sid: sid,
      spx: spx,
      realityFp: realityFp,
      network: network,
      queryStrategy: queryStrategy,
      trafficProfile: trafficProfile);
}

List<_NatSpec> _natGenerate() {
  final out = <_NatSpec>[];
  final seen = <String>{for (final b in _natBase) _natSig(b)};
  void add(_NatSpec x) {
    if (seen.add(_natSig(x))) out.add(x);
  }

  const fps = [
    'chrome', 'firefox', 'randomized', 'ios', 'android', 'safari', 'edge',
    'random', 'qq', '360',
    'hellogolang', 'hellochrome', 'hellofirefox', 'hellosafari', 'helloios',
    'helloandroid', 'helloedge', 'hello360', 'helloqq', 'hellorandomized',
    'hellorandomizedalpn', 'hellorandomizednoalpn',
  ];
  const alpns = ['h2', 'http/1.1', 'h2,http/1.1'];

  final top = <int>[for (var i = 0; i < _natFragBase.length; i++) i];
  for (var i = _natFragBase.length; i < _natFrags.length; i++) {
    final f = _natFrags[i];
    if (f[2] == 'tlshello' &&
        (f[1] == '1-2' || f[1] == '5-10' || f[1] == '10-20')) {
      top.add(i);
    }
  }
  final topSet = top.toSet();
  final rest = <int>[
    for (var i = _natFragBase.length; i < _natFrags.length; i++)
      if (!topSet.contains(i)) i
  ];

  // V13: SNI-swap x fragment combos (bypass SNI + DPI in one shot).
  for (var sniIdx = 0; sniIdx < 4; sniIdx++) {
    final realIdx = const [0, 2, 3, 10][sniIdx];
    for (var fi = 0; fi < _natFragBase.length; fi++) {
      add(_natMk(frag: fi, sniSwap: realIdx));
    }
  }

  for (final p in fps) {
    add(_natMk(fp: p));
  }
  for (final a in alpns) {
    add(_natMk(alpn: a));
  }
  for (final g in top) {
    add(_natMk(frag: g));
  }
  for (final g in top) {
    for (final p in fps) {
      add(_natMk(frag: g, fp: p));
    }
  }
  for (final g in top) {
    for (final a in alpns) {
      add(_natMk(frag: g, alpn: a));
    }
  }
  for (final p in fps) {
    for (final a in alpns) {
      add(_natMk(fp: p, alpn: a));
    }
  }
  final mods = <_NatSpec Function(int?, String?)>[];
  mods.add((f, p) => _natMk(frag: f, fp: p, v4: true));
  mods.add((f, p) => _natMk(frag: f, fp: p, tfo: true));
  mods.add((f, p) => _natMk(frag: f, fp: p, nodelay: true));
  mods.add((f, p) => _natMk(frag: f, fp: p, keep: 15));
  // Xray exposes TCP_MAXSEG through streamSettings.sockopt.tcpMaxSeg.
  for (final mss in const [1200, 1280, 1360, 1400]) {
    mods.add((f, p) => _natMk(frag: f, fp: p, mss: mss));
  }
  for (final n in const [512, 1024, 4096]) {
    mods.add((f, p) => _natMk(frag: f, fp: p, ed: true, edN: n));
  }
  mods.add((f, p) => _natMk(frag: f, fp: p, other: true));
  mods.add((f, p) => _natMk(frag: f, fp: p, sniHost: true));
  for (var k = 0; k < _natStrategyPorts.length; k++) {
    mods.add((f, p) => _natMk(frag: f, fp: p, port: true, portIdx: k));
  }
  for (var k = 0; k < 5; k++) {
    mods.add((f, p) => _natMk(frag: f, fp: p, clean: true, cleanIdx: k));
  }
  for (final d in _natDnsList) {
    mods.add((f, p) => _natMk(frag: f, fp: p, doh: d));
  }
  for (final m in mods) {
    add(m(null, null));
  }
  for (final m in mods) {
    for (final g in top) {
      add(m(g, null));
    }
  }
  for (final m in mods) {
    for (final p in const ['chrome', 'firefox', 'randomized', 'ios']) {
      add(m(null, p));
    }
  }
  for (final m in mods) {
    for (final g in top) {
      for (final p in const ['chrome', 'firefox', 'randomized']) {
        add(m(g, p));
      }
    }
  }
  for (final g in top) {
    for (final p in fps) {
      for (final a in alpns) {
        add(_natMk(frag: g, fp: p, alpn: a));
      }
    }
  }
  for (final g in rest) {
    add(_natMk(frag: g));
  }
  for (final g in rest) {
    add(_natMk(frag: g, fp: 'chrome'));
  }
  for (final g in rest) {
    add(_natMk(frag: g, fp: 'firefox'));
  }
  // Xray v26.9.9 supports client ECHConfigList as a fixed list or a DNS URL.
  // Keep ECH optional and late-ranked: it works only when the endpoint publishes HTTPS ECH records.
  for (final echDns in const [
    'https://1.1.1.1/dns-query',
    'https://8.8.8.8/dns-query',
  ]) {
    add(_natMk(tlsVersion: '1.3', echConfigList: echDns));
    add(_natMk(fp: 'chrome', tlsVersion: '1.3', echConfigList: echDns));
  }

  return out;
}

final Set<String> _natGeneratedSignatures = <String>{
  for (final spec in _natSpecs) _natSig(spec),
};

// Only ALPN protocols negotiated by a completed TLS handshake enter this
// inventory. Static profiles remain available independently.
final List<String> _natDiscoveredAlpns = <String>[];
final Set<String> _natDiscoveredAlpnKeys = <String>{};

bool natRegisterDiscoveredAlpn(String raw) {
  final value = raw.trim().toLowerCase();
  if (value.isEmpty ||
      value.length > 255 ||
      !RegExp(r'^[a-z0-9][a-z0-9._/-]*

// Deterministic mixed-radix traversal replaces probabilistic sampling. Every
// currently-defined parameter tuple is visited at most once per domain version;
// calls resume from the previous cursor and stop only at true key-space exhaustion.
BigInt _natGrowCursor = BigInt.zero;
BigInt _natGrowOffset = BigInt.zero;
String _natGrowDomainKey = '';
BigInt _natGrowTotal = BigInt.zero;
BigInt _natGrowStride = BigInt.zero;
final Set<String> _natGrowKnownCleanKeys = <String>{};
final Set<String> _natGrowKnownDnsKeys = <String>{};
final Set<String> _natGrowKnownSniKeys = <String>{...natFrontSnis};
final Set<int> _natGrowKnownPortKeys = <int>{..._natStrategyPorts};
final Set<String> _natGrowKnownAlpnKeys = <String>{};
final List<_NatSpec> _natGrowPendingDiscoverySpecs = <_NatSpec>[];
final Set<String> _natPendingDiscoverySignatures = <String>{};
int _natGrowPendingDiscoveryCursor = 0;

void _natQueueDiscovery(_NatSpec spec) {
  final signature = _natSig(spec);
  if (_natGeneratedSignatures.contains(signature) ||
      !_natPendingDiscoverySignatures.add(signature)) {
    return;
  }
  _natGrowPendingDiscoverySpecs.add(spec);
}

int natGrow(int n) {
  if (n <= 0) return 0;

  const fps = <String>[
    'chrome', 'firefox', 'randomized', 'ios', 'android', 'safari', 'edge',
    'random', 'qq', '360', 'hellogolang', 'hellochrome', 'hellofirefox',
    'hellosafari', 'helloios', 'helloandroid', 'helloedge', 'hello360',
    'helloqq', 'hellorandomized', 'hellorandomizedalpn',
    'hellorandomizednoalpn',
  ];
  final alpns = <String?>[
    null, 'h2', 'http/1.1', 'h2,http/1.1',
    ..._natDiscoveredAlpns,
  ];
  const dnsQueryStrategies = <String?>[null, 'UseIP', 'UseIPv4', 'UseIPv6'];
  // Every named profile supported by Config Forgery is reachable through the
  // same resumable DPI matrix; profiles are applied by the real config adapter.
  const trafficProfiles = <String?>[
    null, 'tls-chrome', 'tls-firefox', 'tls-safari', 'tls-edge',
    'hello-golang', 'hello-chrome', 'hello-firefox', 'hello-safari',
    'hello-ios', 'hello-android', 'hello-edge', 'hello-360', 'hello-qq',
    'hello-randomized', 'hello-randomized-alpn',
    'hello-randomized-noalpn', 'randomized-noalpn',
    'tls-android', 'tls-ios', 'tls-randomized', 'fp-random', 'fp-qq',
    'fp-360', 'alpn-h2', 'alpn-http11', 'alpn-modern',
    'fragment-small', 'fragment-medium', 'fragment-tiny',
    'fragment-multi-packet', 'fragment-20-50', 'fragment-slow',
    'fragment-coarse', 'fragment-1-2-packets', 'fp-chrome-fragment',
    'fp-firefox-fragment-tiny', 'fp-randomized-fragment-medium',
    'fp-ios-fragment', 'alpn-h2-fragment', 'fp-chrome-alpn-modern',
    'doh-cloudflare', 'doh-google', 'doh-quad9', 'doh-cloudflare-fragment',
  ];

  // Snapshot mutable discovery inputs for a stable traversal domain. A changed
  // DNS/SNI/port domain starts a new pass; signatures still prevent duplicates.
  final dnsPool = <String>{
    ..._natDnsList,
    ...dnsxBestCache.where((value) => value.trim().isNotEmpty),
    ..._natDiscoveredDnsResolvers,
  }.toList(growable: false)..sort();
  // Canonicalize discovery order and collapse duplicate IP:port observations.
  // A reordered pool must not restart an already exhausted traversal.
  final cleanByKey = <String, dynamic>{};
  for (final entry in <CleanIp>[
    ...cleanIps,
    ..._natDiscoveredCleanIps.values,
  ]) {
    cleanByKey.putIfAbsent(_natCleanEndpointKey(entry.ip, entry.port), () => entry);
  }
  final cleanKeys = cleanByKey.keys.toList()..sort();
  final cleanPool = <dynamic>[
    for (final key in cleanKeys) cleanByKey[key],
  ];
  final cleanPoolKey = cleanPool
      .map((entry) => <Object>[entry.ip, entry.port])
      .toList(growable: false);
  final newCleanIndexes = <int>[
    for (var i = 0; i < cleanKeys.length; i++)
      if (!_natGrowKnownCleanKeys.contains(cleanKeys[i])) i,
  ];
  final newDnsIndexes = <int>[
    for (var i = 0; i < dnsPool.length; i++)
      if (!_natGrowKnownDnsKeys.contains(dnsPool[i])) i,
  ];
  final sniPool = List<String>.of(natFrontSnis);
  final sniKeys = sniPool.map((value) => value.toLowerCase()).toSet();
  final newSniIndexes = <int>[
    for (var i = 0; i < sniPool.length; i++)
      if (!_natGrowKnownSniKeys.contains(sniPool[i].toLowerCase())) i,
  ];
  final sniCount = sniPool.length;
  final portPool = List<int>.of(_natStrategyPorts);
  final newPortIndexes = <int>[
    for (var i = 0; i < portPool.length; i++)
      if (!_natGrowKnownPortKeys.contains(portPool[i])) i,
  ];
  final newAlpnIndexes = <int>[
    for (var i = 0; i < _natDiscoveredAlpns.length; i++)
      if (!_natGrowKnownAlpnKeys.contains(_natDiscoveredAlpns[i])) i,
  ];
  final portCount = portPool.length;
  final fragCount = _natFrags.length;
  final domainKey = jsonEncode(<Object>[
    trafficProfiles, fps, alpns, _natFrags, dnsPool, dnsQueryStrategies,
    cleanPoolKey, sniPool, portPool, 1, 86400,
  ]);
  final domainChanged = domainKey != _natGrowDomainKey;
  final hadPreviousDomain = _natGrowDomainKey.isNotEmpty;
  if (domainChanged) {
    _natGrowCursor = BigInt.zero;
    _natGrowOffset = BigInt.zero;
    // Invalidate the cached permutation whenever discovery changes the domain.
    _natGrowTotal = BigInt.zero;
    _natGrowStride = BigInt.zero;
    if (_natGrowPendingDiscoveryCursor > 0) {
      _natGrowPendingDiscoverySpecs.removeRange(0, _natGrowPendingDiscoveryCursor);
      _natGrowPendingDiscoveryCursor = 0;
    }
    _natGrowPendingDiscoverySpecs.removeWhere((spec) =>
        (spec.cleanIp != null &&
            !cleanPool.any((entry) =>
                entry.ip == spec.cleanIp && entry.port == spec.cleanPort)) ||
        (spec.doh != null && !dnsPool.contains(spec.doh)));
    _natGrowPendingDiscoveryCursor = 0;
    _natPendingDiscoverySignatures
      ..clear()
      ..addAll(_natGrowPendingDiscoverySpecs.map(_natSig));
    for (final index in newCleanIndexes) {
      final entry = cleanPool[index];
      _natQueueDiscovery(_natMk(
        clean: true,
        cleanIdx: index,
        cleanIp: entry.ip,
        cleanPort: entry.port,
      ));
    }
    for (final index in newDnsIndexes) {
      _natQueueDiscovery(_natMk(doh: dnsPool[index]));
    }
    // A port enters this axis only after a successful scanner observation.
    // Append-only indices keep all previously generated specs stable.
    for (final index in newPortIndexes) {
      _natQueueDiscovery(_natMk(port: true, portIdx: index));
      for (final resolver in dnsPool) {
        _natQueueDiscovery(
          _natMk(port: true, portIdx: index, doh: resolver),
        );
      }
      for (var cleanIndex = 0; cleanIndex < cleanPool.length; cleanIndex++) {
        final entry = cleanPool[cleanIndex];
        _natQueueDiscovery(_natMk(
          port: true,
          portIdx: index,
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
        ));
      }
      for (var sniIndex = 0; sniIndex < sniPool.length; sniIndex++) {
        _natQueueDiscovery(
          _natMk(port: true, portIdx: index, sniSwap: sniIndex),
        );
      }
    }
    // Newly verified SNI values enter the live matrix immediately, not only
    // after the full Cartesian cursor eventually reaches the SNI axis. Keep
    // this queue linear in the discovered values; the exhaustive product below
    // still covers every cross-dimension combination without eager explosion.
    for (final index in newSniIndexes) {
      _natQueueDiscovery(_natMk(sniSwap: index));
      for (var fragmentIndex = 0;
          fragmentIndex < fragCount;
          fragmentIndex++) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, frag: fragmentIndex),
        );
      }
      for (final fingerprint in fps) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, fp: fingerprint),
        );
      }
      for (final alpn in alpns.skip(1)) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, alpn: alpn),
        );
      }
      for (final resolver in dnsPool) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, doh: resolver),
        );
      }
      for (var cleanIndex = 0; cleanIndex < cleanPool.length; cleanIndex++) {
        final entry = cleanPool[cleanIndex];
        _natQueueDiscovery(_natMk(
          sniSwap: index,
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
        ));
      }
    }
    // Materialize the newly discovered clean-IP × resolver pairs immediately.
    // This avoids waiting for a full Cartesian traversal to reach the new axes.
    for (final cleanIndex in newCleanIndexes) {
      final entry = cleanPool[cleanIndex];
      for (final resolver in dnsPool) {
        _natQueueDiscovery(_natMk(
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
          doh: resolver,
        ));
      }
    }
    for (final dnsIndex in newDnsIndexes) {
      final resolver = dnsPool[dnsIndex];
      for (var cleanIndex = 0; cleanIndex < cleanPool.length; cleanIndex++) {
        final entry = cleanPool[cleanIndex];
        _natQueueDiscovery(_natMk(
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
          doh: resolver,
        ));
      }
    }
  }

  // Include every existing strategy family in the resumable product space.
  // Values are deliberately protocol-neutral here; the per-server capability
  // gate decides whether a generated tuple can be applied to a given endpoint.
  const muxValues = <int>[0, 2, 4, 8, 16];
  const edValues = <int>[0, 512, 1024, 4096];
  const mssValues = <int>[0, 1200, 1280, 1360, 1400];
  final radices = <int>[
    // Explicit no-op slots are essential: the generated matrix must include
    // clean TLS and transport profiles, not force a fingerprint/fragment
    // onto every tuple. Those baseline combinations are valid strategies too.
    fragCount + 1, // no fragmentation, or one fragment profile
    fps.length + 1, // no fingerprint, or one ClientHello fingerprint
    trafficProfiles.length,
    muxValues.length,
    _natNoises.length + 1,
    edValues.length,
    mssValues.length,
    2, // TCP_NODELAY
    2, // alternate endpoint
    2, // SNI = Host
    alpns.length,
    portCount + 1,
    cleanPoolKey.length + 1, // no clean-IP override, or any discovered clean-IP slot
    dnsPool.length + 1, // no DoH override, or one resolver
    dnsQueryStrategies.length, // independent root-level Xray DNS query policy
    2, // IPv4 preference
    2, // TCP Fast Open
    86401, // no override, or every Xray-valid TCP keep-alive interval (1..86400s)
    sniCount + 1, // no SNI swap, or one discovered SNI
  ];
  var total = BigInt.one;
  for (final radix in radices) {
    if (radix <= 0) return 0;
    total *= BigInt.from(radix);
  }

  // Permute the exhaustive mixed-radix space instead of walking it in
  // lexicographic order. Cache the coprime stride for this exact domain: the
  // generator is called repeatedly while a server's strategy ladder advances,
  // so recomputing a large BigInt GCD on every batch wastes CPU.
  if (_natGrowTotal != total || _natGrowStride <= BigInt.zero) {
    var keepAxisStride = BigInt.one;
    for (final radix in radices.take(17)) {
      keepAxisStride *= BigInt.from(radix);
    }
    var stride = keepAxisStride * BigInt.from(2) + BigInt.one;
    BigInt gcd(BigInt a, BigInt b) {
      while (b != BigInt.zero) {
        final remainder = a % b;
        a = b;
        b = remainder;
      }
      return a.abs();
    }
    while (gcd(stride, total) != BigInt.one) {
      stride += BigInt.one;
    }
    _natGrowTotal = total;
    _natGrowStride = stride;
  }
  final stride = _natGrowStride;
  if (domainChanged) {
    if (hadPreviousDomain && newCleanIndexes.isEmpty && newDnsIndexes.isEmpty && newSniIndexes.isEmpty) {
      // A removal-only refresh creates no new tuples. Do not rescan the old
      // Cartesian space just to rediscover signatures already in the registry.
      _natGrowCursor = total;
    } else {
      var targetValue = BigInt.zero;
      var cleanPlace = BigInt.one;
      for (var axis = 0; axis < 12; axis++) {
        cleanPlace *= BigInt.from(radices[axis]);
      }
      if (newCleanIndexes.isNotEmpty) {
        targetValue += cleanPlace * BigInt.from(newCleanIndexes.first + 1);
      }
      final dnsPlace = cleanPlace * BigInt.from(radices[12]);
      if (newDnsIndexes.isNotEmpty) {
        targetValue += dnsPlace * BigInt.from(newDnsIndexes.first + 1);
      }
      // SNI is the final mixed-radix axis; prioritize newly discovered values.
      var sniPlace = BigInt.one;
      for (final radix in radices.take(18)) {
        sniPlace *= BigInt.from(radix);
      }
      if (newSniIndexes.isNotEmpty) {
        targetValue += sniPlace * BigInt.from(newSniIndexes.first + 1);
      }
      if (targetValue > BigInt.zero) {
        BigInt modInverse(BigInt value, BigInt modulus) {
          var t = BigInt.zero;
          var nextT = BigInt.one;
          var r = modulus;
          var nextR = value % modulus;
          while (nextR != BigInt.zero) {
            final quotient = r ~/ nextR;
            final tempT = t - quotient * nextT;
            t = nextT;
            nextT = tempT;
            final tempR = r - quotient * nextR;
            r = nextR;
            nextR = tempR;
          }
          if (r != BigInt.one) {
            throw StateError('DPI traversal stride is not invertible for this domain');
          }
          return ((t % modulus) + modulus) % modulus;
        }
        _natGrowOffset = (targetValue * modInverse(stride, total)) % total;
      }
    }
    _natGrowDomainKey = domainKey;
    // Keep the discovery ledger aligned with the live verified pools. If an
    // IP:port or resolver expires and is later rediscovered, it is a fresh
    // observation and must re-enter the generator instead of being suppressed
    // forever by a stale "seen" key.
    _natGrowKnownCleanKeys
      ..retainAll(cleanKeys)
      ..addAll(cleanKeys);
    _natGrowKnownDnsKeys
      ..retainAll(dnsPool)
      ..addAll(dnsPool);
    _natGrowKnownSniKeys
      ..retainAll(sniKeys)
      ..addAll(sniKeys);
    _natGrowKnownPortKeys
      ..retainAll(portPool.toSet())
      ..addAll(portPool);
    _natGrowKnownAlpnKeys
      ..retainAll(_natDiscoveredAlpns.toSet())
      ..addAll(_natDiscoveredAlpns);
  }

  for (final index in newAlpnIndexes) {
    final alpn = _natDiscoveredAlpns[index];
    _natQueueDiscovery(_natMk(alpn: alpn));
    for (var sniIndex = 0; sniIndex < sniPool.length; sniIndex++) {
      _natQueueDiscovery(_natMk(alpn: alpn, sniSwap: sniIndex));
    }
  }

  var added = 0;
  while (added < n &&
      _natGrowPendingDiscoveryCursor < _natGrowPendingDiscoverySpecs.length) {
    final spec = _natGrowPendingDiscoverySpecs[_natGrowPendingDiscoveryCursor++];
    final signature = _natSig(spec);
    _natPendingDiscoverySignatures.remove(signature);
    if (!_natGeneratedSignatures.add(signature)) continue;
    _natSpecs.add(spec);
    added++;
  }
  if (_natGrowPendingDiscoveryCursor >= _natGrowPendingDiscoverySpecs.length) {
    _natGrowPendingDiscoverySpecs.clear();
    _natPendingDiscoverySignatures.clear();
    _natGrowPendingDiscoveryCursor = 0;
  }
  if (_natGrowPendingDiscoverySpecs.isNotEmpty || added >= n) {
    if (added > 0) {
      _natNamesC = null;
      _natGenRankKey = '';
    }
    return added;
  }

  while (added < n && _natGrowCursor < total) {
    var value = ((_natGrowCursor + _natGrowOffset) * stride) % total;
    _natGrowCursor += BigInt.one;
    int digit(int radix) {
      final base = BigInt.from(radix);
      final result = (value % base).toInt();
      value ~/= base;
      return result;
    }

    final fragIndex = digit(fragCount + 1);
    final fpIndex = digit(fps.length + 1);
    final trafficProfileIndex = digit(trafficProfiles.length);
    final muxIndex = digit(muxValues.length);
    final noiseIndex = digit(_natNoises.length + 1);
    final edIndex = digit(edValues.length);
    final mssIndex = digit(mssValues.length);
    final nodelay = digit(2) == 1;
    final other = digit(2) == 1;
    final sniHost = digit(2) == 1;
    final alpnIndex = digit(alpns.length);
    final portIndex = digit(portCount + 1);
    final cleanIndex = digit(cleanPoolKey.length + 1);
    final dnsIndex = digit(dnsPool.length + 1);
    final dnsQueryStrategyIndex = digit(dnsQueryStrategies.length);
    final v4 = digit(2) == 1;
    final tfo = digit(2) == 1;
    final keepIndex = digit(86401);
    final sniIndex = digit(sniCount + 1);

    final spec = _natMk(
      fp: fpIndex == 0 ? null : fps[fpIndex - 1],
      alpn: alpns[alpnIndex],
      frag: fragIndex == 0 ? null : fragIndex - 1,
      noise: noiseIndex != 0,
      noiseK: noiseIndex == 0 ? 0 : noiseIndex - 1,
      mux: muxIndex != 0,
      muxN: muxValues[muxIndex],
      ed: edIndex != 0,
      edN: edIndex == 0 ? null : edValues[edIndex],
      mss: mssIndex == 0 ? null : mssValues[mssIndex],
      nodelay: nodelay,
      other: other,
      sniHost: sniHost,
      port: portIndex != 0,
      portIdx: portIndex == 0 ? null : portIndex - 1,
      clean: cleanIndex != 0,
      cleanIdx: cleanIndex == 0 ? null : cleanIndex - 1,
      cleanIp: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].ip,
      cleanPort: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].port,
      doh: dnsIndex == 0 ? null : dnsPool[dnsIndex - 1],
      queryStrategy: dnsQueryStrategies[dnsQueryStrategyIndex],
      v4: v4,
      tfo: tfo,
      keep: keepIndex == 0 ? null : keepIndex,
      sniSwap: sniIndex == 0 ? null : sniIndex - 1,
      trafficProfile: trafficProfiles[trafficProfileIndex],
    );
    if (!_natGeneratedSignatures.add(_natSig(spec))) continue;
    _natSpecs.add(spec);
    added++;
  }

  if (added > 0) {
    _natNamesC = null;
    _natGenRankKey = '';
  }
  return added;
}

List<String>? _natNamesC;
List<String> get _natVarNames =>
    _natNamesC ??= [for (final x in _natSpecs) x.name];

const List<String> _natTestUrls = [
  'http://cp.cloudflare.com/generate_204',
  'http://www.msftconnecttest.com/connecttest.txt',
  'http://connectivitycheck.gstatic.com/generate_204',
  'http://clients3.google.com/generate_204',
  'http://www.google.com/generate_204',
  'http://detectportal.firefox.com/success.txt',
  'http://captive.apple.com/hotspot-detect.html',
  'http://www.apple.com/library/test/success.html',
  'http://edge-http.microsoft.com/captiveportal/generate_204',
  'http://play.googleapis.com/generate_204',
  'http://www.gstatic.com/generate_204',
  'http://nmcheck.gnome.org/check_network_status.txt',
  'http://connectivity-check.ubuntu.com/',
  'http://www.cloudflare.com/cdn-cgi/trace',
  'http://neverssl.com/',
  'http://example.com/',
  'https://cp.cloudflare.com/generate_204',
  'https://www.google.com/generate_204',
  'https://www.youtube.com/generate_204',
  'https://one.one.one.one/',
  'https://dns.google/',
  'https://www.bing.com/',
  'https://www.wikipedia.org/',
  'https://www.cloudflare.com/cdn-cgi/trace',
];

String? _natUrlFor(int code, String? url) {
  final i = code ~/ _natCodeBase;
  if (i == 0) return url;
  if (nationalMode) {
    // NATDOMESTIC: در نت ملی یکی در میان مقصد داخلی (فرد) و جهانی (زوج).
    // FIXNATURL: قبلاً برای i زوج همیشه (i-1)%8 (اندیس فرد) انتخاب می‌شد، پس نیمی از
    // مقصدهای جهانی (cp.cloudflare، one.one.one.one، dns.google، wikipedia) هرگز تست نمی‌شدند.
    if (i % 2 == 1) {
      final d = _tunnelTestUrlsNational;
      return d[(i ~/ 2) % d.length];
    }
    return _natTestUrls[(i ~/ 2 - 1) % _natTestUrls.length];
  }
  return _natTestUrls[(i - 1) % _natTestUrls.length];
}

// V7-PORT: priority-ordered list for port hopping, tuned for Iranian operators.
// 443 (default HTTPS), 80 (plain HTTP often passes when 443 is throttled),
// then alternate CDN ports that Cloudflare accepts (8443, 2053, 2083, 2087, 2096).
// CDN classification remains restricted to known CDN-friendly ports.
const List<int> _natCfPorts = [443, 80, 8443, 2053, 2083, 2087, 2096];

// The matrix's independent port axis is append-only and can grow from real
// successful TCP observations without changing CDN capability classification.
final List<int> _natStrategyPorts = [443, 80, 8443, 2053, 2083, 2087, 2096];
final Set<int> _natStrategyPortKeys = <int>{443, 80, 8443, 2053, 2083, 2087, 2096};

/// Register a port only after the scanner has observed a successful TCP
/// connection. This keeps the matrix port axis open-ended without inventing ports.
bool natRegisterDiscoveredPort(int port) {
  if (port < 1 || port > 65535 || !_natStrategyPortKeys.add(port)) return false;
  _natStrategyPorts.add(port);
  return true;
}
const Set<String> _natCdnNets = {
  'ws', 'grpc', 'httpupgrade', 'xhttp', 'splithttp', 'h2'
};
int _natRot = 0;

final Map<String, String> _natPick = {};

String _natPickOf(String k, bool reuse, String Function() gen) {
  if (reuse) {
    final old = _natPick[k];
    if (old != null) return old;
  }
  final v = gen();
  if (_natPick.length > 3000) _natPick.remove(_natPick.keys.first);
  _natPick[k] = v;
  return v;
}

int _natNextPort(Server s) {
  // V7-PORT: strict priority walk over _natCfPorts. Starting from the port
  // right after the server's current port, walk the list once and return
  // the first port that is different.
  final idx = _natCfPorts.indexOf(s.port);
  final start = idx < 0 ? 0 : (idx + 1) % _natCfPorts.length;
  for (var k = 0; k < _natCfPorts.length; k++) {
    final cand = _natCfPorts[(start + k) % _natCfPorts.length];
    if (cand != s.port) return cand;
  }
  return 443;
}

bool _natIsSecure(Server s) {
  final l = s.link.toLowerCase();
  if (l.startsWith('ss://')) return false;
  return s.tls || s.reality || l.contains('security=tls') || l.contains('"tls":"tls"');
}

class _NatFacts {
  final bool sec,
      ss,
      hasOther,
      reality,
      isIp,
      cdnLike,
      cdnNet,
      cfPort,
      ws,
      httpUpgrade,
      xh,
      grpc,
      vmess,
      muxProtocol,
      tcpTransport,
      hasClean,
      workerHost,
      httpHeaderTransport;
  final int port;
  _NatFacts(Server s)
      : sec = _natIsSecure(s),
        ss = s.link.toLowerCase().startsWith('ss://'),
        hasOther = s.ipLink != null && s.ipLink != s.link,
        reality = s.reality,
        isIp = s.isIp,
        cdnLike = s.cdn, // A WebSocket transport alone does not prove a CDN endpoint.
        cdnNet = _natCdnNets.contains(s.net),
        cfPort = _natCfPorts.contains(s.port),
        ws = s.net.toLowerCase() == 'ws',
        httpUpgrade = s.net.toLowerCase() == 'httpupgrade',
        xh = s.net == 'xhttp' || s.net == 'splithttp',
        grpc = s.net == 'grpc',
        vmess = s.link.toLowerCase().startsWith('vmess://'),
        // Xray Mux/XUDP is supported for VLESS and VMess outbounds only.
        muxProtocol = s.link.toLowerCase().startsWith('vless://') ||
            s.link.toLowerCase().startsWith('vmess://'),
        tcpTransport = const {
          'tcp', 'raw', 'ws', 'grpc', 'http', 'httpupgrade',
          'xhttp', 'splithttp', 'h2',
        }.contains(s.net.toLowerCase()),
        hasClean = cleanIps.isNotEmpty,
        workerHost = s.host.toLowerCase().endsWith('workers.dev') ||
            s.host.toLowerCase().endsWith('pages.dev'),
        httpHeaderTransport = const {
          'ws', 'httpupgrade', 'xhttp', 'splithttp',
        }.contains(s.net.toLowerCase()),
        port = s.port;
}

const Set<String> _natRetiredNames = <String>{}; // Retain every compatible legacy strategy; no hard retirement list.

bool natRetired(int v) =>
    v > 0 && v < _natSpecs.length && _natRetiredNames.contains(_natSpecs[v].name);

// Strategy failures remain telemetry only; they never impose a timed
// per-variant lockout or remove a strategy from the resumable matrix.

/// Returns every component of a generated strategy that can be applied to
/// this endpoint. Incompatibility is component-local: an unavailable Mux,
/// alternate endpoint, or CDN option must not suppress an independent
/// fingerprint, fragment, DNS, or socket transformation in the same tuple.
List<String> _natApplicableComponents(_NatFacts f, int v) {
  if (v < 0 || v >= _natSpecs.length) return const <String>[];
  if (v == 0) return const <String>['baseline'];
  // Explicit owner-disabled variants remain opt-out. Failure history is never
  // an automatic applicability lockout.
  if (natDisabled.contains(v)) return const <String>[];
  final x = _natSpecs[v];
  final components = <String>[];
  void add(bool condition, String name) {
    if (condition) components.add(name);
  }

  add(x.other && f.hasOther, 'alternate_endpoint');
  add(x.fp != null && f.sec, f.reality ? 'reality_fingerprint' : 'tls_fingerprint');
  add(x.alpn != null && f.sec &&
      !(x.alpn == 'h2' && (f.ws || f.httpUpgrade)), 'alpn');
  add(x.frag != null && f.sec, 'fragmentation');
  add(x.noise && x.frag != null && f.sec, 'fragment_noise');
  add(x.sniHost && f.sec && !f.reality, 'sni_host');
  add(x.ed && f.sec && !f.reality && f.ws, 'websocket_early_data');
  final alternatePort = x.port &&
      f.sec && !f.reality && f.cdnLike && f.cdnNet && f.cfPort &&
      (x.portIdx == null ||
          _natStrategyPorts[x.portIdx! % _natStrategyPorts.length] != f.port);
  add(alternatePort, 'cdn_port');
  final cleanIpStillVerified = x.cleanIp == null ||
      _natIsCleanIpVerified(x.cleanIp!, x.cleanPort);
  add(x.clean && f.sec && !f.reality && f.hasClean && f.cdnLike &&
      cleanIpStillVerified, 'clean_cdn_ip');
  add(x.mux && f.muxProtocol && !f.workerHost, 'mux');
  add(x.v4, 'ipv4_preference');
  add(x.tfo && f.tcpTransport, 'tcp_fast_open');
  add(x.nodelay && f.tcpTransport, 'tcp_no_delay');
  add(x.keep != null && f.tcpTransport, 'tcp_keepalive');
  add(x.mss != null && f.tcpTransport, 'tcp_max_segment');
  // DoH is a root-level resolver policy, independent of endpoint address form.
  add(x.doh != null, 'dns_over_https');
  add(x.echConfigList != null && f.sec && !f.reality && !f.isIp,
      'encrypted_client_hello');
  add(x.mode != null && x.mode!.startsWith('kcp:') && !f.reality,
      'kcp_transport');
  add(x.sniSwap != null && f.sec && f.cdnLike && !f.reality,
      'cdn_sni_transformation');
  add(x.tlsVersion != null && f.sec && !f.reality, 'tls_version');
  add(x.pinnedCertSha256 != null && f.sec && !f.reality,
      'pinned_certificate');
  add((x.headers != null || x.path != null || x.host != null) &&
      f.httpHeaderTransport, 'http_transport_headers');
  add(x.serviceName != null && f.grpc, 'grpc_service_name');
  add(x.sni != null && f.sec && (f.reality || !f.isIp),
      f.reality ? 'reality_server_name' : 'tls_server_name');
  add((x.pbk != null || x.sid != null || x.spx != null || x.realityFp != null) &&
      f.reality, 'reality_parameters');
  add(x.queryStrategy != null, 'dns_query_strategy');
  add(x.trafficProfile != null, 'traffic_profile');
  return List<String>.unmodifiable(components);
}

bool _natAppliesF(_NatFacts f, int v) =>
    _natApplicableComponents(f, v).isNotEmpty;

bool _natChangesAddr(int v) {
  if (v <= 0 || v >= _natSpecs.length) return false;
  final x = _natSpecs[v];
  return x.other || x.port || x.clean;
}

final Map<String, int> natDimWins = {};
int _natLearnVer = 0;

List<String> _natDims(_NatSpec x) {
  final d = <String>[];
  if (x.fp != null) d.add('fp=${x.fp}');
  if (x.alpn != null) d.add('al=${x.alpn}');
  final f = x.frag;
  if (f != null) {
    d.add('fl=${_natFrags[f][0]}');
    d.add('fi=${_natFrags[f][1]}');
    d.add('fk=${_natFrags[f][2]}');
  }
  if (x.mux) d.add('mux');
  if (x.v4) d.add('v4');
  if (x.tfo) d.add('tfo');
  if (x.nodelay) d.add('nd');
  if (x.noise) d.add('noise');
  if (x.ed) d.add('ed');
  if (x.other) d.add('other');
  if (x.port) d.add('port');
  if (x.clean) d.add('clean');
  if (x.sniHost) d.add('sni');
  if (x.doh != null) d.add('dns=${x.doh}');
  if (x.queryStrategy != null) d.add('dns-query=${x.queryStrategy}');
  if (x.mode != null) d.add('mode=${x.mode}');
  if (x.mss != null) d.add('mss=${x.mss}');
  if (x.keep != null) d.add('ka=${x.keep}');
  if (x.sniSwap != null) d.add('sni=${x.sniSwap}');
  if (x.echConfigList != null) d.add('ech');
  if (x.trafficProfile != null) d.add('traffic=${x.trafficProfile}');
  return d;
}

List<int> _natGenRank = [];
String _natGenRankKey = '';

List<int> _natGenRanked() {
  final hb = DateTime.now().hour ~/ 3; // V13: 3-hour bucket
  final key = '$natOpKey|$_natLearnVer|${_natSpecs.length}|h$hb';
  if (key == _natGenRankKey) return _natGenRank;
  // Ranking is refreshed whenever its complete cache key changes. There
  // is no time-based stale-order window that can hide newly learned profiles.
  final idx = <int>[for (var i = _natBaseCount; i < _natSpecs.length; i++) i];
  final sc = <int, int>{};
  for (final i in idx) {
    var s = 0;
    for (final d in _natDims(_natSpecs[i])) {
      s += natDimWins['$natOpKey#$d'] ?? 0;
      s += (natDimWins['$natOpKey#h$hb#$d'] ?? 0) * 2;
    }
    sc[i] = s;
  }
  idx.sort((a, b) {
    final d = (sc[b] ?? 0) - (sc[a] ?? 0);
    return d != 0 ? d : a - b;
  });
  _natGenRank = idx;
  _natGenRankKey = key;
  return idx;
}

// TOPWIN: کش برترین‌ها؛ با تغییر natWins، natOpKey یا تعداد specها باطل می‌شود
int _natWinsVer = 0;
List<int>? _topWinCache;
String _topWinKey = '';

List<int> _natTopWinners(int n) {
  final key = '$natOpKey|$_natWinsVer|${_natSpecs.length}';
  if (_topWinCache == null || _topWinKey != key) {
    final pre = '$natOpKey#';
    final rows = <MapEntry<int, int>>[];
    natWins.forEach((k, c) {
      if (!k.startsWith(pre)) return;
      final v = int.tryParse(k.substring(pre.length));
      if (v != null && v > 0 && v < _natSpecs.length) rows.add(MapEntry(v, c));
    });
    rows.sort((a, b) => b.value.compareTo(a.value));
    _topWinCache = [for (final r in rows) r.key];
    _topWinKey = key;
  }
  return _topWinCache!.take(n).toList();
}

final Map<String, int> _natCursor = {};
// Persistent round-robin cursor for fixed/base DPI strategies. Generated
// strategies keep their independent cursor so neither family starves the other.
final Map<String, int> _natLadderCursor = {};
String _natCk(Server s) => '$natOpKey#${s.key}';

void natCursorAdvance(Server s, int n) {
  if (n <= 0) return;
  final k = _natCk(s);
  if (_natCursor.length > 4000) _natCursor.remove(_natCursor.keys.first);
  _natCursor[k] = (_natCursor[k] ?? 0) + n;
}

Duration natBudget({bool full = false}) {
  // NATFIRST: نت ملی، دور اول: هر سرور فقط ۲۰ ثانیه برای حالت‌ها وقت دارد و بقیه‌ی حالت‌ها
  // در دور بعد ادامه می‌یابند (natCursor). اولین سرور سالم فوراً وصل می‌شود.
  if (nationalMode && !full && natRound == 1) return const Duration(seconds: 20);
  final l = full ? 3 : natLevel;
  // V12: at lvl 10 (national default) give a generous budget so the FULL
  // matrix (Fragment, DNS, port, FP, ALPN, clean IP, host, SNI...) is tested
  // against every server. No variant is skipped due to short budget.
  // فیکس ۶: بودجه‌ها کاهش یافتند (قبلاً 60/120/240/900/480) تا یک سرور خراب دقیقه‌ها گیر نکند.
  if (l <= 1) return const Duration(seconds: 30);
  if (l == 2) return const Duration(seconds: 60);
  if (l == 3) return const Duration(seconds: 120);
  // هم‌اندازه با سقف واچ‌داگ نت ملی (main.dart: wdSecs = 150)؛ بودجه‌ی بالاتر هیچ‌وقت کامل نمی‌شد
  if (l >= 9) return const Duration(seconds: 150);
  return const Duration(seconds: 240);
}

// فقط mKCP (UDP) «سنگین و کند» حساب می‌شود؛ Fragment و بقیه در اتصال عادی مجازند
bool _natIsSlowHeavy(int v) {
  final base = v % _natCodeBase;
  if (base <= 0 || base >= _natSpecs.length) return false;
  final x = _natSpecs[base];
  return x.mode != null && x.mode!.startsWith('kcp:');
}

List<int> _natOrder(Server s, {bool full = false}) {
  goldPrepareNational();
  var lvl = full ? 3 : natLevel;
  if (lvl < 1) lvl = 1;
  if (lvl > 10) lvl = 10;
  final f = _NatFacts(s);
  final known = nationalMode ? natVar[_nk(s)] : natVarNormal[s.key];
  final cursor = _natCursor[_natCk(s)] ?? 0;
  final again = cursor > 0 && lvl >= 2;
  final out = <int>[];
  final used = <int>{};
  void put(int c) {
    if (used.add(c)) out.add(c);
  }

  final preferLight = !nationalMode;
  // Keep KCP/UDP strategies in the full compatible matrix in both modes.
  // Global mode may rank lightweight transports first, but must not hide a
  // supported transport family from later resumable passes.
  const skipHeavy = false;

  final knownOk = known != null && _natAppliesF(f, known);
  if (knownOk && (!skipHeavy || !_natIsSlowHeavy(known!))) put(known!);

  if (preferLight) {
    // FRAGLADDER: Fragment variants در رأس لیست تا ladder حالت عادی
    // واقعاً DPI را دور بزند. ترتیب: fp سریع، بعد Fragment، بعد بقیه.
    final lightFirst = <int>[
      if (f.cdnLike && f.sec && !f.reality) ...[50, 51, 52, 53],
      0,     // normal (already tried, filtered by tried-set)
      4,     // firefox (cheap)
      2,     // Fragment ریز (DPI bypass) — index 2 = 'Fragment ریز'
      13,    // chrome
      8,     // Fragment خیلی ریز (DPI bypass aggressive)
      22,    // Fragment 20-50
      1,     // آدرس دیگر
      7,     // alpn http/1.1
      20,    // alpn h2
      33,    // SNI=Host
      38,    // IPv4
      40,    // TFO
      44,    // fp=chrome+alpn
    ];
    for (final w in _natTopWinners(8)) {
      if (!_natIsSlowHeavy(w) && !lightFirst.contains(w)) lightFirst.add(w);
    }
    for (final v in lightFirst) {
      if (_natAppliesF(f, v)) put(v);
    }
  }

  // NNIE: KCP is expensive and UDP may be filtered. Do not put it ahead of
  // cheap compatible variants on every fresh network. A previously learned
  // winner can still be tried first through knownOk above; otherwise KCP stays
  // in the later generated matrix rather than being an unconditional first pick.

  if (lvl >= 2) {
    for (final w in _natTopWinners(6)) {
      if (skipHeavy && _natIsSlowHeavy(w)) continue;
      if (_natAppliesF(f, w)) put(w);
    }
  }

  final cand = (lvl >= 2
      ? <int>[for (var i = 0; i < _natBaseCount; i++) i]
      : <int>[0, 1, 2, 8])
    ..sort((a, b) {
      final d = (natWins['$natOpKey#$b'] ?? 0) -
          (natWins['$natOpKey#$a'] ?? 0);
      return d != 0 ? d : a - b;
    });
  if (!again) {
    if (!knownOk || (preferLight && knownOk && _natIsSlowHeavy(known!))) {
      for (final v in cand) {
        if (skipHeavy && _natIsSlowHeavy(v)) continue;
        if (_natAppliesF(f, v)) {
          put(v);
          break;
        }
      }
    }
    if (lvl >= 2) {
      for (final i in const <int>[1, 2, 3]) {
        put(i * _natCodeBase);
      }
    }
    for (final v in cand) {
      if (skipHeavy && _natIsSlowHeavy(v)) continue;
      if (v != known && _natAppliesF(f, v)) put(v);
    }
  } else if (_natAppliesF(f, 0)) {
    put(0);
  }

  final gens = <int>[];
  {
    final app = <int>[];
    for (final v in _natGenRanked()) {
      if (_natAppliesF(f, v)) app.add(v);
    }
    // NNIE staged scheduler: retain every compatible variant, but try cheap
    // options before expensive KCP unless a real winner was learned earlier.
    natStableSort(app, (a, b) {
      final sa = NationalNetworkIntelligence.stageFor(
        variantIndex: a % _natCodeBase,
        isKcp: _natIsSlowHeavy(a),
        isKnownWinner: knownOk && a == known,
        isCdnCompatible: f.cdnLike,
      ).index;
      final sb = NationalNetworkIntelligence.stageFor(
        variantIndex: b % _natCodeBase,
        isKcp: _natIsSlowHeavy(b),
        isKnownWinner: knownOk && b == known,
        isCdnCompatible: f.cdnLike,
      ).index;
      return sa.compareTo(sb);
    });
    if (cursor >= app.length && lvl >= 2) {
      natGrow(1000);
      app.clear();
      for (final v in _natGenRanked()) {
        if (_natAppliesF(f, v)) app.add(v);
      }
    }
    if (app.isNotEmpty && cursor < app.length) {
      final end = app.length;
      for (var k = cursor; k < end; k++) {
        final gv = app[k];
        if (skipHeavy && _natIsSlowHeavy(gv)) continue;
        gens.add(gv);
      }
    }
  }
  final head = gens.length < 30 ? gens.length : 30;
  for (var k = 0; k < head; k++) {
    put(gens[k]);
  }
  if (lvl >= 2 && !again) {
    for (var i = 4; i <= 8; i++) {
      put(i * _natCodeBase);
    }
  }
  if (lvl >= 3 && !again) {
    for (var i = 9; i <= _natTestUrls.length; i++) {
      put(i * _natCodeBase);
    }
  }
  for (var k = head; k < gens.length; k++) {
    put(gens[k]);
  }
  if (lvl >= 3 && !again) {
    for (var i = 1; i <= _natTestUrls.length; i++) {
      for (final v in const [2, 8, 13]) {
        if (_natAppliesF(f, v)) put(i * _natCodeBase + v);
      }
    }
  }
  if (lvl >= 4 && !again) {
    for (final w in _natTopWinners(3)) {
      for (var i = 1; i <= 8; i++) {
        if (_natAppliesF(f, w)) put(i * _natCodeBase + w);
      }
    }
  }
  return out;
}

String _natSetParam(String link, String key, String val) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j[key] = val;
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    final u = Uri.parse(link);
    final q = Map<String, String>.from(u.queryParameters);
    q[key] = val;
    return u.replace(queryParameters: q).toString();
  } catch (e, stk) {
    logError(e, stk);
    return link;
  }
}

String _natGetParam(String link, String key) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      return (j[key] ?? '').toString();
    }
    return Uri.parse(link).queryParameters[key] ?? '';
  } catch (e, stk) {
    logError(e, stk);
    return '';
  }
}

String _natSetPort(String link, int port) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j['port'] = port;
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    return Uri.parse(link).replace(port: port).toString();
  } catch (e, stk) {
    logError(e, stk);
    return link;
  }
}

String _natSetHost(String link, String ip, String host) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j['add'] = ip;
      if ((j['sni'] ?? '').toString().isEmpty) j['sni'] = host;
      if ((j['host'] ?? '').toString().isEmpty && j['net'] == 'ws') {
        j['host'] = host;
      }
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    final u = Uri.parse(link);
    final q = Map<String, String>.from(u.queryParameters);
    if ((q['sni'] ?? '').isEmpty) q['sni'] = host;
    if (q['type'] == 'ws' && (q['host'] ?? '').isEmpty) q['host'] = host;
    return u.replace(host: ip, queryParameters: q).toString();
  } catch (e, stk) {
    logError(e, stk);
    return link;
  }
}

String _natLinkFor(Server s, int v, {bool reuse = false}) {
  goldPrepareNational();
  if (v < 0 || v >= _natSpecs.length) return s.useLink;
  final x = _natSpecs[v];
  var link = (x.other && s.ipLink != null) ? s.link : s.useLink;
  link = _natApplyTweaks(link, x, s);
  String portPick(String tag) => _natPickOf(
      '${s.key}#$v#$tag',
      reuse,
      () => '${x.portIdx != null ? _natStrategyPorts[x.portIdx! % _natStrategyPorts.length] : _natNextPort(s)}');
  if (x.port) {
    link = _natSetPort(link, int.tryParse(portPick('p')) ?? 2053);
  }
  final pinnedCleanIpIsCurrent = x.cleanIp == null ||
      _natIsCleanIpVerified(x.cleanIp!, x.cleanPort);
  if (x.clean && pinnedCleanIpIsCurrent &&
      (x.cleanIp != null || cleanIps.isNotEmpty)) {
    final ip = _natPickOf('${s.key}#$v#c', reuse, () {
      if (x.cleanIp != null) return x.cleanIp!;
      final ci = x.cleanIdx;
      return ci != null
          ? cleanIps[ci % cleanIps.length].ip
          : cleanIps[_natRot++ % cleanIps.length].ip;
    });
    link = _natSetHost(s.link, ip, s.host);
    link = _natApplyTweaks(link, x, s);
    var ipPort = x.cleanIp == ip ? (x.cleanPort ?? 443) : 443;
    // Legacy index/round-robin strategies still resolve against the live pool;
    // generated snapshot-bound strategies keep their original port unchanged.
    if (x.cleanIp == null) {
      for (final c in cleanIps) {
        if (c.ip == ip) {
          ipPort = c.port;
          break;
        }
      }
    }
    if (x.port) {
      link = _natSetPort(link, int.tryParse(portPick('p2')) ?? 2053);
    } else if (ipPort != 443) {
      link = _natSetPort(link, ipPort);
    }
  }
  return link;
}

final Map<int, bool> dohPreOk = {};
final Map<int, DateTime> _dohPreAt = {};
int _dohGen = 0; // نسل کش: هر تغییر شبکه آن را بالا می‌برد
// نتیجه‌ی probe به شبکه‌ی فعلی وابسته است؛ با تغییر شبکه باید پاک شود.
void natDohCacheClear() {
  _dohGen++;
  dohPreOk.clear();
  _dohPreAt.clear();
}
Future<bool> natDohUsable(int v) async {
  if (v < 0 || v >= _natSpecs.length) return false;
  final doh = _natSpecs[v].doh;
  if (doh == null) return true;
  final cached = dohPreOk[v];
  final at = _dohPreAt[v];
  if (cached != null &&
      at != null &&
      DateTime.now().difference(at) < const Duration(minutes: 10)) {
    return cached;
  }
  var host = doh;
  final u = Uri.tryParse(doh);
  if (u != null && u.hasAuthority) host = u.host;
  final gen = _dohGen; // نسل قبل از probe گرفته می‌شود
  // A TCP-open port or successful TLS handshake is not proof of DoH.
  // Require a valid DNS-over-HTTPS JSON response for a mode-appropriate name.
  final path = (u?.path.isNotEmpty ?? false) ? u!.path : '/dns-query';
  final query = Uri.https(host, path, <String, String>{
    'name': nationalMode ? 'nic.ir' : 'google.com',
    'type': 'A',
  }).toString();
  final ms = await _probeDoh(query, expectedDomain: nationalMode ? 'nic.ir' : 'google.com');
  final ok = ms != null;
  // ج-۱: اگر در این فاصله شبکه عوض شده، نتیجه مربوط به شبکه‌ی قبلی است؛ ننویس
  if (gen == _dohGen) {
    dohPreOk[v] = ok;
    _dohPreAt[v] = DateTime.now();
  }
  return ok;
}

String _natApplyTweaks(String link, _NatSpec x, Server s) {
  if (x.fp != null) link = _natSetParam(link, 'fp', x.fp!);
  if (x.alpn != null) link = _natSetParam(link, 'alpn', x.alpn!);
  final md = x.mode;
  if (md != null && md.startsWith('kcp:')) {
    if (link.toLowerCase().startsWith('vmess://')) {
      // VMess JSON: transport = net, header type = type
      link = _natSetParam(link, 'net', 'kcp');
      link = _natSetParam(link, 'type', md.substring(4));
    } else {
      link = _natSetParam(link, 'type', 'kcp');
      link = _natSetParam(link, 'headerType', md.substring(4));
    }
  } else if (md != null) {
    link = _natSetParam(link, 'mode', md.substring(md.indexOf(':') + 1));
  }
  if (x.sniHost && echFromLink(link).isEmpty) {
    final h = _natGetParam(link, 'host');
    link = _natSetParam(link, 'sni', h.isEmpty ? s.host : h);
  }
  if (x.ed) {
    final p0 = _natGetParam(link, 'path');
    if (!p0.contains('ed=')) {
      final p1 = p0.isEmpty ? '/' : p0;
      link = _natSetParam(link, 'path',
          p1 + (p1.contains('?') ? '&' : '?') + 'ed=${x.edN ?? 2048}');
    }
  }
  // Protocol-aware identity camouflage; endpoint address and certificate trust remain intact.
  link = KingNetworkIdentityCamouflageEngine.applyLink(link, s, x);
  return link;
}

String? natChainCfg(String exitCfg, String relayCfg, {bool keepInbounds = false}) {
  try {
    final ej = jsonDecode(exitCfg);
    final rj = jsonDecode(relayCfg);
    if (ej is! Map<String, dynamic> || rj is! Map<String, dynamic>) return null;
    final exitOut = _natProxyOut(ej);
    final relayOut = _natProxyOut(rj);
    if (exitOut == null || relayOut == null) return null;
    final exitStream = exitOut['streamSettings'];
    final relayStream = relayOut['streamSettings'];
    if ((exitStream != null && exitStream is! Map) ||
        (relayStream != null && relayStream is! Map)) {
      return null;
    }
    final exitSockopt = exitStream is Map ? exitStream['sockopt'] : null;
    final relaySockopt = relayStream is Map ? relayStream['sockopt'] : null;
    if ((exitSockopt != null && exitSockopt is! Map) ||
        (relaySockopt != null && relaySockopt is! Map)) {
      return null;
    }
    final exitDialer = exitSockopt is Map
        ? (exitSockopt['dialerProxy'] ?? '').toString().trim()
        : '';
    final relayDialer = relaySockopt is Map
        ? (relaySockopt['dialerProxy'] ?? '').toString().trim()
        : '';
    // A single Xray sockopt.dialerProxy cannot represent two independent
    // chains. Do not overwrite the exit's route or drop the relay's own hop.
    // Until nested-chain composition copies and validates every dependency,
    // reject the composition rather than silently changing user routing.
    if (exitDialer.isNotEmpty || relayDialer.isNotEmpty) return null;
    final usedTags = <String>{
      for (final outbound in (ej['outbounds'] as List?) ?? <dynamic>[])
        if (outbound is Map && outbound['tag'] != null)
          outbound['tag'].toString(),
    };
    var relayHopTag = 'relay-hop';
    var relayHopSuffix = 1;
    while (usedTags.contains(relayHopTag)) {
      relayHopTag = 'relay-hop-$relayHopSuffix';
      relayHopSuffix++;
    }
    final hop = Map<String, dynamic>.from(relayOut)
      ..['tag'] = relayHopTag;
    final hopSt = hop['streamSettings'];
    if (hopSt is Map && hopSt['sockopt'] is Map) {
      (hopSt['sockopt'] as Map).remove('dialerProxy');
    }
    final st = exitOut['streamSettings'] is Map
        ? Map<String, dynamic>.from(exitOut['streamSettings'] as Map)
        : <String, dynamic>{};
    final so = st['sockopt'] is Map
        ? Map<String, dynamic>.from(st['sockopt'] as Map)
        : <String, dynamic>{};
    so['dialerProxy'] = relayHopTag;
    st['sockopt'] = so;
    exitOut['streamSettings'] = st;
    final outs = List<dynamic>.from((ej['outbounds'] as List?) ?? <dynamic>[]);
    outs.add(hop);
    ej['outbounds'] = outs;
    if (!keepInbounds) ej.remove('inbounds');
    return jsonEncode(ej);
  } catch (_) {
    return null;
  }
}

Map? _natProxyOut(Map<String, dynamic> j) {
  Map? firstSupported;
  for (final o in (j['outbounds'] as List?) ?? <dynamic>[]) {
    if (o is! Map ||
        !const {'vmess', 'vless', 'trojan', 'shadowsocks'}
            .contains(o['protocol'])) {
      continue;
    }
    // Prefer the explicitly selected primary proxy. Multi-hop and auxiliary
    // configurations can contain several supported proxy protocols; mutating
    // whichever happens to appear first can silently alter the wrong hop.
    final tag = (o['tag'] ?? '').toString().trim().toLowerCase();
    if (tag == 'proxy' || tag == 'proxy-out' || tag == 'main-proxy') {
      return o;
    }
    firstSupported ??= o;
  }
  return firstSupported;
}

// V7-FRAG: Fragment on the TLS Hello with deterministic jitter seeded by
// (server key, variant). Same (server, variant) pair always gets the SAME
// jitter, so the test and the real connection use identical byte counts.
String _natApplySniSwap(String cfg, int sniIdx, {required Server server}) {
  // A TLS SNI disguise must not silently change the certificate identity.
  // Reality has a separate authenticated handshake and is never rewritten here.
  if (!server.tls || server.reality ||
      sniIdx < 0 || sniIdx >= natFrontSnis.length) return cfg;
  final originalName = KingNetworkIdentityCamouflageEngine.certificateName(server);
  final disguisedSni = natFrontSnis[sniIdx].trim();
  if (originalName.isEmpty ||
      !KingNetworkIdentityCamouflageEngine.isValidDnsName(disguisedSni)) {
    return cfg;
  }
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    // Transform only the selected proxy outbound. Other TLS outbounds (for
    // example, a control-plane or auxiliary endpoint) keep their own identity.
    final proxy = _natProxyOut(j);
    if (proxy == null) return cfg;
    final st = proxy['streamSettings'];
    if (st is! Map || st['security'] != 'tls') return cfg;
    final tls = st['tlsSettings'];
    if (tls is! Map || tlsHasEch(tls)) return cfg;
    // serverName controls ClientHello SNI; verifyPeerCertByName controls
    // certificate identity. Preserve an explicit verification policy rather
    // than silently replacing the owner's configured trust constraint.
    final configuredVerify =
        (tls['verifyPeerCertByName'] ?? '').toString().trim();
    if (configuredVerify.isNotEmpty) {
      final allowedNames = configuredVerify
          .split(',')
          .map((name) => name.trim().toLowerCase())
          .where((name) => name.isNotEmpty)
          .toSet();
      if (!allowedNames.contains(originalName.toLowerCase())) {
        // A pre-existing, different verification identity is authoritative.
        // Skip camouflage instead of broadening or replacing certificate trust.
        return cfg;
      }
    } else {
      tls['verifyPeerCertByName'] = originalName;
    }
    tls.remove('allowInsecure');
    tls['serverName'] = disguisedSni;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natFrag(String cfg, int fi,
    {bool noise = false, int noiseK = 0, int seed = 0}) {
  if (fi < 0 || fi >= _natFrags.length) return cfg;
  final p = _natFrags[fi];

  final rnd = Random(seed ^ (fi << 8) ^ (noiseK << 16));
  String jitter(String range, int maxShift) {
    final dash = range.indexOf('-');
    if (dash < 0) return range;
    final a = int.tryParse(range.substring(0, dash));
    final b = int.tryParse(range.substring(dash + 1));
    if (a == null || b == null) return range;
    final shift = rnd.nextInt(2 * maxShift + 1) - maxShift;
    final na = (a + shift).clamp(1, 1400);
    final nb = (b + shift).clamp(na + 1, 1500);
    return '$na-$nb';
  }

  final lengthRange = jitter(p[0], 6);
  final intervalRange = jitter(p[1], 3);

  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final outs = (j['outbounds'] as List?) ?? <dynamic>[];
    final proxy = _natProxyOut(j);
    if (proxy == null) return cfg;
    final st = proxy['streamSettings'];
    if (st is! Map) return cfg;
    final sec = (st['security'] ?? 'none').toString();
    if (sec != 'tls' && sec != 'reality') return cfg;
    final existingSockopt = st['sockopt'];
    if (existingSockopt != null && existingSockopt is! Map) return cfg;
    final so = existingSockopt is Map
        ? Map<String, dynamic>.from(existingSockopt)
        : <String, dynamic>{};
    final existingDialer =
        (so['dialerProxy'] ?? '').toString().trim();

    // Preserve a caller-owned dialerProxy by moving that single existing hop
    // behind the generated fragment outbound. This composes the path as
    // selected-proxy -> fragment-out -> original-dialer, without overwriting
    // the original route or dropping any outbound.
    final outboundTags = <String>[];
    for (final outbound in outs) {
      if (outbound is! Map) continue;
      final rawTag = (outbound['tag'] ?? '').toString().trim();
      if (rawTag.isNotEmpty) outboundTags.add(rawTag);
    }
    final usedTags = outboundTags.toSet();
    if (outboundTags.length != usedTags.length) return cfg;
    if (existingDialer.isNotEmpty &&
        (!usedTags.contains(existingDialer) ||
            existingDialer == (proxy['tag'] ?? '').toString())) {
      return cfg;
    }

    // Never delete or overwrite a caller-owned outbound just because it
    // uses the conventional "frag-out" tag. Allocate a collision-free tag
    // for this generated helper and leave every existing outbound untouched.
    var fragmentTag = 'frag-out';
    var suffix = 1;
    while (usedTags.contains(fragmentTag)) {
      fragmentTag = 'frag-out-$suffix';
      suffix++;
    }
    final set = <String, dynamic>{
      'fragment': {
        'packets': p[2],
        'length': lengthRange,
        'interval': intervalRange,
      }
    };
    if (noise) {
      final nz = _natNoises[noiseK % _natNoises.length];
      set['noises'] = [
        {'type': 'rand', 'packet': nz[0], 'delay': nz[1]}
      ];
    }
    final fragmentOutbound = <String, dynamic>{
      'tag': fragmentTag,
      'protocol': 'freedom',
      'settings': set,
      if (existingDialer.isNotEmpty)
        'streamSettings': <String, dynamic>{
          'sockopt': <String, dynamic>{'dialerProxy': existingDialer},
        },
    };
    outs.add(fragmentOutbound);
    so['dialerProxy'] = fragmentTag;
    st['sockopt'] = so;
    j['outbounds'] = outs;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natMux(String cfg, [int n = 0]) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final o = _natProxyOut(j);
    if (o == null) return cfg;
    // Xray's Mux transport is supported only by VLESS and VMess outbounds.
    if (!const {'vless', 'vmess'}.contains(o['protocol'])) return cfg;
    if (_isWorkerOutbound(o)) return cfg; // MUXWORKER
    if (RegExp(r'"flow"\s*:\s*"xtls').hasMatch(cfg)) return cfg;
    o['mux'] = {'enabled': true, 'concurrency': n > 0 ? n : 16};
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

// V7-DNS: the core resolves names through a CHAIN of DNS servers. The primary
// DoH comes first; if it is blocked, Cloudflare and Google DoH come next; plain
// IP DNS is the last resort. A single blocked DoH never breaks resolution.
String _natDns(String cfg, String doh) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final d = j['dns'] is Map ? j['dns'] as Map : <String, dynamic>{};
    final servers = <dynamic>[];
    final seen = <String>{};
    void add(dynamic value) {
      if (value == null) return;
      final key = value is Map ? jsonEncode(value) : value.toString().trim();
      if (key.isNotEmpty && seen.add(key)) servers.add(value);
    }
    // DNSNAT: scanned domestic resolvers first, followed by resilient fallbacks.
    for (final x in dnsxBestCache) {
      add(x);
    }
    for (final x in _natDnsList) {
      if (!x.startsWith('https')) add(x);
    }
    add(doh);
    add('https+local://1.1.1.1/dns-query');
    add('https+local://8.8.8.8/dns-query');
    add('1.1.1.1');
    add('8.8.8.8');
    add('localhost');
    // Preserve every caller-supplied resolver (including object-form entries)
    // instead of silently replacing custom DNS policy during a DPI variant.
    final existing = d['servers'];
    if (existing is List) {
      for (final resolver in existing) {
        add(resolver);
      }
    }
    d['servers'] = servers;
    j['dns'] = d;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natSock(String cfg,
    {bool v4 = false, bool tfo = false, bool nodelay = false, int? keep, int? mss}) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final o = _natProxyOut(j);
    if (o == null) return cfg;
    final st = o['streamSettings'];
    if (st is! Map) return cfg;
    final so = st['sockopt'] is Map ? st['sockopt'] as Map : <String, dynamic>{};
    if (tfo) so['tcpFastOpen'] = true;
    if (nodelay) so['tcpNoDelay'] = true;
    if (keep != null) so['tcpKeepAliveInterval'] = keep;
    if (mss != null) so['tcpMaxSeg'] = mss;
    if (v4) so['domainStrategy'] = 'UseIPv4';
    st['sockopt'] = so;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String natCfg(Server s, int v, {bool reuse = false}) {
  final transformed = _stripWorkerMux(
    sanitizeCfg(_natCfgRaw(s, v, reuse: reuse)),
  );
  if (v <= 0) return transformed;

  final issues = KingXrayConfigCompatibilityEngine.inspect(transformed);
  if (issues.isEmpty) return transformed;

  // A malformed optional transformation must never break the user's base
  // connection. Fall back without deleting or rewriting the source profile.
  dbg('NATCFG compatibility guard: ${issues.join(', ')}; using base strategy');
  final base = _natCfgRaw(s, 0, reuse: reuse);
  return _stripWorkerMux(sanitizeCfg(base));
}

// MUXWORKER: هر حالت (عادی و نت ملی) هنگام شروع هسته از این مسیر می‌گذرد.
// برای کانفیگ Worker کلودفلر mux باید خاموش باشد، در هر حالتی.
String _stripWorkerMux(String cfg) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final outs = j['outbounds'];
    if (outs is! List) return cfg;
    var changed = false;
    for (final o in outs) {
      if (o is! Map) continue;
      if (o['protocol'] != 'vless' && o['protocol'] != 'vmess') continue;
      if (!_isWorkerOutbound(o)) continue;
      // حتی اگر mux در JSON نباشد، صریحاً خاموش می‌شود
      o['mux'] = {'enabled': false, 'concurrency': -1};
      changed = true;
    }
    return changed ? jsonEncode(j) : cfg;
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natApplyTlsOptions(String cfg, _NatSpec x, {required Server server}) {
  if (x.tlsVersion == null && x.echConfigList == null) return cfg;
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    // A selected DPI strategy belongs to the proxy data path only. Never
    // rewrite TLS policy on unrelated auxiliary/direct outbounds.
    final proxy = _natProxyOut(j);
    if (proxy == null) return cfg;
    final st = proxy['streamSettings'];
    if (st is! Map || st['security'] != 'tls') return cfg;
    final tls = st['tlsSettings'];
    if (tls is! Map) return cfg;
    if (x.tlsVersion != null) tls['minVersion'] = x.tlsVersion;
    if (x.echConfigList != null && !tlsHasEch(tls)) {
      final currentName = (tls['serverName'] ?? '').toString().trim();
      if (currentName.isEmpty) {
        final certificateName = KingNetworkIdentityCamouflageEngine.certificateName(server);
        if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(certificateName)) return cfg;
        // Supply the authenticated origin name before Xray validates ApplyECH.
        tls['serverName'] = certificateName;
      }
      tls['echConfigList'] = x.echConfigList;
      // ECH is defined for TLS 1.3; retain normal certificate verification.
      tls['minVersion'] = '1.3';
    }
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}


/// Structural safety gate for generated Xray configurations. It checks
/// references and the shape of transformations emitted by this app without
/// rewriting user-supplied settings.
class KingXrayConfigCompatibilityEngine {
  KingXrayConfigCompatibilityEngine._();

  static const Set<String> _validRealityFingerprints = <String>{
    'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq',
    'random', 'randomized', 'randomizednoalpn', 'hellogolang', 'hellochrome',
    'hellofirefox', 'hellosafari', 'helloios', 'helloandroid', 'helloedge',
    'hello360', 'helloqq', 'hellorandomized', 'hellorandomizedalpn',
    'hellorandomizednoalpn',
  };

  static bool _validPortValue(dynamic value) {
    bool validSingle(String raw) {
      final port = int.tryParse(raw.trim());
      return port != null && port >= 1 && port <= 65535;
    }

    if (value is num) {
      return value % 1 == 0 && value >= 1 && value <= 65535;
    }
    if (value is! String) return false;
    final parts = value.trim().split('-');
    if (parts.length == 1) return validSingle(parts.first);
    if (parts.length != 2 ||
        !validSingle(parts[0]) ||
        !validSingle(parts[1])) return false;
    return int.parse(parts[0].trim()) <= int.parse(parts[1].trim());
  }

  /// Xray Int32Range accepts integers or inclusive ranges.
  /// Xray's Int32Range treats an empty string as zero and normalizes reversed bounds.
  static bool _validInt32Range(
    dynamic value, {
    required int minimum,
    int maximum = 2147483647,
  }) {
    bool validPart(String raw) {
      final parsed = int.tryParse(raw);
      return parsed != null && parsed >= minimum && parsed <= maximum;
    }
    if (value is int) return value >= minimum && value <= maximum;
    if (value is! String) return false;
    if (value.isEmpty) return minimum <= 0;
    final parts = value.split('-');
    if (parts.length == 1) return validPart(parts.single);
    if (parts.length != 2 ||
        !validPart(parts[0]) || !validPart(parts[1])) return false;
    return true;
  }

  static bool _validOrderedRangeString(
    String value, {
    required int minimum,
    int maximum = 0x7fffffffffffffff,
  }) {
    final parts = value.split('-');
    int? parse(String raw) {
      final parsed = int.tryParse(raw);
      return parsed != null && parsed >= minimum && parsed <= maximum
          ? parsed
          : null;
    }
    if (parts.length == 1) return parse(parts.single) != null;
    if (parts.length != 2) return false;
    final from = parse(parts[0]);
    final to = parse(parts[1]);
    return from != null && to != null && from <= to;
  }

  static bool _validFragmentPackets(dynamic value) {
    if (value is! String) return false;
    // Freedom lowercases this selector but does not trim it.
    final packets = value.toLowerCase();
    if (packets.isEmpty || packets == 'tlshello') return true;
    return _validOrderedRangeString(packets, minimum: 1);
  }

  static bool _validFragmentNoise(dynamic value) {
    if (value == null) return true;
    if (value is! List) return false;
    for (final item in value) {
      if (item is! Map) return false;
      final type = item['type'];
      final rawPacket = item['packet'];
      if (!const {'rand', 'str', 'hex', 'base64'}.contains(type) ||
          (rawPacket != null && rawPacket is! String)) return false;
      // Xray ParseNoise trims packet strings; null/missing becomes empty.
      final packet = (rawPacket as String? ?? '').trim();
      if (type == 'rand' &&
          !_validOrderedRangeString(packet, minimum: 1)) return false;
      if (type == 'hex' &&
          !RegExp(r'^(?:[0-9a-fA-F]{2})*$').hasMatch(packet)) return false;
      if (type == 'base64') {
        try {
          final normalized = packet
              .replaceAll('+', '-')
              .replaceAll('/', '_')
              .replaceAll('=', '');
          base64Url.decode(base64Url.normalize(normalized));
        } catch (_) {
          return false;
        }
      }
      final applyTo = item['applyTo'];
      if (applyTo != null &&
          (applyTo is! String ||
           !const {'', 'ip', 'all', 'ipv4', 'ipv6'}
               .contains(applyTo.toLowerCase()))) return false;
      final delay = item['delay'];
      if (delay != null && !_validInt32Range(delay, minimum: 0)) {
        return false;
      }
    }
    return true;
  }

  static bool _validTlsNameOrIp(String value) {
    final name = value.trim();
    if (name.isEmpty || name.length > 253 || name.contains(',') ||
        name.contains('\r') || name.contains('\n') || name.contains('\u0000')) return false;
    final unwrapped = name.startsWith('[') && name.endsWith(']')
        ? name.substring(1, name.length - 1) : name;
    return InternetAddress.tryParse(unwrapped) != null ||
        KingNetworkIdentityCamouflageEngine.isValidDnsName(unwrapped);
  }

  static bool _validTlsCertificates(dynamic value) {
    if (value is! List) return false;
    for (final item in value) {
      if (item is! Map) return false;
      const allowed = <String>{'certificate', 'key', 'usage', 'certificateFile',
        'keyFile', 'ocspStapling', 'oneTimeLoading', 'buildChain'};
      if (item.keys.any((key) => !allowed.contains(key.toString()))) return false;
      final cert = item['certificate'];
      final key = item['key'];
      final certFile = item['certificateFile'];
      final keyFile = item['keyFile'];
      if (cert != null && (certFile != null || cert is! List || cert.isEmpty ||
          cert.any((line) => line is! String || line.isEmpty))) return false;
      if (key != null && (keyFile != null || key is! List || key.isEmpty ||
          key.any((line) => line is! String || line.isEmpty))) return false;
      if (certFile != null && (certFile is! String || certFile.isEmpty)) return false;
      if (keyFile != null && (keyFile is! String || keyFile.isEmpty)) return false;
      if (key != null && cert == null || keyFile != null && certFile == null) return false;
      if (cert == null && certFile == null) return false;
      final usage = item['usage'];
      if (usage != null && !const {'encipherment', 'verify', 'issue'}.contains(usage)) return false;
      if ((key != null || keyFile != null) && usage != null && usage != 'encipherment') return false;
      final ocsp = item['ocspStapling'];
      if (ocsp != null && (ocsp is! int || ocsp < 0)) return false;
      for (final field in ['oneTimeLoading', 'buildChain']) {
        if (item[field] != null && item[field] is! bool) return false;
      }
    }
    return true;
  }

  static bool _validPinnedPeerCertSha256(dynamic value) {
    if (value is! String || value.trim().isEmpty) return false;
    return value.split(',').every((pin) =>
        RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}$').hasMatch(pin.trim()));
  }

  static String? _legacyPinsToHex(dynamic value) {
    if (value is! List || value.isEmpty) return null;
    try {
      final pins = <String>[];
      for (final item in value) {
        if (item is! String) return null;
        final normalized = item.replaceAll('-', '+').replaceAll('_', '/');
        final bytes = base64.decode(base64.normalize(normalized));
        if (bytes.length != 32) return null;
        pins.add(bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join());
      }
      return pins.join(',');
    } catch (_) { return null; }
  }

  static bool _validEchConfigList(dynamic value, Map tls) {
    if (value is! String || value.isEmpty) return false;
    if (!value.contains('://')) {
      try {
        return base64.decode(value).isNotEmpty;
      } catch (_) {
        return false;
      }
    }
    var dnsServer = value;
    final plus = value.indexOf('+');
    if (plus >= 0) {
      final queryName = value.substring(0, plus);
      dnsServer = value.substring(plus + 1);
      if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(queryName)) {
        return false;
      }
    } else {
      final serverName = tls['serverName'];
      if (serverName is! String ||
          !KingNetworkIdentityCamouflageEngine.isValidDnsName(serverName)) {
        return false;
      }
    }
    if (!dnsServer.startsWith('https://') &&
        !dnsServer.startsWith('h2c://') &&
        !dnsServer.startsWith('udp://')) return false;
    final uri = Uri.tryParse(dnsServer);
    if (uri == null || !uri.hasAuthority || uri.host.isEmpty ||
        uri.userInfo.isNotEmpty) return false;
    try {
      if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) return false;
    } catch (_) {
      return false;
    }
    final host = uri.host;
    if (InternetAddress.tryParse(host) == null &&
        !KingNetworkIdentityCamouflageEngine.isValidDnsName(host)) {
      return false;
    }
    return true;
  }
  static bool _validFinalMaskForCompatibility(Object? raw) {
    if (raw is! Map) return false;
    const tcpTypes = {'header-custom', 'fragment', 'sudoku', 'xmc'};
    const udpTypes = {
      'header-custom', 'mkcp-legacy', 'noise', 'salamander', 'sudoku',
      'xdns', 'xicmp', 'realm', 'udphop',
    };
    for (final entry in const <String, Set<String>>{
      'tcp': tcpTypes,
      'udp': udpTypes,
    }.entries) {
      final masks = raw[entry.key];
      if (masks == null) continue;
      if (masks is! List) return false;
      for (final mask in masks) {
        if (mask is! Map ||
            mask['type'] is! String ||
            !entry.value.contains(mask['type']) ||
            (mask['settings'] != null && mask['settings'] is! Map)) {
          return false;
        }
      }
    }
    final quic = raw['quicParams'];
    if (quic != null) {
      if (quic is! Map) return false;
      for (final field in const [
        'congestion', 'bbrProfile', 'brutalUp', 'brutalDown',
      ]) {
        if (quic[field] != null && quic[field] is! String) return false;
      }
      for (final field in const [
        'debug', 'brutalDisableLossCompensation',
        'disablePathMTUDiscovery', 'disableChromeParrot', 'disableGSO',
        'disableStatelessReset',
      ]) {
        if (quic[field] != null && quic[field] is! bool) return false;
      }
      for (final field in const [
        'initStreamReceiveWindow', 'maxStreamReceiveWindow',
        'initConnectionReceiveWindow', 'maxConnectionReceiveWindow',
        'maxIdleTimeout', 'keepAlivePeriod', 'maxIncomingStreams',
      ]) {
        final value = quic[field];
        if (value != null && (value is! int || value < 0)) return false;
      }
    }
    return true;
  }

  static List<String> inspect(String config) {
    final issues = <String>[];
    dynamic decoded;
    try {
      decoded = jsonDecode(config);
    } catch (_) {
      return <String>['invalid_json'];
    }
    if (decoded is! Map<String, dynamic>) return <String>['invalid_root'];

    final rawOutbounds = decoded['outbounds'];
    if (rawOutbounds is! List || rawOutbounds.isEmpty) {
      return <String>['missing_outbounds'];
    }
    final rawInbounds = decoded['inbounds'];
    if (rawInbounds != null && rawInbounds is! List) {
      issues.add('invalid_inbounds_list');
    }

    final outboundTags = <String>{};
    final inboundTags = <String>{};
    final outbounds = <Map>[];
    final inbounds = <Map>[];
    final fragmentTags = <String>{};
    final dialerTargets = <String>{};
    final balancerTags = <String>{};

    for (final item in rawOutbounds) {
      if (item is! Map) {
        issues.add('invalid_outbound_entry');
        continue;
      }
      outbounds.add(item);
      final tag = (item['tag'] ?? '').toString().trim();
      if (tag.isNotEmpty && !outboundTags.add(tag)) {
        issues.add('duplicate_outbound_tag:$tag');
      }
    }
    if (rawInbounds is List) {
      for (final item in rawInbounds) {
        if (item is! Map) {
          issues.add('invalid_inbound_entry');
          continue;
        }
        inbounds.add(item);
        final tag = (item['tag'] ?? '').toString().trim();
        if (tag.isNotEmpty && !inboundTags.add(tag)) {
          issues.add('duplicate_inbound_tag:$tag');
        }
      }
    }

    // Pre-collect all dialer references so reserved Fragment helpers are
    // validated independently of outbound ordering.
    for (final outbound in outbounds) {
      final stream = outbound['streamSettings'];
      final sockopt = stream is Map ? stream['sockopt'] : null;
      final dialer = sockopt is Map
          ? (sockopt['dialerProxy'] ?? '').toString().trim()
          : '';
      if (dialer.isNotEmpty) dialerTargets.add(dialer);
    }

    for (final outbound in outbounds) {
      final tag = (outbound['tag'] ?? '').toString();
      final protocol = (outbound['protocol'] ?? '').toString();
      if (protocol.isEmpty) issues.add('outbound_protocol_missing:$tag');
      final settings = outbound['settings'];
      if (settings != null && settings is! Map) {
        issues.add('invalid_outbound_settings:$tag');
      }
      final stream = outbound['streamSettings'];
      if (stream != null && stream is! Map) {
        issues.add('invalid_stream_settings:$tag');
        continue;
      }
      if (stream is Map) {
        final network = (stream['method'] ?? stream['network'] ?? 'tcp')
            .toString().toLowerCase();
        const knownNetworks = {
          'tcp', 'raw', 'ws', 'websocket', 'grpc', 'kcp', 'mkcp',
          'quic', 'http', 'httpupgrade', 'xhttp', 'splithttp',
          'domainsocket', 'hysteria',
        };
        if (!knownNetworks.contains(network)) {
          issues.add('unsupported_transport_name:$tag:$network');
        }
        final transportKeys = <String, String>{
          'ws': 'wsSettings',
          'websocket': 'wsSettings',
          'grpc': 'grpcSettings',
          'kcp': 'kcpSettings',
          'mkcp': 'kcpSettings',
          'hysteria': 'hysteriaSettings',
          'quic': 'quicSettings',
          'http': 'httpSettings',
          'httpupgrade': 'httpupgradeSettings',
          'xhttp': 'xhttpSettings',
          'splithttp': 'splithttpSettings',
          'tcp': 'tcpSettings',
          'raw': 'rawSettings',
          'domainsocket': 'dsSettings',
        };
        final transportKey = transportKeys[network];
        if (transportKey != null &&
            stream[transportKey] != null &&
            stream[transportKey] is! Map) {
          issues.add('invalid_transport_settings:$tag:$network');
        }
        final transportSettings = transportKey != null &&
                stream[transportKey] is Map
            ? stream[transportKey] as Map
            : null;
        if (transportSettings != null) {
          final path = transportSettings['path'];
          if (path != null &&
              const {'ws', 'http', 'httpupgrade', 'xhttp', 'splithttp'}
                  .contains(network) &&
              path is! String) {
            issues.add('invalid_transport_field:$tag:$network:path');
          }
          final headers = transportSettings['headers'];
          if (headers != null && headers is! Map) {
            issues.add('invalid_transport_field:$tag:$network:headers');
          }
          if (headers is Map) {
            for (final entry in headers.entries) {
              final name = entry.key;
              final value = entry.value;
              if (name is! String || name.trim().isEmpty ||
                  value is! String || value.contains('\r') ||
                  value.contains('\n') || value.contains('\u0000')) {
                issues.add('invalid_transport_field:$tag:$network:headers.entry');
                break;
              }
              if (network == 'ws' && name.toLowerCase() == 'host') {
                final hostValue = value.trim();
                final bracketedIpv6 = hostValue.startsWith('[') &&
                    hostValue.endsWith(']') &&
                    InternetAddress.tryParse(
                      hostValue.substring(1, hostValue.length - 1),
                    )?.type == InternetAddressType.IPv6;
                if (hostValue.isEmpty ||
                    (!KingNetworkIdentityCamouflageEngine.isValidDnsName(hostValue) &&
                     InternetAddress.tryParse(hostValue) == null &&
                     !bracketedIpv6)) {
                  issues.add('invalid_transport_field:$tag:ws:headers.Host');
                  break;
                }
              }
            }
          }
          if (const {'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
            final host = transportSettings['host'];
            if (host != null && host is! String) {
              issues.add('invalid_transport_field:$tag:$network:host');
            }
          }
          if (network == 'grpc') {
            for (final field in ['serviceName', 'authority']) {
              final value = transportSettings[field];
              if (value != null && value is! String) {
                issues.add('invalid_transport_field:$tag:grpc:$field');
              }
            }
            final multiMode = transportSettings['multiMode'];
            if (multiMode != null && multiMode is! bool) {
              issues.add('invalid_transport_field:$tag:grpc:multiMode');
            }
          }
          if (network == 'http') {
            final host = transportSettings['host'];
            if (host != null &&
                (host is! List || host.any((item) => item is! String))) {
              issues.add('invalid_transport_field:$tag:http:host');
            }
          }
        }
        final finalMask = stream['finalmask'];
        if (finalMask != null && !_validFinalMaskForCompatibility(finalMask)) {
          issues.add('invalid_finalmask:$tag');
        }
        if (network == 'hysteria') {
          final hysteria = stream['hysteriaSettings'];
          final timeout = hysteria is Map ? hysteria['udpIdleTimeout'] : null;
          if (hysteria is! Map || hysteria['version'] != 2 ||
              (hysteria['auth'] != null && hysteria['auth'] is! String) ||
              (timeout != null &&
               (timeout is! int ||
                (timeout != 0 && (timeout < 2 || timeout > 600))))) {
            issues.add('invalid_hysteria_settings:$tag');
          }
        }
        final security = (stream['security'] ?? 'none').toString().toLowerCase();
        if (security == 'tls' && stream['tlsSettings'] is! Map) {
          issues.add('tls_settings_missing:$tag');
        }
        if (security == 'reality' && stream['realitySettings'] is! Map) {
          issues.add('reality_settings_missing:$tag');
        }
        if (security == 'reality' && stream['realitySettings'] is Map) {
          // Reality is authenticated independently from ordinary TLS. Validate
          // its identity material, but never rewrite it as a TLS camouflage.
          final reality = stream['realitySettings'] as Map;
          final serverName = (reality['serverName'] ?? '').toString().trim();
          final publicKey = (reality['publicKey'] ?? '').toString().trim();
          if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(serverName)) {
            issues.add('invalid_reality_server_name:$tag');
          }
          var publicKeyValid = false;
          try {
            final normalized = publicKey.replaceAll('-', '+').replaceAll('_', '/');
            publicKeyValid = base64.normalize(normalized).length >= 40 &&
                base64.decode(base64.normalize(normalized)).length == 32;
          } catch (_) {
            publicKeyValid = false;
          }
          if (!publicKeyValid) {
            issues.add('invalid_reality_public_key:$tag');
          }
          final fingerprint = reality['fingerprint'];
          if (fingerprint != null &&
              (fingerprint is! String ||
               !_validRealityFingerprints.contains(fingerprint.toLowerCase()))) {
            issues.add('invalid_reality_fingerprint:$tag');
          }
          final spiderX = reality['spiderX'];
          if (spiderX != null &&
              (spiderX is! String || spiderX.length > 2048 ||
               !spiderX.startsWith('/') || spiderX.contains('\r') ||
               spiderX.contains('\n') || spiderX.contains('\u0000'))) {
            issues.add('invalid_reality_spider_x:$tag');
          }
          final shortId = reality['shortId'];
          if (shortId != null) {
            final value = shortId.toString().trim();
            if (value.length > 16 || value.length.isOdd ||
                !RegExp(r'^[0-9a-fA-F]*$').hasMatch(value)) {
              issues.add('invalid_reality_short_id:$tag');
            }
          }
        }
        if (!const {'none', 'tls', 'reality'}.contains(security)) {
          issues.add('unsupported_security_name:$tag:$security');
        }

        final socket = stream['sockopt'];
        if (socket != null && socket is! Map) {
          issues.add('invalid_sockopt:$tag');
        }
        if (socket is Map) {
          final dialer = (socket['dialerProxy'] ?? '').toString().trim();
          if (dialer.isNotEmpty) {
            dialerTargets.add(dialer);
            if (!outboundTags.contains(dialer)) {
              issues.add('unresolved_dialer_proxy:$tag:$dialer');
            }
          }
          final maxSeg = socket['tcpMaxSeg'];
          if (maxSeg != null &&
              (maxSeg is! num || maxSeg < 536 || maxSeg > 65535)) {
            issues.add('invalid_tcp_max_segment:$tag');
          }
          final keepAlive = socket['tcpKeepAliveInterval'];
          if (keepAlive != null &&
              (keepAlive is! num || keepAlive < 0 || keepAlive > 86400)) {
            issues.add('invalid_tcp_keepalive:$tag');
          }
          final keepAliveIdle = socket['tcpKeepAliveIdle'];
          if (keepAliveIdle != null &&
              (keepAliveIdle is! num || keepAliveIdle < 0 ||
                  keepAliveIdle > 86400)) {
            issues.add('invalid_tcp_keepalive_idle:$tag');
          }
          final userTimeout = socket['tcpUserTimeout'];
          if (userTimeout != null &&
              (userTimeout is! num || userTimeout < 0 ||
                  userTimeout > 2147483647 || userTimeout % 1 != 0)) {
            issues.add('invalid_tcp_user_timeout:$tag');
          }
          final windowClamp = socket['tcpWindowClamp'];
          if (windowClamp != null &&
              (windowClamp is! num || windowClamp < 1 ||
                  windowClamp > 2147483647 || windowClamp % 1 != 0)) {
            issues.add('invalid_tcp_window_clamp:$tag');
          }
          final mptcp = socket['tcpMptcp'];
          if (mptcp != null && mptcp is! bool) {
            issues.add('invalid_tcp_mptcp:$tag');
          }
          final congestion = socket['tcpcongestion'];
          if (congestion != null &&
              (congestion is! String ||
                  !RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(congestion))) {
            issues.add('invalid_tcp_congestion:$tag');
          }
          for (final option in ['tcpFastOpen', 'tcpNoDelay']) {
            final value = socket[option];
            if (value != null && value is! bool) {
              issues.add('invalid_socket_boolean:$tag:$option');
            }
          }
          final mark = socket['mark'];
          if (mark != null &&
              (mark is! num || mark < 0 || mark > 65535 || mark % 1 != 0)) {
            issues.add('invalid_socket_mark:$tag');
          }
          final tproxy = socket['tproxy'];
          if (tproxy != null &&
              !const {'off', 'redirect', 'tproxy'}.contains(tproxy.toString())) {
            issues.add('invalid_socket_tproxy:$tag');
          }
          final strategy = socket['domainStrategy'];
          if (strategy != null &&
              !const {'AsIs', 'UseIP', 'UseIPv4', 'UseIPv6'}
                  .contains(strategy.toString())) {
            issues.add('invalid_socket_domain_strategy:$tag');
          }
          final proxySettings = socket['proxySettings'];
          if (proxySettings != null && proxySettings is! Map) {
            issues.add('invalid_proxy_settings:$tag');
          } else if (proxySettings is Map) {
            final proxyTag = (proxySettings['tag'] ?? '').toString().trim();
            if (proxyTag.isNotEmpty && !outboundTags.contains(proxyTag)) {
              issues.add('unresolved_proxy_settings:$tag:$proxyTag');
            }
          }
        }

        final tls = stream['tlsSettings'];
        if (tls != null && tls is! Map) {
          issues.add('invalid_tls_settings:$tag');
        } else if (tls is Map) {
          const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
          final minVersion = tls['minVersion'];
          final maxVersion = tls['maxVersion'];
          if (minVersion != null && !versions.containsKey(minVersion.toString())) {
            issues.add('invalid_tls_min_version:$tag');
          }
          if (maxVersion != null && !versions.containsKey(maxVersion.toString())) {
            issues.add('invalid_tls_max_version:$tag');
          }
          if (minVersion != null && maxVersion != null &&
              versions.containsKey(minVersion.toString()) &&
              versions.containsKey(maxVersion.toString()) &&
              versions[minVersion.toString()]! > versions[maxVersion.toString()]!) {
            issues.add('invalid_tls_version_range:$tag');
          }
          for (final field in ['serverName', 'fingerprint', 'verifyPeerCertByName']) {
            final value = tls[field];
            if (value != null && value is! String) {
              issues.add('invalid_tls_field:$tag:$field');
            }
          }
          final tlsServerName = tls['serverName'];
          if (tlsServerName is String && !_validTlsNameOrIp(tlsServerName)) {
            issues.add('invalid_tls_server_name:$tag');
          }
          final verifyNames = tls['verifyPeerCertByName'];
          if (verifyNames is String && (verifyNames.trim().isEmpty ||
              verifyNames.split(',').any((name) => !_validTlsNameOrIp(name)))) {
            issues.add('invalid_tls_verify_peer_name:$tag');
          }
          final pins = tls['pinnedPeerCertSha256'];
          if (pins != null && !_validPinnedPeerCertSha256(pins)) {
            issues.add('invalid_tls_certificate_pin:$tag');
          }
          final certificates = tls['certificates'];
          if (certificates != null && !_validTlsCertificates(certificates)) {
            issues.add('invalid_tls_certificates:$tag');
          }
          final disableSystemRoot = tls['disableSystemRoot'];
          if (disableSystemRoot != null && disableSystemRoot is! bool) {
            issues.add('invalid_tls_disable_system_root:$tag');
          }
          final useSystemCA = tls['useSystemCA'];
          if (useSystemCA != null && useSystemCA is! bool) {
            issues.add('invalid_tls_use_system_ca:$tag');
          }
          final allowInsecure = tls['allowInsecure'];
          if (allowInsecure != null && allowInsecure is! bool) {
            issues.add('invalid_tls_field:$tag:allowInsecure');
          } else if (allowInsecure == true) {
            // Never accept a configuration that disables peer certificate
            // verification. Existing caller-owned TLS settings are preserved
            // by transformations only when they pass this security gate.
            issues.add('tls_certificate_validation_disabled:$tag');
          }
          final alpn = tls['alpn'];
          if (alpn != null &&
              (alpn is! List && alpn is! String ||
               alpn is List && alpn.any((value) => value is! String || value.trim().isEmpty) ||
               alpn is String && alpn.trim().isEmpty)) {
            issues.add('invalid_tls_alpn:$tag');
          }
          final ech = tls['echConfigList'];
          if (ech != null &&
              (minVersion?.toString() != '1.3' ||
               !_validEchConfigList(ech, tls))) {
            issues.add('invalid_ech_tls_policy:$tag');
          }
        }
      }

      final mux = outbound['mux'];
      if (mux != null && mux is! Map) {
        issues.add('invalid_mux:$tag');
      } else if (mux is Map) {
        final enabled = mux['enabled'];
        if (enabled != null && enabled is! bool) {
          issues.add('invalid_mux_enabled:$tag');
        }
        final concurrency = mux['concurrency'];
        // Xray uses -1 as the explicit disabled-mux sentinel. Accept it only
        // when the same outbound is explicitly disabled; never treat it as a
        // valid concurrency value for an enabled/unspecified mux.
        final disabledMux = enabled == false;
        if (concurrency != null &&
            (concurrency is! int ||
                concurrency > 1024 ||
                (concurrency == -1 ? !disabledMux : concurrency < 1))) {
          issues.add('invalid_mux_concurrency:$tag');
        }
      }
      final outboundSettings = outbound['settings'];
      final fragment = outboundSettings is Map ? outboundSettings['fragment'] : null;
      final reservedFragmentTag =
          tag == 'frag-out' || tag.startsWith('frag-out-') ||
          tag == 'king-fragment-out' || tag.startsWith('king-fragment-out-') ||
          tag == 'king-frag-out' || tag.startsWith('king-frag-out-');
      if (fragment != null) {
        if (protocol != 'freedom' || fragment is! Map ||
            !_validFragmentPackets(fragment['packets'] ?? '') ||
            !_validInt32Range(fragment['length'], minimum: 1) ||
            !_validInt32Range(fragment['interval'], minimum: 0) ||
            (fragment['maxSplit'] != null &&
                !_validInt32Range(fragment['maxSplit'], minimum: 0)) ||
            (outboundSettings is Map && outboundSettings['noise'] != null) ||
            !_validFragmentNoise(outboundSettings is Map
                ? outboundSettings['noises']
                : null)) {
          issues.add('invalid_fragment_outbound');
        } else if (tag.isNotEmpty) {
          fragmentTags.add(tag);
        }
      } else if (reservedFragmentTag && dialerTargets.contains(tag)) {
        // A reserved tag is only interpreted as a Fragment helper when the
        // proxy actually routes through it; an unrelated user-owned freedom
        // outbound with the same label remains valid and untouched.
        issues.add('invalid_fragment_outbound');
      }
    }

    for (final inbound in inbounds) {
      final tag = (inbound['tag'] ?? '').toString();
      final protocol = (inbound['protocol'] ?? '').toString();
      if (inbound['tag'] != null && inbound['tag'] is! String) {
        issues.add('invalid_inbound_tag:$tag');
      }
      if (inbound['protocol'] is! String || protocol.isEmpty) {
        issues.add('inbound_protocol_missing:$tag');
      }
      final listen = inbound['listen'];
      if (listen != null && listen is! String) {
        issues.add('invalid_inbound_listen:$tag');
      }
      final port = inbound['port'];
      // Xray accepts both a single numeric port and an inclusive string range.
      // Reject malformed ranges without treating valid user ranges as broken.
      if (port != null && !_validPortValue(port)) {
        issues.add('invalid_inbound_port:$tag');
      }
      final settings = inbound['settings'];
      if (settings != null && settings is! Map) {
        issues.add('invalid_inbound_settings:$tag');
      }
      final sniffing = inbound['sniffing'];
      if (sniffing != null && sniffing is! Map) {
        issues.add('invalid_inbound_sniffing:$tag');
      } else if (sniffing is Map) {
        for (final field in ['enabled', 'metadataOnly', 'routeOnly']) {
          final value = sniffing[field];
          if (value != null && value is! bool) {
            issues.add('invalid_inbound_sniffing_field:$tag:$field');
          }
        }
        for (final field in ['destOverride', 'domainsExcluded']) {
          final value = sniffing[field];
          if (value != null &&
              (value is! List || value.any((item) => item is! String))) {
            issues.add('invalid_inbound_sniffing_field:$tag:$field');
          }
        }
      }
      final stream = inbound['streamSettings'];
      if (stream != null && stream is! Map) {
        issues.add('invalid_inbound_stream_settings:$tag');
      }
    }

    final dns = decoded['dns'];
    if (dns != null && dns is! Map) issues.add('invalid_dns_object');
    if (dns is Map) {
      final servers = dns['servers'];
      if (servers != null && servers is! List) {
        issues.add('invalid_dns_servers');
      } else if (servers is List) {
        for (var i = 0; i < servers.length; i++) {
          final item = servers[i];
          if (item is! String && item is! Map) {
            issues.add('invalid_dns_server_entry:$i');
          } else if (item is Map) {
            final address = (item['address'] ?? '').toString().trim();
            if (address.isEmpty) issues.add('invalid_dns_server_address:$i');
            final port = item['port'];
            if (port != null &&
                (port is! num || port < 1 || port > 65535 || port % 1 != 0)) {
              issues.add('invalid_dns_server_port:$i');
            }
            for (final field in ['domains', 'expectIPs']) {
              final values = item[field];
              if (values != null &&
                  (values is! List || values.any((value) => value is! String))) {
                issues.add('invalid_dns_server_field:$i:$field');
              }
            }
          }
        }
      }
      final strategy = dns['queryStrategy'];
      if (strategy != null &&
          !const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy.toString())) {
        issues.add('invalid_dns_query_strategy');
      }
    }

    final routing = decoded['routing'];
    if (routing != null && routing is! Map) issues.add('invalid_routing_object');
    if (routing is Map) {
      final domainStrategy = routing['domainStrategy'];
      if (domainStrategy != null &&
          !const {'AsIs', 'IPIfNonMatch', 'IPOnDemand'}
              .contains(domainStrategy.toString())) {
        issues.add('invalid_routing_domain_strategy');
      }

      // Collect balancers before checking rules because rules may reference
      // them regardless of their position in the JSON document.
      final balancers = routing['balancers'];
      if (balancers != null && balancers is! List) {
        issues.add('invalid_routing_balancers');
      } else if (balancers is List) {
        for (var i = 0; i < balancers.length; i++) {
          final balancer = balancers[i];
          if (balancer is! Map) {
            issues.add('invalid_routing_balancer:$i');
            continue;
          }
          final tag = (balancer['tag'] ?? '').toString().trim();
          if (tag.isEmpty) {
            issues.add('missing_routing_balancer_tag:$i');
          } else if (!balancerTags.add(tag)) {
            issues.add('duplicate_routing_balancer_tag:$tag');
          }
          final fallback = (balancer['fallbackTag'] ?? '').toString().trim();
          if (fallback.isNotEmpty && !outboundTags.contains(fallback)) {
            issues.add('unresolved_balancer_fallback:$tag:$fallback');
          }
          final selector = balancer['selector'];
          if (selector != null &&
              (selector is! List || selector.any((item) => item is! String || item.trim().isEmpty))) {
            issues.add('invalid_routing_balancer_selector:$tag');
          }
        }
      }

      final rules = routing['rules'];
      if (rules != null && rules is! List) {
        issues.add('invalid_routing_rules');
      } else if (rules is List) {
        for (var i = 0; i < rules.length; i++) {
          final rule = rules[i];
          if (rule is! Map) {
            issues.add('invalid_routing_rule:$i');
            continue;
          }
          final rawInboundTags = rule['inboundTag'];
          final referencedInboundTags = rawInboundTags is List
              ? rawInboundTags
              : rawInboundTags is String
                  ? <String>[rawInboundTags]
                  : const <dynamic>[];
          if (rawInboundTags != null &&
              (rawInboundTags is! List && rawInboundTags is! String ||
               referencedInboundTags.any((item) => item is! String || item.trim().isEmpty))) {
            issues.add('invalid_routing_inbound_tags:$i');
          } else {
            for (final inboundTag in referencedInboundTags.cast<String>()) {
              if (!inboundTags.contains(inboundTag)) {
                issues.add('unresolved_routing_inbound:$inboundTag');
              }
            }
          }

          final outboundTag = (rule['outboundTag'] ?? '').toString().trim();
          final balancerTag = (rule['balancerTag'] ?? '').toString().trim();
          if (outboundTag.isNotEmpty && balancerTag.isNotEmpty) {
            issues.add('conflicting_routing_targets:$i');
          } else if (outboundTag.isNotEmpty && !outboundTags.contains(outboundTag)) {
            issues.add('unresolved_routing_outbound:$outboundTag');
          } else if (balancerTag.isNotEmpty && !balancerTags.contains(balancerTag)) {
            issues.add('unresolved_routing_balancer:$balancerTag');
          } else if (outboundTag.isEmpty && balancerTag.isEmpty) {
            issues.add('missing_routing_target:$i');
          }
        }
      }
    }

    if (fragmentTags.isNotEmpty) {
      final proxy = _natProxyOut(decoded);
      final stream = proxy?['streamSettings'];
      final socket = stream is Map ? stream['sockopt'] : null;
      final dialer = socket is Map ? (socket['dialerProxy'] ?? '').toString() : '';
      if (!fragmentTags.contains(dialer)) {
        issues.add('fragment_outbound_not_routed');
      }
    }
    return issues.toSet().toList(growable: false);
  }

  static bool isCompatible(String config) => inspect(config).isEmpty;
}
/// Apply one transformation only when its resulting Xray document remains
/// structurally valid. This isolates a malformed optional component instead
/// of rolling back unrelated transformations already applied to the config.
String _natApplyCompatibleTransform(
  String config,
  String Function(String) transform,
) {
  try {
    final candidate = transform(config);
    if (candidate == config) return config;
    return KingXrayConfigCompatibilityEngine.isCompatible(candidate)
        ? candidate
        : config;
  } catch (error, stackTrace) {
    // An adapter exception is local to this component. Preserve the last
    // valid config and allow the remaining independent components to run.
    logError(error, stackTrace);
    return config;
  }
}

/// Unified status and lossless JSON round-trip boundary for the complete
/// configuration-forgery pipeline. This layer never invents or silently drops
/// caller-owned keys; unsupported or malformed input is reported explicitly.
class KingConfigForgeryEngine {
  KingConfigForgeryEngine._();

  // Xray's documented uTLS fingerprint identifiers. Validation is deliberately
  // allow-list based: arbitrary strings must not be reported as valid profiles.
  static const Set<String> _tlsFingerprintProfiles = <String>{
    'chrome', 'firefox', 'safari', 'ios', 'android', 'edge',
    '360', 'qq', 'random', 'randomized', 'randomizednoalpn',
    'hellogolang', 'hellochrome', 'hellofirefox', 'hellosafari',
    'helloios', 'helloandroid', 'helloedge', 'hello360', 'helloqq',
    'hellorandomized', 'hellorandomizedalpn', 'hellorandomizednoalpn',
  };

  static const Set<String> supportedFeatures = <String>{
    'config_round_trip', 'sni_host_preservation', 'tls_fingerprint_validation',
    'alpn_serialization', 'ech_preservation', 'ip_forgery', 'ip_configuration',
    'ip_range_pool', 'domain_forgery', 'domain_configuration', 'host_forgery', 'sni_forgery',
    'dns_configuration', 'dns_substitution', 'dns_query_strategy', 'port_configuration',
    'tls_fingerprint_forgery', 'alpn_configuration', 'ech_configuration',
    'tls_configuration', 'certificate_security_parameters',
    'header_configuration', 'websocket_host_path', 'http_host_headers',
    'reality_parameters', 'cdn_endpoint_configuration',
    'fragment_configuration', 'dpi_compatibility',
    'fragmentation_configuration', 'packet_segmentation',
    'tls_fingerprint_profiles', 'tls_handshake_configuration',
    'sni_host_transformation', 'alpn_selection', 'header_transformation',
    'transport_compatibility', 'protocol_compatibility',
    'traffic_transformation_profiles', 'fragment_preservation',
    'header_preservation', 'reality_compatibility',
  };

  static Object? _canonical(Object? value) {
    if (value is Map) {
      final keys = value.keys.map((key) => key.toString()).toList()..sort();
      return <String, Object?>{
        for (final key in keys) key: _canonical(value[key]),
      };
    }
    if (value is List) {
      return value.map<Object?>((item) => _canonical(item)).toList();
    }
    return value;
  }

  /// Returns a semantically lossless JSON serialization, or null when the
  /// document is malformed/incompatible. Unknown fields are retained.
  static String? roundTrip(String config) {
    try {
      final decoded = jsonDecode(config);
      if (decoded is! Map<String, dynamic>) return null;
      if (!KingXrayConfigCompatibilityEngine.isCompatible(config)) return null;
      final encoded = jsonEncode(decoded);
      final reparsed = jsonDecode(encoded);
      if (jsonEncode(_canonical(decoded)) != jsonEncode(_canonical(reparsed))) {
        return null;
      }
      return encoded;
    } catch (_) {
      return null;
    }
  }

  /// Applies each compatible component through the guarded pipeline.
  /// Component adapters decide independently whether they can run; invalid
  /// transformed output is rolled back to the untouched input configuration.
  static String applyProfile(String config, Server server, int variant) {
    // Do not make the entire forgery family all-or-nothing. The fragment and
    // transport helpers validate their own protocol requirements, while the
    // profile transformer validates and applies each requested component
    // independently. This lets a TLS/REALITY/header/DNS component survive
    // when an unrelated strategy member is incompatible with this server.
    if (variant <= 0 || variant >= _natSpecs.length) {
      final fallback = KingNetworkIdentityCamouflageEngine.applyConfig(
        config, server, forceAll: sniSpoofAll,
      );
      return KingXrayConfigCompatibilityEngine.isCompatible(fallback)
          ? fallback : config;
    }
    if (!KingXrayConfigCompatibilityEngine.isCompatible(config)) return config;
    // Validate each family boundary separately. A malformed optional
    // component is skipped without discarding earlier valid transformations.
    var transformed = _natApplyCompatibleTransform(
      config,
      (value) => KingFragmentEngine.apply(value, server, variant),
    );
    transformed = _natApplyCompatibleTransform(
      transformed,
      (value) => KingTrafficTransformationEngine.apply(
        value, server, variant,
      ),
    );
    if (_natSpecs[variant].sniSwap == null) {
      transformed = _natApplyCompatibleTransform(
        transformed,
        (value) => KingNetworkIdentityCamouflageEngine.applyConfig(
          value, server, forceAll: sniSpoofAll,
        ),
      );
    }
    return KingXrayConfigCompatibilityEngine.isCompatible(transformed)
        ? transformed
        : config;
  }

  /// Atomically applies explicit, owner-supplied configuration overrides.
  /// Supported keys: address, port, ipPool, domainPool, ipRangeCidr,
  /// serverName, host, path, headers,
  /// fingerprint, alpn, echConfigList, dns, reality, fragment, tcpMaxSeg.
  /// Any invalid value or Xray incompatibility rolls the whole change back.
  /// Lazily enumerates every address in an IPv4/IPv6 CIDR range.
  /// It deliberately has no hidden global cap; callers can consume a prefix
  /// with take(n) or stream the range through a cancellable scanner.
  static Iterable<String> expandIpRange(String cidr) sync* {
    final parts = cidr.trim().split('/');
    if (parts.length != 2) return;
    final address = InternetAddress.tryParse(parts[0].trim());
    final prefix = int.tryParse(parts[1].trim());
    if (address == null || prefix == null) return;
    final bytes = address.rawAddress;
    final bits = bytes.length * 8;
    if (prefix < 0 || prefix > bits) return;
    var value = BigInt.zero;
    for (final byte in bytes) {
      value = (value << 8) | BigInt.from(byte);
    }
    final hostBits = bits - prefix;
    final network = (value >> hostBits) << hostBits;
    final end = network + (BigInt.one << hostBits) - BigInt.one;
    for (var current = network; current <= end; current += BigInt.one) {
      final raw = List<int>.generate(bytes.length, (index) {
        final shift = (bytes.length - index - 1) * 8;
        return ((current >> shift) & BigInt.from(255)).toInt();
      }, growable: false);
      yield InternetAddress.fromRawAddress(Uint8List.fromList(raw)).address;
    }
  }

  /// Atomically materializes one page of a CIDR range for Xray endpoint
  /// pools. The range itself is unbounded and resumable through [offset];
  /// [limit] bounds only this in-memory page, never the total address space.
  /// IPv4 network/broadcast addresses are excluded except for /31 and /32.
  static List<String>? _expandIpCidr(
    String cidr, {
    BigInt? offset,
    int limit = 4096,
  }) {
    try {
      final parts = cidr.trim().split('/');
      if (parts.length != 2) return null;
      final address = InternetAddress.tryParse(parts[0]);
      final prefix = int.tryParse(parts[1]);
      if (address == null || prefix == null) return null;
      final bytes = address.rawAddress;
      final bits = bytes.length * 8;
      if (prefix < 0 || prefix > bits) return null;
      var base = BigInt.zero;
      for (final byte in bytes) {
        base = (base << 8) | BigInt.from(byte);
      }
      final hostBits = bits - prefix;
      final hostMask = hostBits == 0
          ? BigInt.zero : (BigInt.one << hostBits) - BigInt.one;
      final network = base & ~hostMask;
      var first = network;
      var last = network | hostMask;
      if (bytes.length == 4 && prefix <= 30) {
        first += BigInt.one;
        last -= BigInt.one;
      }
      final count = last - first + BigInt.one;
      final startOffset = offset ?? BigInt.zero;
      if (count <= BigInt.zero || startOffset < BigInt.zero || limit <= 0) return null;
      final pageStart = first + startOffset;
      if (pageStart > last) return <String>[];
      final requestedEnd = pageStart + BigInt.from(limit - 1);
      final pageEnd = requestedEnd < last ? requestedEnd : last;
      final result = <String>[];
      for (var value = pageStart; value <= pageEnd; value += BigInt.one) {
        var remaining = value;
        final output = List<int>.filled(bytes.length, 0);
        for (var i = bytes.length - 1; i >= 0; i--) {
          output[i] = (remaining & BigInt.from(255)).toInt();
          remaining >>= 8;
        }
        result.add(InternetAddress.fromRawAddress(Uint8List.fromList(output)).address);
      }
      return result;
    } catch (_) {
      return null;
    }
  }

  /// Applies a complete, structured Xray profile as one atomic operation.
  ///
  /// [rootComponents] updates root-level Xray sections such as inbounds, DNS,
  /// routing, policy, observatory, stats and logging. [proxyComponents]
  /// updates the selected proxy outbound. [trafficComponents] merges into
  /// that outbound's streamSettings, allowing transport, TLS/Reality, sockopt
  /// and protocol-specific transport sections to be composed together.
  ///
  /// Maps merge recursively; lists and scalar values replace atomically.
  /// The complete document must pass the compatibility engine or the
  /// untouched input is returned. Existing unrelated fields are preserved.
  static String applyFullProfile(
    String config, {
    Map<String, dynamic>? rootComponents,
    Map<String, dynamic>? proxyComponents,
    Map<String, dynamic>? trafficComponents,
  }) {
    if (rootComponents == null &&
        proxyComponents == null &&
        trafficComponents == null) return config;
    try {
      final original = jsonDecode(config);
      if (original is! Map<String, dynamic> ||
          !KingXrayConfigCompatibilityEngine.isCompatible(config)) {
        return config;
      }
      final decoded = jsonDecode(jsonEncode(original)) as Map<String, dynamic>;

      void mergeInto(Map target, Map<String, dynamic> patch) {
        for (final entry in patch.entries) {
          final current = target[entry.key];
          final value = entry.value;
          if (current is Map && value is Map<String, dynamic>) {
            final nested = Map<String, dynamic>.from(current);
            mergeInto(nested, value);
            target[entry.key] = nested;
          } else {
            target[entry.key] = jsonDecode(jsonEncode(value));
          }
        }
      }

      if (rootComponents != null) mergeInto(decoded, rootComponents);
      if (proxyComponents != null || trafficComponents != null) {
        final proxy = _natProxyOut(decoded);
        if (proxy == null) return config;
        if (proxyComponents != null) mergeInto(proxy, proxyComponents);
        if (trafficComponents != null) {
          final rawStream = proxy['streamSettings'];
          if (rawStream != null && rawStream is! Map) return config;
          final stream = rawStream is Map
              ? Map<String, dynamic>.from(rawStream)
              : <String, dynamic>{};
          mergeInto(stream, trafficComponents);
          proxy['streamSettings'] = stream;
        }
      }

      final output = jsonEncode(decoded);
      return KingXrayConfigCompatibilityEngine.isCompatible(output)
          ? output
          : config;
    } catch (_) {
      return config;
    }
  }

  static String applyConfiguration(
    String config, {
    String? address,
    int? port,
    List<String>? ipPool,
    List<String>? domainPool,
    String? ipRangeCidr,
    BigInt? ipRangeOffset,
    int ipRangePageSize = 4096,
    String? serverName,
    String? host,
    String? path,
    String? serviceName,
    Map<String, String>? headers,
    String? fingerprint,
    List<String>? alpn,
    String? echConfigList,
    Map<String, dynamic>? tlsOptions,
    Map<String, dynamic>? dns,
    bool replaceDnsServers = false,
    Map<String, dynamic>? reality,
    Map<String, dynamic>? fragment,
    int? tcpMaxSeg,
  }) {
    try {
      final original = jsonDecode(config);
      if (original is! Map<String, dynamic> ||
          !KingXrayConfigCompatibilityEngine.isCompatible(config)) return config;
      final decoded = jsonDecode(jsonEncode(original)) as Map<String, dynamic>;
      final proxy = _natProxyOut(decoded);
      final settings = proxy?['settings'];
      if (proxy == null || settings is! Map) return config;
      final endpointKey = settings['vnext'] is List ? 'vnext' : 'servers';
      final endpoints = settings[endpointKey];
      final primary = endpoints is List && endpoints.isNotEmpty &&
          endpoints.first is Map ? endpoints.first as Map : null;
      final expandedRange = ipRangeCidr == null
          ? null
          : _expandIpCidr(
              ipRangeCidr,
              offset: ipRangeOffset ?? BigInt.zero,
              limit: ipRangePageSize,
            );
      if (ipRangeCidr != null && expandedRange == null) return config;
      if ((address != null || port != null || ipPool != null ||
          domainPool != null || ipRangeCidr != null) && primary == null) return config;
      final rawStream = proxy['streamSettings'];
      if (rawStream != null && rawStream is! Map) return config;
      final stream = rawStream is Map
          ? Map<String, dynamic>.from(rawStream)
          : <String, dynamic>{};
      final security = (stream['security'] ?? 'none').toString();
      final network = (stream['method'] ?? stream['network'] ?? 'tcp')
          .toString().toLowerCase();
      final tls = stream['tlsSettings'] is Map
          ? Map<String, dynamic>.from(stream['tlsSettings'] as Map)
          : <String, dynamic>{};

      if (address != null) {
        final value = address.trim();
        if (value.isEmpty || value.length > 253 ||
            (InternetAddress.tryParse(value) == null &&
             !KingNetworkIdentityCamouflageEngine.isValidDnsName(value))) return config;
        primary!['address'] = value;
      }
      if (port != null) {
        if (port < 1 || port > 65535) return config;
        primary!['port'] = port;
      }
      if (ipPool != null || domainPool != null || expandedRange != null) {
        final normalized = <String>[];
        if (ipPool != null) {
          if (ipPool.isEmpty) return config;
          for (final raw in ipPool) {
            final value = raw.trim();
            if (InternetAddress.tryParse(value) == null || normalized.contains(value)) return config;
            normalized.add(value);
          }
        }
        if (expandedRange != null) {
          for (final value in expandedRange) {
            if (normalized.contains(value)) return config;
            normalized.add(value);
          }
        }
        if (domainPool != null) {
          if (domainPool.isEmpty) return config;
          for (final raw in domainPool) {
            final value = raw.trim().toLowerCase();
            if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(value) ||
                normalized.contains(value)) return config;
            normalized.add(value);
          }
        }
        if (normalized.isEmpty) return config;
        // The explicit pool replaces only the selected primary endpoint.
        // Preserve every secondary caller-owned endpoint and its metadata.
        final retainedEndpoints = endpoints is List
            ? endpoints.skip(1).toList(growable: false)
            : const <dynamic>[];
        settings[endpointKey] = <dynamic>[
          for (final endpoint in normalized)
            <String, dynamic>{...Map<String, dynamic>.from(primary!), 'address': endpoint},
          ...retainedEndpoints,
        ];
      }
      if (serverName != null || fingerprint != null ||
          alpn != null || echConfigList != null) {
        if (security != 'tls' || stream['realitySettings'] != null) return config;
        if (serverName != null) {
          if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(serverName)) return config;
          tls['serverName'] = serverName;
        }
        if (fingerprint != null) {
          final value = fingerprint.toLowerCase();
          if (!_tlsFingerprintProfiles.contains(value)) return config;
          tls['fingerprint'] = value;
        }
        if (alpn != null) {
          if (alpn.isEmpty || alpn.length > 8 ||
              alpn.any((value) => value.isEmpty || value.length > 32 ||
                !RegExp(r'^[A-Za-z0-9._/-]+$').hasMatch(value))) return config;
          tls['alpn'] = List<String>.from(alpn);
        }
        if (echConfigList != null) {
          if (echConfigList.isEmpty) return config;
          if (tls['minVersion'] != null && tls['minVersion'] != '1.3') return config;
          tls['minVersion'] = '1.3';
          tls['echConfigList'] = echConfigList;
        }
        stream['tlsSettings'] = tls;
      }
      if (tlsOptions != null) {
        if (security != 'tls' || stream['realitySettings'] != null) return config;
        const allowedTlsOptions = <String>{
          'minVersion', 'maxVersion', 'cipherSuites', 'certificates',
          'disableSystemRoot', 'useSystemCA', 'pinnedPeerCertSha256',
          'pinnedPeerCertificateChainSha256', 'verifyPeerCertByName',
          'allowInsecure', 'serverName', 'fingerprint', 'alpn', 'echConfigList',
        };
        if (tlsOptions.keys.any((key) => !allowedTlsOptions.contains(key))) return config;
        if (tlsOptions['allowInsecure'] == true) return config;
        final normalizedOptions = Map<String, dynamic>.from(tlsOptions);
        if (normalizedOptions.containsKey('pinnedPeerCertificateChainSha256')) {
          if (normalizedOptions.containsKey('pinnedPeerCertSha256')) return config;
          final converted = KingXrayConfigCompatibilityEngine._legacyPinsToHex(
            normalizedOptions.remove('pinnedPeerCertificateChainSha256'),
          );
          if (converted == null) return config;
          normalizedOptions['pinnedPeerCertSha256'] = converted;
        }
        for (final entry in normalizedOptions.entries) {
          final value = entry.value;
          if (entry.key == 'allowInsecure' && value is! bool) return config;
          if ((entry.key == 'disableSystemRoot' || entry.key == 'useSystemCA') && value is! bool) return config;
          if (entry.key == 'minVersion' || entry.key == 'maxVersion' ||
              entry.key == 'serverName' || entry.key == 'verifyPeerCertByName' ||
              entry.key == 'fingerprint' || entry.key == 'echConfigList' ||
              entry.key == 'pinnedPeerCertSha256') {
            if (value is! String || value.isEmpty) return config;
          }
          if (entry.key == 'cipherSuites' && (value is! String || value.isEmpty)) return config;
          if (entry.key == 'alpn' && (value is! List || value.isEmpty ||
              value.length > 8 || value.any((item) => item is! String || item.isEmpty || item.length > 32))) return config;
          if (entry.key == 'certificates' && !KingXrayConfigCompatibilityEngine._validTlsCertificates(value)) return config;
          if (entry.key == 'pinnedPeerCertSha256' && !KingXrayConfigCompatibilityEngine._validPinnedPeerCertSha256(value)) return config;
        }
        if (normalizedOptions['serverName'] is String &&
            !KingXrayConfigCompatibilityEngine._validTlsNameOrIp(normalizedOptions['serverName'] as String)) return config;
        if (normalizedOptions['verifyPeerCertByName'] is String &&
            (normalizedOptions['verifyPeerCertByName'] as String).split(',').any(
              (name) => !KingXrayConfigCompatibilityEngine._validTlsNameOrIp(name))) return config;
        final mergedTls = Map<String, dynamic>.from(tls)..addAll(normalizedOptions);
        if (mergedTls['fingerprint'] is String &&
            !_tlsFingerprintProfiles.contains((mergedTls['fingerprint'] as String).toLowerCase())) return config;
        if (mergedTls['echConfigList'] != null) {
          if (mergedTls['minVersion'] != '1.3') return config;
          if (!KingXrayConfigCompatibilityEngine._validEchConfigList(mergedTls['echConfigList'], mergedTls)) return config;
        }
        stream['tlsSettings'] = mergedTls;
      }
      if (host != null || path != null || headers != null) {
        if (!const {'ws', 'http', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
          return config;
        }
        final key = <String, String>{
          'ws': 'wsSettings', 'http': 'httpSettings',
          'httpupgrade': 'httpupgradeSettings', 'xhttp': 'xhttpSettings',
          'splithttp': 'splithttpSettings',
        }[network]!;
        final rawTransport = stream[key];
        if (rawTransport != null && rawTransport is! Map) return config;
        final transport = rawTransport is Map
            ? Map<String, dynamic>.from(rawTransport)
            : <String, dynamic>{};
        if (host != null) {
          if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(host)) return config;
          if (network == 'ws') {
            final existing = transport['headers'];
            final merged = existing is Map
                ? Map<String, dynamic>.from(existing)
                : <String, dynamic>{};
            final hostKey = merged.keys.cast<String?>().firstWhere(
              (key) => key != null && key.toLowerCase() == 'host',
              orElse: () => 'Host',
            )!;
            merged[hostKey] = host;
            transport['headers'] = merged;
          } else if (network == 'http') {
            final existingHosts = transport['host'];
            if (existingHosts != null && existingHosts is! List) return config;
            final mergedHosts = existingHosts is List
                ? List<dynamic>.from(existingHosts)
                : <dynamic>[];
            if (mergedHosts.isEmpty) {
              mergedHosts.add(host);
            } else {
              mergedHosts[0] = host;
            }
            transport['host'] = mergedHosts;
          } else {
            transport['host'] = host;
          }
        }
        if (path != null) {
          if (!path.startsWith('/') || path.length > 2048 ||
              path.runes.any((rune) => rune < 32 || rune == 127)) return config;
          transport['path'] = path;
        }
        if (headers != null) {
          final existing = transport['headers'];
          final merged = existing is Map
              ? Map<String, dynamic>.from(existing)
              : <String, dynamic>{};
          for (final entry in headers.entries) {
            if (entry.key.length > 128 ||
                !RegExp(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$").hasMatch(entry.key) ||
                entry.value.length > 8192 ||
                entry.value.runes.any((rune) => (rune < 32 && rune != 9) || rune == 127)) return config;
            final existingKey = merged.keys.cast<String?>().firstWhere(
              (key) => key != null && key.toLowerCase() == entry.key.toLowerCase(),
              orElse: () => null,
            );
            merged[existingKey ?? entry.key] = entry.value;
          }
          transport['headers'] = merged;
        }
        stream[key] = transport;
      }
      if (serviceName != null) {
        if (network != 'grpc' || serviceName.length > 256 ||
            serviceName.contains('\r') || serviceName.contains('\n') ||
            serviceName.contains('\u0000')) return config;
        final rawGrpc = stream['grpcSettings'];
        if (rawGrpc != null && rawGrpc is! Map) return config;
        final grpc = rawGrpc is Map
            ? Map<String, dynamic>.from(rawGrpc)
            : <String, dynamic>{};
        grpc['serviceName'] = serviceName;
        stream['grpcSettings'] = grpc;
      }
      if (dns != null) {
        final servers = dns['servers'];
        if (servers is! List || servers.isEmpty) return config;
        final existingDns = decoded['dns'];
        if (existingDns != null && existingDns is! Map) return config;
        final mergedDns = existingDns is Map
            ? Map<String, dynamic>.from(existingDns)
            : <String, dynamic>{};
        final existingServers = mergedDns['servers'];
        if (existingServers != null && existingServers is! List) return config;
        final mergedServers = <dynamic>[];
        final seenServers = <String>{};
        // Default is additive and preserves owner resolvers. Explicit
        // substitution replaces only the server list, never other DNS keys.
        for (final item in <dynamic>[
          ...(!replaceDnsServers && existingServers is List
              ? existingServers : const <dynamic>[]),
          ...servers,
        ]) {
          final key = jsonEncode(_canonical(item));
          if (seenServers.add(key)) mergedServers.add(item);
        }
        mergedDns['servers'] = mergedServers;
        for (final entry in dns.entries) {
          if (entry.key != 'servers') mergedDns[entry.key] = entry.value;
        }
        decoded['dns'] = mergedDns;
      }
      if (reality != null) {
        if (security != 'reality' || stream['realitySettings'] is! Map) return config;
        const allowed = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX'};
        if (reality.keys.any((key) => !allowed.contains(key)) ||
            reality.values.any((value) => value is! String)) return config;
        final current = Map<String, dynamic>.from(stream['realitySettings'] as Map);
        for (final entry in reality.entries) {
          final value = entry.value as String;
          if (entry.key == 'serverName' &&
              !KingNetworkIdentityCamouflageEngine.isValidDnsName(value)) return config;
          if (entry.key == 'fingerprint' &&
              !_tlsFingerprintProfiles.contains(value.toLowerCase())) return config;
          if (entry.key == 'publicKey') {
            try {
              final normalized = value.replaceAll('-', '+').replaceAll('_', '/');
              if (base64.decode(base64.normalize(normalized)).length != 32) return config;
            } catch (_) { return config; }
          }
          if (entry.key == 'shortId' &&
              (value.length > 16 || value.length.isOdd ||
               !RegExp(r'^[0-9a-fA-F]*$').hasMatch(value))) return config;
          if (entry.key == 'spiderX' &&
              (value.length > 2048 || !value.startsWith('/') ||
               value.contains('\r') || value.contains('\n') ||
               value.contains('\u0000'))) return config;
          current[entry.key] = value;
        }
        stream['realitySettings'] = current;
      }
      if (fragment != null) {
        const allowed = {'packets', 'length', 'interval', 'maxSplit', 'noises'};
        if (fragment.isEmpty || fragment.keys.any((key) => !allowed.contains(key)) ||
            (security != 'tls' && security != 'reality')) return config;
        final fragmentConfig = Map<String, dynamic>.from(fragment);
        final noises = fragmentConfig.remove('noises');
        if (noises != null &&
            !KingXrayConfigCompatibilityEngine._validFragmentNoise(noises)) {
          return config;
        }
        final outbounds = decoded['outbounds'];
        if (outbounds is! List) return config;
        final rawSockopt = stream['sockopt'];
        if (rawSockopt != null && rawSockopt is! Map) return config;
        final sockopt = rawSockopt is Map
            ? Map<String, dynamic>.from(rawSockopt)
            : <String, dynamic>{};
        if ((sockopt['dialerProxy'] ?? '').toString().trim().isNotEmpty) {
          // Preserve caller-owned relay/dialer chains; do not overwrite them.
          return config;
        }
        final usedTags = <String>{
          for (final item in outbounds)
            if (item is Map && item['tag'] != null) item['tag'].toString(),
        };
        var tag = 'king-fragment-out';
        var suffix = 1;
        while (usedTags.contains(tag)) {
          tag = 'king-fragment-out-$suffix';
          suffix++;
        }
        final fragmentSettings = <String, dynamic>{'fragment': fragmentConfig};
        if (noises != null) fragmentSettings['noises'] = noises;
        outbounds.add(<String, dynamic>{
          'protocol': 'freedom',
          'tag': tag,
          'settings': fragmentSettings,
        });
        sockopt['dialerProxy'] = tag;
        stream['sockopt'] = sockopt;
      }
      if (tcpMaxSeg != null) {
        if (tcpMaxSeg < 536 || tcpMaxSeg > 65535 ||
            !const {'tcp', 'raw', 'ws', 'grpc', 'http', 'httpupgrade', 'xhttp', 'splithttp'}
                .contains(network)) return config;
        final rawSockopt = stream['sockopt'];
        if (rawSockopt != null && rawSockopt is! Map) return config;
        final sockopt = rawSockopt is Map
            ? Map<String, dynamic>.from(rawSockopt)
            : <String, dynamic>{};
        sockopt['tcpMaxSeg'] = tcpMaxSeg;
        stream['sockopt'] = sockopt;
      }
      proxy['streamSettings'] = stream;
      final output = jsonEncode(decoded);
      return KingXrayConfigCompatibilityEngine.isCompatible(output) ? output : config;
    } catch (_) {
      return config;
    }
  }

  static Map<String, Object?> inspect(
    String config, {
    Set<String> requestedFeatures = const <String>{},
    Set<String> appliedFeatures = const <String>{},
  }) {
    dynamic decoded;
    try {
      decoded = jsonDecode(config);
    } catch (_) {
      return <String, Object?>{
        'overall': 'INVALID',
        'roundTrip': 'INVALID',
        'issues': <String>['invalid_json'],
        'features': <String, String>{
          for (final feature in supportedFeatures) feature: 'INVALID',
        },
      };
    }
    if (decoded is! Map<String, dynamic>) {
      return <String, Object?>{
        'overall': 'INVALID',
        'roundTrip': 'INVALID',
        'issues': <String>['invalid_root'],
        'features': <String, String>{
          for (final feature in supportedFeatures) feature: 'INVALID',
        },
      };
    }

    final issues = List<String>.from(
      KingXrayConfigCompatibilityEngine.inspect(config),
    );
    final roundTripped = roundTrip(config);
    final outbounds = decoded['outbounds'];
    final proxy = _natProxyOut(decoded);
    final stream = proxy?['streamSettings'];
    final tls = stream is Map ? stream['tlsSettings'] : null;
    final reality = stream is Map ? stream['realitySettings'] : null;
    final network = (stream is Map
        ? (stream['method'] ?? stream['network'] ?? '')
        : '').toString().toLowerCase();
    final transportKey = <String, String>{
      'ws': 'wsSettings', 'websocket': 'wsSettings', 'http': 'httpSettings',
      'httpupgrade': 'httpupgradeSettings', 'xhttp': 'xhttpSettings',
      'splithttp': 'splithttpSettings', 'grpc': 'grpcSettings',
    }[network];
    final transport = stream is Map && transportKey != null
        ? stream[transportKey] : null;
    final headers = transport is Map ? transport['headers'] : null;
    bool hasNonEmptyHost(dynamic value) {
      if (value is String) return value.trim().isNotEmpty;
      if (value is List) {
        return value.any((item) => item is String && item.trim().isNotEmpty);
      }
      return false;
    }
    final transportHost = transport is Map ? transport['host'] : null;
    final hasHostIdentity = hasNonEmptyHost(transportHost) ||
        (headers is Map && headers.entries.any((entry) =>
          entry.key.toString().toLowerCase() == 'host' &&
          hasNonEmptyHost(entry.value)));
    final proxySettings = proxy?['settings'];
    final endpointKey = proxySettings is Map
        ? (proxySettings['vnext'] is List ? 'vnext' : 'servers')
        : null;
    final endpoints = endpointKey == null ? null : proxySettings[endpointKey];
    final primaryEndpoint = endpoints is List && endpoints.isNotEmpty &&
        endpoints.first is Map ? endpoints.first as Map : null;
    final endpointAddress = (primaryEndpoint?['address'] ?? '').toString();
    final endpointIsIp = InternetAddress.tryParse(endpointAddress) != null;
    final endpointPort = int.tryParse(
      (primaryEndpoint?['port'] ?? '').toString(),
    );
    final security = stream is Map
        ? (stream['security'] ?? 'none').toString() : 'none';
    final realityFingerprint = reality is Map ? reality['fingerprint'] : null;
    final realityServerName = reality is Map ? reality['serverName'] : null;
    final effectiveFingerprint = security == 'reality'
        ? realityFingerprint : (tls is Map ? tls['fingerprint'] : null);
    final effectiveServerName = security == 'reality'
        ? realityServerName : (tls is Map ? tls['serverName'] : null);
    if (effectiveFingerprint is String && effectiveFingerprint.isNotEmpty &&
        !_tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase())) {
      issues.add('invalid_tls_fingerprint_profile');
    }
    final rawAlpn = tls is Map ? tls['alpn'] : null;
    final proxySockopt = stream is Map && stream['sockopt'] is Map
        ? stream['sockopt'] as Map : null;
    final fragmentTag = (proxySockopt?['dialerProxy'] ?? '').toString();
    final fragmentApplied = fragmentTag.isNotEmpty && outbounds is List &&
        outbounds.any((item) => item is Map && item['tag'] == fragmentTag &&
          item['protocol'] == 'freedom' && item['settings'] is Map &&
          (item['settings'] as Map)['fragment'] is Map);
    final configured = <String, bool>{
      'config_round_trip': roundTripped != null,
      'sni_host_preservation':
          (effectiveServerName is String && effectiveServerName.trim().isNotEmpty) ||
          hasHostIdentity,
      'tls_fingerprint_validation': effectiveFingerprint is String &&
          _tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase()),
      'alpn_serialization': rawAlpn is List && rawAlpn.isNotEmpty &&
          rawAlpn.every((item) => item is String && item.isNotEmpty),
      'ech_preservation': tls is Map && tls['echConfigList'] != null,
      'ip_forgery': primaryEndpoint != null && endpointIsIp,
      'ip_configuration': primaryEndpoint != null && endpointIsIp,
      'ip_range_pool': endpoints is List && endpoints.length > 1 &&
          endpoints.every((item) => item is Map &&
            InternetAddress.tryParse((item['address'] ?? '').toString()) != null),
      'domain_forgery': primaryEndpoint != null && !endpointIsIp &&
          KingNetworkIdentityCamouflageEngine.isValidDnsName(endpointAddress),
      'domain_configuration': primaryEndpoint != null && !endpointIsIp &&
          KingNetworkIdentityCamouflageEngine.isValidDnsName(endpointAddress),
      'host_forgery': hasHostIdentity,
      'sni_forgery': effectiveServerName is String &&
          KingNetworkIdentityCamouflageEngine.isValidDnsName(effectiveServerName),
      'dns_configuration': decoded['dns'] is Map,
      'dns_substitution': decoded['dns'] is Map &&
          (decoded['dns'] as Map)['servers'] is List &&
          ((decoded['dns'] as Map)['servers'] as List).isNotEmpty,
      // Xray accepts only these query strategies. Keep structural detection
      // separate from live resolver reachability and DNS-leak verification.
      'dns_query_strategy': decoded['dns'] is Map &&
          const <String>{'UseIP', 'UseIPv4', 'UseIPv6'}.contains(
            (decoded['dns'] as Map)['queryStrategy'],
          ),
      'port_configuration': endpointPort != null &&
          endpointPort >= 1 && endpointPort <= 65535,
      'tls_fingerprint_forgery': effectiveFingerprint is String &&
          _tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase()),
      'alpn_configuration': rawAlpn is List && rawAlpn.isNotEmpty &&
          rawAlpn.every((item) => item is String && item.isNotEmpty),
      'ech_configuration': tls is Map && tls['echConfigList'] != null,
      'tls_configuration': stream is Map && stream['security'] == 'tls',
      'certificate_security_parameters': tls is Map &&
          (tls.containsKey('verifyPeerCertByName') ||
           tls.containsKey('pinnedPeerCertSha256') ||
           tls.containsKey('pinnedPeerCertificateChainSha256') ||
           tls.containsKey('certificates') ||
           tls.containsKey('disableSystemRoot') ||
           tls.containsKey('useSystemCA')),
      'header_configuration': headers is Map && headers.isNotEmpty,
      'websocket_host_path': network == 'ws' && transport is Map &&
          (transport['path'] != null || transport['headers'] != null),
      'http_host_headers': const {'http', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network) &&
          transport is Map && (transport['host'] != null || transport['headers'] != null),
      'reality_parameters': reality is Map,
      // A secured endpoint is not, by itself, evidence of a CDN.
      // Only positively identifiable Cloudflare Workers/Pages hostnames are
      // classified here; arbitrary custom CDN domains need external evidence.
      'cdn_endpoint_configuration': <String>[
        endpointAddress,
        if (effectiveServerName is String) effectiveServerName,
        if (transport is Map && transport['host'] is String)
          transport['host'] as String,
        if (headers is Map)
          ...headers.entries
              .where((entry) => entry.key.toString().toLowerCase() == 'host')
              .map((entry) => entry.value.toString()),
      ].any((value) {
        final host = value.trim().toLowerCase();
        return host.endsWith('.workers.dev') || host.endsWith('.pages.dev');
      }),
      'fragment_configuration': fragmentApplied,
      'dpi_compatibility': issues.isEmpty &&
          (fragmentApplied ||
           (proxySockopt != null &&
             (proxySockopt['tcpMaxSeg'] != null ||
              proxySockopt['tcpFastOpen'] == true ||
              proxySockopt['tcpNoDelay'] == true ||
              proxySockopt['tcpKeepAliveInterval'] != null)) ||
           (tls is Map &&
             (tls['fingerprint'] != null || tls['alpn'] is List ||
              tls['echConfigList'] != null))),
      'fragmentation_configuration': fragmentApplied,
      // MSS changes the advertised TCP segment ceiling; it does not split
      // application writes or prove packet-boundary segmentation.
      'tcp_mss_tuning': stream is Map && stream['sockopt'] is Map &&
          (stream['sockopt'] as Map)['tcpMaxSeg'] != null,
      'packet_segmentation': false,
      'tls_fingerprint_profiles': effectiveFingerprint is String &&
          _tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase()),
      'tls_handshake_configuration': reality is Map ||
          (tls is Map && <String>[
            'serverName', 'fingerprint', 'alpn', 'echConfigList',
            'certificates', 'verifyPeerCertByName', 'pinnedPeerCertSha256',
            'pinnedPeerCertificateChainSha256',
          ].any((key) => tls[key] != null)),
      'sni_host_transformation': effectiveServerName is String && effectiveServerName.isNotEmpty,
      'alpn_selection': rawAlpn is List && rawAlpn.isNotEmpty &&
          rawAlpn.every((item) => item is String && item.isNotEmpty),
      'header_transformation': headers is Map && headers.isNotEmpty,
      'transport_compatibility': stream is Map &&
          const {'tcp', 'raw', 'ws', 'grpc', 'kcp', 'quic', 'http',
            'httpupgrade', 'xhttp', 'splithttp', 'domainsocket'}.contains(network),
      'protocol_compatibility': proxy != null &&
          const {'vmess', 'vless', 'trojan', 'shadowsocks'}
              .contains(proxy['protocol']) && issues.isEmpty,
      // Structural evidence of an actual profile transformation. This remains
      // distinct from live tunnel/packet verification reported below.
      'traffic_transformation_profiles': fragmentApplied ||
          (proxySockopt != null &&
            (proxySockopt['tcpMaxSeg'] != null ||
             proxySockopt['tcpFastOpen'] == true ||
             proxySockopt['tcpNoDelay'] == true ||
             proxySockopt['tcpKeepAliveInterval'] != null)) ||
          (tls is Map &&
            (tls['fingerprint'] != null || tls['alpn'] is List ||
             tls['echConfigList'] != null)) ||
          (decoded['mux'] is Map && (decoded['mux'] as Map)['enabled'] == true),
      'fragment_preservation': roundTripped != null && fragmentApplied,
      'header_preservation': roundTripped != null && headers is Map &&
          headers.isNotEmpty,
      'reality_compatibility': stream is Map &&
          stream['security'] == 'reality' && reality is Map,
    };

    final tlsFeatures = <String>{
      // Host identity can be preserved by HTTP/WebSocket headers without TLS.
      // Only TLS-specific identity and handshake features belong in this gate.
      'tls_fingerprint_validation',
      'alpn_serialization', 'ech_preservation', 'sni_forgery',
      'tls_fingerprint_forgery', 'alpn_configuration', 'ech_configuration',
      'tls_configuration', 'certificate_security_parameters',
      'tls_fingerprint_profiles', 'tls_handshake_configuration',
      'sni_host_transformation', 'alpn_selection',
    };
    final tcpOnlyFeatures = <String>{'packet_segmentation'};
    // tcpMaxSeg/MSS tuning does not execute packet-boundary segmentation.
    // No concrete native scheduler is wired to this Xray runtime yet, so
    // report this capability as unsupported on every transport until one is.
    final unsupportedForConfig = <String>{'packet_segmentation'};
    if (security != 'tls') {
      unsupportedForConfig.addAll(tlsFeatures);
    }
    if (security == 'reality') {
      unsupportedForConfig.removeAll(<String>{
        'sni_host_preservation', 'tls_fingerprint_validation',
        'sni_forgery', 'tls_fingerprint_forgery',
        'tls_fingerprint_profiles', 'tls_handshake_configuration',
        'sni_host_transformation',
      });
      unsupportedForConfig.add('tls_configuration');
    }
    if (network != 'ws') unsupportedForConfig.add('websocket_host_path');
    if (!const {'http', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
      unsupportedForConfig.add('http_host_headers');
    }
    if (!const {'tcp', 'raw', 'ws', 'grpc', 'http', 'httpupgrade',
      'xhttp', 'splithttp'}.contains(network)) {
      unsupportedForConfig.addAll(tcpOnlyFeatures);
    }
    final statuses = <String, String>{};
    for (final feature in supportedFeatures) {
      if (unsupportedForConfig.contains(feature)) {
        statuses[feature] = 'UNSUPPORTED';
      } else if (
        issues.any((issue) =>
          issue.startsWith('invalid_transport_field:') &&
          issue.endsWith(':headers.Host')) &&
        !hasHostIdentity &&
        const {
          'sni_host_preservation', 'host_forgery', 'sni_forgery',
          'sni_host_transformation',
        }.contains(feature)
      ) {
        // A rejected/empty Host value is not an applied identity. Keep the
        // affected feature NOT_APPLIED while the overall config remains
        // INVALID and the precise transport issue stays visible.
        statuses[feature] = 'NOT_APPLIED';
      } else if (issues.isNotEmpty) {
        statuses[feature] = 'INVALID';
      } else if (appliedFeatures.contains(feature) && configured[feature] == true) {
        statuses[feature] = 'VERIFIED';
      } else if (configured[feature] == true) {
        // Existing valid configuration is already applied even when this
        // inspection was requested for that same feature. Only explicit
        // appliedFeatures evidence upgrades structural APPLIED to VERIFIED.
        statuses[feature] = 'APPLIED';
      } else if (appliedFeatures.contains(feature) || requestedFeatures.contains(feature)) {
        statuses[feature] = 'NOT_APPLIED';
      } else {
        statuses[feature] = 'SUPPORTED';
      }
    }
    return <String, Object?>{
      // This report proves structural compatibility/serialization only.
      // It does not claim a live TLS handshake, tunnel, or packet-path test.
      'overall': issues.isEmpty && roundTripped != null ? 'VERIFIED' : 'INVALID',
      'verification_scope': 'structural_only',
      'runtime_traffic_verified': false,
      'roundTrip': roundTripped == null ? 'INVALID' : 'VERIFIED',
      'issues': issues,
      'features': statuses,
    };
  }
}

/// DPI capability assessment for a single Xray configuration variant.
class KingDpiIntelligenceEngine {
  KingDpiIntelligenceEngine._();
  static int get variantCount => _natSpecs.length;
  static List<String> get variantNames => List<String>.unmodifiable(_natVarNames);

  /// True when at least one independent component in this strategy can run.
  /// Use inspect() to see partial applicability and skipped component reasons.
  static bool supports(Server server, int variant) {
    if (variant < 0 || variant >= _natSpecs.length) return false;
    return _natAppliesF(_NatFacts(server), variant);
  }
  static Map<String, Object?> inspect(Server server, int variant) {
    if (variant < 0 || variant >= _natSpecs.length) {
      return <String, Object?>{
        'supported': false,
        'variant': variant,
        'name': null,
        'reason': 'variant_out_of_range',
        'reasons': <String>['variant_out_of_range'],
        'transformations': <String>[],
      };
    }
    final facts = _NatFacts(server);
    final spec = _natSpecs[variant];
    final applicableComponents = _natApplicableComponents(facts, variant);
    final supported = applicableComponents.isNotEmpty;
    final reasons = <String>[];
    if (variant > 0 && natDisabled.contains(variant)) reasons.add('manually_disabled');
    if (natRetired(variant)) reasons.add('retired_strategy');
    if (spec.other && !facts.hasOther) reasons.add('alternate_endpoint_missing');
    if ((spec.fp != null || spec.alpn != null || spec.frag != null || spec.noise) &&
        !facts.sec) reasons.add('secure_transport_required');
    if (spec.alpn == 'h2' && (facts.ws || facts.httpUpgrade)) {
      reasons.add('alpn_h2_incompatible_with_upgrade_transport');
    }
    if (spec.sniHost && !(facts.sec && !facts.reality)) {
      reasons.add('tls_sni_required');
    }
    if (spec.ed && !(facts.sec && !facts.reality && facts.ws)) {
      reasons.add('websocket_tls_required');
    }
    if (spec.port && !(facts.sec && !facts.reality && facts.cdnLike && facts.cdnNet && facts.cfPort)) {
      reasons.add('cdn_tls_port_required');
    }
    if (spec.port && spec.portIdx != null &&
        _natStrategyPorts[spec.portIdx! % _natStrategyPorts.length] == facts.port) {
      reasons.add('alternate_port_is_unchanged');
    }
    if (spec.clean && !(facts.sec && !facts.reality && facts.hasClean && facts.cdnLike)) {
      reasons.add('verified_clean_cdn_ip_required');
    }
    if (spec.cleanIp != null &&
        !_natIsCleanIpVerified(spec.cleanIp!, spec.cleanPort)) {
      reasons.add('clean_cdn_ip_no_longer_verified');
    }
    if (spec.mux && !facts.muxProtocol) reasons.add('mux_protocol_unsupported');
    if ((spec.tfo || spec.nodelay || spec.keep != null || spec.mss != null) &&
        !facts.tcpTransport) {
      reasons.add('tcp_socket_options_require_tcp_transport');
    }
    if (spec.noise && spec.frag == null) reasons.add('fragment_required_for_noise');
    if (spec.echConfigList != null && !(facts.sec && !facts.reality && !facts.isIp)) {
      reasons.add('ech_requires_tls_dns_endpoint');
    }
    if (spec.mode != null && (!spec.mode!.startsWith('kcp:') || facts.reality)) {
      reasons.add('transport_mode_incompatible');
    }
    if (spec.sniSwap != null && !(facts.sec && facts.cdnLike && !facts.reality)) {
      reasons.add('cdn_tls_sni_required');
    }
    final host = server.host.toLowerCase();
    if (spec.mux && (host.endsWith('workers.dev') || host.endsWith('pages.dev'))) {
      reasons.add('worker_mux_incompatible');
    }
    if (!supported && reasons.isEmpty) reasons.add('strategy_not_compatible');
    final transformations = <String>[];
    if (spec.fp != null) transformations.add('tls_fingerprint');
    if (spec.alpn != null) transformations.add('alpn');
    if (spec.frag != null) transformations.add('tls_fragment');
    if (spec.noise) transformations.add('fragment_noise');
    if (spec.mux) transformations.add('mux');
    if (spec.doh != null) transformations.add('dns_over_https');
    if (spec.v4) transformations.add('ipv4_preference');
    if (spec.tfo) transformations.add('tcp_fast_open');
    if (spec.nodelay) transformations.add('tcp_no_delay');
    if (spec.keep != null) transformations.add('tcp_keepalive');
    if (spec.mss != null) transformations.add('tcp_max_segment');
    if (spec.sniHost || spec.sniSwap != null || spec.host != null || spec.sni != null) {
      transformations.add('network_identity');
    }
    if (spec.echConfigList != null) transformations.add('encrypted_client_hello');
    if (spec.queryStrategy != null) transformations.add('dns_query_strategy');
    if (spec.trafficProfile != null) transformations.add('traffic_profile');
    return <String, Object?>{
      'supported': supported,
      'applicable': supported,
      'variant': variant,
      'name': spec.name,
      'transport': server.net,
      'secure': facts.sec,
      'reality': facts.reality,
      'ipEndpoint': facts.isIp,
      'cdnLike': facts.cdnLike,
      'fragment': spec.frag != null,
      'fingerprint': spec.fp != null,
      'alpn': spec.alpn != null,
      'mux': spec.mux,
      'ech': spec.echConfigList != null,
      'heavy': spec.frag != null || spec.noise ||
          (spec.mode != null && spec.mode!.startsWith('kcp:')),
      'transformations': transformations,
      'applicableComponents': applicableComponents,
      'partiallyApplicable': applicableComponents.isNotEmpty &&
          reasons.any((reason) => reason != 'recent_failures_observed'),
      'reasons': reasons,
    };
  }
}

/// Xray fragment-out adapter with deterministic per-server/per-variant jitter.
class KingFragmentEngine {
  KingFragmentEngine._();
  static String apply(String config, Server server, int variant) {
    if (variant <= 0 || variant >= _natSpecs.length) return config;
    final spec = _natSpecs[variant];
    if (spec.frag == null || !_NatFacts(server).sec) return config;
    // Fragmentation is an independent TLS/REALITY component. _natFrag checks
    // the selected outbound's actual security and route structure itself.
    return _natFrag(config, spec.frag!, noise: spec.noise,
        noiseK: spec.noiseK, seed: server.key.hashCode ^ variant);
  }
}

/// Applies selected Xray transport changes through the existing safe adapters.
class KingTrafficTransformationEngine {
  KingTrafficTransformationEngine._();

  /// Single production entry point for the complete Xray variant profile.
  /// It preserves the established component order and applies the named
  /// traffic-profile defaults only after the guarded variant adapters.
  static String applyRuntimeProfile(String config, Server server, int variant) {
    if (ownVpnDetectCoreId(config) != 'xray') return config;
    final adapted = KingConfigForgeryEngine.applyProfile(config, server, variant);
    return _natApplyRuntimeTransformationProfile(adapted, server, variant);
  }

  static String apply(String config, Server server, int variant) {
    if (variant <= 0 || variant >= _natSpecs.length) return config;
    final spec = _natSpecs[variant];
    final facts = _NatFacts(server);
    var result = config;
    // Apply every transport family independently. A Mux protocol mismatch,
    // for example, cannot suppress DoH, TLS fingerprint, or TCP options.
    if (spec.mux) {
      result = _natApplyCompatibleTransform(
        result, (value) => _natMux(value, spec.muxN),
      );
    }
    if (spec.doh != null) {
      result = _natApplyCompatibleTransform(
        result, (value) => _natDns(value, spec.doh!),
      );
    }
    if (spec.v4) {
      result = _natApplyCompatibleTransform(
        result, (value) => _natSock(value, v4: true),
      );
    }
    if (facts.tcpTransport &&
        (spec.tfo || spec.nodelay || spec.keep != null || spec.mss != null)) {
      result = _natApplyCompatibleTransform(
        result,
        (value) => _natSock(
          value,
          tfo: spec.tfo,
          nodelay: spec.nodelay,
          keep: spec.keep,
          mss: spec.mss,
        ),
      );
    }
    result = _natApplyCompatibleTransform(
      result, (value) => _natApplyTlsOptions(value, spec, server: server),
    );
    if (spec.echConfigList != null) {
      // Xray v26.9.9 resolves DNS ECH inside ApplyECH before destination fallback.
      result = _natApplyCompatibleTransform(
        result, (value) => _natEnsureEchLookupName(value, server),
      );
    }
    if (spec.sniSwap != null && facts.cdnLike) {
      result = _natApplyCompatibleTransform(
        result,
        (value) => _natApplySniSwap(value, spec.sniSwap!, server: server),
      );
    }
    return result;
  }
}

String _natEnsureEchLookupName(String config, Server server) {
  try {
    final decoded = jsonDecode(config);
    if (decoded is! Map<String, dynamic>) return config;
    final proxy = _natProxyOut(decoded);
    final stream = proxy?['streamSettings'];
    if (stream is! Map || stream['security'] != 'tls') return config;
    final tls = stream['tlsSettings'];
    if (tls is! Map) return config;
    final ech = (tls['echConfigList'] ?? '').toString();
    if (!ech.contains('://') || ech.contains('+')) return config;
    if ((tls['serverName'] ?? '').toString().isNotEmpty) return config;
    final originalName =
        KingNetworkIdentityCamouflageEngine.certificateName(server);
    if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(originalName)) {
      return config;
    }
    tls['serverName'] = originalName;
    return jsonEncode(decoded);
  } catch (e, stk) {
    logError(e, stk);
    return config;
  }
}
/// Safe domain/Host/Authority camouflage. It never rewrites Reality, endpoint
/// IP/port, or certificate-verification policy.
class KingNetworkIdentityCamouflageEngine {
  KingNetworkIdentityCamouflageEngine._();
  static bool isValidDnsName(String value) {
    final host = value.trim();
    if (host.isEmpty || host.length > 253 || host.startsWith('.') ||
        host.endsWith('.') || InternetAddress.tryParse(host) != null) return false;
    return host.split('.').every((label) => label.isNotEmpty && label.length <= 63 &&
        RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$').hasMatch(label));
  }
  static String certificateName(Server server) => _originalCertificateName(server);

  static String _originalCertificateName(Server server) {
    final linkSni = _natGetParam(server.link, 'sni').trim();
    if (isValidDnsName(linkSni)) return linkSni;
    final endpoint = server.host.trim();
    return isValidDnsName(endpoint) ? endpoint : '';
  }

  static String applyLink(String link, Server server, _NatSpec spec) {
    if (!server.tls || server.reality) return link;
    var result = link;
    final transport = server.net.toLowerCase();
    final explicitHost = (spec.host ??
        (spec.headers == null ? null : spec.headers!['Host']) ??
        (spec.headers == null ? null : spec.headers!['host']) ?? '').trim();
    final explicitSni = (spec.sni ?? '').trim();
    // SNI camouflage is permitted only when the original certificate identity
    // can be pinned independently. IP-only endpoints without an original SNI
    // retain their original TLS identity rather than guessing a certificate name.
    if (explicitSni.isNotEmpty && isValidDnsName(explicitSni) &&
        _originalCertificateName(server).isNotEmpty) {
      result = _natSetParam(result, 'sni', explicitSni);
    }
    if (explicitHost.isNotEmpty && isValidDnsName(explicitHost) &&
        const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(transport)) {
      result = _natSetParam(result, 'host', explicitHost);
    }
    if (spec.path != null && spec.path!.startsWith('/') && spec.path!.length <= 2048 &&
        const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(transport)) {
      result = _natSetParam(result, 'path', spec.path!);
    }
    if (spec.serviceName != null && spec.serviceName!.isNotEmpty &&
        spec.serviceName!.length <= 256 && transport == 'grpc') {
      result = _natSetParam(result, 'serviceName', spec.serviceName!);
    }
    if (explicitHost.isNotEmpty && isValidDnsName(explicitHost) && transport == 'grpc') {
      result = _natSetParam(result, 'authority', explicitHost);
    }
    return result;
  }

  static String applyConfig(String config, Server server, {bool forceAll = false}) {
    var result = config;
    if (server.tls && !server.reality) {
      final originalName = _originalCertificateName(server);
      if (originalName.isNotEmpty) {
        try {
          final decoded = jsonDecode(result);
          if (decoded is Map<String, dynamic>) {
            final proxy = _natProxyOut(decoded);
            final stream = proxy?['streamSettings'];
            if (stream is Map && stream['security'] == 'tls') {
              final tls = stream['tlsSettings'];
              if (tls is Map) {
                final configured = (tls['verifyPeerCertByName'] ?? '').toString().trim();
                // A caller-supplied verification identity may intentionally be
                // a comma-separated allowlist or an IP literal. Only fill an
                // absent value; never replace an explicit certificate policy.
                if (configured.isEmpty) {
                  tls['verifyPeerCertByName'] = originalName;
                }
                tls.remove('allowInsecure');
                result = jsonEncode(decoded);
              }
            }
          }
        } catch (e, stk) {
          logError(e, stk);
        }
      }
    }
    return _natSmartSni(result, server, forceAll: forceAll);
  }
}

/// Bridges the loss-preserving profile transformer into the live NAT/DPI
/// variant path. Only values already present in the selected, compatibility-
/// checked _NatSpec are forwarded; this adapter never invents credentials,
/// endpoint identities, transports, or server-side capabilities.
KingConfigTransformationProfile _natRuntimeTransformationProfile(
  Server server,
  int variant,
) {
  final spec = _natSpecs[variant];
  final fragment = spec.frag == null ? null : _natFrags[spec.frag!];
  final tlsParameters = <String, dynamic>{
    if (spec.tlsVersion != null) 'minVersion': spec.tlsVersion,
    if (spec.pinnedCertSha256 != null)
      'pinnedPeerCertSha256': spec.pinnedCertSha256!.join(','),
  };
  // Keep TLS and REALITY identities in their protocol-native sections.
  // A REALITY fingerprint/serverName must not be serialized as TLS settings.
  final serverIsRealityProfile = server.reality;
  final realityParameters = <String, dynamic>{
    if (serverIsRealityProfile && spec.sni != null) 'serverName': spec.sni,
    if (serverIsRealityProfile && spec.pbk != null) 'publicKey': spec.pbk,
    if (serverIsRealityProfile && spec.sid != null) 'shortId': spec.sid,
    if (serverIsRealityProfile && spec.spx != null) 'spiderX': spec.spx,
    if (serverIsRealityProfile &&
        (spec.realityFp != null || spec.fp != null))
      'fingerprint': spec.realityFp ?? spec.fp,
  };
  return KingConfigTransformationProfile(
    fingerprint: serverIsRealityProfile ? null : spec.fp,
    alpn: spec.alpn == null
        ? const <String>[]
        : spec.alpn!.split(',').map((value) => value.trim()).toList(),
    echConfigList: spec.echConfigList,
    tlsParameters: tlsParameters,
    realityParameters: realityParameters,
    headers: spec.headers ?? const <String, String>{},
    host: spec.host,
    sni: serverIsRealityProfile ? null : spec.sni,
    sniMode: serverIsRealityProfile || spec.sni == null
        ? null
        : sniCfOn
            ? 'cloudflare'
            : sniSpoofAll ? 'simple' : null,
    cdnEndpointAddress: sniCfOn && !serverIsRealityProfile
        ? server.host : null,
    cdnEndpointPort: sniCfOn && !serverIsRealityProfile
        ? server.port : null,
    wsPath: spec.path,
    dnsServers: spec.doh == null ? const <String>[] : <String>[spec.doh!],
    dnsQueryStrategy: spec.queryStrategy,
    fragmentLength: fragment?[0],
    fragmentInterval: fragment?[1],
    fragmentPackets: fragment?[2],
    transportProfile: spec.network,
    trafficProfile: spec.trafficProfile,
    tcpMaxSeg: spec.mss,
    tcpFastOpen: spec.tfo ? true : null,
    tcpKeepAliveInterval: spec.keep,
  );
}

/// Apply the explicit profile adapter after the existing DPI/NAT adapters.
/// The profile engine emits diagnostic metadata alongside Xray JSON; metadata
/// is removed before handing the result to Xray. Any invalid or incompatible
/// result falls back atomically to the already-validated NAT/DPI config.
String _natApplyRuntimeTransformationProfile(
  String config,
  Server server,
  int variant,
) {
  // This composer and every component adapter below serialize Xray schema.
  // Never run them against sing-box/libbox, Leaf, or WireGuard documents:
  // their native profile adapters must own those formats independently.
  if (ownVpnDetectCoreId(config) != 'xray') return config;
  // Per-component validation in the profile engine decides which parts
  // can be serialized. A failed DPI family predicate must not suppress
  // independent, compatible config/traffic components.
  if (variant <= 0 || variant >= _natSpecs.length) return config;
  final profile = _natRuntimeTransformationProfile(server, variant);
  if (profile.requestedKeys.isEmpty) return config;
  try {
    final decodedValue = jsonDecode(config);
    if (decodedValue is! Map<String, dynamic>) return config;
    var transformed = Map<String, dynamic>.from(decodedValue);
    final serializedProfile = profile.toJson();

    // Run each config family as its own transaction. A malformed ECH/TLS
    // option, for example, must not roll back valid DNS, REALITY, headers,
    // endpoint, or fragment transformations from the same complete profile.
    final componentGroups = <List<String>>[
      // Independent TLS components must not roll one another back. In
      // particular, a bad ECH resolver must not discard a valid fingerprint
      // or ALPN choice from the same strategy.
      <String>['fingerprint'],
      <String>['alpn'],
      <String>['echConfigList'],
      <String>['tlsParameters'],
      <String>['realityParameters'],
      // SNI, Host, headers and the CDN endpoint are one atomic identity
      // family so Cloudflare mode cannot leave a partially changed hostname.
      <String>[
        'sni', 'sniMode', 'host', 'headers',
        'cdnEndpointAddress', 'cdnEndpointPort',
      ],
      <String>['wsPath'],
      <String>['dnsServers', 'replaceDnsServers'],
      <String>['dnsQueryStrategy'],
      // Fragment's packet selector, size and interval form one Xray helper
      // configuration and therefore commit or roll back together.
      <String>[
        'fragmentLength', 'fragmentInterval', 'fragmentPackets',
        'packetSegmentation',
      ],
      <String>['transportProfile'],
      <String>['transportSettings'],
      <String>['protocolProfile'],
      <String>['trafficProfile'],
      <String>[
        'tcpMaxSeg', 'tcpFastOpen', 'tcpKeepAliveInterval',
        'tcpKeepAliveIdle', 'tcpUserTimeout', 'tcpWindowClamp',
        'tcpMptcp', 'tcpcongestion',
      ],
      <String>['endpointAddress', 'endpointPort', 'selectedIp'],
      <String>['ipPool', 'ipRanges', 'ipRangeOffset', 'ipRangeLimit', 'ipRangeCursor'],
      <String>['domainPool'],
      // The full-profile composer is one atomic family. Keep root policy,
      // selected outbound components and appended outbounds together so a
      // partial invalid composition can never leak into the live profile.
      <String>[
        'rootSections', 'outboundComponents', 'outboundAdditions',
      ],
    ];
    // Unknown future profile keys are not injected into Xray. Pass them
    // through the engine's extension channel so it records UNSUPPORTED
    // explicitly instead of silently omitting their requested capabilities.
    if (profile.extensionFields.isNotEmpty) {
      componentGroups.add(profile.extensionFields.keys.toList()..sort());
    }
    for (final group in componentGroups) {
      final values = <String, dynamic>{
        for (final key in group)
          if (serializedProfile.containsKey(key))
            key: serializedProfile[key],
      };
      // A component family is an isolated transaction. Even an unexpected
      // adapter/parser exception must not abort the remaining independent
      // families or roll back transformations already committed.
      try {
        final componentProfile = KingConfigTransformationProfile.fromJson(values);
        if (componentProfile.requestedKeys.isEmpty) continue;
        final candidate = KingConfigProfileTransformationEngine.apply(
          transformed,
          componentProfile,
        );
        candidate.remove('kingConfigRequestedCapabilities');
        candidate.remove('kingConfigVerificationOutboundIndex');
        candidate.remove('kingConfigTransformationReport');
        candidate.remove('kingTrafficTransformationProfile');
        final encodedCandidate = jsonEncode(candidate);
        if (KingXrayConfigCompatibilityEngine.isCompatible(encodedCandidate)) {
          transformed = candidate;
        }
      } catch (error, stackTrace) {
        // Preserve the last known-good config for this family only.
        logError(error, stackTrace);
        continue;
      }
    }
    // Commit the selected Xray outbound through the shared transport
    // compatibility pipeline as the final, loss-preserving transport gate.
    // The profile engine above remains authoritative for legacy transports
    // (KCP/QUIC/raw/HTTP/domain-socket and future extensions); this bridge
    // only delegates transports explicitly supported by the pipeline and
    // otherwise leaves the already-validated legacy result untouched.
    try {
      final proxy = _natProxyOut(transformed);
      final stream = proxy?['streamSettings'];
      final effectiveNetwork = stream is Map
          ? (stream['method'] ?? stream['network'] ?? 'tcp').toString().toLowerCase()
          : 'tcp';
      // The compatibility pipeline's WebSocket identifier is canonical "ws".
      final network = effectiveNetwork == 'websocket' ? 'ws' : effectiveNetwork;
      const pipelineSections = <String, String>{
        'tcp': 'tcpSettings',
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final sectionName = pipelineSections[network];
      final tag = proxy?['tag']?.toString();
      if (proxy != null && sectionName != null && tag != null &&
          tag.isNotEmpty && stream is Map) {
        final section = stream[sectionName];
        final transportPatch = <String, dynamic>{
          'network': network,
          if (section is Map) sectionName: Map<String, dynamic>.from(section),
        };
        final pipelineProfile = <String, dynamic>{
          'transport': transportPatch,
        };
        // Re-validate existing TLS only for TLS outbounds; REALITY remains in
        // its own authenticated protocol section and is never reinterpreted.
        if (stream['security']?.toString() == 'tls' &&
            stream['tlsSettings'] is Map) {
          pipelineProfile['tls'] = Map<String, dynamic>.from(
            stream['tlsSettings'] as Map,
          );
        }
        // Xray permits richer DNS server objects than this compatibility
        // adapter. Validate string-based resolver lists here; leave other
        // valid native shapes to the primary Xray compatibility engine.
        final dnsSection = transformed['dns'];
        if (dnsSection is Map && dnsSection['servers'] is List &&
            (dnsSection['servers'] as List).every((item) => item is String)) {
          pipelineProfile['dns'] = Map<String, dynamic>.from(dnsSection);
        }
        final routingSection = transformed['routing'];
        if (routingSection is Map &&
            (routingSection['rules'] == null || routingSection['rules'] is List)) {
          pipelineProfile['routing'] = Map<String, dynamic>.from(routingSection);
        }
        final pipelineResult = KingTransportCompatibilityPipeline.run(
          transformed,
          pipelineProfile,
          outboundTag: tag,
        );
        if (pipelineResult['status'] == KingTransportCompatibilityPipeline.applied &&
            pipelineResult['config'] is Map) {
          final pipelineConfig = Map<String, dynamic>.from(
            pipelineResult['config'] as Map,
          );
          final pipelineEncoded = jsonEncode(pipelineConfig);
          if (KingXrayConfigCompatibilityEngine.isCompatible(pipelineEncoded)) {
            transformed = pipelineConfig;
          }
        }
      }
    } catch (error, stackTrace) {
      // A secondary compatibility gate must never discard the last known-good
      // profile produced by the primary engine.
      logError(error, stackTrace);
    }
    final encoded = jsonEncode(transformed);
    return KingXrayConfigCompatibilityEngine.isCompatible(encoded)
        ? encoded
        : config;
  } catch (error, stackTrace) {
    logError(error, stackTrace);
    return config;
  }
}

String _natCfgRaw(Server s, int v, {bool reuse = false}) {
  final cfg = buildCoreConfig(_natLinkFor(s, v, reuse: reuse));
  // The legacy NAT strategy matrix is Xray-specific. Preserve non-Xray
  // profiles byte-for-byte until a native adapter for that core is registered.
  if (ownVpnDetectCoreId(cfg) != 'xray') return cfg;
  return KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v);
}

// V13/V16: automatically apply SNI swap if the host is workers.dev
// (always), or any CDN host when sniSpoofAll is on (V16).
String _natSmartSni(String cfg, Server s, {bool forceAll = false}) {
  // SNI is a TLS-only transformation. Reality has its own authenticated
  // handshake and must never be rewritten by this TLS path.
  if (!s.tls || s.reality) return cfg;
  try {
    final host = s.host.trim().toLowerCase();
    final isWorker = host.endsWith('workers.dev') || host.endsWith('pages.dev');
    final isCloudflare = isWorker || _isCfIp(host);
    final isCdn = isCloudflare || s.cdn;
    if (!isCdn) return cfg;
    if (isCloudflare) {
      if (!sniCfOn) return cfg;
    } else if (!forceAll) {
      return cfg;
    }

    final decoded = jsonDecode(cfg);
    if (decoded is! Map<String, dynamic>) return cfg;
    final outbounds = decoded['outbounds'];
    if (outbounds is! List) return cfg;
    final proxy = _natProxyOut(decoded);
    if (proxy == null) return cfg;
    final stream = proxy['streamSettings'];
    if (stream is! Map || stream['security'] != 'tls') return cfg;
    final tls = stream['tlsSettings'];
    if (tls is! Map || tlsHasEch(tls)) return cfg;

    // Never disable certificate validation. Keep the original certificate
    // identity while changing only the ClientHello SNI.
    final configuredVerify = tls['verifyPeerCertByName'];
    final configuredServerName = (tls['serverName'] ?? '').toString().trim();
    final expectedName = configuredVerify is String && configuredVerify.trim().isNotEmpty
        ? configuredVerify.trim()
        : (configuredServerName.isNotEmpty ? configuredServerName : host);
    final verifyHost = expectedName.startsWith('[') && expectedName.endsWith(']')
        ? expectedName.substring(1, expectedName.length - 1)
        : expectedName;
    final parsedIp = InternetAddress.tryParse(verifyHost);
    final validDnsName = verifyHost.length <= 253 &&
        verifyHost.contains('.') &&
        parsedIp == null &&
        !verifyHost.startsWith('.') &&
        !verifyHost.endsWith('.') &&
        verifyHost.split('.').every((label) =>
            label.isNotEmpty &&
            label.length <= 63 &&
            RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$').hasMatch(label));
    // With an IP-only endpoint there is no trustworthy certificate hostname
    // to pin, so do not substitute an unrelated SNI and risk a false success.
    if (!validDnsName) return cfg;

    tls['verifyPeerCertByName'] = expectedName;
    tls.remove('allowInsecure');
    tls['serverName'] = 'cdnjs.cloudflare.com';
    return jsonEncode(decoded);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

int natSafeVariant(int v) {
  if (v < 0) return 0;
  if (v >= _natSpecs.length) return 0;
  return v;
}
int natVarFor(Server s) {
  // Restore a verified winner in either network mode, but never replay a
  // strategy that no longer matches this server's transport/capabilities.
  final rawV = nationalMode ? (natVar[_nk(s)] ?? 0) : (natVarNormal[s.key] ?? 0);
  final v = natSafeVariant(rawV);
  if (v <= 0) return 0;
  return _natAppliesF(_NatFacts(s), v) ? v : 0;
}

bool natIsHeavy(int v) {
  final base = v % _natCodeBase;
  if (base <= 0 || base >= _natSpecs.length) return false;
  final x = _natSpecs[base];
  return x.frag != null || x.noise || (x.mode != null && x.mode!.startsWith('kcp:'));
}

int? natSpeedVariant(Server s, {int prefer = 0}) {
  final f = _NatFacts(s);
  final known = natVar[_nk(s)];
  if (known != null &&
      !natIsHeavy(known) &&
      _natAppliesF(f, known % _natCodeBase)) {
    return known % _natCodeBase;
  }
  final cand = <int>[0, 1, 4, 13, 7, 20, 12, 33, 38, 40];
  for (final w in _natTopWinners(8)) {
    if (!cand.contains(w)) cand.add(w);
  }
  for (final v in cand) {
    if (v == prefer) continue;
    if (natIsHeavy(v)) continue;
    if (_natAppliesF(f, v)) return v;
  }
  for (var i = 0; i < _natBaseCount; i++) {
    if (i == prefer) continue;
    if (!natIsHeavy(i) && _natAppliesF(f, i)) return i;
  }
  return null;
}

const List<String> _dohEps = [
  'https://1.1.1.1/dns-query?name=%N&type=A',
  'https://8.8.8.8/resolve?name=%N&type=A',
  'https://1.0.0.1/dns-query?name=%N&type=A',
  'https://9.9.9.9:5053/dns-query?name=%N&type=A',
];

String natOpKey = 'x';
final Map<String, String> _natAsnByType = {};
final Map<String, DateTime> _natAsnTry = {};

Future<String> _natNetType() async {
  try {
    final l = await NetworkInterface.list(
        includeLoopback: false, type: InternetAddressType.IPv4);
    var wifi = false, mob = false;
    for (final i in l) {
      if (i.addresses.isEmpty) continue;
      final n = i.name.toLowerCase();
      if (n.startsWith('wlan') || n.startsWith('wifi')) {
        wifi = true;
      } else if (n.contains('rmnet') ||
          n.startsWith('ccmni') ||
          n.startsWith('pdp')) {
        mob = true;
      }
    }
    return wifi ? 'wifi' : (mob ? 'mob' : 'net');
  } catch (e, stk) {
    logError(e, stk);
    return 'net';
  }
}

Future<String?> _natAsnFrom(String url, String field) async {
  final c = HttpClient()
    ..findProxy = ((_) => 'DIRECT')
    ..connectionTimeout = const Duration(seconds: 3);
  try {
    final req =
        await c.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 3));
    final res = await req.close().timeout(const Duration(seconds: 3));
    final body =
        await res.transform(utf8.decoder).join().timeout(const Duration(seconds: 3));
    final t = body.trimLeft();
    if (!t.startsWith('{')) return null;
    final j = jsonDecode(t);
    if (j is! Map) return null;
    final raw = '${j[field] ?? ''}';
    final m = RegExp(r'(\d{3,7})').firstMatch(raw);
    return m?.group(1);
  } catch (e, stk) {
    logError(e, stk);
    return null;
  } finally {
    c.close(force: true);
  }
}

Future<void> natDetectOperator() async {
  try {
    final type = await _natNetType();
    final tried = _natAsnTry[type];
    final stale = tried == null ||
        DateTime.now().difference(tried) > const Duration(minutes: 10);
    var asn = stale ? '' : (_natAsnByType[type] ?? '');
    if (stale) {
      _natAsnTry[type] = DateTime.now();
      final r = await Future.wait([
        _natAsnFrom('http://ip-api.com/json/?fields=as', 'as'),
        _natAsnFrom('https://ipinfo.io/json', 'org'),
        _natAsnFrom('https://api.ip.sb/geoip', 'asn'),
      ]);
      var fresh = '';
      for (final x in r) {
        if (x != null && x.isNotEmpty) {
          fresh = x;
          break;
        }
      }
      if (fresh.isNotEmpty) {
        asn = fresh;
        _natAsnByType[type] = asn;
      } else {
        asn = _natAsnByType[type] ?? '';
      }
    }
    final k = asn.isEmpty ? type : '$type|AS$asn';
    if (k != natOpKey) {
      natOpKey = k;
      dbg('شبکه/اپراتور: $k');
    }
  } catch (e, stk) { logError(e, stk); }
}

final Map<String, int> natWins = {};
Timer? _natSaveT;

final Map<int, int> natTryCount = {};
final Map<int, int> natWinCount = {};
final Map<int, int> natFailCount = {};

/// Record the result of a real tunneled-traffic probe for one DPI variant.
/// Probe failures are evidence, not a permanent retirement/disable decision.
void natVariantResult(int variant, bool success) {
  if (variant <= 0 || variant >= _natSpecs.length) return;
  final counters = success ? natWinCount : natFailCount;
  counters[variant] = (counters[variant] ?? 0) + 1;
  natSaveSoon();
}

String _nk(Server s) => '$natOpKey#${s.key}';

void natVarSet(Server s, int v) {
  natVar.remove(_nk(s));
  natVar[_nk(s)] = v;
  final wk = '$natOpKey#$v';
  natWins[wk] = (natWins[wk] ?? 0) + 1;
  _natWinsVer++; // TOPWIN: کش برترین‌ها را باطل کن
  if (v > 0 && v < _natSpecs.length) {
    final hb = DateTime.now().hour ~/ 3; // V13: 3-hour bucket (0-7)
    for (final d in _natDims(_natSpecs[v])) {
      final dk = '$natOpKey#$d';
      natDimWins[dk] = (natDimWins[dk] ?? 0) + 1;
      final hk = '$natOpKey#h$hb#$d';
      natDimWins[hk] = (natDimWins[hk] ?? 0) + 1;
    }
    _natLearnVer++;
  }
  _natCursor.remove(_natCk(s));
  if (natDimWins.length > 6000) natDimWins.remove(natDimWins.keys.first);
  while (natVar.length > 4000) {
    natVar.remove(natVar.keys.first);
  }
  _natSaveT ??= Timer(const Duration(seconds: 5), () {
    _natSaveT = null;
    natSavePersisted();
  });
}

// NORMALCACHE: زمان‌بندی ذخیره‌ی debounced از بیرون هم قابل صداست
void natSaveSoon() {
  _natSaveT ??= Timer(const Duration(seconds: 5), () {
    _natSaveT = null;
    natSavePersisted();
  });
}

Future<void> natSavePersisted() async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString('natvar2',
        jsonEncode({
          'v': natVar,
          'w': natWins,
          'd': natDimWins,
          'vw': natWinCount,
          'vf': natFailCount,
          'g': _natGenVer,
          'n': natVarNormal, // NORMALCACHE: پایدار بین session‌ها
          'lc': _natLadderCursor, // Resume base-strategy rotation after process restart.
        }));
  } catch (e, stk) {
    logError(e, stk);
  }
}

// NATLOADED-ONCE: natLoadPersisted runs from _loadCache and again from _natDetect;
// only the first run is needed.
bool _natPersistedLoaded = false;

Future<void> natLoadPersisted() async {
  if (_natPersistedLoaded) return;
  _natPersistedLoaded = true; // NATLOADED-ONCE: set before any await
  await plusLoad();
  await natIpMemLoad();
  await natDomMemLoad();
  await userListsLoad();
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString('natvar2');
    if (s == null) return;
    final j = jsonDecode(s);
    (j['v'] as Map).forEach((k, v) => natVar['$k'] = (v as num).toInt());
    // Generated variants are randomized and may include a live DNS scan cache;
    // their numeric cursor is session-local and must not be replayed after restart.
    final ladderCursorMap = j['lc'];
    if (ladderCursorMap is Map) {
      _natLadderCursor
        ..clear()
        ..addEntries(ladderCursorMap.entries.where((e) => e.value is num).map(
          (e) => MapEntry('${e.key}', (e.value as num).toInt()),
        ));
    }
    (j['w'] as Map).forEach((k, v) => natWins['$k'] = (v as num).toInt());
    final variantWins = j['vw'];
    if (variantWins is Map) {
      variantWins.forEach((k, v) {
        final variant = int.tryParse('$k');
        if (variant != null && v is num && variant > 0 && variant < _natSpecs.length) {
          natWinCount[variant] = v.toInt();
        }
      });
    }
    final variantFails = j['vf'];
    if (variantFails is Map) {
      variantFails.forEach((k, v) {
        final variant = int.tryParse('$k');
        if (variant != null && v is num && variant > 0 && variant < _natSpecs.length) {
          natFailCount[variant] = v.toInt();
        }
      });
    }
    _natWinsVer++; // TOPWIN
    final d = j['d'];
    if (d is Map) {
      d.forEach((k, v) => natDimWins['$k'] = (v as num).toInt());
    }
    // NORMALCACHE: بازیابی variant موفق حالت عادی
    final nMap = j['n'];
    if (nMap is Map) {
      natVarNormal.clear();
      nMap.forEach((k, v) {
        if (v is num) {
          final val = v.toInt();
          if (val > 0 && val < _natSpecs.length) {
            // NORMALKEY-MIGRATION: old keys were 'operator#host:port'; drop the prefix.
            var key = '$k';
            final hash = key.indexOf('#');
            if (hash >= 0) key = key.substring(hash + 1);
            natVarNormal[key] = val;
          }
        }
      });
      while (natVarNormal.length > 3000) {
        natVarNormal.remove(natVarNormal.keys.first);
      }
    }
    if (((j['g'] ?? 0) as num).toInt() != _natGenVer) {
      // Old generated-code offsets are not safe to resume with the new encoding.
      _natCursor.clear();
      _natLadderCursor.clear();
      natVar.removeWhere((k, v) => v >= _natBaseCount);
      natVarNormal.removeWhere((k, v) => v >= _natBaseCount);
      _natWinsVer++; // TOPWIN
      natWins.removeWhere((k, v) {
        final n = int.tryParse(k.substring(k.lastIndexOf('#') + 1));
        return n != null && n >= _natBaseCount;
      });
    }
    _natLearnVer++;
  } catch (e, stk) {
    logError(e, stk);
  }
}

const String _ipMemKey = 'natIpMem';
const String _rangeKey = 'natRanges';
const int _ipMemMax = 200;

final List<Map<String, dynamic>> natIpMem = [];
final Set<String> natIpDeadRun = {};
List<String> natRanges = [];
int natRangeCursor = 0; // generic range cursor
int _natConfiguredRangeCursor = 0; // isolated National Net user-range cursor
DateTime natRangeLast = DateTime.fromMillisecondsSinceEpoch(0);

Set<String> natIpMemHosts() => {for (final e in natIpMem) '${e['ip']}'};

Future<void> natIpMemLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString(_ipMemKey);
    if (s != null) {
      natIpMem
        ..clear()
        ..addAll((jsonDecode(s) as List).cast<Map<String, dynamic>>());
      final cutoff = DateTime.now()
          .subtract(const Duration(days: 14))
          .millisecondsSinceEpoch;
      natIpMem.removeWhere((e) => ((e['t'] as num?)?.toInt() ?? 0) < cutoff);
    }
    natRanges = (p.getString(_rangeKey) ?? '')
        .split(RegExp(r'[\r\n,; ]+'))
        .where((x) => x.contains('/') || x.contains('-'))
        .toList();
    _natConfiguredRangeCursor = (p.getInt('natConfiguredRangeCursor') ?? 0).clamp(0, 1 << 31).toInt();
  } catch (e, stk) {
    logError(e, stk);
  }
}

const String _domMemKey = 'natDomMem';
const int _domMemMax = 200;
const int natDelaySecs = 14;
final List<Map<String, dynamic>> natDomMem = [];

Set<String> natDomMemHosts() => {for (final e in natDomMem) '${e['h']}:${e['port']}'};

Future<void> natDomMemLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString(_domMemKey);
    if (s != null) {
      natDomMem
        ..clear()
        ..addAll((jsonDecode(s) as List).cast<Map<String, dynamic>>());
      final cutoff = DateTime.now()
          .subtract(const Duration(days: 14))
          .millisecondsSinceEpoch;
      natDomMem.removeWhere((e) => ((e['t'] as num?)?.toInt() ?? 0) < cutoff);
    }
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> natDomMemSave(String host, int port) async {
  natDomMem.removeWhere((e) => e['h'] == host && e['port'] == port);
  natDomMem.insert(0, {'h': host, 'port': port, 't': DateTime.now().millisecondsSinceEpoch});
  if (natDomMem.length > _domMemMax) {
    natDomMem.removeRange(_domMemMax, natDomMem.length);
  }
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(_domMemKey, jsonEncode(natDomMem));
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> natIpMemSave(String ip, int port) async {
  natIpMem.removeWhere((e) => e['ip'] == ip && e['port'] == port);
  natIpMem.insert(0, {'ip': ip, 'port': port, 't': DateTime.now().millisecondsSinceEpoch});
  if (natIpMem.length > _ipMemMax) {
    natIpMem.removeRange(_ipMemMax, natIpMem.length);
  }
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(_ipMemKey, jsonEncode(natIpMem));
  } catch (e, stk) {
    logError(e, stk);
  }
}


/// Next bounded sample from the National Net engine's own user-configured
/// ranges. This cursor and range inventory are not shared with generic scanners.
({List<String> addresses, int nextCursor}) _natConfiguredRangeBatch(int limit) {
  if (limit <= 0 || natRanges.isEmpty) {
    return (addresses: const <String>[], nextCursor: _natConfiguredRangeCursor);
  }
  final candidates = <String>{};
  // Give every configured range a share of this bounded batch. This avoids
  // starving ranges after the first 128 entries while keeping memory bounded.
  final perRange = max(1, (limit * 4 / natRanges.length).ceil());
  for (final range in natRanges) {
    candidates.addAll(natExpandAny(range, maxPerBlock: perRange));
  }
  if (candidates.isEmpty) {
    return (addresses: const <String>[], nextCursor: _natConfiguredRangeCursor);
  }
  final values = candidates.toList(growable: false);
  final start = _natConfiguredRangeCursor % values.length;
  final count = min(limit, values.length).toInt();
  final out = <String>[
    for (var i = 0; i < count; i++) values[(start + i) % values.length],
  ];
  // The caller commits this cursor only after the corresponding scan completes.
  return (addresses: out, nextCursor: (start + count) % values.length);
}

Future<void> natRangesSave(String text) async {
  natRanges = text
      .split(RegExp(r'[\r\n,; ]+'))
      .where((x) => x.contains('/') || x.contains('-'))
      .toList();
  _natConfiguredRangeCursor = 0;
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(_rangeKey, natRanges.join('\n'));
    await p.setInt('natConfiguredRangeCursor', 0);
  } catch (e, stk) {
    logError(e, stk);
  }
}

const List<int> natCommonPorts = [
  443, 2053, 2083, 2087, 2096, 8443, 80, 8080, 8880, 2052, 2082, 2086, 2095,
  8444, 9443, 4443, 5443, 6443, 7443, 10443, 2222, 8000, 8008, 8888, 3128, 1080,
];

List<int> natAutoPorts(List<Server> known) {
  final cnt = <int, int>{};
  for (final s in known) {
    if (s.port > 0 && s.port < 65536) cnt[s.port] = (cnt[s.port] ?? 0) + 1;
  }
  for (final e in natIpMem) {
    final p = (e['port'] as num?)?.toInt() ?? 0;
    if (p > 0 && p < 65536) cnt[p] = (cnt[p] ?? 0) + 5;
  }
  final ports = natStableSorted<int>(
      cnt.keys, (x, y) => cnt[y]! - cnt[x]!);
  final out = <int>[...ports];
  for (final p in natCommonPorts) {
    if (!out.contains(p)) out.add(p);
  }
  return out;
}

List<int>? _ipTriple(String host) {
  final p = host.split('.');
  if (p.length != 4 || InternetAddress.tryParse(host) == null) return null;
  return [for (final x in p.take(3)) int.parse(x)];
}

List<String> natAutoBlocks(List<Server> known) {
  String blk(int a, int b, int c) => '$a.$b.$c.0/24';
  final hitBlocks = <String>[];
  final near = <String>[];
  final rest = <String>[];
  final hitTriples = <List<int>>[];
  for (final e in natIpMem) {
    final t = _ipTriple('${e['ip']}');
    if (t != null) {
      hitTriples.add(t);
      final b = blk(t[0], t[1], t[2]);
      if (!hitBlocks.contains(b)) hitBlocks.add(b);
    }
  }
  for (final t in hitTriples) {
    for (final d in const [-1, 1]) {
      final c = t[2] + d;
      if (c < 0 || c > 255) continue;
      final b = blk(t[0], t[1], c);
      if (!hitBlocks.contains(b) && !near.contains(b)) near.add(b);
    }
  }
  for (final s in known) {
    final t = _ipTriple(s.host);
    if (t == null) continue;
    final b = blk(t[0], t[1], t[2]);
    if (!hitBlocks.contains(b) && !near.contains(b) && !rest.contains(b)) {
      rest.add(b);
    }
  }
  return [...hitBlocks, ...near, ...rest];
}

int _ipToInt(String ip) {
  final p = ip.split('.').map(int.parse).toList();
  return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

String _intToIp(int v) =>
    '${(v >> 24) & 255}.${(v >> 16) & 255}.${(v >> 8) & 255}.${v & 255}';

List<String> natExpandAny(String item, {int maxPerBlock = 65536}) {
  if (maxPerBlock <= 0) return const [];
  if (!item.contains('-')) return natExpandCidr(item, maxPerBlock: maxPerBlock);
  final parts = item.split('-');
  if (parts.length != 2) return const [];
  final a = InternetAddress.tryParse(parts[0].trim());
  final b = InternetAddress.tryParse(parts[1].trim());
  if (a == null || b == null ||
      a.type != InternetAddressType.IPv4 ||
      b.type != InternetAddressType.IPv4) {
    return const [];
  }
  var start = _ipToInt(a.address);
  var end = _ipToInt(b.address);
  if (end < start) {
    final t = start;
    start = end;
    end = t;
  }
  final out = <String>[];
  final count = end - start + 1;
  final step = count > maxPerBlock
      ? (count + maxPerBlock - 1) ~/ maxPerBlock
      : 1;
  for (var v = start; v <= end && out.length < maxPerBlock; v += step) {
    out.add(_intToIp(v));
  }
  return out;
}

const List<String> natIranDnsHosts = [
  '178.22.122.100', '185.51.200.2', '78.157.42.100', '78.157.42.101',
  '10.202.10.10', '10.202.10.11',
];

const List<String> natIrDomains = [
  'irna.ir', 'isna.ir', 'irib.ir', 'snapp.ir', 'divar.ir', 'iran.ir',
  'gov.ir', 'mci.ir', 'ut.ac.ir', 'bmi.ir', 'tci.ir', 'ict.gov.ir',
  'tehran.ir', 'mashhad.ir', 'isfahan.ir', 'shiraz.ir', 'tabriz.ir',
  'bsi.ir', 'ir-ms.ir', 'konkur-hesabdari.blog.ir', 'khoshenevis.blog.ir',
  'kerman-econtent.blog.ir', 'karunposter.blog.ir', 'kaliuser.blog.ir',
  'kafeserial.blog.ir', 'jooshkarii.blog.ir', 'gholamreza-test.blog.ir',
  'ghalamchi-gaj-gozinedo-sanjesh.blog.ir', 'gardeshgari2.blog.ir',
  'gamepersian.blog.ir', 'game-star.blog.ir', 'funtab.blog.ir',
  'thermocouple.blog.ir', 'thematic-commentary-quran.blog.ir',
  'testdownload.blog.ir', 'telecomp.blog.ir', 'technology-articles.blog.ir',
  'tblabkhand.blog.ir', 'maroon.blog.ir', 'majestic.blog.ir',
  'majalemashin.blog.ir', 'majaleie-sanati.blog.ir', 'mahdikeikha.blog.ir',
  'm-a-amjadi.blog.ir', 'lyrics4u.blog.ir', 'hesare-aseman.blog.ir',
  'hesabdaritosee.blog.ir', 'hello.blog.ir', 'helli5school.blog.ir',
  'heiatozahra.blog.ir', 'heiat-graph.blog.ir', 'hedeshamlak.blog.ir',
  'pmis1.blog.ir', 'f-p-c.blog.ir', 'explosionproof.blog.ir',
  'exceliran.blog.ir', 'evermotion3d.blog.ir', 'esfahanrepair.blog.ir',
  'erfaneabjad.blog.ir', 'galebbeton-sabbagi-tabriz.blog.ir',
  'freepikdl.blog.ir', 'doorbin123.blog.ir', 'chini1.blog.ir',
  'breachgame.blog.ir', 'berozbash.blog.ir', 'capitan-irani-pilot.blog.ir',
  'calisthenics.blog.ir', 'c2soundgm.blog.ir', 'buysellscorpions.blog.ir',
  'businesssoftware.blog.ir', 'bourseban.blog.ir', 'farsijani.blog.ir',
  'farsi-kawthar-ilc.blog.ir', 'farshidjanati.blog.ir',
  'fardadfariba.blog.ir', 'fakkar.blog.ir', 'computermiyandoab.blog.ir',
  'yousha.blog.ir', 'youfiles.blog.ir', 'yaddasht1.blog.ir',
  'worldwisdom.blog.ir', 'world-music.blog.ir', 'withtech.blog.ir',
  'wiring.blog.ir', 'wikilib.blog.ir', 'bestmuzic.blog.ir', 'ben20.blog.ir',
  'behdadteb.blog.ir', 'bearing1.blog.ir', 'bazibebazi.blog.ir',
  'bankmoshtari.blog.ir', 'bache-heiaty.blog.ir', 'ebpnovin.blog.ir',
  'drtandorosti.blog.ir', 'drmortezaheidari.blog.ir', 'downloadicon.blog.ir',
  'downloadfile98.blog.ir', 'downloadbookpdfketab2.blog.ir', 'time.ir',
  'imna.ir',
];

Future<List<String>> _natDomainFirst(List<Server> known,
    {required int conc, bool Function()? stop}) async {
  final out = <String>[];
  if (!kNatIpScanOn || known.isEmpty) return out;
  // Bound endpoint collection, DNS resolution, and TCP probes together.
  // Starting the monotonic clock only after DNS resolution allowed a slow
  // resolver to keep this background phase alive far beyond its advertised cap.
  const scanBudget = Duration(seconds: 45);
  final scanClock = Stopwatch()..start();
  bool expired() => scanClock.elapsed >= scanBudget;
  bool cancelled() => (stop != null && stop()) || expired();
  try {
    // Only inspect hosts and ports explicitly present in the user's/current
    // server configurations. Do not scan unrelated public domains or all
    // 65,535 ports on third-party hosts.
    final endpoints = <String, Set<int>>{};
    for (final server in known) {
      if (cancelled()) return const <String>[];
      final host = server.host.trim();
      final port = server.port;
      if (host.isEmpty || port <= 0 || port > 65535) continue;
      (endpoints[host] ??= <int>{}).add(port);
    }
    natDomainHosts = endpoints.length;
    final resolved = <String, Set<int>>{};
    for (final entry in endpoints.entries) {
      if (cancelled()) return const <String>[];
      final parsed = InternetAddress.tryParse(entry.key);
      final addresses = parsed == null ? await safeLookup(entry.key) : <InternetAddress>[parsed];
      if (cancelled()) return const <String>[];
      for (final address in addresses) {
        if (address.type != InternetAddressType.IPv4) continue;
        (resolved[address.address] ??= <int>{}).addAll(entry.value);
      }
    }
    natDomainIps = resolved.length;
    natDomainOpen = 0;
    dbg('بررسی endpointهای کانفیگ: ${endpoints.length} دامنه/IP • ${resolved.length} IP • فقط پورت‌های تعریف‌شده');
    final grouped = <int, List<String>>{};
    for (final entry in resolved.entries) {
      for (final port in entry.value) {
        (grouped[port] ??= <String>[]).add(entry.key);
      }
    }
    for (final entry in grouped.entries) {
      if (cancelled()) {
        return const <String>[];
      }
      final hits = await natScanIps(
        entry.value,
        port: entry.key,
        concurrency: conc.clamp(1, 32).toInt(),
        want: 50,
        budget: const Duration(seconds: 5),
        timeout: const Duration(milliseconds: 1200),
        cancelled: cancelled,
      );
      // A cancelled or expired scan must not leak its partial hits to the
      // caller, which may otherwise persist them as newly discovered servers.
      if (cancelled()) {
        return const <String>[];
      }
      for (final hit in hits) {
        out.add('${hit.ip}|${entry.key}');
        natDomainOpen = out.length;
      }
    }
    if (cancelled()) {
      return const <String>[];
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  // Exceptions can race the deadline/cancel signal too; never return a partial
  // result set once the caller has invalidated this discovery batch.
  if (cancelled()) return const <String>[];
  return out;
}

Future<List<String>> natDeviceHosts() async {
  final out = <String>[];
  try {
    final l = await NetworkInterface.list(
        includeLoopback: false, type: InternetAddressType.IPv4);
    for (final i in l) {
      for (final a in i.addresses) {
        final h = a.address;
        final p = h.split('.').map(int.tryParse).toList();
        if (p.length != 4 || p.any((x) => x == null)) continue;
        final private = p[0] == 10 ||
            p[0] == 127 ||
            (p[0] == 172 && p[1]! >= 16 && p[1]! <= 31) ||
            (p[0] == 192 && p[1] == 168) ||
            (p[0] == 100 && p[1]! >= 64 && p[1]! <= 127) ||
            (p[0] == 169 && p[1] == 254);
        if (!private && !out.contains(h)) out.add(h);
      }
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  return out;
}

List<String> natSeedBlocks(List<String> hosts) {
  // A discovered DNS/server/device IP is not permission to scan its /24.
  // Keep the candidate set to the exact observed address (/32).
  final out = <String>[];
  final seen = <String>{};
  for (final host in hosts) {
    final parsed = InternetAddress.tryParse(host.trim());
    if (parsed == null || parsed.type != InternetAddressType.IPv4) continue;
    final cidr = '${parsed.address}/32';
    if (seen.add(cidr)) out.add(cidr);
  }
  return out;
}

int natMemQueued = 0;
int natRandomLast = 0;
final Set<String> natScanHits = {};
Set<String> natFreshHosts = {};
int natDomainHosts = 0;
int natDomainIps = 0;
int natDomainOpen = 0;

List<Server> natTemplateSeeds = [];

// V7: IP scanning is required by v7 (Layer 1 filter = IP/Port). Set to true.
bool kNatIpScanOn = true;

final Map<String, int> _cfRangeCursors = {};
List<String> _getCfIps({
  int batchSize = 160000,
  // فیکس ۳: داخل isolate مقدار سراسری‌ها (بازه‌های زنده و cursorها) وجود ندارد؛ از
  // این دو پارامتر پاس داده می‌شوند. در حالت عادی (null) رفتار قبلی دقیقاً حفظ است.
  List<String>? liveRanges,
  Map<String, int>? cursors,
}) {
  // CDNDIV: fire-and-forget; uses the cached/static list below until this
  // (rate-limited, 6h cache) refresh lands, never blocks the scan.
  if (cursors == null) unawaited(refreshCdnRanges());
  final out = <String>[];
  final ranges = liveRanges ?? _liveCdnRanges;
  final curMap = cursors ?? _cfRangeCursors;
  // Cloudflare همچنان اصلی‌ترین استخر است (کانفیگ‌های CDN-fronted معمولاً روی
  // Cloudflare هستند): نیمی از بودجه برای آن، نیم دیگر بین بقیه‌ی CDNها.
  final cfSet = _cfRanges.toSet();
  final cfN = ranges.where(cfSet.contains).length;
  final otherN = ranges.length - cfN;
  final cfShare = (cfN == 0 || otherN == 0) ? 1.0 : 0.5;
  final perCf = cfN == 0 ? 0 : (batchSize * cfShare / cfN).ceil();
  final perOther =
      otherN == 0 ? 0 : (batchSize * (1.0 - (cfN == 0 ? 0.0 : cfShare)) / otherN).ceil();
  for (final cidr in ranges) {
    final perRange = cfSet.contains(cidr) ? perCf : perOther;
    final parts = cidr.split('/');
    if (parts.length != 2) continue;
    final octets = parts[0].split('.');
    if (octets.length != 4) continue;
    final a = int.tryParse(octets[0]);
    final b = int.tryParse(octets[1]);
    final c = int.tryParse(octets[2]);
    final d = int.tryParse(octets[3]);
    final prefix = int.tryParse(parts[1]);
    if (a == null || b == null || c == null || d == null || prefix == null) continue;
    if (prefix < 8 || prefix > 32) continue;
    final base = (a << 24) | (b << 16) | (c << 8) | d;
    final span = 1 << (32 - prefix);
    var cursor = curMap[cidr] ?? 0;
    for (var i = 0; i < perRange; i++) {
      final offset = (cursor + i) % span;
      final v = base + offset;
      out.add('${(v >> 24) & 255}.${(v >> 16) & 255}.${(v >> 8) & 255}.${v & 255}');
    }
    curMap[cidr] = (cursor + perRange) % span;
  }
  return out;
}

// Cursor-aware expansion so large CIDR catalogs are covered fairly across runs.
(List<String>, int) _natExpandAnyCursor(String item, int cursor, int maxPerBlock) {
  String? startIp;
  int span = 0;
  if (item.contains('/')) {
    final parts = item.split('/');
    if (parts.length != 2) return (<String>[], 0);
    final ip = InternetAddress.tryParse(parts[0].trim());
    final prefix = int.tryParse(parts[1]);
    if (ip == null || ip.type != InternetAddressType.IPv4 || prefix == null || prefix < 8 || prefix > 32) {
      return (<String>[], 0);
    }
    final base = _ipToInt(ip.address) & (0xffffffff << (32 - prefix));
    span = 1 << (32 - prefix);
    startIp = _intToIp(base);
  } else if (item.contains('-')) {
    final parts = item.split('-');
    if (parts.length != 2) return (<String>[], 0);
    final a = InternetAddress.tryParse(parts[0].trim());
    final b = InternetAddress.tryParse(parts[1].trim());
    if (a == null || b == null || a.type != InternetAddressType.IPv4 || b.type != InternetAddressType.IPv4) {
      return (<String>[], 0);
    }
    final first = _ipToInt(a.address);
    final last = _ipToInt(b.address);
    final low = min(first, last);
    span = (max(first, last) - low) + 1;
    startIp = _intToIp(low);
  } else {
    final ip = InternetAddress.tryParse(item.trim());
    if (ip == null || ip.type != InternetAddressType.IPv4) return (<String>[], 0);
    startIp = ip.address;
    span = 1;
  }
  if (span <= 0) return (<String>[], 0);
  final base = _ipToInt(startIp);
  final offset = cursor % span;
  final count = min(maxPerBlock, span);
  final out = <String>[];
  for (var i = 0; i < count; i++) {
    out.add(_intToIp(base + ((offset + i) % span)));
  }
  return (out, (offset + count) % span);
}

// فیکس ۳: ساخت رشته‌های IP (صدها هزار تا چند میلیون) از ترد UI به isolate منتقل شد.
// args: {cfIpsBatch:int, blocks:List<String>, nationalMode:bool,
//        liveRanges:List<String>, cursors:Map<String,int>}
// خروجی: {'addrs': List<String>, 'cursors': Map<String,int>} — cursor به‌روزشده باید
// به ترد اصلی برگردد چون isolate نسخه‌ی کپی را تغییر می‌دهد (بدون آن اسکن هر دور از اول شروع می‌شد).
Map<String, dynamic> _genAddrsIso(Map<String, dynamic> args) {
  final int cfIpsBatch = args['cfIpsBatch'] as int;
  final List<String> blocks = List<String>.from(args['blocks'] as List);
  final bool nationalMode = args['nationalMode'] as bool;
  final List<String> liveRanges = List<String>.from(args['liveRanges'] as List);
  final Map<String, int> cursors = Map<String, int>.from(args['cursors'] as Map);
  final addrs = <String>[];
  // NATMEM: هر بلوک حداکثر ۲۵۶ آدرس پراکنده و کل فهرست سقف دارد. قبلاً هر بلوک تا ۶۵۵۳۶ آدرس
  // و فهرست ISP حدود ۲۸۰۰ بلوک داشت، یعنی ده‌ها میلیون رشته در isolate و فقط ۶۰۰۰ تای آن استفاده می‌شد.
  final cap = max(cfIpsBatch * 4, 20000);
  void addBlocks() {
    if (blocks.isEmpty) return;
    // Rotate across the entire CIDR/range catalog; otherwise a capped list
    // repeatedly expands only its first ~N blocks and starves the rest.
    final start = (cursors['__block_cursor'] ?? 0) % blocks.length;
    var processed = 0;
    for (var offset = 0; offset < blocks.length; offset++) {
      if (addrs.length >= cap) break;
      final index = (start + offset) % blocks.length;
      final range = blocks[index];
      final key = 'block:$range';
      final cursor = cursors[key] ?? 0;
      final generated = _natExpandAnyCursor(range, cursor, 256);
      if (generated.$1.isNotEmpty) {
        addrs.addAll(generated.$1);
        cursors[key] = generated.$2;
      }
      processed++;
    }
    cursors['__block_cursor'] = ((start + max(1, processed)) % blocks.length).toInt();
  }
  if (nationalMode) {
    addrs.addAll(_getCfIps(batchSize: cfIpsBatch, liveRanges: liveRanges, cursors: cursors));
    addBlocks();
  } else {
    addBlocks();
    addrs.addAll(_getCfIps(batchSize: cfIpsBatch, liveRanges: liveRanges, cursors: cursors));
  }
  return {'addrs': addrs, 'cursors': cursors};
}

// RANGEGUARD: یک اسکن بازه در هر لحظه؛ _natKeep و _natEscalate روی cursors مشترک نمی‌نویسند
bool _natRangeScanBusy = false;

Future<List<String>> natRangeScanStep({
  required List<Server> known,
  int maxAddrs = 256,
  int conc = 4,
  bool Function()? stop,
  Duration budget = const Duration(minutes: 2),
}) async {
  if (_natRangeScanBusy) return const <String>[];
  _natRangeScanBusy = true;
  try {
    return await _natRangeScanStepBody(
        known: known, maxAddrs: maxAddrs, conc: conc, stop: stop, budget: budget);
  } finally {
    _natRangeScanBusy = false;
  }
}

Future<List<String>> _natRangeScanStepBody({
  required List<Server> known,
  int maxAddrs = 256,
  int conc = 4,
  bool Function()? stop,
  Duration budget = const Duration(minutes: 2),
}) async {
  // A stop request or a network-mode switch invalidates the whole scan batch.
  // Keep all shared cursors and discoveries unchanged until every phase completes.
  final modeSnapshot = nationalMode;
  bool shouldAbort() =>
      (stop?.call() ?? false) || nationalMode != modeSnapshot;
  if (!kNatIpScanOn || shouldAbort()) return const <String>[];

  var seeds = known;
  if (seeds.length < 50) {
    try {
      final hotSeeds = await natHotNext(800, fetch: false);
      if (shouldAbort()) return const <String>[];
      seeds = [...known, ...hotSeeds];
    } catch (e, stk) {
      logError(e, stk);
      if (shouldAbort()) return const <String>[];
    }
  }
  if (shouldAbort()) return const <String>[];

  // Only previously successful server IPs and exact IP endpoints from the
  // current config pool are eligible. Device addresses and public DNS servers
  // are not scan authorization and are deliberately excluded.
  final hosts = <String>{
    ...natIpMemHosts(),
    for (final server in seeds) if (server.isIp) server.host,
  }.toList(growable: false);
  final blocks = natSeedBlocks(hosts);
  // Stage the configured-range cursor; do not persist it until scan success.
  final configuredBatch = modeSnapshot
      ? _natConfiguredRangeBatch(maxAddrs)
      : (addresses: const <String>[], nextCursor: _natConfiguredRangeCursor);
  final configuredNatRanges = configuredBatch.addresses;

  // CDN refresh is unrelated to the National Net range inventory.
  unawaited(refreshCdnRanges());
  final args = <String, dynamic>{
    'cfIpsBatch': 0, // no broad CDN/third-party range sweep in automatic mode
    'blocks': blocks,
    'nationalMode': modeSnapshot,
    'liveRanges': <String>[],
    'cursors': Map<String, int>.of(_cfRangeCursors),
  };
  final gen = await compute(_genAddrsIso, args);
  if (shouldAbort()) return const <String>[];

  final generatedCursors = Map<String, int>.from(gen['cursors'] as Map);
  final addrs = <String>{
    ...configuredNatRanges,
    ...(gen['addrs'] as List).cast<String>(),
  }.toList(growable: false);
  if (addrs.isEmpty) return const <String>[];

  final from = modeSnapshot ? 0 : (natRangeCursor % addrs.length);
  final slice = addrs.skip(from).take(maxAddrs).toList();
  final nextNatRangeCursor = from + slice.length;
  final out = <String>[];
  final portList = natAutoPorts(seeds);
  final perPortCap = Duration(
      milliseconds: max(20000, budget.inMilliseconds ~/ max(1, portList.length)).toInt());
  // A monotonic shared deadline prevents each port from consuming a fresh
  // minimum budget and accidentally multiplying the requested scan duration.
  final scanClock = Stopwatch()..start();
  bool scanExpired() => scanClock.elapsed >= budget;
  for (final port in portList) {
    if (shouldAbort()) return const <String>[];
    final remainingBudget = budget - scanClock.elapsed;
    if (remainingBudget <= Duration.zero) return const <String>[];
    final portBudget = perPortCap < remainingBudget
        ? perPortCap
        : remainingBudget;
    final hits = await natScanIps(
      slice,
      port: port,
      concurrency: conc,
      want: 50,
      budget: portBudget,
      timeout: const Duration(milliseconds: 1500),
      cancelled: shouldAbort,
    );
    if (shouldAbort() || scanExpired()) return const <String>[];
    for (final hit in hits) {
      out.add('${hit.ip}|$port');
    }
  }
  if (shouldAbort() || scanExpired()) return const <String>[];

  // Commit the address and configured-range cursors only after a non-cancelled run.
  _cfRangeCursors
    ..clear()
    ..addAll(generatedCursors);
  if (!modeSnapshot) natRangeCursor = nextNatRangeCursor;
  if (modeSnapshot && configuredBatch.nextCursor != _natConfiguredRangeCursor) {
    _natConfiguredRangeCursor = configuredBatch.nextCursor;
    final persistedCursor = _natConfiguredRangeCursor;
    unawaited(() async {
      try {
        final p = await SharedPreferences.getInstance();
        await p.setInt('natConfiguredRangeCursor', persistedCursor);
      } catch (e, st) {
        logError(e, st);
      }
    }());
  }
  natTemplateSeeds = seeds.take(2).toList();
  natRandomLast = 0;
  natIpScanned += slice.length;
  return out;
}

List<String> userListUrls = [];

Future<void> userListsLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    userListUrls = (p.getString('userListUrls') ?? '')
        .split(RegExp(r'[\r\n\s]+'))
        .where((x) => x.startsWith('http'))
        .toList();
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> userListsSave(String text) async {
  userListUrls = text
      .split(RegExp(r'[\r\n\s]+'))
      .where((x) => x.startsWith('http'))
      .toList();
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString('userListUrls', userListUrls.join('\n'));
  } catch (e, stk) {
    logError(e, stk);
  }
}

// HOTCAP: کاهش از ۲ میلیون برای جلوگیری از OOM روی گوشی ضعیف
const int natHotPerSource = 80000;
const int natHotMin = 30000;
const int natHotMax = 400000;
List<Server> Function()? natExtraSource;
const Duration natHotTtl = Duration(hours: 72);
const Duration natHotFetchDeadline = Duration(seconds: 900);
bool _hotBusy = false;
DateTime? _hotFailAt;
int _hotCursor = 0;
Map<String, double> natSrcRates = {};

class _HotIdx {
  final String file;
  final List<int> offs;
  _HotIdx(this.file, this.offs);
}

_HotIdx? _hot;

const String hotVisibleDir = '/storage/emulated/0/Download/King-VPN';
String _hotPath() {
  const dir = '/data/data/com.kingvpn.king_vpn/files';
  try {
    final d = Directory(dir);
    if (!d.existsSync()) d.createSync(recursive: true);
    return '$dir/hot_cache.txt';
  } catch (_) {
    return '${Directory.systemTemp.path}/hot_cache.txt';
  }
}
// فیکس ۳: ماسک UUID/رمز در نسخه‌ای که به Download export می‌شود (فایل اصلی دست‌نخورده)
String _maskUuidsForExport(String txt) {
  var out = txt;
  out = out.replaceAllMapped(
    RegExp(r'(vless://)([0-9a-fA-F\-]{20,})@'),
    (m) => '${m[1]}***@',
  );
  out = out.replaceAllMapped(
    RegExp(r'(trojan://)([^@\s]{6,})@'),
    (m) => '${m[1]}***@',
  );
  out = out.replaceAllMapped(
    RegExp(r'(ss://)([A-Za-z0-9+/=_\-]{8,})@'),
    (m) => '${m[1]}***@',
  );
  out = out.replaceAllMapped(RegExp(r'vmess://([A-Za-z0-9+/=_\-]+)'), (m) {
    try {
      final b64 = m[1]!;
      final norm = base64.normalize(b64);
      final j = jsonDecode(utf8.decode(base64.decode(norm)));
      if (j is Map && j['id'] is String) {
        j['id'] = '***';
        return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
      }
      return m[0]!;
    } catch (_) {
      return m[0]!;
    }
  });
  return out;
}

Future<void> hotExportToDownload() async {
  try {
    final src = File(_hotPath());
    if (!src.existsSync()) return;
    // Broad storage access is requested only for this explicit public Download export.
    if (!await hotStorageAllow()) return;
    final v = Directory(hotVisibleDir);
    if (!v.existsSync()) v.createSync(recursive: true);
    final ts = DateTime.now().millisecondsSinceEpoch;
    final dst = File('$hotVisibleDir/hot_configs_$ts.txt');
    try {
      final raw = await src.readAsString();
      final masked = _maskUuidsForExport(raw);
      await dst.writeAsString(masked, flush: true);
    } catch (e) {
      // فیکس ۳: اگر ماسک شکست خورد، نسخه‌ی بدون ماسک نوشته نمی‌شود (نشت UUID ممنوع)
      dbg('hotExport: ماسک ناموفق؛ خروجی نوشته نشد: $e');
      return;
    }
    try {
      final all = v.listSync()
          .whereType<File>()
          .where((f) => f.path.contains('hot_configs_'))
          .toList()
        ..sort((a, b) {
          try { return b.statSync().modified.compareTo(a.statSync().modified); }
          catch (_) { return 0; }
        });
      for (var i = 3; i < all.length; i++) {
        try { all[i].deleteSync(); } catch (e, st) { logError(e, st); }
      }
    } catch (e, st) { logError(e, st); }
  } catch (e) {
    dbg('hotExport ignored: $e');
  }
}

List<String> natHotUrls() {
  final seen = <String>{};
  return [
    for (final u in [...userListUrls, ...listUrls])
      if (u.startsWith('http') && seen.add(u)) u
  ];
}

// فیکس ۱۱: split خط‌ها برای بدنه‌ی بزرگ لیست (top-level تا با compute کار کند)
List<String> _hotSplitIso(String body) => body.split(RegExp(r'[\r\n]+'));

Future<List<String>> _hotFetchOne(String u) async {
  final out = <String>[];
  try {
    final r = await getListMirror(u);
    if (r.statusCode != 200) return out;
    var body = r.body.trim();
    if (body.contains('<html') || body.contains('<!DOCTYPE')) {
      body = _linkRe
          .allMatches(body.replaceAll('&amp;', '&'))
          .map((m) => m.group(0)!)
          .join('\n');
    }
    if (!body.contains('://')) {
      if (!RegExp(r'^[A-Za-z0-9+/=_\-\s]+$').hasMatch(body)) return out;
      try {
        body = utf8.decode(
            base64.decode(base64.normalize(body.replaceAll(RegExp(r'\s'), ''))),
            allowMalformed: true);
      } catch (jex, jstk) { errJournalAdd(jex, st: jstk);
        return out;
      }
    }
    // فیکس ۱۱: split روی رشته‌ی چند مگابایتی در isolate انجام می‌شود
    final lines = await compute(_hotSplitIso, body);
    for (final l in lines) {
      if (out.length >= natHotPerSource) break;
      final t = l.trim();
      if (!t.contains('://') || t.contains('[email') || t.contains('protected]')) {
        continue;
      }
      out.add('$u\t$t');
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  return out;
}

Future<void>? _hotEnsureFuture;

Future<void> natHotEnsure({bool force = false}) async {
  final active = _hotEnsureFuture;
  if (active != null) {
    await active;
    return;
  }
  final task = _natHotEnsureImpl(force: force);
  _hotEnsureFuture = task;
  try {
    await task;
  } finally {
    if (identical(_hotEnsureFuture, task)) _hotEnsureFuture = null;
  }
}

Future<void> _natHotEnsureImpl({bool force = false}) async {
  final f = File(_hotPath());
  try {
    final exists = f.existsSync() && f.lengthSync() > 0;
    final age = f.existsSync()
        ? DateTime.now().difference(f.lastModifiedSync())
        : const Duration(days: 365);
    if (!force && exists && age < natHotTtl) return;
    if (!force && _hotFailAt != null &&
        DateTime.now().difference(_hotFailAt!) < const Duration(minutes: 30)) return;
    _hotBusy = true;
    final urls = natHotUrls();
    final dir = '/data/data/com.kingvpn.king_vpn/files';
    final parts = [for (var i = 0; i < urls.length; i++) '$dir/hot_part_$i.txt'];
    final extraPath = '$dir/hot_part_extra.txt';
    final sw = Stopwatch()..start();
    try {
      await pool<int>([for (var i = 0; i < urls.length; i++) i], fetchWorkers,
          (i) async {
        if (sw.elapsed > natHotFetchDeadline) return;
        final lines = await _hotFetchOne(urls[i]);
        if (lines.isEmpty) return;
        await File(parts[i]).writeAsString(lines.join('\n'), flush: true);
      });
      final extraSrc = natExtraSource?.call() ?? const <Server>[];
      if (extraSrc.isNotEmpty) {
        final ex = [
          for (final sv in extraSrc)
            if (sv.link.contains('://')) 'online\t${sv.link}'
        ];
        await File(extraPath).writeAsString(ex.join('\n'), flush: true);
      }
      final order = natStableSorted<int>(
          [for (var i = 0; i < urls.length; i++) i],
          (a, b) => (natSrcRates[urls[b]] ?? 0.3)
              .compareTo(natSrcRates[urls[a]] ?? 0.3));
      final mixed = order;
      final newPath = '${_hotPath()}.new';
      final offs = <int>[0];
      var pos = 0;
      final sink = File(newPath).openWrite();
      try {
        var full = false;
        final seenKeys = <String>{};
        final mergeFrom = <String>[
          if (File(extraPath).existsSync()) extraPath,
          for (final i in mixed) parts[i],
        ];
        for (final pth in mergeFrom) {
          if (full) break;
          final pf = File(pth);
          if (!pf.existsSync()) continue;
          await for (final line in pf
              .openRead()
              .transform(utf8.decoder)
              .transform(const LineSplitter())) {
            if (line.isEmpty) continue;
            final tab = line.indexOf('\t');
            final cfg = tab >= 0 ? line.substring(tab + 1) : line;
            if (!seenKeys.add(cfg)) continue;
            final b = utf8.encode(line);
            sink.add(b);
            sink.add(const [10]);
            pos += b.length + 1;
            offs.add(pos);
            if (offs.length - 1 >= natHotMax) {
              full = true;
              break;
            }
          }
        }
      } finally {
        await sink.close();
      }
      final total = offs.length - 1;
      final oldIdx = await _hotLoad();
      final oldTotal = oldIdx == null ? 0 : oldIdx.offs.length - 1;
      if (total > 0 && oldTotal > 0 && total < oldTotal ~/ 2) {
        dbg('پوشه‌ی منابع تازه: ساخت جدید فقط $total کانفیگ داشت (قبلی $oldTotal)؛ پوشه‌ی قبلی نگه داشته شد');
        _hotFailAt = DateTime.now();
        try {
          await File(newPath).delete();
        } catch (e) { errJournalAdd(e, kind: 'SILENT-FILE'); }
      } else if (total > 0) {
        _hotFailAt = null;
        await File(newPath).rename(_hotPath());
        _hot = _HotIdx(_hotPath(), offs);
        _hotCursor = 0;
        if (total < natHotMin) {
          dbg('پوشه‌ی منابع تازه: $total کانفیگ (کمتر از $natHotMin)');
        }
      } else {
        _hotFailAt = DateTime.now();
        try {
          await File(newPath).delete();
        } catch (e) { errJournalAdd(e, kind: 'SILENT-FILE'); }
      }
    } finally {
      for (final p in [...parts, extraPath]) {
        try {
          await File(p).delete();
        } catch (e) { errJournalAdd(e, kind: 'SILENT-FILE'); }
      }
    }
  } catch (e) {
    _hotFailAt = DateTime.now();
    logError(e);
  } finally {
    _hotBusy = false;
  }
}

bool natHotReady() {
  try {
    final f = File(_hotPath());
    return f.existsSync() && f.lengthSync() > 0;
  } catch (jex, jstk) { errJournalAdd(jex, st: jstk);
    return false;
  }
}

// فیکس ۴: ساخت جدول offset خط‌ها برای فایل‌های بزرگ (> 512KB) در isolate انجام می‌شود
// تا حلقه‌ی بایت‌به‌بایت روی چند مگابایت ترد UI را نگیرد. منطق offs عیناً همان است.
Future<List<int>> _hotBuildOffsets(String path) =>
    compute(_hotOffsetsIso, path);

Future<List<int>> _hotOffsetsIso(String path) async {
  final offs = <int>[0];
  var pos = 0;
  await for (final chunk in File(path).openRead()) {
    for (var i = 0; i < chunk.length; i++) {
      if (chunk[i] == 10) offs.add(pos + i + 1);
    }
    pos += chunk.length;
  }
  if (offs.last != pos) offs.add(pos);
  return offs;
}

Future<_HotIdx?> _hotLoad() async {
  final cur = _hot;
  if (cur != null) return cur;
  final f = File(_hotPath());
  try {
    if (!f.existsSync() || f.lengthSync() == 0) return null;
    List<int> offs;
    if (f.lengthSync() > 512 * 1024) {
      offs = await _hotBuildOffsets(f.path);
    } else {
      offs = <int>[0];
      var pos = 0;
      await for (final chunk in f.openRead()) {
        for (var i = 0; i < chunk.length; i++) {
          if (chunk[i] == 10) offs.add(pos + i + 1);
        }
        pos += chunk.length;
      }
      if (offs.last != pos) offs.add(pos);
    }
    _hot = _HotIdx(f.path, offs);
    _hotCursor = 0;
    return _hot;
  } catch (e, stk) {
    logError(e, stk);
    return null;
  }
}

Future<List<Server>> natHotNext(int n,
    {bool fetch = true, bool retried = false}) async {
  try {
    if (fetch) unawaited(natHotEnsure());
    final h = await _hotLoad();
    if (h == null) return const [];
    final lines = h.offs.length - 1;
    if (lines <= 0) return const [];
    final out = <Server>[];
    final raf = await File(h.file).open();
    try {
      // HOTSTALE: طول handle باز را با ایندکس بسنج؛ handle به inode ثابت است، پس
      // اگر فایل وسط rename عوض شده باشد، این مقایسه ناهم‌خوانی را می‌گیرد
      if (await raf.length() != h.offs.last) {
        _hot = null; // ایندکس قدیمی را دور بریز
        if (retried) return const [];
        return natHotNext(n, fetch: false, retried: true);
      }
      var read = 0;
      while (out.length < n && read < lines) {
        var start = _hotCursor;
        if (start >= lines) start = 0;
        final take = min(min(n - out.length, lines - start), lines - read);
        final from = h.offs[start];
        final to = h.offs[start + take];
        await raf.setPosition(from);
        final bytes = await raf.read(to - from);
        final text = utf8.decode(bytes, allowMalformed: true);
        for (final e in text.split('\n')) {
          final i = e.indexOf('\t');
          if (i < 0) continue;
          final s = Server.parse(e.substring(i + 1));
          if (s != null) {
            s.src = e.substring(0, i);
            out.add(s);
          }
        }
        read += take;
        _hotCursor = (start + take) % lines;
      }
    } finally {
      await raf.close();
    }
    return out;
  } catch (e, stk) {
    logError(e, stk);
    return const [];
  }
}

const String kNatMemKey = 'nat_last_success';

Future<void> natRememberSuccess(Server s) async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(
        kNatMemKey,
        jsonEncode({
          'link': s.link,
          'natLevel': natLevel,
          'offlineOnly': offlineOnly,
          'indestructibleMode': indestructibleMode,
        }));
  } catch (e, st) {
    logError(e, st);
  }
}

Future<void> natMemLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    final raw = p.getString(kNatMemKey);
    if (raw == null) return null;
    final m = jsonDecode(raw) as Map<String, dynamic>;
    natLevel = (m['natLevel'] as int?) ?? natLevel;
    offlineOnly = (m['offlineOnly'] as bool?) ?? offlineOnly;
  } catch (e, st) {
    logError(e, st);
  }
}


Future<bool> hotStorageAllow() async {
  try {
    final st = Permission.manageExternalStorage;
    if (await st.isGranted) return true;
    return (await st.request()).isGranted;
  } catch (e) {
    logError(e);
    return false;
  }
}

// Internal cache is app-private; building it must not request all-files access.
Future<void> hotAutoFill() async {
  await natHotEnsure();
}
Future<void> hotAutoStart() async {
  try {
    WidgetsBinding.instance.addObserver(HotResumeWatcher());
  } catch (e) {
    logError(e);
  }
  await hotAutoFill();
}
class HotResumeWatcher extends WidgetsBindingObserver {
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) unawaited(hotAutoFill());
  }
}

// SNICF: آیا این host یک IP متعلق به کلودفلر است؟
// بازه‌های اصلی کلودفلر: 104.16.0.0/12، 104.24.0.0/14، 162.158.0.0/15، 172.64.0.0/13
bool _isCfIp(String host) {
  final ip = InternetAddress.tryParse(host);
  if (ip == null || ip.type != InternetAddressType.IPv4) return false;
  final b = ip.rawAddress;
  int v(int i) => b[i];
  bool inRange(int a, int bb, int prefix) {
    final mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
    final x = (v(0) << 24) | (v(1) << 16) | (v(2) << 8) | v(3);
    final y = (a << 24) | (bb << 16);
    return (x & mask) == (y & mask);
  }
  return inRange(104, 16, 12) || inRange(104, 24, 14) ||
      inRange(162, 158, 15) || inRange(172, 64, 13);
}

// MUXWORKER: Worker کلودفلر فقط VLESS با دستور TCP (1) را می‌پذیرد؛ mux (دستور 3) را رد می‌کند.
// برای آدرس‌های workers.dev/pages.dev mux باید خاموش باشد.
bool _isWorkerOutbound(Map o) {
  try {
    final st = o['settings'];
    if (st is! Map) return false;
    final vn = st['vnext'];
    if (vn is! List || vn.isEmpty) return false;
    final addr = ((vn.first as Map)['address'] ?? '').toString().toLowerCase();
    return addr.endsWith('workers.dev') || addr.endsWith('pages.dev');
  } catch (_) {
    return false;
  }
}
).hasMatch(value) ||
      !_natDiscoveredAlpnKeys.add(value)) {
    return false;
  }
  _natDiscoveredAlpns.add(value);
  return true;
}

// Deterministic mixed-radix traversal replaces probabilistic sampling. Every
// currently-defined parameter tuple is visited at most once per domain version;
// calls resume from the previous cursor and stop only at true key-space exhaustion.
BigInt _natGrowCursor = BigInt.zero;
BigInt _natGrowOffset = BigInt.zero;
String _natGrowDomainKey = '';
BigInt _natGrowTotal = BigInt.zero;
BigInt _natGrowStride = BigInt.zero;
final Set<String> _natGrowKnownCleanKeys = <String>{};
final Set<String> _natGrowKnownDnsKeys = <String>{};
final Set<String> _natGrowKnownSniKeys = <String>{...natFrontSnis};
final Set<int> _natGrowKnownPortKeys = <int>{..._natStrategyPorts};
final List<_NatSpec> _natGrowPendingDiscoverySpecs = <_NatSpec>[];
final Set<String> _natPendingDiscoverySignatures = <String>{};
int _natGrowPendingDiscoveryCursor = 0;

void _natQueueDiscovery(_NatSpec spec) {
  final signature = _natSig(spec);
  if (_natGeneratedSignatures.contains(signature) ||
      !_natPendingDiscoverySignatures.add(signature)) {
    return;
  }
  _natGrowPendingDiscoverySpecs.add(spec);
}

int natGrow(int n) {
  if (n <= 0) return 0;

  const fps = <String>[
    'chrome', 'firefox', 'randomized', 'ios', 'android', 'safari', 'edge',
    'random', 'qq', '360', 'hellogolang', 'hellochrome', 'hellofirefox',
    'hellosafari', 'helloios', 'helloandroid', 'helloedge', 'hello360',
    'helloqq', 'hellorandomized', 'hellorandomizedalpn',
    'hellorandomizednoalpn',
  ];
  const alpns = <String?>[null, 'h2', 'http/1.1', 'h2,http/1.1'];
  const dnsQueryStrategies = <String?>[null, 'UseIP', 'UseIPv4', 'UseIPv6'];
  // Every named profile supported by Config Forgery is reachable through the
  // same resumable DPI matrix; profiles are applied by the real config adapter.
  const trafficProfiles = <String?>[
    null, 'tls-chrome', 'tls-firefox', 'tls-safari', 'tls-edge',
    'hello-golang', 'hello-chrome', 'hello-firefox', 'hello-safari',
    'hello-ios', 'hello-android', 'hello-edge', 'hello-360', 'hello-qq',
    'hello-randomized', 'hello-randomized-alpn',
    'hello-randomized-noalpn', 'randomized-noalpn',
    'tls-android', 'tls-ios', 'tls-randomized', 'fp-random', 'fp-qq',
    'fp-360', 'alpn-h2', 'alpn-http11', 'alpn-modern',
    'fragment-small', 'fragment-medium', 'fragment-tiny',
    'fragment-multi-packet', 'fragment-20-50', 'fragment-slow',
    'fragment-coarse', 'fragment-1-2-packets', 'fp-chrome-fragment',
    'fp-firefox-fragment-tiny', 'fp-randomized-fragment-medium',
    'fp-ios-fragment', 'alpn-h2-fragment', 'fp-chrome-alpn-modern',
    'doh-cloudflare', 'doh-google', 'doh-quad9', 'doh-cloudflare-fragment',
  ];

  // Snapshot mutable discovery inputs for a stable traversal domain. A changed
  // DNS/SNI/port domain starts a new pass; signatures still prevent duplicates.
  final dnsPool = <String>{
    ..._natDnsList,
    ...dnsxBestCache.where((value) => value.trim().isNotEmpty),
    ..._natDiscoveredDnsResolvers,
  }.toList(growable: false)..sort();
  // Canonicalize discovery order and collapse duplicate IP:port observations.
  // A reordered pool must not restart an already exhausted traversal.
  final cleanByKey = <String, dynamic>{};
  for (final entry in <CleanIp>[
    ...cleanIps,
    ..._natDiscoveredCleanIps.values,
  ]) {
    cleanByKey.putIfAbsent(_natCleanEndpointKey(entry.ip, entry.port), () => entry);
  }
  final cleanKeys = cleanByKey.keys.toList()..sort();
  final cleanPool = <dynamic>[
    for (final key in cleanKeys) cleanByKey[key],
  ];
  final cleanPoolKey = cleanPool
      .map((entry) => <Object>[entry.ip, entry.port])
      .toList(growable: false);
  final newCleanIndexes = <int>[
    for (var i = 0; i < cleanKeys.length; i++)
      if (!_natGrowKnownCleanKeys.contains(cleanKeys[i])) i,
  ];
  final newDnsIndexes = <int>[
    for (var i = 0; i < dnsPool.length; i++)
      if (!_natGrowKnownDnsKeys.contains(dnsPool[i])) i,
  ];
  final sniPool = List<String>.of(natFrontSnis);
  final sniKeys = sniPool.map((value) => value.toLowerCase()).toSet();
  final newSniIndexes = <int>[
    for (var i = 0; i < sniPool.length; i++)
      if (!_natGrowKnownSniKeys.contains(sniPool[i].toLowerCase())) i,
  ];
  final sniCount = sniPool.length;
  final portPool = List<int>.of(_natStrategyPorts);
  final newPortIndexes = <int>[
    for (var i = 0; i < portPool.length; i++)
      if (!_natGrowKnownPortKeys.contains(portPool[i])) i,
  ];
  final portCount = portPool.length;
  final fragCount = _natFrags.length;
  final domainKey = jsonEncode(<Object>[
    trafficProfiles, fps, alpns, _natFrags, dnsPool, dnsQueryStrategies,
    cleanPoolKey, sniPool, portPool, 1, 86400,
  ]);
  final domainChanged = domainKey != _natGrowDomainKey;
  final hadPreviousDomain = _natGrowDomainKey.isNotEmpty;
  if (domainChanged) {
    _natGrowCursor = BigInt.zero;
    _natGrowOffset = BigInt.zero;
    // Invalidate the cached permutation whenever discovery changes the domain.
    _natGrowTotal = BigInt.zero;
    _natGrowStride = BigInt.zero;
    if (_natGrowPendingDiscoveryCursor > 0) {
      _natGrowPendingDiscoverySpecs.removeRange(0, _natGrowPendingDiscoveryCursor);
      _natGrowPendingDiscoveryCursor = 0;
    }
    _natGrowPendingDiscoverySpecs.removeWhere((spec) =>
        (spec.cleanIp != null &&
            !cleanPool.any((entry) =>
                entry.ip == spec.cleanIp && entry.port == spec.cleanPort)) ||
        (spec.doh != null && !dnsPool.contains(spec.doh)));
    _natGrowPendingDiscoveryCursor = 0;
    _natPendingDiscoverySignatures
      ..clear()
      ..addAll(_natGrowPendingDiscoverySpecs.map(_natSig));
    for (final index in newCleanIndexes) {
      final entry = cleanPool[index];
      _natQueueDiscovery(_natMk(
        clean: true,
        cleanIdx: index,
        cleanIp: entry.ip,
        cleanPort: entry.port,
      ));
    }
    for (final index in newDnsIndexes) {
      _natQueueDiscovery(_natMk(doh: dnsPool[index]));
    }
    // A port enters this axis only after a successful scanner observation.
    // Append-only indices keep all previously generated specs stable.
    for (final index in newPortIndexes) {
      _natQueueDiscovery(_natMk(port: true, portIdx: index));
      for (final resolver in dnsPool) {
        _natQueueDiscovery(
          _natMk(port: true, portIdx: index, doh: resolver),
        );
      }
      for (var cleanIndex = 0; cleanIndex < cleanPool.length; cleanIndex++) {
        final entry = cleanPool[cleanIndex];
        _natQueueDiscovery(_natMk(
          port: true,
          portIdx: index,
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
        ));
      }
      for (var sniIndex = 0; sniIndex < sniPool.length; sniIndex++) {
        _natQueueDiscovery(
          _natMk(port: true, portIdx: index, sniSwap: sniIndex),
        );
      }
    }
    // Newly verified SNI values enter the live matrix immediately, not only
    // after the full Cartesian cursor eventually reaches the SNI axis. Keep
    // this queue linear in the discovered values; the exhaustive product below
    // still covers every cross-dimension combination without eager explosion.
    for (final index in newSniIndexes) {
      _natQueueDiscovery(_natMk(sniSwap: index));
      for (var fragmentIndex = 0;
          fragmentIndex < fragCount;
          fragmentIndex++) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, frag: fragmentIndex),
        );
      }
      for (final fingerprint in fps) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, fp: fingerprint),
        );
      }
      for (final alpn in alpns.skip(1)) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, alpn: alpn),
        );
      }
      for (final resolver in dnsPool) {
        _natQueueDiscovery(
          _natMk(sniSwap: index, doh: resolver),
        );
      }
      for (var cleanIndex = 0; cleanIndex < cleanPool.length; cleanIndex++) {
        final entry = cleanPool[cleanIndex];
        _natQueueDiscovery(_natMk(
          sniSwap: index,
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
        ));
      }
    }
    // Materialize the newly discovered clean-IP × resolver pairs immediately.
    // This avoids waiting for a full Cartesian traversal to reach the new axes.
    for (final cleanIndex in newCleanIndexes) {
      final entry = cleanPool[cleanIndex];
      for (final resolver in dnsPool) {
        _natQueueDiscovery(_natMk(
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
          doh: resolver,
        ));
      }
    }
    for (final dnsIndex in newDnsIndexes) {
      final resolver = dnsPool[dnsIndex];
      for (var cleanIndex = 0; cleanIndex < cleanPool.length; cleanIndex++) {
        final entry = cleanPool[cleanIndex];
        _natQueueDiscovery(_natMk(
          clean: true,
          cleanIdx: cleanIndex,
          cleanIp: entry.ip,
          cleanPort: entry.port,
          doh: resolver,
        ));
      }
    }
  }

  // Include every existing strategy family in the resumable product space.
  // Values are deliberately protocol-neutral here; the per-server capability
  // gate decides whether a generated tuple can be applied to a given endpoint.
  const muxValues = <int>[0, 2, 4, 8, 16];
  const edValues = <int>[0, 512, 1024, 4096];
  const mssValues = <int>[0, 1200, 1280, 1360, 1400];
  final radices = <int>[
    // Explicit no-op slots are essential: the generated matrix must include
    // clean TLS and transport profiles, not force a fingerprint/fragment
    // onto every tuple. Those baseline combinations are valid strategies too.
    fragCount + 1, // no fragmentation, or one fragment profile
    fps.length + 1, // no fingerprint, or one ClientHello fingerprint
    trafficProfiles.length,
    muxValues.length,
    _natNoises.length + 1,
    edValues.length,
    mssValues.length,
    2, // TCP_NODELAY
    2, // alternate endpoint
    2, // SNI = Host
    alpns.length,
    portCount + 1,
    cleanPoolKey.length + 1, // no clean-IP override, or any discovered clean-IP slot
    dnsPool.length + 1, // no DoH override, or one resolver
    dnsQueryStrategies.length, // independent root-level Xray DNS query policy
    2, // IPv4 preference
    2, // TCP Fast Open
    86401, // no override, or every Xray-valid TCP keep-alive interval (1..86400s)
    sniCount + 1, // no SNI swap, or one discovered SNI
  ];
  var total = BigInt.one;
  for (final radix in radices) {
    if (radix <= 0) return 0;
    total *= BigInt.from(radix);
  }

  // Permute the exhaustive mixed-radix space instead of walking it in
  // lexicographic order. Cache the coprime stride for this exact domain: the
  // generator is called repeatedly while a server's strategy ladder advances,
  // so recomputing a large BigInt GCD on every batch wastes CPU.
  if (_natGrowTotal != total || _natGrowStride <= BigInt.zero) {
    var keepAxisStride = BigInt.one;
    for (final radix in radices.take(17)) {
      keepAxisStride *= BigInt.from(radix);
    }
    var stride = keepAxisStride * BigInt.from(2) + BigInt.one;
    BigInt gcd(BigInt a, BigInt b) {
      while (b != BigInt.zero) {
        final remainder = a % b;
        a = b;
        b = remainder;
      }
      return a.abs();
    }
    while (gcd(stride, total) != BigInt.one) {
      stride += BigInt.one;
    }
    _natGrowTotal = total;
    _natGrowStride = stride;
  }
  final stride = _natGrowStride;
  if (domainChanged) {
    if (hadPreviousDomain && newCleanIndexes.isEmpty && newDnsIndexes.isEmpty && newSniIndexes.isEmpty) {
      // A removal-only refresh creates no new tuples. Do not rescan the old
      // Cartesian space just to rediscover signatures already in the registry.
      _natGrowCursor = total;
    } else {
      var targetValue = BigInt.zero;
      var cleanPlace = BigInt.one;
      for (var axis = 0; axis < 12; axis++) {
        cleanPlace *= BigInt.from(radices[axis]);
      }
      if (newCleanIndexes.isNotEmpty) {
        targetValue += cleanPlace * BigInt.from(newCleanIndexes.first + 1);
      }
      final dnsPlace = cleanPlace * BigInt.from(radices[12]);
      if (newDnsIndexes.isNotEmpty) {
        targetValue += dnsPlace * BigInt.from(newDnsIndexes.first + 1);
      }
      // SNI is the final mixed-radix axis; prioritize newly discovered values.
      var sniPlace = BigInt.one;
      for (final radix in radices.take(18)) {
        sniPlace *= BigInt.from(radix);
      }
      if (newSniIndexes.isNotEmpty) {
        targetValue += sniPlace * BigInt.from(newSniIndexes.first + 1);
      }
      if (targetValue > BigInt.zero) {
        BigInt modInverse(BigInt value, BigInt modulus) {
          var t = BigInt.zero;
          var nextT = BigInt.one;
          var r = modulus;
          var nextR = value % modulus;
          while (nextR != BigInt.zero) {
            final quotient = r ~/ nextR;
            final tempT = t - quotient * nextT;
            t = nextT;
            nextT = tempT;
            final tempR = r - quotient * nextR;
            r = nextR;
            nextR = tempR;
          }
          if (r != BigInt.one) {
            throw StateError('DPI traversal stride is not invertible for this domain');
          }
          return ((t % modulus) + modulus) % modulus;
        }
        _natGrowOffset = (targetValue * modInverse(stride, total)) % total;
      }
    }
    _natGrowDomainKey = domainKey;
    // Keep the discovery ledger aligned with the live verified pools. If an
    // IP:port or resolver expires and is later rediscovered, it is a fresh
    // observation and must re-enter the generator instead of being suppressed
    // forever by a stale "seen" key.
    _natGrowKnownCleanKeys
      ..retainAll(cleanKeys)
      ..addAll(cleanKeys);
    _natGrowKnownDnsKeys
      ..retainAll(dnsPool)
      ..addAll(dnsPool);
    _natGrowKnownSniKeys
      ..retainAll(sniKeys)
      ..addAll(sniKeys);
    _natGrowKnownPortKeys
      ..retainAll(portPool.toSet())
      ..addAll(portPool);
  }

  var added = 0;
  while (added < n &&
      _natGrowPendingDiscoveryCursor < _natGrowPendingDiscoverySpecs.length) {
    final spec = _natGrowPendingDiscoverySpecs[_natGrowPendingDiscoveryCursor++];
    final signature = _natSig(spec);
    _natPendingDiscoverySignatures.remove(signature);
    if (!_natGeneratedSignatures.add(signature)) continue;
    _natSpecs.add(spec);
    added++;
  }
  if (_natGrowPendingDiscoveryCursor >= _natGrowPendingDiscoverySpecs.length) {
    _natGrowPendingDiscoverySpecs.clear();
    _natPendingDiscoverySignatures.clear();
    _natGrowPendingDiscoveryCursor = 0;
  }
  if (_natGrowPendingDiscoverySpecs.isNotEmpty || added >= n) {
    if (added > 0) {
      _natNamesC = null;
      _natGenRankKey = '';
    }
    return added;
  }

  while (added < n && _natGrowCursor < total) {
    var value = ((_natGrowCursor + _natGrowOffset) * stride) % total;
    _natGrowCursor += BigInt.one;
    int digit(int radix) {
      final base = BigInt.from(radix);
      final result = (value % base).toInt();
      value ~/= base;
      return result;
    }

    final fragIndex = digit(fragCount + 1);
    final fpIndex = digit(fps.length + 1);
    final trafficProfileIndex = digit(trafficProfiles.length);
    final muxIndex = digit(muxValues.length);
    final noiseIndex = digit(_natNoises.length + 1);
    final edIndex = digit(edValues.length);
    final mssIndex = digit(mssValues.length);
    final nodelay = digit(2) == 1;
    final other = digit(2) == 1;
    final sniHost = digit(2) == 1;
    final alpnIndex = digit(alpns.length);
    final portIndex = digit(portCount + 1);
    final cleanIndex = digit(cleanPoolKey.length + 1);
    final dnsIndex = digit(dnsPool.length + 1);
    final dnsQueryStrategyIndex = digit(dnsQueryStrategies.length);
    final v4 = digit(2) == 1;
    final tfo = digit(2) == 1;
    final keepIndex = digit(86401);
    final sniIndex = digit(sniCount + 1);

    final spec = _natMk(
      fp: fpIndex == 0 ? null : fps[fpIndex - 1],
      alpn: alpns[alpnIndex],
      frag: fragIndex == 0 ? null : fragIndex - 1,
      noise: noiseIndex != 0,
      noiseK: noiseIndex == 0 ? 0 : noiseIndex - 1,
      mux: muxIndex != 0,
      muxN: muxValues[muxIndex],
      ed: edIndex != 0,
      edN: edIndex == 0 ? null : edValues[edIndex],
      mss: mssIndex == 0 ? null : mssValues[mssIndex],
      nodelay: nodelay,
      other: other,
      sniHost: sniHost,
      port: portIndex != 0,
      portIdx: portIndex == 0 ? null : portIndex - 1,
      clean: cleanIndex != 0,
      cleanIdx: cleanIndex == 0 ? null : cleanIndex - 1,
      cleanIp: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].ip,
      cleanPort: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].port,
      doh: dnsIndex == 0 ? null : dnsPool[dnsIndex - 1],
      queryStrategy: dnsQueryStrategies[dnsQueryStrategyIndex],
      v4: v4,
      tfo: tfo,
      keep: keepIndex == 0 ? null : keepIndex,
      sniSwap: sniIndex == 0 ? null : sniIndex - 1,
      trafficProfile: trafficProfiles[trafficProfileIndex],
    );
    if (!_natGeneratedSignatures.add(_natSig(spec))) continue;
    _natSpecs.add(spec);
    added++;
  }

  if (added > 0) {
    _natNamesC = null;
    _natGenRankKey = '';
  }
  return added;
}

List<String>? _natNamesC;
List<String> get _natVarNames =>
    _natNamesC ??= [for (final x in _natSpecs) x.name];

const List<String> _natTestUrls = [
  'http://cp.cloudflare.com/generate_204',
  'http://www.msftconnecttest.com/connecttest.txt',
  'http://connectivitycheck.gstatic.com/generate_204',
  'http://clients3.google.com/generate_204',
  'http://www.google.com/generate_204',
  'http://detectportal.firefox.com/success.txt',
  'http://captive.apple.com/hotspot-detect.html',
  'http://www.apple.com/library/test/success.html',
  'http://edge-http.microsoft.com/captiveportal/generate_204',
  'http://play.googleapis.com/generate_204',
  'http://www.gstatic.com/generate_204',
  'http://nmcheck.gnome.org/check_network_status.txt',
  'http://connectivity-check.ubuntu.com/',
  'http://www.cloudflare.com/cdn-cgi/trace',
  'http://neverssl.com/',
  'http://example.com/',
  'https://cp.cloudflare.com/generate_204',
  'https://www.google.com/generate_204',
  'https://www.youtube.com/generate_204',
  'https://one.one.one.one/',
  'https://dns.google/',
  'https://www.bing.com/',
  'https://www.wikipedia.org/',
  'https://www.cloudflare.com/cdn-cgi/trace',
];

String? _natUrlFor(int code, String? url) {
  final i = code ~/ _natCodeBase;
  if (i == 0) return url;
  if (nationalMode) {
    // NATDOMESTIC: در نت ملی یکی در میان مقصد داخلی (فرد) و جهانی (زوج).
    // FIXNATURL: قبلاً برای i زوج همیشه (i-1)%8 (اندیس فرد) انتخاب می‌شد، پس نیمی از
    // مقصدهای جهانی (cp.cloudflare، one.one.one.one، dns.google، wikipedia) هرگز تست نمی‌شدند.
    if (i % 2 == 1) {
      final d = _tunnelTestUrlsNational;
      return d[(i ~/ 2) % d.length];
    }
    return _natTestUrls[(i ~/ 2 - 1) % _natTestUrls.length];
  }
  return _natTestUrls[(i - 1) % _natTestUrls.length];
}

// V7-PORT: priority-ordered list for port hopping, tuned for Iranian operators.
// 443 (default HTTPS), 80 (plain HTTP often passes when 443 is throttled),
// then alternate CDN ports that Cloudflare accepts (8443, 2053, 2083, 2087, 2096).
// CDN classification remains restricted to known CDN-friendly ports.
const List<int> _natCfPorts = [443, 80, 8443, 2053, 2083, 2087, 2096];

// The matrix's independent port axis is append-only and can grow from real
// successful TCP observations without changing CDN capability classification.
final List<int> _natStrategyPorts = [443, 80, 8443, 2053, 2083, 2087, 2096];
final Set<int> _natStrategyPortKeys = <int>{443, 80, 8443, 2053, 2083, 2087, 2096};

/// Register a port only after the scanner has observed a successful TCP
/// connection. This keeps the matrix port axis open-ended without inventing ports.
bool natRegisterDiscoveredPort(int port) {
  if (port < 1 || port > 65535 || !_natStrategyPortKeys.add(port)) return false;
  _natStrategyPorts.add(port);
  return true;
}
const Set<String> _natCdnNets = {
  'ws', 'grpc', 'httpupgrade', 'xhttp', 'splithttp', 'h2'
};
int _natRot = 0;

final Map<String, String> _natPick = {};

String _natPickOf(String k, bool reuse, String Function() gen) {
  if (reuse) {
    final old = _natPick[k];
    if (old != null) return old;
  }
  final v = gen();
  if (_natPick.length > 3000) _natPick.remove(_natPick.keys.first);
  _natPick[k] = v;
  return v;
}

int _natNextPort(Server s) {
  // V7-PORT: strict priority walk over _natCfPorts. Starting from the port
  // right after the server's current port, walk the list once and return
  // the first port that is different.
  final idx = _natCfPorts.indexOf(s.port);
  final start = idx < 0 ? 0 : (idx + 1) % _natCfPorts.length;
  for (var k = 0; k < _natCfPorts.length; k++) {
    final cand = _natCfPorts[(start + k) % _natCfPorts.length];
    if (cand != s.port) return cand;
  }
  return 443;
}

bool _natIsSecure(Server s) {
  final l = s.link.toLowerCase();
  if (l.startsWith('ss://')) return false;
  return s.tls || s.reality || l.contains('security=tls') || l.contains('"tls":"tls"');
}

class _NatFacts {
  final bool sec,
      ss,
      hasOther,
      reality,
      isIp,
      cdnLike,
      cdnNet,
      cfPort,
      ws,
      httpUpgrade,
      xh,
      grpc,
      vmess,
      muxProtocol,
      tcpTransport,
      hasClean,
      workerHost,
      httpHeaderTransport;
  final int port;
  _NatFacts(Server s)
      : sec = _natIsSecure(s),
        ss = s.link.toLowerCase().startsWith('ss://'),
        hasOther = s.ipLink != null && s.ipLink != s.link,
        reality = s.reality,
        isIp = s.isIp,
        cdnLike = s.cdn, // A WebSocket transport alone does not prove a CDN endpoint.
        cdnNet = _natCdnNets.contains(s.net),
        cfPort = _natCfPorts.contains(s.port),
        ws = s.net.toLowerCase() == 'ws',
        httpUpgrade = s.net.toLowerCase() == 'httpupgrade',
        xh = s.net == 'xhttp' || s.net == 'splithttp',
        grpc = s.net == 'grpc',
        vmess = s.link.toLowerCase().startsWith('vmess://'),
        // Xray Mux/XUDP is supported for VLESS and VMess outbounds only.
        muxProtocol = s.link.toLowerCase().startsWith('vless://') ||
            s.link.toLowerCase().startsWith('vmess://'),
        tcpTransport = const {
          'tcp', 'raw', 'ws', 'grpc', 'http', 'httpupgrade',
          'xhttp', 'splithttp', 'h2',
        }.contains(s.net.toLowerCase()),
        hasClean = cleanIps.isNotEmpty,
        workerHost = s.host.toLowerCase().endsWith('workers.dev') ||
            s.host.toLowerCase().endsWith('pages.dev'),
        httpHeaderTransport = const {
          'ws', 'httpupgrade', 'xhttp', 'splithttp',
        }.contains(s.net.toLowerCase()),
        port = s.port;
}

const Set<String> _natRetiredNames = <String>{}; // Retain every compatible legacy strategy; no hard retirement list.

bool natRetired(int v) =>
    v > 0 && v < _natSpecs.length && _natRetiredNames.contains(_natSpecs[v].name);

// Strategy failures remain telemetry only; they never impose a timed
// per-variant lockout or remove a strategy from the resumable matrix.

/// Returns every component of a generated strategy that can be applied to
/// this endpoint. Incompatibility is component-local: an unavailable Mux,
/// alternate endpoint, or CDN option must not suppress an independent
/// fingerprint, fragment, DNS, or socket transformation in the same tuple.
List<String> _natApplicableComponents(_NatFacts f, int v) {
  if (v < 0 || v >= _natSpecs.length) return const <String>[];
  if (v == 0) return const <String>['baseline'];
  // Explicit owner-disabled variants remain opt-out. Failure history is never
  // an automatic applicability lockout.
  if (natDisabled.contains(v)) return const <String>[];
  final x = _natSpecs[v];
  final components = <String>[];
  void add(bool condition, String name) {
    if (condition) components.add(name);
  }

  add(x.other && f.hasOther, 'alternate_endpoint');
  add(x.fp != null && f.sec, f.reality ? 'reality_fingerprint' : 'tls_fingerprint');
  add(x.alpn != null && f.sec &&
      !(x.alpn == 'h2' && (f.ws || f.httpUpgrade)), 'alpn');
  add(x.frag != null && f.sec, 'fragmentation');
  add(x.noise && x.frag != null && f.sec, 'fragment_noise');
  add(x.sniHost && f.sec && !f.reality, 'sni_host');
  add(x.ed && f.sec && !f.reality && f.ws, 'websocket_early_data');
  final alternatePort = x.port &&
      f.sec && !f.reality && f.cdnLike && f.cdnNet && f.cfPort &&
      (x.portIdx == null ||
          _natStrategyPorts[x.portIdx! % _natStrategyPorts.length] != f.port);
  add(alternatePort, 'cdn_port');
  final cleanIpStillVerified = x.cleanIp == null ||
      _natIsCleanIpVerified(x.cleanIp!, x.cleanPort);
  add(x.clean && f.sec && !f.reality && f.hasClean && f.cdnLike &&
      cleanIpStillVerified, 'clean_cdn_ip');
  add(x.mux && f.muxProtocol && !f.workerHost, 'mux');
  add(x.v4, 'ipv4_preference');
  add(x.tfo && f.tcpTransport, 'tcp_fast_open');
  add(x.nodelay && f.tcpTransport, 'tcp_no_delay');
  add(x.keep != null && f.tcpTransport, 'tcp_keepalive');
  add(x.mss != null && f.tcpTransport, 'tcp_max_segment');
  // DoH is a root-level resolver policy, independent of endpoint address form.
  add(x.doh != null, 'dns_over_https');
  add(x.echConfigList != null && f.sec && !f.reality && !f.isIp,
      'encrypted_client_hello');
  add(x.mode != null && x.mode!.startsWith('kcp:') && !f.reality,
      'kcp_transport');
  add(x.sniSwap != null && f.sec && f.cdnLike && !f.reality,
      'cdn_sni_transformation');
  add(x.tlsVersion != null && f.sec && !f.reality, 'tls_version');
  add(x.pinnedCertSha256 != null && f.sec && !f.reality,
      'pinned_certificate');
  add((x.headers != null || x.path != null || x.host != null) &&
      f.httpHeaderTransport, 'http_transport_headers');
  add(x.serviceName != null && f.grpc, 'grpc_service_name');
  add(x.sni != null && f.sec && (f.reality || !f.isIp),
      f.reality ? 'reality_server_name' : 'tls_server_name');
  add((x.pbk != null || x.sid != null || x.spx != null || x.realityFp != null) &&
      f.reality, 'reality_parameters');
  add(x.queryStrategy != null, 'dns_query_strategy');
  add(x.trafficProfile != null, 'traffic_profile');
  return List<String>.unmodifiable(components);
}

bool _natAppliesF(_NatFacts f, int v) =>
    _natApplicableComponents(f, v).isNotEmpty;

bool _natChangesAddr(int v) {
  if (v <= 0 || v >= _natSpecs.length) return false;
  final x = _natSpecs[v];
  return x.other || x.port || x.clean;
}

final Map<String, int> natDimWins = {};
int _natLearnVer = 0;

List<String> _natDims(_NatSpec x) {
  final d = <String>[];
  if (x.fp != null) d.add('fp=${x.fp}');
  if (x.alpn != null) d.add('al=${x.alpn}');
  final f = x.frag;
  if (f != null) {
    d.add('fl=${_natFrags[f][0]}');
    d.add('fi=${_natFrags[f][1]}');
    d.add('fk=${_natFrags[f][2]}');
  }
  if (x.mux) d.add('mux');
  if (x.v4) d.add('v4');
  if (x.tfo) d.add('tfo');
  if (x.nodelay) d.add('nd');
  if (x.noise) d.add('noise');
  if (x.ed) d.add('ed');
  if (x.other) d.add('other');
  if (x.port) d.add('port');
  if (x.clean) d.add('clean');
  if (x.sniHost) d.add('sni');
  if (x.doh != null) d.add('dns=${x.doh}');
  if (x.queryStrategy != null) d.add('dns-query=${x.queryStrategy}');
  if (x.mode != null) d.add('mode=${x.mode}');
  if (x.mss != null) d.add('mss=${x.mss}');
  if (x.keep != null) d.add('ka=${x.keep}');
  if (x.sniSwap != null) d.add('sni=${x.sniSwap}');
  if (x.echConfigList != null) d.add('ech');
  if (x.trafficProfile != null) d.add('traffic=${x.trafficProfile}');
  return d;
}

List<int> _natGenRank = [];
String _natGenRankKey = '';

List<int> _natGenRanked() {
  final hb = DateTime.now().hour ~/ 3; // V13: 3-hour bucket
  final key = '$natOpKey|$_natLearnVer|${_natSpecs.length}|h$hb';
  if (key == _natGenRankKey) return _natGenRank;
  // Ranking is refreshed whenever its complete cache key changes. There
  // is no time-based stale-order window that can hide newly learned profiles.
  final idx = <int>[for (var i = _natBaseCount; i < _natSpecs.length; i++) i];
  final sc = <int, int>{};
  for (final i in idx) {
    var s = 0;
    for (final d in _natDims(_natSpecs[i])) {
      s += natDimWins['$natOpKey#$d'] ?? 0;
      s += (natDimWins['$natOpKey#h$hb#$d'] ?? 0) * 2;
    }
    sc[i] = s;
  }
  idx.sort((a, b) {
    final d = (sc[b] ?? 0) - (sc[a] ?? 0);
    return d != 0 ? d : a - b;
  });
  _natGenRank = idx;
  _natGenRankKey = key;
  return idx;
}

// TOPWIN: کش برترین‌ها؛ با تغییر natWins، natOpKey یا تعداد specها باطل می‌شود
int _natWinsVer = 0;
List<int>? _topWinCache;
String _topWinKey = '';

List<int> _natTopWinners(int n) {
  final key = '$natOpKey|$_natWinsVer|${_natSpecs.length}';
  if (_topWinCache == null || _topWinKey != key) {
    final pre = '$natOpKey#';
    final rows = <MapEntry<int, int>>[];
    natWins.forEach((k, c) {
      if (!k.startsWith(pre)) return;
      final v = int.tryParse(k.substring(pre.length));
      if (v != null && v > 0 && v < _natSpecs.length) rows.add(MapEntry(v, c));
    });
    rows.sort((a, b) => b.value.compareTo(a.value));
    _topWinCache = [for (final r in rows) r.key];
    _topWinKey = key;
  }
  return _topWinCache!.take(n).toList();
}

final Map<String, int> _natCursor = {};
// Persistent round-robin cursor for fixed/base DPI strategies. Generated
// strategies keep their independent cursor so neither family starves the other.
final Map<String, int> _natLadderCursor = {};
String _natCk(Server s) => '$natOpKey#${s.key}';

void natCursorAdvance(Server s, int n) {
  if (n <= 0) return;
  final k = _natCk(s);
  if (_natCursor.length > 4000) _natCursor.remove(_natCursor.keys.first);
  _natCursor[k] = (_natCursor[k] ?? 0) + n;
}

Duration natBudget({bool full = false}) {
  // NATFIRST: نت ملی، دور اول: هر سرور فقط ۲۰ ثانیه برای حالت‌ها وقت دارد و بقیه‌ی حالت‌ها
  // در دور بعد ادامه می‌یابند (natCursor). اولین سرور سالم فوراً وصل می‌شود.
  if (nationalMode && !full && natRound == 1) return const Duration(seconds: 20);
  final l = full ? 3 : natLevel;
  // V12: at lvl 10 (national default) give a generous budget so the FULL
  // matrix (Fragment, DNS, port, FP, ALPN, clean IP, host, SNI...) is tested
  // against every server. No variant is skipped due to short budget.
  // فیکس ۶: بودجه‌ها کاهش یافتند (قبلاً 60/120/240/900/480) تا یک سرور خراب دقیقه‌ها گیر نکند.
  if (l <= 1) return const Duration(seconds: 30);
  if (l == 2) return const Duration(seconds: 60);
  if (l == 3) return const Duration(seconds: 120);
  // هم‌اندازه با سقف واچ‌داگ نت ملی (main.dart: wdSecs = 150)؛ بودجه‌ی بالاتر هیچ‌وقت کامل نمی‌شد
  if (l >= 9) return const Duration(seconds: 150);
  return const Duration(seconds: 240);
}

// فقط mKCP (UDP) «سنگین و کند» حساب می‌شود؛ Fragment و بقیه در اتصال عادی مجازند
bool _natIsSlowHeavy(int v) {
  final base = v % _natCodeBase;
  if (base <= 0 || base >= _natSpecs.length) return false;
  final x = _natSpecs[base];
  return x.mode != null && x.mode!.startsWith('kcp:');
}

List<int> _natOrder(Server s, {bool full = false}) {
  goldPrepareNational();
  var lvl = full ? 3 : natLevel;
  if (lvl < 1) lvl = 1;
  if (lvl > 10) lvl = 10;
  final f = _NatFacts(s);
  final known = nationalMode ? natVar[_nk(s)] : natVarNormal[s.key];
  final cursor = _natCursor[_natCk(s)] ?? 0;
  final again = cursor > 0 && lvl >= 2;
  final out = <int>[];
  final used = <int>{};
  void put(int c) {
    if (used.add(c)) out.add(c);
  }

  final preferLight = !nationalMode;
  // Keep KCP/UDP strategies in the full compatible matrix in both modes.
  // Global mode may rank lightweight transports first, but must not hide a
  // supported transport family from later resumable passes.
  const skipHeavy = false;

  final knownOk = known != null && _natAppliesF(f, known);
  if (knownOk && (!skipHeavy || !_natIsSlowHeavy(known!))) put(known!);

  if (preferLight) {
    // FRAGLADDER: Fragment variants در رأس لیست تا ladder حالت عادی
    // واقعاً DPI را دور بزند. ترتیب: fp سریع، بعد Fragment، بعد بقیه.
    final lightFirst = <int>[
      if (f.cdnLike && f.sec && !f.reality) ...[50, 51, 52, 53],
      0,     // normal (already tried, filtered by tried-set)
      4,     // firefox (cheap)
      2,     // Fragment ریز (DPI bypass) — index 2 = 'Fragment ریز'
      13,    // chrome
      8,     // Fragment خیلی ریز (DPI bypass aggressive)
      22,    // Fragment 20-50
      1,     // آدرس دیگر
      7,     // alpn http/1.1
      20,    // alpn h2
      33,    // SNI=Host
      38,    // IPv4
      40,    // TFO
      44,    // fp=chrome+alpn
    ];
    for (final w in _natTopWinners(8)) {
      if (!_natIsSlowHeavy(w) && !lightFirst.contains(w)) lightFirst.add(w);
    }
    for (final v in lightFirst) {
      if (_natAppliesF(f, v)) put(v);
    }
  }

  // NNIE: KCP is expensive and UDP may be filtered. Do not put it ahead of
  // cheap compatible variants on every fresh network. A previously learned
  // winner can still be tried first through knownOk above; otherwise KCP stays
  // in the later generated matrix rather than being an unconditional first pick.

  if (lvl >= 2) {
    for (final w in _natTopWinners(6)) {
      if (skipHeavy && _natIsSlowHeavy(w)) continue;
      if (_natAppliesF(f, w)) put(w);
    }
  }

  final cand = (lvl >= 2
      ? <int>[for (var i = 0; i < _natBaseCount; i++) i]
      : <int>[0, 1, 2, 8])
    ..sort((a, b) {
      final d = (natWins['$natOpKey#$b'] ?? 0) -
          (natWins['$natOpKey#$a'] ?? 0);
      return d != 0 ? d : a - b;
    });
  if (!again) {
    if (!knownOk || (preferLight && knownOk && _natIsSlowHeavy(known!))) {
      for (final v in cand) {
        if (skipHeavy && _natIsSlowHeavy(v)) continue;
        if (_natAppliesF(f, v)) {
          put(v);
          break;
        }
      }
    }
    if (lvl >= 2) {
      for (final i in const <int>[1, 2, 3]) {
        put(i * _natCodeBase);
      }
    }
    for (final v in cand) {
      if (skipHeavy && _natIsSlowHeavy(v)) continue;
      if (v != known && _natAppliesF(f, v)) put(v);
    }
  } else if (_natAppliesF(f, 0)) {
    put(0);
  }

  final gens = <int>[];
  {
    final app = <int>[];
    for (final v in _natGenRanked()) {
      if (_natAppliesF(f, v)) app.add(v);
    }
    // NNIE staged scheduler: retain every compatible variant, but try cheap
    // options before expensive KCP unless a real winner was learned earlier.
    natStableSort(app, (a, b) {
      final sa = NationalNetworkIntelligence.stageFor(
        variantIndex: a % _natCodeBase,
        isKcp: _natIsSlowHeavy(a),
        isKnownWinner: knownOk && a == known,
        isCdnCompatible: f.cdnLike,
      ).index;
      final sb = NationalNetworkIntelligence.stageFor(
        variantIndex: b % _natCodeBase,
        isKcp: _natIsSlowHeavy(b),
        isKnownWinner: knownOk && b == known,
        isCdnCompatible: f.cdnLike,
      ).index;
      return sa.compareTo(sb);
    });
    if (cursor >= app.length && lvl >= 2) {
      natGrow(1000);
      app.clear();
      for (final v in _natGenRanked()) {
        if (_natAppliesF(f, v)) app.add(v);
      }
    }
    if (app.isNotEmpty && cursor < app.length) {
      final end = app.length;
      for (var k = cursor; k < end; k++) {
        final gv = app[k];
        if (skipHeavy && _natIsSlowHeavy(gv)) continue;
        gens.add(gv);
      }
    }
  }
  final head = gens.length < 30 ? gens.length : 30;
  for (var k = 0; k < head; k++) {
    put(gens[k]);
  }
  if (lvl >= 2 && !again) {
    for (var i = 4; i <= 8; i++) {
      put(i * _natCodeBase);
    }
  }
  if (lvl >= 3 && !again) {
    for (var i = 9; i <= _natTestUrls.length; i++) {
      put(i * _natCodeBase);
    }
  }
  for (var k = head; k < gens.length; k++) {
    put(gens[k]);
  }
  if (lvl >= 3 && !again) {
    for (var i = 1; i <= _natTestUrls.length; i++) {
      for (final v in const [2, 8, 13]) {
        if (_natAppliesF(f, v)) put(i * _natCodeBase + v);
      }
    }
  }
  if (lvl >= 4 && !again) {
    for (final w in _natTopWinners(3)) {
      for (var i = 1; i <= 8; i++) {
        if (_natAppliesF(f, w)) put(i * _natCodeBase + w);
      }
    }
  }
  return out;
}

String _natSetParam(String link, String key, String val) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j[key] = val;
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    final u = Uri.parse(link);
    final q = Map<String, String>.from(u.queryParameters);
    q[key] = val;
    return u.replace(queryParameters: q).toString();
  } catch (e, stk) {
    logError(e, stk);
    return link;
  }
}

String _natGetParam(String link, String key) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      return (j[key] ?? '').toString();
    }
    return Uri.parse(link).queryParameters[key] ?? '';
  } catch (e, stk) {
    logError(e, stk);
    return '';
  }
}

String _natSetPort(String link, int port) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j['port'] = port;
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    return Uri.parse(link).replace(port: port).toString();
  } catch (e, stk) {
    logError(e, stk);
    return link;
  }
}

String _natSetHost(String link, String ip, String host) {
  try {
    if (link.toLowerCase().startsWith('vmess://')) {
      var b = natB64Normalize(link.substring(8));
      final j = jsonDecode(utf8.decode(base64.decode(b)));
      j['add'] = ip;
      if ((j['sni'] ?? '').toString().isEmpty) j['sni'] = host;
      if ((j['host'] ?? '').toString().isEmpty && j['net'] == 'ws') {
        j['host'] = host;
      }
      return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
    }
    final u = Uri.parse(link);
    final q = Map<String, String>.from(u.queryParameters);
    if ((q['sni'] ?? '').isEmpty) q['sni'] = host;
    if (q['type'] == 'ws' && (q['host'] ?? '').isEmpty) q['host'] = host;
    return u.replace(host: ip, queryParameters: q).toString();
  } catch (e, stk) {
    logError(e, stk);
    return link;
  }
}

String _natLinkFor(Server s, int v, {bool reuse = false}) {
  goldPrepareNational();
  if (v < 0 || v >= _natSpecs.length) return s.useLink;
  final x = _natSpecs[v];
  var link = (x.other && s.ipLink != null) ? s.link : s.useLink;
  link = _natApplyTweaks(link, x, s);
  String portPick(String tag) => _natPickOf(
      '${s.key}#$v#$tag',
      reuse,
      () => '${x.portIdx != null ? _natStrategyPorts[x.portIdx! % _natStrategyPorts.length] : _natNextPort(s)}');
  if (x.port) {
    link = _natSetPort(link, int.tryParse(portPick('p')) ?? 2053);
  }
  final pinnedCleanIpIsCurrent = x.cleanIp == null ||
      _natIsCleanIpVerified(x.cleanIp!, x.cleanPort);
  if (x.clean && pinnedCleanIpIsCurrent &&
      (x.cleanIp != null || cleanIps.isNotEmpty)) {
    final ip = _natPickOf('${s.key}#$v#c', reuse, () {
      if (x.cleanIp != null) return x.cleanIp!;
      final ci = x.cleanIdx;
      return ci != null
          ? cleanIps[ci % cleanIps.length].ip
          : cleanIps[_natRot++ % cleanIps.length].ip;
    });
    link = _natSetHost(s.link, ip, s.host);
    link = _natApplyTweaks(link, x, s);
    var ipPort = x.cleanIp == ip ? (x.cleanPort ?? 443) : 443;
    // Legacy index/round-robin strategies still resolve against the live pool;
    // generated snapshot-bound strategies keep their original port unchanged.
    if (x.cleanIp == null) {
      for (final c in cleanIps) {
        if (c.ip == ip) {
          ipPort = c.port;
          break;
        }
      }
    }
    if (x.port) {
      link = _natSetPort(link, int.tryParse(portPick('p2')) ?? 2053);
    } else if (ipPort != 443) {
      link = _natSetPort(link, ipPort);
    }
  }
  return link;
}

final Map<int, bool> dohPreOk = {};
final Map<int, DateTime> _dohPreAt = {};
int _dohGen = 0; // نسل کش: هر تغییر شبکه آن را بالا می‌برد
// نتیجه‌ی probe به شبکه‌ی فعلی وابسته است؛ با تغییر شبکه باید پاک شود.
void natDohCacheClear() {
  _dohGen++;
  dohPreOk.clear();
  _dohPreAt.clear();
}
Future<bool> natDohUsable(int v) async {
  if (v < 0 || v >= _natSpecs.length) return false;
  final doh = _natSpecs[v].doh;
  if (doh == null) return true;
  final cached = dohPreOk[v];
  final at = _dohPreAt[v];
  if (cached != null &&
      at != null &&
      DateTime.now().difference(at) < const Duration(minutes: 10)) {
    return cached;
  }
  var host = doh;
  final u = Uri.tryParse(doh);
  if (u != null && u.hasAuthority) host = u.host;
  final gen = _dohGen; // نسل قبل از probe گرفته می‌شود
  // A TCP-open port or successful TLS handshake is not proof of DoH.
  // Require a valid DNS-over-HTTPS JSON response for a mode-appropriate name.
  final path = (u?.path.isNotEmpty ?? false) ? u!.path : '/dns-query';
  final query = Uri.https(host, path, <String, String>{
    'name': nationalMode ? 'nic.ir' : 'google.com',
    'type': 'A',
  }).toString();
  final ms = await _probeDoh(query, expectedDomain: nationalMode ? 'nic.ir' : 'google.com');
  final ok = ms != null;
  // ج-۱: اگر در این فاصله شبکه عوض شده، نتیجه مربوط به شبکه‌ی قبلی است؛ ننویس
  if (gen == _dohGen) {
    dohPreOk[v] = ok;
    _dohPreAt[v] = DateTime.now();
  }
  return ok;
}

String _natApplyTweaks(String link, _NatSpec x, Server s) {
  if (x.fp != null) link = _natSetParam(link, 'fp', x.fp!);
  if (x.alpn != null) link = _natSetParam(link, 'alpn', x.alpn!);
  final md = x.mode;
  if (md != null && md.startsWith('kcp:')) {
    if (link.toLowerCase().startsWith('vmess://')) {
      // VMess JSON: transport = net, header type = type
      link = _natSetParam(link, 'net', 'kcp');
      link = _natSetParam(link, 'type', md.substring(4));
    } else {
      link = _natSetParam(link, 'type', 'kcp');
      link = _natSetParam(link, 'headerType', md.substring(4));
    }
  } else if (md != null) {
    link = _natSetParam(link, 'mode', md.substring(md.indexOf(':') + 1));
  }
  if (x.sniHost && echFromLink(link).isEmpty) {
    final h = _natGetParam(link, 'host');
    link = _natSetParam(link, 'sni', h.isEmpty ? s.host : h);
  }
  if (x.ed) {
    final p0 = _natGetParam(link, 'path');
    if (!p0.contains('ed=')) {
      final p1 = p0.isEmpty ? '/' : p0;
      link = _natSetParam(link, 'path',
          p1 + (p1.contains('?') ? '&' : '?') + 'ed=${x.edN ?? 2048}');
    }
  }
  // Protocol-aware identity camouflage; endpoint address and certificate trust remain intact.
  link = KingNetworkIdentityCamouflageEngine.applyLink(link, s, x);
  return link;
}

String? natChainCfg(String exitCfg, String relayCfg, {bool keepInbounds = false}) {
  try {
    final ej = jsonDecode(exitCfg);
    final rj = jsonDecode(relayCfg);
    if (ej is! Map<String, dynamic> || rj is! Map<String, dynamic>) return null;
    final exitOut = _natProxyOut(ej);
    final relayOut = _natProxyOut(rj);
    if (exitOut == null || relayOut == null) return null;
    final exitStream = exitOut['streamSettings'];
    final relayStream = relayOut['streamSettings'];
    if ((exitStream != null && exitStream is! Map) ||
        (relayStream != null && relayStream is! Map)) {
      return null;
    }
    final exitSockopt = exitStream is Map ? exitStream['sockopt'] : null;
    final relaySockopt = relayStream is Map ? relayStream['sockopt'] : null;
    if ((exitSockopt != null && exitSockopt is! Map) ||
        (relaySockopt != null && relaySockopt is! Map)) {
      return null;
    }
    final exitDialer = exitSockopt is Map
        ? (exitSockopt['dialerProxy'] ?? '').toString().trim()
        : '';
    final relayDialer = relaySockopt is Map
        ? (relaySockopt['dialerProxy'] ?? '').toString().trim()
        : '';
    // A single Xray sockopt.dialerProxy cannot represent two independent
    // chains. Do not overwrite the exit's route or drop the relay's own hop.
    // Until nested-chain composition copies and validates every dependency,
    // reject the composition rather than silently changing user routing.
    if (exitDialer.isNotEmpty || relayDialer.isNotEmpty) return null;
    final usedTags = <String>{
      for (final outbound in (ej['outbounds'] as List?) ?? <dynamic>[])
        if (outbound is Map && outbound['tag'] != null)
          outbound['tag'].toString(),
    };
    var relayHopTag = 'relay-hop';
    var relayHopSuffix = 1;
    while (usedTags.contains(relayHopTag)) {
      relayHopTag = 'relay-hop-$relayHopSuffix';
      relayHopSuffix++;
    }
    final hop = Map<String, dynamic>.from(relayOut)
      ..['tag'] = relayHopTag;
    final hopSt = hop['streamSettings'];
    if (hopSt is Map && hopSt['sockopt'] is Map) {
      (hopSt['sockopt'] as Map).remove('dialerProxy');
    }
    final st = exitOut['streamSettings'] is Map
        ? Map<String, dynamic>.from(exitOut['streamSettings'] as Map)
        : <String, dynamic>{};
    final so = st['sockopt'] is Map
        ? Map<String, dynamic>.from(st['sockopt'] as Map)
        : <String, dynamic>{};
    so['dialerProxy'] = relayHopTag;
    st['sockopt'] = so;
    exitOut['streamSettings'] = st;
    final outs = List<dynamic>.from((ej['outbounds'] as List?) ?? <dynamic>[]);
    outs.add(hop);
    ej['outbounds'] = outs;
    if (!keepInbounds) ej.remove('inbounds');
    return jsonEncode(ej);
  } catch (_) {
    return null;
  }
}

Map? _natProxyOut(Map<String, dynamic> j) {
  Map? firstSupported;
  for (final o in (j['outbounds'] as List?) ?? <dynamic>[]) {
    if (o is! Map ||
        !const {'vmess', 'vless', 'trojan', 'shadowsocks'}
            .contains(o['protocol'])) {
      continue;
    }
    // Prefer the explicitly selected primary proxy. Multi-hop and auxiliary
    // configurations can contain several supported proxy protocols; mutating
    // whichever happens to appear first can silently alter the wrong hop.
    final tag = (o['tag'] ?? '').toString().trim().toLowerCase();
    if (tag == 'proxy' || tag == 'proxy-out' || tag == 'main-proxy') {
      return o;
    }
    firstSupported ??= o;
  }
  return firstSupported;
}

// V7-FRAG: Fragment on the TLS Hello with deterministic jitter seeded by
// (server key, variant). Same (server, variant) pair always gets the SAME
// jitter, so the test and the real connection use identical byte counts.
String _natApplySniSwap(String cfg, int sniIdx, {required Server server}) {
  // A TLS SNI disguise must not silently change the certificate identity.
  // Reality has a separate authenticated handshake and is never rewritten here.
  if (!server.tls || server.reality ||
      sniIdx < 0 || sniIdx >= natFrontSnis.length) return cfg;
  final originalName = KingNetworkIdentityCamouflageEngine.certificateName(server);
  final disguisedSni = natFrontSnis[sniIdx].trim();
  if (originalName.isEmpty ||
      !KingNetworkIdentityCamouflageEngine.isValidDnsName(disguisedSni)) {
    return cfg;
  }
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    // Transform only the selected proxy outbound. Other TLS outbounds (for
    // example, a control-plane or auxiliary endpoint) keep their own identity.
    final proxy = _natProxyOut(j);
    if (proxy == null) return cfg;
    final st = proxy['streamSettings'];
    if (st is! Map || st['security'] != 'tls') return cfg;
    final tls = st['tlsSettings'];
    if (tls is! Map || tlsHasEch(tls)) return cfg;
    // serverName controls ClientHello SNI; verifyPeerCertByName controls
    // certificate identity. Preserve an explicit verification policy rather
    // than silently replacing the owner's configured trust constraint.
    final configuredVerify =
        (tls['verifyPeerCertByName'] ?? '').toString().trim();
    if (configuredVerify.isNotEmpty) {
      final allowedNames = configuredVerify
          .split(',')
          .map((name) => name.trim().toLowerCase())
          .where((name) => name.isNotEmpty)
          .toSet();
      if (!allowedNames.contains(originalName.toLowerCase())) {
        // A pre-existing, different verification identity is authoritative.
        // Skip camouflage instead of broadening or replacing certificate trust.
        return cfg;
      }
    } else {
      tls['verifyPeerCertByName'] = originalName;
    }
    tls.remove('allowInsecure');
    tls['serverName'] = disguisedSni;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natFrag(String cfg, int fi,
    {bool noise = false, int noiseK = 0, int seed = 0}) {
  if (fi < 0 || fi >= _natFrags.length) return cfg;
  final p = _natFrags[fi];

  final rnd = Random(seed ^ (fi << 8) ^ (noiseK << 16));
  String jitter(String range, int maxShift) {
    final dash = range.indexOf('-');
    if (dash < 0) return range;
    final a = int.tryParse(range.substring(0, dash));
    final b = int.tryParse(range.substring(dash + 1));
    if (a == null || b == null) return range;
    final shift = rnd.nextInt(2 * maxShift + 1) - maxShift;
    final na = (a + shift).clamp(1, 1400);
    final nb = (b + shift).clamp(na + 1, 1500);
    return '$na-$nb';
  }

  final lengthRange = jitter(p[0], 6);
  final intervalRange = jitter(p[1], 3);

  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final outs = (j['outbounds'] as List?) ?? <dynamic>[];
    final proxy = _natProxyOut(j);
    if (proxy == null) return cfg;
    final st = proxy['streamSettings'];
    if (st is! Map) return cfg;
    final sec = (st['security'] ?? 'none').toString();
    if (sec != 'tls' && sec != 'reality') return cfg;
    final existingSockopt = st['sockopt'];
    if (existingSockopt != null && existingSockopt is! Map) return cfg;
    final so = existingSockopt is Map
        ? Map<String, dynamic>.from(existingSockopt)
        : <String, dynamic>{};
    final existingDialer =
        (so['dialerProxy'] ?? '').toString().trim();

    // Preserve a caller-owned dialerProxy by moving that single existing hop
    // behind the generated fragment outbound. This composes the path as
    // selected-proxy -> fragment-out -> original-dialer, without overwriting
    // the original route or dropping any outbound.
    final outboundTags = <String>[];
    for (final outbound in outs) {
      if (outbound is! Map) continue;
      final rawTag = (outbound['tag'] ?? '').toString().trim();
      if (rawTag.isNotEmpty) outboundTags.add(rawTag);
    }
    final usedTags = outboundTags.toSet();
    if (outboundTags.length != usedTags.length) return cfg;
    if (existingDialer.isNotEmpty &&
        (!usedTags.contains(existingDialer) ||
            existingDialer == (proxy['tag'] ?? '').toString())) {
      return cfg;
    }

    // Never delete or overwrite a caller-owned outbound just because it
    // uses the conventional "frag-out" tag. Allocate a collision-free tag
    // for this generated helper and leave every existing outbound untouched.
    var fragmentTag = 'frag-out';
    var suffix = 1;
    while (usedTags.contains(fragmentTag)) {
      fragmentTag = 'frag-out-$suffix';
      suffix++;
    }
    final set = <String, dynamic>{
      'fragment': {
        'packets': p[2],
        'length': lengthRange,
        'interval': intervalRange,
      }
    };
    if (noise) {
      final nz = _natNoises[noiseK % _natNoises.length];
      set['noises'] = [
        {'type': 'rand', 'packet': nz[0], 'delay': nz[1]}
      ];
    }
    final fragmentOutbound = <String, dynamic>{
      'tag': fragmentTag,
      'protocol': 'freedom',
      'settings': set,
      if (existingDialer.isNotEmpty)
        'streamSettings': <String, dynamic>{
          'sockopt': <String, dynamic>{'dialerProxy': existingDialer},
        },
    };
    outs.add(fragmentOutbound);
    so['dialerProxy'] = fragmentTag;
    st['sockopt'] = so;
    j['outbounds'] = outs;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natMux(String cfg, [int n = 0]) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final o = _natProxyOut(j);
    if (o == null) return cfg;
    // Xray's Mux transport is supported only by VLESS and VMess outbounds.
    if (!const {'vless', 'vmess'}.contains(o['protocol'])) return cfg;
    if (_isWorkerOutbound(o)) return cfg; // MUXWORKER
    if (RegExp(r'"flow"\s*:\s*"xtls').hasMatch(cfg)) return cfg;
    o['mux'] = {'enabled': true, 'concurrency': n > 0 ? n : 16};
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

// V7-DNS: the core resolves names through a CHAIN of DNS servers. The primary
// DoH comes first; if it is blocked, Cloudflare and Google DoH come next; plain
// IP DNS is the last resort. A single blocked DoH never breaks resolution.
String _natDns(String cfg, String doh) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final d = j['dns'] is Map ? j['dns'] as Map : <String, dynamic>{};
    final servers = <dynamic>[];
    final seen = <String>{};
    void add(dynamic value) {
      if (value == null) return;
      final key = value is Map ? jsonEncode(value) : value.toString().trim();
      if (key.isNotEmpty && seen.add(key)) servers.add(value);
    }
    // DNSNAT: scanned domestic resolvers first, followed by resilient fallbacks.
    for (final x in dnsxBestCache) {
      add(x);
    }
    for (final x in _natDnsList) {
      if (!x.startsWith('https')) add(x);
    }
    add(doh);
    add('https+local://1.1.1.1/dns-query');
    add('https+local://8.8.8.8/dns-query');
    add('1.1.1.1');
    add('8.8.8.8');
    add('localhost');
    // Preserve every caller-supplied resolver (including object-form entries)
    // instead of silently replacing custom DNS policy during a DPI variant.
    final existing = d['servers'];
    if (existing is List) {
      for (final resolver in existing) {
        add(resolver);
      }
    }
    d['servers'] = servers;
    j['dns'] = d;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natSock(String cfg,
    {bool v4 = false, bool tfo = false, bool nodelay = false, int? keep, int? mss}) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final o = _natProxyOut(j);
    if (o == null) return cfg;
    final st = o['streamSettings'];
    if (st is! Map) return cfg;
    final so = st['sockopt'] is Map ? st['sockopt'] as Map : <String, dynamic>{};
    if (tfo) so['tcpFastOpen'] = true;
    if (nodelay) so['tcpNoDelay'] = true;
    if (keep != null) so['tcpKeepAliveInterval'] = keep;
    if (mss != null) so['tcpMaxSeg'] = mss;
    if (v4) so['domainStrategy'] = 'UseIPv4';
    st['sockopt'] = so;
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String natCfg(Server s, int v, {bool reuse = false}) {
  final transformed = _stripWorkerMux(
    sanitizeCfg(_natCfgRaw(s, v, reuse: reuse)),
  );
  if (v <= 0) return transformed;

  final issues = KingXrayConfigCompatibilityEngine.inspect(transformed);
  if (issues.isEmpty) return transformed;

  // A malformed optional transformation must never break the user's base
  // connection. Fall back without deleting or rewriting the source profile.
  dbg('NATCFG compatibility guard: ${issues.join(', ')}; using base strategy');
  final base = _natCfgRaw(s, 0, reuse: reuse);
  return _stripWorkerMux(sanitizeCfg(base));
}

// MUXWORKER: هر حالت (عادی و نت ملی) هنگام شروع هسته از این مسیر می‌گذرد.
// برای کانفیگ Worker کلودفلر mux باید خاموش باشد، در هر حالتی.
String _stripWorkerMux(String cfg) {
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    final outs = j['outbounds'];
    if (outs is! List) return cfg;
    var changed = false;
    for (final o in outs) {
      if (o is! Map) continue;
      if (o['protocol'] != 'vless' && o['protocol'] != 'vmess') continue;
      if (!_isWorkerOutbound(o)) continue;
      // حتی اگر mux در JSON نباشد، صریحاً خاموش می‌شود
      o['mux'] = {'enabled': false, 'concurrency': -1};
      changed = true;
    }
    return changed ? jsonEncode(j) : cfg;
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

String _natApplyTlsOptions(String cfg, _NatSpec x, {required Server server}) {
  if (x.tlsVersion == null && x.echConfigList == null) return cfg;
  try {
    final j = jsonDecode(cfg);
    if (j is! Map<String, dynamic>) return cfg;
    // A selected DPI strategy belongs to the proxy data path only. Never
    // rewrite TLS policy on unrelated auxiliary/direct outbounds.
    final proxy = _natProxyOut(j);
    if (proxy == null) return cfg;
    final st = proxy['streamSettings'];
    if (st is! Map || st['security'] != 'tls') return cfg;
    final tls = st['tlsSettings'];
    if (tls is! Map) return cfg;
    if (x.tlsVersion != null) tls['minVersion'] = x.tlsVersion;
    if (x.echConfigList != null && !tlsHasEch(tls)) {
      final currentName = (tls['serverName'] ?? '').toString().trim();
      if (currentName.isEmpty) {
        final certificateName = KingNetworkIdentityCamouflageEngine.certificateName(server);
        if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(certificateName)) return cfg;
        // Supply the authenticated origin name before Xray validates ApplyECH.
        tls['serverName'] = certificateName;
      }
      tls['echConfigList'] = x.echConfigList;
      // ECH is defined for TLS 1.3; retain normal certificate verification.
      tls['minVersion'] = '1.3';
    }
    return jsonEncode(j);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}


/// Structural safety gate for generated Xray configurations. It checks
/// references and the shape of transformations emitted by this app without
/// rewriting user-supplied settings.
class KingXrayConfigCompatibilityEngine {
  KingXrayConfigCompatibilityEngine._();

  static const Set<String> _validRealityFingerprints = <String>{
    'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq',
    'random', 'randomized', 'randomizednoalpn', 'hellogolang', 'hellochrome',
    'hellofirefox', 'hellosafari', 'helloios', 'helloandroid', 'helloedge',
    'hello360', 'helloqq', 'hellorandomized', 'hellorandomizedalpn',
    'hellorandomizednoalpn',
  };

  static bool _validPortValue(dynamic value) {
    bool validSingle(String raw) {
      final port = int.tryParse(raw.trim());
      return port != null && port >= 1 && port <= 65535;
    }

    if (value is num) {
      return value % 1 == 0 && value >= 1 && value <= 65535;
    }
    if (value is! String) return false;
    final parts = value.trim().split('-');
    if (parts.length == 1) return validSingle(parts.first);
    if (parts.length != 2 ||
        !validSingle(parts[0]) ||
        !validSingle(parts[1])) return false;
    return int.parse(parts[0].trim()) <= int.parse(parts[1].trim());
  }

  /// Xray Int32Range accepts integers or inclusive ranges.
  /// Xray's Int32Range treats an empty string as zero and normalizes reversed bounds.
  static bool _validInt32Range(
    dynamic value, {
    required int minimum,
    int maximum = 2147483647,
  }) {
    bool validPart(String raw) {
      final parsed = int.tryParse(raw);
      return parsed != null && parsed >= minimum && parsed <= maximum;
    }
    if (value is int) return value >= minimum && value <= maximum;
    if (value is! String) return false;
    if (value.isEmpty) return minimum <= 0;
    final parts = value.split('-');
    if (parts.length == 1) return validPart(parts.single);
    if (parts.length != 2 ||
        !validPart(parts[0]) || !validPart(parts[1])) return false;
    return true;
  }

  static bool _validOrderedRangeString(
    String value, {
    required int minimum,
    int maximum = 0x7fffffffffffffff,
  }) {
    final parts = value.split('-');
    int? parse(String raw) {
      final parsed = int.tryParse(raw);
      return parsed != null && parsed >= minimum && parsed <= maximum
          ? parsed
          : null;
    }
    if (parts.length == 1) return parse(parts.single) != null;
    if (parts.length != 2) return false;
    final from = parse(parts[0]);
    final to = parse(parts[1]);
    return from != null && to != null && from <= to;
  }

  static bool _validFragmentPackets(dynamic value) {
    if (value is! String) return false;
    // Freedom lowercases this selector but does not trim it.
    final packets = value.toLowerCase();
    if (packets.isEmpty || packets == 'tlshello') return true;
    return _validOrderedRangeString(packets, minimum: 1);
  }

  static bool _validFragmentNoise(dynamic value) {
    if (value == null) return true;
    if (value is! List) return false;
    for (final item in value) {
      if (item is! Map) return false;
      final type = item['type'];
      final rawPacket = item['packet'];
      if (!const {'rand', 'str', 'hex', 'base64'}.contains(type) ||
          (rawPacket != null && rawPacket is! String)) return false;
      // Xray ParseNoise trims packet strings; null/missing becomes empty.
      final packet = (rawPacket as String? ?? '').trim();
      if (type == 'rand' &&
          !_validOrderedRangeString(packet, minimum: 1)) return false;
      if (type == 'hex' &&
          !RegExp(r'^(?:[0-9a-fA-F]{2})*$').hasMatch(packet)) return false;
      if (type == 'base64') {
        try {
          final normalized = packet
              .replaceAll('+', '-')
              .replaceAll('/', '_')
              .replaceAll('=', '');
          base64Url.decode(base64Url.normalize(normalized));
        } catch (_) {
          return false;
        }
      }
      final applyTo = item['applyTo'];
      if (applyTo != null &&
          (applyTo is! String ||
           !const {'', 'ip', 'all', 'ipv4', 'ipv6'}
               .contains(applyTo.toLowerCase()))) return false;
      final delay = item['delay'];
      if (delay != null && !_validInt32Range(delay, minimum: 0)) {
        return false;
      }
    }
    return true;
  }

  static bool _validTlsNameOrIp(String value) {
    final name = value.trim();
    if (name.isEmpty || name.length > 253 || name.contains(',') ||
        name.contains('\r') || name.contains('\n') || name.contains('\u0000')) return false;
    final unwrapped = name.startsWith('[') && name.endsWith(']')
        ? name.substring(1, name.length - 1) : name;
    return InternetAddress.tryParse(unwrapped) != null ||
        KingNetworkIdentityCamouflageEngine.isValidDnsName(unwrapped);
  }

  static bool _validTlsCertificates(dynamic value) {
    if (value is! List) return false;
    for (final item in value) {
      if (item is! Map) return false;
      const allowed = <String>{'certificate', 'key', 'usage', 'certificateFile',
        'keyFile', 'ocspStapling', 'oneTimeLoading', 'buildChain'};
      if (item.keys.any((key) => !allowed.contains(key.toString()))) return false;
      final cert = item['certificate'];
      final key = item['key'];
      final certFile = item['certificateFile'];
      final keyFile = item['keyFile'];
      if (cert != null && (certFile != null || cert is! List || cert.isEmpty ||
          cert.any((line) => line is! String || line.isEmpty))) return false;
      if (key != null && (keyFile != null || key is! List || key.isEmpty ||
          key.any((line) => line is! String || line.isEmpty))) return false;
      if (certFile != null && (certFile is! String || certFile.isEmpty)) return false;
      if (keyFile != null && (keyFile is! String || keyFile.isEmpty)) return false;
      if (key != null && cert == null || keyFile != null && certFile == null) return false;
      if (cert == null && certFile == null) return false;
      final usage = item['usage'];
      if (usage != null && !const {'encipherment', 'verify', 'issue'}.contains(usage)) return false;
      if ((key != null || keyFile != null) && usage != null && usage != 'encipherment') return false;
      final ocsp = item['ocspStapling'];
      if (ocsp != null && (ocsp is! int || ocsp < 0)) return false;
      for (final field in ['oneTimeLoading', 'buildChain']) {
        if (item[field] != null && item[field] is! bool) return false;
      }
    }
    return true;
  }

  static bool _validPinnedPeerCertSha256(dynamic value) {
    if (value is! String || value.trim().isEmpty) return false;
    return value.split(',').every((pin) =>
        RegExp(r'^(?:[0-9a-fA-F]{2}:?){32}$').hasMatch(pin.trim()));
  }

  static String? _legacyPinsToHex(dynamic value) {
    if (value is! List || value.isEmpty) return null;
    try {
      final pins = <String>[];
      for (final item in value) {
        if (item is! String) return null;
        final normalized = item.replaceAll('-', '+').replaceAll('_', '/');
        final bytes = base64.decode(base64.normalize(normalized));
        if (bytes.length != 32) return null;
        pins.add(bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join());
      }
      return pins.join(',');
    } catch (_) { return null; }
  }

  static bool _validEchConfigList(dynamic value, Map tls) {
    if (value is! String || value.isEmpty) return false;
    if (!value.contains('://')) {
      try {
        return base64.decode(value).isNotEmpty;
      } catch (_) {
        return false;
      }
    }
    var dnsServer = value;
    final plus = value.indexOf('+');
    if (plus >= 0) {
      final queryName = value.substring(0, plus);
      dnsServer = value.substring(plus + 1);
      if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(queryName)) {
        return false;
      }
    } else {
      final serverName = tls['serverName'];
      if (serverName is! String ||
          !KingNetworkIdentityCamouflageEngine.isValidDnsName(serverName)) {
        return false;
      }
    }
    if (!dnsServer.startsWith('https://') &&
        !dnsServer.startsWith('h2c://') &&
        !dnsServer.startsWith('udp://')) return false;
    final uri = Uri.tryParse(dnsServer);
    if (uri == null || !uri.hasAuthority || uri.host.isEmpty ||
        uri.userInfo.isNotEmpty) return false;
    try {
      if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) return false;
    } catch (_) {
      return false;
    }
    final host = uri.host;
    if (InternetAddress.tryParse(host) == null &&
        !KingNetworkIdentityCamouflageEngine.isValidDnsName(host)) {
      return false;
    }
    return true;
  }
  static bool _validFinalMaskForCompatibility(Object? raw) {
    if (raw is! Map) return false;
    const tcpTypes = {'header-custom', 'fragment', 'sudoku', 'xmc'};
    const udpTypes = {
      'header-custom', 'mkcp-legacy', 'noise', 'salamander', 'sudoku',
      'xdns', 'xicmp', 'realm', 'udphop',
    };
    for (final entry in const <String, Set<String>>{
      'tcp': tcpTypes,
      'udp': udpTypes,
    }.entries) {
      final masks = raw[entry.key];
      if (masks == null) continue;
      if (masks is! List) return false;
      for (final mask in masks) {
        if (mask is! Map ||
            mask['type'] is! String ||
            !entry.value.contains(mask['type']) ||
            (mask['settings'] != null && mask['settings'] is! Map)) {
          return false;
        }
      }
    }
    final quic = raw['quicParams'];
    if (quic != null) {
      if (quic is! Map) return false;
      for (final field in const [
        'congestion', 'bbrProfile', 'brutalUp', 'brutalDown',
      ]) {
        if (quic[field] != null && quic[field] is! String) return false;
      }
      for (final field in const [
        'debug', 'brutalDisableLossCompensation',
        'disablePathMTUDiscovery', 'disableChromeParrot', 'disableGSO',
        'disableStatelessReset',
      ]) {
        if (quic[field] != null && quic[field] is! bool) return false;
      }
      for (final field in const [
        'initStreamReceiveWindow', 'maxStreamReceiveWindow',
        'initConnectionReceiveWindow', 'maxConnectionReceiveWindow',
        'maxIdleTimeout', 'keepAlivePeriod', 'maxIncomingStreams',
      ]) {
        final value = quic[field];
        if (value != null && (value is! int || value < 0)) return false;
      }
    }
    return true;
  }

  static List<String> inspect(String config) {
    final issues = <String>[];
    dynamic decoded;
    try {
      decoded = jsonDecode(config);
    } catch (_) {
      return <String>['invalid_json'];
    }
    if (decoded is! Map<String, dynamic>) return <String>['invalid_root'];

    final rawOutbounds = decoded['outbounds'];
    if (rawOutbounds is! List || rawOutbounds.isEmpty) {
      return <String>['missing_outbounds'];
    }
    final rawInbounds = decoded['inbounds'];
    if (rawInbounds != null && rawInbounds is! List) {
      issues.add('invalid_inbounds_list');
    }

    final outboundTags = <String>{};
    final inboundTags = <String>{};
    final outbounds = <Map>[];
    final inbounds = <Map>[];
    final fragmentTags = <String>{};
    final dialerTargets = <String>{};
    final balancerTags = <String>{};

    for (final item in rawOutbounds) {
      if (item is! Map) {
        issues.add('invalid_outbound_entry');
        continue;
      }
      outbounds.add(item);
      final tag = (item['tag'] ?? '').toString().trim();
      if (tag.isNotEmpty && !outboundTags.add(tag)) {
        issues.add('duplicate_outbound_tag:$tag');
      }
    }
    if (rawInbounds is List) {
      for (final item in rawInbounds) {
        if (item is! Map) {
          issues.add('invalid_inbound_entry');
          continue;
        }
        inbounds.add(item);
        final tag = (item['tag'] ?? '').toString().trim();
        if (tag.isNotEmpty && !inboundTags.add(tag)) {
          issues.add('duplicate_inbound_tag:$tag');
        }
      }
    }

    // Pre-collect all dialer references so reserved Fragment helpers are
    // validated independently of outbound ordering.
    for (final outbound in outbounds) {
      final stream = outbound['streamSettings'];
      final sockopt = stream is Map ? stream['sockopt'] : null;
      final dialer = sockopt is Map
          ? (sockopt['dialerProxy'] ?? '').toString().trim()
          : '';
      if (dialer.isNotEmpty) dialerTargets.add(dialer);
    }

    for (final outbound in outbounds) {
      final tag = (outbound['tag'] ?? '').toString();
      final protocol = (outbound['protocol'] ?? '').toString();
      if (protocol.isEmpty) issues.add('outbound_protocol_missing:$tag');
      final settings = outbound['settings'];
      if (settings != null && settings is! Map) {
        issues.add('invalid_outbound_settings:$tag');
      }
      final stream = outbound['streamSettings'];
      if (stream != null && stream is! Map) {
        issues.add('invalid_stream_settings:$tag');
        continue;
      }
      if (stream is Map) {
        final network = (stream['method'] ?? stream['network'] ?? 'tcp')
            .toString().toLowerCase();
        const knownNetworks = {
          'tcp', 'raw', 'ws', 'websocket', 'grpc', 'kcp', 'mkcp',
          'quic', 'http', 'httpupgrade', 'xhttp', 'splithttp',
          'domainsocket', 'hysteria',
        };
        if (!knownNetworks.contains(network)) {
          issues.add('unsupported_transport_name:$tag:$network');
        }
        final transportKeys = <String, String>{
          'ws': 'wsSettings',
          'websocket': 'wsSettings',
          'grpc': 'grpcSettings',
          'kcp': 'kcpSettings',
          'mkcp': 'kcpSettings',
          'hysteria': 'hysteriaSettings',
          'quic': 'quicSettings',
          'http': 'httpSettings',
          'httpupgrade': 'httpupgradeSettings',
          'xhttp': 'xhttpSettings',
          'splithttp': 'splithttpSettings',
          'tcp': 'tcpSettings',
          'raw': 'rawSettings',
          'domainsocket': 'dsSettings',
        };
        final transportKey = transportKeys[network];
        if (transportKey != null &&
            stream[transportKey] != null &&
            stream[transportKey] is! Map) {
          issues.add('invalid_transport_settings:$tag:$network');
        }
        final transportSettings = transportKey != null &&
                stream[transportKey] is Map
            ? stream[transportKey] as Map
            : null;
        if (transportSettings != null) {
          final path = transportSettings['path'];
          if (path != null &&
              const {'ws', 'http', 'httpupgrade', 'xhttp', 'splithttp'}
                  .contains(network) &&
              path is! String) {
            issues.add('invalid_transport_field:$tag:$network:path');
          }
          final headers = transportSettings['headers'];
          if (headers != null && headers is! Map) {
            issues.add('invalid_transport_field:$tag:$network:headers');
          }
          if (headers is Map) {
            for (final entry in headers.entries) {
              final name = entry.key;
              final value = entry.value;
              if (name is! String || name.trim().isEmpty ||
                  value is! String || value.contains('\r') ||
                  value.contains('\n') || value.contains('\u0000')) {
                issues.add('invalid_transport_field:$tag:$network:headers.entry');
                break;
              }
              if (network == 'ws' && name.toLowerCase() == 'host') {
                final hostValue = value.trim();
                final bracketedIpv6 = hostValue.startsWith('[') &&
                    hostValue.endsWith(']') &&
                    InternetAddress.tryParse(
                      hostValue.substring(1, hostValue.length - 1),
                    )?.type == InternetAddressType.IPv6;
                if (hostValue.isEmpty ||
                    (!KingNetworkIdentityCamouflageEngine.isValidDnsName(hostValue) &&
                     InternetAddress.tryParse(hostValue) == null &&
                     !bracketedIpv6)) {
                  issues.add('invalid_transport_field:$tag:ws:headers.Host');
                  break;
                }
              }
            }
          }
          if (const {'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
            final host = transportSettings['host'];
            if (host != null && host is! String) {
              issues.add('invalid_transport_field:$tag:$network:host');
            }
          }
          if (network == 'grpc') {
            for (final field in ['serviceName', 'authority']) {
              final value = transportSettings[field];
              if (value != null && value is! String) {
                issues.add('invalid_transport_field:$tag:grpc:$field');
              }
            }
            final multiMode = transportSettings['multiMode'];
            if (multiMode != null && multiMode is! bool) {
              issues.add('invalid_transport_field:$tag:grpc:multiMode');
            }
          }
          if (network == 'http') {
            final host = transportSettings['host'];
            if (host != null &&
                (host is! List || host.any((item) => item is! String))) {
              issues.add('invalid_transport_field:$tag:http:host');
            }
          }
        }
        final finalMask = stream['finalmask'];
        if (finalMask != null && !_validFinalMaskForCompatibility(finalMask)) {
          issues.add('invalid_finalmask:$tag');
        }
        if (network == 'hysteria') {
          final hysteria = stream['hysteriaSettings'];
          final timeout = hysteria is Map ? hysteria['udpIdleTimeout'] : null;
          if (hysteria is! Map || hysteria['version'] != 2 ||
              (hysteria['auth'] != null && hysteria['auth'] is! String) ||
              (timeout != null &&
               (timeout is! int ||
                (timeout != 0 && (timeout < 2 || timeout > 600))))) {
            issues.add('invalid_hysteria_settings:$tag');
          }
        }
        final security = (stream['security'] ?? 'none').toString().toLowerCase();
        if (security == 'tls' && stream['tlsSettings'] is! Map) {
          issues.add('tls_settings_missing:$tag');
        }
        if (security == 'reality' && stream['realitySettings'] is! Map) {
          issues.add('reality_settings_missing:$tag');
        }
        if (security == 'reality' && stream['realitySettings'] is Map) {
          // Reality is authenticated independently from ordinary TLS. Validate
          // its identity material, but never rewrite it as a TLS camouflage.
          final reality = stream['realitySettings'] as Map;
          final serverName = (reality['serverName'] ?? '').toString().trim();
          final publicKey = (reality['publicKey'] ?? '').toString().trim();
          if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(serverName)) {
            issues.add('invalid_reality_server_name:$tag');
          }
          var publicKeyValid = false;
          try {
            final normalized = publicKey.replaceAll('-', '+').replaceAll('_', '/');
            publicKeyValid = base64.normalize(normalized).length >= 40 &&
                base64.decode(base64.normalize(normalized)).length == 32;
          } catch (_) {
            publicKeyValid = false;
          }
          if (!publicKeyValid) {
            issues.add('invalid_reality_public_key:$tag');
          }
          final fingerprint = reality['fingerprint'];
          if (fingerprint != null &&
              (fingerprint is! String ||
               !_validRealityFingerprints.contains(fingerprint.toLowerCase()))) {
            issues.add('invalid_reality_fingerprint:$tag');
          }
          final spiderX = reality['spiderX'];
          if (spiderX != null &&
              (spiderX is! String || spiderX.length > 2048 ||
               !spiderX.startsWith('/') || spiderX.contains('\r') ||
               spiderX.contains('\n') || spiderX.contains('\u0000'))) {
            issues.add('invalid_reality_spider_x:$tag');
          }
          final shortId = reality['shortId'];
          if (shortId != null) {
            final value = shortId.toString().trim();
            if (value.length > 16 || value.length.isOdd ||
                !RegExp(r'^[0-9a-fA-F]*$').hasMatch(value)) {
              issues.add('invalid_reality_short_id:$tag');
            }
          }
        }
        if (!const {'none', 'tls', 'reality'}.contains(security)) {
          issues.add('unsupported_security_name:$tag:$security');
        }

        final socket = stream['sockopt'];
        if (socket != null && socket is! Map) {
          issues.add('invalid_sockopt:$tag');
        }
        if (socket is Map) {
          final dialer = (socket['dialerProxy'] ?? '').toString().trim();
          if (dialer.isNotEmpty) {
            dialerTargets.add(dialer);
            if (!outboundTags.contains(dialer)) {
              issues.add('unresolved_dialer_proxy:$tag:$dialer');
            }
          }
          final maxSeg = socket['tcpMaxSeg'];
          if (maxSeg != null &&
              (maxSeg is! num || maxSeg < 536 || maxSeg > 65535)) {
            issues.add('invalid_tcp_max_segment:$tag');
          }
          final keepAlive = socket['tcpKeepAliveInterval'];
          if (keepAlive != null &&
              (keepAlive is! num || keepAlive < 0 || keepAlive > 86400)) {
            issues.add('invalid_tcp_keepalive:$tag');
          }
          final keepAliveIdle = socket['tcpKeepAliveIdle'];
          if (keepAliveIdle != null &&
              (keepAliveIdle is! num || keepAliveIdle < 0 ||
                  keepAliveIdle > 86400)) {
            issues.add('invalid_tcp_keepalive_idle:$tag');
          }
          final userTimeout = socket['tcpUserTimeout'];
          if (userTimeout != null &&
              (userTimeout is! num || userTimeout < 0 ||
                  userTimeout > 2147483647 || userTimeout % 1 != 0)) {
            issues.add('invalid_tcp_user_timeout:$tag');
          }
          final windowClamp = socket['tcpWindowClamp'];
          if (windowClamp != null &&
              (windowClamp is! num || windowClamp < 1 ||
                  windowClamp > 2147483647 || windowClamp % 1 != 0)) {
            issues.add('invalid_tcp_window_clamp:$tag');
          }
          final mptcp = socket['tcpMptcp'];
          if (mptcp != null && mptcp is! bool) {
            issues.add('invalid_tcp_mptcp:$tag');
          }
          final congestion = socket['tcpcongestion'];
          if (congestion != null &&
              (congestion is! String ||
                  !RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(congestion))) {
            issues.add('invalid_tcp_congestion:$tag');
          }
          for (final option in ['tcpFastOpen', 'tcpNoDelay']) {
            final value = socket[option];
            if (value != null && value is! bool) {
              issues.add('invalid_socket_boolean:$tag:$option');
            }
          }
          final mark = socket['mark'];
          if (mark != null &&
              (mark is! num || mark < 0 || mark > 65535 || mark % 1 != 0)) {
            issues.add('invalid_socket_mark:$tag');
          }
          final tproxy = socket['tproxy'];
          if (tproxy != null &&
              !const {'off', 'redirect', 'tproxy'}.contains(tproxy.toString())) {
            issues.add('invalid_socket_tproxy:$tag');
          }
          final strategy = socket['domainStrategy'];
          if (strategy != null &&
              !const {'AsIs', 'UseIP', 'UseIPv4', 'UseIPv6'}
                  .contains(strategy.toString())) {
            issues.add('invalid_socket_domain_strategy:$tag');
          }
          final proxySettings = socket['proxySettings'];
          if (proxySettings != null && proxySettings is! Map) {
            issues.add('invalid_proxy_settings:$tag');
          } else if (proxySettings is Map) {
            final proxyTag = (proxySettings['tag'] ?? '').toString().trim();
            if (proxyTag.isNotEmpty && !outboundTags.contains(proxyTag)) {
              issues.add('unresolved_proxy_settings:$tag:$proxyTag');
            }
          }
        }

        final tls = stream['tlsSettings'];
        if (tls != null && tls is! Map) {
          issues.add('invalid_tls_settings:$tag');
        } else if (tls is Map) {
          const versions = {'1.0': 10, '1.1': 11, '1.2': 12, '1.3': 13};
          final minVersion = tls['minVersion'];
          final maxVersion = tls['maxVersion'];
          if (minVersion != null && !versions.containsKey(minVersion.toString())) {
            issues.add('invalid_tls_min_version:$tag');
          }
          if (maxVersion != null && !versions.containsKey(maxVersion.toString())) {
            issues.add('invalid_tls_max_version:$tag');
          }
          if (minVersion != null && maxVersion != null &&
              versions.containsKey(minVersion.toString()) &&
              versions.containsKey(maxVersion.toString()) &&
              versions[minVersion.toString()]! > versions[maxVersion.toString()]!) {
            issues.add('invalid_tls_version_range:$tag');
          }
          for (final field in ['serverName', 'fingerprint', 'verifyPeerCertByName']) {
            final value = tls[field];
            if (value != null && value is! String) {
              issues.add('invalid_tls_field:$tag:$field');
            }
          }
          final tlsServerName = tls['serverName'];
          if (tlsServerName is String && !_validTlsNameOrIp(tlsServerName)) {
            issues.add('invalid_tls_server_name:$tag');
          }
          final verifyNames = tls['verifyPeerCertByName'];
          if (verifyNames is String && (verifyNames.trim().isEmpty ||
              verifyNames.split(',').any((name) => !_validTlsNameOrIp(name)))) {
            issues.add('invalid_tls_verify_peer_name:$tag');
          }
          final pins = tls['pinnedPeerCertSha256'];
          if (pins != null && !_validPinnedPeerCertSha256(pins)) {
            issues.add('invalid_tls_certificate_pin:$tag');
          }
          final certificates = tls['certificates'];
          if (certificates != null && !_validTlsCertificates(certificates)) {
            issues.add('invalid_tls_certificates:$tag');
          }
          final disableSystemRoot = tls['disableSystemRoot'];
          if (disableSystemRoot != null && disableSystemRoot is! bool) {
            issues.add('invalid_tls_disable_system_root:$tag');
          }
          final useSystemCA = tls['useSystemCA'];
          if (useSystemCA != null && useSystemCA is! bool) {
            issues.add('invalid_tls_use_system_ca:$tag');
          }
          final allowInsecure = tls['allowInsecure'];
          if (allowInsecure != null && allowInsecure is! bool) {
            issues.add('invalid_tls_field:$tag:allowInsecure');
          } else if (allowInsecure == true) {
            // Never accept a configuration that disables peer certificate
            // verification. Existing caller-owned TLS settings are preserved
            // by transformations only when they pass this security gate.
            issues.add('tls_certificate_validation_disabled:$tag');
          }
          final alpn = tls['alpn'];
          if (alpn != null &&
              (alpn is! List && alpn is! String ||
               alpn is List && alpn.any((value) => value is! String || value.trim().isEmpty) ||
               alpn is String && alpn.trim().isEmpty)) {
            issues.add('invalid_tls_alpn:$tag');
          }
          final ech = tls['echConfigList'];
          if (ech != null &&
              (minVersion?.toString() != '1.3' ||
               !_validEchConfigList(ech, tls))) {
            issues.add('invalid_ech_tls_policy:$tag');
          }
        }
      }

      final mux = outbound['mux'];
      if (mux != null && mux is! Map) {
        issues.add('invalid_mux:$tag');
      } else if (mux is Map) {
        final enabled = mux['enabled'];
        if (enabled != null && enabled is! bool) {
          issues.add('invalid_mux_enabled:$tag');
        }
        final concurrency = mux['concurrency'];
        // Xray uses -1 as the explicit disabled-mux sentinel. Accept it only
        // when the same outbound is explicitly disabled; never treat it as a
        // valid concurrency value for an enabled/unspecified mux.
        final disabledMux = enabled == false;
        if (concurrency != null &&
            (concurrency is! int ||
                concurrency > 1024 ||
                (concurrency == -1 ? !disabledMux : concurrency < 1))) {
          issues.add('invalid_mux_concurrency:$tag');
        }
      }
      final outboundSettings = outbound['settings'];
      final fragment = outboundSettings is Map ? outboundSettings['fragment'] : null;
      final reservedFragmentTag =
          tag == 'frag-out' || tag.startsWith('frag-out-') ||
          tag == 'king-fragment-out' || tag.startsWith('king-fragment-out-') ||
          tag == 'king-frag-out' || tag.startsWith('king-frag-out-');
      if (fragment != null) {
        if (protocol != 'freedom' || fragment is! Map ||
            !_validFragmentPackets(fragment['packets'] ?? '') ||
            !_validInt32Range(fragment['length'], minimum: 1) ||
            !_validInt32Range(fragment['interval'], minimum: 0) ||
            (fragment['maxSplit'] != null &&
                !_validInt32Range(fragment['maxSplit'], minimum: 0)) ||
            (outboundSettings is Map && outboundSettings['noise'] != null) ||
            !_validFragmentNoise(outboundSettings is Map
                ? outboundSettings['noises']
                : null)) {
          issues.add('invalid_fragment_outbound');
        } else if (tag.isNotEmpty) {
          fragmentTags.add(tag);
        }
      } else if (reservedFragmentTag && dialerTargets.contains(tag)) {
        // A reserved tag is only interpreted as a Fragment helper when the
        // proxy actually routes through it; an unrelated user-owned freedom
        // outbound with the same label remains valid and untouched.
        issues.add('invalid_fragment_outbound');
      }
    }

    for (final inbound in inbounds) {
      final tag = (inbound['tag'] ?? '').toString();
      final protocol = (inbound['protocol'] ?? '').toString();
      if (inbound['tag'] != null && inbound['tag'] is! String) {
        issues.add('invalid_inbound_tag:$tag');
      }
      if (inbound['protocol'] is! String || protocol.isEmpty) {
        issues.add('inbound_protocol_missing:$tag');
      }
      final listen = inbound['listen'];
      if (listen != null && listen is! String) {
        issues.add('invalid_inbound_listen:$tag');
      }
      final port = inbound['port'];
      // Xray accepts both a single numeric port and an inclusive string range.
      // Reject malformed ranges without treating valid user ranges as broken.
      if (port != null && !_validPortValue(port)) {
        issues.add('invalid_inbound_port:$tag');
      }
      final settings = inbound['settings'];
      if (settings != null && settings is! Map) {
        issues.add('invalid_inbound_settings:$tag');
      }
      final sniffing = inbound['sniffing'];
      if (sniffing != null && sniffing is! Map) {
        issues.add('invalid_inbound_sniffing:$tag');
      } else if (sniffing is Map) {
        for (final field in ['enabled', 'metadataOnly', 'routeOnly']) {
          final value = sniffing[field];
          if (value != null && value is! bool) {
            issues.add('invalid_inbound_sniffing_field:$tag:$field');
          }
        }
        for (final field in ['destOverride', 'domainsExcluded']) {
          final value = sniffing[field];
          if (value != null &&
              (value is! List || value.any((item) => item is! String))) {
            issues.add('invalid_inbound_sniffing_field:$tag:$field');
          }
        }
      }
      final stream = inbound['streamSettings'];
      if (stream != null && stream is! Map) {
        issues.add('invalid_inbound_stream_settings:$tag');
      }
    }

    final dns = decoded['dns'];
    if (dns != null && dns is! Map) issues.add('invalid_dns_object');
    if (dns is Map) {
      final servers = dns['servers'];
      if (servers != null && servers is! List) {
        issues.add('invalid_dns_servers');
      } else if (servers is List) {
        for (var i = 0; i < servers.length; i++) {
          final item = servers[i];
          if (item is! String && item is! Map) {
            issues.add('invalid_dns_server_entry:$i');
          } else if (item is Map) {
            final address = (item['address'] ?? '').toString().trim();
            if (address.isEmpty) issues.add('invalid_dns_server_address:$i');
            final port = item['port'];
            if (port != null &&
                (port is! num || port < 1 || port > 65535 || port % 1 != 0)) {
              issues.add('invalid_dns_server_port:$i');
            }
            for (final field in ['domains', 'expectIPs']) {
              final values = item[field];
              if (values != null &&
                  (values is! List || values.any((value) => value is! String))) {
                issues.add('invalid_dns_server_field:$i:$field');
              }
            }
          }
        }
      }
      final strategy = dns['queryStrategy'];
      if (strategy != null &&
          !const {'UseIP', 'UseIPv4', 'UseIPv6'}.contains(strategy.toString())) {
        issues.add('invalid_dns_query_strategy');
      }
    }

    final routing = decoded['routing'];
    if (routing != null && routing is! Map) issues.add('invalid_routing_object');
    if (routing is Map) {
      final domainStrategy = routing['domainStrategy'];
      if (domainStrategy != null &&
          !const {'AsIs', 'IPIfNonMatch', 'IPOnDemand'}
              .contains(domainStrategy.toString())) {
        issues.add('invalid_routing_domain_strategy');
      }

      // Collect balancers before checking rules because rules may reference
      // them regardless of their position in the JSON document.
      final balancers = routing['balancers'];
      if (balancers != null && balancers is! List) {
        issues.add('invalid_routing_balancers');
      } else if (balancers is List) {
        for (var i = 0; i < balancers.length; i++) {
          final balancer = balancers[i];
          if (balancer is! Map) {
            issues.add('invalid_routing_balancer:$i');
            continue;
          }
          final tag = (balancer['tag'] ?? '').toString().trim();
          if (tag.isEmpty) {
            issues.add('missing_routing_balancer_tag:$i');
          } else if (!balancerTags.add(tag)) {
            issues.add('duplicate_routing_balancer_tag:$tag');
          }
          final fallback = (balancer['fallbackTag'] ?? '').toString().trim();
          if (fallback.isNotEmpty && !outboundTags.contains(fallback)) {
            issues.add('unresolved_balancer_fallback:$tag:$fallback');
          }
          final selector = balancer['selector'];
          if (selector != null &&
              (selector is! List || selector.any((item) => item is! String || item.trim().isEmpty))) {
            issues.add('invalid_routing_balancer_selector:$tag');
          }
        }
      }

      final rules = routing['rules'];
      if (rules != null && rules is! List) {
        issues.add('invalid_routing_rules');
      } else if (rules is List) {
        for (var i = 0; i < rules.length; i++) {
          final rule = rules[i];
          if (rule is! Map) {
            issues.add('invalid_routing_rule:$i');
            continue;
          }
          final rawInboundTags = rule['inboundTag'];
          final referencedInboundTags = rawInboundTags is List
              ? rawInboundTags
              : rawInboundTags is String
                  ? <String>[rawInboundTags]
                  : const <dynamic>[];
          if (rawInboundTags != null &&
              (rawInboundTags is! List && rawInboundTags is! String ||
               referencedInboundTags.any((item) => item is! String || item.trim().isEmpty))) {
            issues.add('invalid_routing_inbound_tags:$i');
          } else {
            for (final inboundTag in referencedInboundTags.cast<String>()) {
              if (!inboundTags.contains(inboundTag)) {
                issues.add('unresolved_routing_inbound:$inboundTag');
              }
            }
          }

          final outboundTag = (rule['outboundTag'] ?? '').toString().trim();
          final balancerTag = (rule['balancerTag'] ?? '').toString().trim();
          if (outboundTag.isNotEmpty && balancerTag.isNotEmpty) {
            issues.add('conflicting_routing_targets:$i');
          } else if (outboundTag.isNotEmpty && !outboundTags.contains(outboundTag)) {
            issues.add('unresolved_routing_outbound:$outboundTag');
          } else if (balancerTag.isNotEmpty && !balancerTags.contains(balancerTag)) {
            issues.add('unresolved_routing_balancer:$balancerTag');
          } else if (outboundTag.isEmpty && balancerTag.isEmpty) {
            issues.add('missing_routing_target:$i');
          }
        }
      }
    }

    if (fragmentTags.isNotEmpty) {
      final proxy = _natProxyOut(decoded);
      final stream = proxy?['streamSettings'];
      final socket = stream is Map ? stream['sockopt'] : null;
      final dialer = socket is Map ? (socket['dialerProxy'] ?? '').toString() : '';
      if (!fragmentTags.contains(dialer)) {
        issues.add('fragment_outbound_not_routed');
      }
    }
    return issues.toSet().toList(growable: false);
  }

  static bool isCompatible(String config) => inspect(config).isEmpty;
}
/// Apply one transformation only when its resulting Xray document remains
/// structurally valid. This isolates a malformed optional component instead
/// of rolling back unrelated transformations already applied to the config.
String _natApplyCompatibleTransform(
  String config,
  String Function(String) transform,
) {
  try {
    final candidate = transform(config);
    if (candidate == config) return config;
    return KingXrayConfigCompatibilityEngine.isCompatible(candidate)
        ? candidate
        : config;
  } catch (error, stackTrace) {
    // An adapter exception is local to this component. Preserve the last
    // valid config and allow the remaining independent components to run.
    logError(error, stackTrace);
    return config;
  }
}

/// Unified status and lossless JSON round-trip boundary for the complete
/// configuration-forgery pipeline. This layer never invents or silently drops
/// caller-owned keys; unsupported or malformed input is reported explicitly.
class KingConfigForgeryEngine {
  KingConfigForgeryEngine._();

  // Xray's documented uTLS fingerprint identifiers. Validation is deliberately
  // allow-list based: arbitrary strings must not be reported as valid profiles.
  static const Set<String> _tlsFingerprintProfiles = <String>{
    'chrome', 'firefox', 'safari', 'ios', 'android', 'edge',
    '360', 'qq', 'random', 'randomized', 'randomizednoalpn',
    'hellogolang', 'hellochrome', 'hellofirefox', 'hellosafari',
    'helloios', 'helloandroid', 'helloedge', 'hello360', 'helloqq',
    'hellorandomized', 'hellorandomizedalpn', 'hellorandomizednoalpn',
  };

  static const Set<String> supportedFeatures = <String>{
    'config_round_trip', 'sni_host_preservation', 'tls_fingerprint_validation',
    'alpn_serialization', 'ech_preservation', 'ip_forgery', 'ip_configuration',
    'ip_range_pool', 'domain_forgery', 'domain_configuration', 'host_forgery', 'sni_forgery',
    'dns_configuration', 'dns_substitution', 'dns_query_strategy', 'port_configuration',
    'tls_fingerprint_forgery', 'alpn_configuration', 'ech_configuration',
    'tls_configuration', 'certificate_security_parameters',
    'header_configuration', 'websocket_host_path', 'http_host_headers',
    'reality_parameters', 'cdn_endpoint_configuration',
    'fragment_configuration', 'dpi_compatibility',
    'fragmentation_configuration', 'packet_segmentation',
    'tls_fingerprint_profiles', 'tls_handshake_configuration',
    'sni_host_transformation', 'alpn_selection', 'header_transformation',
    'transport_compatibility', 'protocol_compatibility',
    'traffic_transformation_profiles', 'fragment_preservation',
    'header_preservation', 'reality_compatibility',
  };

  static Object? _canonical(Object? value) {
    if (value is Map) {
      final keys = value.keys.map((key) => key.toString()).toList()..sort();
      return <String, Object?>{
        for (final key in keys) key: _canonical(value[key]),
      };
    }
    if (value is List) {
      return value.map<Object?>((item) => _canonical(item)).toList();
    }
    return value;
  }

  /// Returns a semantically lossless JSON serialization, or null when the
  /// document is malformed/incompatible. Unknown fields are retained.
  static String? roundTrip(String config) {
    try {
      final decoded = jsonDecode(config);
      if (decoded is! Map<String, dynamic>) return null;
      if (!KingXrayConfigCompatibilityEngine.isCompatible(config)) return null;
      final encoded = jsonEncode(decoded);
      final reparsed = jsonDecode(encoded);
      if (jsonEncode(_canonical(decoded)) != jsonEncode(_canonical(reparsed))) {
        return null;
      }
      return encoded;
    } catch (_) {
      return null;
    }
  }

  /// Applies each compatible component through the guarded pipeline.
  /// Component adapters decide independently whether they can run; invalid
  /// transformed output is rolled back to the untouched input configuration.
  static String applyProfile(String config, Server server, int variant) {
    // Do not make the entire forgery family all-or-nothing. The fragment and
    // transport helpers validate their own protocol requirements, while the
    // profile transformer validates and applies each requested component
    // independently. This lets a TLS/REALITY/header/DNS component survive
    // when an unrelated strategy member is incompatible with this server.
    if (variant <= 0 || variant >= _natSpecs.length) {
      final fallback = KingNetworkIdentityCamouflageEngine.applyConfig(
        config, server, forceAll: sniSpoofAll,
      );
      return KingXrayConfigCompatibilityEngine.isCompatible(fallback)
          ? fallback : config;
    }
    if (!KingXrayConfigCompatibilityEngine.isCompatible(config)) return config;
    // Validate each family boundary separately. A malformed optional
    // component is skipped without discarding earlier valid transformations.
    var transformed = _natApplyCompatibleTransform(
      config,
      (value) => KingFragmentEngine.apply(value, server, variant),
    );
    transformed = _natApplyCompatibleTransform(
      transformed,
      (value) => KingTrafficTransformationEngine.apply(
        value, server, variant,
      ),
    );
    if (_natSpecs[variant].sniSwap == null) {
      transformed = _natApplyCompatibleTransform(
        transformed,
        (value) => KingNetworkIdentityCamouflageEngine.applyConfig(
          value, server, forceAll: sniSpoofAll,
        ),
      );
    }
    return KingXrayConfigCompatibilityEngine.isCompatible(transformed)
        ? transformed
        : config;
  }

  /// Atomically applies explicit, owner-supplied configuration overrides.
  /// Supported keys: address, port, ipPool, domainPool, ipRangeCidr,
  /// serverName, host, path, headers,
  /// fingerprint, alpn, echConfigList, dns, reality, fragment, tcpMaxSeg.
  /// Any invalid value or Xray incompatibility rolls the whole change back.
  /// Lazily enumerates every address in an IPv4/IPv6 CIDR range.
  /// It deliberately has no hidden global cap; callers can consume a prefix
  /// with take(n) or stream the range through a cancellable scanner.
  static Iterable<String> expandIpRange(String cidr) sync* {
    final parts = cidr.trim().split('/');
    if (parts.length != 2) return;
    final address = InternetAddress.tryParse(parts[0].trim());
    final prefix = int.tryParse(parts[1].trim());
    if (address == null || prefix == null) return;
    final bytes = address.rawAddress;
    final bits = bytes.length * 8;
    if (prefix < 0 || prefix > bits) return;
    var value = BigInt.zero;
    for (final byte in bytes) {
      value = (value << 8) | BigInt.from(byte);
    }
    final hostBits = bits - prefix;
    final network = (value >> hostBits) << hostBits;
    final end = network + (BigInt.one << hostBits) - BigInt.one;
    for (var current = network; current <= end; current += BigInt.one) {
      final raw = List<int>.generate(bytes.length, (index) {
        final shift = (bytes.length - index - 1) * 8;
        return ((current >> shift) & BigInt.from(255)).toInt();
      }, growable: false);
      yield InternetAddress.fromRawAddress(Uint8List.fromList(raw)).address;
    }
  }

  /// Atomically materializes one page of a CIDR range for Xray endpoint
  /// pools. The range itself is unbounded and resumable through [offset];
  /// [limit] bounds only this in-memory page, never the total address space.
  /// IPv4 network/broadcast addresses are excluded except for /31 and /32.
  static List<String>? _expandIpCidr(
    String cidr, {
    BigInt? offset,
    int limit = 4096,
  }) {
    try {
      final parts = cidr.trim().split('/');
      if (parts.length != 2) return null;
      final address = InternetAddress.tryParse(parts[0]);
      final prefix = int.tryParse(parts[1]);
      if (address == null || prefix == null) return null;
      final bytes = address.rawAddress;
      final bits = bytes.length * 8;
      if (prefix < 0 || prefix > bits) return null;
      var base = BigInt.zero;
      for (final byte in bytes) {
        base = (base << 8) | BigInt.from(byte);
      }
      final hostBits = bits - prefix;
      final hostMask = hostBits == 0
          ? BigInt.zero : (BigInt.one << hostBits) - BigInt.one;
      final network = base & ~hostMask;
      var first = network;
      var last = network | hostMask;
      if (bytes.length == 4 && prefix <= 30) {
        first += BigInt.one;
        last -= BigInt.one;
      }
      final count = last - first + BigInt.one;
      final startOffset = offset ?? BigInt.zero;
      if (count <= BigInt.zero || startOffset < BigInt.zero || limit <= 0) return null;
      final pageStart = first + startOffset;
      if (pageStart > last) return <String>[];
      final requestedEnd = pageStart + BigInt.from(limit - 1);
      final pageEnd = requestedEnd < last ? requestedEnd : last;
      final result = <String>[];
      for (var value = pageStart; value <= pageEnd; value += BigInt.one) {
        var remaining = value;
        final output = List<int>.filled(bytes.length, 0);
        for (var i = bytes.length - 1; i >= 0; i--) {
          output[i] = (remaining & BigInt.from(255)).toInt();
          remaining >>= 8;
        }
        result.add(InternetAddress.fromRawAddress(Uint8List.fromList(output)).address);
      }
      return result;
    } catch (_) {
      return null;
    }
  }

  /// Applies a complete, structured Xray profile as one atomic operation.
  ///
  /// [rootComponents] updates root-level Xray sections such as inbounds, DNS,
  /// routing, policy, observatory, stats and logging. [proxyComponents]
  /// updates the selected proxy outbound. [trafficComponents] merges into
  /// that outbound's streamSettings, allowing transport, TLS/Reality, sockopt
  /// and protocol-specific transport sections to be composed together.
  ///
  /// Maps merge recursively; lists and scalar values replace atomically.
  /// The complete document must pass the compatibility engine or the
  /// untouched input is returned. Existing unrelated fields are preserved.
  static String applyFullProfile(
    String config, {
    Map<String, dynamic>? rootComponents,
    Map<String, dynamic>? proxyComponents,
    Map<String, dynamic>? trafficComponents,
  }) {
    if (rootComponents == null &&
        proxyComponents == null &&
        trafficComponents == null) return config;
    try {
      final original = jsonDecode(config);
      if (original is! Map<String, dynamic> ||
          !KingXrayConfigCompatibilityEngine.isCompatible(config)) {
        return config;
      }
      final decoded = jsonDecode(jsonEncode(original)) as Map<String, dynamic>;

      void mergeInto(Map target, Map<String, dynamic> patch) {
        for (final entry in patch.entries) {
          final current = target[entry.key];
          final value = entry.value;
          if (current is Map && value is Map<String, dynamic>) {
            final nested = Map<String, dynamic>.from(current);
            mergeInto(nested, value);
            target[entry.key] = nested;
          } else {
            target[entry.key] = jsonDecode(jsonEncode(value));
          }
        }
      }

      if (rootComponents != null) mergeInto(decoded, rootComponents);
      if (proxyComponents != null || trafficComponents != null) {
        final proxy = _natProxyOut(decoded);
        if (proxy == null) return config;
        if (proxyComponents != null) mergeInto(proxy, proxyComponents);
        if (trafficComponents != null) {
          final rawStream = proxy['streamSettings'];
          if (rawStream != null && rawStream is! Map) return config;
          final stream = rawStream is Map
              ? Map<String, dynamic>.from(rawStream)
              : <String, dynamic>{};
          mergeInto(stream, trafficComponents);
          proxy['streamSettings'] = stream;
        }
      }

      final output = jsonEncode(decoded);
      return KingXrayConfigCompatibilityEngine.isCompatible(output)
          ? output
          : config;
    } catch (_) {
      return config;
    }
  }

  static String applyConfiguration(
    String config, {
    String? address,
    int? port,
    List<String>? ipPool,
    List<String>? domainPool,
    String? ipRangeCidr,
    BigInt? ipRangeOffset,
    int ipRangePageSize = 4096,
    String? serverName,
    String? host,
    String? path,
    String? serviceName,
    Map<String, String>? headers,
    String? fingerprint,
    List<String>? alpn,
    String? echConfigList,
    Map<String, dynamic>? tlsOptions,
    Map<String, dynamic>? dns,
    bool replaceDnsServers = false,
    Map<String, dynamic>? reality,
    Map<String, dynamic>? fragment,
    int? tcpMaxSeg,
  }) {
    try {
      final original = jsonDecode(config);
      if (original is! Map<String, dynamic> ||
          !KingXrayConfigCompatibilityEngine.isCompatible(config)) return config;
      final decoded = jsonDecode(jsonEncode(original)) as Map<String, dynamic>;
      final proxy = _natProxyOut(decoded);
      final settings = proxy?['settings'];
      if (proxy == null || settings is! Map) return config;
      final endpointKey = settings['vnext'] is List ? 'vnext' : 'servers';
      final endpoints = settings[endpointKey];
      final primary = endpoints is List && endpoints.isNotEmpty &&
          endpoints.first is Map ? endpoints.first as Map : null;
      final expandedRange = ipRangeCidr == null
          ? null
          : _expandIpCidr(
              ipRangeCidr,
              offset: ipRangeOffset ?? BigInt.zero,
              limit: ipRangePageSize,
            );
      if (ipRangeCidr != null && expandedRange == null) return config;
      if ((address != null || port != null || ipPool != null ||
          domainPool != null || ipRangeCidr != null) && primary == null) return config;
      final rawStream = proxy['streamSettings'];
      if (rawStream != null && rawStream is! Map) return config;
      final stream = rawStream is Map
          ? Map<String, dynamic>.from(rawStream)
          : <String, dynamic>{};
      final security = (stream['security'] ?? 'none').toString();
      final network = (stream['method'] ?? stream['network'] ?? 'tcp')
          .toString().toLowerCase();
      final tls = stream['tlsSettings'] is Map
          ? Map<String, dynamic>.from(stream['tlsSettings'] as Map)
          : <String, dynamic>{};

      if (address != null) {
        final value = address.trim();
        if (value.isEmpty || value.length > 253 ||
            (InternetAddress.tryParse(value) == null &&
             !KingNetworkIdentityCamouflageEngine.isValidDnsName(value))) return config;
        primary!['address'] = value;
      }
      if (port != null) {
        if (port < 1 || port > 65535) return config;
        primary!['port'] = port;
      }
      if (ipPool != null || domainPool != null || expandedRange != null) {
        final normalized = <String>[];
        if (ipPool != null) {
          if (ipPool.isEmpty) return config;
          for (final raw in ipPool) {
            final value = raw.trim();
            if (InternetAddress.tryParse(value) == null || normalized.contains(value)) return config;
            normalized.add(value);
          }
        }
        if (expandedRange != null) {
          for (final value in expandedRange) {
            if (normalized.contains(value)) return config;
            normalized.add(value);
          }
        }
        if (domainPool != null) {
          if (domainPool.isEmpty) return config;
          for (final raw in domainPool) {
            final value = raw.trim().toLowerCase();
            if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(value) ||
                normalized.contains(value)) return config;
            normalized.add(value);
          }
        }
        if (normalized.isEmpty) return config;
        // The explicit pool replaces only the selected primary endpoint.
        // Preserve every secondary caller-owned endpoint and its metadata.
        final retainedEndpoints = endpoints is List
            ? endpoints.skip(1).toList(growable: false)
            : const <dynamic>[];
        settings[endpointKey] = <dynamic>[
          for (final endpoint in normalized)
            <String, dynamic>{...Map<String, dynamic>.from(primary!), 'address': endpoint},
          ...retainedEndpoints,
        ];
      }
      if (serverName != null || fingerprint != null ||
          alpn != null || echConfigList != null) {
        if (security != 'tls' || stream['realitySettings'] != null) return config;
        if (serverName != null) {
          if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(serverName)) return config;
          tls['serverName'] = serverName;
        }
        if (fingerprint != null) {
          final value = fingerprint.toLowerCase();
          if (!_tlsFingerprintProfiles.contains(value)) return config;
          tls['fingerprint'] = value;
        }
        if (alpn != null) {
          if (alpn.isEmpty || alpn.length > 8 ||
              alpn.any((value) => value.isEmpty || value.length > 32 ||
                !RegExp(r'^[A-Za-z0-9._/-]+$').hasMatch(value))) return config;
          tls['alpn'] = List<String>.from(alpn);
        }
        if (echConfigList != null) {
          if (echConfigList.isEmpty) return config;
          if (tls['minVersion'] != null && tls['minVersion'] != '1.3') return config;
          tls['minVersion'] = '1.3';
          tls['echConfigList'] = echConfigList;
        }
        stream['tlsSettings'] = tls;
      }
      if (tlsOptions != null) {
        if (security != 'tls' || stream['realitySettings'] != null) return config;
        const allowedTlsOptions = <String>{
          'minVersion', 'maxVersion', 'cipherSuites', 'certificates',
          'disableSystemRoot', 'useSystemCA', 'pinnedPeerCertSha256',
          'pinnedPeerCertificateChainSha256', 'verifyPeerCertByName',
          'allowInsecure', 'serverName', 'fingerprint', 'alpn', 'echConfigList',
        };
        if (tlsOptions.keys.any((key) => !allowedTlsOptions.contains(key))) return config;
        if (tlsOptions['allowInsecure'] == true) return config;
        final normalizedOptions = Map<String, dynamic>.from(tlsOptions);
        if (normalizedOptions.containsKey('pinnedPeerCertificateChainSha256')) {
          if (normalizedOptions.containsKey('pinnedPeerCertSha256')) return config;
          final converted = KingXrayConfigCompatibilityEngine._legacyPinsToHex(
            normalizedOptions.remove('pinnedPeerCertificateChainSha256'),
          );
          if (converted == null) return config;
          normalizedOptions['pinnedPeerCertSha256'] = converted;
        }
        for (final entry in normalizedOptions.entries) {
          final value = entry.value;
          if (entry.key == 'allowInsecure' && value is! bool) return config;
          if ((entry.key == 'disableSystemRoot' || entry.key == 'useSystemCA') && value is! bool) return config;
          if (entry.key == 'minVersion' || entry.key == 'maxVersion' ||
              entry.key == 'serverName' || entry.key == 'verifyPeerCertByName' ||
              entry.key == 'fingerprint' || entry.key == 'echConfigList' ||
              entry.key == 'pinnedPeerCertSha256') {
            if (value is! String || value.isEmpty) return config;
          }
          if (entry.key == 'cipherSuites' && (value is! String || value.isEmpty)) return config;
          if (entry.key == 'alpn' && (value is! List || value.isEmpty ||
              value.length > 8 || value.any((item) => item is! String || item.isEmpty || item.length > 32))) return config;
          if (entry.key == 'certificates' && !KingXrayConfigCompatibilityEngine._validTlsCertificates(value)) return config;
          if (entry.key == 'pinnedPeerCertSha256' && !KingXrayConfigCompatibilityEngine._validPinnedPeerCertSha256(value)) return config;
        }
        if (normalizedOptions['serverName'] is String &&
            !KingXrayConfigCompatibilityEngine._validTlsNameOrIp(normalizedOptions['serverName'] as String)) return config;
        if (normalizedOptions['verifyPeerCertByName'] is String &&
            (normalizedOptions['verifyPeerCertByName'] as String).split(',').any(
              (name) => !KingXrayConfigCompatibilityEngine._validTlsNameOrIp(name))) return config;
        final mergedTls = Map<String, dynamic>.from(tls)..addAll(normalizedOptions);
        if (mergedTls['fingerprint'] is String &&
            !_tlsFingerprintProfiles.contains((mergedTls['fingerprint'] as String).toLowerCase())) return config;
        if (mergedTls['echConfigList'] != null) {
          if (mergedTls['minVersion'] != '1.3') return config;
          if (!KingXrayConfigCompatibilityEngine._validEchConfigList(mergedTls['echConfigList'], mergedTls)) return config;
        }
        stream['tlsSettings'] = mergedTls;
      }
      if (host != null || path != null || headers != null) {
        if (!const {'ws', 'http', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
          return config;
        }
        final key = <String, String>{
          'ws': 'wsSettings', 'http': 'httpSettings',
          'httpupgrade': 'httpupgradeSettings', 'xhttp': 'xhttpSettings',
          'splithttp': 'splithttpSettings',
        }[network]!;
        final rawTransport = stream[key];
        if (rawTransport != null && rawTransport is! Map) return config;
        final transport = rawTransport is Map
            ? Map<String, dynamic>.from(rawTransport)
            : <String, dynamic>{};
        if (host != null) {
          if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(host)) return config;
          if (network == 'ws') {
            final existing = transport['headers'];
            final merged = existing is Map
                ? Map<String, dynamic>.from(existing)
                : <String, dynamic>{};
            final hostKey = merged.keys.cast<String?>().firstWhere(
              (key) => key != null && key.toLowerCase() == 'host',
              orElse: () => 'Host',
            )!;
            merged[hostKey] = host;
            transport['headers'] = merged;
          } else if (network == 'http') {
            final existingHosts = transport['host'];
            if (existingHosts != null && existingHosts is! List) return config;
            final mergedHosts = existingHosts is List
                ? List<dynamic>.from(existingHosts)
                : <dynamic>[];
            if (mergedHosts.isEmpty) {
              mergedHosts.add(host);
            } else {
              mergedHosts[0] = host;
            }
            transport['host'] = mergedHosts;
          } else {
            transport['host'] = host;
          }
        }
        if (path != null) {
          if (!path.startsWith('/') || path.length > 2048 ||
              path.runes.any((rune) => rune < 32 || rune == 127)) return config;
          transport['path'] = path;
        }
        if (headers != null) {
          final existing = transport['headers'];
          final merged = existing is Map
              ? Map<String, dynamic>.from(existing)
              : <String, dynamic>{};
          for (final entry in headers.entries) {
            if (entry.key.length > 128 ||
                !RegExp(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$").hasMatch(entry.key) ||
                entry.value.length > 8192 ||
                entry.value.runes.any((rune) => (rune < 32 && rune != 9) || rune == 127)) return config;
            final existingKey = merged.keys.cast<String?>().firstWhere(
              (key) => key != null && key.toLowerCase() == entry.key.toLowerCase(),
              orElse: () => null,
            );
            merged[existingKey ?? entry.key] = entry.value;
          }
          transport['headers'] = merged;
        }
        stream[key] = transport;
      }
      if (serviceName != null) {
        if (network != 'grpc' || serviceName.length > 256 ||
            serviceName.contains('\r') || serviceName.contains('\n') ||
            serviceName.contains('\u0000')) return config;
        final rawGrpc = stream['grpcSettings'];
        if (rawGrpc != null && rawGrpc is! Map) return config;
        final grpc = rawGrpc is Map
            ? Map<String, dynamic>.from(rawGrpc)
            : <String, dynamic>{};
        grpc['serviceName'] = serviceName;
        stream['grpcSettings'] = grpc;
      }
      if (dns != null) {
        final servers = dns['servers'];
        if (servers is! List || servers.isEmpty) return config;
        final existingDns = decoded['dns'];
        if (existingDns != null && existingDns is! Map) return config;
        final mergedDns = existingDns is Map
            ? Map<String, dynamic>.from(existingDns)
            : <String, dynamic>{};
        final existingServers = mergedDns['servers'];
        if (existingServers != null && existingServers is! List) return config;
        final mergedServers = <dynamic>[];
        final seenServers = <String>{};
        // Default is additive and preserves owner resolvers. Explicit
        // substitution replaces only the server list, never other DNS keys.
        for (final item in <dynamic>[
          ...(!replaceDnsServers && existingServers is List
              ? existingServers : const <dynamic>[]),
          ...servers,
        ]) {
          final key = jsonEncode(_canonical(item));
          if (seenServers.add(key)) mergedServers.add(item);
        }
        mergedDns['servers'] = mergedServers;
        for (final entry in dns.entries) {
          if (entry.key != 'servers') mergedDns[entry.key] = entry.value;
        }
        decoded['dns'] = mergedDns;
      }
      if (reality != null) {
        if (security != 'reality' || stream['realitySettings'] is! Map) return config;
        const allowed = {'serverName', 'fingerprint', 'publicKey', 'shortId', 'spiderX'};
        if (reality.keys.any((key) => !allowed.contains(key)) ||
            reality.values.any((value) => value is! String)) return config;
        final current = Map<String, dynamic>.from(stream['realitySettings'] as Map);
        for (final entry in reality.entries) {
          final value = entry.value as String;
          if (entry.key == 'serverName' &&
              !KingNetworkIdentityCamouflageEngine.isValidDnsName(value)) return config;
          if (entry.key == 'fingerprint' &&
              !_tlsFingerprintProfiles.contains(value.toLowerCase())) return config;
          if (entry.key == 'publicKey') {
            try {
              final normalized = value.replaceAll('-', '+').replaceAll('_', '/');
              if (base64.decode(base64.normalize(normalized)).length != 32) return config;
            } catch (_) { return config; }
          }
          if (entry.key == 'shortId' &&
              (value.length > 16 || value.length.isOdd ||
               !RegExp(r'^[0-9a-fA-F]*$').hasMatch(value))) return config;
          if (entry.key == 'spiderX' &&
              (value.length > 2048 || !value.startsWith('/') ||
               value.contains('\r') || value.contains('\n') ||
               value.contains('\u0000'))) return config;
          current[entry.key] = value;
        }
        stream['realitySettings'] = current;
      }
      if (fragment != null) {
        const allowed = {'packets', 'length', 'interval', 'maxSplit', 'noises'};
        if (fragment.isEmpty || fragment.keys.any((key) => !allowed.contains(key)) ||
            (security != 'tls' && security != 'reality')) return config;
        final fragmentConfig = Map<String, dynamic>.from(fragment);
        final noises = fragmentConfig.remove('noises');
        if (noises != null &&
            !KingXrayConfigCompatibilityEngine._validFragmentNoise(noises)) {
          return config;
        }
        final outbounds = decoded['outbounds'];
        if (outbounds is! List) return config;
        final rawSockopt = stream['sockopt'];
        if (rawSockopt != null && rawSockopt is! Map) return config;
        final sockopt = rawSockopt is Map
            ? Map<String, dynamic>.from(rawSockopt)
            : <String, dynamic>{};
        if ((sockopt['dialerProxy'] ?? '').toString().trim().isNotEmpty) {
          // Preserve caller-owned relay/dialer chains; do not overwrite them.
          return config;
        }
        final usedTags = <String>{
          for (final item in outbounds)
            if (item is Map && item['tag'] != null) item['tag'].toString(),
        };
        var tag = 'king-fragment-out';
        var suffix = 1;
        while (usedTags.contains(tag)) {
          tag = 'king-fragment-out-$suffix';
          suffix++;
        }
        final fragmentSettings = <String, dynamic>{'fragment': fragmentConfig};
        if (noises != null) fragmentSettings['noises'] = noises;
        outbounds.add(<String, dynamic>{
          'protocol': 'freedom',
          'tag': tag,
          'settings': fragmentSettings,
        });
        sockopt['dialerProxy'] = tag;
        stream['sockopt'] = sockopt;
      }
      if (tcpMaxSeg != null) {
        if (tcpMaxSeg < 536 || tcpMaxSeg > 65535 ||
            !const {'tcp', 'raw', 'ws', 'grpc', 'http', 'httpupgrade', 'xhttp', 'splithttp'}
                .contains(network)) return config;
        final rawSockopt = stream['sockopt'];
        if (rawSockopt != null && rawSockopt is! Map) return config;
        final sockopt = rawSockopt is Map
            ? Map<String, dynamic>.from(rawSockopt)
            : <String, dynamic>{};
        sockopt['tcpMaxSeg'] = tcpMaxSeg;
        stream['sockopt'] = sockopt;
      }
      proxy['streamSettings'] = stream;
      final output = jsonEncode(decoded);
      return KingXrayConfigCompatibilityEngine.isCompatible(output) ? output : config;
    } catch (_) {
      return config;
    }
  }

  static Map<String, Object?> inspect(
    String config, {
    Set<String> requestedFeatures = const <String>{},
    Set<String> appliedFeatures = const <String>{},
  }) {
    dynamic decoded;
    try {
      decoded = jsonDecode(config);
    } catch (_) {
      return <String, Object?>{
        'overall': 'INVALID',
        'roundTrip': 'INVALID',
        'issues': <String>['invalid_json'],
        'features': <String, String>{
          for (final feature in supportedFeatures) feature: 'INVALID',
        },
      };
    }
    if (decoded is! Map<String, dynamic>) {
      return <String, Object?>{
        'overall': 'INVALID',
        'roundTrip': 'INVALID',
        'issues': <String>['invalid_root'],
        'features': <String, String>{
          for (final feature in supportedFeatures) feature: 'INVALID',
        },
      };
    }

    final issues = List<String>.from(
      KingXrayConfigCompatibilityEngine.inspect(config),
    );
    final roundTripped = roundTrip(config);
    final outbounds = decoded['outbounds'];
    final proxy = _natProxyOut(decoded);
    final stream = proxy?['streamSettings'];
    final tls = stream is Map ? stream['tlsSettings'] : null;
    final reality = stream is Map ? stream['realitySettings'] : null;
    final network = (stream is Map
        ? (stream['method'] ?? stream['network'] ?? '')
        : '').toString().toLowerCase();
    final transportKey = <String, String>{
      'ws': 'wsSettings', 'websocket': 'wsSettings', 'http': 'httpSettings',
      'httpupgrade': 'httpupgradeSettings', 'xhttp': 'xhttpSettings',
      'splithttp': 'splithttpSettings', 'grpc': 'grpcSettings',
    }[network];
    final transport = stream is Map && transportKey != null
        ? stream[transportKey] : null;
    final headers = transport is Map ? transport['headers'] : null;
    bool hasNonEmptyHost(dynamic value) {
      if (value is String) return value.trim().isNotEmpty;
      if (value is List) {
        return value.any((item) => item is String && item.trim().isNotEmpty);
      }
      return false;
    }
    final transportHost = transport is Map ? transport['host'] : null;
    final hasHostIdentity = hasNonEmptyHost(transportHost) ||
        (headers is Map && headers.entries.any((entry) =>
          entry.key.toString().toLowerCase() == 'host' &&
          hasNonEmptyHost(entry.value)));
    final proxySettings = proxy?['settings'];
    final endpointKey = proxySettings is Map
        ? (proxySettings['vnext'] is List ? 'vnext' : 'servers')
        : null;
    final endpoints = endpointKey == null ? null : proxySettings[endpointKey];
    final primaryEndpoint = endpoints is List && endpoints.isNotEmpty &&
        endpoints.first is Map ? endpoints.first as Map : null;
    final endpointAddress = (primaryEndpoint?['address'] ?? '').toString();
    final endpointIsIp = InternetAddress.tryParse(endpointAddress) != null;
    final endpointPort = int.tryParse(
      (primaryEndpoint?['port'] ?? '').toString(),
    );
    final security = stream is Map
        ? (stream['security'] ?? 'none').toString() : 'none';
    final realityFingerprint = reality is Map ? reality['fingerprint'] : null;
    final realityServerName = reality is Map ? reality['serverName'] : null;
    final effectiveFingerprint = security == 'reality'
        ? realityFingerprint : (tls is Map ? tls['fingerprint'] : null);
    final effectiveServerName = security == 'reality'
        ? realityServerName : (tls is Map ? tls['serverName'] : null);
    if (effectiveFingerprint is String && effectiveFingerprint.isNotEmpty &&
        !_tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase())) {
      issues.add('invalid_tls_fingerprint_profile');
    }
    final rawAlpn = tls is Map ? tls['alpn'] : null;
    final proxySockopt = stream is Map && stream['sockopt'] is Map
        ? stream['sockopt'] as Map : null;
    final fragmentTag = (proxySockopt?['dialerProxy'] ?? '').toString();
    final fragmentApplied = fragmentTag.isNotEmpty && outbounds is List &&
        outbounds.any((item) => item is Map && item['tag'] == fragmentTag &&
          item['protocol'] == 'freedom' && item['settings'] is Map &&
          (item['settings'] as Map)['fragment'] is Map);
    final configured = <String, bool>{
      'config_round_trip': roundTripped != null,
      'sni_host_preservation':
          (effectiveServerName is String && effectiveServerName.trim().isNotEmpty) ||
          hasHostIdentity,
      'tls_fingerprint_validation': effectiveFingerprint is String &&
          _tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase()),
      'alpn_serialization': rawAlpn is List && rawAlpn.isNotEmpty &&
          rawAlpn.every((item) => item is String && item.isNotEmpty),
      'ech_preservation': tls is Map && tls['echConfigList'] != null,
      'ip_forgery': primaryEndpoint != null && endpointIsIp,
      'ip_configuration': primaryEndpoint != null && endpointIsIp,
      'ip_range_pool': endpoints is List && endpoints.length > 1 &&
          endpoints.every((item) => item is Map &&
            InternetAddress.tryParse((item['address'] ?? '').toString()) != null),
      'domain_forgery': primaryEndpoint != null && !endpointIsIp &&
          KingNetworkIdentityCamouflageEngine.isValidDnsName(endpointAddress),
      'domain_configuration': primaryEndpoint != null && !endpointIsIp &&
          KingNetworkIdentityCamouflageEngine.isValidDnsName(endpointAddress),
      'host_forgery': hasHostIdentity,
      'sni_forgery': effectiveServerName is String &&
          KingNetworkIdentityCamouflageEngine.isValidDnsName(effectiveServerName),
      'dns_configuration': decoded['dns'] is Map,
      'dns_substitution': decoded['dns'] is Map &&
          (decoded['dns'] as Map)['servers'] is List &&
          ((decoded['dns'] as Map)['servers'] as List).isNotEmpty,
      // Xray accepts only these query strategies. Keep structural detection
      // separate from live resolver reachability and DNS-leak verification.
      'dns_query_strategy': decoded['dns'] is Map &&
          const <String>{'UseIP', 'UseIPv4', 'UseIPv6'}.contains(
            (decoded['dns'] as Map)['queryStrategy'],
          ),
      'port_configuration': endpointPort != null &&
          endpointPort >= 1 && endpointPort <= 65535,
      'tls_fingerprint_forgery': effectiveFingerprint is String &&
          _tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase()),
      'alpn_configuration': rawAlpn is List && rawAlpn.isNotEmpty &&
          rawAlpn.every((item) => item is String && item.isNotEmpty),
      'ech_configuration': tls is Map && tls['echConfigList'] != null,
      'tls_configuration': stream is Map && stream['security'] == 'tls',
      'certificate_security_parameters': tls is Map &&
          (tls.containsKey('verifyPeerCertByName') ||
           tls.containsKey('pinnedPeerCertSha256') ||
           tls.containsKey('pinnedPeerCertificateChainSha256') ||
           tls.containsKey('certificates') ||
           tls.containsKey('disableSystemRoot') ||
           tls.containsKey('useSystemCA')),
      'header_configuration': headers is Map && headers.isNotEmpty,
      'websocket_host_path': network == 'ws' && transport is Map &&
          (transport['path'] != null || transport['headers'] != null),
      'http_host_headers': const {'http', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network) &&
          transport is Map && (transport['host'] != null || transport['headers'] != null),
      'reality_parameters': reality is Map,
      // A secured endpoint is not, by itself, evidence of a CDN.
      // Only positively identifiable Cloudflare Workers/Pages hostnames are
      // classified here; arbitrary custom CDN domains need external evidence.
      'cdn_endpoint_configuration': <String>[
        endpointAddress,
        if (effectiveServerName is String) effectiveServerName,
        if (transport is Map && transport['host'] is String)
          transport['host'] as String,
        if (headers is Map)
          ...headers.entries
              .where((entry) => entry.key.toString().toLowerCase() == 'host')
              .map((entry) => entry.value.toString()),
      ].any((value) {
        final host = value.trim().toLowerCase();
        return host.endsWith('.workers.dev') || host.endsWith('.pages.dev');
      }),
      'fragment_configuration': fragmentApplied,
      'dpi_compatibility': issues.isEmpty &&
          (fragmentApplied ||
           (proxySockopt != null &&
             (proxySockopt['tcpMaxSeg'] != null ||
              proxySockopt['tcpFastOpen'] == true ||
              proxySockopt['tcpNoDelay'] == true ||
              proxySockopt['tcpKeepAliveInterval'] != null)) ||
           (tls is Map &&
             (tls['fingerprint'] != null || tls['alpn'] is List ||
              tls['echConfigList'] != null))),
      'fragmentation_configuration': fragmentApplied,
      // MSS changes the advertised TCP segment ceiling; it does not split
      // application writes or prove packet-boundary segmentation.
      'tcp_mss_tuning': stream is Map && stream['sockopt'] is Map &&
          (stream['sockopt'] as Map)['tcpMaxSeg'] != null,
      'packet_segmentation': false,
      'tls_fingerprint_profiles': effectiveFingerprint is String &&
          _tlsFingerprintProfiles.contains(effectiveFingerprint.toLowerCase()),
      'tls_handshake_configuration': reality is Map ||
          (tls is Map && <String>[
            'serverName', 'fingerprint', 'alpn', 'echConfigList',
            'certificates', 'verifyPeerCertByName', 'pinnedPeerCertSha256',
            'pinnedPeerCertificateChainSha256',
          ].any((key) => tls[key] != null)),
      'sni_host_transformation': effectiveServerName is String && effectiveServerName.isNotEmpty,
      'alpn_selection': rawAlpn is List && rawAlpn.isNotEmpty &&
          rawAlpn.every((item) => item is String && item.isNotEmpty),
      'header_transformation': headers is Map && headers.isNotEmpty,
      'transport_compatibility': stream is Map &&
          const {'tcp', 'raw', 'ws', 'grpc', 'kcp', 'quic', 'http',
            'httpupgrade', 'xhttp', 'splithttp', 'domainsocket'}.contains(network),
      'protocol_compatibility': proxy != null &&
          const {'vmess', 'vless', 'trojan', 'shadowsocks'}
              .contains(proxy['protocol']) && issues.isEmpty,
      // Structural evidence of an actual profile transformation. This remains
      // distinct from live tunnel/packet verification reported below.
      'traffic_transformation_profiles': fragmentApplied ||
          (proxySockopt != null &&
            (proxySockopt['tcpMaxSeg'] != null ||
             proxySockopt['tcpFastOpen'] == true ||
             proxySockopt['tcpNoDelay'] == true ||
             proxySockopt['tcpKeepAliveInterval'] != null)) ||
          (tls is Map &&
            (tls['fingerprint'] != null || tls['alpn'] is List ||
             tls['echConfigList'] != null)) ||
          (decoded['mux'] is Map && (decoded['mux'] as Map)['enabled'] == true),
      'fragment_preservation': roundTripped != null && fragmentApplied,
      'header_preservation': roundTripped != null && headers is Map &&
          headers.isNotEmpty,
      'reality_compatibility': stream is Map &&
          stream['security'] == 'reality' && reality is Map,
    };

    final tlsFeatures = <String>{
      // Host identity can be preserved by HTTP/WebSocket headers without TLS.
      // Only TLS-specific identity and handshake features belong in this gate.
      'tls_fingerprint_validation',
      'alpn_serialization', 'ech_preservation', 'sni_forgery',
      'tls_fingerprint_forgery', 'alpn_configuration', 'ech_configuration',
      'tls_configuration', 'certificate_security_parameters',
      'tls_fingerprint_profiles', 'tls_handshake_configuration',
      'sni_host_transformation', 'alpn_selection',
    };
    final tcpOnlyFeatures = <String>{'packet_segmentation'};
    // tcpMaxSeg/MSS tuning does not execute packet-boundary segmentation.
    // No concrete native scheduler is wired to this Xray runtime yet, so
    // report this capability as unsupported on every transport until one is.
    final unsupportedForConfig = <String>{'packet_segmentation'};
    if (security != 'tls') {
      unsupportedForConfig.addAll(tlsFeatures);
    }
    if (security == 'reality') {
      unsupportedForConfig.removeAll(<String>{
        'sni_host_preservation', 'tls_fingerprint_validation',
        'sni_forgery', 'tls_fingerprint_forgery',
        'tls_fingerprint_profiles', 'tls_handshake_configuration',
        'sni_host_transformation',
      });
      unsupportedForConfig.add('tls_configuration');
    }
    if (network != 'ws') unsupportedForConfig.add('websocket_host_path');
    if (!const {'http', 'httpupgrade', 'xhttp', 'splithttp'}.contains(network)) {
      unsupportedForConfig.add('http_host_headers');
    }
    if (!const {'tcp', 'raw', 'ws', 'grpc', 'http', 'httpupgrade',
      'xhttp', 'splithttp'}.contains(network)) {
      unsupportedForConfig.addAll(tcpOnlyFeatures);
    }
    final statuses = <String, String>{};
    for (final feature in supportedFeatures) {
      if (unsupportedForConfig.contains(feature)) {
        statuses[feature] = 'UNSUPPORTED';
      } else if (
        issues.any((issue) =>
          issue.startsWith('invalid_transport_field:') &&
          issue.endsWith(':headers.Host')) &&
        !hasHostIdentity &&
        const {
          'sni_host_preservation', 'host_forgery', 'sni_forgery',
          'sni_host_transformation',
        }.contains(feature)
      ) {
        // A rejected/empty Host value is not an applied identity. Keep the
        // affected feature NOT_APPLIED while the overall config remains
        // INVALID and the precise transport issue stays visible.
        statuses[feature] = 'NOT_APPLIED';
      } else if (issues.isNotEmpty) {
        statuses[feature] = 'INVALID';
      } else if (appliedFeatures.contains(feature) && configured[feature] == true) {
        statuses[feature] = 'VERIFIED';
      } else if (configured[feature] == true) {
        // Existing valid configuration is already applied even when this
        // inspection was requested for that same feature. Only explicit
        // appliedFeatures evidence upgrades structural APPLIED to VERIFIED.
        statuses[feature] = 'APPLIED';
      } else if (appliedFeatures.contains(feature) || requestedFeatures.contains(feature)) {
        statuses[feature] = 'NOT_APPLIED';
      } else {
        statuses[feature] = 'SUPPORTED';
      }
    }
    return <String, Object?>{
      // This report proves structural compatibility/serialization only.
      // It does not claim a live TLS handshake, tunnel, or packet-path test.
      'overall': issues.isEmpty && roundTripped != null ? 'VERIFIED' : 'INVALID',
      'verification_scope': 'structural_only',
      'runtime_traffic_verified': false,
      'roundTrip': roundTripped == null ? 'INVALID' : 'VERIFIED',
      'issues': issues,
      'features': statuses,
    };
  }
}

/// DPI capability assessment for a single Xray configuration variant.
class KingDpiIntelligenceEngine {
  KingDpiIntelligenceEngine._();
  static int get variantCount => _natSpecs.length;
  static List<String> get variantNames => List<String>.unmodifiable(_natVarNames);

  /// True when at least one independent component in this strategy can run.
  /// Use inspect() to see partial applicability and skipped component reasons.
  static bool supports(Server server, int variant) {
    if (variant < 0 || variant >= _natSpecs.length) return false;
    return _natAppliesF(_NatFacts(server), variant);
  }
  static Map<String, Object?> inspect(Server server, int variant) {
    if (variant < 0 || variant >= _natSpecs.length) {
      return <String, Object?>{
        'supported': false,
        'variant': variant,
        'name': null,
        'reason': 'variant_out_of_range',
        'reasons': <String>['variant_out_of_range'],
        'transformations': <String>[],
      };
    }
    final facts = _NatFacts(server);
    final spec = _natSpecs[variant];
    final applicableComponents = _natApplicableComponents(facts, variant);
    final supported = applicableComponents.isNotEmpty;
    final reasons = <String>[];
    if (variant > 0 && natDisabled.contains(variant)) reasons.add('manually_disabled');
    if (natRetired(variant)) reasons.add('retired_strategy');
    if (spec.other && !facts.hasOther) reasons.add('alternate_endpoint_missing');
    if ((spec.fp != null || spec.alpn != null || spec.frag != null || spec.noise) &&
        !facts.sec) reasons.add('secure_transport_required');
    if (spec.alpn == 'h2' && (facts.ws || facts.httpUpgrade)) {
      reasons.add('alpn_h2_incompatible_with_upgrade_transport');
    }
    if (spec.sniHost && !(facts.sec && !facts.reality)) {
      reasons.add('tls_sni_required');
    }
    if (spec.ed && !(facts.sec && !facts.reality && facts.ws)) {
      reasons.add('websocket_tls_required');
    }
    if (spec.port && !(facts.sec && !facts.reality && facts.cdnLike && facts.cdnNet && facts.cfPort)) {
      reasons.add('cdn_tls_port_required');
    }
    if (spec.port && spec.portIdx != null &&
        _natStrategyPorts[spec.portIdx! % _natStrategyPorts.length] == facts.port) {
      reasons.add('alternate_port_is_unchanged');
    }
    if (spec.clean && !(facts.sec && !facts.reality && facts.hasClean && facts.cdnLike)) {
      reasons.add('verified_clean_cdn_ip_required');
    }
    if (spec.cleanIp != null &&
        !_natIsCleanIpVerified(spec.cleanIp!, spec.cleanPort)) {
      reasons.add('clean_cdn_ip_no_longer_verified');
    }
    if (spec.mux && !facts.muxProtocol) reasons.add('mux_protocol_unsupported');
    if ((spec.tfo || spec.nodelay || spec.keep != null || spec.mss != null) &&
        !facts.tcpTransport) {
      reasons.add('tcp_socket_options_require_tcp_transport');
    }
    if (spec.noise && spec.frag == null) reasons.add('fragment_required_for_noise');
    if (spec.echConfigList != null && !(facts.sec && !facts.reality && !facts.isIp)) {
      reasons.add('ech_requires_tls_dns_endpoint');
    }
    if (spec.mode != null && (!spec.mode!.startsWith('kcp:') || facts.reality)) {
      reasons.add('transport_mode_incompatible');
    }
    if (spec.sniSwap != null && !(facts.sec && facts.cdnLike && !facts.reality)) {
      reasons.add('cdn_tls_sni_required');
    }
    final host = server.host.toLowerCase();
    if (spec.mux && (host.endsWith('workers.dev') || host.endsWith('pages.dev'))) {
      reasons.add('worker_mux_incompatible');
    }
    if (!supported && reasons.isEmpty) reasons.add('strategy_not_compatible');
    final transformations = <String>[];
    if (spec.fp != null) transformations.add('tls_fingerprint');
    if (spec.alpn != null) transformations.add('alpn');
    if (spec.frag != null) transformations.add('tls_fragment');
    if (spec.noise) transformations.add('fragment_noise');
    if (spec.mux) transformations.add('mux');
    if (spec.doh != null) transformations.add('dns_over_https');
    if (spec.v4) transformations.add('ipv4_preference');
    if (spec.tfo) transformations.add('tcp_fast_open');
    if (spec.nodelay) transformations.add('tcp_no_delay');
    if (spec.keep != null) transformations.add('tcp_keepalive');
    if (spec.mss != null) transformations.add('tcp_max_segment');
    if (spec.sniHost || spec.sniSwap != null || spec.host != null || spec.sni != null) {
      transformations.add('network_identity');
    }
    if (spec.echConfigList != null) transformations.add('encrypted_client_hello');
    if (spec.queryStrategy != null) transformations.add('dns_query_strategy');
    if (spec.trafficProfile != null) transformations.add('traffic_profile');
    return <String, Object?>{
      'supported': supported,
      'applicable': supported,
      'variant': variant,
      'name': spec.name,
      'transport': server.net,
      'secure': facts.sec,
      'reality': facts.reality,
      'ipEndpoint': facts.isIp,
      'cdnLike': facts.cdnLike,
      'fragment': spec.frag != null,
      'fingerprint': spec.fp != null,
      'alpn': spec.alpn != null,
      'mux': spec.mux,
      'ech': spec.echConfigList != null,
      'heavy': spec.frag != null || spec.noise ||
          (spec.mode != null && spec.mode!.startsWith('kcp:')),
      'transformations': transformations,
      'applicableComponents': applicableComponents,
      'partiallyApplicable': applicableComponents.isNotEmpty &&
          reasons.any((reason) => reason != 'recent_failures_observed'),
      'reasons': reasons,
    };
  }
}

/// Xray fragment-out adapter with deterministic per-server/per-variant jitter.
class KingFragmentEngine {
  KingFragmentEngine._();
  static String apply(String config, Server server, int variant) {
    if (variant <= 0 || variant >= _natSpecs.length) return config;
    final spec = _natSpecs[variant];
    if (spec.frag == null || !_NatFacts(server).sec) return config;
    // Fragmentation is an independent TLS/REALITY component. _natFrag checks
    // the selected outbound's actual security and route structure itself.
    return _natFrag(config, spec.frag!, noise: spec.noise,
        noiseK: spec.noiseK, seed: server.key.hashCode ^ variant);
  }
}

/// Applies selected Xray transport changes through the existing safe adapters.
class KingTrafficTransformationEngine {
  KingTrafficTransformationEngine._();

  /// Single production entry point for the complete Xray variant profile.
  /// It preserves the established component order and applies the named
  /// traffic-profile defaults only after the guarded variant adapters.
  static String applyRuntimeProfile(String config, Server server, int variant) {
    if (ownVpnDetectCoreId(config) != 'xray') return config;
    final adapted = KingConfigForgeryEngine.applyProfile(config, server, variant);
    return _natApplyRuntimeTransformationProfile(adapted, server, variant);
  }

  static String apply(String config, Server server, int variant) {
    if (variant <= 0 || variant >= _natSpecs.length) return config;
    final spec = _natSpecs[variant];
    final facts = _NatFacts(server);
    var result = config;
    // Apply every transport family independently. A Mux protocol mismatch,
    // for example, cannot suppress DoH, TLS fingerprint, or TCP options.
    if (spec.mux) {
      result = _natApplyCompatibleTransform(
        result, (value) => _natMux(value, spec.muxN),
      );
    }
    if (spec.doh != null) {
      result = _natApplyCompatibleTransform(
        result, (value) => _natDns(value, spec.doh!),
      );
    }
    if (spec.v4) {
      result = _natApplyCompatibleTransform(
        result, (value) => _natSock(value, v4: true),
      );
    }
    if (facts.tcpTransport &&
        (spec.tfo || spec.nodelay || spec.keep != null || spec.mss != null)) {
      result = _natApplyCompatibleTransform(
        result,
        (value) => _natSock(
          value,
          tfo: spec.tfo,
          nodelay: spec.nodelay,
          keep: spec.keep,
          mss: spec.mss,
        ),
      );
    }
    result = _natApplyCompatibleTransform(
      result, (value) => _natApplyTlsOptions(value, spec, server: server),
    );
    if (spec.echConfigList != null) {
      // Xray v26.9.9 resolves DNS ECH inside ApplyECH before destination fallback.
      result = _natApplyCompatibleTransform(
        result, (value) => _natEnsureEchLookupName(value, server),
      );
    }
    if (spec.sniSwap != null && facts.cdnLike) {
      result = _natApplyCompatibleTransform(
        result,
        (value) => _natApplySniSwap(value, spec.sniSwap!, server: server),
      );
    }
    return result;
  }
}

String _natEnsureEchLookupName(String config, Server server) {
  try {
    final decoded = jsonDecode(config);
    if (decoded is! Map<String, dynamic>) return config;
    final proxy = _natProxyOut(decoded);
    final stream = proxy?['streamSettings'];
    if (stream is! Map || stream['security'] != 'tls') return config;
    final tls = stream['tlsSettings'];
    if (tls is! Map) return config;
    final ech = (tls['echConfigList'] ?? '').toString();
    if (!ech.contains('://') || ech.contains('+')) return config;
    if ((tls['serverName'] ?? '').toString().isNotEmpty) return config;
    final originalName =
        KingNetworkIdentityCamouflageEngine.certificateName(server);
    if (!KingNetworkIdentityCamouflageEngine.isValidDnsName(originalName)) {
      return config;
    }
    tls['serverName'] = originalName;
    return jsonEncode(decoded);
  } catch (e, stk) {
    logError(e, stk);
    return config;
  }
}
/// Safe domain/Host/Authority camouflage. It never rewrites Reality, endpoint
/// IP/port, or certificate-verification policy.
class KingNetworkIdentityCamouflageEngine {
  KingNetworkIdentityCamouflageEngine._();
  static bool isValidDnsName(String value) {
    final host = value.trim();
    if (host.isEmpty || host.length > 253 || host.startsWith('.') ||
        host.endsWith('.') || InternetAddress.tryParse(host) != null) return false;
    return host.split('.').every((label) => label.isNotEmpty && label.length <= 63 &&
        RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$').hasMatch(label));
  }
  static String certificateName(Server server) => _originalCertificateName(server);

  static String _originalCertificateName(Server server) {
    final linkSni = _natGetParam(server.link, 'sni').trim();
    if (isValidDnsName(linkSni)) return linkSni;
    final endpoint = server.host.trim();
    return isValidDnsName(endpoint) ? endpoint : '';
  }

  static String applyLink(String link, Server server, _NatSpec spec) {
    if (!server.tls || server.reality) return link;
    var result = link;
    final transport = server.net.toLowerCase();
    final explicitHost = (spec.host ??
        (spec.headers == null ? null : spec.headers!['Host']) ??
        (spec.headers == null ? null : spec.headers!['host']) ?? '').trim();
    final explicitSni = (spec.sni ?? '').trim();
    // SNI camouflage is permitted only when the original certificate identity
    // can be pinned independently. IP-only endpoints without an original SNI
    // retain their original TLS identity rather than guessing a certificate name.
    if (explicitSni.isNotEmpty && isValidDnsName(explicitSni) &&
        _originalCertificateName(server).isNotEmpty) {
      result = _natSetParam(result, 'sni', explicitSni);
    }
    if (explicitHost.isNotEmpty && isValidDnsName(explicitHost) &&
        const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(transport)) {
      result = _natSetParam(result, 'host', explicitHost);
    }
    if (spec.path != null && spec.path!.startsWith('/') && spec.path!.length <= 2048 &&
        const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(transport)) {
      result = _natSetParam(result, 'path', spec.path!);
    }
    if (spec.serviceName != null && spec.serviceName!.isNotEmpty &&
        spec.serviceName!.length <= 256 && transport == 'grpc') {
      result = _natSetParam(result, 'serviceName', spec.serviceName!);
    }
    if (explicitHost.isNotEmpty && isValidDnsName(explicitHost) && transport == 'grpc') {
      result = _natSetParam(result, 'authority', explicitHost);
    }
    return result;
  }

  static String applyConfig(String config, Server server, {bool forceAll = false}) {
    var result = config;
    if (server.tls && !server.reality) {
      final originalName = _originalCertificateName(server);
      if (originalName.isNotEmpty) {
        try {
          final decoded = jsonDecode(result);
          if (decoded is Map<String, dynamic>) {
            final proxy = _natProxyOut(decoded);
            final stream = proxy?['streamSettings'];
            if (stream is Map && stream['security'] == 'tls') {
              final tls = stream['tlsSettings'];
              if (tls is Map) {
                final configured = (tls['verifyPeerCertByName'] ?? '').toString().trim();
                // A caller-supplied verification identity may intentionally be
                // a comma-separated allowlist or an IP literal. Only fill an
                // absent value; never replace an explicit certificate policy.
                if (configured.isEmpty) {
                  tls['verifyPeerCertByName'] = originalName;
                }
                tls.remove('allowInsecure');
                result = jsonEncode(decoded);
              }
            }
          }
        } catch (e, stk) {
          logError(e, stk);
        }
      }
    }
    return _natSmartSni(result, server, forceAll: forceAll);
  }
}

/// Bridges the loss-preserving profile transformer into the live NAT/DPI
/// variant path. Only values already present in the selected, compatibility-
/// checked _NatSpec are forwarded; this adapter never invents credentials,
/// endpoint identities, transports, or server-side capabilities.
KingConfigTransformationProfile _natRuntimeTransformationProfile(
  Server server,
  int variant,
) {
  final spec = _natSpecs[variant];
  final fragment = spec.frag == null ? null : _natFrags[spec.frag!];
  final tlsParameters = <String, dynamic>{
    if (spec.tlsVersion != null) 'minVersion': spec.tlsVersion,
    if (spec.pinnedCertSha256 != null)
      'pinnedPeerCertSha256': spec.pinnedCertSha256!.join(','),
  };
  // Keep TLS and REALITY identities in their protocol-native sections.
  // A REALITY fingerprint/serverName must not be serialized as TLS settings.
  final serverIsRealityProfile = server.reality;
  final realityParameters = <String, dynamic>{
    if (serverIsRealityProfile && spec.sni != null) 'serverName': spec.sni,
    if (serverIsRealityProfile && spec.pbk != null) 'publicKey': spec.pbk,
    if (serverIsRealityProfile && spec.sid != null) 'shortId': spec.sid,
    if (serverIsRealityProfile && spec.spx != null) 'spiderX': spec.spx,
    if (serverIsRealityProfile &&
        (spec.realityFp != null || spec.fp != null))
      'fingerprint': spec.realityFp ?? spec.fp,
  };
  return KingConfigTransformationProfile(
    fingerprint: serverIsRealityProfile ? null : spec.fp,
    alpn: spec.alpn == null
        ? const <String>[]
        : spec.alpn!.split(',').map((value) => value.trim()).toList(),
    echConfigList: spec.echConfigList,
    tlsParameters: tlsParameters,
    realityParameters: realityParameters,
    headers: spec.headers ?? const <String, String>{},
    host: spec.host,
    sni: serverIsRealityProfile ? null : spec.sni,
    sniMode: serverIsRealityProfile || spec.sni == null
        ? null
        : sniCfOn
            ? 'cloudflare'
            : sniSpoofAll ? 'simple' : null,
    cdnEndpointAddress: sniCfOn && !serverIsRealityProfile
        ? server.host : null,
    cdnEndpointPort: sniCfOn && !serverIsRealityProfile
        ? server.port : null,
    wsPath: spec.path,
    dnsServers: spec.doh == null ? const <String>[] : <String>[spec.doh!],
    dnsQueryStrategy: spec.queryStrategy,
    fragmentLength: fragment?[0],
    fragmentInterval: fragment?[1],
    fragmentPackets: fragment?[2],
    transportProfile: spec.network,
    trafficProfile: spec.trafficProfile,
    tcpMaxSeg: spec.mss,
    tcpFastOpen: spec.tfo ? true : null,
    tcpKeepAliveInterval: spec.keep,
  );
}

/// Apply the explicit profile adapter after the existing DPI/NAT adapters.
/// The profile engine emits diagnostic metadata alongside Xray JSON; metadata
/// is removed before handing the result to Xray. Any invalid or incompatible
/// result falls back atomically to the already-validated NAT/DPI config.
String _natApplyRuntimeTransformationProfile(
  String config,
  Server server,
  int variant,
) {
  // This composer and every component adapter below serialize Xray schema.
  // Never run them against sing-box/libbox, Leaf, or WireGuard documents:
  // their native profile adapters must own those formats independently.
  if (ownVpnDetectCoreId(config) != 'xray') return config;
  // Per-component validation in the profile engine decides which parts
  // can be serialized. A failed DPI family predicate must not suppress
  // independent, compatible config/traffic components.
  if (variant <= 0 || variant >= _natSpecs.length) return config;
  final profile = _natRuntimeTransformationProfile(server, variant);
  if (profile.requestedKeys.isEmpty) return config;
  try {
    final decodedValue = jsonDecode(config);
    if (decodedValue is! Map<String, dynamic>) return config;
    var transformed = Map<String, dynamic>.from(decodedValue);
    final serializedProfile = profile.toJson();

    // Run each config family as its own transaction. A malformed ECH/TLS
    // option, for example, must not roll back valid DNS, REALITY, headers,
    // endpoint, or fragment transformations from the same complete profile.
    final componentGroups = <List<String>>[
      // Independent TLS components must not roll one another back. In
      // particular, a bad ECH resolver must not discard a valid fingerprint
      // or ALPN choice from the same strategy.
      <String>['fingerprint'],
      <String>['alpn'],
      <String>['echConfigList'],
      <String>['tlsParameters'],
      <String>['realityParameters'],
      // SNI, Host, headers and the CDN endpoint are one atomic identity
      // family so Cloudflare mode cannot leave a partially changed hostname.
      <String>[
        'sni', 'sniMode', 'host', 'headers',
        'cdnEndpointAddress', 'cdnEndpointPort',
      ],
      <String>['wsPath'],
      <String>['dnsServers', 'replaceDnsServers'],
      <String>['dnsQueryStrategy'],
      // Fragment's packet selector, size and interval form one Xray helper
      // configuration and therefore commit or roll back together.
      <String>[
        'fragmentLength', 'fragmentInterval', 'fragmentPackets',
        'packetSegmentation',
      ],
      <String>['transportProfile'],
      <String>['transportSettings'],
      <String>['protocolProfile'],
      <String>['trafficProfile'],
      <String>[
        'tcpMaxSeg', 'tcpFastOpen', 'tcpKeepAliveInterval',
        'tcpKeepAliveIdle', 'tcpUserTimeout', 'tcpWindowClamp',
        'tcpMptcp', 'tcpcongestion',
      ],
      <String>['endpointAddress', 'endpointPort', 'selectedIp'],
      <String>['ipPool', 'ipRanges', 'ipRangeOffset', 'ipRangeLimit', 'ipRangeCursor'],
      <String>['domainPool'],
      // The full-profile composer is one atomic family. Keep root policy,
      // selected outbound components and appended outbounds together so a
      // partial invalid composition can never leak into the live profile.
      <String>[
        'rootSections', 'outboundComponents', 'outboundAdditions',
      ],
    ];
    // Unknown future profile keys are not injected into Xray. Pass them
    // through the engine's extension channel so it records UNSUPPORTED
    // explicitly instead of silently omitting their requested capabilities.
    if (profile.extensionFields.isNotEmpty) {
      componentGroups.add(profile.extensionFields.keys.toList()..sort());
    }
    for (final group in componentGroups) {
      final values = <String, dynamic>{
        for (final key in group)
          if (serializedProfile.containsKey(key))
            key: serializedProfile[key],
      };
      // A component family is an isolated transaction. Even an unexpected
      // adapter/parser exception must not abort the remaining independent
      // families or roll back transformations already committed.
      try {
        final componentProfile = KingConfigTransformationProfile.fromJson(values);
        if (componentProfile.requestedKeys.isEmpty) continue;
        final candidate = KingConfigProfileTransformationEngine.apply(
          transformed,
          componentProfile,
        );
        candidate.remove('kingConfigRequestedCapabilities');
        candidate.remove('kingConfigVerificationOutboundIndex');
        candidate.remove('kingConfigTransformationReport');
        candidate.remove('kingTrafficTransformationProfile');
        final encodedCandidate = jsonEncode(candidate);
        if (KingXrayConfigCompatibilityEngine.isCompatible(encodedCandidate)) {
          transformed = candidate;
        }
      } catch (error, stackTrace) {
        // Preserve the last known-good config for this family only.
        logError(error, stackTrace);
        continue;
      }
    }
    // Commit the selected Xray outbound through the shared transport
    // compatibility pipeline as the final, loss-preserving transport gate.
    // The profile engine above remains authoritative for legacy transports
    // (KCP/QUIC/raw/HTTP/domain-socket and future extensions); this bridge
    // only delegates transports explicitly supported by the pipeline and
    // otherwise leaves the already-validated legacy result untouched.
    try {
      final proxy = _natProxyOut(transformed);
      final stream = proxy?['streamSettings'];
      final effectiveNetwork = stream is Map
          ? (stream['method'] ?? stream['network'] ?? 'tcp').toString().toLowerCase()
          : 'tcp';
      // The compatibility pipeline's WebSocket identifier is canonical "ws".
      final network = effectiveNetwork == 'websocket' ? 'ws' : effectiveNetwork;
      const pipelineSections = <String, String>{
        'tcp': 'tcpSettings',
        'ws': 'wsSettings',
        'grpc': 'grpcSettings',
        'httpupgrade': 'httpupgradeSettings',
        'xhttp': 'xhttpSettings',
        'splithttp': 'splithttpSettings',
      };
      final sectionName = pipelineSections[network];
      final tag = proxy?['tag']?.toString();
      if (proxy != null && sectionName != null && tag != null &&
          tag.isNotEmpty && stream is Map) {
        final section = stream[sectionName];
        final transportPatch = <String, dynamic>{
          'network': network,
          if (section is Map) sectionName: Map<String, dynamic>.from(section),
        };
        final pipelineProfile = <String, dynamic>{
          'transport': transportPatch,
        };
        // Re-validate existing TLS only for TLS outbounds; REALITY remains in
        // its own authenticated protocol section and is never reinterpreted.
        if (stream['security']?.toString() == 'tls' &&
            stream['tlsSettings'] is Map) {
          pipelineProfile['tls'] = Map<String, dynamic>.from(
            stream['tlsSettings'] as Map,
          );
        }
        // Xray permits richer DNS server objects than this compatibility
        // adapter. Validate string-based resolver lists here; leave other
        // valid native shapes to the primary Xray compatibility engine.
        final dnsSection = transformed['dns'];
        if (dnsSection is Map && dnsSection['servers'] is List &&
            (dnsSection['servers'] as List).every((item) => item is String)) {
          pipelineProfile['dns'] = Map<String, dynamic>.from(dnsSection);
        }
        final routingSection = transformed['routing'];
        if (routingSection is Map &&
            (routingSection['rules'] == null || routingSection['rules'] is List)) {
          pipelineProfile['routing'] = Map<String, dynamic>.from(routingSection);
        }
        final pipelineResult = KingTransportCompatibilityPipeline.run(
          transformed,
          pipelineProfile,
          outboundTag: tag,
        );
        if (pipelineResult['status'] == KingTransportCompatibilityPipeline.applied &&
            pipelineResult['config'] is Map) {
          final pipelineConfig = Map<String, dynamic>.from(
            pipelineResult['config'] as Map,
          );
          final pipelineEncoded = jsonEncode(pipelineConfig);
          if (KingXrayConfigCompatibilityEngine.isCompatible(pipelineEncoded)) {
            transformed = pipelineConfig;
          }
        }
      }
    } catch (error, stackTrace) {
      // A secondary compatibility gate must never discard the last known-good
      // profile produced by the primary engine.
      logError(error, stackTrace);
    }
    final encoded = jsonEncode(transformed);
    return KingXrayConfigCompatibilityEngine.isCompatible(encoded)
        ? encoded
        : config;
  } catch (error, stackTrace) {
    logError(error, stackTrace);
    return config;
  }
}

String _natCfgRaw(Server s, int v, {bool reuse = false}) {
  final cfg = buildCoreConfig(_natLinkFor(s, v, reuse: reuse));
  // The legacy NAT strategy matrix is Xray-specific. Preserve non-Xray
  // profiles byte-for-byte until a native adapter for that core is registered.
  if (ownVpnDetectCoreId(cfg) != 'xray') return cfg;
  return KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v);
}

// V13/V16: automatically apply SNI swap if the host is workers.dev
// (always), or any CDN host when sniSpoofAll is on (V16).
String _natSmartSni(String cfg, Server s, {bool forceAll = false}) {
  // SNI is a TLS-only transformation. Reality has its own authenticated
  // handshake and must never be rewritten by this TLS path.
  if (!s.tls || s.reality) return cfg;
  try {
    final host = s.host.trim().toLowerCase();
    final isWorker = host.endsWith('workers.dev') || host.endsWith('pages.dev');
    final isCloudflare = isWorker || _isCfIp(host);
    final isCdn = isCloudflare || s.cdn;
    if (!isCdn) return cfg;
    if (isCloudflare) {
      if (!sniCfOn) return cfg;
    } else if (!forceAll) {
      return cfg;
    }

    final decoded = jsonDecode(cfg);
    if (decoded is! Map<String, dynamic>) return cfg;
    final outbounds = decoded['outbounds'];
    if (outbounds is! List) return cfg;
    final proxy = _natProxyOut(decoded);
    if (proxy == null) return cfg;
    final stream = proxy['streamSettings'];
    if (stream is! Map || stream['security'] != 'tls') return cfg;
    final tls = stream['tlsSettings'];
    if (tls is! Map || tlsHasEch(tls)) return cfg;

    // Never disable certificate validation. Keep the original certificate
    // identity while changing only the ClientHello SNI.
    final configuredVerify = tls['verifyPeerCertByName'];
    final configuredServerName = (tls['serverName'] ?? '').toString().trim();
    final expectedName = configuredVerify is String && configuredVerify.trim().isNotEmpty
        ? configuredVerify.trim()
        : (configuredServerName.isNotEmpty ? configuredServerName : host);
    final verifyHost = expectedName.startsWith('[') && expectedName.endsWith(']')
        ? expectedName.substring(1, expectedName.length - 1)
        : expectedName;
    final parsedIp = InternetAddress.tryParse(verifyHost);
    final validDnsName = verifyHost.length <= 253 &&
        verifyHost.contains('.') &&
        parsedIp == null &&
        !verifyHost.startsWith('.') &&
        !verifyHost.endsWith('.') &&
        verifyHost.split('.').every((label) =>
            label.isNotEmpty &&
            label.length <= 63 &&
            RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$').hasMatch(label));
    // With an IP-only endpoint there is no trustworthy certificate hostname
    // to pin, so do not substitute an unrelated SNI and risk a false success.
    if (!validDnsName) return cfg;

    tls['verifyPeerCertByName'] = expectedName;
    tls.remove('allowInsecure');
    tls['serverName'] = 'cdnjs.cloudflare.com';
    return jsonEncode(decoded);
  } catch (e, stk) {
    logError(e, stk);
    return cfg;
  }
}

int natSafeVariant(int v) {
  if (v < 0) return 0;
  if (v >= _natSpecs.length) return 0;
  return v;
}
int natVarFor(Server s) {
  // Restore a verified winner in either network mode, but never replay a
  // strategy that no longer matches this server's transport/capabilities.
  final rawV = nationalMode ? (natVar[_nk(s)] ?? 0) : (natVarNormal[s.key] ?? 0);
  final v = natSafeVariant(rawV);
  if (v <= 0) return 0;
  return _natAppliesF(_NatFacts(s), v) ? v : 0;
}

bool natIsHeavy(int v) {
  final base = v % _natCodeBase;
  if (base <= 0 || base >= _natSpecs.length) return false;
  final x = _natSpecs[base];
  return x.frag != null || x.noise || (x.mode != null && x.mode!.startsWith('kcp:'));
}

int? natSpeedVariant(Server s, {int prefer = 0}) {
  final f = _NatFacts(s);
  final known = natVar[_nk(s)];
  if (known != null &&
      !natIsHeavy(known) &&
      _natAppliesF(f, known % _natCodeBase)) {
    return known % _natCodeBase;
  }
  final cand = <int>[0, 1, 4, 13, 7, 20, 12, 33, 38, 40];
  for (final w in _natTopWinners(8)) {
    if (!cand.contains(w)) cand.add(w);
  }
  for (final v in cand) {
    if (v == prefer) continue;
    if (natIsHeavy(v)) continue;
    if (_natAppliesF(f, v)) return v;
  }
  for (var i = 0; i < _natBaseCount; i++) {
    if (i == prefer) continue;
    if (!natIsHeavy(i) && _natAppliesF(f, i)) return i;
  }
  return null;
}

const List<String> _dohEps = [
  'https://1.1.1.1/dns-query?name=%N&type=A',
  'https://8.8.8.8/resolve?name=%N&type=A',
  'https://1.0.0.1/dns-query?name=%N&type=A',
  'https://9.9.9.9:5053/dns-query?name=%N&type=A',
];

String natOpKey = 'x';
final Map<String, String> _natAsnByType = {};
final Map<String, DateTime> _natAsnTry = {};

Future<String> _natNetType() async {
  try {
    final l = await NetworkInterface.list(
        includeLoopback: false, type: InternetAddressType.IPv4);
    var wifi = false, mob = false;
    for (final i in l) {
      if (i.addresses.isEmpty) continue;
      final n = i.name.toLowerCase();
      if (n.startsWith('wlan') || n.startsWith('wifi')) {
        wifi = true;
      } else if (n.contains('rmnet') ||
          n.startsWith('ccmni') ||
          n.startsWith('pdp')) {
        mob = true;
      }
    }
    return wifi ? 'wifi' : (mob ? 'mob' : 'net');
  } catch (e, stk) {
    logError(e, stk);
    return 'net';
  }
}

Future<String?> _natAsnFrom(String url, String field) async {
  final c = HttpClient()
    ..findProxy = ((_) => 'DIRECT')
    ..connectionTimeout = const Duration(seconds: 3);
  try {
    final req =
        await c.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 3));
    final res = await req.close().timeout(const Duration(seconds: 3));
    final body =
        await res.transform(utf8.decoder).join().timeout(const Duration(seconds: 3));
    final t = body.trimLeft();
    if (!t.startsWith('{')) return null;
    final j = jsonDecode(t);
    if (j is! Map) return null;
    final raw = '${j[field] ?? ''}';
    final m = RegExp(r'(\d{3,7})').firstMatch(raw);
    return m?.group(1);
  } catch (e, stk) {
    logError(e, stk);
    return null;
  } finally {
    c.close(force: true);
  }
}

Future<void> natDetectOperator() async {
  try {
    final type = await _natNetType();
    final tried = _natAsnTry[type];
    final stale = tried == null ||
        DateTime.now().difference(tried) > const Duration(minutes: 10);
    var asn = stale ? '' : (_natAsnByType[type] ?? '');
    if (stale) {
      _natAsnTry[type] = DateTime.now();
      final r = await Future.wait([
        _natAsnFrom('http://ip-api.com/json/?fields=as', 'as'),
        _natAsnFrom('https://ipinfo.io/json', 'org'),
        _natAsnFrom('https://api.ip.sb/geoip', 'asn'),
      ]);
      var fresh = '';
      for (final x in r) {
        if (x != null && x.isNotEmpty) {
          fresh = x;
          break;
        }
      }
      if (fresh.isNotEmpty) {
        asn = fresh;
        _natAsnByType[type] = asn;
      } else {
        asn = _natAsnByType[type] ?? '';
      }
    }
    final k = asn.isEmpty ? type : '$type|AS$asn';
    if (k != natOpKey) {
      natOpKey = k;
      dbg('شبکه/اپراتور: $k');
    }
  } catch (e, stk) { logError(e, stk); }
}

final Map<String, int> natWins = {};
Timer? _natSaveT;

final Map<int, int> natTryCount = {};
final Map<int, int> natWinCount = {};
final Map<int, int> natFailCount = {};

/// Record the result of a real tunneled-traffic probe for one DPI variant.
/// Probe failures are evidence, not a permanent retirement/disable decision.
void natVariantResult(int variant, bool success) {
  if (variant <= 0 || variant >= _natSpecs.length) return;
  final counters = success ? natWinCount : natFailCount;
  counters[variant] = (counters[variant] ?? 0) + 1;
  natSaveSoon();
}

String _nk(Server s) => '$natOpKey#${s.key}';

void natVarSet(Server s, int v) {
  natVar.remove(_nk(s));
  natVar[_nk(s)] = v;
  final wk = '$natOpKey#$v';
  natWins[wk] = (natWins[wk] ?? 0) + 1;
  _natWinsVer++; // TOPWIN: کش برترین‌ها را باطل کن
  if (v > 0 && v < _natSpecs.length) {
    final hb = DateTime.now().hour ~/ 3; // V13: 3-hour bucket (0-7)
    for (final d in _natDims(_natSpecs[v])) {
      final dk = '$natOpKey#$d';
      natDimWins[dk] = (natDimWins[dk] ?? 0) + 1;
      final hk = '$natOpKey#h$hb#$d';
      natDimWins[hk] = (natDimWins[hk] ?? 0) + 1;
    }
    _natLearnVer++;
  }
  _natCursor.remove(_natCk(s));
  if (natDimWins.length > 6000) natDimWins.remove(natDimWins.keys.first);
  while (natVar.length > 4000) {
    natVar.remove(natVar.keys.first);
  }
  _natSaveT ??= Timer(const Duration(seconds: 5), () {
    _natSaveT = null;
    natSavePersisted();
  });
}

// NORMALCACHE: زمان‌بندی ذخیره‌ی debounced از بیرون هم قابل صداست
void natSaveSoon() {
  _natSaveT ??= Timer(const Duration(seconds: 5), () {
    _natSaveT = null;
    natSavePersisted();
  });
}

Future<void> natSavePersisted() async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString('natvar2',
        jsonEncode({
          'v': natVar,
          'w': natWins,
          'd': natDimWins,
          'vw': natWinCount,
          'vf': natFailCount,
          'g': _natGenVer,
          'n': natVarNormal, // NORMALCACHE: پایدار بین session‌ها
          'lc': _natLadderCursor, // Resume base-strategy rotation after process restart.
        }));
  } catch (e, stk) {
    logError(e, stk);
  }
}

// NATLOADED-ONCE: natLoadPersisted runs from _loadCache and again from _natDetect;
// only the first run is needed.
bool _natPersistedLoaded = false;

Future<void> natLoadPersisted() async {
  if (_natPersistedLoaded) return;
  _natPersistedLoaded = true; // NATLOADED-ONCE: set before any await
  await plusLoad();
  await natIpMemLoad();
  await natDomMemLoad();
  await userListsLoad();
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString('natvar2');
    if (s == null) return;
    final j = jsonDecode(s);
    (j['v'] as Map).forEach((k, v) => natVar['$k'] = (v as num).toInt());
    // Generated variants are randomized and may include a live DNS scan cache;
    // their numeric cursor is session-local and must not be replayed after restart.
    final ladderCursorMap = j['lc'];
    if (ladderCursorMap is Map) {
      _natLadderCursor
        ..clear()
        ..addEntries(ladderCursorMap.entries.where((e) => e.value is num).map(
          (e) => MapEntry('${e.key}', (e.value as num).toInt()),
        ));
    }
    (j['w'] as Map).forEach((k, v) => natWins['$k'] = (v as num).toInt());
    final variantWins = j['vw'];
    if (variantWins is Map) {
      variantWins.forEach((k, v) {
        final variant = int.tryParse('$k');
        if (variant != null && v is num && variant > 0 && variant < _natSpecs.length) {
          natWinCount[variant] = v.toInt();
        }
      });
    }
    final variantFails = j['vf'];
    if (variantFails is Map) {
      variantFails.forEach((k, v) {
        final variant = int.tryParse('$k');
        if (variant != null && v is num && variant > 0 && variant < _natSpecs.length) {
          natFailCount[variant] = v.toInt();
        }
      });
    }
    _natWinsVer++; // TOPWIN
    final d = j['d'];
    if (d is Map) {
      d.forEach((k, v) => natDimWins['$k'] = (v as num).toInt());
    }
    // NORMALCACHE: بازیابی variant موفق حالت عادی
    final nMap = j['n'];
    if (nMap is Map) {
      natVarNormal.clear();
      nMap.forEach((k, v) {
        if (v is num) {
          final val = v.toInt();
          if (val > 0 && val < _natSpecs.length) {
            // NORMALKEY-MIGRATION: old keys were 'operator#host:port'; drop the prefix.
            var key = '$k';
            final hash = key.indexOf('#');
            if (hash >= 0) key = key.substring(hash + 1);
            natVarNormal[key] = val;
          }
        }
      });
      while (natVarNormal.length > 3000) {
        natVarNormal.remove(natVarNormal.keys.first);
      }
    }
    if (((j['g'] ?? 0) as num).toInt() != _natGenVer) {
      // Old generated-code offsets are not safe to resume with the new encoding.
      _natCursor.clear();
      _natLadderCursor.clear();
      natVar.removeWhere((k, v) => v >= _natBaseCount);
      natVarNormal.removeWhere((k, v) => v >= _natBaseCount);
      _natWinsVer++; // TOPWIN
      natWins.removeWhere((k, v) {
        final n = int.tryParse(k.substring(k.lastIndexOf('#') + 1));
        return n != null && n >= _natBaseCount;
      });
    }
    _natLearnVer++;
  } catch (e, stk) {
    logError(e, stk);
  }
}

const String _ipMemKey = 'natIpMem';
const String _rangeKey = 'natRanges';
const int _ipMemMax = 200;

final List<Map<String, dynamic>> natIpMem = [];
final Set<String> natIpDeadRun = {};
List<String> natRanges = [];
int natRangeCursor = 0; // generic range cursor
int _natConfiguredRangeCursor = 0; // isolated National Net user-range cursor
DateTime natRangeLast = DateTime.fromMillisecondsSinceEpoch(0);

Set<String> natIpMemHosts() => {for (final e in natIpMem) '${e['ip']}'};

Future<void> natIpMemLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString(_ipMemKey);
    if (s != null) {
      natIpMem
        ..clear()
        ..addAll((jsonDecode(s) as List).cast<Map<String, dynamic>>());
      final cutoff = DateTime.now()
          .subtract(const Duration(days: 14))
          .millisecondsSinceEpoch;
      natIpMem.removeWhere((e) => ((e['t'] as num?)?.toInt() ?? 0) < cutoff);
    }
    natRanges = (p.getString(_rangeKey) ?? '')
        .split(RegExp(r'[\r\n,; ]+'))
        .where((x) => x.contains('/') || x.contains('-'))
        .toList();
    _natConfiguredRangeCursor = (p.getInt('natConfiguredRangeCursor') ?? 0).clamp(0, 1 << 31).toInt();
  } catch (e, stk) {
    logError(e, stk);
  }
}

const String _domMemKey = 'natDomMem';
const int _domMemMax = 200;
const int natDelaySecs = 14;
final List<Map<String, dynamic>> natDomMem = [];

Set<String> natDomMemHosts() => {for (final e in natDomMem) '${e['h']}:${e['port']}'};

Future<void> natDomMemLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    final s = p.getString(_domMemKey);
    if (s != null) {
      natDomMem
        ..clear()
        ..addAll((jsonDecode(s) as List).cast<Map<String, dynamic>>());
      final cutoff = DateTime.now()
          .subtract(const Duration(days: 14))
          .millisecondsSinceEpoch;
      natDomMem.removeWhere((e) => ((e['t'] as num?)?.toInt() ?? 0) < cutoff);
    }
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> natDomMemSave(String host, int port) async {
  natDomMem.removeWhere((e) => e['h'] == host && e['port'] == port);
  natDomMem.insert(0, {'h': host, 'port': port, 't': DateTime.now().millisecondsSinceEpoch});
  if (natDomMem.length > _domMemMax) {
    natDomMem.removeRange(_domMemMax, natDomMem.length);
  }
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(_domMemKey, jsonEncode(natDomMem));
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> natIpMemSave(String ip, int port) async {
  natIpMem.removeWhere((e) => e['ip'] == ip && e['port'] == port);
  natIpMem.insert(0, {'ip': ip, 'port': port, 't': DateTime.now().millisecondsSinceEpoch});
  if (natIpMem.length > _ipMemMax) {
    natIpMem.removeRange(_ipMemMax, natIpMem.length);
  }
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(_ipMemKey, jsonEncode(natIpMem));
  } catch (e, stk) {
    logError(e, stk);
  }
}


/// Next bounded sample from the National Net engine's own user-configured
/// ranges. This cursor and range inventory are not shared with generic scanners.
({List<String> addresses, int nextCursor}) _natConfiguredRangeBatch(int limit) {
  if (limit <= 0 || natRanges.isEmpty) {
    return (addresses: const <String>[], nextCursor: _natConfiguredRangeCursor);
  }
  final candidates = <String>{};
  // Give every configured range a share of this bounded batch. This avoids
  // starving ranges after the first 128 entries while keeping memory bounded.
  final perRange = max(1, (limit * 4 / natRanges.length).ceil());
  for (final range in natRanges) {
    candidates.addAll(natExpandAny(range, maxPerBlock: perRange));
  }
  if (candidates.isEmpty) {
    return (addresses: const <String>[], nextCursor: _natConfiguredRangeCursor);
  }
  final values = candidates.toList(growable: false);
  final start = _natConfiguredRangeCursor % values.length;
  final count = min(limit, values.length).toInt();
  final out = <String>[
    for (var i = 0; i < count; i++) values[(start + i) % values.length],
  ];
  // The caller commits this cursor only after the corresponding scan completes.
  return (addresses: out, nextCursor: (start + count) % values.length);
}

Future<void> natRangesSave(String text) async {
  natRanges = text
      .split(RegExp(r'[\r\n,; ]+'))
      .where((x) => x.contains('/') || x.contains('-'))
      .toList();
  _natConfiguredRangeCursor = 0;
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(_rangeKey, natRanges.join('\n'));
    await p.setInt('natConfiguredRangeCursor', 0);
  } catch (e, stk) {
    logError(e, stk);
  }
}

const List<int> natCommonPorts = [
  443, 2053, 2083, 2087, 2096, 8443, 80, 8080, 8880, 2052, 2082, 2086, 2095,
  8444, 9443, 4443, 5443, 6443, 7443, 10443, 2222, 8000, 8008, 8888, 3128, 1080,
];

List<int> natAutoPorts(List<Server> known) {
  final cnt = <int, int>{};
  for (final s in known) {
    if (s.port > 0 && s.port < 65536) cnt[s.port] = (cnt[s.port] ?? 0) + 1;
  }
  for (final e in natIpMem) {
    final p = (e['port'] as num?)?.toInt() ?? 0;
    if (p > 0 && p < 65536) cnt[p] = (cnt[p] ?? 0) + 5;
  }
  final ports = natStableSorted<int>(
      cnt.keys, (x, y) => cnt[y]! - cnt[x]!);
  final out = <int>[...ports];
  for (final p in natCommonPorts) {
    if (!out.contains(p)) out.add(p);
  }
  return out;
}

List<int>? _ipTriple(String host) {
  final p = host.split('.');
  if (p.length != 4 || InternetAddress.tryParse(host) == null) return null;
  return [for (final x in p.take(3)) int.parse(x)];
}

List<String> natAutoBlocks(List<Server> known) {
  String blk(int a, int b, int c) => '$a.$b.$c.0/24';
  final hitBlocks = <String>[];
  final near = <String>[];
  final rest = <String>[];
  final hitTriples = <List<int>>[];
  for (final e in natIpMem) {
    final t = _ipTriple('${e['ip']}');
    if (t != null) {
      hitTriples.add(t);
      final b = blk(t[0], t[1], t[2]);
      if (!hitBlocks.contains(b)) hitBlocks.add(b);
    }
  }
  for (final t in hitTriples) {
    for (final d in const [-1, 1]) {
      final c = t[2] + d;
      if (c < 0 || c > 255) continue;
      final b = blk(t[0], t[1], c);
      if (!hitBlocks.contains(b) && !near.contains(b)) near.add(b);
    }
  }
  for (final s in known) {
    final t = _ipTriple(s.host);
    if (t == null) continue;
    final b = blk(t[0], t[1], t[2]);
    if (!hitBlocks.contains(b) && !near.contains(b) && !rest.contains(b)) {
      rest.add(b);
    }
  }
  return [...hitBlocks, ...near, ...rest];
}

int _ipToInt(String ip) {
  final p = ip.split('.').map(int.parse).toList();
  return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

String _intToIp(int v) =>
    '${(v >> 24) & 255}.${(v >> 16) & 255}.${(v >> 8) & 255}.${v & 255}';

List<String> natExpandAny(String item, {int maxPerBlock = 65536}) {
  if (maxPerBlock <= 0) return const [];
  if (!item.contains('-')) return natExpandCidr(item, maxPerBlock: maxPerBlock);
  final parts = item.split('-');
  if (parts.length != 2) return const [];
  final a = InternetAddress.tryParse(parts[0].trim());
  final b = InternetAddress.tryParse(parts[1].trim());
  if (a == null || b == null ||
      a.type != InternetAddressType.IPv4 ||
      b.type != InternetAddressType.IPv4) {
    return const [];
  }
  var start = _ipToInt(a.address);
  var end = _ipToInt(b.address);
  if (end < start) {
    final t = start;
    start = end;
    end = t;
  }
  final out = <String>[];
  final count = end - start + 1;
  final step = count > maxPerBlock
      ? (count + maxPerBlock - 1) ~/ maxPerBlock
      : 1;
  for (var v = start; v <= end && out.length < maxPerBlock; v += step) {
    out.add(_intToIp(v));
  }
  return out;
}

const List<String> natIranDnsHosts = [
  '178.22.122.100', '185.51.200.2', '78.157.42.100', '78.157.42.101',
  '10.202.10.10', '10.202.10.11',
];

const List<String> natIrDomains = [
  'irna.ir', 'isna.ir', 'irib.ir', 'snapp.ir', 'divar.ir', 'iran.ir',
  'gov.ir', 'mci.ir', 'ut.ac.ir', 'bmi.ir', 'tci.ir', 'ict.gov.ir',
  'tehran.ir', 'mashhad.ir', 'isfahan.ir', 'shiraz.ir', 'tabriz.ir',
  'bsi.ir', 'ir-ms.ir', 'konkur-hesabdari.blog.ir', 'khoshenevis.blog.ir',
  'kerman-econtent.blog.ir', 'karunposter.blog.ir', 'kaliuser.blog.ir',
  'kafeserial.blog.ir', 'jooshkarii.blog.ir', 'gholamreza-test.blog.ir',
  'ghalamchi-gaj-gozinedo-sanjesh.blog.ir', 'gardeshgari2.blog.ir',
  'gamepersian.blog.ir', 'game-star.blog.ir', 'funtab.blog.ir',
  'thermocouple.blog.ir', 'thematic-commentary-quran.blog.ir',
  'testdownload.blog.ir', 'telecomp.blog.ir', 'technology-articles.blog.ir',
  'tblabkhand.blog.ir', 'maroon.blog.ir', 'majestic.blog.ir',
  'majalemashin.blog.ir', 'majaleie-sanati.blog.ir', 'mahdikeikha.blog.ir',
  'm-a-amjadi.blog.ir', 'lyrics4u.blog.ir', 'hesare-aseman.blog.ir',
  'hesabdaritosee.blog.ir', 'hello.blog.ir', 'helli5school.blog.ir',
  'heiatozahra.blog.ir', 'heiat-graph.blog.ir', 'hedeshamlak.blog.ir',
  'pmis1.blog.ir', 'f-p-c.blog.ir', 'explosionproof.blog.ir',
  'exceliran.blog.ir', 'evermotion3d.blog.ir', 'esfahanrepair.blog.ir',
  'erfaneabjad.blog.ir', 'galebbeton-sabbagi-tabriz.blog.ir',
  'freepikdl.blog.ir', 'doorbin123.blog.ir', 'chini1.blog.ir',
  'breachgame.blog.ir', 'berozbash.blog.ir', 'capitan-irani-pilot.blog.ir',
  'calisthenics.blog.ir', 'c2soundgm.blog.ir', 'buysellscorpions.blog.ir',
  'businesssoftware.blog.ir', 'bourseban.blog.ir', 'farsijani.blog.ir',
  'farsi-kawthar-ilc.blog.ir', 'farshidjanati.blog.ir',
  'fardadfariba.blog.ir', 'fakkar.blog.ir', 'computermiyandoab.blog.ir',
  'yousha.blog.ir', 'youfiles.blog.ir', 'yaddasht1.blog.ir',
  'worldwisdom.blog.ir', 'world-music.blog.ir', 'withtech.blog.ir',
  'wiring.blog.ir', 'wikilib.blog.ir', 'bestmuzic.blog.ir', 'ben20.blog.ir',
  'behdadteb.blog.ir', 'bearing1.blog.ir', 'bazibebazi.blog.ir',
  'bankmoshtari.blog.ir', 'bache-heiaty.blog.ir', 'ebpnovin.blog.ir',
  'drtandorosti.blog.ir', 'drmortezaheidari.blog.ir', 'downloadicon.blog.ir',
  'downloadfile98.blog.ir', 'downloadbookpdfketab2.blog.ir', 'time.ir',
  'imna.ir',
];

Future<List<String>> _natDomainFirst(List<Server> known,
    {required int conc, bool Function()? stop}) async {
  final out = <String>[];
  if (!kNatIpScanOn || known.isEmpty) return out;
  // Bound endpoint collection, DNS resolution, and TCP probes together.
  // Starting the monotonic clock only after DNS resolution allowed a slow
  // resolver to keep this background phase alive far beyond its advertised cap.
  const scanBudget = Duration(seconds: 45);
  final scanClock = Stopwatch()..start();
  bool expired() => scanClock.elapsed >= scanBudget;
  bool cancelled() => (stop != null && stop()) || expired();
  try {
    // Only inspect hosts and ports explicitly present in the user's/current
    // server configurations. Do not scan unrelated public domains or all
    // 65,535 ports on third-party hosts.
    final endpoints = <String, Set<int>>{};
    for (final server in known) {
      if (cancelled()) return const <String>[];
      final host = server.host.trim();
      final port = server.port;
      if (host.isEmpty || port <= 0 || port > 65535) continue;
      (endpoints[host] ??= <int>{}).add(port);
    }
    natDomainHosts = endpoints.length;
    final resolved = <String, Set<int>>{};
    for (final entry in endpoints.entries) {
      if (cancelled()) return const <String>[];
      final parsed = InternetAddress.tryParse(entry.key);
      final addresses = parsed == null ? await safeLookup(entry.key) : <InternetAddress>[parsed];
      if (cancelled()) return const <String>[];
      for (final address in addresses) {
        if (address.type != InternetAddressType.IPv4) continue;
        (resolved[address.address] ??= <int>{}).addAll(entry.value);
      }
    }
    natDomainIps = resolved.length;
    natDomainOpen = 0;
    dbg('بررسی endpointهای کانفیگ: ${endpoints.length} دامنه/IP • ${resolved.length} IP • فقط پورت‌های تعریف‌شده');
    final grouped = <int, List<String>>{};
    for (final entry in resolved.entries) {
      for (final port in entry.value) {
        (grouped[port] ??= <String>[]).add(entry.key);
      }
    }
    for (final entry in grouped.entries) {
      if (cancelled()) {
        return const <String>[];
      }
      final hits = await natScanIps(
        entry.value,
        port: entry.key,
        concurrency: conc.clamp(1, 32).toInt(),
        want: 50,
        budget: const Duration(seconds: 5),
        timeout: const Duration(milliseconds: 1200),
        cancelled: cancelled,
      );
      // A cancelled or expired scan must not leak its partial hits to the
      // caller, which may otherwise persist them as newly discovered servers.
      if (cancelled()) {
        return const <String>[];
      }
      for (final hit in hits) {
        out.add('${hit.ip}|${entry.key}');
        natDomainOpen = out.length;
      }
    }
    if (cancelled()) {
      return const <String>[];
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  // Exceptions can race the deadline/cancel signal too; never return a partial
  // result set once the caller has invalidated this discovery batch.
  if (cancelled()) return const <String>[];
  return out;
}

Future<List<String>> natDeviceHosts() async {
  final out = <String>[];
  try {
    final l = await NetworkInterface.list(
        includeLoopback: false, type: InternetAddressType.IPv4);
    for (final i in l) {
      for (final a in i.addresses) {
        final h = a.address;
        final p = h.split('.').map(int.tryParse).toList();
        if (p.length != 4 || p.any((x) => x == null)) continue;
        final private = p[0] == 10 ||
            p[0] == 127 ||
            (p[0] == 172 && p[1]! >= 16 && p[1]! <= 31) ||
            (p[0] == 192 && p[1] == 168) ||
            (p[0] == 100 && p[1]! >= 64 && p[1]! <= 127) ||
            (p[0] == 169 && p[1] == 254);
        if (!private && !out.contains(h)) out.add(h);
      }
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  return out;
}

List<String> natSeedBlocks(List<String> hosts) {
  // A discovered DNS/server/device IP is not permission to scan its /24.
  // Keep the candidate set to the exact observed address (/32).
  final out = <String>[];
  final seen = <String>{};
  for (final host in hosts) {
    final parsed = InternetAddress.tryParse(host.trim());
    if (parsed == null || parsed.type != InternetAddressType.IPv4) continue;
    final cidr = '${parsed.address}/32';
    if (seen.add(cidr)) out.add(cidr);
  }
  return out;
}

int natMemQueued = 0;
int natRandomLast = 0;
final Set<String> natScanHits = {};
Set<String> natFreshHosts = {};
int natDomainHosts = 0;
int natDomainIps = 0;
int natDomainOpen = 0;

List<Server> natTemplateSeeds = [];

// V7: IP scanning is required by v7 (Layer 1 filter = IP/Port). Set to true.
bool kNatIpScanOn = true;

final Map<String, int> _cfRangeCursors = {};
List<String> _getCfIps({
  int batchSize = 160000,
  // فیکس ۳: داخل isolate مقدار سراسری‌ها (بازه‌های زنده و cursorها) وجود ندارد؛ از
  // این دو پارامتر پاس داده می‌شوند. در حالت عادی (null) رفتار قبلی دقیقاً حفظ است.
  List<String>? liveRanges,
  Map<String, int>? cursors,
}) {
  // CDNDIV: fire-and-forget; uses the cached/static list below until this
  // (rate-limited, 6h cache) refresh lands, never blocks the scan.
  if (cursors == null) unawaited(refreshCdnRanges());
  final out = <String>[];
  final ranges = liveRanges ?? _liveCdnRanges;
  final curMap = cursors ?? _cfRangeCursors;
  // Cloudflare همچنان اصلی‌ترین استخر است (کانفیگ‌های CDN-fronted معمولاً روی
  // Cloudflare هستند): نیمی از بودجه برای آن، نیم دیگر بین بقیه‌ی CDNها.
  final cfSet = _cfRanges.toSet();
  final cfN = ranges.where(cfSet.contains).length;
  final otherN = ranges.length - cfN;
  final cfShare = (cfN == 0 || otherN == 0) ? 1.0 : 0.5;
  final perCf = cfN == 0 ? 0 : (batchSize * cfShare / cfN).ceil();
  final perOther =
      otherN == 0 ? 0 : (batchSize * (1.0 - (cfN == 0 ? 0.0 : cfShare)) / otherN).ceil();
  for (final cidr in ranges) {
    final perRange = cfSet.contains(cidr) ? perCf : perOther;
    final parts = cidr.split('/');
    if (parts.length != 2) continue;
    final octets = parts[0].split('.');
    if (octets.length != 4) continue;
    final a = int.tryParse(octets[0]);
    final b = int.tryParse(octets[1]);
    final c = int.tryParse(octets[2]);
    final d = int.tryParse(octets[3]);
    final prefix = int.tryParse(parts[1]);
    if (a == null || b == null || c == null || d == null || prefix == null) continue;
    if (prefix < 8 || prefix > 32) continue;
    final base = (a << 24) | (b << 16) | (c << 8) | d;
    final span = 1 << (32 - prefix);
    var cursor = curMap[cidr] ?? 0;
    for (var i = 0; i < perRange; i++) {
      final offset = (cursor + i) % span;
      final v = base + offset;
      out.add('${(v >> 24) & 255}.${(v >> 16) & 255}.${(v >> 8) & 255}.${v & 255}');
    }
    curMap[cidr] = (cursor + perRange) % span;
  }
  return out;
}

// Cursor-aware expansion so large CIDR catalogs are covered fairly across runs.
(List<String>, int) _natExpandAnyCursor(String item, int cursor, int maxPerBlock) {
  String? startIp;
  int span = 0;
  if (item.contains('/')) {
    final parts = item.split('/');
    if (parts.length != 2) return (<String>[], 0);
    final ip = InternetAddress.tryParse(parts[0].trim());
    final prefix = int.tryParse(parts[1]);
    if (ip == null || ip.type != InternetAddressType.IPv4 || prefix == null || prefix < 8 || prefix > 32) {
      return (<String>[], 0);
    }
    final base = _ipToInt(ip.address) & (0xffffffff << (32 - prefix));
    span = 1 << (32 - prefix);
    startIp = _intToIp(base);
  } else if (item.contains('-')) {
    final parts = item.split('-');
    if (parts.length != 2) return (<String>[], 0);
    final a = InternetAddress.tryParse(parts[0].trim());
    final b = InternetAddress.tryParse(parts[1].trim());
    if (a == null || b == null || a.type != InternetAddressType.IPv4 || b.type != InternetAddressType.IPv4) {
      return (<String>[], 0);
    }
    final first = _ipToInt(a.address);
    final last = _ipToInt(b.address);
    final low = min(first, last);
    span = (max(first, last) - low) + 1;
    startIp = _intToIp(low);
  } else {
    final ip = InternetAddress.tryParse(item.trim());
    if (ip == null || ip.type != InternetAddressType.IPv4) return (<String>[], 0);
    startIp = ip.address;
    span = 1;
  }
  if (span <= 0) return (<String>[], 0);
  final base = _ipToInt(startIp);
  final offset = cursor % span;
  final count = min(maxPerBlock, span);
  final out = <String>[];
  for (var i = 0; i < count; i++) {
    out.add(_intToIp(base + ((offset + i) % span)));
  }
  return (out, (offset + count) % span);
}

// فیکس ۳: ساخت رشته‌های IP (صدها هزار تا چند میلیون) از ترد UI به isolate منتقل شد.
// args: {cfIpsBatch:int, blocks:List<String>, nationalMode:bool,
//        liveRanges:List<String>, cursors:Map<String,int>}
// خروجی: {'addrs': List<String>, 'cursors': Map<String,int>} — cursor به‌روزشده باید
// به ترد اصلی برگردد چون isolate نسخه‌ی کپی را تغییر می‌دهد (بدون آن اسکن هر دور از اول شروع می‌شد).
Map<String, dynamic> _genAddrsIso(Map<String, dynamic> args) {
  final int cfIpsBatch = args['cfIpsBatch'] as int;
  final List<String> blocks = List<String>.from(args['blocks'] as List);
  final bool nationalMode = args['nationalMode'] as bool;
  final List<String> liveRanges = List<String>.from(args['liveRanges'] as List);
  final Map<String, int> cursors = Map<String, int>.from(args['cursors'] as Map);
  final addrs = <String>[];
  // NATMEM: هر بلوک حداکثر ۲۵۶ آدرس پراکنده و کل فهرست سقف دارد. قبلاً هر بلوک تا ۶۵۵۳۶ آدرس
  // و فهرست ISP حدود ۲۸۰۰ بلوک داشت، یعنی ده‌ها میلیون رشته در isolate و فقط ۶۰۰۰ تای آن استفاده می‌شد.
  final cap = max(cfIpsBatch * 4, 20000);
  void addBlocks() {
    if (blocks.isEmpty) return;
    // Rotate across the entire CIDR/range catalog; otherwise a capped list
    // repeatedly expands only its first ~N blocks and starves the rest.
    final start = (cursors['__block_cursor'] ?? 0) % blocks.length;
    var processed = 0;
    for (var offset = 0; offset < blocks.length; offset++) {
      if (addrs.length >= cap) break;
      final index = (start + offset) % blocks.length;
      final range = blocks[index];
      final key = 'block:$range';
      final cursor = cursors[key] ?? 0;
      final generated = _natExpandAnyCursor(range, cursor, 256);
      if (generated.$1.isNotEmpty) {
        addrs.addAll(generated.$1);
        cursors[key] = generated.$2;
      }
      processed++;
    }
    cursors['__block_cursor'] = ((start + max(1, processed)) % blocks.length).toInt();
  }
  if (nationalMode) {
    addrs.addAll(_getCfIps(batchSize: cfIpsBatch, liveRanges: liveRanges, cursors: cursors));
    addBlocks();
  } else {
    addBlocks();
    addrs.addAll(_getCfIps(batchSize: cfIpsBatch, liveRanges: liveRanges, cursors: cursors));
  }
  return {'addrs': addrs, 'cursors': cursors};
}

// RANGEGUARD: یک اسکن بازه در هر لحظه؛ _natKeep و _natEscalate روی cursors مشترک نمی‌نویسند
bool _natRangeScanBusy = false;

Future<List<String>> natRangeScanStep({
  required List<Server> known,
  int maxAddrs = 256,
  int conc = 4,
  bool Function()? stop,
  Duration budget = const Duration(minutes: 2),
}) async {
  if (_natRangeScanBusy) return const <String>[];
  _natRangeScanBusy = true;
  try {
    return await _natRangeScanStepBody(
        known: known, maxAddrs: maxAddrs, conc: conc, stop: stop, budget: budget);
  } finally {
    _natRangeScanBusy = false;
  }
}

Future<List<String>> _natRangeScanStepBody({
  required List<Server> known,
  int maxAddrs = 256,
  int conc = 4,
  bool Function()? stop,
  Duration budget = const Duration(minutes: 2),
}) async {
  // A stop request or a network-mode switch invalidates the whole scan batch.
  // Keep all shared cursors and discoveries unchanged until every phase completes.
  final modeSnapshot = nationalMode;
  bool shouldAbort() =>
      (stop?.call() ?? false) || nationalMode != modeSnapshot;
  if (!kNatIpScanOn || shouldAbort()) return const <String>[];

  var seeds = known;
  if (seeds.length < 50) {
    try {
      final hotSeeds = await natHotNext(800, fetch: false);
      if (shouldAbort()) return const <String>[];
      seeds = [...known, ...hotSeeds];
    } catch (e, stk) {
      logError(e, stk);
      if (shouldAbort()) return const <String>[];
    }
  }
  if (shouldAbort()) return const <String>[];

  // Only previously successful server IPs and exact IP endpoints from the
  // current config pool are eligible. Device addresses and public DNS servers
  // are not scan authorization and are deliberately excluded.
  final hosts = <String>{
    ...natIpMemHosts(),
    for (final server in seeds) if (server.isIp) server.host,
  }.toList(growable: false);
  final blocks = natSeedBlocks(hosts);
  // Stage the configured-range cursor; do not persist it until scan success.
  final configuredBatch = modeSnapshot
      ? _natConfiguredRangeBatch(maxAddrs)
      : (addresses: const <String>[], nextCursor: _natConfiguredRangeCursor);
  final configuredNatRanges = configuredBatch.addresses;

  // CDN refresh is unrelated to the National Net range inventory.
  unawaited(refreshCdnRanges());
  final args = <String, dynamic>{
    'cfIpsBatch': 0, // no broad CDN/third-party range sweep in automatic mode
    'blocks': blocks,
    'nationalMode': modeSnapshot,
    'liveRanges': <String>[],
    'cursors': Map<String, int>.of(_cfRangeCursors),
  };
  final gen = await compute(_genAddrsIso, args);
  if (shouldAbort()) return const <String>[];

  final generatedCursors = Map<String, int>.from(gen['cursors'] as Map);
  final addrs = <String>{
    ...configuredNatRanges,
    ...(gen['addrs'] as List).cast<String>(),
  }.toList(growable: false);
  if (addrs.isEmpty) return const <String>[];

  final from = modeSnapshot ? 0 : (natRangeCursor % addrs.length);
  final slice = addrs.skip(from).take(maxAddrs).toList();
  final nextNatRangeCursor = from + slice.length;
  final out = <String>[];
  final portList = natAutoPorts(seeds);
  final perPortCap = Duration(
      milliseconds: max(20000, budget.inMilliseconds ~/ max(1, portList.length)).toInt());
  // A monotonic shared deadline prevents each port from consuming a fresh
  // minimum budget and accidentally multiplying the requested scan duration.
  final scanClock = Stopwatch()..start();
  bool scanExpired() => scanClock.elapsed >= budget;
  for (final port in portList) {
    if (shouldAbort()) return const <String>[];
    final remainingBudget = budget - scanClock.elapsed;
    if (remainingBudget <= Duration.zero) return const <String>[];
    final portBudget = perPortCap < remainingBudget
        ? perPortCap
        : remainingBudget;
    final hits = await natScanIps(
      slice,
      port: port,
      concurrency: conc,
      want: 50,
      budget: portBudget,
      timeout: const Duration(milliseconds: 1500),
      cancelled: shouldAbort,
    );
    if (shouldAbort() || scanExpired()) return const <String>[];
    for (final hit in hits) {
      out.add('${hit.ip}|$port');
    }
  }
  if (shouldAbort() || scanExpired()) return const <String>[];

  // Commit the address and configured-range cursors only after a non-cancelled run.
  _cfRangeCursors
    ..clear()
    ..addAll(generatedCursors);
  if (!modeSnapshot) natRangeCursor = nextNatRangeCursor;
  if (modeSnapshot && configuredBatch.nextCursor != _natConfiguredRangeCursor) {
    _natConfiguredRangeCursor = configuredBatch.nextCursor;
    final persistedCursor = _natConfiguredRangeCursor;
    unawaited(() async {
      try {
        final p = await SharedPreferences.getInstance();
        await p.setInt('natConfiguredRangeCursor', persistedCursor);
      } catch (e, st) {
        logError(e, st);
      }
    }());
  }
  natTemplateSeeds = seeds.take(2).toList();
  natRandomLast = 0;
  natIpScanned += slice.length;
  return out;
}

List<String> userListUrls = [];

Future<void> userListsLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    userListUrls = (p.getString('userListUrls') ?? '')
        .split(RegExp(r'[\r\n\s]+'))
        .where((x) => x.startsWith('http'))
        .toList();
  } catch (e, stk) {
    logError(e, stk);
  }
}

Future<void> userListsSave(String text) async {
  userListUrls = text
      .split(RegExp(r'[\r\n\s]+'))
      .where((x) => x.startsWith('http'))
      .toList();
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString('userListUrls', userListUrls.join('\n'));
  } catch (e, stk) {
    logError(e, stk);
  }
}

// HOTCAP: کاهش از ۲ میلیون برای جلوگیری از OOM روی گوشی ضعیف
const int natHotPerSource = 80000;
const int natHotMin = 30000;
const int natHotMax = 400000;
List<Server> Function()? natExtraSource;
const Duration natHotTtl = Duration(hours: 72);
const Duration natHotFetchDeadline = Duration(seconds: 900);
bool _hotBusy = false;
DateTime? _hotFailAt;
int _hotCursor = 0;
Map<String, double> natSrcRates = {};

class _HotIdx {
  final String file;
  final List<int> offs;
  _HotIdx(this.file, this.offs);
}

_HotIdx? _hot;

const String hotVisibleDir = '/storage/emulated/0/Download/King-VPN';
String _hotPath() {
  const dir = '/data/data/com.kingvpn.king_vpn/files';
  try {
    final d = Directory(dir);
    if (!d.existsSync()) d.createSync(recursive: true);
    return '$dir/hot_cache.txt';
  } catch (_) {
    return '${Directory.systemTemp.path}/hot_cache.txt';
  }
}
// فیکس ۳: ماسک UUID/رمز در نسخه‌ای که به Download export می‌شود (فایل اصلی دست‌نخورده)
String _maskUuidsForExport(String txt) {
  var out = txt;
  out = out.replaceAllMapped(
    RegExp(r'(vless://)([0-9a-fA-F\-]{20,})@'),
    (m) => '${m[1]}***@',
  );
  out = out.replaceAllMapped(
    RegExp(r'(trojan://)([^@\s]{6,})@'),
    (m) => '${m[1]}***@',
  );
  out = out.replaceAllMapped(
    RegExp(r'(ss://)([A-Za-z0-9+/=_\-]{8,})@'),
    (m) => '${m[1]}***@',
  );
  out = out.replaceAllMapped(RegExp(r'vmess://([A-Za-z0-9+/=_\-]+)'), (m) {
    try {
      final b64 = m[1]!;
      final norm = base64.normalize(b64);
      final j = jsonDecode(utf8.decode(base64.decode(norm)));
      if (j is Map && j['id'] is String) {
        j['id'] = '***';
        return 'vmess://${base64.encode(utf8.encode(jsonEncode(j)))}';
      }
      return m[0]!;
    } catch (_) {
      return m[0]!;
    }
  });
  return out;
}

Future<void> hotExportToDownload() async {
  try {
    final src = File(_hotPath());
    if (!src.existsSync()) return;
    // Broad storage access is requested only for this explicit public Download export.
    if (!await hotStorageAllow()) return;
    final v = Directory(hotVisibleDir);
    if (!v.existsSync()) v.createSync(recursive: true);
    final ts = DateTime.now().millisecondsSinceEpoch;
    final dst = File('$hotVisibleDir/hot_configs_$ts.txt');
    try {
      final raw = await src.readAsString();
      final masked = _maskUuidsForExport(raw);
      await dst.writeAsString(masked, flush: true);
    } catch (e) {
      // فیکس ۳: اگر ماسک شکست خورد، نسخه‌ی بدون ماسک نوشته نمی‌شود (نشت UUID ممنوع)
      dbg('hotExport: ماسک ناموفق؛ خروجی نوشته نشد: $e');
      return;
    }
    try {
      final all = v.listSync()
          .whereType<File>()
          .where((f) => f.path.contains('hot_configs_'))
          .toList()
        ..sort((a, b) {
          try { return b.statSync().modified.compareTo(a.statSync().modified); }
          catch (_) { return 0; }
        });
      for (var i = 3; i < all.length; i++) {
        try { all[i].deleteSync(); } catch (e, st) { logError(e, st); }
      }
    } catch (e, st) { logError(e, st); }
  } catch (e) {
    dbg('hotExport ignored: $e');
  }
}

List<String> natHotUrls() {
  final seen = <String>{};
  return [
    for (final u in [...userListUrls, ...listUrls])
      if (u.startsWith('http') && seen.add(u)) u
  ];
}

// فیکس ۱۱: split خط‌ها برای بدنه‌ی بزرگ لیست (top-level تا با compute کار کند)
List<String> _hotSplitIso(String body) => body.split(RegExp(r'[\r\n]+'));

Future<List<String>> _hotFetchOne(String u) async {
  final out = <String>[];
  try {
    final r = await getListMirror(u);
    if (r.statusCode != 200) return out;
    var body = r.body.trim();
    if (body.contains('<html') || body.contains('<!DOCTYPE')) {
      body = _linkRe
          .allMatches(body.replaceAll('&amp;', '&'))
          .map((m) => m.group(0)!)
          .join('\n');
    }
    if (!body.contains('://')) {
      if (!RegExp(r'^[A-Za-z0-9+/=_\-\s]+$').hasMatch(body)) return out;
      try {
        body = utf8.decode(
            base64.decode(base64.normalize(body.replaceAll(RegExp(r'\s'), ''))),
            allowMalformed: true);
      } catch (jex, jstk) { errJournalAdd(jex, st: jstk);
        return out;
      }
    }
    // فیکس ۱۱: split روی رشته‌ی چند مگابایتی در isolate انجام می‌شود
    final lines = await compute(_hotSplitIso, body);
    for (final l in lines) {
      if (out.length >= natHotPerSource) break;
      final t = l.trim();
      if (!t.contains('://') || t.contains('[email') || t.contains('protected]')) {
        continue;
      }
      out.add('$u\t$t');
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  return out;
}

Future<void>? _hotEnsureFuture;

Future<void> natHotEnsure({bool force = false}) async {
  final active = _hotEnsureFuture;
  if (active != null) {
    await active;
    return;
  }
  final task = _natHotEnsureImpl(force: force);
  _hotEnsureFuture = task;
  try {
    await task;
  } finally {
    if (identical(_hotEnsureFuture, task)) _hotEnsureFuture = null;
  }
}

Future<void> _natHotEnsureImpl({bool force = false}) async {
  final f = File(_hotPath());
  try {
    final exists = f.existsSync() && f.lengthSync() > 0;
    final age = f.existsSync()
        ? DateTime.now().difference(f.lastModifiedSync())
        : const Duration(days: 365);
    if (!force && exists && age < natHotTtl) return;
    if (!force && _hotFailAt != null &&
        DateTime.now().difference(_hotFailAt!) < const Duration(minutes: 30)) return;
    _hotBusy = true;
    final urls = natHotUrls();
    final dir = '/data/data/com.kingvpn.king_vpn/files';
    final parts = [for (var i = 0; i < urls.length; i++) '$dir/hot_part_$i.txt'];
    final extraPath = '$dir/hot_part_extra.txt';
    final sw = Stopwatch()..start();
    try {
      await pool<int>([for (var i = 0; i < urls.length; i++) i], fetchWorkers,
          (i) async {
        if (sw.elapsed > natHotFetchDeadline) return;
        final lines = await _hotFetchOne(urls[i]);
        if (lines.isEmpty) return;
        await File(parts[i]).writeAsString(lines.join('\n'), flush: true);
      });
      final extraSrc = natExtraSource?.call() ?? const <Server>[];
      if (extraSrc.isNotEmpty) {
        final ex = [
          for (final sv in extraSrc)
            if (sv.link.contains('://')) 'online\t${sv.link}'
        ];
        await File(extraPath).writeAsString(ex.join('\n'), flush: true);
      }
      final order = natStableSorted<int>(
          [for (var i = 0; i < urls.length; i++) i],
          (a, b) => (natSrcRates[urls[b]] ?? 0.3)
              .compareTo(natSrcRates[urls[a]] ?? 0.3));
      final mixed = order;
      final newPath = '${_hotPath()}.new';
      final offs = <int>[0];
      var pos = 0;
      final sink = File(newPath).openWrite();
      try {
        var full = false;
        final seenKeys = <String>{};
        final mergeFrom = <String>[
          if (File(extraPath).existsSync()) extraPath,
          for (final i in mixed) parts[i],
        ];
        for (final pth in mergeFrom) {
          if (full) break;
          final pf = File(pth);
          if (!pf.existsSync()) continue;
          await for (final line in pf
              .openRead()
              .transform(utf8.decoder)
              .transform(const LineSplitter())) {
            if (line.isEmpty) continue;
            final tab = line.indexOf('\t');
            final cfg = tab >= 0 ? line.substring(tab + 1) : line;
            if (!seenKeys.add(cfg)) continue;
            final b = utf8.encode(line);
            sink.add(b);
            sink.add(const [10]);
            pos += b.length + 1;
            offs.add(pos);
            if (offs.length - 1 >= natHotMax) {
              full = true;
              break;
            }
          }
        }
      } finally {
        await sink.close();
      }
      final total = offs.length - 1;
      final oldIdx = await _hotLoad();
      final oldTotal = oldIdx == null ? 0 : oldIdx.offs.length - 1;
      if (total > 0 && oldTotal > 0 && total < oldTotal ~/ 2) {
        dbg('پوشه‌ی منابع تازه: ساخت جدید فقط $total کانفیگ داشت (قبلی $oldTotal)؛ پوشه‌ی قبلی نگه داشته شد');
        _hotFailAt = DateTime.now();
        try {
          await File(newPath).delete();
        } catch (e) { errJournalAdd(e, kind: 'SILENT-FILE'); }
      } else if (total > 0) {
        _hotFailAt = null;
        await File(newPath).rename(_hotPath());
        _hot = _HotIdx(_hotPath(), offs);
        _hotCursor = 0;
        if (total < natHotMin) {
          dbg('پوشه‌ی منابع تازه: $total کانفیگ (کمتر از $natHotMin)');
        }
      } else {
        _hotFailAt = DateTime.now();
        try {
          await File(newPath).delete();
        } catch (e) { errJournalAdd(e, kind: 'SILENT-FILE'); }
      }
    } finally {
      for (final p in [...parts, extraPath]) {
        try {
          await File(p).delete();
        } catch (e) { errJournalAdd(e, kind: 'SILENT-FILE'); }
      }
    }
  } catch (e) {
    _hotFailAt = DateTime.now();
    logError(e);
  } finally {
    _hotBusy = false;
  }
}

bool natHotReady() {
  try {
    final f = File(_hotPath());
    return f.existsSync() && f.lengthSync() > 0;
  } catch (jex, jstk) { errJournalAdd(jex, st: jstk);
    return false;
  }
}

// فیکس ۴: ساخت جدول offset خط‌ها برای فایل‌های بزرگ (> 512KB) در isolate انجام می‌شود
// تا حلقه‌ی بایت‌به‌بایت روی چند مگابایت ترد UI را نگیرد. منطق offs عیناً همان است.
Future<List<int>> _hotBuildOffsets(String path) =>
    compute(_hotOffsetsIso, path);

Future<List<int>> _hotOffsetsIso(String path) async {
  final offs = <int>[0];
  var pos = 0;
  await for (final chunk in File(path).openRead()) {
    for (var i = 0; i < chunk.length; i++) {
      if (chunk[i] == 10) offs.add(pos + i + 1);
    }
    pos += chunk.length;
  }
  if (offs.last != pos) offs.add(pos);
  return offs;
}

Future<_HotIdx?> _hotLoad() async {
  final cur = _hot;
  if (cur != null) return cur;
  final f = File(_hotPath());
  try {
    if (!f.existsSync() || f.lengthSync() == 0) return null;
    List<int> offs;
    if (f.lengthSync() > 512 * 1024) {
      offs = await _hotBuildOffsets(f.path);
    } else {
      offs = <int>[0];
      var pos = 0;
      await for (final chunk in f.openRead()) {
        for (var i = 0; i < chunk.length; i++) {
          if (chunk[i] == 10) offs.add(pos + i + 1);
        }
        pos += chunk.length;
      }
      if (offs.last != pos) offs.add(pos);
    }
    _hot = _HotIdx(f.path, offs);
    _hotCursor = 0;
    return _hot;
  } catch (e, stk) {
    logError(e, stk);
    return null;
  }
}

Future<List<Server>> natHotNext(int n,
    {bool fetch = true, bool retried = false}) async {
  try {
    if (fetch) unawaited(natHotEnsure());
    final h = await _hotLoad();
    if (h == null) return const [];
    final lines = h.offs.length - 1;
    if (lines <= 0) return const [];
    final out = <Server>[];
    final raf = await File(h.file).open();
    try {
      // HOTSTALE: طول handle باز را با ایندکس بسنج؛ handle به inode ثابت است، پس
      // اگر فایل وسط rename عوض شده باشد، این مقایسه ناهم‌خوانی را می‌گیرد
      if (await raf.length() != h.offs.last) {
        _hot = null; // ایندکس قدیمی را دور بریز
        if (retried) return const [];
        return natHotNext(n, fetch: false, retried: true);
      }
      var read = 0;
      while (out.length < n && read < lines) {
        var start = _hotCursor;
        if (start >= lines) start = 0;
        final take = min(min(n - out.length, lines - start), lines - read);
        final from = h.offs[start];
        final to = h.offs[start + take];
        await raf.setPosition(from);
        final bytes = await raf.read(to - from);
        final text = utf8.decode(bytes, allowMalformed: true);
        for (final e in text.split('\n')) {
          final i = e.indexOf('\t');
          if (i < 0) continue;
          final s = Server.parse(e.substring(i + 1));
          if (s != null) {
            s.src = e.substring(0, i);
            out.add(s);
          }
        }
        read += take;
        _hotCursor = (start + take) % lines;
      }
    } finally {
      await raf.close();
    }
    return out;
  } catch (e, stk) {
    logError(e, stk);
    return const [];
  }
}

const String kNatMemKey = 'nat_last_success';

Future<void> natRememberSuccess(Server s) async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setString(
        kNatMemKey,
        jsonEncode({
          'link': s.link,
          'natLevel': natLevel,
          'offlineOnly': offlineOnly,
          'indestructibleMode': indestructibleMode,
        }));
  } catch (e, st) {
    logError(e, st);
  }
}

Future<void> natMemLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    final raw = p.getString(kNatMemKey);
    if (raw == null) return null;
    final m = jsonDecode(raw) as Map<String, dynamic>;
    natLevel = (m['natLevel'] as int?) ?? natLevel;
    offlineOnly = (m['offlineOnly'] as bool?) ?? offlineOnly;
  } catch (e, st) {
    logError(e, st);
  }
}


Future<bool> hotStorageAllow() async {
  try {
    final st = Permission.manageExternalStorage;
    if (await st.isGranted) return true;
    return (await st.request()).isGranted;
  } catch (e) {
    logError(e);
    return false;
  }
}

// Internal cache is app-private; building it must not request all-files access.
Future<void> hotAutoFill() async {
  await natHotEnsure();
}
Future<void> hotAutoStart() async {
  try {
    WidgetsBinding.instance.addObserver(HotResumeWatcher());
  } catch (e) {
    logError(e);
  }
  await hotAutoFill();
}
class HotResumeWatcher extends WidgetsBindingObserver {
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) unawaited(hotAutoFill());
  }
}

// SNICF: آیا این host یک IP متعلق به کلودفلر است؟
// بازه‌های اصلی کلودفلر: 104.16.0.0/12، 104.24.0.0/14، 162.158.0.0/15، 172.64.0.0/13
bool _isCfIp(String host) {
  final ip = InternetAddress.tryParse(host);
  if (ip == null || ip.type != InternetAddressType.IPv4) return false;
  final b = ip.rawAddress;
  int v(int i) => b[i];
  bool inRange(int a, int bb, int prefix) {
    final mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
    final x = (v(0) << 24) | (v(1) << 16) | (v(2) << 8) | v(3);
    final y = (a << 24) | (bb << 16);
    return (x & mask) == (y & mask);
  }
  return inRange(104, 16, 12) || inRange(104, 24, 14) ||
      inRange(162, 158, 15) || inRange(172, 64, 13);
}

// MUXWORKER: Worker کلودفلر فقط VLESS با دستور TCP (1) را می‌پذیرد؛ mux (دستور 3) را رد می‌کند.
// برای آدرس‌های workers.dev/pages.dev mux باید خاموش باشد.
bool _isWorkerOutbound(Map o) {
  try {
    final st = o['settings'];
    if (st is! Map) return false;
    final vn = st['vnext'];
    if (vn is! List || vn.isEmpty) return false;
    final addr = ((vn.first as Map)['address'] ?? '').toString().toLowerCase();
    return addr.endsWith('workers.dev') || addr.endsWith('pages.dev');
  } catch (_) {
    return false;
  }
}
