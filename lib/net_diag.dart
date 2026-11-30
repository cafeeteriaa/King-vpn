part of 'main.dart';

// NETDIAG ===================================================================
// «تشخیص شبکه»: بدون VPN و مستقیم روی همین اینترنت می‌سنجد چه چیزی باز است
// (TCP / DNS / TLS / سایت‌های ایرانی و خارجی / آینه‌های لیست) و می‌گوید
// کدام روش دور زدن به احتمال زیاد جواب می‌دهد.
//
// V7-LAYERS: علاوه بر نتیجه‌ی کلی، لایه‌ی فیلترینگ را هم تشخیص می‌دهد تا معلوم
// شود فیلتر در کدام لایه است (IP/پورت، SNI/DPI، دامنه/DNS، یا منبع لیست).
// این باعث می‌شود کاربر بداند کدام تنظیمات v7 را باید روشن کند.

// AUTONET: when on, the app measures the network itself before connecting and
// switches the bypass options (Fragment / IP+DoH / clean IP / secure DNS) to
// what this network needs, instead of only suggesting them.
bool autoNetOn = true;

Future<void> autoNetSave() async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setBool('autonet_on', autoNetOn);
  } catch (e, stk) {
    logError(e, stk);
  }
}

class _NetVerdict {
  final bool tcp, tls, web, home, dnsPoison, dohOk, srcRaw, srcMir;
  final String op;
  // V7-LAYERS: -1 = insufficient/conflicting evidence, 0 = no filter, 1..4 = layer.
  final int filterLayer;
  final DateTime at;
  _NetVerdict(this.tcp, this.tls, this.web, this.home, this.dnsPoison,
      this.dohOk, this.srcRaw, this.srcMir, this.op, this.filterLayer)
      : at = DateTime.now();
}

_NetVerdict? lastNetVerdict;

class _DiagItem {
  final String label;
  final bool ok;
  final int ms;
  const _DiagItem(this.label, this.ok, this.ms);
}

// Keep diagnostic traffic bounded and ordered. A burst of every probe at once
// competes with the VPN engine and can distort the measurements themselves.
Future<List<_DiagItem>> _runDiagProbes(
    List<Future<_DiagItem> Function()> probes,
    {int maxConcurrent = 5}) async {
  if (probes.isEmpty) return const <_DiagItem>[];
  final results = List<_DiagItem?>.filled(probes.length, null);
  var cursor = 0;

  Future<void> worker() async {
    while (true) {
      final index = cursor++;
      if (index >= probes.length) return;
      try {
        results[index] = await probes[index]();
      } catch (e, st) {
        logError(e, st);
        results[index] = _DiagItem('Probe ${index + 1}', false, 0);
      }
    }
  }

  final safeConcurrency = maxConcurrent < 1 ? 1 : maxConcurrent;
  final workers =
      safeConcurrency < probes.length ? safeConcurrency : probes.length;
  await Future.wait(List<Future<void>>.generate(workers, (_) => worker()));
  return results.cast<_DiagItem>();
}

Future<String>? _netDiagnoseInFlight;

Future<String> netDiagnose() {
  final active = _netDiagnoseInFlight;
  if (active != null) return active;

  late final Future<String> run;
  run = _netDiagnoseImpl().whenComplete(() {
    if (identical(_netDiagnoseInFlight, run)) {
      _netDiagnoseInFlight = null;
    }
  });
  _netDiagnoseInFlight = run;
  return run;
}

Future<_DiagItem> _diagTcp(String label, String host, int port) async {
  final sw = Stopwatch()..start();
  Socket? s;
  try {
    s = await Socket.connect(host, port,
        timeout: const Duration(seconds: 4));
    return _DiagItem(label, true, sw.elapsedMilliseconds);
  } catch (e, stk) {
    logError(e, stk);
    return _DiagItem(label, false, sw.elapsedMilliseconds);
  } finally {
    s?.destroy();
  }
}

Future<_DiagItem> _diagHttp(String label, String url) async {
  final sw = Stopwatch()..start();
  final c = HttpClient()
    ..findProxy = ((_) => 'DIRECT')
    ..connectionTimeout = const Duration(seconds: 4);
  try {
    final req =
        await c.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 5));
    final res = await req.close().timeout(const Duration(seconds: 4));
    await res.drain<void>().timeout(const Duration(seconds: 2));
    return _DiagItem(label, res.statusCode > 0, sw.elapsedMilliseconds);
  } catch (e, stk) {
    logError(e, stk);
    return _DiagItem(label, false, sw.elapsedMilliseconds);
  } finally {
    c.close(force: true);
  }
}

// plain TLS handshake straight to an IP with an SNI of our choice
Future<_DiagItem> _diagTls(String label, String ip, String sni) async {
  final sw = Stopwatch()..start();
  SecureSocket? k;
  Socket? raw;
  try {
    raw = await Socket.connect(ip, 443, timeout: const Duration(seconds: 4));
    k = await SecureSocket.secure(raw,
            host: sni, onBadCertificate: (_) => true)
        .timeout(const Duration(seconds: 5));
    return _DiagItem(label, true, sw.elapsedMilliseconds);
  } catch (e, stk) {
    logError(e, stk);
    return _DiagItem(label, false, sw.elapsedMilliseconds);
  } finally {
    k?.destroy();
    raw?.destroy();
  }
}

Future<String> _netDiagnoseImpl() async {
  final b = StringBuffer();
  String line(_DiagItem x) =>
      '${x.ok ? '✅' : '❌'} ${x.label}${x.ok ? ' (${x.ms}ms)' : ''}\n';

  final r = await _runDiagProbes(<Future<_DiagItem> Function()>[
    // 0..4 TCP to well-known foreign IPs
    () => _diagTcp('TCP 1.1.1.1:443', '1.1.1.1', 443),
    () => _diagTcp('TCP 8.8.8.8:443', '8.8.8.8', 443),
    () => _diagTcp('TCP 9.9.9.9:443', '9.9.9.9', 443),
    () => _diagTcp('TCP تلگرام 149.154.167.50:443', '149.154.167.50', 443),
    () => _diagTcp('TCP 104.16.0.1:443 (Cloudflare)', '104.16.0.1', 443),
    // 5..8 TLS with different SNI (SNI filtering test)
    () => _diagTls('TLS 1.1.1.1 با SNI=cloudflare-dns.com', '1.1.1.1',
        'cloudflare-dns.com'),
    () => _diagTls('TLS 1.1.1.1 با SNI=www.google.com', '1.1.1.1', 'www.google.com'),
    () => _diagTls('TLS 1.1.1.1 با SNI=www.speedtest.net', '1.1.1.1',
        'www.speedtest.net'),
    () => _diagTls('TLS 104.16.0.1 با SNI=www.cloudflare.com', '104.16.0.1',
        'www.cloudflare.com'),
    // 9..13 foreign sites
    () => _diagHttp('gstatic (generate_204)', 'https://www.gstatic.com/generate_204'),
    () => _diagHttp('Cloudflare', 'https://cp.cloudflare.com/generate_204'),
    () => _diagHttp('Google', 'https://www.google.com/generate_204'),
    () => _diagHttp('Apple', 'https://www.apple.com/library/test/success.html'),
    () => _diagHttp('Telegram', 'https://web.telegram.org/'),
    // 14..17 list sources
    () => _diagHttp('GitHub raw', 'https://raw.githubusercontent.com/'),
    () => _diagHttp('jsDelivr', 'https://cdn.jsdelivr.net/'),
    () => _diagHttp('GitHack', 'https://raw.githack.com/'),
    () => _diagHttp('ghproxy', 'https://ghproxy.net/'),
    // 18..20 national network
    () => _diagHttp('آپارات', 'https://www.aparat.com/'),
    () => _diagHttp('دیجی‌کالا', 'https://www.digikala.com/'),
    () => _diagHttp('دیوار', 'https://divar.ir/'),
  ]);

  // DNS: system resolver vs DNS-over-HTTPS
  String dnsSys = '';
  bool dnsPoison = false;
  try {
    final l = await InternetAddress.lookup('www.google.com')
        .timeout(const Duration(seconds: 4));
    if (l.isNotEmpty) {
      dnsSys = l.first.address;
      dnsPoison = l.any((a) => _privateIp(a)) || dnsSys.startsWith('10.');
    }
  } catch (e, stk) {
    logError(e, stk);
  }
  String? dnsDoh;
  try {
    dnsDoh = await dohResolve('www.google.com')
        .timeout(const Duration(seconds: 5));
  } catch (e, stk) {
    logError(e, stk);
  }

  void sec(String t, int a, int z) {
    b.writeln(t);
    var successes = 0;
    for (var i = a; i <= z; i++) {
      if (r[i].ok) successes++;
      b.write(line(r[i]));
    }
    b.writeln('پاسخ موفق: $successes/${z - a + 1}');
    b.writeln();
  }

  b.writeln('نوع شبکه: ${await _natNetType()}  |  اپراتور: $natOpKey\n');
  sec('— اتصال TCP به IP های خارجی —', 0, 4);
  sec('— TLS با SNI های مختلف (تست فیلتر SNI) —', 5, 8);
  sec('— سایت‌های خارجی —', 9, 13);
  sec('— منابع لیست سرور —', 14, 17);
  sec('— شبکه ملی —', 18, 20);
  b.writeln('— DNS —');
  b.writeln(dnsSys.isEmpty
      ? '❌ DNS سیستم جواب نداد'
      : '${dnsPoison ? '⚠️' : '✅'} DNS سیستم: $dnsSys');
  b.writeln(dnsDoh == null
      ? '❌ DNS-over-HTTPS باز نیست'
      : '✅ DNS-over-HTTPS: $dnsDoh');
  if (dnsSys.isNotEmpty && dnsDoh != null && dnsSys != dnsDoh) {
    b.writeln('ℹ️ جواب DNS سیستم با DoH فرق دارد (ممکن است دستکاری شده باشد)');
  }
  b.writeln();

  int successful(int a, int z) {
    var count = 0;
    for (var i = a; i <= z; i++) {
      if (r[i].ok) count++;
    }
    return count;
  }

  // A single transient response must not classify an entire network. Require
  // a strict majority in each independent probe family before changing modes.
  bool majority(int a, int z) {
    final samples = z - a + 1;
    return successful(a, z) * 2 > samples;
  }

  final tcp = majority(0, 4);
  final tls = majority(5, 8);
  final web = majority(9, 13);
  final srcRaw = r[14].ok;
  final srcMir = majority(15, 17);
  final home = majority(18, 20);

  // ===== V7-LAYERS: تشخیص لایه‌ی فیلترینگ =====
  // A layer is named only when the corresponding independent probe families
  // have a strict majority. Fully offline or contradictory results stay unknown.
  int filterLayer = -1;
  if (!tcp && home) {
    filterLayer = 1;
  } else if (tcp && !tls) {
    filterLayer = 2;
  } else if (tls && !web) {
    filterLayer = 3;
  } else if (web && !srcRaw && !srcMir) {
    filterLayer = 4;
  } else if (tcp && tls && web && (srcRaw || srcMir)) {
    filterLayer = 0;
  }

  lastNetVerdict = _NetVerdict(
      tcp, tls, web, home, dnsPoison, dnsDoh != null, srcRaw, srcMir,
      natOpKey, filterLayer);

  // NNIE evidence summary: TLS quorum selects route strategy; IPv6 TCP is
  // shown independently and is never mistaken for authenticated tunnel traffic.
  try {
    final routeSamples = await Future.wait<Object>(<Future<Object>>[
      refreshPilotNetworkEvidence(),
      NatNetworkDiagnosis.refresh(),
    ]);
    final evidence = routeSamples[0] as NetworkEvidence;
    final diagnosis = routeSamples[1] as NatNetworkClass;
    final ipv6 = PilotIpv6Probe.current;
    final strategy = choosePilotNetworkStrategy(evidence);
    final strategyLabel = switch (strategy) {
      PilotNetworkStrategy.domestic => 'مسیر داخلی',
      PilotNetworkStrategy.global => 'مسیر جهانی',
      PilotNetworkStrategy.offline => 'فعلاً هیچ‌کدام قابل تأیید نیست',
      PilotNetworkStrategy.preserve => 'حفظ انتخاب فعلی؛ شواهد کافی برای تغییر نیست',
    };
    b.writeln('— شواهد مستقل مسیر داخلی/جهانی —');
    b.writeln('تشخیص: ${natNetworkClassLabel(diagnosis)}');
    b.writeln('راهبرد پیشنهادی: $strategyLabel');
    b.writeln('TLS داخلی: ${evidence.domesticSuccesses}/${evidence.domesticSamples}'
        ' • تأخیر میانه: ${evidence.domesticLatencyMs ?? '-'}ms');
    b.writeln('TLS جهانی: ${evidence.globalSuccesses}/${evidence.globalSamples}'
        ' • تأخیر میانه: ${evidence.globalLatencyMs ?? '-'}ms');
    b.writeln('IPv6 داخلی: ${ipv6.domesticIpv6Successes}'
        ' • تأخیر: ${ipv6.domesticIpv6LatencyMs ?? '-'}ms');
    b.writeln('IPv6 جهانی: ${ipv6.globalIpv6Successes}'
        ' • تأخیر: ${ipv6.globalIpv6LatencyMs ?? '-'}ms');
    b.writeln('اطمینان شواهد TLS: ${(evidence.confidence * 100).toStringAsFixed(0)}%');
    b.writeln('نکته: این بررسی مسیر مستقیم گوشی است؛ موفقیت تونل فقط با عبور ترافیک واقعی VPN تأیید می‌شود.');
    b.writeln();
  } catch (e, st) {
    logError(e, st);
    b.writeln('شواهد مستقل مسیر در این نوبت کامل نشد.');
  }

  b.writeln('— نتیجه و پیشنهاد —');
  if (!tcp && !web && home) {
    b.writeln('🔴 اینترنت بین‌الملل قطع است و فقط نت ملی کار می‌کند.\n'
        '• خلبان هوشمند اصلی را بزن؛ خودش راهبرد داخلی را انتخاب می‌کند. در صورت نیاز می‌توانی از پوشه‌ی سرورهای سالم هم دستی استفاده کنی.\n'
        '• فقط سرورهایی جواب می‌دهند که IP شان داخل ایران یا روی لیست سفید باشد.');
  } else if (!tcp && !web && !home) {
    b.writeln('⚫ هیچ اینترنتی نیست (نه ملی نه جهانی). شبکه یا سیم‌کارت را بررسی کن.');
  } else if (tcp && !tls) {
    b.writeln('🟠 TCP باز است ولی TLS بسته می‌شود: فیلتر SNI / DPI.\n'
        '• حالت‌های Fragment، Reality و fingerprint در جستجوی نت ملی این را دور می‌زنند.');
  } else if (tls && !web) {
    b.writeln('🟠 TLS مستقیم باز است ولی سایت‌ها نه: احتمالاً دامنه‌ها فیلتر شده‌اند.\n'
        '• اتصال با IP (DoH) و IP تمیز Cloudflare کمک می‌کند.');
  } else if (web) {
    b.writeln('🟢 اینترنت بین‌الملل در دسترس است. جستجوی عادی کافی است.');
  }
  if (dnsPoison) {
    b.writeln('⚠️ DNS دستکاری شده است؛ «اتصال با IP (DoH)» را روشن نگه دار.');
  }
  if (!srcRaw && srcMir) {
    b.writeln('ℹ️ GitHub raw بسته است ولی آینه‌ها باز هستند؛ لیست‌ها از آینه گرفته می‌شوند.');
  } else if (!srcRaw && !srcMir) {
    b.writeln('ℹ️ هیچ منبع لیستی باز نیست؛ فقط سرورهای ذخیره‌شده / پوشه کار می‌کنند.');
  }

  // ===== V7-LAYERS: تحلیل لایه‌ی فیلترینگ و پیشنهاد v7 =====
  b.writeln();
  b.writeln('— 🛡 تحلیل لایه فیلترینگ (v7) —');
  switch (filterLayer) {
    case 1:
      b.writeln('📍 لایه ۱: فیلتر در سطح IP/Port');
      b.writeln('علت: TCP به IPهای خارجی بسته است ولی نت ملی کار می‌کند.');
      b.writeln('پیشنهاد v7:');
      b.writeln('  • Port Hopping فعال است — پورت‌های 443→80→8443→2053→2083→2087→2096 به ترتیب تست می‌شوند.');
      b.writeln('  • فقط از سرورهای IP-تمیز / پوشه استفاده کن.');
      b.writeln('  • اسکن IP (kNatIpScanOn=true) باید روشن باشد.');
      break;
    case 2:
      b.writeln('📍 لایه ۲: فیلتر SNI/DPI (فیلتر عمیق بسته)');
      b.writeln('علت: TCP باز است ولی TLS با هر SNI بسته می‌شود — فیلتر DPI روی TLS ClientHello.');
      b.writeln('پیشنهاد v7:');
      b.writeln('  • Aggressive TLS Fragment فعال است — هر (سرور،حالت) jitter تصادفی می‌گیرد.');
      b.writeln('  • حالت‌های Fragment ریز و چندبسته‌ای + fp=chrome + alpn=h2 را در ماتریس تست کن.');
      b.writeln('  • Reality و WS+TLS هم باید امتحان شوند (ماتریس v7 این کار را می‌کند).');
      break;
    case 3:
      b.writeln('📍 لایه ۳: فیلتر دامنه / DNS poisoning');
      b.writeln('علت: TCP و TLS باز است ولی سایت‌ها نه — DNS جواب اشتباه می‌دهد یا دامنه‌ها بلاک شده‌اند.');
      b.writeln('پیشنهاد v7:');
      b.writeln('  • Dynamic DNS Fallback فعال است — زنجیره DoH→Cloudflare→Google→IP.');
      b.writeln('  • «اتصال با IP (DoH)» را روشن نگه دار (ipMode=true).');
      b.writeln('  • حالت‌های DoH در ماتریس (35، 36، 37، 45) را امتحان کن.');
      break;
    case 4:
      b.writeln('📍 لایه ۴: فیلتر منابع لیست');
      b.writeln('علت: اینترنت آزاد است ولی منابع GitHub و آینه‌ها بسته‌اند.');
      b.writeln('پیشنهاد v7:');
      b.writeln('  • آینه jsDelivr/githack خودکار امتحان می‌شود (getListMirror).');
      b.writeln('  • از پوشه‌ی سرورهای سالم (natres2) به‌عنوان منبع اولیه استفاده کن.');
      b.writeln('  • جستجوهای قبلی خوب هستند — فقط اتصال عادی بزن.');
      break;
    case -1:
      b.writeln('⚠️ شواهد کافی یا سازگار برای تعیین لایه فیلترینگ وجود ندارد.');
      b.writeln('ممکن است شبکه آفلاین یا پاسخ‌ها ناپایدار باشند؛ راهبرد اتصال تغییر نمی‌کند.');
      break;
    case 0:
      b.writeln('✅ شواهد چندگانه، دسترسی عادی اینترنت را تأیید می‌کنند.');
      b.writeln('تنظیمات v7 همه در حالت «خودکار» می‌مانند.');
      break;
    default:
      b.writeln('⚠️ وضعیت شبکه قابل طبقه‌بندی نیست؛ تنظیمات را خودکار تغییر نمی‌دهیم.');
  }
  b.writeln();
  b.writeln('(v7: Port Hopping · Dynamic DNS Fallback · Aggressive TLS Fragment · IP-Scan=ON)');

  return b.toString();
}

extension NetDiagExt on _HomePageState {
  // applies what the measurement says this network needs; returns the list
  // of changes (empty = nothing to change). Options are only turned ON when
  // the network needs them; Fragment is also turned off when it is not needed.
  List<String> autoNetApply(_NetVerdict v) {
    final ch = <String>[];
    if (v.tcp) {
      final wantFrag = !v.tls;
      if (fragEnabled != wantFrag) {
        fragEnabled = wantFrag;
        ch.add(wantFrag
            ? 'Fragment روشن شد (فیلتر SNI/DPI)'
            : 'Fragment خاموش شد (لازم نیست)');
      }
    }
    final needDns = v.dnsPoison || (v.tcp && !v.tls) || (v.tls && !v.web);
    if (needDns && !ipMode) {
      ipMode = true;
      ch.add('اتصال با IP (DoH) روشن شد');
    }
    if (needDns && !secureDns) {
      secureDns = true;
      ch.add('DNS امن روشن شد');
    }
    final needClean = (v.tcp && !v.tls) || (v.tls && !v.web);
    if (needClean && !cleanIpMode) {
      cleanIpMode = true;
      ch.add('IP تمیز روشن شد');
    }
    // V7-LAYERS: layer 1 (IP/Port filter) means the IP scanner is mandatory
    if (v.filterLayer == 1 && !kNatIpScanOn) {
      // kNatIpScanOn is a const in the current code; this branch is only
      // informational and points the user to the right lever.
      ch.add('⚠️ اسکن IP روی false است — این در نت ملی ضروری است (v7 این را true کرد)');
    }
    return ch;
  }

  Future<void> netDiagDialog() async {
    if (!mounted) return;
    if (connected) {
      _set('برای تشخیص درست، اول VPN را قطع کن');
      return;
    }
    final out = ValueNotifier<String>(
      'در حال تست... (زمان اجرا به پاسخ شبکه بستگی دارد؛ ممکن است تا یک دقیقه طول بکشد)',
    );
    var dialogOpen = true;
    unawaited(netDiagnose().then((t) async {
      if (!mounted || !dialogOpen) return;
      var res = t;
      final v = lastNetVerdict;
      if (autoNetOn && v != null) {
        final ch = autoNetApply(v);
        if (ch.isNotEmpty) {
          final lines = ch.map((e) => '• $e').join('\n');
          res = '$t\n🤖 تنظیم خودکار انجام شد:\n$lines';
          await _saveSettings();
          _set(status); // refresh UI after settings change
        } else {
          res = '$t\n🤖 حالت شبکه خودکار است و تنظیمات فعلی با این شبکه جور است؛ چیزی عوض نشد.';
        }
      }
      if (dialogOpen) out.value = res;
    }).catchError((e) {
      if (dialogOpen) out.value = 'خطا: $e';
    }));
    try {
      await showDialog<void>(
      context: context,
      builder: (ctx) => Directionality(
        textDirection: TextDirection.rtl,
        child: AlertDialog(
          title: const Text('تشخیص شبکه'),
          content: SizedBox(
            width: double.maxFinite,
            child: SingleChildScrollView(
              child: ValueListenableBuilder<String>(
                valueListenable: out,
                builder: (_, v, __) => SelectableText(v),
              ),
            ),
          ),
          actions: [
            TextButton(
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: out.value));
                },
                child: const Text('کپی')),
            TextButton(
                onPressed: () => Navigator.pop(ctx), child: const Text('بستن')),
          ],
        ),
      ),
      );
    } finally {
      dialogOpen = false;
      out.dispose();
    }
  }
}
