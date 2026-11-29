part of 'main.dart';

// AUTOSCAN: اسکنر خودکار SNI و پورت. بدون ورودی دستی؛ IPهای تمیز پوشه‌ی جهانی را تست می‌کند
// و نتیجه را همان‌جا ذخیره می‌کند (کلیدهای 'sni' و 'port').
const List<String> kAutoSniDomains = [
  'www.google.com', 'www.youtube.com', 'www.instagram.com', 'www.microsoft.com',
  'www.apple.com', 'www.cloudflare.com', 'speed.cloudflare.com', 'www.digikala.com',
  'www.aparat.com', 'www.snapp.ir', 'www.divar.ir', 'www.wikipedia.org',
  'www.amazon.com', 'dl.google.com', 'www.whatsapp.com', 'www.telegram.org',
  'www.spotify.com', 'www.github.com',
];
const List<int> kAutoPorts = [443, 8443, 2053, 2083, 2087, 2096];
const int kAutoIpLimit = 40;
// AUTOFALLBACK: IPهای داخلی برای وقتی پوشه‌ی جهانی هنوز IP تمیز ندارد
const List<String> kAutoFallbackIps = [
  '104.16.0.1', '104.17.0.1', '104.18.0.1', '104.19.0.1', '104.20.0.1',
  '172.67.0.1', '162.159.0.1', '188.114.96.1', '188.114.97.1', '141.101.113.1',
];

bool _autoScanRunning = false;
bool _autoScanStop = false;

// TLS با SNI مشخص: اگر هندشیک کامل شود، SNI برای آن IP قابل استفاده است
Future<int?> _autoSniOk(String ip, int port, String sni) async {
  final sw = Stopwatch()..start();
  Socket? raw;
  SecureSocket? secure;
  try {
    raw = await Socket.connect(ip, port, timeout: const Duration(seconds: 4));
    // Default certificate validation is intentional: an untrusted certificate
    // is not enough evidence to add an SNI value to the reusable scan folder.
    secure = await SecureSocket.secure(
      raw,
      host: sni,
    ).timeout(const Duration(seconds: 4));
    return sw.elapsedMilliseconds;
  } catch (_) {
    return null;
  } finally {
    try { secure?.destroy(); } catch (e, st) { logError(e, st); }
    try { raw?.destroy(); } catch (e, st) { logError(e, st); }
  }
}

// ALPN (پروتکل لایه‌ی TLS): خروجی خود نام پروتکل است، مثل h2 یا http/1.1
Future<String?> _autoAlpnOk(String ip, String sni, String alpn) async {
  Socket? raw;
  SecureSocket? secure;
  try {
    raw = await Socket.connect(ip, 443, timeout: const Duration(seconds: 4));
    secure = await SecureSocket.secure(
      raw,
      host: sni,
      supportedProtocols: [alpn],
    ).timeout(const Duration(seconds: 4));
    return secure.selectedProtocol;
  } catch (_) {
    return null;
  } finally {
    try { secure?.destroy(); } catch (e, st) { logError(e, st); }
    try { raw?.destroy(); } catch (e, st) { logError(e, st); }
  }
}

Future<bool> _autoPortOk(String ip, int port) async {
  try {
    final s = await Socket.connect(ip, port, timeout: const Duration(milliseconds: 1500));
    s.destroy();
    return true;
  } catch (_) {
    return false;
  }
}

const String _autoScanCursorKey = 'king_auto_scan_cursor_v2';
const int kAutoProbeBatchPerParameter = 12;
const Duration kAutoRetestInterval = Duration(hours: 24);

class _AutoScanCursor {
  int sniIndex = 0;
  String sniLastIp = '';
  int sniCompletedAt = 0;
  int portIndex = 0;
  String portLastIp = '';
  int portCompletedAt = 0;
  int alpnIndex = 0;
  String alpnLastIp = '';
  int alpnCompletedAt = 0;

  Map<String, Object> toJson() => {
        'version': 2,
        'sniIndex': sniIndex,
        'sniLastIp': sniLastIp,
        'sniCompletedAt': sniCompletedAt,
        'portIndex': portIndex,
        'portLastIp': portLastIp,
        'portCompletedAt': portCompletedAt,
        'alpnIndex': alpnIndex,
        'alpnLastIp': alpnLastIp,
        'alpnCompletedAt': alpnCompletedAt,
      };

  static _AutoScanCursor fromMap(Map value) {
    final cursor = _AutoScanCursor();
    int rawInt(String key) {
      final raw = value[key];
      return raw is num ? raw.toInt() : 0;
    }
    String text(String key) => value[key] is String ? value[key] as String : '';
    cursor.sniIndex = rawInt('sniIndex').clamp(0, kAutoSniDomains.length).toInt();
    cursor.sniLastIp = text('sniLastIp');
    cursor.sniCompletedAt = rawInt('sniCompletedAt');
    cursor.portIndex = rawInt('portIndex').clamp(0, kAutoPorts.length).toInt();
    cursor.portLastIp = text('portLastIp');
    cursor.portCompletedAt = rawInt('portCompletedAt');
    cursor.alpnIndex = rawInt('alpnIndex').clamp(0, 2).toInt();
    cursor.alpnLastIp = text('alpnLastIp');
    cursor.alpnCompletedAt = rawInt('alpnCompletedAt');
    return cursor;
  }
}

Future<_AutoScanCursor> _autoLoadCursor(SharedPreferences preferences) async {
  try {
    final raw = preferences.getString(_autoScanCursorKey);
    if (raw == null || raw.isEmpty) return _AutoScanCursor();
    final decoded = jsonDecode(raw);
    if (decoded is! Map || decoded['version'] != 2) return _AutoScanCursor();
    return _AutoScanCursor.fromMap(decoded);
  } catch (error, stackTrace) {
    logError(error, stackTrace);
    return _AutoScanCursor();
  }
}

Future<void> _autoSaveCursor(
  SharedPreferences preferences,
  _AutoScanCursor cursor,
) async {
  try {
    await preferences.setString(_autoScanCursorKey, jsonEncode(cursor.toJson()));
  } catch (error, stackTrace) {
    // Results are merged before cursor advancement; a failed cursor write
    // causes safe re-testing rather than loss of a successful observation.
    logError(error, stackTrace);
  }
}

int _autoResumeIpIndex(List<String> ips, String lastIp) {
  if (lastIp.isEmpty) return 0;
  final index = ips.indexOf(lastIp);
  return index < 0 ? 0 : index + 1;
}

bool _autoCycleDue(int completedAt, int now) =>
    completedAt <= 0 || now - completedAt >= kAutoRetestInterval.inMilliseconds;

Future<void> autoScanRun(
  void Function(String) say, {
  bool Function()? isVpnActive,
  bool Function()? isVpnWanted,
}) async {
  bool vpnActive() => isVpnActive?.call() ?? false;
  bool vpnWanted() => isVpnWanted?.call() ?? false;

  if (vpnActive() || vpnWanted()) {
    say('برای جلوگیری از اختلال، ابتدا VPN را قطع کنید');
    return;
  }
  if (_autoScanRunning ||
      dnsxManualBusy ||
      _dnsxAutoBusy ||
      ipAutoBusy ||
      _natRangeScanBusy) {
    say('اسکن دیگری در حال اجراست');
    return;
  }

  _autoScanRunning = true;
  dnsxManualBusy = true;
  _autoScanStop = false;
  final scanNationalMode = nationalMode;
  const scanBudget = Duration(minutes: 3);
  final scanClock = Stopwatch()..start();
  bool timedOut() => scanClock.elapsed >= scanBudget;
  bool cancelled() =>
      _autoScanStop ||
      vpnActive() ||
      vpnWanted() ||
      nationalMode != scanNationalMode ||
      timedOut();

  try {
    await goldLoad();
    if (cancelled()) {
      say('اسکن پیش از شروع متوقف شد');
      return;
    }

    final preferences = await SharedPreferences.getInstance();
    final cursor = await _autoLoadCursor(preferences);

    // Stable ordering makes the persisted last-IP cursor resumable after restart.
    final orderedGoldIps = _goldIps.values.toList()
      ..sort((a, b) => a.ip.compareTo(b.ip));
    final base = orderedGoldIps.take(kAutoIpLimit).map((entry) => entry.ip).toList();
    final cdnSample = <String>[];
    if (base.isEmpty) {
      for (final range in _cfRanges.take(8)) {
        cdnSample.addAll(natExpandCidr(range, maxPerBlock: 3));
        if (cdnSample.length >= 20) break;
      }
    }
    final ips = base.isNotEmpty
        ? base
        : (cdnSample.isNotEmpty ? cdnSample : kAutoFallbackIps);
    if (ips.isEmpty) {
      say('هیچ IP قابل‌آزمایشی در پوشهٔ جهانی یا fallback موجود نیست');
      return;
    }
    say('تست مرحله‌ای با ' + ips.length.toString() + ' IP؛ پیشرفت هر مرحله ذخیره می‌شود');

    final sniHits = <String>[];
    final portHits = <String>[];
    final tlsHits = <String>[];
    final now = DateTime.now().millisecondsSinceEpoch;

    if (_autoCycleDue(cursor.sniCompletedAt, now)) {
      if (cursor.sniCompletedAt > 0) {
        cursor.sniIndex = 0;
        cursor.sniLastIp = '';
        cursor.sniCompletedAt = 0;
      }
      var sniIndex = cursor.sniIndex;
      while (sniIndex < kAutoSniDomains.length && !cancelled()) {
        if (scanNationalMode) {
          await natManualYield(shouldAbort: cancelled);
          if (cancelled()) break;
        }
        final domain = kAutoSniDomains[sniIndex];
        var ipIndex = _autoResumeIpIndex(ips, cursor.sniLastIp);
        var probes = 0;
        var found = false;
        while (ipIndex < ips.length &&
            probes < kAutoProbeBatchPerParameter &&
            !cancelled()) {
          final ip = ips[ipIndex];
          probes++;
          final elapsed = await _autoSniOk(ip, 443, domain);
          if (elapsed != null && !vpnActive() && !vpnWanted()) {
            final saved = await goldAddScans({'sni': [domain]});
            if (!saved) {
              say('ذخیرهٔ SNI انجام نشد؛ cursor جلو نرفت');
              break;
            }
            sniHits.add(domain);
            cursor.sniIndex = sniIndex + 1;
            cursor.sniLastIp = '';
            await _autoSaveCursor(preferences, cursor);
            found = true;
            break;
          }
          cursor.sniLastIp = ip;
          ipIndex++;
        }

        if (found) {
          sniIndex++;
          say('SNI ' + sniIndex.toString() + '/' + kAutoSniDomains.length.toString() +
              ' • handshake معتبر: ' + sniHits.length.toString());
          continue;
        }
        await _autoSaveCursor(preferences, cursor);
        if (cancelled()) break;
        if (ipIndex >= ips.length) {
          cursor.sniIndex = sniIndex + 1;
          cursor.sniLastIp = '';
          await _autoSaveCursor(preferences, cursor);
          sniIndex++;
          continue;
        }
        break;
      }
      if (cursor.sniIndex >= kAutoSniDomains.length) {
        cursor.sniIndex = 0;
        cursor.sniLastIp = '';
        cursor.sniCompletedAt = DateTime.now().millisecondsSinceEpoch;
        await _autoSaveCursor(preferences, cursor);
      }
    } else {
      say('چرخهٔ SNI در ۲۴ ساعت اخیر کامل شده؛ نتیجه‌های ذخیره‌شده حفظ شدند');
    }

    if (cancelled()) {
      say(timedOut()
          ? 'مهلت این نوبت تمام شد؛ پیشرفت SNI ذخیره شد و اجرای بعدی ادامه می‌دهد'
          : 'اسکن متوقف شد؛ پیشرفت کامل و cursor حفظ شد');
      return;
    }

    if (_autoCycleDue(cursor.portCompletedAt, DateTime.now().millisecondsSinceEpoch)) {
      if (cursor.portCompletedAt > 0) {
        cursor.portIndex = 0;
        cursor.portLastIp = '';
        cursor.portCompletedAt = 0;
      }
      var portIndex = cursor.portIndex;
      while (portIndex < kAutoPorts.length && !cancelled()) {
        if (scanNationalMode) {
          await natManualYield(shouldAbort: cancelled);
          if (cancelled()) break;
        }
        final port = kAutoPorts[portIndex];
        var ipIndex = _autoResumeIpIndex(ips, cursor.portLastIp);
        var probes = 0;
        var found = false;
        while (ipIndex < ips.length &&
            probes < kAutoProbeBatchPerParameter &&
            !cancelled()) {
          final ip = ips[ipIndex];
          probes++;
          if (await _autoPortOk(ip, port) && !vpnActive() && !vpnWanted()) {
            final saved = await goldAddScans({'port': ['$port']});
            if (!saved) {
              say('ذخیرهٔ پورت انجام نشد؛ cursor جلو نرفت');
              break;
            }
            portHits.add('$port');
            cursor.portIndex = portIndex + 1;
            cursor.portLastIp = '';
            await _autoSaveCursor(preferences, cursor);
            found = true;
            break;
          }
          cursor.portLastIp = ip;
          ipIndex++;
        }

        if (found) {
          portIndex++;
          say('TCP ' + portIndex.toString() + '/' + kAutoPorts.length.toString() +
              ' • پورت باز مشاهده‌شده: ' + portHits.length.toString());
          continue;
        }
        await _autoSaveCursor(preferences, cursor);
        if (cancelled()) break;
        if (ipIndex >= ips.length) {
          cursor.portIndex = portIndex + 1;
          cursor.portLastIp = '';
          await _autoSaveCursor(preferences, cursor);
          portIndex++;
          continue;
        }
        break;
      }
      if (cursor.portIndex >= kAutoPorts.length) {
        cursor.portIndex = 0;
        cursor.portLastIp = '';
        cursor.portCompletedAt = DateTime.now().millisecondsSinceEpoch;
        await _autoSaveCursor(preferences, cursor);
      }
    } else {
      say('چرخهٔ پورت در ۲۴ ساعت اخیر کامل شده؛ نتیجه‌های ذخیره‌شده حفظ شدند');
    }

    if (cancelled()) {
      say(timedOut()
          ? 'مهلت این نوبت تمام شد؛ cursor ذخیره شد و اجرای بعدی ادامه می‌دهد'
          : 'اسکن متوقف شد؛ پیشرفت کامل و cursor حفظ شد');
      return;
    }

    const alpns = ['h2', 'http/1.1'];
    if (_autoCycleDue(cursor.alpnCompletedAt, DateTime.now().millisecondsSinceEpoch)) {
      if (cursor.alpnCompletedAt > 0) {
        cursor.alpnIndex = 0;
        cursor.alpnLastIp = '';
        cursor.alpnCompletedAt = 0;
      }
      var alpnIndex = cursor.alpnIndex;
      final savedSni = _goldScan['sni'] ?? const <String>[];
      final tlsSni = savedSni.isNotEmpty ? savedSni.first : 'www.google.com';
      while (alpnIndex < alpns.length && !cancelled()) {
        final alpn = alpns[alpnIndex];
        var ipIndex = _autoResumeIpIndex(ips, cursor.alpnLastIp);
        var probes = 0;
        var found = false;
        while (ipIndex < ips.length &&
            probes < kAutoProbeBatchPerParameter &&
            !cancelled()) {
          final ip = ips[ipIndex];
          probes++;
          final selected = await _autoAlpnOk(ip, tlsSni, alpn);
          if (selected != null && selected.isNotEmpty && !vpnActive() && !vpnWanted()) {
            final saved = await goldAddScans({'tls': [selected]});
            if (!saved) {
              say('ذخیرهٔ ALPN انجام نشد؛ cursor جلو نرفت');
              break;
            }
            if (!tlsHits.contains(selected)) tlsHits.add(selected);
            cursor.alpnIndex = alpnIndex + 1;
            cursor.alpnLastIp = '';
            await _autoSaveCursor(preferences, cursor);
            found = true;
            break;
          }
          cursor.alpnLastIp = ip;
          ipIndex++;
        }

        if (found) {
          alpnIndex++;
          say('ALPN ' + alpnIndex.toString() + '/' + alpns.length.toString() +
              ' • توافق‌شده: ' + tlsHits.length.toString());
          continue;
        }
        await _autoSaveCursor(preferences, cursor);
        if (cancelled()) break;
        if (ipIndex >= ips.length) {
          cursor.alpnIndex = alpnIndex + 1;
          cursor.alpnLastIp = '';
          await _autoSaveCursor(preferences, cursor);
          alpnIndex++;
          continue;
        }
        break;
      }
      if (cursor.alpnIndex >= alpns.length) {
        cursor.alpnIndex = 0;
        cursor.alpnLastIp = '';
        cursor.alpnCompletedAt = DateTime.now().millisecondsSinceEpoch;
        await _autoSaveCursor(preferences, cursor);
      }
    }

    if (cancelled()) {
      say(timedOut()
          ? 'مهلت سه‌دقیقه‌ای تمام شد؛ نتایج کامل و cursor ذخیره شدند'
          : 'اسکن متوقف شد؛ نتایج کامل و cursor ذخیره شدند');
      return;
    }

    say(
      'این نوبت: ' + sniHits.length.toString() + ' SNI با گواهی معتبر، ' +
      portHits.length.toString() + ' پورت TCP باز و ' +
      tlsHits.length.toString() + ' ALPN مشاهده شد. ' +
      'این شواهد به‌تنهایی اثبات اتصال VPN نیستند.',
    );
  } catch (error, stackTrace) {
    logError(error, stackTrace);
    say('خطا در اسکن خودکار؛ cursor و نتایج قبلی حفظ شدند');
  } finally {
    _autoScanRunning = false;
    dnsxManualBusy = false;
  }
}

Future<void> autoScanSheet(BuildContext context,
    {bool Function()? isVpnActive, bool Function()? isVpnWanted}) async {
  var status = _autoScanRunning ? 'در حال اجرا...' : 'آماده';
  var open = true;
  StateSetter? setS;
  void say(String t) {
    status = t;
    if (open && setS != null) setS!(() {});
  }

  await showDialog<void>(
    context: context,
    builder: (ctx) => StatefulBuilder(builder: (ctx2, ss) {
      setS = ss;
      return AlertDialog(
        title: const Text('اسکن خودکار SNI و پورت'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('اسکن مرحله‌ای SNI/TCP/ALPN با cursor پایدار؛ پیشرفت پس از هر پارامتر ذخیره می‌شود. این نتایج به‌تنهایی اثبات عبور ترافیک از تونل VPN نیستند.'),
              const SizedBox(height: 8),
              Text(status),
              const SizedBox(height: 8),
              Text('SNI با گواهی معتبر: ${(_goldScan['sni'] ?? const []).length} • پورت TCP باز: ${(_goldScan['port'] ?? const []).length} • ALPN: ${(_goldScan['tls'] ?? const []).length}'),
              // SCANSHOW: نتایج همین‌جا روی صفحه با دکمه‌ی کپی
              for (final k in const ['sni', 'port', 'tls'])
                if ((_goldScan[k] ?? const <String>[]).isNotEmpty) ...[
                  const SizedBox(height: 6),
                  Text(k == 'sni' ? 'SNI با handshake و گواهی معتبر:' : (k == 'port' ? 'پورت‌های TCP باز (نه تست تونل):' : 'ALPN توافق‌شده:')),
                  SelectableText((_goldScan[k] ?? const <String>[]).join('\n')),
                  TextButton.icon(
                    onPressed: () => Clipboard.setData(ClipboardData(
                        text: (_goldScan[k] ?? const <String>[]).join('\n'))),
                    icon: const Icon(Icons.copy, size: 16),
                    label: Text('کپی ${k == 'sni' ? 'SNIها' : (k == 'port' ? 'پورت‌ها' : 'TLSها')}'),
                  ),
                ],
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: _autoScanRunning
                ? null
                : () => autoScanRun(say,
                    isVpnActive: isVpnActive, isVpnWanted: isVpnWanted),
            child: const Text('شروع'),
          ),
          TextButton(
            onPressed: () => _autoScanStop = true,
            child: const Text('توقف'),
          ),
          TextButton(
            onPressed: () => goldShowList(context),
            child: const Text('پوشه‌ی جهانی'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('بستن'),
          ),
        ],
      );
    }),
  );
  // Closing the dialog is also a cancellation request; do not leave background
  // socket probes running after the user has dismissed the scanner.
  _autoScanStop = true;
  open = false;
}
