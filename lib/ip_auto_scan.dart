part of 'main.dart';

// IPAUTO: اسکن خودکار IP با هسته‌ی VPN، کاملاً جدا از نت ملی.
// - فقط وقتی VPN قطع است و جستجوی نت ملی یا اسکن DNS در حال اجرا نیست، شروع می‌شود.
// - هیچ صف، حافظه یا بازه‌ی نت ملی را تغییر نمی‌دهد (natRanges، natIpMem، pending، good).
//   فقط برای خواندن، سرور نمونه و پورت‌های پرتکرار را از آن‌ها می‌گیرد.
// - هر IP اول با TCP سنجیده می‌شود؛ فقط پورت‌های باز با هسته‌ی VPN دو بار تست می‌شوند.
// - نتیجه بر اساس حالت فعلی (ملی یا جهانی) در فهرست جدا ذخیره می‌شود و کپی‌پذیر است.
// - هر اجرا بخش بعدیِ آدرس‌ها را برمی‌دارد (کرسر خودش)، پس با اجراهای متوالی بلوک‌ها پوشش داده می‌شوند.

const String _ipAutoKeyNat = 'ipauto_nat_v1';
const String _ipAutoKeyGlob = 'ipauto_glob_v1';
const String _ipAutoCursorKey = 'ipauto_cursor_v1';
const String _ipAutoPosKey = 'ipauto_pos_v1';
const int _ipAutoBatch = 6000; // فقط اندازه‌ی قطعه‌ی هر اجرا؛ سقف کل کشف نیست
const int _ipAutoPageSize = 100; // صفحه‌ی رابط کاربری؛ سقف ذخیره‌سازی نیست
const String _ipAutoAtKey = 'ipauto_at_v1';

bool ipAutoBusy = false;
bool ipAutoStopFlag = false;
String ipAutoStatus = '';
final List<String> ipAutoHits = []; // فقط صفحه‌ی نمایشی؛ کل موجودی روی دیسک است
final Map<String, int> ipAutoCursors = {}; // فقط cursorهای بلوک‌های همین اجرا
Map<String, int>? _ipAutoPendingCursors;
int ipAutoPageOffset = 0;
int ipAutoHitCount = 0;
KingDiskInventory? _ipAutoHitInventory;
KingDiskInventory? _ipAutoCursorInventory;

// حالتی که فهرست IP در حافظه متعلق به آن است (null = هنوز بارگذاری نشده)
bool? _ipAutoLoadedNat;
Future<bool>? _ipAutoLoadFlight;
String _ipAutoModeName() => nationalMode ? 'نت ملی' : 'جهانی';

String? _ipAutoNormalizeHit(String raw) {
  final parts = raw.split('|');
  if (parts.length != 2) return null;
  final address = InternetAddress.tryParse(parts[0].trim());
  final port = int.tryParse(parts[1].trim());
  if (address == null || port == null || port < 1 || port > 65535) {
    return null;
  }
  return address.address + '|' + port.toString();
}

Future<void> ipAutoLoad() async {
  while (true) {
    final requestedMode = nationalMode;
    if (_ipAutoLoadedNat == requestedMode &&
        _ipAutoHitInventory != null &&
        _ipAutoCursorInventory != null) return;
    final active = _ipAutoLoadFlight;
    if (active != null) {
      final loaded = await active;
      if (loaded && _ipAutoLoadedNat == nationalMode) return;
      if (nationalMode != requestedMode) continue;
      return;
    }
    late final Future<bool> flight;
    flight = _ipAutoLoadInternal(requestedMode).whenComplete(() {
      if (identical(_ipAutoLoadFlight, flight)) _ipAutoLoadFlight = null;
    });
    _ipAutoLoadFlight = flight;
    final loaded = await flight;
    if (loaded && _ipAutoLoadedNat == nationalMode) return;
    if (nationalMode != requestedMode) continue;
    return;
  }
}

Future<void> _ipAutoMigrateLegacy({
  required SharedPreferences prefs,
  required String hitsKey,
  required String cursorKey,
  required KingDiskInventory hitInventory,
  required KingDiskInventory cursorInventory,
  required bool loadNationalMode,
}) async {
  // Migrate every legacy hit line in streaming batches. No substring, line,
  // count, or byte ceiling is applied; the legacy key is removed only after
  // all records have been durably appended.
  final savedHits = prefs.getString(hitsKey);
  if (savedHits != null && savedHits.isNotEmpty) {
    final batch = <Map<String, Object?>>[];
    var offset = 0;
    while (offset < savedHits.length) {
      final newline = savedHits.indexOf('\n', offset);
      final end = newline < 0 ? savedHits.length : newline;
      final normalized = _ipAutoNormalizeHit(savedHits.substring(offset, end));
      if (normalized != null) {
        batch.add(<String, Object?>{'key': normalized, 'hit': normalized});
      }
      if (batch.length >= 256) {
        await hitInventory.appendBatch(batch);
        batch.clear();
        if (nationalMode != loadNationalMode) return;
      }
      if (newline < 0) break;
      offset = newline + 1;
    }
    if (batch.isNotEmpty) await hitInventory.appendBatch(batch);
    if (nationalMode != loadNationalMode) return;
    await prefs.remove(hitsKey);
  }

  final rawCursors = prefs.getString(cursorKey);
  if (rawCursors != null && rawCursors.isNotEmpty) {
    final decoded = jsonDecode(rawCursors);
    if (decoded is Map) {
      final batch = <Map<String, Object?>>[];
      for (final entry in decoded.entries) {
        final key = entry.key;
        final value = entry.value;
        if (key is! String || key.trim().isEmpty || value is! int || value < -1) {
          continue;
        }
        batch.add(<String, Object?>{'key': key, 'offset': value});
        if (batch.length >= 256) {
          await cursorInventory.upsertBatch(batch);
          batch.clear();
          if (nationalMode != loadNationalMode) return;
        }
      }
      if (batch.isNotEmpty) await cursorInventory.upsertBatch(batch);
    }
    if (nationalMode != loadNationalMode) return;
    await prefs.remove(cursorKey);
  }
  // Old position key was only an in-memory batch offset and is not a durable
  // source cursor. Removing it prevents the obsolete bounded state returning.
  await prefs.remove(_ipAutoPosKey + '_' + (loadNationalMode ? 'nat' : 'glob'));
}

Future<bool> _ipAutoLoadInternal(bool loadNationalMode) async {
  final hitsKey = loadNationalMode ? _ipAutoKeyNat : _ipAutoKeyGlob;
  final suffix = loadNationalMode ? 'nat' : 'glob';
  final cursorKey = _ipAutoCursorKey + '_' + suffix;
  try {
    final prefs = await SharedPreferences.getInstance();
    final hitInventory = await KingDiskInventory.open(name: 'ip_auto_hits_$suffix');
    final cursorInventory = await KingDiskInventory.open(name: 'ip_auto_cursors_$suffix');
    if (nationalMode != loadNationalMode) return false;
    await _ipAutoMigrateLegacy(
      prefs: prefs,
      hitsKey: hitsKey,
      cursorKey: cursorKey,
      hitInventory: hitInventory,
      cursorInventory: cursorInventory,
      loadNationalMode: loadNationalMode,
    );
    if (nationalMode != loadNationalMode) return false;
    _ipAutoHitInventory = hitInventory;
    _ipAutoCursorInventory = cursorInventory;
    ipAutoPageOffset = 0;
    ipAutoHitCount = await hitInventory.count();
    final page = await hitInventory.page(offset: ipAutoPageOffset, length: _ipAutoPageSize);
    if (nationalMode != loadNationalMode) return false;
    ipAutoHits
      ..clear()
      ..addAll(page.map((record) => record['hit']).whereType<String>());
    ipAutoCursors.clear();
    _ipAutoLoadedNat = loadNationalMode;
    return true;
  } catch (e, stk) {
    logError(e, stk);
    return false;
  }
}

Future<void> _ipAutoRefreshPage({bool recount = true}) async {
  final inventory = _ipAutoHitInventory;
  if (inventory == null) return;
  if (recount) ipAutoHitCount = await inventory.count();
  final page = await inventory.page(
    offset: ipAutoPageOffset,
    length: _ipAutoPageSize,
  );
  ipAutoHits
    ..clear()
    ..addAll(page.map((record) => record['hit']).whereType<String>());
}

Future<void> _ipAutoSave() async {
  final saveNationalMode = nationalMode;
  if (_ipAutoLoadedNat != saveNationalMode) return;
  final cursorInventory = _ipAutoCursorInventory;
  if (cursorInventory != null && ipAutoCursors.isNotEmpty) {
    final records = ipAutoCursors.entries.map((entry) => <String, Object?>{
      'key': entry.key,
      'offset': entry.value,
    });
    await cursorInventory.upsertBatch(records);
  }
  if (nationalMode != saveNationalMode || _ipAutoLoadedNat != saveNationalMode) return;
  await _ipAutoRefreshPage(recount: false);
}

/// خودکار فقط IPهای دقیقِ کانفیگ‌های موجود و سرورهای قبلاً موفق را بررسی می‌کند.
/// پیمایش گسترده‌ی CIDRهای ISP/CDN برای اجرای خودکار مجاز نیست؛ اسکن دستی جداست.
List<String> _ipAutoBlocks(Iterable<Server> knownServers) {
  // Hard isolation: national candidates come only from the national scanner's
  // verified memory/hits. Global candidates come only from the active global pool.
  final ips = <String>{};
  if (nationalMode) {
    ips
      ..addAll(natIpMemHosts())
      ..addAll(natScanHits);
  } else {
    for (final server in knownServers) {
      if (server.isIp) ips.add(server.host);
    }
  }
  return ips.map((ip) => '$ip/32').toList(growable: false);
}

Future<List<String>> _ipAutoNextAddrs(Iterable<Server> knownServers, {bool Function()? shouldAbort}) async {
  // A mode switch while compute() is running must not apply stale cursors
  // or a stale batch position to the newly selected network mode.
  final modeSnapshot = nationalMode;
  final blocks = _ipAutoBlocks(knownServers);
  final cursorSnapshot = <String, int>{};
  final cursorInventory = _ipAutoCursorInventory;
  if (cursorInventory != null) {
    for (final block in blocks) {
      final saved = await cursorInventory.get('block:$block');
      final offset = saved?['offset'];
      if (offset is int && offset >= -1) cursorSnapshot['block:$block'] = offset;
    }
    final blockCursor = await cursorInventory.get('__block_cursor');
    final blockOffset = blockCursor?['offset'];
    if (blockOffset is int && blockOffset >= 0) {
      cursorSnapshot['__block_cursor'] = blockOffset;
    }
  }
  final args = <String, dynamic>{
    'cfIpsBatch': 0, // exact known endpoints only; no broad public CIDR scan
    'blocks': blocks,
    'nationalMode': modeSnapshot,
    'liveRanges': <String>[],
    'cursors': cursorSnapshot,
    // Batch size bounds memory for one invocation, never total discovery.
    'outputLimit': _ipAutoBatch,
  };
  final gen = await compute(_genAddrsIso, args);
  if (nationalMode != modeSnapshot || (shouldAbort?.call() ?? false)) {
    return const <String>[];
  }
  final all = (gen['addrs'] as List).cast<String>();
  final generatedCursors = Map<String, int>.from(gen['cursors'] as Map);
  // Stage generated offsets. They are committed only after every endpoint in
  // this batch has completed its TCP and core validation phases.
  _ipAutoPendingCursors = generatedCursors;
  if (all.isEmpty) return const <String>[];
  // The generator already advanced durable per-block cursors for exactly this
  // batch. Do not slice it again: doing so silently discarded generated items.
  return all;
}

extension IpAutoExt on _HomePageState {
  /// آیا اسکن باید همین الان متوقف شود (VPN وصل شد، یا برنامه مشغول اتصال است، یا کاربر توقف زد)
  bool _ipAutoHalt({bool? modeSnapshot}) =>
      ipAutoStopFlag || connected || busy ||
      (modeSnapshot != null && nationalMode != modeSnapshot);

  /// نت ملی: اسکن IP خودکار بدون دکمه (هر ۲۴ ساعت، یا ۶ ساعت اگر نتیجه نداشت)، فقط وقتی VPN قطع است.
  /// نتایج در فهرست نت ملی ذخیره می‌شوند و هیچ صف یا بازه‌ی دیگری را تغییر نمی‌دهد.
  Future<void> ipAutoBackground() async {
    final runNationalMode = nationalMode;
    if (!kNatIpScanOn || !runNationalMode) return;
    if (ipAutoBusy || dnsxManualBusy || _natRangeScanBusy || _dnsxAutoBusy) return;
    if (connected || busy) return;

    // Acquire both shared scan locks before the first await. Otherwise a manual
    // DNS/IP scan can start while preferences are loading and overlap this run.
    ipAutoBusy = true;
    dnsxManualBusy = true;
    ipAutoStopFlag = false;
    try {
      await ipAutoLoad();
      if (_ipAutoHalt(modeSnapshot: runNationalMode)) return;

      final p = await SharedPreferences.getInstance();
      if (_ipAutoHalt(modeSnapshot: runNationalMode)) return;

      final last = int.tryParse(p.getString(_ipAutoAtKey) ?? '') ?? 0;
      final now = DateTime.now().millisecondsSinceEpoch;
      // اگر هنوز IP سالمی پیدا نشده، زودتر دوباره امتحان می‌شود (۶ ساعت)؛ وگرنه هر ۲۴ ساعت
      final gapMs = ipAutoHitCount == 0 ? 6 * 3600 * 1000 : 24 * 3600 * 1000;
      if (now - last < gapMs) return;

      final completed = await _ipAutoRunOnce((s) => ipAutoStatus = s);
      // Failed, cancelled, or mode-switched scans must not consume the retry interval.
      if (completed && !_ipAutoHalt(modeSnapshot: runNationalMode)) {
        await p.setString(_ipAutoAtKey, now.toString());
      }
    } catch (e, stk) {
      logError(e, stk);
    } finally {
      // Persist while the locks are still held so another scan cannot mutate
      // the shared result lists before their snapshot is taken.
      await _ipAutoSave();
      ipAutoBusy = false;
      dnsxManualBusy = false;
    }
  }

  /// دلیل رد شدن شروع اسکن؛ null یعنی می‌شود شروع کرد
  String? _ipAutoRefusal() {
    // نت ملی کاملاً خودکار است؛ دکمه‌ی دستی فقط برای حالت عادی است
    if (!kNatIpScanOn) return 'اسکن IP از تنظیم اصلی خاموش است.';
    if (ipAutoBusy || dnsxManualBusy) return 'اسکن دیگری در حال اجراست.';
    if (connected || busy) return 'اول VPN را قطع کنید، بعد اسکن خودکار IP را اجرا کنید.';
    if (nationalMode && _natRangeScanBusy) {
      return 'جستجوی نت ملی در حال اجراست؛ کمی صبر کنید.';
    }
    if (nationalMode && _dnsxAutoBusy) {
      return 'اسکن DNS پس‌زمینه در حال اجراست؛ کمی صبر کنید.';
    }
    return null;
  }

  /// یک تست کامل هسته برای یک سرور (با IP جایگزین)؛ همان مسیر تست‌های موجود، با همان گیت
  Future<bool> _ipAutoCoreOk(Server s, String url) async {
    try {
      final rr = await _delayGate.run<dynamic>(() async {
        return await v2ray
            .getServerDelay(config: _testCfg(natCfg(s, 0)), url: url)
            .timeout(const Duration(seconds: 8), onTimeout: () => -1);
      });
      final r = rr is int ? rr : (int.tryParse('$rr') ?? -1);
      return r > 0;
    } catch (e, stk) {
      logError(e, stk);
      return false;
    }
  }

  Future<bool> _ipAutoRunOnce(void Function(String) say, {bool manual = false}) async {
    final runNationalMode = nationalMode;
    bool halted() => _ipAutoHalt(modeSnapshot: runNationalMode);
    if (halted()) return false;
    if (_ipAutoLoadedNat != runNationalMode) {
      say('ذخیره‌سازی نتایج آماده نیست؛ بارگذاری داده‌ها ناموفق بود.');
      return false;
    }

    // A national scan uses the national hot-source/template pipeline; it must
    // not fetch or fall back to the global discovered-server pool.
    var pool = <Server>[];
    if (runNationalMode) {
      say('دریافت الگوهای مستقل نت ملی...');
      try {
          final hotCache = await _hotLoad();
        final nationalSeeds = await natHotNext(hotCache?.lineCount ?? 0, fetch: false);
        if (halted()) return false;
        if (nationalSeeds.isNotEmpty) {
          natTemplateSeeds = nationalSeeds;
          pool = [...nationalSeeds, ...good, ...pending];
        } else {
          pool = <Server>[...natTemplateSeeds, ...good, ...pending];
        }
      } catch (e, stk) {
        logError(e, stk);
        if (halted()) return false;
        pool = <Server>[...natTemplateSeeds, ...good, ...pending];
      }
    } else {
      say('دریافت سرور نمونه از منابع جهانی...');
      try {
        pool = await fetchServers(stop: () => halted());
      } catch (e, stk) {
        logError(e, stk);
        if (halted()) return false;
        pool = <Server>[];
      }
      if (halted()) return false;
      if (pool.isEmpty) pool = <Server>[...good, ...pending, ...fetchedAll];
    }
    if (halted()) return false;
    if (pool.isEmpty) {
      say('دریافت لیست سرورها ناموفق بود. اینترنت را بررسی کنید و دوباره اجرا کنید.');
      return false;
    }
    final tpl = pool;
    final ports = natAutoPorts(pool).toSet().toList();
    if (ports.isEmpty) ports.add(443);
    final url = runNationalMode ? _natTestUrls.first : delayTestUrl;
    final hitInventory = _ipAutoHitInventory;
    if (hitInventory == null) return false;
    var totalFound = 0;
    var totalChecked = 0;
    var completedAtLeastOneBatch = false;

    // Run resumable slices until the complete current inventory is exhausted.
    // _ipAutoBatch is only a transient-memory slice size, never a per-run or
    // total scan ceiling. Each completed slice commits its durable cursor.
    while (!halted()) {
      say('ساخت آدرس‌ها؛ ادامه از cursor ذخیره‌شده...');
      _ipAutoPendingCursors = null;
      final addrs = await _ipAutoNextAddrs(
        runNationalMode ? const <Server>[] : [...good, ...pending, ...fetchedAll],
        shouldAbort: halted,
      );
      if (halted()) return false;
      if (addrs.isEmpty) {
        final exhaustedCursors = _ipAutoPendingCursors;
        if (exhaustedCursors != null) {
          ipAutoCursors
            ..clear()
            ..addAll(exhaustedCursors);
          _ipAutoPendingCursors = null;
          await _ipAutoSave();
        }
        break;
      }
      completedAtLeastOneBatch = true;

      // Stage 1: every address in this memory slice is tested on every
      // configured port. The next slice is not requested until this one ends.
      final candidates = <String>{};
      for (final port in ports) {
        if (halted()) return false;
        say('بررسی TCP روی پورت $port (${addrs.length} آدرس)...');
        final hits = await natScanIps(
          addrs,
          port: port,
          concurrency: natAdaptiveConcurrency(0),
          want: null,
          budget: null,
          timeout: const Duration(milliseconds: 1500),
          cancelled: halted,
        );
        if (halted()) return false;
        for (final hit in hits) {
          candidates.add('${hit.ip}|$port');
        }
      }

      // Stage 2: every newly discovered open endpoint gets two independent
      // core-delay validations before it is durably retained.
      final newHitRecords = <Map<String, Object?>>[];
      var batchFound = 0;
      final toTest = candidates.toList(growable: false);
      say('${candidates.length} پورت باز؛ تست همه با هسته‌ی VPN...');
      for (final candidate in toTest) {
        if (halted()) return false;
        totalChecked++;
        if (await hitInventory.contains(candidate)) continue;
        final parts = candidate.split('|');
        final ip = parts[0];
        final port = int.tryParse(parts[1]) ?? 443;
        final template = tpl[(totalChecked - 1) % tpl.length];
        final link = _natSetPort(
          _natSetHost(template.link, ip, template.host),
          port,
        );
        final server = Server(link, template.name, ip, port);
        final firstOk = await _ipAutoCoreOk(server, url);
        if (halted()) return false;
        if (!firstOk) {
          say('تست $totalChecked/${totalChecked + toTest.length - 1} • جواب‌داده: $totalFound');
          continue;
        }
        final secondOk = await _ipAutoCoreOk(server, url);
        if (halted()) return false;
        if (!secondOk) {
          say('تست $totalChecked/${totalChecked + toTest.length - 1} • جواب‌داده: $totalFound');
          continue;
        }
        newHitRecords.add(<String, Object?>{
          'key': candidate,
          'hit': candidate,
          'port': port,
        });
        // Core outbound delay is not proof of clean IP or Android TUN health.
        // Keep this evidence separate until a real user tunnel test promotes it.
        batchFound++;
        totalFound++;
        say('تست $totalChecked • جواب‌داده: $totalFound');
      }
      if (halted()) return false;
      if (newHitRecords.isNotEmpty) {
        ipAutoHitCount += await hitInventory.appendBatch(newHitRecords);
      }

      // Commit the source cursor only after every endpoint in this slice has
      // passed TCP and core validation. A crash retries, rather than skips, it.
      final completedCursors = _ipAutoPendingCursors;
      if (completedCursors != null) {
        ipAutoCursors
          ..clear()
          ..addAll(completedCursors);
        _ipAutoPendingCursors = null;
      }
      await _ipAutoSave();
      say('این بخش تمام شد: $batchFound IP جدید • مجموع: $totalFound');
    }

    if (halted()) {
      say('متوقف شد؛ بخش ناتمام دوباره از cursor قبلی اجرا می‌شود.');
      return false;
    }
    await _ipAutoRefreshPage();
    if (!completedAtLeastOneBatch) {
      say('آدرسی برای اسکن پیدا نشد.');
      return false;
    }
    say('پیمایش کامل شد: $totalFound IP جدید؛ مجموع ذخیره‌شده: $ipAutoHitCount در حالت ${runNationalMode ? 'نت ملی' : 'جهانی'}.');
    return true;
  }

  Future<void> ipAutoSheet(BuildContext ctx0) async {
    var sheetScanRunning = false;
    await ipAutoLoad();
    if (!ctx0.mounted) return;
    showModalBottomSheet(
      context: ctx0,
      isScrollControlled: true,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) {
          void upd(VoidCallback f) {
            try {
              setS(f);
            } catch (e) {
              errJournalAdd(e, kind: 'SILENT-SHEET');
            }
          }

          Future<void> start() async {
            final why = _ipAutoRefusal();
            if (why != null) {
              ScaffoldMessenger.maybeOf(ctx0)?.showSnackBar(SnackBar(content: Text(why)));
              return;
            }
            final runNationalMode = nationalMode;
            ipAutoBusy = true;
            sheetScanRunning = true;
            // تا این اسکن تمام نشده، اسکن DNS پس‌زمینه هم شروع نمی‌شود (جدا و بدون تداخل)
            dnsxManualBusy = true;
            ipAutoStopFlag = false;
            upd(() => ipAutoStatus = 'شروع...');
            try {
              // The sheet may have stayed open while the user changed network mode.
              await ipAutoLoad();
              if (_ipAutoHalt(modeSnapshot: runNationalMode)) {
                upd(() => ipAutoStatus = 'حالت شبکه تغییر کرد یا اسکن متوقف شد؛ دوباره شروع کن.');
                return;
              }
              await _ipAutoRunOnce((s) => upd(() => ipAutoStatus = s), manual: true);
            } catch (e, stk) {
              logError(e, stk);
              upd(() => ipAutoStatus = 'خطا: $e');
            } finally {
              sheetScanRunning = false;
              // Keep the lock until the snapshot is persisted.
              await _ipAutoSave();
              ipAutoBusy = false;
              dnsxManualBusy = false;
              upd(() {});
            }
          }

          final running = ipAutoBusy;
          return SafeArea(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(12),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Text('اسکن خودکار IP',
                      style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                  const SizedBox(height: 6),
                  Text('حالت فعلی: ${_ipAutoModeName()}  •  نتایج این حالت جدا ذخیره می‌شوند.'),
                  const SizedBox(height: 4),
                  const Text(
                      'اسکن خودکار است: لازم نیست بازه‌ای وارد کنید. فقط وقتی VPN قطع باشد اجرا می‌شود. '
                      'هر IP که با هسته‌ی VPN جواب بدهد در فهرست می‌آید.'),
                  const SizedBox(height: 8),
                  Text(ipAutoStatus.isEmpty ? 'آماده' : ipAutoStatus),
                  const SizedBox(height: 6),
                  Row(children: [
                    Expanded(
                      child: ElevatedButton(
                        onPressed: running ? null : () => start(),
                        child: const Text('شروع اسکن خودکار'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: OutlinedButton(
                        onPressed: running
                            ? () => upd(() {
                                  ipAutoStopFlag = true;
                                })
                            : null,
                        child: const Text('توقف'),
                      ),
                    ),
                  ]),
                  const Divider(height: 20),
                  Text('کل نتایج ذخیره‌شده: $ipAutoHitCount'),
                  if (ipAutoHits.isNotEmpty)
                    OutlinedButton(
                      onPressed: () async {
                        final txt = ipAutoHits.map((x) => x.replaceAll('|', ':')).join('\n');
                        await Clipboard.setData(ClipboardData(text: txt));
                        if (!ctx0.mounted) return;
                        ScaffoldMessenger.maybeOf(ctx0)?.showSnackBar(SnackBar(
                          content: Text('${ipAutoHits.length} نتیجه از این صفحه کپی شد'),
                        ));
                      },
                      child: Text('کپی این صفحه • ${ipAutoHits.length} نتیجه'),
                    ),
                  if (ipAutoHits.isEmpty)
                    Text('در این صفحه نتیجه‌ای نیست؛ کل ذخیره‌شده: $ipAutoHitCount'),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      TextButton(
                        onPressed: ipAutoPageOffset <= 0 ? null : () async {
                          ipAutoPageOffset = ipAutoPageOffset >= _ipAutoPageSize
                              ? ipAutoPageOffset - _ipAutoPageSize : 0;
                          await _ipAutoRefreshPage(recount: false);
                          upd(() {});
                        },
                        child: const Text('صفحهٔ قبل'),
                      ),
                      Text('${ipAutoPageOffset ~/ _ipAutoPageSize + 1}'),
                      TextButton(
                        onPressed: ipAutoPageOffset + ipAutoHits.length >= ipAutoHitCount
                            ? null : () async {
                                ipAutoPageOffset += _ipAutoPageSize;
                                await _ipAutoRefreshPage(recount: false);
                                upd(() {});
                              },
                        child: const Text('صفحهٔ بعد'),
                      ),
                    ],
                  ),
                  for (final h in ipAutoHits)
                    ListTile(
                      dense: true,
                      title: Text(h.replaceAll('|', ':')),
                      onTap: () async {
                        await Clipboard.setData(ClipboardData(text: h.replaceAll('|', ':')));
                        if (!ctx0.mounted) return;
                        ScaffoldMessenger.maybeOf(ctx0)?.showSnackBar(SnackBar(
                            content: Text('${h.replaceAll('|', ':')} کپی شد')));
                      },
                    ),
                ],
              ),
            ),
          );
        },
      ),
    ).then((_) {
      // Stop only the manual scan launched by this sheet; never cancel a background run.
      if (sheetScanRunning) ipAutoStopFlag = true;
    });
  }
}
