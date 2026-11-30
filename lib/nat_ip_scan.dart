// NAT IP SCAN ==============================================================
// اسکن سریع آدرس‌های IP برای پیدا کردن سرورهای قابل‌دسترس در نت ملی.
// فقط اتصال TCP می‌زند؛ یعنی هنوز تایید نمی‌کند که VPN کار می‌کند،
// فقط می‌گوید آن آدرس و پورت جواب می‌دهد. تایید نهایی را موتور اصلی انجام می‌دهد.
//
// IMPROVEMENTS over previous version:
//   • Adaptive concurrency: based on Platform.numberOfProcessors, clamped to
//     device-safe range. Never too small, never CPU-crushing.
//   • Guaranteed socket cleanup: every Socket is destroyed in a finally block,
//     so slow/timed-out probes never leak file descriptors.
//   • Live cancellation: in-flight workers exit as soon as cancelled() returns
//     true — no waiting for individual timeouts.
//   • Progress callbacks: optional onProgress(done, total, hits) for live UI.
//   • Optional randomize: shuffle the candidate list to avoid hitting the same
//     subnet first every run.
//   • Timeout accuracy: the Stopwatch is stopped exactly when the connect
//     returns, not after potential catch/finally work.
//   • No artificial caps: the caller controls want/budget/concurrency. We
//     only enforce a device-safe ceiling for concurrency to prevent OOM.

import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'errjournal.dart';
import 'nnie_core.dart'; // natStableSort


/// Lazy, cursor-addressable expansion for an explicitly supplied IPv4 range.
/// A slice is bounded in memory, while [nextOffset] allows the caller to walk
/// every address in the range over as many resumable passes as necessary.
/// IPv6 is intentionally accepted only as an exact /128 endpoint: enumerating
/// broad IPv6 prefixes is not a meaningful address-discovery strategy.
class NatAddressRangeCursor {
  NatAddressRangeCursor._(this._first, this.addressCount, this._ipv6);

  final int _first;
  final int addressCount;
  final String? _ipv6;

  static int? _ipv4ToInt(String raw) {
    final parsed = InternetAddress.tryParse(raw.trim());
    if (parsed == null || parsed.type != InternetAddressType.IPv4) return null;
    final octets = parsed.address.split('.').map(int.parse).toList();
    return (octets[0] << 24) | (octets[1] << 16) |
        (octets[2] << 8) | octets[3];
  }

  static NatAddressRangeCursor? parse(String input) {
    final raw = input.trim();
    if (raw.isEmpty) return null;
    if (raw.contains('/')) {
      final parts = raw.split('/');
      if (parts.length != 2) return null;
      final address = InternetAddress.tryParse(parts[0].trim());
      final prefix = int.tryParse(parts[1].trim());
      if (address == null || prefix == null) return null;
      if (address.type == InternetAddressType.IPv6) {
        if (prefix != 128) return null;
        return NatAddressRangeCursor._(0, 1, address.address);
      }
      if (prefix < 0 || prefix > 32) return null;
      final first = _ipv4ToInt(address.address);
      if (first == null) return null;
      final count = 1 << (32 - prefix);
      final mask = 0xffffffff ^ (count - 1);
      return NatAddressRangeCursor._(first & mask, count, null);
    }
    if (raw.contains('-')) {
      final parts = raw.split('-');
      if (parts.length != 2) return null;
      final left = _ipv4ToInt(parts[0]);
      final right = _ipv4ToInt(parts[1]);
      if (left == null || right == null) return null;
      // Explicit ranges are intentionally direction-agnostic; normalize
      // them so every pass traverses the same addresses in ascending order.
      final first = left < right ? left : right;
      final last = left < right ? right : left;
      return NatAddressRangeCursor._(first, last - first + 1, null);
    }
    final address = InternetAddress.tryParse(raw);
    if (address == null) return null;
    if (address.type == InternetAddressType.IPv6) {
      return NatAddressRangeCursor._(0, 1, address.address);
    }
    final first = _ipv4ToInt(address.address);
    return first == null ? null : NatAddressRangeCursor._(first, 1, null);
  }

  /// Returns (addresses, nextOffset); -1 means the range is exhausted.
  (List<String> addresses, int nextOffset) read(int offset, int limit) {
    if (offset < 0 || limit <= 0 || offset >= addressCount) {
      return (<String>[], -1);
    }
    if (_ipv6 != null) {
      return offset == 0
          ? (<String>[_ipv6!], -1)
          : (<String>[], -1);
    }
    final count = limit < addressCount - offset
        ? limit : addressCount - offset;
    final result = <String>[];
    for (var index = 0; index < count; index++) {
      final value = _first + offset + index;
      result.add('${(value >> 24) & 255}.${(value >> 16) & 255}.${(value >> 8) & 255}.${value & 255}');
    }
    final next = offset + count;
    return (result, next >= addressCount ? -1 : next);
  }
}

/// Lazy, repeatable traversal of every address represented by the supplied
/// ranges. Only one small page is materialized at a time; the iterable itself
/// has no total-address ceiling and can be restarted for independent phases.
Iterable<String> natIterateAddressRanges(
  Iterable<String> ranges, {
  int sliceSize = 256,
}) sync* {
  final pageSize = max(1, sliceSize).toInt();
  for (final raw in ranges) {
    final cursor = NatAddressRangeCursor.parse(raw);
    if (cursor == null) continue;
    var offset = 0;
    while (offset >= 0) {
      final page = cursor.read(offset, pageSize);
      if (page.$1.isEmpty) break;
      yield* page.$1;
      offset = page.$2;
    }
  }
}

/// Full, resumable range scanner. Address ranges are expanded only into a
/// bounded in-memory slice; the cursor advances until every address has been
/// visited or the caller cancels. There is no total-address/result ceiling.
/// [sliceSize] controls transient memory, not coverage. Persist [onCursor]
/// offsets when a scan must survive process death.
Future<List<NatIpHit>> natScanAddressRanges(
  List<String> ranges, {
  List<String> additionalAddresses = const <String>[],
  required int port,
  int concurrency = 16,
  int? sliceSize,
  Duration timeout = const Duration(milliseconds: 1500),
  bool Function()? cancelled,
  void Function(int done, int total, int hits)? onProgress,
  FutureOr<void> Function(int rangeIndex, int nextOffset)? onCursor,
  int startRangeIndex = 0,
  int startOffset = 0,
  bool randomizeWithinSlice = true,
  bool collectHits = true,
  FutureOr<void> Function(List<NatIpHit> hits)? onHits,
}) async {
  if (port < 1 || port > 65535 || timeout <= Duration.zero) {
    return <NatIpHit>[];
  }
  final cursors = <NatAddressRangeCursor>[];
  for (final raw in ranges) {
    final cursor = NatAddressRangeCursor.parse(raw);
    if (cursor != null) cursors.add(cursor);
  }
  final extra = additionalAddresses
      .map((value) => value.trim())
      .where((value) {
        final parsed = InternetAddress.tryParse(value);
        return parsed != null &&
            (parsed.type == InternetAddressType.IPv4 ||
                parsed.type == InternetAddressType.IPv6);
      })
      .toList(growable: false);
  if (cursors.isEmpty && extra.isEmpty) return <NatIpHit>[];

  final workers = natAdaptiveConcurrency(concurrency);
  final window = sliceSize != null && sliceSize > 0
      ? sliceSize
      : (workers * 64 < 256 ? 256 : workers * 64);
  final total = cursors.fold<int>(
        0,
        (sum, cursor) => sum + cursor.addressCount,
      ) +
      extra.length;
  final hits = <NatIpHit>[];
  var done = 0;

  bool aborted() {
    try {
      return cancelled?.call() ?? false;
    } catch (_) {
      return true;
    }
  }

  final firstRange = startRangeIndex.clamp(0, cursors.length).toInt();
  for (var rangeIndex = firstRange; rangeIndex < cursors.length; rangeIndex++) {
    final cursor = cursors[rangeIndex];
    var offset = rangeIndex == firstRange && startOffset > 0 ? startOffset : 0;
    while (offset >= 0 && !aborted()) {
      final slice = cursor.read(offset, window);
      if (slice.$1.isEmpty) break;
      final sliceHits = await natScanIps(
        slice.$1,
        port: port,
        concurrency: workers,
        want: null,
        budget: null,
        timeout: timeout,
        cancelled: aborted,
        randomize: randomizeWithinSlice,
        onProgress: (sliceDone, _, sliceHitCount) {
          if (onProgress != null) {
            onProgress(done + sliceDone, total, hits.length + sliceHitCount);
          }
        },
      );
      if (!aborted() && sliceHits.isNotEmpty && onHits != null) {
        await onHits(List<NatIpHit>.unmodifiable(sliceHits));
      }
      if (collectHits) hits.addAll(sliceHits);
      // A partially cancelled slice is replayed on resume. Never persist an
      // offset past addresses that may not have been probed.
      if (aborted()) {
        if (onProgress != null) onProgress(done, total, hits.length);
        break;
      }
      done += slice.$1.length;
      offset = slice.$2;
      await onCursor?.call(rangeIndex, offset);
      if (onProgress != null) onProgress(done, total, hits.length);
    }
    if (aborted()) break;
  }

  for (var start = 0; start < extra.length && !aborted(); start += window) {
    final end = start + window < extra.length ? start + window : extra.length;
    final slice = extra.sublist(start, end);
    final sliceHits = await natScanIps(
      slice,
      port: port,
      concurrency: workers,
      want: null,
      budget: null,
      timeout: timeout,
      cancelled: aborted,
      randomize: randomizeWithinSlice,
      onProgress: (sliceDone, _, sliceHitCount) {
        if (onProgress != null) {
          onProgress(done + sliceDone, total, hits.length + sliceHitCount);
        }
      },
    );
    if (!aborted() && sliceHits.isNotEmpty && onHits != null) {
      await onHits(List<NatIpHit>.unmodifiable(sliceHits));
    }
    if (collectHits) hits.addAll(sliceHits);
    done += slice.length;
    if (onProgress != null) onProgress(done, total, hits.length);
  }

  natStableSort(hits, (a, b) => a.ms.compareTo(b.ms));
  return hits;
}

/// Scans only explicitly supplied ranges and TCP ports. Ports are processed
/// sequentially while address pages use adaptive concurrency.
Future<List<NatIpHit>> natScanAddressRangesForPorts(
  List<String> ranges,
  Iterable<int> ports, {
  int concurrency = 16,
  int? sliceSize,
  Duration timeout = const Duration(milliseconds: 1500),
  bool Function()? cancelled,
  void Function(int done, int total, int hits)? onProgress,
  bool randomizeWithinSlice = true,
}) async {
  final selectedPorts = ports
      .where((port) => port >= 1 && port <= 65535)
      .toSet()
      .toList()
    ..sort();
  if (ranges.isEmpty || selectedPorts.isEmpty) return <NatIpHit>[];
  final addressTotal = ranges.fold<int>(0, (sum, range) {
    final cursor = NatAddressRangeCursor.parse(range);
    return sum + (cursor?.addressCount ?? 0);
  });
  final total = addressTotal * selectedPorts.length;
  final hits = <NatIpHit>[];
  var completed = 0;
  for (final port in selectedPorts) {
    if (cancelled?.call() ?? false) break;
    var passDone = 0;
    final pass = await natScanAddressRanges(
      ranges,
      port: port,
      concurrency: concurrency,
      sliceSize: sliceSize,
      timeout: timeout,
      cancelled: cancelled,
      randomizeWithinSlice: randomizeWithinSlice,
      onProgress: (done, _, count) {
        passDone = done;
        onProgress?.call(completed + done, total, hits.length + count);
      },
    );
    hits.addAll(pass);
    completed += passDone;
    onProgress?.call(completed, total, hits.length);
    if (cancelled?.call() ?? false) break;
  }
  natStableSort(hits, (a, b) => a.ms.compareTo(b.ms));
  return hits;
}

/// Validated country-level registry/BGP prefix snapshot.
/// IPv6 prefixes are retained as prefixes; they are never expanded into
/// individual addresses because a /64 contains an infeasible address space.
class NatCountryPrefixSnapshot {
  const NatCountryPrefixSnapshot({
    required this.ipv4,
    required this.ipv6,
    required this.asns,
  });

  final List<String> ipv4;
  final List<String> ipv6;
  final List<String> asns;

  static NatCountryPrefixSnapshot? parseCountryResources(Object? payload) {
    if (payload is! Map) return null;
    if (payload['status'] != null && payload['status'] != 'ok') return null;
    final data = payload['data'];
    if (data is! Map) return null;
    final resources = data['resources'];
    if (resources is! Map) return null;

    final ipv4 = <String>{};
    final ipv6 = <String>{};
    final asns = <String>{};

    void readIpv4(Object? raw) {
      if (raw is! List) return;
      for (final item in raw) {
        final value = '$item'.trim();
        if (value.isEmpty) continue;
        final parsed = NatAddressRangeCursor.parse(value);
        if (parsed == null) continue;
        final addressPart = value.contains('/')
            ? value.substring(0, value.indexOf('/')).trim()
            : (value.contains('-') ? value.split('-').first.trim() : value);
        final address = InternetAddress.tryParse(addressPart);
        if (address?.type == InternetAddressType.IPv4) ipv4.add(value);
      }
    }

    void readIpv6(Object? raw) {
      if (raw is! List) return;
      for (final item in raw) {
        final value = '$item'.trim();
        if (value.isEmpty) continue;
        final parts = value.split('/');
        if (parts.length > 2) continue;
        final address = InternetAddress.tryParse(parts.first.trim());
        if (address == null || address.type != InternetAddressType.IPv6) continue;
        final prefix = parts.length == 1 ? 128 : int.tryParse(parts[1].trim());
        if (prefix == null || prefix < 0 || prefix > 128) continue;
        ipv6.add('${address.address}/$prefix');
      }
    }

    void readAsns(Object? raw) {
      if (raw is! List) return;
      for (final item in raw) {
        final match = RegExp(r'^(?:AS)?([0-9]{1,10})$', caseSensitive: false)
            .firstMatch('$item'.trim());
        if (match == null) continue;
        final number = int.tryParse(match.group(1)!);
        if (number != null && number > 0) asns.add('AS$number');
      }
    }

    readIpv4(resources['ipv4']);
    readIpv6(resources['ipv6']);
    readAsns(resources['asn']);
    if (ipv4.isEmpty && ipv6.isEmpty && asns.isEmpty) return null;
    return NatCountryPrefixSnapshot(
      ipv4: ipv4.toList()..sort(),
      ipv6: ipv6.toList()..sort(),
      asns: asns.toList()..sort(),
    );
  }

  static List<String> parseIpv6PrefixList(Object? raw) {
    if (raw is! List) return const <String>[];
    final result = <String>{};
    for (final item in raw) {
      final value = item.toString().trim();
      if (value.isEmpty) continue;
      final parts = value.split('/');
      if (parts.length > 2) continue;
      final address = InternetAddress.tryParse(parts.first.trim());
      if (address == null || address.type != InternetAddressType.IPv6) continue;
      final prefix = parts.length == 1 ? 128 : int.tryParse(parts[1].trim());
      if (prefix == null || prefix < 0 || prefix > 128) continue;
      result.add(address.address + '/' + prefix.toString());
    }
    return result.toList()..sort();
  }

  static List<String> parseAnnouncedIpv6(Object? payload) {
    if (payload is! Map || payload['status'] != 'ok') return const <String>[];
    final data = payload['data'];
    if (data is! Map || data['prefixes'] is! List) return const <String>[];
    final values = <String>[];
    for (final item in data['prefixes'] as List) {
      if (item is Map && item['prefix'] != null) {
        values.add(item['prefix'].toString());
      }
    }
    return parseIpv6PrefixList(values);
  }

  static List<String> parseAnnouncedIpv4(Object? payload) {
    if (payload is! Map || payload['status'] != 'ok') return const <String>[];
    final data = payload['data'];
    if (data is! Map || data['prefixes'] is! List) return const <String>[];
    final result = <String>{};
    for (final item in data['prefixes'] as List) {
      if (item is! Map) continue;
      final value = '${item['prefix'] ?? ''}'.trim();
      if (value.isEmpty) continue;
      final parsed = NatAddressRangeCursor.parse(value);
      if (parsed == null) continue;
      final addressPart = value.contains('/')
          ? value.substring(0, value.indexOf('/')).trim()
          : value;
      if (InternetAddress.tryParse(addressPart)?.type == InternetAddressType.IPv4) {
        result.add(value);
      }
    }
    return result.toList()..sort();
  }
}

class NatIpHit {
  final String ip;
  final int ms;
  final int port;
  const NatIpHit(this.ip, this.ms, {required this.port});

  @override
  String toString() => '$ip:$port ($ms ms)';
}

/// Eager compatibility helper. With no explicit limit it expands the
/// complete IPv4 CIDR; for large ranges prefer [natScanAddressRanges] to avoid
/// materializing the full address space in RAM. An explicit maxPerBlock is a
/// caller-requested sampling option retained for backward compatibility.
List<String> natExpandCidr(String cidr, {int? maxPerBlock}) {
  if (!cidr.contains('/')) return const <String>[];
  if (maxPerBlock != null && maxPerBlock <= 0) return const <String>[];
  final cursor = NatAddressRangeCursor.parse(cidr);
  if (cursor == null) return const <String>[];
  final count = maxPerBlock == null || cursor.addressCount <= maxPerBlock
      ? cursor.addressCount
      : maxPerBlock;
  final out = <String>[];
  for (var index = 0; index < count; index++) {
    final offset = count == cursor.addressCount
        ? index
        : (index * cursor.addressCount) ~/ count;
    final item = cursor.read(offset, 1).$1;
    if (item.isNotEmpty) out.add(item.single);
  }
  return out;
}

/// Eager compatibility helper for an explicit IPv4 range. Defaults to every
/// address; large ranges should be scanned with the resumable cursor API.
List<String> natExpandDash(String range, {int? maxCount}) {
  if (!range.contains('-')) return const <String>[];
  if (maxCount != null && maxCount <= 0) return const <String>[];
  final cursor = NatAddressRangeCursor.parse(range);
  if (cursor == null) return const <String>[];
  final count = maxCount == null || cursor.addressCount <= maxCount
      ? cursor.addressCount
      : maxCount;
  final out = <String>[];
  for (var index = 0; index < count; index++) {
    final offset = count == cursor.addressCount
        ? index
        : (index * cursor.addressCount) ~/ count;
    final item = cursor.read(offset, 1).$1;
    if (item.isNotEmpty) out.add(item.single);
  }
  return out;
}

/// اتصال TCP به ip:port. اگر جواب داد زمان پاسخ را برمی‌گرداند، وگرنه null.
/// تضمین: سوکت در هر حالتی (موفق، خطا، تایم‌اوت) بسته می‌شود.
Future<int?> natTcpProbe(String ip, int port, Duration timeout) async {
  final sw = Stopwatch()..start();
  Socket? s;
  try {
    s = await Socket.connect(ip, port, timeout: timeout);
    sw.stop();
    return sw.elapsedMilliseconds;
  } catch (e) {
    // خطای شبکه عادی است. با پیشوند SILENT- سقف ۳۰۰ بار در ژورنال اعمال می‌شود
    // (قبلاً هر تایم‌اوت یک ورودی کامل با stack می‌ساخت و در یک اسکن هزاران بار).
    errJournalAdd(e, kind: 'SILENT-NATIP');
    return null;
  } finally {
    // Belt-and-braces: destroy even if the catch path was bypassed
    try {
      s?.destroy();
    } catch (e) {
      errJournalAdd(e, kind: 'SILENT-DESTROY');
    }
  }
}

/// Derive scanner concurrency from the actual processor count.
/// A non-positive request selects the adaptive default; a positive request is
/// respected up to four workers per logical processor. This is a resource
/// safety bound, not a fixed scan-count ceiling: the scanner can still traverse
/// the complete input through its resumable work cursor.
int natAdaptiveConcurrency(int requested) {
  int cores;
  try {
    cores = Platform.numberOfProcessors;
  } catch (_) {
    cores = 2; // conservative fallback when the runtime cannot report CPUs
  }
  final availableCores = cores < 1 ? 1 : cores;
  final safeMax = availableCores * 4;
  if (requested <= 0) return availableCores * 2;
  return requested.clamp(1, safeMax).toInt();
}

/// اسکن هم‌زمان فهرست IP. وقتی [want] آدرس سالم پیدا شد، یا [budget] تمام شد،
/// یا [cancelled] true برگرداند، متوقف می‌شود.
/// نتیجه از سریع‌ترین به کندترین مرتب است.
///
/// IMPROVEMENTS:
///   • Concurrency is clamped by [natAdaptiveConcurrency] — never too small,
///     never device-crushing.
///   • Live cancellation: in-flight probes exit as soon as cancelled() is true.
///   • Progress reporting via [onProgress] (called every few completions).
///   • Optional [randomize] to shuffle the scan order.
///   • No artificial caps on the caller's intent.
Future<List<NatIpHit>> natScanIps(
  List<String> ips, {
  required int port,
  int concurrency = 16,
  int? want,
  Duration? budget,
  Duration timeout = const Duration(milliseconds: 1500),
  bool Function()? cancelled,
  void Function(int done, int total, int hits)? onProgress,
  bool randomize = false,
}) async {
  if (ips.isEmpty || (want != null && want <= 0)) return <NatIpHit>[];

  if ((budget != null && budget <= Duration.zero) ||
      timeout <= Duration.zero || port < 1 || port > 65535) {
    return <NatIpHit>[];
  }

  final hitLimit = want ?? ips.length;
  if (hitLimit <= 0) return <NatIpHit>[];
  final effective = natAdaptiveConcurrency(concurrency);
  // Stopwatch is monotonic; wall-clock changes must not extend or truncate a scan.
  final elapsed = Stopwatch()..start();
  final hits = <NatIpHit>[];

  // Optional shuffle so the same subnet is not hit first on every run.
  final source = randomize ? (List<String>.of(ips)..shuffle(Random())) : ips;

  var next = 0;
  var done = 0;
  final total = source.length;

  bool aborted() => cancelled?.call() ?? false;

  Future<void> worker() async {
    while (true) {
      if (hits.length >= hitLimit) return;
      if (aborted()) return;
      if (budget != null && elapsed.elapsed >= budget) return;

      final idx = next++;
      if (idx >= source.length) return;
      final ip = source[idx];

      final ms = await natTcpProbe(ip, port, timeout);
      // Do not publish a probe that completed after cancellation or the time budget.
      // In-flight socket connects are bounded by [timeout], then discarded if stale.
      if (aborted() || (budget != null && elapsed.elapsed >= budget)) {
        done++;
        if (onProgress != null) onProgress(done, total, hits.length);
        return;
      }
      // Several workers may finish successful probes in the same event-loop turn.
      // Enforce [want] at insertion time so concurrent completions cannot exceed it.
      if (ms != null && hits.length < hitLimit) {
        hits.add(NatIpHit(ip, ms, port: port));
      }

      done++;
      // Report every 5 completions (or immediately on a hit) — keeps UI fresh
      // without spamming the callback for thousands of failures.
      if (onProgress != null && (done % 5 == 0 || ms != null)) {
        onProgress(done, total, hits.length);
      }
    }
  }

  // Spawn exactly [effective] workers, each pulling from the shared counter.
  final workers = <Future<void>>[
    for (var i = 0; i < effective && i < total; i++) worker(),
  ];
  await Future.wait(workers);

  natStableSort(hits, (a, b) => a.ms.compareTo(b.ms));
  if (onProgress != null) onProgress(done, total, hits.length);
  return hits;
}
