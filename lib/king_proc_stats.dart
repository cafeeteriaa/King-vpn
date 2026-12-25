/// Pure parsers for this process's CPU and RAM counters (/proc/self/stat, /proc/self/status).
/// Every invalid input yields null, never 0, so a failed read is never recorded as idle.
/// Contract mirrors android_src/KingProcStats.java. Dart compile and test are NOT RUN in the
/// session that wrote this file (no Dart SDK in the container).
library king_proc_stats;

/// utime + stime in clock ticks from /proc/self/stat (fields 14 and 15), or null.
/// The comm field may contain spaces and parentheses, so parsing starts after the LAST ')'.
int? parseProcStatTicks(String raw) {
  final close = raw.lastIndexOf(')');
  if (close < 0 || close + 2 > raw.length) return null;
  final tokens = raw.substring(close + 2).trim().split(RegExp(r' +'));
  // After ')' the first token is field 3; utime is field 14 (index 11), stime field 15 (index 12).
  if (tokens.length < 13) return null;
  final utime = _nonNegative(tokens[11]);
  final stime = _nonNegative(tokens[12]);
  if (utime == null || stime == null) return null;
  if (utime > 0x7fffffffffffffff - stime) return null;
  return utime + stime;
}

/// VmRSS (resident set size) in kB from /proc/self/status, or null.
/// This is RAM of the process; the native heap is a separate indicator and is not read here.
int? parseVmRssKb(String status) {
  for (final line in status.split('\n')) {
    if (!line.startsWith('VmRSS:')) continue;
    final rest = line.substring('VmRSS:'.length).trim();
    if (!rest.endsWith(' kB')) return null;
    return _nonNegative(rest.substring(0, rest.length - 3).trim());
  }
  return null;
}

/// VmSize (virtual address-space size) in kB from /proc/self/status, or null.
int? parseVmSizeKb(String status) => _parseStatusKb(status, 'VmSize:');

/// VmHWM (peak resident set size) in kB from /proc/self/status, or null.
int? parseVmPeakRssKb(String status) => _parseStatusKb(status, 'VmHWM:');

/// VmSwap (swapped process memory) in kB from /proc/self/status, or null.
int? parseVmSwapKb(String status) => _parseStatusKb(status, 'VmSwap:');

int? _parseStatusKb(String status, String key) {
  for (final line in status.split('\\n')) {
    if (!line.startsWith(key)) continue;
    final rest = line.substring(key.length).trim();
    if (!rest.endsWith(' kB')) return null;
    return _nonNegative(rest.substring(0, rest.length - 3).trim());
  }
  return null;
}

/// CPU percent of one core between two tick samples over [elapsedMs], or null when the
/// inputs are invalid, the interval is not positive, or the counter went backwards.
double? cpuPercent(int prevTicks, int nowTicks, int elapsedMs, int ticksPerSecond) {
  if (prevTicks < 0 || nowTicks < 0 || elapsedMs <= 0 || ticksPerSecond <= 0) return null;
  if (nowTicks < prevTicks) return null;
  final cpuSeconds = (nowTicks - prevTicks) / ticksPerSecond;
  return cpuSeconds * 100.0 / (elapsedMs / 1000.0);
}

int? _nonNegative(String token) {
  if (token.isEmpty || !RegExp(r'^[0-9]+$').hasMatch(token)) return null;
  return int.tryParse(token);
}
