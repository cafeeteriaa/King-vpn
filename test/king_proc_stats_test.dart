// NOT RUN: no Dart SDK in the session container. Mirrors KingProcStatsCheck (Java).
import 'package:flutter_test/flutter_test.dart';
import '../lib/king_proc_stats.dart';

void main() {
  test('utime + stime from fields 14 and 15', () {
    const stat = '1234 (king) vpn) S 1 1 1 0 -1 4194560 100 0 0 0 500 300 0 0 20 0 10 0 1 0 1 0 0';
    expect(parseProcStatTicks(stat), 800);
  });
  test('comm with parentheses does not shift fields', () {
    const tricky = '42 (a b (c)) R 1 1 1 0 -1 0 0 0 0 0 7 9 0 0 20 0 1 0 1 0 0';
    expect(parseProcStatTicks(tricky), 16);
  });
  test('malformed stat lines yield null, never zero', () {
    expect(parseProcStatTicks('1 (x) S 1 2'), isNull);
    expect(parseProcStatTicks('1 x S 1 2 3'), isNull);
    expect(parseProcStatTicks(''), isNull);
    expect(parseProcStatTicks('1 (x) S 1 1 1 0 -1 0 0 0 0 0 abc 9 0 0 20 0 1 0 1 0 0'), isNull);
    expect(parseProcStatTicks('1 (x) S 1 1 1 0 -1 0 0 0 0 0 -5 9 0 0 20 0 1 0 1 0 0'), isNull);
    expect(parseProcStatTicks('1 (x) S 1 1 1 0 -1 0 0 0 0 0 9223372036854775807 1 0 0 20 0 1 0 1 0 0'), isNull);
  });
  test('VmRSS parsing', () {
    const status = 'Name:\tking\nVmRSS:\t  20480 kB\nVmSize:\t 100 kB\n';
    expect(parseVmRssKb(status), 20480);
    expect(parseVmRssKb('Name:\tking\n'), isNull);
    expect(parseVmRssKb('VmRSS:\t  abc kB\n'), isNull);
    expect(parseVmRssKb('VmRSS:\t  20480 MB\n'), isNull);
  });
  test('additional process memory indicators', () {
    const status = 'VmSize:\\t4096 kB\\nVmHWM:\\t768 kB\\nVmSwap:\\t32 kB\\n';
    expect(parseVmSizeKb(status), 4096);
    expect(parseVmPeakRssKb(status), 768);
    expect(parseVmSwapKb(status), 32);
    expect(parseVmSizeKb('VmSize: 1 MB\\n'), isNull);
    expect(parseVmPeakRssKb('VmHWM: malformed kB\\n'), isNull);
    expect(parseVmSwapKb('VmSwap: -1 kB\\n'), isNull);
    expect(parseVmSwapKb('Name: king\\n'), isNull);
  });
  test('cpu percent rules', () {
    expect(cpuPercent(0, 100, 10000, 100), closeTo(10.0, 1e-9));
    expect(cpuPercent(500, 100, 10000, 100), isNull);
    expect(cpuPercent(0, 100, 0, 100), isNull);
    expect(cpuPercent(0, 100, 10000, 0), isNull);
  });
}
