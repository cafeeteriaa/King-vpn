import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/nat_ip_scan.dart';

void main() {
  group('IP range expansion limits', () {
    test('CIDR expansion rejects non-positive output limits', () {
      expect(natExpandCidr('10.0.0.0/24', maxPerBlock: 0), isEmpty);
      expect(natExpandCidr('10.0.0.0/24', maxPerBlock: -1), isEmpty);
    });

    test('CIDR sampling never exceeds a non-divisible output limit', () {
      final sampled24 = natExpandCidr('10.0.0.0/24', maxPerBlock: 100);
      final sampled16 = natExpandCidr('10.1.0.0/16', maxPerBlock: 1000);
      expect(sampled24, isNotEmpty);
      expect(sampled24.length, lessThanOrEqualTo(100));
      expect(sampled16, isNotEmpty);
      expect(sampled16.length, lessThanOrEqualTo(1000));
      expect(sampled24.toSet(), hasLength(sampled24.length));
      expect(sampled16.toSet(), hasLength(sampled16.length));
    });

    test('dash range expansion rejects non-positive output limits', () {
      expect(natExpandDash('10.0.0.1-10.0.0.3', maxCount: 0), isEmpty);
      expect(natExpandDash('10.0.0.1-10.0.0.3', maxCount: -1), isEmpty);
    });

    test('resumable CIDR pages cover the complete range without sampling gaps', () {
      const range = '10.20.30.0/24';
      final first = natExpandRangePage(range, offset: 0, limit: 100);
      final second = natExpandRangePage(range, offset: 100, limit: 100);
      final third = natExpandRangePage(range, offset: 200, limit: 100);
      final all = [...first, ...second, ...third];
      expect(natRangeAddressCount(range), 256);
      expect(first, hasLength(100));
      expect(second, hasLength(100));
      expect(third, hasLength(56));
      expect(all.toSet(), hasLength(256));
      expect(all.first, '10.20.30.0');
      expect(all.last, '10.20.30.255');
    });

    test('resumable dash pages cover the entire configured range', () {
      const range = '10.0.0.9-10.0.0.1';
      final first = natExpandRangePage(range, offset: 0, limit: 4);
      final second = natExpandRangePage(range, offset: 4, limit: 8);
      expect(natRangeAddressCount(range), 9);
      expect([...first, ...second], [
        '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4',
        '10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.8', '10.0.0.9',
      ]);
    });

    test('resumable range paging rejects invalid and out-of-policy ranges', () {
      expect(natRangeAddressCount('10.0.0.0/7'), 0);
      expect(natExpandRangePage('not-an-ip-range', offset: 0), isEmpty);
      expect(natExpandRangePage('10.0.0.0/24', offset: -1), isEmpty);
      expect(natExpandRangePage('10.0.0.0/24', offset: 256), isEmpty);
      expect(natExpandRangePage('10.0.0.0/24', offset: 0, limit: 0), isEmpty);
    });

    test('NAT scan rejects invalid budgets, timeouts, and ports without probing', () async {
      expect(await natScanIps(['127.0.0.1'], budget: Duration.zero), isEmpty);
      expect(await natScanIps(['127.0.0.1'], timeout: Duration.zero), isEmpty);
      expect(await natScanIps(['127.0.0.1'], port: 0), isEmpty);
      expect(await natScanIps(['127.0.0.1'], port: 65536), isEmpty);
    });

    test('adaptive concurrency always returns a bounded integer', () {
      expect(natAdaptiveConcurrency(0), isA<int>());
      expect(natAdaptiveConcurrency(0), inInclusiveRange(8, 64));
      expect(natAdaptiveConcurrency(1), 1);
      expect(natAdaptiveConcurrency(999999), lessThanOrEqualTo(256));
    });

    test('cancelled NAT scan exits without opening sockets', () async {
      final result = await natScanIps(
        ['127.0.0.1'],
        cancelled: () => true,
      );
      expect(result, isEmpty);
    });

    test('valid limits preserve expected expansion', () {
      expect(natExpandCidr('10.0.0.0/30', maxPerBlock: 4), hasLength(4));
      expect(natExpandDash('10.0.0.1-10.0.0.3', maxCount: 3), hasLength(3));
    });
  });
}
