import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/nat_ip_scan.dart';

void main() {
  group('IP range expansion', () {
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

    test('lazy CIDR expansion visits every address without sampling', () {
      expect(natExpandCidrIterable('10.0.0.0/30').toList(), [
        '10.0.0.0', '10.0.0.1', '10.0.0.2', '10.0.0.3',
      ]);
    });

    test('CIDR expansion resumes from a BigInt page offset', () {
      expect(natExpandCidrIterable('10.0.0.0/30', offset: BigInt.from(2)).toList(), [
        '10.0.0.2', '10.0.0.3',
      ]);
      expect(natExpandCidrIterable('10.0.0.0/30', offset: BigInt.from(4)), isEmpty);
      expect(
        () => natExpandCidrIterable('10.0.0.0/30', offset: BigInt.from(-1)).take(1).toList(),
        throwsArgumentError,
      );
    });

    test('lazy dash expansion visits every address in the inclusive range', () {
      expect(natExpandDashIterable('10.0.0.1-10.0.0.4').toList(), [
        '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4',
      ]);
    });

    test('accepts complete IPv4 CIDR space including prefixes shorter than /8', () {
      expect(natExpandCidrIterable('10.0.0.0/7').take(3).toList(), [
        '10.0.0.0', '10.0.0.1', '10.0.0.2',
      ]);
      expect(natExpandCidrIterable('0.0.0.0/0').take(3).toList(), [
        '0.0.0.0', '0.0.0.1', '0.0.0.2',
      ]);
    });

    test('lazy CIDR iteration can stop without materializing the address space', () {
      expect(natExpandCidrIterable('10.0.0.0/8').take(5).toList(), [
        '10.0.0.0', '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4',
      ]);
    });

    test('dash range expansion rejects non-positive output limits', () {
      expect(natExpandDash('10.0.0.1-10.0.0.3', maxCount: 0), isEmpty);
      expect(natExpandDash('10.0.0.1-10.0.0.3', maxCount: -1), isEmpty);
    });

    test('inclusive dash expansion resumes from a BigInt page offset', () {
      expect(
        natExpandDashIterable('10.0.0.1-10.0.0.4', offset: BigInt.from(2)).toList(),
        ['10.0.0.3', '10.0.0.4'],
      );
      expect(natExpandDashIterable('10.0.0.1-10.0.0.4', offset: BigInt.from(4)), isEmpty);
      expect(
        () => natExpandDashIterable('10.0.0.1-10.0.0.4', offset: BigInt.from(-1)).take(1).toList(),
        throwsArgumentError,
      );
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
      expect(natAdaptiveConcurrency(999999), lessThanOrEqualTo(4096));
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
