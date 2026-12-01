import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import '../lib/king_engine_sources.dart';

void main() {
  group('KING public source destination policy', () {
    test('rejects IPv4 private, loopback, link-local, carrier NAT and reserved ranges', () {
      for (final value in <String>[
        '0.0.0.0',
        '10.1.2.3',
        '100.64.0.1',
        '127.0.0.1',
        '169.254.1.1',
        '172.16.0.1',
        '172.31.255.254',
        '192.0.2.10',
        '192.168.1.1',
        '198.18.0.1',
        '198.51.100.10',
        '203.0.113.10',
        '224.0.0.1',
        '240.0.0.1',
      ]) {
        expect(
          KingSourceAddressPolicy.isPublic(InternetAddress(value)),
          isFalse,
          reason: '$value must not be a public source destination',
        );
      }
    });

    test('accepts representative globally routable IPv4 addresses', () {
      for (final value in <String>['1.1.1.1', '8.8.8.8', '93.184.216.34']) {
        expect(KingSourceAddressPolicy.isPublic(InternetAddress(value)), isTrue);
      }
    });

    test('rejects IPv6 unspecified, loopback, ULA, link-local, multicast and mapped private IPv4', () {
      for (final value in <String>[
        '::',
        '::1',
        'fc00::1',
        'fd12:3456::1',
        'fe80::1',
        'ff02::1',
        '::ffff:192.168.1.1',
        '2001:db8::1',
      ]) {
        expect(
          KingSourceAddressPolicy.isPublic(InternetAddress(value)),
          isFalse,
          reason: '$value must not be a public source destination',
        );
      }
    });

    test('accepts representative globally routable IPv6 addresses', () {
      expect(KingSourceAddressPolicy.isPublic(InternetAddress('2606:4700:4700::1111')), isTrue);
    });
  });
}
