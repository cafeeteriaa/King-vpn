// Unit tests for the pure NNIE core. Run from the generated Flutter project:
//   flutter test test/nnie_core_test.dart
// These cover logic only; they do not test real networks, VPN, or Android.
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/nnie_core.dart';

List<int> _u16(int v) => [(v >> 8) & 255, v & 255];

/// Builds a DNS response: header, question for [qname], one answer with [rdata].
List<int> _response({
  required int id,
  int flags = 0x8180, // QR=1, RD=1, RA=1, RCODE=0
  String qname = 'google.com',
  required List<int> rdata,
  int an = 1,
  int queryType = 1,
  int? answerType,
}) {
  final out = <int>[
    ..._u16(id), ..._u16(flags), ..._u16(1), ..._u16(an), ..._u16(0), ..._u16(0),
  ];
  for (final label in qname.split('.')) {
    out..add(label.length)..addAll(label.codeUnits);
  }
  out.addAll([0, (queryType >> 8) & 255, queryType & 255, 0, 1]); // root, QTYPE, QCLASS=IN
  if (an > 0) {
    out.addAll([
      0xc0, 0x0c, // name: pointer to the question name
      ..._u16(answerType ?? queryType), ..._u16(1), // TYPE, CLASS=IN
      0, 0, 0, 60, // TTL
      ..._u16(rdata.length), ...rdata,
    ]);
  }
  return out;
}

List<int> _cnameResponse({required int rdlength, required List<int> rdata}) {
  final out = <int>[
    ..._u16(0x1234), ..._u16(0x8180),
    ..._u16(1), ..._u16(1), ..._u16(0), ..._u16(0),
  ];
  for (final label in 'google.com'.split('.')) {
    out..add(label.length)..addAll(label.codeUnits);
  }
  out.addAll([0, 0, 1, 0, 1]);
  out.addAll([
    0xc0, 0x0c,
    ..._u16(5), ..._u16(1),
    0, 0, 0, 60,
    ..._u16(rdlength),
    ...rdata,
  ]);
  return out;
}

void main() {
  stableSortTests();
  group('NatSingleFlight', () {
    test('concurrent callers share one result and later calls can run again', () async {
      final flight = NatSingleFlight<int>();
      final gate = Completer<int>();
      var calls = 0;
      final first = flight.run(() {
        calls++;
        return gate.future;
      });
      final second = flight.run(() {
        calls++;
        return Future<int>.value(99);
      });

      expect(identical(first, second), isTrue);
      expect(calls, 1);
      gate.complete(7);
      expect(await first, 7);

      expect(await flight.run(() {
        calls++;
        return Future<int>.value(8);
      }), 8);
      expect(calls, 2);
    });

    test('a failed operation does not poison later retries', () async {
      final flight = NatSingleFlight<int>();
      await expectLater(
        flight.run(() => Future<int>.error(StateError('probe failed'))),
        throwsA(isA<StateError>()),
      );
      expect(await flight.run(() async => 4), 4);
    });
  });
  group('NatProbeEvidence.classify', () {
    test('a single failed sample is never proof of a national network', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: true,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 1,
      );
      expect(ev.classify(), NatNetworkClass.unknown);
    });

    test('domestic reachable, global not reachable -> domesticOnlyLikely', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: true,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 4,
      );
      expect(ev.classify(), NatNetworkClass.domesticOnlyLikely);
    });

    test('everything reachable -> globalReachable', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: true, domesticTcpOk: true,
        globalDnsOk: true, globalTcpOk: true, sampleCount: 4,
      );
      expect(ev.classify(), NatNetworkClass.globalReachable);
    });

    test('suspected DNS poisoning -> dnsDegraded', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: true, domesticTcpOk: true,
        globalDnsOk: false, globalTcpOk: false,
        dnsPoisonSuspected: true, sampleCount: 4,
      );
      expect(ev.classify(), NatNetworkClass.dnsDegraded);
    });

    test('DNS answers but TCP is blocked -> transportRestricted', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: true, domesticTcpOk: false,
        globalDnsOk: true, globalTcpOk: false, sampleCount: 4,
      );
      expect(ev.classify(), NatNetworkClass.transportRestricted);
    });

    test('UDP DNS answer alone is not global reachability when TCP is blocked', () {
      // Domestic TCP works, resolvers answer, but no global TCP/443 connects.
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: true,
        globalDnsOk: true, globalTcpOk: false, sampleCount: 6,
      );
      expect(ev.classify(), NatNetworkClass.transportRestricted);
    });

    test('domestic DNS alone never proves a working national data path', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: true, domesticTcpOk: false,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 8,
      );
      expect(ev.classify(), NatNetworkClass.transportRestricted);
    });

    test('global TCP reachability is recognized even if domestic targets fail', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: false,
        globalDnsOk: false, globalTcpOk: true, sampleCount: 4,
      );
      expect(ev.classify(), NatNetworkClass.globalReachable);
    });

    test('nothing reachable -> unknown, not domesticOnlyLikely', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: false,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 4,
      );
      expect(ev.classify(), NatNetworkClass.unknown);
    });

    test('minority TLS successes are partial evidence, not a route outage', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: false,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 20,
        domesticTlsSuccesses: 3, domesticTlsSamples: 5,
        globalTlsSuccesses: 2, globalTlsSamples: 5,
      );
      expect(ev.classify(), NatNetworkClass.unknown);
    });

    test('strict domestic majority with zero global TLS responses can classify domestic-only', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: true,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 20,
        domesticTlsSuccesses: 3, domesticTlsSamples: 5,
        globalTlsSuccesses: 0, globalTlsSamples: 5,
      );
      expect(ev.classify(), NatNetworkClass.domesticOnlyLikely);
    });

    test('partial global TLS responses prevent false domestic-only classification', () {
      const ev = NatProbeEvidence(
        domesticDnsOk: false, domesticTcpOk: true,
        globalDnsOk: false, globalTcpOk: false, sampleCount: 20,
        domesticTlsSuccesses: 4, domesticTlsSamples: 5,
        globalTlsSuccesses: 2, globalTlsSamples: 5,
      );
      expect(ev.classify(), NatNetworkClass.unknown);
    });
  });

  group('NatDnsWireProbe', () {
    test('buildQuery encodes the name as length-prefixed labels', () {
      final q = NatDnsWireProbe.buildQuery('google.com', 0x1234);
      expect(q.sublist(0, 2), [0x12, 0x34]); // transaction ID
      expect(q[12], 6); // "google"
      expect(q.length, 12 + 7 + 4 + 1 + 4); // header + labels + root + type/class
    });

    test('accepts a valid public A answer', () {
      final bytes = _response(id: 0x1234, rdata: [8, 8, 8, 8]);
      expect(NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com'), ['8.8.8.8']);
      expect(NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com.'), ['8.8.8.8']);
      expect(
        () => NatDnsWireProbe.parseResponse(bytes, 0x10000, 'google.com'),
        throwsArgumentError,
      );
    });

    test('rejects CNAME RDATA that overruns or leaves trailing bytes', () {
      for (final malformed in [
        _cnameResponse(rdlength: 1, rdata: [0xc0, 0x0c]),
        _cnameResponse(rdlength: 3, rdata: [0xc0, 0x0c, 0]),
      ]) {
        expect(
          () => NatDnsWireProbe.parseResponse(malformed, 0x1234, 'google.com'),
          throwsA(isA<FormatException>()),
        );
      }
    });

    test('rejects forward and out-of-range DNS compression pointers', () {
      for (final pointer in <int>[0x00ff, 0x001c]) {
        final bytes = _response(
          id: 0x1234,
          rdata: [8, 8, 8, 8],
        );
        // The answer owner starts immediately after the 12-byte header,
        // encoded google.com question name and its four-byte QTYPE/QCLASS.
        const answerOwnerOffset = 28;
        bytes[answerOwnerOffset] = 0xc0 | ((pointer >> 8) & 0x3f);
        bytes[answerOwnerOffset + 1] = pointer & 0xff;
        expect(
          () => NatDnsWireProbe.parseResponse(
            bytes,
            0x1234,
            'google.com',
          ),
          throwsA(isA<FormatException>()),
          reason: 'pointer=0x${pointer.toRadixString(16)}',
        );
      }
    });

    test('buildQuery validates DNS hostname labels and wire-length limits', () {
      expect(
        () => NatDnsWireProbe.buildQuery('bad_label.example', 1),
        throwsA(isA<FormatException>()),
      );
      final tooLongLabel = List<String>.filled(64, 'a').join() + '.com';
      expect(
        () => NatDnsWireProbe.buildQuery(tooLongLabel, 1),
        throwsA(isA<FormatException>()),
      );
      final maxName = [
        List<String>.filled(63, 'a').join(),
        List<String>.filled(63, 'b').join(),
        List<String>.filled(63, 'c').join(),
        List<String>.filled(61, 'd').join(),
      ].join('.');
      expect(NatDnsWireProbe.buildQuery(maxName, 1), isNotEmpty);
      final tooLongName = [
        List<String>.filled(63, 'a').join(),
        List<String>.filled(63, 'b').join(),
        List<String>.filled(63, 'c').join(),
        List<String>.filled(62, 'd').join(),
      ].join('.');
      expect(
        () => NatDnsWireProbe.buildQuery(tooLongName, 1),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => NatDnsWireProbe.buildQuery('example.com', 0x10000),
        throwsArgumentError,
      );
    });

    test('buildQuery supports AAAA without changing the A default', () {
      final a = NatDnsWireProbe.buildQuery('example.com', 0x1234);
      final aaaa = NatDnsWireProbe.buildQuery(
        'example.com',
        0x1234,
        queryType: 28,
      );
      expect(a.sublist(a.length - 4), [0, 1, 0, 1]);
      expect(aaaa.sublist(aaaa.length - 4), [0, 28, 0, 1]);
    });

    test('accepts a globally routable AAAA answer', () {
      final bytes = _response(
        id: 0x1234,
        queryType: 28,
        rdata: [
          0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11,
        ],
      );
      final result = NatDnsWireProbe.parseResponse(
        bytes,
        0x1234,
        'google.com',
        queryType: 28,
      );
      expect(result, ['2606:4700:4700:0:0:0:0:1111']);
    });

    test('rejects AAAA answers from non-global IPv6 ranges', () {
      final specialAddresses = <List<int>>[
        List<int>.filled(16, 0), // unspecified
        [...List<int>.filled(15, 0), 1], // loopback
        [0xfe, 0x80, ...List<int>.filled(14, 0)], // link-local
        [0xfc, 0x00, ...List<int>.filled(14, 1)], // unique-local
        [0xff, 0x02, ...List<int>.filled(14, 1)], // multicast
        [0x20, 0x01, 0x0d, 0xb8, ...List<int>.filled(12, 1)], // documentation
        [0xfe, 0xc0, ...List<int>.filled(14, 1)], // deprecated site-local
        [0x20, 0x01, 0x00, 0x10, ...List<int>.filled(12, 1)], // ORCHID
        [0x20, 0x01, 0x00, 0x20, ...List<int>.filled(12, 1)], // ORCHIDv2
        [0x20, 0x02, ...List<int>.filled(14, 1)], // 6to4 transition
        [0x20, 0x01, 0x00, 0x02, ...List<int>.filled(12, 1)], // benchmarking
        [0x20, 0x01, 0x00, 0x00, ...List<int>.filled(12, 1)], // IETF protocol assignments
        [0x3f, 0xff, 0x00, 0x00, ...List<int>.filled(12, 1)], // documentation
        [0x00, 0x64, 0xff, 0x9b, ...List<int>.filled(12, 1)], // translation
        [...List<int>.filled(12, 0), 192, 0, 2, 1], // IPv4-compatible
      ];
      for (final address in specialAddresses) {
        expect(
          NatDnsWireProbe.publicV6(address, 0),
          isFalse,
          reason: address.toString(),
        );
      }
      expect(
        NatDnsWireProbe.publicV6([
          0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0,
          0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ], 0),
        isTrue,
      );
    });

    test('does not accept an A response for an AAAA question', () {
      final bytes = _response(
        id: 0x1234,
        queryType: 28,
        answerType: 1,
        rdata: [8, 8, 8, 8],
      );
      expect(
        () => NatDnsWireProbe.parseResponse(
          bytes,
          0x1234,
          'google.com',
          queryType: 28,
        ),
        throwsA(isA<FormatException>()),
      );
    });

    test('rejects a mismatched transaction ID', () {
      final bytes = _response(id: 0x0001, rdata: [8, 8, 8, 8]);
      expect(() => NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com'),
          throwsA(isA<FormatException>()));
    });

    test('rejects a response without the QR bit', () {
      final bytes = _response(id: 0x1234, flags: 0x0180, rdata: [8, 8, 8, 8]);
      expect(() => NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com'),
          throwsA(isA<FormatException>()));
    });

    test('rejects a non-zero RCODE (e.g. NXDOMAIN)', () {
      final bytes = _response(id: 0x1234, flags: 0x8183, rdata: [8, 8, 8, 8]);
      expect(() => NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com'),
          throwsA(isA<FormatException>()));
    });

    test('rejects a block-page answer in private space', () {
      final bytes = _response(id: 0x1234, rdata: [10, 10, 34, 34]);
      expect(() => NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com'),
          throwsA(isA<FormatException>()));
    });

    test('rejects a question for a different name', () {
      final bytes = _response(id: 0x1234, qname: 'example.com', rdata: [8, 8, 8, 8]);
      expect(() => NatDnsWireProbe.parseResponse(bytes, 0x1234, 'google.com'),
          throwsA(isA<FormatException>()));
    });

    test('rejects out-of-range packet bytes and invalid address offsets', () {
      expect(
        () => NatDnsWireProbe.parseResponse(
          [0x1234, 0x100, 2],
          1,
          'google.com',
        ),
        throwsA(isA<FormatException>()),
      );
      expect(NatDnsWireProbe.publicV4([8, 8, 8, 8], -1), isFalse);
      expect(
        NatDnsWireProbe.publicV6(List<int>.filled(16, 0x20), -1),
        isFalse,
      );
    });

    test('rejects a truncated packet instead of crashing', () {
      expect(() => NatDnsWireProbe.parseResponse([0, 1, 2], 1, 'google.com'),
          throwsA(isA<FormatException>()));
    });

    test('invalid DNS query input is rejected before resolver socket setup', () async {
      final invalidDomain = await NatDnsWireProbe.probe(
        '127.0.0.1',
        'bad_label.example',
      );
      expect(invalidDomain.ok, isFalse);
      expect(invalidDomain.error, contains('Invalid DNS hostname label'));

      final invalidType = await NatDnsWireProbe.probe(
        '127.0.0.1',
        'example.com',
        queryType: 15,
      );
      expect(invalidType.ok, isFalse);
      expect(invalidType.error, contains('Only A(1) and AAAA(28)'));
    });

    test('pre-cancelled DNS probes return without opening a socket', () async {
      final result = await NatDnsWireProbe.probe(
        '127.0.0.1',
        'example.com',
        cancelled: () => true,
      );
      expect(result.ok, isFalse);
      expect(result.error, 'cancelled');
    });

    test('publicV4 rejects special-use ranges and accepts public addresses', () {
      expect(NatDnsWireProbe.publicV4([100, 64, 1, 1], 0), isFalse); // CGNAT
      expect(NatDnsWireProbe.publicV4([192, 168, 1, 1], 0), isFalse);
      expect(NatDnsWireProbe.publicV4([198, 18, 0, 1], 0), isFalse); // benchmarking
      expect(NatDnsWireProbe.publicV4([8, 8, 8, 8], 0), isTrue);
      expect(NatDnsWireProbe.publicV4([192, 0, 1, 1], 0), isTrue); // مشکل ۱۴: عمومی است
      expect(NatDnsWireProbe.publicV4([192, 0, 2, 1], 0), isFalse); // TEST-NET-1
    });
  });

  group('NatEndpointMemory', () {
    test('corrupted or wrongly typed JSON never throws', () {
      expect(() => NatEndpointMemory.fromJson(null), returnsNormally);
      expect(() => NatEndpointMemory.fromJson('garbage'), returnsNormally);
      expect(() => NatEndpointMemory.fromJson({'a': 'x', 's': [1], 'e': double.nan}),
          returnsNormally);
      final m = NatEndpointMemory.fromJson({'a': 'x', 's': -5, 'e': double.nan});
      expect(m.attempts, 0);
      expect(m.successes, 0);
      expect(m.ewmaConnectMs, 0);
    });

    test('fractional and extreme numeric history is not truncated into trusted evidence', () {
      final fractional = NatEndpointMemory.fromJson({
        'a': 4.5,
        's': 3.5,
        'f': 2.5,
        'e': 1200.5,
        't': 1700000000000.5,
        'v': 3.5,
      });
      expect(fractional.attempts, 0);
      expect(fractional.successes, 0);
      expect(fractional.failStreak, 0);
      expect(fractional.ewmaConnectMs, 1200.5);
      expect(fractional.lastSuccessMs, 0);
      expect(fractional.stableSuccesses, 0);

      final extreme = NatEndpointMemory.fromJson({
        'a': 1e300,
        's': 1e300,
        'f': 1e300,
        'e': 1e300,
        't': 1e300,
        'v': 1e300,
      });
      expect(extreme.attempts, 0);
      expect(extreme.successes, 0);
      expect(extreme.failStreak, 0);
      expect(extreme.ewmaConnectMs, 0);
      expect(extreme.lastSuccessMs, 0);
      expect(extreme.stableSuccesses, 0);
    });

    test('success count is clamped to attempts for corrupted history', () {
      final overReported = NatEndpointMemory.fromJson({'a': 4, 's': 99});
      expect(overReported.attempts, 4);
      expect(overReported.successes, 4);
      expect(overReported.reliability, 1.0);

      final withoutAttempts = NatEndpointMemory.fromJson({'a': 0, 's': 5});
      expect(withoutAttempts.successes, 0);
      expect(withoutAttempts.reliability, 0.0);

      const invalidDirectValue = NatEndpointMemory(
        attempts: 2, successes: 8, failStreak: 0,
        ewmaConnectMs: 1000, lastSuccessMs: 1, stableSuccesses: 1,
      );
      expect(invalidDirectValue.reliability, 1.0);
    });

    test('future success timestamps cannot manufacture fresh history', () {
      final future = NatEndpointMemory.fromJson({
        'a': 1,
        's': 1,
        'e': 100,
        't': DateTime.now().add(const Duration(days: 365)).millisecondsSinceEpoch,
        'v': 1,
      });
      expect(
        future.lastSuccessMs,
        lessThanOrEqualTo(DateTime.now().millisecondsSinceEpoch),
      );
    });

    test('toJson and fromJson round-trip', () {
      const m = NatEndpointMemory(
        attempts: 7, successes: 5, failStreak: 1,
        ewmaConnectMs: 1234.5, lastSuccessMs: 1700000000000, stableSuccesses: 3,
      );
      final back = NatEndpointMemory.fromJson(m.toJson());
      expect(back.attempts, 7);
      expect(back.successes, 5);
      expect(back.failStreak, 1);
      expect(back.ewmaConnectMs, 1234.5);
      expect(back.lastSuccessMs, 1700000000000);
      expect(back.stableSuccesses, 3);
    });

    test('stale endpoint history loses influence over time', () {
      final now = DateTime.now().millisecondsSinceEpoch;
      final fresh = NatEndpointMemory(
        attempts: 10, successes: 10, failStreak: 0,
        ewmaConnectMs: 1000, lastSuccessMs: now, stableSuccesses: 10,
      );
      final stale = NatEndpointMemory(
        attempts: 10, successes: 10, failStreak: 0,
        ewmaConnectMs: 1000,
        lastSuccessMs: now - const Duration(days: 30).inMilliseconds,
        stableSuccesses: 10,
      );
      expect(fresh.score, greaterThan(stale.score));
      expect(stale.score, lessThan(fresh.score * 0.25));
    });

    test('missing success timestamp treats historical evidence as stale', () {
      const m = NatEndpointMemory(
        attempts: 10, successes: 10, failStreak: 0,
        ewmaConnectMs: 1000, lastSuccessMs: 0, stableSuccesses: 10,
      );
      expect(m.score, lessThan(15));
    });

    test('a failure streak lowers the score', () {
      const healthy = NatEndpointMemory(
        attempts: 10, successes: 9, failStreak: 0,
        ewmaConnectMs: 2000, lastSuccessMs: 0, stableSuccesses: 2,
      );
      const failing = NatEndpointMemory(
        attempts: 10, successes: 9, failStreak: 5,
        ewmaConnectMs: 2000, lastSuccessMs: 0, stableSuccesses: 2,
      );
      expect(healthy.score, greaterThan(failing.score));
    });
  });

  group('natStageFor', () {
    NatAttemptStage stage({int v = 20, bool kcp = false, bool winner = false, bool cdn = false}) =>
        natStageFor(variantIndex: v, isKcp: kcp, isKnownWinner: winner, isCdnCompatible: cdn);

    test('variant 0 and a learned winner are quick', () {
      expect(stage(v: 0), NatAttemptStage.quick);
      expect(stage(v: 40, kcp: true, winner: true), NatAttemptStage.quick);
    });

    test('KCP without a learned winner is deferred to expensive', () {
      expect(stage(v: 5, kcp: true), NatAttemptStage.expensive);
    });

    test('mid-range variants are alternate, high indices are expensive', () {
      expect(stage(v: 20), NatAttemptStage.alternate);
      expect(stage(v: 40), NatAttemptStage.expensive);
    });

    test('CDN-compatible low indices are quick', () {
      expect(stage(v: 5, cdn: true), NatAttemptStage.quick);
    });
  });
}

void stableSortTests() {
  group('natStableSort', () {
    test('equal keys keep their original order', () {
      final items = [
        ('a', 1), ('b', 0), ('c', 1), ('d', 0), ('e', 1),
      ];
      natStableSort(items, (x, y) => x.$2.compareTo(y.$2));
      expect(items.map((e) => e.$1).toList(), ['b', 'd', 'a', 'c', 'e']);
    });

    test('natStableSorted leaves the input untouched', () {
      final input = [3, 1, 2];
      final out = natStableSorted(input, (a, b) => a.compareTo(b));
      expect(out, [1, 2, 3]);
      expect(input, [3, 1, 2]);
    });
  });
}
