import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_transport_probe_engine.dart';

class _FakeProbeAdapter implements KingTransportProbeAdapter {
  bool dnsFails = false;
  bool tcpFails = false;
  bool tlsFails = false;
  bool invalidHttpResponse = false;
  bool reportHttpPinning = true;
  bool wrongHttpRemoteAddress = false;
  bool hideHttpRemoteAddress = false;

  @override
  bool get supportsAddressPinnedHttp => reportHttpPinning;
  Duration lookupDelay = Duration.zero;
  Duration tcpDelay = Duration.zero;
  final Set<String> failingAddresses = <String>{};
  final Set<String> failingTlsAddresses = <String>{};
  final List<String> attemptedAddresses = <String>[];
  String? tlsAddress;
  String? httpAddress;
  List<InternetAddress>? lookupAddresses;

  @override
  Future<Duration> connectTcpAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) async {
    attemptedAddresses.add(address.address);
    if (tcpDelay > Duration.zero) await Future<void>.delayed(tcpDelay);
    if (tcpFails || failingAddresses.contains(address.address)) {
      throw const SocketException('address unavailable');
    }
    return const Duration(milliseconds: 12);
  }

  @override
  Future<KingTlsProbeResult> handshakeTlsAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) async {
    tlsAddress = address.address;
    if (tlsFails || failingTlsAddresses.contains(address.address)) {
      throw const SocketException('tls failure');
    }
    return const KingTlsProbeResult(
      elapsed: Duration(milliseconds: 24),
      negotiatedProtocol: 'h2',
    );
  }

  @override
  Future<KingHttpProbeResult> requestHttp(
    Uri uri,
    Duration timeout,
    int maxResponseBytes,
  ) async => KingHttpProbeResult(
    statusCode: invalidHttpResponse ? 700 : 200,
    bytesReceived: invalidHttpResponse ? maxResponseBytes + 1 : 4096,
    elapsed: const Duration(milliseconds: 80),
    protocolVersion: '1.1',
    remoteAddress: hideHttpRemoteAddress
        ? null
        : wrongHttpRemoteAddress
            ? '192.0.2.99'
            : httpAddress,
  );

  @override
  Future<KingHttpProbeResult> requestHttpAddress(
    Uri uri,
    InternetAddress address,
    Duration timeout,
    int maxResponseBytes,
  ) async {
    httpAddress = address.address;
    if (uri.host != 'edge.example.com') {
      throw StateError('HTTP origin host was not preserved');
    }
    return requestHttp(uri, timeout, maxResponseBytes);
  }

  @override
  Future<List<InternetAddress>> lookup(String host) async {
    if (lookupDelay > Duration.zero) await Future<void>.delayed(lookupDelay);
    if (dnsFails) throw const SocketException('dns failure');
    return lookupAddresses ?? <InternetAddress>[
      InternetAddress('203.0.113.10'),
      InternetAddress('2001:db8::10'),
    ];
  }

  @override
  Future<Duration> connectTcp(
    String host,
    int port,
    Duration timeout,
  ) async {
    if (tcpFails) throw const SocketException('tcp failure');
    return const Duration(milliseconds: 12);
  }

  @override
  Future<KingTlsProbeResult> handshakeTls(
    String host,
    int port,
    Duration timeout,
  ) async {
    if (tlsFails) throw const SocketException('tls failure');
    return const KingTlsProbeResult(
      elapsed: Duration(milliseconds: 24),
      negotiatedProtocol: 'h2',
    );
  }
}

void main() {
  group('KingTransportProbeEngine', () {
    test('records DNS, TCP and validated TLS observations', () async {
      final adapter = _FakeProbeAdapter();
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(report.dnsStatus, KingTransportProbeEngine.verified);
      expect(report.tcpStatus, KingTransportProbeEngine.verified);
      expect(report.tlsStatus, KingTransportProbeEngine.verified);
      expect(report.resolvedAddresses, <String>['203.0.113.10', '2001:db8::10']);
      expect(report.selectedAddress, '203.0.113.10');
      expect(report.tcpLatency, const Duration(milliseconds: 12));
      expect(report.tlsHandshakeLatency, const Duration(milliseconds: 24));
      expect(report.negotiatedAlpn, 'h2');
      expect(report.httpStatus, KingTransportProbeEngine.verified);
      expect(report.httpRequestedAddress, '203.0.113.10');
      expect(report.httpTargetAddress, '203.0.113.10');
      expect(report.httpAddressPinned, isTrue);
      expect(adapter.httpAddress, report.httpTargetAddress);
      expect(report.httpStatusCode, 200);
      expect(report.httpBytesReceived, 4096);
      expect(report.httpThroughputMbps, closeTo(0.4096, 0.0001));
      expect(report.toJson()['evidenceScope'], contains('not proof'));
      final components = report.toJson()['componentEvidence'] as List;
      expect(components.map((row) => row['id']), containsAll(<int>[31, 34, 68, 69, 92, 93]));
      expect(components.firstWhere((row) => row['id'] == 93)['measured'], isTrue);
      final dpi = report.toJson()['dpiObservation'] as Map;
      final dpiRows = dpi['componentEvidence'] as List;
      expect(dpiRows.map((row) => row['id']), containsAll(<int>[181, 182]));
      expect(dpiRows[0]['observation'], 'HTTP_RESPONSE_OBSERVED');
      expect(dpiRows[1]['status'], 'COMPATIBLE_OBSERVED');
      expect(dpi['bypassVerified'], isFalse);
    });

    test('closes the pinned socket when a TLS peer stalls', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      Socket? accepted;
      final acceptedFuture = server.first.then((socket) {
        accepted = socket;
        return socket;
      });
      try {
        final probe = KingIoTransportProbeAdapter().handshakeTlsAddress(
          'localhost',
          InternetAddress.loopbackIPv4,
          server.port,
          const Duration(milliseconds: 150),
        );
        await acceptedFuture;
        // Consume the server-side stream so peer closure is observable.
        accepted!.listen((_) {}, onDone: () {});
        await expectLater(probe, throwsA(anything));
        // The adapter's own deadline must close the raw descriptor even
        // though SecureSocket.secure itself has no timeout parameter.
        await expectLater(
          accepted!.done.timeout(const Duration(seconds: 2)),
          completes,
        );
      } finally {
        accepted?.destroy();
        await server.close();
      }
    });

    test('falls back across DNS answers and pins TLS to the reachable address', () async {
      final adapter = _FakeProbeAdapter()
        ..failingAddresses.add('203.0.113.10');
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(adapter.attemptedAddresses, <String>['203.0.113.10', '2001:db8::10']);
      expect(report.tcpStatus, KingTransportProbeEngine.verified);
      expect(report.selectedAddress, '2001:db8::10');
      expect(adapter.tlsAddress, '2001:db8::10');
      expect(report.tlsStatus, KingTransportProbeEngine.verified);
      expect(adapter.httpAddress, '2001:db8::10');
      expect(report.httpTargetAddress, report.selectedAddress);
    });

    test('continues to the next DNS answer when TLS fails on the first IP', () async {
      final adapter = _FakeProbeAdapter()
        ..failingTlsAddresses.add('203.0.113.10');
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443, verifyHttp: false);

      expect(report.tcpStatus, KingTransportProbeEngine.verified);
      expect(report.tlsStatus, KingTransportProbeEngine.verified);
      expect(report.selectedAddress, '2001:db8::10');
      expect(report.negotiatedAlpn, 'h2');
    });


    test('bounds all DNS and address attempts by one aggregate time budget', () async {
      final adapter = _FakeProbeAdapter()
        ..lookupDelay = const Duration(milliseconds: 10)
        ..tcpDelay = const Duration(milliseconds: 180);
      final watch = Stopwatch()..start();
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(
        host: 'edge.example.com',
        port: 443,
        timeout: const Duration(milliseconds: 50),
        verifyTls: false,
        verifyHttp: false,
      );
      watch.stop();

      expect(watch.elapsed, lessThan(const Duration(milliseconds: 300)));
      expect(adapter.attemptedAddresses.length, lessThanOrEqualTo(1));
      // The report must count actual adapter calls, not a loop iteration
      // skipped because the aggregate deadline was already exhausted.
      expect(report.attemptedAddressCount, adapter.attemptedAddresses.length);
      expect(report.findings.join(' '), contains('budget'));
    });


    test('reports structured DNS answer and attempted-address truncation', () async {
      final adapter = _FakeProbeAdapter()
        ..lookupAddresses = List<InternetAddress>.generate(
          18,
          (index) => InternetAddress('192.0.2.${index + 1}'),
        )
        ..failingAddresses.addAll(
          List<String>.generate(16, (index) => '192.0.2.${index + 1}'),
        );
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(
        host: 'edge.example.com',
        port: 443,
        verifyTls: false,
        verifyHttp: false,
      );

      expect(report.resolvedAddresses, hasLength(18));
      expect(report.attemptedAddressCount, 16);
      expect(report.addressesTruncated, isTrue);
      final json = report.toJson();
      expect(json['resolvedAddressCount'], 18);
      expect(json['attemptedAddressCount'], 16);
      expect(json['addressesTruncated'], isTrue);
      expect(report.findings.join(' '), contains('only the first 16'));
    });

    test('does not claim HTTP address pinning for legacy adapters', () async {
      final adapter = _FakeProbeAdapter()..reportHttpPinning = false;
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(report.httpStatus, KingTransportProbeEngine.verified);
      expect(report.httpRequestedAddress, report.selectedAddress);
      expect(report.httpTargetAddress, isNull);
      expect(report.httpAddressPinned, isFalse);
    });

    test('rejects HTTP peer address mismatch instead of accepting false pinning', () async {
      final adapter = _FakeProbeAdapter()..wrongHttpRemoteAddress = true;
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(report.tlsStatus, KingTransportProbeEngine.verified);
      expect(report.httpStatus, KingTransportProbeEngine.failed);
      expect(report.httpRequestedAddress, '203.0.113.10');
      expect(report.httpTargetAddress, isNull);
      expect(report.httpAddressPinned, isFalse);
      expect(report.httpThroughputMbps, isNull);
      expect(report.findings.join(' '), contains('StateError'));
    });

    test('does not trust pinned adapter when actual peer address is unavailable', () async {
      final adapter = _FakeProbeAdapter()..hideHttpRemoteAddress = true;
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(report.tlsStatus, KingTransportProbeEngine.verified);
      expect(report.httpStatus, KingTransportProbeEngine.failed);
      expect(report.httpRequestedAddress, report.selectedAddress);
      expect(report.httpTargetAddress, isNull);
      expect(report.httpAddressPinned, isFalse);
      expect(report.httpThroughputMbps, isNull);
      expect(report.findings.join(' '), contains('did not expose'));
    });

    test('rejects malformed HTTP adapter measurements without publishing throughput', () async {
      final adapter = _FakeProbeAdapter()..invalidHttpResponse = true;
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(report.tlsStatus, KingTransportProbeEngine.verified);
      expect(report.httpStatus, KingTransportProbeEngine.failed);
      expect(report.httpStatusCode, isNull);
      expect(report.httpBytesReceived, isNull);
      expect(report.httpThroughputMbps, isNull);
      expect(report.findings.join(' '), contains('StateError'));
    });

    test('does not attempt TCP or TLS after DNS failure', () async {
      final adapter = _FakeProbeAdapter()..dnsFails = true;
      final report = await KingTransportProbeEngine(
        adapter: adapter,
      ).probe(host: 'edge.example.com', port: 443);

      expect(report.dnsStatus, KingTransportProbeEngine.failed);
      expect(report.tcpStatus, KingTransportProbeEngine.skipped);
      expect(report.tlsStatus, KingTransportProbeEngine.skipped);
      expect(report.resolvedAddresses, isEmpty);
      final dpi = report.toJson()['dpiObservation'] as Map;
      expect((dpi['componentEvidence'] as List)[0]['observation'],
          'DNS_STAGE_FAILED');
      expect(dpi['dpiDetected'], isFalse);
    });

    test('preserves independent TCP and TLS failure states', () async {
      final tcpAdapter = _FakeProbeAdapter()..tcpFails = true;
      final tcpReport = await KingTransportProbeEngine(
        adapter: tcpAdapter,
      ).probe(host: 'edge.example.com', port: 443);
      expect(tcpReport.tcpStatus, KingTransportProbeEngine.failed);
      expect(tcpReport.tlsStatus, KingTransportProbeEngine.skipped);

      final tlsAdapter = _FakeProbeAdapter()..tlsFails = true;
      final tlsReport = await KingTransportProbeEngine(
        adapter: tlsAdapter,
      ).probe(host: 'edge.example.com', port: 443);
      expect(tlsReport.tcpStatus, KingTransportProbeEngine.verified);
      expect(tlsReport.tlsStatus, KingTransportProbeEngine.failed);
    });

    test('accepts hostnames containing s and rejects backslash injection', () async {
      final engine = KingTransportProbeEngine(adapter: _FakeProbeAdapter());
      final report = await engine.probe(
        host: 'status.example.com',
        port: 443,
        verifyHttp: false,
      );
      expect(report.dnsStatus, KingTransportProbeEngine.verified);
      expect(
        engine.probe(host: r'edge\\.example.com', port: 443),
        throwsArgumentError,
      );
    });

    test('rejects invalid endpoints and unbounded timeouts', () {
      final engine = KingTransportProbeEngine(adapter: _FakeProbeAdapter());
      expect(
        engine.probe(host: 'bad host', port: 443),
        throwsArgumentError,
      );
      expect(
        engine.probe(host: 'edge.example.com', port: 70000),
        throwsArgumentError,
      );
      expect(
        engine.probe(
          host: 'edge.example.com',
          port: 443,
          timeout: const Duration(minutes: 1),
        ),
        throwsArgumentError,
      );
    });
  });
}
