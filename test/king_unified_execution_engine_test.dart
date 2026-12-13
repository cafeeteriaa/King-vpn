import 'dart:async';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import '../lib/king_unified_execution_engine.dart';
import '../lib/king_runtime_evidence_engine.dart';
import '../lib/king_connection_quality_engine.dart';
import '../lib/king_transport_probe_engine.dart';

class _SessionProbeAdapter implements KingTransportProbeAdapter {
  _SessionProbeAdapter({this.address = '203.0.113.9'});

  final String address;
  Completer<List<InternetAddress>>? lookupCompleter;

  @override
  bool get supportsAddressPinnedHttp => false;

  @override
  Future<List<InternetAddress>> lookup(String host) =>
      lookupCompleter?.future ??
      Future<List<InternetAddress>>.value(
        [InternetAddress(address)],
      );

  @override
  Future<Duration> connectTcp(String host, int port, Duration timeout) async =>
      const Duration(milliseconds: 8);

  @override
  Future<Duration> connectTcpAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) async => const Duration(milliseconds: 8);

  @override
  Future<KingTlsProbeResult> handshakeTls(
    String host, int port, Duration timeout,
  ) async => const KingTlsProbeResult(elapsed: Duration(milliseconds: 9));

  @override
  Future<KingTlsProbeResult> handshakeTlsAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) async => const KingTlsProbeResult(elapsed: Duration(milliseconds: 9));

  @override
  Future<KingHttpProbeResult> requestHttp(
    Uri uri, Duration timeout, int maxResponseBytes,
  ) async => const KingHttpProbeResult(
    statusCode: 200, bytesReceived: 10,
    elapsed: Duration(milliseconds: 10), protocolVersion: null,
  );

  @override
  Future<KingHttpProbeResult> requestHttpAddress(
    Uri uri, InternetAddress address, Duration timeout, int maxResponseBytes,
  ) => requestHttp(uri, timeout, maxResponseBytes);
}

void main() {
  group('KING unified execution engine', () {
    final engine = KingUnifiedExecutionEngine.instance;
    final start = DateTime.utc(2026, 12, 7, 12);

    setUp(() => engine.resetForTest());




    test('records real endpoint diagnostics in the active unified session', () async {
      engine.beginSession(sessionId: 's-transport', coreId: 'xray', now: start);
      engine.observeCoreStatus(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 100, uploadBytes: 50,
        now: start.add(const Duration(seconds: 1)),
      );

      final report = await engine.probeAndRecordTransportEndpoint(
        host: 'edge.example.test',
        port: 443,
        verifyTls: false,
        verifyHttp: false,
        adapter: _SessionProbeAdapter(),
        now: start.add(const Duration(seconds: 2)),
      );

      expect(report.dnsStatus, KingTransportProbeEngine.verified);
      expect(report.tcpStatus, KingTransportProbeEngine.verified);
      expect(engine.latest?.transport, same(report));
      expect(engine.latest?.sessionId, 's-transport');
      expect(engine.latest?.coreId, 'xray');
      expect(engine.latest?.toJson()['transportDiagnostics'], isNotNull);
      expect(engine.latest?.toJson()['verificationBoundary'], contains('not DPI-bypass'));
    });

    test('newer transport probe supersedes an older in-flight probe', () async {
      engine.beginSession(sessionId: 's-transport-generation', coreId: 'xray', now: start);
      final slowAdapter = _SessionProbeAdapter(address: '203.0.113.10')
        ..lookupCompleter = Completer<List<InternetAddress>>();
      final older = engine.probeAndRecordTransportEndpoint(
        host: 'edge.example.test', port: 443,
        verifyTls: false, verifyHttp: false,
        adapter: slowAdapter,
        now: start.add(const Duration(seconds: 1)),
      );
      await Future<void>.delayed(Duration.zero);

      final newer = await engine.probeAndRecordTransportEndpoint(
        host: 'edge.example.test', port: 443,
        verifyTls: false, verifyHttp: false,
        adapter: _SessionProbeAdapter(address: '203.0.113.11'),
        now: start.add(const Duration(seconds: 2)),
      );
      slowAdapter.lookupCompleter!.complete(
        [InternetAddress('203.0.113.10')],
      );

      await expectLater(older, throwsStateError);
      expect(newer.selectedAddress, '203.0.113.11');
      expect(engine.latest?.transport?.selectedAddress, '203.0.113.11');
    });

    test('does not attach a late transport probe to a stopped session', () async {
      engine.beginSession(sessionId: 's-transport-late', coreId: 'xray', now: start);
      final adapter = _SessionProbeAdapter()
        ..lookupCompleter = Completer<List<InternetAddress>>();
      final pending = engine.probeAndRecordTransportEndpoint(
        host: 'edge.example.test',
        port: 443,
        verifyTls: false,
        verifyHttp: false,
        adapter: adapter,
        now: start.add(const Duration(seconds: 1)),
      );
      await Future<void>.delayed(Duration.zero);
      engine.stop(now: start.add(const Duration(seconds: 2)));
      adapter.lookupCompleter!.complete([InternetAddress('203.0.113.9')]);

      await expectLater(pending, throwsStateError);
      expect(engine.latest?.state, 'STOPPED');
      expect(engine.latest?.transport, isNull);
      expect(engine.sessionId, isEmpty);
    });

    test('Smart Pilot rejects duplicate aliases for the same core', () {
      KingConnectionQualitySample sample(String core) =>
          KingConnectionQualitySample(
            coreId: core, observedAt: start,
            measurementWindow: const Duration(seconds: 10),
            throughputMbps: 80, downloadMbps: 50, uploadMbps: 30,
            latencyMs: 20, packetLossPercent: 0, jitterMs: 1,
            stabilityPercent: 99, dnsSuccessPercent: 100,
            transportReliabilityPercent: 99, transferProbeCompleted: true,
          );
      final decision = engine.selectBestCore(now: start, candidates: {
        'sing_box': sample('sing_box'),
        'sing-box': sample('sing-box'),
      });
      expect(decision.ranked, hasLength(1));
      expect(decision.rejected, hasLength(1));
      expect(decision.selectedCoreId, 'sing-box');
    });

    test('Smart Pilot canonicalizes catalog core IDs and baseline aliases', () {
      KingConnectionQualitySample sample(String core, double speed) =>
          KingConnectionQualitySample(
            coreId: core, observedAt: start,
            measurementWindow: const Duration(seconds: 10),
            throughputMbps: speed, downloadMbps: speed * .6,
            uploadMbps: speed * .4, latencyMs: 20,
            packetLossPercent: 0, jitterMs: 1, stabilityPercent: 99,
            dnsSuccessPercent: 100, transportReliabilityPercent: 99,
            transferProbeCompleted: true,
          );
      final decision = engine.selectBestCore(
        now: start,
        candidates: {
          'sing_box': sample('sing-box', 90),
          'xray': sample('xray', 80),
        },
        baselines: {'sing-box': sample('sing_box', 90)},
      );
      expect(decision.selectedCoreId, 'sing-box');
      expect(decision.ranked.first.coreId, 'sing-box');
      expect(decision.rejected, isEmpty);
    });

    test('Smart Pilot ranks measured core candidates by throughput first', () {
      KingConnectionQualitySample sample({
        required String core, required double throughput,
        double download = 60, double upload = 20, double latency = 30,
      }) => KingConnectionQualitySample(
        coreId: core, observedAt: start,
        measurementWindow: const Duration(seconds: 10),
        throughputMbps: throughput, downloadMbps: download,
        uploadMbps: upload, latencyMs: latency,
        packetLossPercent: 0, jitterMs: 1, stabilityPercent: 99,
        dnsSuccessPercent: 100, transportReliabilityPercent: 99,
        transferProbeCompleted: true,
      );
      final decision = engine.selectBestCore(now: start, candidates: {
        'wireguard': sample(core: 'wireguard', throughput: 80, latency: 70),
        'xray': sample(core: 'xray', throughput: 90, latency: 180),
        'sing-box': sample(core: 'sing-box', throughput: 90, latency: 20),
        'hysteria2': sample(core: 'hysteria2', throughput: 75),
      });
      expect(decision.selectedCoreId, 'sing-box');
      expect(decision.ranked.map((item) => item.coreId).toList(),
          ['sing-box', 'xray', 'wireguard', 'hysteria2']);
    });

    test('Smart Pilot excludes stale, incomplete and regressed candidates', () {
      KingConnectionQualitySample sample(String core, {
        double throughput = 50, bool complete = true, DateTime? observedAt,
      }) => KingConnectionQualitySample(
        coreId: core, observedAt: observedAt ?? start,
        measurementWindow: const Duration(seconds: 10),
        throughputMbps: throughput, downloadMbps: 35, uploadMbps: 15,
        latencyMs: 30, packetLossPercent: 0, jitterMs: 1,
        stabilityPercent: 99, dnsSuccessPercent: 100,
        transportReliabilityPercent: 99,
        transferProbeCompleted: complete,
      );
      final decision = engine.selectBestCore(now: start, candidates: {
        'xray': sample('xray', throughput: 49),
        'wireguard': sample('wireguard', complete: false),
        'sing-box': sample('sing-box',
            observedAt: start.subtract(const Duration(minutes: 5))),
        'hysteria2': sample('hysteria2', throughput: 40),
      }, baselines: {'xray': sample('xray', throughput: 50)});
      expect(decision.selectedCoreId, 'hysteria2');
      expect(decision.rejected.map((item) => item.coreId).toSet(),
          {'xray', 'wireguard', 'sing-box'});
    });

    test('Smart Pilot returns no selection when all candidates are unmeasured', () {
      final decision = engine.selectBestCore(now: start, candidates: {
        'xray': KingConnectionQualitySample(
          coreId: 'xray', observedAt: start,
          measurementWindow: const Duration(seconds: 5),
          throughputMbps: 0, downloadMbps: 0, uploadMbps: 0,
          latencyMs: 0, packetLossPercent: 0, jitterMs: 0,
          stabilityPercent: 0, dnsSuccessPercent: 0,
          transportReliabilityPercent: 0, transferProbeCompleted: false,
        ),
      });
      expect(decision.selectedCoreId, isNull);
      expect(decision.ranked, isEmpty);
      expect(decision.rejected, hasLength(1));
    });

    test('session lifecycle and runtime evidence accept legacy core aliases', () {
      engine.beginSession(
        sessionId: 'session-alias',
        coreId: 'sing_box',
        now: start,
      );
      final status = engine.observeCoreStatus(
        coreId: 'sing-box',
        state: 'CONNECTED',
        downloadBytes: 100,
        uploadBytes: 50,
        now: start.add(const Duration(seconds: 1)),
      );
      expect(status.coreId, 'sing-box');
      final evidence = engine.recordRuntimeEvidence(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'alias-evidence',
          sessionId: 'session-alias',
          coreId: 'sing_box',
          observedAt: start.add(const Duration(seconds: 1)),
          tunnelEstablished: true,
          handshakeAt: start,
          trafficProbeCompleted: true,
          trafficProbeAt: start.add(const Duration(seconds: 1)),
          txBytes: 100,
          rxBytes: 50,
          leakProbeCompleted: true,
          leakProbeAt: start.add(const Duration(seconds: 1)),
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 1,
          failoverAttemptAt: start.add(const Duration(milliseconds: 500)),
          recoveryHandshakeAt: start.add(const Duration(seconds: 1)),
          recoveryCompleted: true,
        ),
        now: start.add(const Duration(seconds: 1)),
      );
      expect(evidence.allVerified, isTrue);
      expect(evidence.coreId, 'sing-box');
    });

    test('one coordinator owns session lifecycle and live core telemetry', () {
      final started = engine.beginSession(
        sessionId: 'session-1', coreId: 'xray', now: start,
      );
      expect(started.state, 'STARTING');
      expect(started.sequence, 1);

      final baseline = engine.observeCoreStatus(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 1000, uploadBytes: 500,
        now: start.add(const Duration(seconds: 1)),
      );
      expect(baseline.state, 'CONNECTED');
      expect(baseline.traffic?.measurementStatus, 'PENDING_BASELINE');

      final measured = engine.observeCoreStatus(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 51000, uploadBytes: 10500,
        now: start.add(const Duration(seconds: 3)),
      );
      expect(measured.traffic?.measurementStatus, 'LIVE_COUNTER_DELTA');
      expect(measured.traffic?.downloadBytesPerSecond, 25000);
      expect(measured.sequence, 3);
      expect(engine.latest, same(measured));
    });

    test('delayed disconnect does not rewind coordinator state or session telemetry', () {
      engine.beginSession(sessionId: 's-monotonic', coreId: 'xray', now: start);
      final connected = engine.observeCoreStatus(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 2000, uploadBytes: 1000,
        now: start.add(const Duration(seconds: 2)),
      );
      final delayed = engine.observeCoreStatus(
        coreId: 'xray', state: 'DISCONNECTED',
        downloadBytes: 1000, uploadBytes: 500,
        now: start.add(const Duration(seconds: 1)),
      );
      expect(delayed, same(connected));
      expect(engine.state, 'CONNECTED');
      expect(engine.latest, same(connected));
      expect(engine.history.length, 2);

      final next = engine.observeCoreStatus(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 5000, uploadBytes: 2000,
        now: start.add(const Duration(seconds: 3)),
      );
      expect(next.traffic?.measurementStatus, 'LIVE_COUNTER_DELTA');
      expect(next.traffic?.downloadBytesPerSecond, 3000);
      expect(next.traffic?.uploadBytesPerSecond, 1000);
    });

    test('delayed disconnect preserves active-session runtime evidence', () {
      engine.beginSession(sessionId: 's-evidence-monotonic', coreId: 'xray', now: start);
      engine.observeCoreStatus(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 1200, uploadBytes: 600,
        now: start.add(const Duration(seconds: 2)),
      );
      final evidence = engine.recordRuntimeEvidence(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'e-active',
          sessionId: 's-evidence-monotonic',
          coreId: 'xray',
          observedAt: start.add(const Duration(seconds: 2)),
          tunnelEstablished: true,
          handshakeAt: start.add(const Duration(seconds: 2)),
          trafficProbeCompleted: true,
          txBytes: 1200,
          rxBytes: 600,
          leakProbeCompleted: false,
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 0,
          recoveryCompleted: false,
        ),
        now: start.add(const Duration(seconds: 2)),
      );
      final latestBeforeStale = engine.latest;
      final delayed = engine.observeCoreStatus(
        coreId: 'xray', state: 'DISCONNECTED',
        downloadBytes: 0, uploadBytes: 0,
        now: start.add(const Duration(seconds: 1)),
      );
      expect(delayed, same(latestBeforeStale));
      expect(engine.state, 'CONNECTED');
      expect(engine.latest?.evidence, same(evidence));
    });

    test('rejects cross-session and cross-core evidence', () {
      engine.beginSession(sessionId: 's-current', coreId: 'xray', now: start);
      expect(
        () => engine.observeCoreStatus(
          coreId: 'wireguard', state: 'CONNECTED',
          downloadBytes: 1, uploadBytes: 1, now: start,
        ),
        throwsStateError,
      );
      expect(
        () => engine.recordRuntimeEvidence(
          KingRuntimeEvidenceSnapshot(
            evidenceId: 'e1', sessionId: 's-old', coreId: 'xray',
            observedAt: DateTime.utc(2026, 12, 7, 12),
            tunnelEstablished: true,
            handshakeAt: DateTime.utc(2026, 12, 7, 12),
            trafficProbeCompleted: true, txBytes: 1, rxBytes: 1,
            leakProbeCompleted: true, routeLeakCount: 0, dnsLeakCount: 0,
            failoverAttempts: 1, recoveryCompleted: true,
          ),
          now: start,
        ),
        throwsStateError,
      );
    });

    test('rejects out-of-order runtime evidence without replacing the newer snapshot', () {
      engine.beginSession(sessionId: 's-evidence-order', coreId: 'xray', now: start);
      final newest = engine.recordRuntimeEvidence(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'e-new',
          sessionId: 's-evidence-order',
          coreId: 'xray',
          observedAt: start.add(const Duration(seconds: 3)),
          tunnelEstablished: true,
          handshakeAt: start.add(const Duration(seconds: 2)),
          trafficProbeCompleted: true,
          trafficProbeAt: start.add(const Duration(seconds: 3)),
          txBytes: 300,
          rxBytes: 600,
          leakProbeCompleted: false,
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 0,
          recoveryCompleted: false,
        ),
        now: start.add(const Duration(seconds: 3)),
      );

      expect(
        () => engine.recordRuntimeEvidence(
          KingRuntimeEvidenceSnapshot(
            evidenceId: 'e-old',
            sessionId: 's-evidence-order',
            coreId: 'xray',
            observedAt: start.add(const Duration(seconds: 2)),
            tunnelEstablished: true,
            handshakeAt: start.add(const Duration(seconds: 2)),
            trafficProbeCompleted: true,
            trafficProbeAt: start.add(const Duration(seconds: 2)),
            txBytes: 200,
            rxBytes: 400,
            leakProbeCompleted: false,
            routeLeakCount: 0,
            dnsLeakCount: 0,
            failoverAttempts: 0,
            recoveryCompleted: false,
          ),
          now: start.add(const Duration(seconds: 3)),
        ),
        throwsStateError,
      );
      // Equal timestamps are also ambiguous: they must not replace the
      // snapshot already accepted for this session.
      expect(
        () => engine.recordRuntimeEvidence(
          KingRuntimeEvidenceSnapshot(
            evidenceId: 'e-equal',
            sessionId: 's-evidence-order',
            coreId: 'xray',
            observedAt: start.add(const Duration(seconds: 3)),
            tunnelEstablished: true,
            handshakeAt: start.add(const Duration(seconds: 2)),
            trafficProbeCompleted: true,
            trafficProbeAt: start.add(const Duration(seconds: 3)),
            txBytes: 999,
            rxBytes: 999,
            leakProbeCompleted: false,
            routeLeakCount: 0,
            dnsLeakCount: 0,
            failoverAttempts: 0,
            recoveryCompleted: false,
          ),
          now: start.add(const Duration(seconds: 3)),
        ),
        throwsStateError,
      );
      expect(engine.latest?.evidence, same(newest));
      expect(engine.latest?.evidence?.observedAt,
          start.add(const Duration(seconds: 3)));
    });

    test('records explicit runtime evidence without promoting missing proof', () {
      engine.beginSession(sessionId: 's1', coreId: 'xray', now: start);
      final report = engine.recordRuntimeEvidence(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'e1', sessionId: 's1', coreId: 'xray',
          observedAt: DateTime.utc(2026, 12, 7, 12),
          tunnelEstablished: true,
          handshakeAt: DateTime.utc(2026, 12, 7, 12),
          trafficProbeCompleted: false, txBytes: 0, rxBytes: 0,
          leakProbeCompleted: false, routeLeakCount: 0, dnsLeakCount: 0,
          failoverAttempts: 0, recoveryCompleted: false,
        ),
        now: start,
      );
      expect(report.allVerified, isFalse);
      expect(report.tunnelTrafficStatus, 'PENDING_VERIFICATION');
      expect(engine.latest?.evidence, same(report));
    });

    test('binds component 188-190 to fresh evidence from the active session', () {
      engine.beginSession(sessionId: 's-runtime', coreId: 'xray', now: start);
      final config = {
        'outbounds': [{
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': {'vnext': [{
            'address': 'edge.example.test',
            'port': 443,
            'users': [{'id': '00000000-0000-4000-8000-000000000001'}],
          }]},
          'streamSettings': {'network': 'tcp', 'security': 'tls'},
        }],
      };

      var coverage = engine.inspect190ComponentCoverage(config);
      var rows = (coverage['components'] as List).cast<Map>();
      expect(rows.firstWhere((row) => row['id'] == 188)['runtimeVerified'], isFalse);

      engine.recordRuntimeEvidence(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'e-runtime',
          sessionId: 's-runtime',
          coreId: 'xray',
          observedAt: start,
          tunnelEstablished: true,
          handshakeAt: start.subtract(const Duration(seconds: 2)),
          trafficProbeCompleted: true,
          trafficProbeAt: start.subtract(const Duration(seconds: 1)),
          txBytes: 1200,
          rxBytes: 2400,
          leakProbeCompleted: true,
          leakProbeAt: start,
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 1,
          failoverAttemptAt: start.subtract(const Duration(seconds: 1)),
          recoveryHandshakeAt: start,
          recoveryCompleted: true,
        ),
        now: start,
      );

      coverage = engine.inspect190ComponentCoverage(config);
      rows = (coverage['components'] as List).cast<Map>();
      expect(rows.firstWhere((row) => row['id'] == 188)['runtimeVerified'], isTrue);
      expect(rows.firstWhere((row) => row['id'] == 189)['runtimeVerified'], isTrue);
      expect(rows.firstWhere((row) => row['id'] == 190)['runtimeVerified'], isTrue);
      expect(coverage['runtimeTrafficVerified'], isTrue);
      expect(coverage['dpiBypassVerified'], isFalse);
    });

    test('bounds event history and clears transient evidence on stop', () {
      engine.beginSession(sessionId: 's1', coreId: 'xray', now: start);
      for (var i = 0; i < KingUnifiedExecutionEngine.maxEventHistory + 20; i++) {
        engine.observeCoreStatus(
          coreId: 'xray', state: 'CONNECTED',
          downloadBytes: i, uploadBytes: i,
          now: start.add(Duration(seconds: i + 1)),
        );
      }
      expect(engine.history.length, KingUnifiedExecutionEngine.maxEventHistory);
      final stopped = engine.stop(now: start.add(const Duration(hours: 1)));
      expect(stopped.state, 'STOPPED');
      expect(stopped.traffic, isNull);
      expect(stopped.evidence, isNull);
      expect(stopped.quality, isNull);
    });

    test('stop invalidates the session fence against late core and evidence callbacks', () {
      engine.beginSession(sessionId: 's-stop-fence', coreId: 'xray', now: start);
      final stopped = engine.stop(now: start.add(const Duration(seconds: 5)));
      expect(stopped.sessionId, 's-stop-fence');
      expect(stopped.coreId, 'xray');
      expect(stopped.state, 'STOPPED');
      expect(engine.sessionId, isEmpty);
      expect(engine.coreId, isEmpty);

      expect(
        () => engine.observeCoreStatus(
          coreId: 'xray', state: 'CONNECTED',
          downloadBytes: 9000, uploadBytes: 9000,
          now: start.add(const Duration(seconds: 6)),
        ),
        throwsStateError,
      );
      expect(
        () => engine.recordRuntimeEvidence(
          KingRuntimeEvidenceSnapshot(
            evidenceId: 'late-evidence',
            sessionId: 's-stop-fence',
            coreId: 'xray',
            observedAt: start.add(const Duration(seconds: 6)),
            tunnelEstablished: true,
            handshakeAt: start.add(const Duration(seconds: 6)),
            trafficProbeCompleted: true,
            txBytes: 100,
            rxBytes: 100,
            leakProbeCompleted: true,
            routeLeakCount: 0,
            dnsLeakCount: 0,
            failoverAttempts: 1,
            recoveryCompleted: true,
          ),
          now: start.add(const Duration(seconds: 6)),
        ),
        throwsStateError,
      );
      expect(engine.latest, same(stopped));
      expect(engine.latest?.evidence, isNull);
    });
  });
}
