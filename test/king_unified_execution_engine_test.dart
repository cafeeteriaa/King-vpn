import 'package:flutter_test/flutter_test.dart';
import '../lib/king_unified_execution_engine.dart';
import '../lib/king_runtime_evidence_engine.dart';

void main() {
  group('KING unified execution engine', () {
    final engine = KingUnifiedExecutionEngine.instance;
    final start = DateTime.utc(2026, 12, 7, 12);

    setUp(() => engine.resetForTest());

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
          handshakeAt: start,
          trafficProbeCompleted: true,
          txBytes: 1200,
          rxBytes: 2400,
          leakProbeCompleted: true,
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 1,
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
