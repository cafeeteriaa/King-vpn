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
        const KingRuntimeEvidenceSnapshot(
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
  });
}
