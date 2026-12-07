import 'package:flutter_test/flutter_test.dart';
import '../lib/king_core_traffic_runtime_engine.dart';

void main() {
  group('KingCoreTrafficRuntimeEngine', () {
    late KingCoreTrafficRuntimeEngine engine;
    final start = DateTime.utc(2026, 12, 7, 12);

    setUp(() {
      engine = KingCoreTrafficRuntimeEngine.instance;
      engine.reset();
    });

    test('derives directional rates from two live core counter samples', () {
      final first = engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 1000, uploadBytes: 500,
        observedAt: start,
      );
      expect(first.measurementStatus, KingCoreTrafficRuntimeEngine.pending);

      final second = engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 51000, uploadBytes: 10500,
        observedAt: start.add(const Duration(seconds: 2)),
      );
      expect(second.measurementStatus, KingCoreTrafficRuntimeEngine.measured);
      expect(second.downloadBytesPerSecond, 25000);
      expect(second.uploadBytesPerSecond, 5000);
      expect(second.toJson()['evidenceBoundary'], contains('active core callback'));
    });

    test('does not turn counter rollback into negative throughput', () {
      engine.observe(coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 9000, uploadBytes: 4000, observedAt: start);
      final result = engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 100, uploadBytes: 50,
        observedAt: start.add(const Duration(seconds: 1)),
      );
      expect(result.measurementStatus, KingCoreTrafficRuntimeEngine.counterReset);
      expect(result.countersReset, isTrue);
      expect(result.downloadBytesPerSecond, 0);
      expect(result.uploadBytesPerSecond, 0);
    });

    test('clears baseline on disconnect and on core change', () {
      engine.observe(coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 100, uploadBytes: 100, observedAt: start);
      final down = engine.observe(coreId: 'xray', state: 'DISCONNECTED',
        downloadBytes: 100, uploadBytes: 100,
        observedAt: start.add(const Duration(seconds: 1)));
      expect(down.measurementStatus, KingCoreTrafficRuntimeEngine.inactive);
      final reconnect = engine.observe(coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 200, uploadBytes: 200,
        observedAt: start.add(const Duration(seconds: 2)));
      expect(reconnect.measurementStatus, KingCoreTrafficRuntimeEngine.pending);
      final otherCore = engine.observe(coreId: 'wireguard', state: 'CONNECTED',
        downloadBytes: 300, uploadBytes: 300,
        observedAt: start.add(const Duration(seconds: 3)));
      expect(otherCore.measurementStatus, KingCoreTrafficRuntimeEngine.pending);
    });

    test('out-of-order callbacks do not rewind the live counter baseline', () {
      engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 2000, uploadBytes: 1000,
        observedAt: start.add(const Duration(seconds: 2)),
      );
      final delayed = engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 1000, uploadBytes: 500,
        observedAt: start.add(const Duration(seconds: 1)),
      );
      expect(delayed.measurementStatus, KingCoreTrafficRuntimeEngine.outOfOrder);
      expect(delayed.downloadBytesPerSecond, 0);
      final next = engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 5000, uploadBytes: 2000,
        observedAt: start.add(const Duration(seconds: 3)),
      );
      expect(next.measurementStatus, KingCoreTrafficRuntimeEngine.measured);
      expect(next.downloadBytesPerSecond, 3000);
      expect(next.uploadBytesPerSecond, 1000);
    });

    test('late disconnect callback cannot clear the active counter baseline', () {
      engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 2000, uploadBytes: 1000,
        observedAt: start.add(const Duration(seconds: 2)),
      );
      final delayedDisconnect = engine.observe(
        coreId: 'xray', state: 'DISCONNECTED',
        downloadBytes: 1000, uploadBytes: 500,
        observedAt: start.add(const Duration(seconds: 1)),
      );
      expect(delayedDisconnect.measurementStatus,
          KingCoreTrafficRuntimeEngine.outOfOrder);
      final next = engine.observe(
        coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 5000, uploadBytes: 2000,
        observedAt: start.add(const Duration(seconds: 3)),
      );
      expect(next.measurementStatus, KingCoreTrafficRuntimeEngine.measured);
      expect(next.downloadBytesPerSecond, 3000);
      expect(next.uploadBytesPerSecond, 1000);
    });

    test('rejects invalid counters and out-of-window timestamps', () {
      final bad = engine.observe(coreId: 'xray', state: 'CONNECTED',
        downloadBytes: -1, uploadBytes: 0, observedAt: start);
      expect(bad.measurementStatus, KingCoreTrafficRuntimeEngine.invalid);
      engine.observe(coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 100, uploadBytes: 100, observedAt: start);
      final stale = engine.observe(coreId: 'xray', state: 'CONNECTED',
        downloadBytes: 200, uploadBytes: 200,
        observedAt: start.add(const Duration(minutes: 3)));
      expect(stale.measurementStatus, KingCoreTrafficRuntimeEngine.pending);
    });
  });
}
