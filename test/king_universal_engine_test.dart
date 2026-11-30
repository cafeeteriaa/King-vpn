import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/prefs_store.dart';
import 'package:king_vpn/main.dart';
import 'package:king_vpn/king_protocol_adapters.dart';

class _FakeConnectionAdapter implements KingConnectionAdapter {
  _FakeConnectionAdapter({
    required this.id,
    this.available = true,
    this.started = true,
    this.trafficVerified = false,
    this.verifyResult = false,
    this.connectError,
    this.disconnectError,
  });
  @override
  final String id;
  @override
  final bool available;
  final bool started;
  final bool trafficVerified;
  bool verifyResult;
  final Object? connectError;
  Object? disconnectError;
  Completer<void>? pendingDisconnect;
  Completer<bool>? pendingVerify;
  Completer<void>? verifyStarted;
  int connectCalls = 0;
  int verifyCalls = 0;
  int disconnectCalls = 0;
  Completer<KingEngineConnectResult>? pendingConnect;

  @override
  Future<KingEngineConnectResult> connect() async {
    connectCalls++;
    if (connectError != null) throw connectError!;
    final pending = pendingConnect;
    if (pending != null) return pending.future;
    return KingEngineConnectResult(
      started: started,
      trafficVerified: trafficVerified,
      detail: 'fake-adapter',
    );
  }
  @override
  Future<bool> verifyTraffic() async {
    verifyCalls++;
    final startedSignal = verifyStarted;
    if (startedSignal != null && !startedSignal.isCompleted) startedSignal.complete();
    final pending = pendingVerify;
    if (pending != null) return pending.future;
    return verifyResult;
  }
  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    final pending = pendingDisconnect;
    if (pending != null) await pending.future;
    if (disconnectError != null) throw disconnectError!;
  }
}

void main() {
  group('KING Universal Engine lifecycle', () {
    test('capability registry rejects malformed descriptors and duplicate identities', () {
      expect(KingCapabilityRegistry.validate(), isEmpty);
      final snapshot = KingCapabilityRegistry.snapshot();
      expect(snapshot['lifecycleOwner'], KingUniversalEngine.id);
      expect(snapshot['independentEngineCount'], 0);
      expect(snapshot['catalogValid'], isTrue);
      expect(snapshot['count'], 150);
    });

    test('global mode ranks by RTT-weighted speed policy while Net Melli retains adaptive reliability policy', () {
      final now = DateTime.utc(2026, 11, 29, 9);
      final lowLatency = Server('vless://low', 'low-latency', 'low.example', 443)
        ..ping = 10
        ..checkedAt = now
        ..speedAt = now
        ..speed = 10
        ..speedHist.addAll([10, 10]);
      final highThroughput = Server('vless://fast', 'high-throughput', 'fast.example', 443)
        ..ping = 150
        ..checkedAt = now
        ..speedAt = now
        ..speed = 100
        ..speedHist.addAll([100, 100]);
      final servers = [highThroughput, lowLatency];
      final global = KingUniversalEngine.rankServersForPolicy(
        servers, globalSpeedMode: true, now: now);
      final domestic = KingUniversalEngine.rankServersForPolicy(
        servers, globalSpeedMode: false, now: now);
      expect(global.first, same(lowLatency));
      expect(domestic.first, same(highThroughput));
    });
    test('universal engine alone selects currently integrated protocol adapters', () {
      final selected = KingUniversalEngine.selectProtocolAdapters([
        KingProtocolAdapterId.wireGuard, KingProtocolAdapterId.xray,
        KingProtocolAdapterId.singBox, KingProtocolAdapterId.byeDpi,
      ]);
      expect(selected.map((item) => item.id), [KingProtocolAdapterId.xray]);
      expect(KingProtocolAdapterCatalog.validate(), isEmpty);
      expect(KingUniversalEngine.selectProtocolAdapters([KingProtocolAdapterId.wireGuard]), isEmpty);
    });

    test('protocol adapters are registered under the one universal owner', () {
      final adapters = KingUniversalEngine.snapshot()['protocolAdapters'] as Map;
      expect(adapters['lifecycleOwner'], 'king_universal');
      expect(adapters['independentEngineCount'], 0);
      expect(adapters['adapterCount'], 11);
      expect(adapters['catalogValid'], isTrue);
    });
    test('protocol connection becomes active only after verified tunnel traffic', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        started: true,
        trafficVerified: false,
        verifyResult: true,
      );
      final result = await KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      expect(result.connected, isTrue);
      expect(result.engine, KingProtocolAdapterId.xray);
      expect(adapter.verifyCalls, 1);
      expect(adapter.disconnectCalls, 0);
      final protocolState = KingUniversalEngine.snapshot()['protocolConnection'] as Map;
      expect(protocolState['activeAdapterId'], KingProtocolAdapterId.xray);
      expect(protocolState['connectInFlight'], isFalse);
      final alreadyActive = await KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      expect(alreadyActive.detail, contains('health reverified'));
      expect(adapter.verifyCalls, 2);
      expect(adapter.connectCalls, 1);
      await KingUniversalEngine.disconnectProtocolAdapter();
      expect(adapter.disconnectCalls, 1);
    });

    test('explicit replacement tears down a healthy active core before starting the new config', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final active = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        started: true,
        trafficVerified: true,
        verifyResult: true,
      );
      final first = await KingUniversalEngine.connectProtocolAdapters(adapters: [active]);
      expect(first.connected, isTrue);

      final replacement = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        started: true,
        trafficVerified: true,
        verifyResult: true,
      );
      final next = await KingUniversalEngine.connectProtocolAdapters(
        adapters: [replacement],
        replaceActive: true,
      );
      expect(next.connected, isTrue);
      expect(active.verifyCalls, 1);
      expect(active.disconnectCalls, 1);
      expect(replacement.connectCalls, 1);
      final state =
          KingUniversalEngine.snapshot()['protocolConnection'] as Map<String, Object?>;
      expect(state['activeAdapterId'], KingProtocolAdapterId.xray);
      await KingUniversalEngine.disconnectProtocolAdapter();
    });

    test('duplicate connect does not retain an active core after traffic health fails', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        started: true,
        trafficVerified: true,
        verifyResult: true,
      );
      final first = await KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      expect(first.connected, isTrue);
      adapter.verifyResult = false;

      // Empty replacement set isolates the active-health decision: a stale
      // active adapter must be torn down, never returned as still connected.
      final second = await KingUniversalEngine.connectProtocolAdapters(adapters: const []);
      expect(second.connected, isFalse);
      expect(second.engine, isNull);
      expect(adapter.disconnectCalls, 1);
      final state = KingUniversalEngine.snapshot()['protocolConnection'] as Map;
      expect(state['activeAdapterId'], isNull);
      await KingUniversalEngine.disconnectProtocolAdapter();
    });

    test('disconnect waits for an in-flight active tunnel health probe before teardown', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray, trafficVerified: true, verifyResult: true,
      );
      expect((await KingUniversalEngine.connectProtocolAdapters(adapters: [adapter])).connected, isTrue);
      final releaseProbe = Completer<bool>();
      adapter.pendingVerify = releaseProbe;
      final probeStarted = Completer<void>();
      adapter.verifyStarted = probeStarted;
      final healthCheck = KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      await probeStarted.future;
      final disconnect = KingUniversalEngine.disconnectProtocolAdapter();
      await Future<void>.delayed(Duration.zero);
      expect(adapter.disconnectCalls, 0,
          reason: 'native teardown must wait until the active tunnel health probe unwinds');
      releaseProbe.complete(true);
      final healthResult = await healthCheck;
      await disconnect;
      expect(healthResult.connected, isFalse);
      expect(healthResult.detail, 'cancelled');
      expect(adapter.disconnectCalls, 1);
    });

    test('protocol adapter without verified traffic is torn down and rejected', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        started: true,
        trafficVerified: false,
        verifyResult: false,
      );
      final result = await KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      expect(result.connected, isFalse);
      expect(result.detail, contains('no engine produced verified tunnel traffic'));
      expect(adapter.verifyCalls, 1);
      expect(adapter.disconnectCalls, 1);
    });

    test('unavailable and unintegrated adapters are never invoked', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final xray = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray, available: false);
      final singBox = _FakeConnectionAdapter(id: KingProtocolAdapterId.singBox);
      final result = await KingUniversalEngine.connectProtocolAdapters(adapters: [xray, singBox]);
      expect(result.connected, isFalse);
      expect(xray.connectCalls, 0);
      expect(singBox.connectCalls, 0);
    });

    test('cancellation fences a pending protocol connect and tears it down', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      final pending = Completer<KingEngineConnectResult>();
      adapter.pendingConnect = pending;
      final connect = KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      while (adapter.connectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      KingUniversalEngine.cancelRun();
      pending.complete(const KingEngineConnectResult(
        started: true, trafficVerified: true,
      ));
      final result = await connect;
      expect(result.connected, isFalse);
      expect(result.detail, 'cancelled');
      expect(adapter.disconnectCalls, 1);
    });

    test('replacement connect waits for cancelled core teardown before starting', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final first = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      final pending = Completer<KingEngineConnectResult>();
      first.pendingConnect = pending;
      final firstConnect = KingUniversalEngine.connectProtocolAdapters(adapters: [first]);
      while (first.connectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }

      KingUniversalEngine.cancelRun();
      final replacement = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray, verifyResult: true,
      );
      final replacementConnect = KingUniversalEngine.connectProtocolAdapters(
        adapters: [replacement],
      );
      await Future<void>.delayed(Duration.zero);
      expect(replacement.connectCalls, 0,
          reason: 'replacement must wait while the prior native core is unresolved');

      pending.complete(const KingEngineConnectResult(
        started: true, trafficVerified: true,
      ));
      final cancelled = await firstConnect;
      expect(cancelled.connected, isFalse);
      expect(first.disconnectCalls, 1);
      final recovered = await replacementConnect;
      expect(recovered.connected, isTrue);
      expect(replacement.connectCalls, 1);
      await KingUniversalEngine.disconnectProtocolAdapter();
    });

    test('explicit disconnect cancels a queued replacement behind a stale flight', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final first = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      final pending = Completer<KingEngineConnectResult>();
      first.pendingConnect = pending;
      final firstConnect = KingUniversalEngine.connectProtocolAdapters(adapters: [first]);
      while (first.connectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }

      KingUniversalEngine.cancelRun();
      final replacement = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      final queued = KingUniversalEngine.connectProtocolAdapters(adapters: [replacement]);
      final disconnect = KingUniversalEngine.disconnectProtocolAdapter();
      pending.complete(const KingEngineConnectResult(
        started: true, trafficVerified: true,
      ));

      final firstResult = await firstConnect;
      final queuedResult = await queued;
      await disconnect;
      expect(firstResult.connected, isFalse);
      expect(queuedResult.connected, isFalse);
      expect(queuedResult.detail, 'cancelled');
      expect(replacement.connectCalls, 0);
      expect(first.disconnectCalls, 1);
    });

    test('explicit disconnect waits for pending startup and avoids duplicate teardown', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      final pending = Completer<KingEngineConnectResult>();
      adapter.pendingConnect = pending;
      final connect = KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      while (adapter.connectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      final disconnect = KingUniversalEngine.disconnectProtocolAdapter();
      pending.complete(const KingEngineConnectResult(
        started: true, trafficVerified: true,
      ));
      final result = await connect;
      await disconnect;
      expect(result.connected, isFalse);
      expect(result.detail, 'cancelled');
      expect(adapter.disconnectCalls, 1);
    });

    test('concurrent disconnect waits for the in-flight native teardown barrier', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        trafficVerified: true,
        verifyResult: true,
      );
      final connected = await KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      expect(connected.connected, isTrue);

      final releaseTeardown = Completer<void>();
      adapter.pendingDisconnect = releaseTeardown;
      var secondDisconnectFinished = false;
      final firstDisconnect = KingUniversalEngine.disconnectProtocolAdapter();
      while (adapter.disconnectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      final secondDisconnect = KingUniversalEngine.disconnectProtocolAdapter().then((_) {
        secondDisconnectFinished = true;
      });
      await Future<void>.delayed(Duration.zero);
      expect(secondDisconnectFinished, isFalse,
          reason: 'a concurrent disconnect must not report completion before native TUN teardown');
      releaseTeardown.complete();
      await Future.wait([firstDisconnect, secondDisconnect]);
      expect(secondDisconnectFinished, isTrue);
      expect(adapter.disconnectCalls, 1);
    });

    test('connect requested during shutdown waits for teardown before restarting', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final active = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray, trafficVerified: true, verifyResult: true,
      );
      expect((await KingUniversalEngine.connectProtocolAdapters(adapters: [active])).connected, isTrue);
      final releaseTeardown = Completer<void>();
      active.pendingDisconnect = releaseTeardown;
      final disconnect = KingUniversalEngine.disconnectProtocolAdapter();
      while (active.disconnectCalls == 0) { await Future<void>.delayed(Duration.zero); }
      final replacement = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray, trafficVerified: true, verifyResult: true,
      );
      final reconnect = KingUniversalEngine.connectProtocolAdapters(adapters: [replacement]);
      await Future<void>.delayed(Duration.zero);
      expect(replacement.connectCalls, 0,
          reason: 'a new core must not start while the previous TUN teardown is pending');
      releaseTeardown.complete();
      await disconnect;
      final result = await reconnect;
      expect(result.connected, isTrue);
      expect(replacement.connectCalls, 1);
      await KingUniversalEngine.disconnectProtocolAdapter();
    });

    test('duplicate protocol adapter identifiers are rejected before connection', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final first = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      final second = _FakeConnectionAdapter(id: KingProtocolAdapterId.xray);
      expect(
        () => KingUniversalEngine.connectProtocolAdapters(adapters: [first, second]),
        throwsArgumentError,
      );
      expect(first.connectCalls, 0);
      expect(second.connectCalls, 0);
    });

    test('failed stale-start teardown blocks failover and remains observable', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final pending = Completer<KingEngineConnectResult>();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        disconnectError: StateError('native stop failed'),
      )..pendingConnect = pending;
      final connect = KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      while (adapter.connectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      KingUniversalEngine.cancelRun();
      pending.complete(const KingEngineConnectResult(
        started: true, trafficVerified: true,
      ));
      final result = await connect;
      expect(result.connected, isFalse);
      expect(result.detail, contains('teardown failed'));
      final state = KingUniversalEngine.snapshot()['protocolConnection'] as Map;
      expect(state['teardownFailed'], isTrue);
      expect(state['teardownFailedAdapterIds'], [KingProtocolAdapterId.xray]);
      expect((state['teardownFailureKinds'] as Map)[KingProtocolAdapterId.xray], 'StateError');
      final blocked = await KingUniversalEngine.connectProtocolAdapters(
        adapters: [_FakeConnectionAdapter(id: KingProtocolAdapterId.xray)],
      );
      expect(blocked.connected, isFalse);
      expect(blocked.detail, contains('teardown failed'));
      adapter.disconnectError = null;
      await KingUniversalEngine.disconnectProtocolAdapter();
    });

    test('explicit disconnect retries the exact failed adapter teardown', () async {
      await KingUniversalEngine.disconnectProtocolAdapter();
      final pending = Completer<KingEngineConnectResult>();
      final adapter = _FakeConnectionAdapter(
        id: KingProtocolAdapterId.xray,
        disconnectError: StateError('first stop failed'),
      )..pendingConnect = pending;
      final connect = KingUniversalEngine.connectProtocolAdapters(adapters: [adapter]);
      while (adapter.connectCalls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      KingUniversalEngine.cancelRun();
      pending.complete(const KingEngineConnectResult(
        started: true, trafficVerified: true,
      ));
      await connect;
      expect((KingUniversalEngine.snapshot()['protocolConnection'] as Map)['teardownFailed'], isTrue);
      adapter.disconnectError = null;
      await KingUniversalEngine.disconnectProtocolAdapter();
      final state = KingUniversalEngine.snapshot()['protocolConnection'] as Map;
      expect(state['teardownFailed'], isFalse);
      expect(state['teardownFailedAdapterIds'], isEmpty);
      expect(state['teardownFailureKinds'], isEmpty);
      expect(adapter.disconnectCalls, 2);
    });

    test('shared capability scheduler coalesces work and serializes stale replacement', () async {
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();
      var calls = 0;
      Future<int> work(int generation) async {
        calls++;
        if (calls == 1) { firstStarted.complete(); await releaseFirst.future; }
        return generation;
      }
      final first = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'test_serial_flight', scope: 'test_serial_flight', run: work,
      );
      await firstStarted.future;
      final joined = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'test_serial_flight', scope: 'test_serial_flight', run: work,
      );
      expect(identical(first, joined), isTrue);
      KingUniversalEngine.cancelCapabilityRun('test_serial_flight');
      final replacement = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'test_serial_flight', scope: 'test_serial_flight', run: work,
      );
      expect(calls, 1);
      releaseFirst.complete();
      final firstGeneration = await first;
      final replacementGeneration = await replacement;
      expect(replacementGeneration, greaterThan(firstGeneration));
      expect(calls, 2);
      expect(KingUniversalEngine.hasCapabilityFlight('test_serial_flight'), isFalse);
    });

    test('queued capability work is cancelled before it can start', () async {
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();
      var calls = 0;
      final first = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'queued_cancel_flight',
        scope: 'queued_cancel_first',
        run: (_) async {
          calls++;
          firstStarted.complete();
          await releaseFirst.future;
          return 1;
        },
      );
      await firstStarted.future;

      final queued = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'queued_cancel_flight',
        scope: 'queued_cancel_second',
        run: (_) async {
          calls++;
          return 2;
        },
      );
      expect(KingUniversalEngine.hasCapabilityFlight('queued_cancel_flight'), isTrue);
      KingUniversalEngine.cancelCapabilityRun('queued_cancel_second');
      releaseFirst.complete();

      expect(await first, 1);
      await expectLater(queued, throwsStateError);
      expect(calls, 1,
          reason: 'cancelled queued work must never invoke its handler');
      expect(KingUniversalEngine.hasCapabilityFlight('queued_cancel_flight'), isFalse);
    });

    test('same-scope queued callers coalesce and connection boundaries invalidate them', () async {
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();
      var calls = 0;
      final first = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'queued_coalesce_flight',
        scope: 'queued_coalesce_first',
        run: (_) async {
          firstStarted.complete();
          await releaseFirst.future;
          return 10;
        },
      );
      await firstStarted.future;

      Future<int> queuedWork(int generation) async {
        calls++;
        return generation;
      }
      final queued = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'queued_coalesce_flight',
        scope: 'queued_coalesce_target',
        run: queuedWork,
      );
      final joined = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'queued_coalesce_flight',
        scope: 'queued_coalesce_target',
        run: queuedWork,
      );
      expect(identical(queued, joined), isTrue);

      KingUniversalEngine.beginRun();
      releaseFirst.complete();
      await first;
      await expectLater(queued, throwsStateError);
      expect(calls, 0,
          reason: 'a connection boundary must invalidate queued generations');
      expect(KingUniversalEngine.hasCapabilityFlight('queued_coalesce_flight'), isFalse);
    });

    test('a shared flight key cannot be joined with a different result type', () async {
      final started = Completer<void>();
      final release = Completer<int>();
      final active = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'typed_flight_guard',
        scope: 'typed_flight_guard',
        run: (_) {
          started.complete();
          return release.future;
        },
      );
      await started.future;
      expect(
        () => KingUniversalEngine.runCapabilityFlight<String>(
          key: 'typed_flight_guard',
          scope: 'typed_flight_guard',
          run: (_) async => 'wrong-type',
        ),
        throwsStateError,
      );
      release.complete(7);
      expect(await active, 7);
      expect(KingUniversalEngine.hasCapabilityFlight('typed_flight_guard'), isFalse);
    });

    test('synchronous adapter exceptions use tracked cleanup and permit recovery', () async {
      final failed = KingUniversalEngine.runCapabilityFlight<int>(
        key: 'sync_failure_cleanup',
        scope: 'sync_failure_cleanup',
        run: (_) => throw StateError('synchronous adapter failure'),
      );
      await expectLater(failed, throwsStateError);
      expect(KingUniversalEngine.hasCapabilityFlight('sync_failure_cleanup'), isFalse);

      final recovered = await KingUniversalEngine.runCapabilityFlight<int>(
        key: 'sync_failure_cleanup',
        scope: 'sync_failure_cleanup',
        run: (_) async => 42,
      );
      expect(recovered, 42);
      expect(KingUniversalEngine.hasCapabilityFlight('sync_failure_cleanup'), isFalse);
    });

    test('capability task generations are owned by the universal lifecycle', () {
      final first = KingUniversalEngine.beginCapabilityRun(KingUniversalEngine.netMelliScanScope);
      expect(KingUniversalEngine.isCapabilityRunCurrent(KingUniversalEngine.netMelliScanScope, first), isTrue);
      final second = KingUniversalEngine.beginCapabilityRun(KingUniversalEngine.netMelliScanScope);
      expect(KingUniversalEngine.isCapabilityRunCurrent(KingUniversalEngine.netMelliScanScope, first), isFalse);
      expect(KingUniversalEngine.isCapabilityRunCurrent(KingUniversalEngine.netMelliScanScope, second), isTrue);
      KingUniversalEngine.beginRun();
      expect(KingUniversalEngine.isCapabilityRunCurrent(KingUniversalEngine.netMelliScanScope, second), isFalse);
    });
    test('connection boundaries invalidate every registered capability scope', () {
      final scanner = KingUniversalEngine.beginCapabilityRun('net_melli_scan');
      final dns = KingUniversalEngine.beginCapabilityRun('dns_recovery');
      final route = KingUniversalEngine.beginCapabilityRun('route_recovery');
      final connection = KingUniversalEngine.beginRun();
      expect(KingUniversalEngine.isCurrent(connection), isTrue);
      expect(KingUniversalEngine.isCapabilityRunCurrent('net_melli_scan', scanner), isFalse);
      expect(KingUniversalEngine.isCapabilityRunCurrent('dns_recovery', dns), isFalse);
      expect(KingUniversalEngine.isCapabilityRunCurrent('route_recovery', route), isFalse);
    });

    test('explicit cancellation invalidates every registered capability scope', () {
      final dns = KingUniversalEngine.beginCapabilityRun('dns_recovery');
      final route = KingUniversalEngine.beginCapabilityRun('route_recovery');
      KingUniversalEngine.cancelRun();
      expect(KingUniversalEngine.isCapabilityRunCurrent('dns_recovery', dns), isFalse);
      expect(KingUniversalEngine.isCapabilityRunCurrent('route_recovery', route), isFalse);
    });

    test('a new connection invalidates stale async generations', () {
      final first = KingUniversalEngine.beginRun();
      expect(KingUniversalEngine.isCurrent(first), isTrue);
      final second = KingUniversalEngine.beginRun();
      expect(KingUniversalEngine.isCurrent(first), isFalse);
      expect(KingUniversalEngine.isCurrent(second), isTrue);
      KingUniversalEngine.cancelRun();
      expect(KingUniversalEngine.isCurrent(second), isFalse);
    });

    test('legacy connection paths join the current single lifecycle', () {
      KingUniversalEngine.cancelRun();
      final first = KingUniversalEngine.ensureRun();
      expect(KingUniversalEngine.ensureRun(), first);
      KingUniversalEngine.completeRun(first);
      final next = KingUniversalEngine.ensureRun();
      expect(next, isNot(first));
    });

    test('shared worker cap never exceeds the resource budget or user request', () {
      expect(KingUniversalEngine.capWorkerRequest(16, 3), 3);
      expect(KingUniversalEngine.capWorkerRequest(1, 3), 1);
      expect(KingUniversalEngine.capWorkerRequest(16, 1), 1);
      expect(KingUniversalEngine.capWorkerRequest(0, 3), 1);
    });

    test('worker budget is bounded for low-memory and multicore devices', () {
      expect(KingUniversalEngine.workerBudget(processors: 8, memoryClassMb: 96), 1);
      expect(KingUniversalEngine.workerBudget(processors: 8, memoryClassMb: 192), 2);
      expect(KingUniversalEngine.workerBudget(processors: 2, memoryClassMb: 512), 2);
      expect(KingUniversalEngine.workerBudget(processors: 8, memoryClassMb: 512), 3);
      expect(KingUniversalEngine.workerBudget(
        processors: 8, memoryClassMb: 512, batteryPercent: 12,
      ), 1);
      expect(KingUniversalEngine.workerBudget(
        processors: 8, memoryClassMb: 512, thermalRestricted: true,
      ), 1);
      expect(KingUniversalEngine.workerBudget(
        processors: 8, memoryClassMb: 512, metered: true,
      ), 1);
      expect(KingUniversalEngine.workerBudget(
        processors: 8, memoryClassMb: 512, metered: true,
        userAllowedMeteredScan: true,
      ), 3);
      expect(KingUniversalEngine.resourceBudget(
        processors: 8, memoryClassMb: 512, metered: true,
        userAllowedMeteredScan: true,
      ).allowBackgroundScan, isTrue);
      expect(KingUniversalEngine.resourceBudget(
        processors: 8, memoryClassMb: 512, metered: true,
        userAllowedMeteredScan: true, thermalRestricted: true,
      ).allowBackgroundScan, isFalse,
          reason: 'metered consent must never override thermal safety');
      expect(KingUniversalEngine.resourceBudget(
        processors: 8, memoryClassMb: 512, metered: true,
        userAllowedMeteredScan: true, batteryPercent: 5,
      ).allowBackgroundScan, isFalse,
          reason: 'metered consent must never override low-battery safety');
    });

    test('device resource telemetry is validated and normalized before policy use', () {
      final snapshot = KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
        'memoryClassMb': 512,
        'availableMemoryMb': 900,
        'heapHeadroomMb': 300,
        'batteryPercent': 7,
        'thermalRestricted': true,
        'metered': true,
      });
      expect(snapshot, isNotNull);
      expect(snapshot!.batteryPercent, 7);
      expect(snapshot.thermalRestricted, isTrue);
      expect(snapshot.metered, isTrue);
      expect(KingUniversalEngine.workerBudget(
        processors: 8,
        memoryClassMb: snapshot.memoryClassMb,
        availableMemoryMb: snapshot.availableMemoryMb,
        heapHeadroomMb: snapshot.heapHeadroomMb,
        batteryPercent: snapshot.batteryPercent,
        thermalRestricted: snapshot.thermalRestricted,
        metered: snapshot.metered,
      ), 1);
    });

    test('invalid device heap limits are ignored and missing optional signals are safe', () {
      expect(KingDeviceResourceSnapshot.tryParse(null), isNull);
      expect(KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
        'memoryClassMb': 0,
      }), isNull);
      final snapshot = KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
        'memoryClassMb': 256,
        'availableMemoryMb': -10,
        'heapHeadroomMb': -1,
        'batteryPercent': 140,
      });
      expect(snapshot, isNotNull);
      expect(snapshot!.availableMemoryMb, 0);
      expect(snapshot.heapHeadroomMb, 1);
      expect(snapshot.batteryPercent, 100);
      expect(snapshot.thermalRestricted, isTrue);
      expect(snapshot.metered, isTrue);
      expect(KingUniversalEngine.resourceBudget(
        processors: 8,
        memoryClassMb: snapshot.memoryClassMb,
        availableMemoryMb: snapshot.availableMemoryMb,
        heapHeadroomMb: snapshot.heapHeadroomMb,
        batteryPercent: snapshot.batteryPercent,
        thermalRestricted: snapshot.thermalRestricted,
        metered: snapshot.metered,
      ).allowBackgroundScan, isFalse,
          reason: 'missing thermal and network signals must not authorize background scans');
    });

    test('malformed and non-finite Android resource telemetry cannot crash parsing', () {
      expect(KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
        'memoryClassMb': '512',
      }), isNull);
      final snapshot = KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
        'memoryClassMb': 512,
        'availableMemoryMb': 'unknown',
        'heapHeadroomMb': double.nan,
        'batteryPercent': double.infinity,
      });
      expect(snapshot, isNotNull);
      expect(snapshot!.availableMemoryMb, 0);
      expect(snapshot.heapHeadroomMb, 1);
      expect(snapshot.batteryPercent, 0);
      expect(snapshot.thermalRestricted, isTrue);
      expect(snapshot.metered, isTrue);
    });

    test('fractional resource telemetry is rejected instead of truncated', () {
      expect(
        KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
          'memoryClassMb': 512.5,
        }),
        isNull,
      );
      expect(
        KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
          'memoryClassMb': 512,
          'availableMemoryMb': 1e300,
        })!.availableMemoryMb,
        0,
      );

      final snapshot = KingDeviceResourceSnapshot.tryParse(<String, dynamic>{
        'memoryClassMb': 512,
        'availableMemoryMb': 900.5,
        'heapHeadroomMb': 300.5,
        'batteryPercent': 87.5,
        'thermalRestricted': false,
        'metered': false,
      });
      expect(snapshot, isNotNull);
      expect(snapshot!.availableMemoryMb, 0);
      expect(snapshot.heapHeadroomMb, 1);
      expect(snapshot.batteryPercent, 0);
      expect(snapshot.thermalRestricted, isFalse);
      expect(snapshot.metered, isFalse);
    });

    test('scanner worker fan-out stays within the shared safe budget', () {
      expect(natAdaptiveWorkers(), inInclusiveRange(1, 3));
    });

    test('server ranking deduplicates stable keys and preserves active first', () {
      final active = Server('vless://active', 'active', 'active.example', 443);
      final duplicate = Server('vless://active', 'active duplicate', 'active.example', 443);
      final other = Server('vless://other', 'other', 'other.example', 443);
      final ranked = KingUniversalEngine.rankServers(
        [other, duplicate, active],
        active: active,
      );
      expect(ranked, hasLength(2));
      expect(ranked.first, same(active));
      expect(ranked.map((server) => server.key).toSet(), {active.key, other.key});
    });

    test('universal engine excludes quarantined servers from trust-aware ranking', () async {
      SharedPreferences.setMockInitialValues(<String, dynamic>{});
      final active = Server('vless://active@example.com:443', 'active', 'active.example', 443);
      final blocked = Server('vless://blocked@example.com:443', 'blocked', 'blocked.example', 443);
      final repository = await KingUniversalEngine.trustRepository;
      final blockedKey = KingUniversalEngine.serverTrustKey(blocked);
      expect(await KingUniversalEngine.recordServerOutcome(
        blocked, realTunnelTrafficVerified: false, success: false,
      ), isFalse);
      expect((repository.ledger.toPersistedMap()['failures'] as Map).containsKey(blockedKey), isFalse);
      expect(await KingUniversalEngine.recordServerOutcome(
        blocked, realTunnelTrafficVerified: true, success: false,
      ), isTrue);
      expect((repository.ledger.toPersistedMap()['failures'] as Map)[blockedKey], 1);
      expect(await KingUniversalEngine.recordServerOutcome(
        blocked, realTunnelTrafficVerified: true, success: true,
      ), isTrue);
      expect((repository.ledger.toPersistedMap()['failures'] as Map).containsKey(blockedKey), isFalse);
      await repository.revoke(blockedKey);
      final ranked = await KingUniversalEngine.rankTrustedServers(
        [blocked, active],
        active: blocked,
      );
      expect(ranked, hasLength(1));
      expect(ranked.single, same(active));

      final explicitChoice = await KingUniversalEngine.rankTrustedServers(
        [blocked, active],
        alwaysAllowServerKeys: [blocked.key],
      );
      expect(explicitChoice, hasLength(2));
    });

    test('preserves different protocol configs that share one host and port', () {
      final vless = Server(
        'vless://user-a@shared.example:443?security=tls',
        'VLESS',
        'shared.example',
        443,
      );
      final trojan = Server(
        'trojan://user-b@shared.example:443?sni=shared.example',
        'Trojan',
        'shared.example',
        443,
      );
      final ranked = KingUniversalEngine.rankServers([vless, trojan]);
      expect(vless.key, trojan.key);
      expect(ranked, hasLength(2));
      expect(ranked.map((server) => server.link).toSet(), {
        vless.link,
        trojan.link,
      });
    });

    test('zero-leak policy requires both address-family default routes', () {
      expect(KingUniversalEngine.zeroLeakRoutesReady(
        ipv4DefaultRouteInstalled: true,
        ipv6DefaultRouteInstalled: true,
      ), isTrue);
      expect(KingUniversalEngine.zeroLeakRoutesReady(
        ipv4DefaultRouteInstalled: true,
        ipv6DefaultRouteInstalled: false,
      ), isFalse);
    });
  });
}
