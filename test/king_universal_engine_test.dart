import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/prefs_store.dart';
import 'package:king_vpn/main.dart';
import 'package:king_vpn/king_protocol_adapters.dart';

void main() {
  group('KING Universal Engine lifecycle', () {
    test('universal engine alone selects currently integrated protocol adapters', () {
      final selected = KingUniversalEngine.selectProtocolAdapters([
        KingProtocolAdapterId.wireGuard, KingProtocolAdapterId.xray,
        KingProtocolAdapterId.singBox, KingProtocolAdapterId.byeDpi,
      ]);
      expect(selected.map((item) => item.id), [KingProtocolAdapterId.xray]);
      expect(KingUniversalEngine.selectProtocolAdapters([KingProtocolAdapterId.wireGuard]), isEmpty);
    });

    test('protocol adapters are registered under the one universal owner', () {
      final adapters = KingUniversalEngine.snapshot()['protocolAdapters'] as Map;
      expect(adapters['lifecycleOwner'], 'king_universal');
      expect(adapters['independentEngineCount'], 0);
      expect(adapters['adapterCount'], 12);
      expect(adapters['catalogValid'], isTrue);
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
