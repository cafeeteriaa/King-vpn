import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  test('canonical KING VPN catalog contains 15 engines and HyperConnect is not #16', () {
    expect(KingVpnEngineCatalog.engineCount, 15);
    expect(KingVpnEngineCatalog.engineIds, hasLength(15));
    expect(KingVpnEngineCatalog.engineIds[13], 'adaptive_performance');
    expect(KingVpnEngineCatalog.engineIds[14], 'zero_leak_security');
    expect(KingVpnEngineCatalog.hyperConnectKind, 'cross_cutting_capability');
  });

  group('KING Adaptive Performance Engine (#14)', () {
    Server measured(String key, double speed, int ping, DateTime now) {
      final server = Server('vless://$key', key, '$key.example', 443)
        ..speed = speed
        ..ping = ping
        ..speedAt = now
        ..checkedAt = now;
      server.remember(speed);
      server.remember(speed);
      return server;
    }

    test('ranks fresh measured throughput ahead of slower standby', () {
      final now = DateTime.now();
      final slow = measured('slow', 1.0, 40, now);
      final fast = measured('fast', 4.0, 90, now);
      expect(
        KingAdaptivePerformanceEngine.score(fast, now: now),
        greaterThan(KingAdaptivePerformanceEngine.score(slow, now: now)),
      );
    });

    test('HyperConnect keeps at most two fresh speed-qualified standbys', () {
      final now = DateTime.now();
      final active = measured('active', 2.0, 50, now);
      final first = measured('first', 4.0, 80, now);
      final second = measured('second', 3.0, 70, now);
      final stale = measured('stale', 9.0, 5, now.subtract(const Duration(minutes: 20)));
      final pool = KingHyperConnect.standbyPool(
        [active, first, second, stale],
        active,
        now: now,
      );
      expect(pool, hasLength(2));
      expect(pool, contains(first));
      expect(pool, contains(second));
      expect(pool, isNot(contains(active)));
      expect(pool, isNot(contains(stale)));
    });

    test('requires sustained new samples before calling active speed degraded', () {
      final now = DateTime.now();
      final active = measured('degrade', 5.0, 40, now);
      expect(KingAdaptivePerformanceEngine.observeActiveSpeed(active, now: now), isFalse);
      active
        ..speed = 2.0
        ..speedAt = now.add(const Duration(seconds: 1))
        ..remember(2.0)
        ..remember(2.0);
      expect(
        KingAdaptivePerformanceEngine.observeActiveSpeed(
          active,
          now: now.add(const Duration(seconds: 1)),
        ),
        isFalse,
      );
      active.speedAt = now.add(const Duration(seconds: 2));
      expect(
        KingAdaptivePerformanceEngine.observeActiveSpeed(
          active,
          now: now.add(const Duration(seconds: 2)),
        ),
        isTrue,
      );
    });

    test('excludes duplicate instances of the active key from standby slots', () {
      final now = DateTime.now();
      final active = measured('same-key', 2.0, 40, now);
      final duplicateActive = measured('same-key', 5.0, 10, now);
      final standby = measured('standby-key', 3.0, 50, now);
      final pool = KingHyperConnect.standbyPool(
        [active, duplicateActive, standby],
        active,
        now: now,
      );
      expect(pool, hasLength(1));
      expect(pool.single.key, 'standby-key.example:443');
    });

    test('keeps ping-preflighted standbys when throughput is not yet known', () {
      final now = DateTime.now();
      final active = measured('active-ping', 1.0, 60, now);
      final pingOnly = Server('vless://ping-only', 'ping-only', 'ping-only.example', 443)
        ..ping = 75
        ..checkedAt = now;
      final pool = KingHyperConnect.standbyPool(
        [active, pingOnly],
        active,
        now: now,
      );
      expect(pool, hasLength(1));
      expect(pool.single, same(pingOnly));
      expect(KingAdaptivePerformanceEngine.hasFreshEvidence(pingOnly, now: now), isFalse);
    });

    test('excludes the active config by stable key, not object identity', () {
      final now = DateTime.now();
      final active = measured('same-config', 3.0, 40, now);
      final duplicateInstance = measured('same-config', 5.0, 35, now);
      final standby = measured('other-config', 4.0, 55, now);
      final pool = KingHyperConnect.standbyPool(
        [duplicateInstance, active, standby],
        active,
        now: now,
      );
      expect(pool, hasLength(1));
      expect(pool.single.key, 'other-config.example:443');
    });

    test('rolls back a materially slower replacement but tolerates small noise', () {
      final now = DateTime.now();
      final previous = measured('previous', 2.0, 60, now);
      final close = measured('close', 1.85, 65, now);
      final slow = measured('slow-replacement', 1.5, 50, now);
      expect(KingAdaptivePerformanceEngine.shouldKeepAfterSwitch(close, previous), isTrue);
      expect(KingAdaptivePerformanceEngine.shouldKeepAfterSwitch(slow, previous), isFalse);
      expect(
        KingAdaptivePerformanceEngine.shouldKeepAfterSwitch(
          close,
          previous,
          minimumRatio: 0.85,
        ),
        isTrue,
      );
    });

    test('clears path-specific speed, jitter and loss evidence after network change', () {
      final server = measured('network-change', 3.0, 40, DateTime.now());
      KingAdaptivePerformanceEngine.recordLatencySample(server, 40);
      KingAdaptivePerformanceEngine.recordLatencySample(server, null);
      expect(KingAdaptivePerformanceEngine.packetLossRatio(server), greaterThan(0));
      KingAdaptivePerformanceEngine.clearNetworkEvidence();
      expect(KingAdaptivePerformanceEngine.packetLossRatio(server), 0);
      expect(KingAdaptivePerformanceEngine.jitterMs(server), 0);
    });

    test('scores rolling jitter and packet loss as congestion penalties', () {
      final stable = measured('stable-rtt', 2.0, 100, DateTime.now());
      final unstable = measured('unstable-rtt', 2.0, 100, DateTime.now());
      for (final sample in [100, 105, 102, 106, 103, 105]) {
        KingAdaptivePerformanceEngine.recordLatencySample(stable, sample);
      }
      for (final sample in [100, 260, null, 250, null, 270]) {
        KingAdaptivePerformanceEngine.recordLatencySample(unstable, sample);
      }
      expect(KingAdaptivePerformanceEngine.jitterMs(unstable),
          greaterThan(KingAdaptivePerformanceEngine.jitterMs(stable)));
      expect(KingAdaptivePerformanceEngine.packetLossRatio(unstable), greaterThan(0.2));
      expect(KingAdaptivePerformanceEngine.score(stable),
          greaterThan(KingAdaptivePerformanceEngine.score(unstable)));
      expect(KingAdaptivePerformanceEngine.observeActiveDegradation(unstable), isTrue);
    });

    test('rejects stale or unmeasured standbys', () {
      final now = DateTime.now();
      final unknown = Server('vless://unknown', 'unknown', 'unknown.example', 443)
        ..ping = 20
        ..checkedAt = now;
      expect(KingAdaptivePerformanceEngine.hasFreshEvidence(unknown, now: now), isFalse);
    });
  });

  group('KING Zero-Leak Security Engine (#15)', () {
    test('requires both IPv4 and IPv6 default routes', () {
      expect(
        KingZeroLeakSecurityEngine.routePolicySatisfied(
          ipv4DefaultRouteInstalled: true,
          ipv6DefaultRouteInstalled: true,
        ),
        isTrue,
      );
      expect(
        KingZeroLeakSecurityEngine.routePolicySatisfied(
          ipv4DefaultRouteInstalled: true,
          ipv6DefaultRouteInstalled: false,
        ),
        isFalse,
      );
      expect(
        KingZeroLeakSecurityEngine.routePolicySatisfied(
          ipv4DefaultRouteInstalled: false,
          ipv6DefaultRouteInstalled: true,
        ),
        isFalse,
      );
    });
  });
}
