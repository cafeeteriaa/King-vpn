import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  test('KING VPN exposes one engine with the expanded capability registry', () {
    expect(KingUniversalEngine.engineCount, 1);
    expect(KingUniversalEngine.engineIds, ['king_universal']);
    expect(KingUniversalEngine.capabilityIds.length, greaterThanOrEqualTo(130));
    expect(KingCapabilityRegistry.validate(), isEmpty);
    expect(KingUniversalEngine.capabilityIds, containsAll([
      'connection_orchestrator', 'network_intelligence', 'discovery',
      'threat_model_analyzer',
      'vpn_exit_trust_analyzer',
      'malicious_server_detector',
      'trust_revocation_manager',
      'untrusted_config_sandbox',
      'parser_fuzz_guard',
      'import_permission_firewall',
      'secret_exposure_guard',
      'local_ipc_authentication',
      'crash_safe_state_recovery',
      'open_proxy_abuse_guard',
      'lan_access_control',
      'server_quarantine',
      'source_poisoning_detector',
      'emergency_connectivity_policy',
      'safe_disconnect_controller',
      'diagnostics_export_redactor',
      'metered_network_guard',
      'roaming_cost_guard',
      'device_capability_negotiator',
      'profile_migration_engine',
      'remote_revocation_policy',
      'release_health_gate',
      'backward_compatibility_guard',
      'active_probe_risk_assessor',
      'traffic_fingerprint_assessor',
      'protocol_detection_confidence',
      'blocking_pattern_correlator',
      'privacy_control_center',
      'connection_explanation',
      'expert_override_audit',
      'multi_profile_isolation',
      'owner_admin_user_rbac',
      'property_based_test_suite',
      'config_parser_fuzzing',
      'differential_core_testing',
      'network_fault_injection',
      'canary_release_controller',
      'sbom_provenance_verifier',
      'reproducible_build_gate',
      'consent_telemetry_policy',
      'android_lifecycle_guard',
      'always_on_lockdown_coordinator',
      'multi_user_profile_guard',
      'configuration_transaction_store',
      'control_data_plane_boundary',
      'policy_decision_audit',
      'failure_mode_risk_matrix',
      'network_environment_simulator',
      'scanner', 'compatibility', 'real_traffic_validator',
      'config_intelligence', 'network_identity', 'dpi_traffic_transformation',
      'capability_orchestrator', 'multi_capability_connector',
      'ai_repair_optimization', 'resource_health_manager',
      'adaptive_performance', 'global_speed_scanner', 'zero_leak_security',
    ]));
    expect(KingUniversalEngine.hyperConnectKind, 'shared_capability');
    expect(KingUniversalEngine.snapshot()['engineCount'], 1);
  });

  group('KING Universal Engine capability runtime', () {
    tearDown(() {
      KingUniversalEngine.cancelCapabilityExecution(
        capabilityId: 'connection_orchestrator',
        scope: 'runtime-test',
      );
      KingUniversalEngine.unregisterCapabilityHandler('connection_orchestrator');
      KingUniversalEngine.unregisterCapabilityHandler('global_speed_scanner');
    });

    test('executes a registered capability through one shared flight', () async {
      final gate = Completer<Object?>();
      var invocations = 0;
      KingUniversalEngine.registerCapabilityHandler(
        'connection_orchestrator',
        (input, generation) {
          expect(input, {'route': 'global'});
          invocations++;
          expect(
            KingUniversalEngine.isCapabilityRunCurrent(
              'capability:connection_orchestrator:runtime-test',
              generation,
            ),
            isTrue,
          );
          return gate.future;
        },
      );
      final first = KingUniversalEngine.executeCapability<Object?>(
        capabilityId: 'connection_orchestrator',
        scope: 'runtime-test',
        input: {'route': 'global'},
      );
      final second = KingUniversalEngine.executeCapability<Object?>(
        capabilityId: 'connection_orchestrator',
        scope: 'runtime-test',
        input: {'route': 'global'},
      );
      expect(invocations, 1);
      expect(
        KingUniversalEngine.capabilityRuntimeStatus('connection_orchestrator')['inFlight'],
        isTrue,
      );
      gate.complete('shared-result');
      expect(await first, 'shared-result');
      expect(await second, 'shared-result');
      expect(invocations, 1);
      expect(
        KingUniversalEngine.capabilityRuntimeStatus('connection_orchestrator')['inFlight'],
        isFalse,
      );
    });

    test('catalog presence is not mistaken for an executable implementation', () {
      expect(
        KingUniversalEngine.capabilityRuntimeStatus('global_speed_scanner')['registered'],
        isFalse,
      );
      expect(
        () => KingUniversalEngine.executeCapability<Object?>(
          capabilityId: 'global_speed_scanner',
          scope: 'runtime-test',
          input: null,
        ),
        throwsStateError,
      );
    });

    test('rejects unknown and research-only capability registrations', () {
      expect(
        () => KingUniversalEngine.registerCapabilityHandler(
          'not_a_real_capability',
          (_, __) async => null,
        ),
        throwsArgumentError,
      );
      expect(
        () => KingUniversalEngine.registerCapabilityHandler(
          'network_environment_simulator',
          (_, __) async => null,
        ),
        throwsStateError,
      );
      expect(
        KingUniversalEngine.capabilityRuntimeSnapshot()['lifecycleOwner'],
        'king_universal',
      );
    });

    test('prevents unregistering a handler while its shared flight is active', () async {
      final gate = Completer<Object?>();
      KingUniversalEngine.registerCapabilityHandler(
        'global_speed_scanner',
        (_, __) => gate.future,
      );
      final running = KingUniversalEngine.executeCapability<Object?>(
        capabilityId: 'global_speed_scanner',
        scope: 'runtime-test',
        input: null,
      );
      expect(
        KingUniversalEngine.unregisterCapabilityHandler('global_speed_scanner'),
        isFalse,
      );
      gate.complete('complete');
      expect(await running, 'complete');
      expect(
        KingUniversalEngine.unregisterCapabilityHandler('global_speed_scanner'),
        isTrue,
      );
    });
  });

  group('KING Adaptive Performance capability', () {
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
        KingAdaptivePerformanceCapability.score(fast, now: now),
        greaterThan(KingAdaptivePerformanceCapability.score(slow, now: now)),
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
      expect(KingAdaptivePerformanceCapability.observeActiveSpeed(active, now: now), isFalse);
      active
        ..speed = 2.0
        ..speedAt = now.add(const Duration(seconds: 1))
        ..remember(2.0)
        ..remember(2.0);
      expect(
        KingAdaptivePerformanceCapability.observeActiveSpeed(
          active,
          now: now.add(const Duration(seconds: 1)),
        ),
        isFalse,
      );
      active.speedAt = now.add(const Duration(seconds: 2));
      expect(
        KingAdaptivePerformanceCapability.observeActiveSpeed(
          active,
          now: now.add(const Duration(seconds: 2)),
        ),
        isTrue,
      );
    });

    test('fresh zero throughput counts as active degradation after two new samples', () {
      final now = DateTime.now();
      final active = Server(
        'vless://active-zero-throughput',
        'active-zero-throughput',
        'active-zero-throughput.example',
        443,
      )
        ..speed = 5.0
        ..speedAt = now
        ..ping = 40
        ..checkedAt = now;
      active.remember(5.0);
      active.remember(5.0);

      expect(
        KingAdaptivePerformanceCapability.observeActiveSpeed(active, now: now),
        isFalse,
      );

      active
        ..speed = 0
        ..speedAt = now.add(const Duration(seconds: 1));
      expect(
        KingAdaptivePerformanceCapability.observeActiveSpeed(
          active,
          now: now.add(const Duration(seconds: 1)),
        ),
        isFalse,
      );
      active.speedAt = now.add(const Duration(seconds: 2));
      expect(
        KingAdaptivePerformanceCapability.observeActiveSpeed(
          active,
          now: now.add(const Duration(seconds: 2)),
        ),
        isTrue,
      );
      expect(
        KingAdaptivePerformanceCapability.activeThroughputCollapsed(
          active,
          5.0,
          now: now.add(const Duration(seconds: 2)),
        ),
        isTrue,
      );
      expect(
        KingAdaptivePerformanceCapability.hasFreshEvidence(
          active,
          now: now.add(const Duration(seconds: 2)),
        ),
        isFalse,
      );
      expect(
        KingAdaptivePerformanceCapability.score(
          active,
          now: now.add(const Duration(seconds: 2)),
        ),
        double.negativeInfinity,
      );
      expect(
        KingAdaptivePerformanceCapability.activeThroughputCollapsed(
          active,
          5.0,
          now: now.add(const Duration(minutes: 20)),
        ),
        isFalse,
      );
    });

    test('unbounded throughput values are not trusted as measured evidence', () {
      final now = DateTime.now();
      final extreme = measured('extreme-throughput', 1e300, 30, now);
      expect(
        KingAdaptivePerformanceCapability.hasFreshEvidence(extreme, now: now),
        isFalse,
      );
      expect(
        KingAdaptivePerformanceCapability.score(extreme, now: now).isFinite,
        isTrue,
      );
    });

    test('uses rolling packet loss and jitter in active-path degradation', () {
      final now = DateTime.now();
      final active = measured('quality-history', 4.0, 40, now);
      for (final sample in <int?>[40, 200, 40, 200, null, 40]) {
        KingAdaptivePerformanceCapability.recordLatencySample(active, sample, now: now);
      }
      expect(KingAdaptivePerformanceCapability.packetLossRatio(active), closeTo(1 / 6, 0.001));
      expect(KingAdaptivePerformanceCapability.jitterMs(active), greaterThan(40));
      expect(KingAdaptivePerformanceCapability.observeActiveDegradation(active, now: now), isTrue);
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
      expect(KingAdaptivePerformanceCapability.packetLossRatio(active), 0);
      expect(KingAdaptivePerformanceCapability.jitterMs(active), 0);
    });

    test('bounds adaptive evidence cache and evicts least-recently-used servers', () {
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
      final servers = List<Server>.generate(
        KingAdaptivePerformanceCapability.maxTrackedServers + 1,
        (index) => Server('vless://cache-$index', 'cache-$index', 'cache-$index.example', 443),
      );
      for (final server in servers) {
        KingAdaptivePerformanceCapability.recordLatencySample(server, 40);
      }
      expect(
        KingAdaptivePerformanceCapability.trackedServerCount,
        KingAdaptivePerformanceCapability.maxTrackedServers,
      );
      expect(KingAdaptivePerformanceCapability.packetLossRatio(servers.first), 0);
      expect(
        KingAdaptivePerformanceCapability.trackedServerCount,
        KingAdaptivePerformanceCapability.maxTrackedServers,
      );
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
    });

    test('does not reuse expired latency history when the same server returns', () {
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
      final firstAt = DateTime.utc(2026, 11, 29, 0);
      final server = Server('vless://cache-return', 'cache-return', 'cache-return.example', 443);
      KingAdaptivePerformanceCapability.recordLatencySample(server, null, now: firstAt);
      expect(KingAdaptivePerformanceCapability.packetLossRatio(server, now: firstAt), 1);
      KingAdaptivePerformanceCapability.recordLatencySample(
        server,
        45,
        now: firstAt.add(const Duration(minutes: 16)),
      );
      expect(KingAdaptivePerformanceCapability.packetLossRatio(server, now: firstAt.add(const Duration(minutes: 16))), 0);
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
    });

    test('repeated metric reads cannot extend the lifetime of stale RTT samples', () {
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
      final firstAt = DateTime.utc(2026, 11, 29, 0);
      final server = Server('vless://read-does-not-refresh', 'read-does-not-refresh',
          'read-does-not-refresh.example', 443);
      KingAdaptivePerformanceCapability.recordLatencySample(server, null, now: firstAt);
      for (var minute = 1; minute <= 16; minute++) {
        final at = firstAt.add(Duration(minutes: minute));
        expect(
          KingAdaptivePerformanceCapability.packetLossRatio(server, now: at),
          minute <= 15 ? 1 : 0,
        );
      }
      expect(KingAdaptivePerformanceCapability.jitterMs(
        server, now: firstAt.add(const Duration(minutes: 16)),
      ), 0);
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
    });

    test('active degradation ignores an old loss burst after its evidence expires', () {
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
      final firstAt = DateTime.utc(2026, 11, 29, 0);
      final active = measured('expired-loss-burst', 4.0, 40, firstAt);
      for (final sample in <int?>[null, 40, 200, 40, 200, null]) {
        KingAdaptivePerformanceCapability.recordLatencySample(active, sample, now: firstAt);
      }
      final later = firstAt.add(const Duration(minutes: 16));
      for (var minute = 1; minute <= 16; minute++) {
        KingAdaptivePerformanceCapability.packetLossRatio(
          active, now: firstAt.add(Duration(minutes: minute)),
        );
      }
      expect(KingAdaptivePerformanceCapability.observeActiveDegradation(active, now: later), isFalse);
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
    });

    test('expires inactive adaptive evidence after its actionable retention window', () {
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
      final firstAt = DateTime.utc(2026, 11, 29, 0);
      final first = Server('vless://cache-old', 'cache-old', 'cache-old.example', 443);
      final fresh = Server('vless://cache-fresh', 'cache-fresh', 'cache-fresh.example', 443);
      KingAdaptivePerformanceCapability.recordLatencySample(first, 40, now: firstAt);
      KingAdaptivePerformanceCapability.recordLatencySample(
        fresh,
        45,
        now: firstAt.add(const Duration(minutes: 16)),
      );
      KingAdaptivePerformanceCapability.pruneExpiredEvidence(
        now: firstAt.add(const Duration(minutes: 16)),
      );
      expect(KingAdaptivePerformanceCapability.trackedServerCount, 1);
      expect(KingAdaptivePerformanceCapability.packetLossRatio(first), 0);
      KingAdaptivePerformanceCapability.clearNetworkEvidence();
    });

    test('requires stable fresh throughput history before post-handover verdicts', () {
      final now = DateTime.now();
      final candidate = measured('handover-evidence', 2.0, 45, now);
      expect(
        KingAdaptivePerformanceCapability.hasStableThroughputEvidence(candidate, now: now),
        isFalse,
      );
      candidate.remember(2.1);
      expect(
        KingAdaptivePerformanceCapability.hasStableThroughputEvidence(candidate, now: now),
        isTrue,
      );
      expect(
        KingAdaptivePerformanceCapability.hasStableThroughputEvidence(
          candidate,
          now: now.add(const Duration(minutes: 11)),
        ),
        isFalse,
      );
    });

    test('stale zero throughput does not permanently veto a standby', () {
      final now = DateTime.now();
      final active = measured('active-fresh', 4.0, 45, now);
      final staleZero = Server('vless://stale-zero', 'stale-zero', 'stale-zero.example', 443)
        ..ping = 50
        ..checkedAt = now
        ..speed = 0
        ..speedAt = now.subtract(const Duration(minutes: 20));
      expect(
        KingAdaptivePerformanceCapability.shouldConsiderStandbyByThroughput(
          staleZero, active, now: now,
        ),
        isTrue,
      );
    });

    test('recent explicit zero throughput remains ineligible', () {
      final now = DateTime.now();
      final active = measured('active-zero-guard', 4.0, 45, now);
      final zero = Server('vless://recent-zero', 'recent-zero', 'recent-zero.example', 443)
        ..ping = 50
        ..checkedAt = now
        ..speed = 0
        ..speedAt = now;
      expect(
        KingAdaptivePerformanceCapability.shouldConsiderStandbyByThroughput(
          zero, active, now: now,
        ),
        isFalse,
      );
    });

    test('fresh throughput comparison is used only when both measurements are fresh', () {
      final now = DateTime.now();
      final freshActive = measured('fresh-active', 4.0, 45, now);
      final freshSlow = measured('fresh-slow', 2.0, 50, now);
      final staleActive = measured(
        'stale-active', 8.0, 45, now.subtract(const Duration(minutes: 20)),
      );
      expect(
        KingAdaptivePerformanceCapability.shouldConsiderStandbyByThroughput(
          freshSlow, freshActive, now: now,
        ),
        isFalse,
      );
      expect(
        KingAdaptivePerformanceCapability.shouldConsiderStandbyByThroughput(
          freshSlow, staleActive, now: now,
        ),
        isTrue,
      );
    });

    test('supports a measured tolerance for variable domestic payload samples', () {
      final now = DateTime.now();
      final previous = measured('domestic-previous', 2.0, 55, now);
      final candidate = measured('domestic-candidate', 1.75, 50, now);
      expect(KingAdaptivePerformanceCapability.shouldKeepAfterSwitch(candidate, previous), isFalse);
      expect(KingAdaptivePerformanceCapability.shouldKeepAfterSwitch(candidate, previous, minimumRatio: 0.85), isTrue);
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
      expect(pool.single.key, standby.key);
    });

    test('keeps an alternate protocol config on the same endpoint as standby', () {
      final now = DateTime.now();
      Server measuredConfig(String link, String name) {
        final server = Server(link, name, 'shared.example', 443)
          ..speed = 2.0
          ..ping = 45
          ..speedAt = now
          ..checkedAt = now;
        server.remember(2.0);
        server.remember(2.0);
        return server;
      }
      final active = measuredConfig(
        'vless://user-a@shared.example:443?security=tls',
        'VLESS',
      );
      final alternate = measuredConfig(
        'trojan://user-b@shared.example:443?sni=shared.example',
        'Trojan',
      );
      expect(active.key, alternate.key);
      final pool = KingHyperConnect.standbyPool([active, alternate], active, now: now);
      expect(pool, hasLength(1));
      expect(pool.single.link, alternate.link);
    });

    test('excludes a standby with a recent explicit zero-throughput result', () {
      final now = DateTime.now();
      final active = measured('active-with-data', 4.0, 40, now);
      final zero = Server(
        'vless://standby-zero',
        'standby-zero',
        'standby-zero.example',
        443,
      )
        ..ping = 45
        ..checkedAt = now
        ..speed = 0
        ..speedAt = now;
      final pool = KingHyperConnect.standbyPool([active, zero], active, now: now);
      expect(pool, isEmpty);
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
      expect(KingAdaptivePerformanceCapability.hasFreshEvidence(pingOnly, now: now), isFalse);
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
      expect(pool.single.key, standby.key);
    });

    test('rolls back a materially slower replacement but tolerates small noise', () {
      final now = DateTime.now();
      final previous = measured('previous', 2.0, 60, now);
      final close = measured('close', 1.85, 65, now);
      final slow = measured('slow-replacement', 1.5, 50, now);
      expect(KingAdaptivePerformanceCapability.shouldKeepAfterSwitch(close, previous), isTrue);
      expect(KingAdaptivePerformanceCapability.shouldKeepAfterSwitch(slow, previous), isFalse);
    });

    test('rejects stale or unmeasured standbys', () {
      final now = DateTime.now();
      final unknown = Server('vless://unknown', 'unknown', 'unknown.example', 443)
        ..ping = 20
        ..checkedAt = now;
      expect(KingAdaptivePerformanceCapability.hasFreshEvidence(unknown, now: now), isFalse);
    });
  });

  group('KING Global Speed Scanner capability', () {
    Server globalServer(String key, double? speed, int ping, DateTime now) {
      final server = Server('vless://$key', key, '$key.example', 443)
        ..ping = ping
        ..checkedAt = now;
      if (speed != null) {
        server
          ..speed = speed
          ..speedAt = now
          ..remember(speed)
          ..remember(speed);
      }
      return server;
    }

    setUp(() => KingAdaptivePerformanceCapability.clearNetworkEvidence());
    tearDown(() => KingAdaptivePerformanceCapability.clearNetworkEvidence());

    test('balances low RTT with measured throughput rather than speed-only ranking', () {
      final now = DateTime.now();
      final lowLatency = globalServer('low-latency', 2.0, 24, now);
      final highThroughput = globalServer('high-throughput', 5.0, 105, now);
      expect(
        KingGlobalSpeedScannerCapability.score(lowLatency, now: now),
        greaterThan(KingGlobalSpeedScannerCapability.score(highThroughput, now: now)),
      );
    });

    test('rejects stale ping evidence and excludes personal servers from automatic ranking', () {
      final now = DateTime.now();
      final stale = globalServer('stale-global', 8.0, 5, now.subtract(const Duration(minutes: 8)));
      final personal = globalServer('personal-global', 8.0, 5, now)..personal = true;
      expect(KingGlobalSpeedScannerCapability.score(stale, now: now), double.negativeInfinity);
      expect(KingGlobalSpeedScannerCapability.score(personal, now: now), double.negativeInfinity);
    });

    test('uses fresh loss and jitter evidence as stability penalties', () {
      final now = DateTime.now();
      final stable = globalServer('stable-global', 2.0, 45, now);
      final unstable = globalServer('unstable-global', 2.0, 45, now);
      for (final sample in <int?>[45, 46, 44, 45, 45, 44]) {
        KingAdaptivePerformanceCapability.recordLatencySample(stable, sample, now: now);
      }
      for (final sample in <int?>[45, null, 180, null, 45, 190]) {
        KingAdaptivePerformanceCapability.recordLatencySample(unstable, sample, now: now);
      }
      expect(
        KingGlobalSpeedScannerCapability.score(stable, now: now),
        greaterThan(KingGlobalSpeedScannerCapability.score(unstable, now: now)),
      );
    });

    test('rankServers returns a deterministic ping-and-speed ordered result', () {
      final now = DateTime.now();
      final fastLowPing = globalServer('fast-low-ping', 4.0, 28, now);
      final slowHighPing = globalServer('slow-high-ping', 0.5, 120, now);
      final ranked = KingGlobalSpeedScannerCapability.rankServers(
        [slowHighPing, fastLowPing],
        now: now,
      );
      expect(ranked, [fastLowPing, slowHighPing]);
    });

    test('rejects fresh zero and implausible throughput despite a positive rolling median', () {
      final now = DateTime.now();
      final zero = globalServer('fresh-zero-throughput', 5.0, 40, now)
        ..speed = 0
        ..speedAt = now;
      final extreme = globalServer('extreme-throughput', 1e300, 40, now);
      final excessivePing = globalServer('excessive-ping', 2.0, 600001, now);

      expect(
        KingGlobalSpeedScannerCapability.hasFreshThroughput(zero, now: now),
        isFalse,
      );
      expect(
        KingGlobalSpeedScannerCapability.score(zero, now: now),
        double.negativeInfinity,
      );
      expect(
        KingGlobalSpeedScannerCapability.score(extreme, now: now),
        double.negativeInfinity,
      );
      expect(
        KingGlobalSpeedScannerCapability.score(excessivePing, now: now),
        double.negativeInfinity,
      );
      expect(
        KingGlobalSpeedScannerCapability.rankServers(
          [zero, extreme, excessivePing],
          now: now,
        ),
        isEmpty,
      );
    });

    test('expired throughput cache cannot break ties in global ranking', () {
      final now = DateTime.now();
      final staleFast = globalServer('same-stale-key', 20.0, 40, now)
        ..speedAt = now.subtract(const Duration(minutes: 20));
      final staleSlow = globalServer('same-stale-key', 0.1, 40, now)
        ..speedAt = now.subtract(const Duration(minutes: 20));
      expect(
        KingGlobalSpeedScannerCapability.score(staleFast, now: now),
        KingGlobalSpeedScannerCapability.score(staleSlow, now: now),
      );
      expect(
        KingGlobalSpeedScannerCapability.compare(staleFast, staleSlow, now: now),
        0,
      );
    });
  });

  group('KING Zero-Leak Security capability', () {
    test('requires both IPv4 and IPv6 default routes', () {
      expect(
        KingZeroLeakSecurityCapability.routePolicySatisfied(
          ipv4DefaultRouteInstalled: true,
          ipv6DefaultRouteInstalled: true,
        ),
        isTrue,
      );
      expect(
        KingZeroLeakSecurityCapability.routePolicySatisfied(
          ipv4DefaultRouteInstalled: true,
          ipv6DefaultRouteInstalled: false,
        ),
        isFalse,
      );
      expect(
        KingZeroLeakSecurityCapability.routePolicySatisfied(
          ipv4DefaultRouteInstalled: false,
          ipv6DefaultRouteInstalled: true,
        ),
        isFalse,
      );
    });
  });
}
