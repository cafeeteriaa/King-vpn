import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  group('KING Net Melli capability runtime', () {
    test('registers all thirteen internal capabilities under the universal engine', () {
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final engines = diagnostics['capabilities'] as List;
      final ids = engines.map((row) => (row as Map)['id']).toSet();
      expect(engines, hasLength(13));
      expect(ids, containsAll(<String>{
        'connection_orchestrator',
        'network_intelligence',
        'discovery',
        'scanner',
        'compatibility',
        'real_traffic_validator',
        'config_intelligence',
        'network_identity',
        'dpi_traffic_transformation',
        'capability_orchestrator',
        'multi_engine_connector',
        'ai_repair_optimization',
        'resource_health_manager',
      }));
    });

    test('routes evidence and phase execution through the capability orchestrator', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 60000);
      KingNatCapabilityOrchestrator.recordNetworkEvidence(
        domesticTls: 2,
        globalTls: 0,
        domesticIpv6: 1,
        globalIpv6: 0,
        confidence: 0.75,
      );
      KingNatCapabilityOrchestrator.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNatCapabilityOrchestrator.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'a').join(),
        operatorIdentity: 'mob|AS12345',
      );
      KingNatCapabilityOrchestrator.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 60000,
        batchPorts: 4,
      );
      KingNatCapabilityOrchestrator.phaseStarted('config');
      KingNatCapabilityOrchestrator.recordConfigPlan(12);
      KingNatCapabilityOrchestrator.phaseCompleted('config', evidence: 12);
      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true,
        mode: 'national',
        destinations: 2,
      );
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false,
        yielded: true,
        deferred: false,
        inventoryComplete: false,
      );

      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      expect(diagnostics['nationalMode'], isTrue);
      expect(diagnostics['plannedVariants'], 12);
      expect(diagnostics['workers'], 8);
      expect(diagnostics['operatorIdentity'], 'mob|AS12345');
      expect(diagnostics['networkFingerprintHash'], List<String>.filled(64, 'a').join());
      expect((diagnostics['trafficValidation'] as Map)['passed'], 1);
      expect((diagnostics['inventory'] as Map)['ipv4Resources'], 2400);

      final engines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      // Successful probes and a high ratio are not enough to classify the
      // domestic/global split without the independent route-classification gate.
      expect(engines['network_intelligence']!['state'], 'partial');
      // A yielded slice is resumable work, not a failed/partial inventory.
      expect(engines['discovery']!['state'], 'deferred');
      expect(engines['scanner']!['state'], 'deferred');
      expect(engines['real_traffic_validator']!['state'], 'partial');
      expect(
        engines['real_traffic_validator']!['detail'],
        'mode_national_passed_destinations_2_probe_only',
      );
      expect(engines['resource_health_manager']!['state'], 'deferred');
      expect(engines['config_intelligence']!['state'], 'completed');
      expect(engines['dpi_traffic_transformation']!['state'], 'partial');
      expect(engines['ai_repair_optimization']!['state'], 'partial');
      expect(engines['compatibility']!['state'], 'partial');
      expect(
        engines.values.every((row) => row['state'] != 'running'),
        isTrue,
      );
    });

    test('preserves adaptive resource budgets without coordinator-level fixed caps', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordResourceBudget(
        workers: 256,
        sliceBudgetMs: 7200000,
        batchPorts: 100000,
      );
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      expect(diagnostics['workers'], 256);
      expect(diagnostics['sliceBudgetMs'], 7200000);
      expect(diagnostics['batchPorts'], 100000);
    });

    test('a completed scan phase does not falsely complete the full scanner or inventory', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNatCapabilityOrchestrator.phaseStarted('ip');
      KingNatCapabilityOrchestrator.phaseCompleted('ip', evidence: 2400);
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: false,
      );
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['discovery']!['state'], 'partial');
      expect(engines['scanner']!['state'], 'partial');
      expect(
        engines['discovery']!['detail'],
        'inventory_continues_from_durable_cursor',
      );
    });

    test('clears prior route and inventory evidence at the next scan start', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordNetworkEvidence(
        domesticTls: 3,
        globalTls: 1,
        domesticIpv6: 2,
        globalIpv6: 1,
        confidence: 0.9,
      );
      KingNatCapabilityOrchestrator.recordDiscoveryInventory(
        ipv4Resources: 900,
        ipv6Resources: 40,
      );
      KingNatCapabilityOrchestrator.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'b').join(),
        operatorIdentity: 'mob|AS64500',
      );

      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 45000);
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      expect(diagnostics['nationalMode'], isFalse);
      expect(diagnostics['operatorIdentity'], 'unknown');
      expect(diagnostics['networkFingerprintHash'], '');
      expect(diagnostics['inventory'], <String, int>{
        'ipv4Resources': 0,
        'ipv6Prefixes': 0,
      });
      expect(diagnostics['routeEvidence'], <String, Object?>{
        'domesticTls': 0,
        'globalTls': 0,
        'domesticIpv6': 0,
        'globalIpv6': 0,
        'confidence': 0.0,
        'classificationVerified': false,
      });
    });

    test('strategy profiles are isolated by operator while keeping endpoint identity private', () {
      final server = Server(
        'vless://user@example.com:443?security=tls',
        'profile-test',
        'example.com',
        443,
      );
      final previous = natOpKey;
      try {
        natOpKey = 'wifi|AS12880';
        final wifiProfile = KingNationalScannerCapability.profileKey(server);
        natOpKey = 'mob|AS12345';
        final mobileProfile = KingNationalScannerCapability.profileKey(server);
        expect(wifiProfile, isNot(mobileProfile));
        expect(wifiProfile, contains('wifi|AS12880'));
        expect(mobileProfile, contains('mob|AS12345'));
        expect(wifiProfile, isNot(contains('example.com')));
      } finally {
        natOpKey = previous;
      }
    });

    test('network identity keeps hashed fingerprint separate from operator metadata', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'c').join(),
        operatorIdentity: 'wifi|AS12880',
      );
      var diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      expect(diagnostics['networkFingerprintHash'], List<String>.filled(64, 'c').join());
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880');

      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordNetworkIdentity(
        fingerprintHash: 'not-a-hash',
        operatorIdentity: 'wifi|AS12880<script>',
      );
      diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      expect(diagnostics['networkFingerprintHash'], '');
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880script');
      final engines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      // A known operator cannot substitute for a stable network fingerprint.
      expect(engines['network_identity']!['state'], 'partial');

      // An unavailable route/interface snapshot must not become SHA-256(empty).
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordNetworkIdentity(
        fingerprintHash: '',
        operatorIdentity: 'unknown',
      );
      diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final emptyIdentityEngines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['networkFingerprintHash'], '');
      expect(emptyIdentityEngines['network_identity']!['state'], 'partial');
    });

    test('scanner completes only after all phases and durable inventory finish', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNatCapabilityOrchestrator.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNatCapabilityOrchestrator.phaseStarted(phase);
        KingNatCapabilityOrchestrator.phaseCompleted(phase, evidence: 10);
      }
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['discovery']!['state'], 'completed');
      expect(engines['scanner']!['state'], 'completed');
      expect(engines['resource_health_manager']!['state'], 'completed');
    });

    test('resumed scan restores earlier completed phases from its durable journal', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.restoreCompletedPhases(const ['dns', 'domain']);
      KingNatCapabilityOrchestrator.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNatCapabilityOrchestrator.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['ip', 'sni']) {
        KingNatCapabilityOrchestrator.phaseStarted(phase);
        KingNatCapabilityOrchestrator.phaseCompleted(phase, evidence: 10);
      }
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['scanner']!['state'], 'completed');
      expect(
        KingNatCapabilityOrchestrator.diagnostics()['completedPhases'],
        containsAll(const ['dns', 'domain', 'ip', 'sni']),
      );
    });

    test('all phase markers still cannot complete scanner with a pending inventory cursor', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNatCapabilityOrchestrator.phaseStarted(phase);
        KingNatCapabilityOrchestrator.phaseCompleted(phase, evidence: 10);
      }
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: false,
      );
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['scanner']!['state'], 'partial');
      expect(engines['discovery']!['state'], 'partial');
    });

    test('single-destination traffic success is probe evidence, not stable validation', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true, mode: 'national', destinations: 1,
      );
      var diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      var validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['passed'], 1);
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 0);

      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'completed');
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 1);
    });

    test('stable flag cannot complete validation with fewer than two destinations', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true, mode: 'global', destinations: 1, stable: true,
      );
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['stableFailed'], 1);
    });

    test('UDP, CDN, transformation and repair require adapter-backed evidence', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordUdpDiscovery(probes: 10, responses: 0, rangeComplete: true, fullInventoryComplete: false);
      KingNatCapabilityOrchestrator.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 0, inventoryComplete: true,
      );
      KingNatCapabilityOrchestrator.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: false, coverageComplete: false,
      );
      KingNatCapabilityOrchestrator.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true, tunnelImproved: false, coverageComplete: false,
      );
      var engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['dpi_traffic_transformation']!['state'], 'partial');
      expect(engines['ai_repair_optimization']!['state'], 'partial');
      expect(engines['compatibility']!['state'], 'partial');

      KingNatCapabilityOrchestrator.recordUdpDiscovery(probes: 10, responses: 2, rangeComplete: true, fullInventoryComplete: true);
      KingNatCapabilityOrchestrator.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 2, inventoryComplete: true,
      );
      KingNatCapabilityOrchestrator.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: true, coverageComplete: true,
      );
      // A preliminary result cannot register a pending repair.
      KingNatCapabilityOrchestrator.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: false, coverageComplete: true,
      );
      expect(
        KingNatCapabilityOrchestrator.adapterEvidence()['validatedRepairs'],
        isEmpty,
      );
      // The exact changed strategy is registered immediately before the
      // stable multi-destination proof; that proof validates only this ID.
      KingNatCapabilityOrchestrator.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNatCapabilityOrchestrator.recordCompatibilityEvaluation(evaluated: 5, accepted: 4, allResolved: true);
      engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['dpi_traffic_transformation']!['state'], 'completed');
      expect(engines['ai_repair_optimization']!['state'], 'completed');
      expect(engines['compatibility']!['state'], 'completed');
      final evidence = KingNatCapabilityOrchestrator.adapterEvidence();
      expect(evidence['udpResponses'], 2);
      expect(evidence['cdnTunnelPasses'], 2);
      expect(evidence['validatedTransformations'], contains('fragment-v1'));
      expect(evidence['validatedRepairs'], contains('repair-a'));
      // A stable traffic proof is single-use; it cannot validate a second
      // strategy without another fresh multi-destination check.
      // A proof that happened before registration is stale and cannot be
      // replayed to validate a later repair strategy.
      KingNatCapabilityOrchestrator.recordRepairEvaluation(
        strategyId: 'repair-b', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      expect(
        KingNatCapabilityOrchestrator.adapterEvidence()['validatedRepairs'],
        isNot(contains('repair-b')),
      );
    });

    test('capability catalog is resolved once per run without claiming adapters are active', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final initialResolutions = KingNatCapabilityOrchestrator.adapterEvidence()['capabilityResolutions'];
      expect(initialResolutions, KingNationalScannerCapability.registry.length);
      KingNatCapabilityOrchestrator.recordConfigPlan(8);
      KingNatCapabilityOrchestrator.recordConfigPlan(8);
      expect(KingNatCapabilityOrchestrator.adapterEvidence()['capabilityResolutions'], initialResolutions);
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final engines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['capability_orchestrator']!['state'], 'completed');
      expect(engines['multi_engine_connector']!['state'], 'running');
      expect((diagnostics['adapterEvidence'] as Map)['adapterInvocations'], 0);
    });

    test('capability and connector engines require successful resolution/invocation', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordCapabilityResolution(resolved: 3, unresolved: 1);
      KingNatCapabilityOrchestrator.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: false, allRequiredAdaptersConnected: false);
      var engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['capability_orchestrator']!['state'], 'partial');
      expect(engines['multi_engine_connector']!['state'], 'partial');
      KingNatCapabilityOrchestrator.recordCapabilityResolution(resolved: 4, unresolved: 0);
      KingNatCapabilityOrchestrator.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: true, allRequiredAdaptersConnected: true);
      engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['capability_orchestrator']!['state'], 'completed');
      // One successful adapter and a caller assertion cannot complete the
      // aggregate connector without all durable phases and stable TUN proof.
      expect(engines['multi_engine_connector']!['state'], 'partial');
    });

    test('multi-engine connector requires every scan adapter and stable tunnel evidence', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNatCapabilityOrchestrator.phaseStarted(phase);
        KingNatCapabilityOrchestrator.phaseCompleted(phase, evidence: 1);
      }
      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      var connector = (KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_engine_connector');
      expect(connector['state'], 'partial');

      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNatCapabilityOrchestrator.recordAdapterInvocation(
          adapterId: 'net_melli_scan_phase_$phase',
          succeeded: true,
          allRequiredAdaptersConnected: false,
        );
      }
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      connector = (KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_engine_connector');
      expect(connector['state'], 'completed');
    });

    test('adapter evidence is reset between independent network runs', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordTransformationExecution(
        adapterId: 'fragment-v1',
        applied: true,
        tunnelTrafficPassed: true,
        coverageComplete: true,
      );
      final beforeReset = KingNatCapabilityOrchestrator.adapterEvidence();
      expect(beforeReset['transformAttempts'], 1);
      expect(beforeReset['validatedTransformations'], contains('fragment-v1'));

      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      final evidence = KingNatCapabilityOrchestrator.adapterEvidence();
      expect(evidence['transformAttempts'], 0);
      expect(evidence['validatedTransformations'], isEmpty);
      expect(evidence['validatedRepairs'], isEmpty);
    });

    test('rejects empty success and sanitizes malformed route evidence', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordTrafficValidation(
        true, mode: 'national', destinations: 0, stable: true,
      );
      KingNatCapabilityOrchestrator.recordNetworkEvidence(
        domesticTls: -4,
        globalTls: 0,
        domesticIpv6: -2,
        globalIpv6: 0,
        confidence: double.nan,
      );
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      final intelligence = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'network_intelligence');
      expect((diagnostics['trafficValidation'] as Map)['passed'], 0);
      expect((diagnostics['trafficValidation'] as Map)['failed'], 1);
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 0);
      expect(validator['state'], 'partial');
      expect(intelligence['state'], 'partial');
      expect((diagnostics['routeEvidence'] as Map)['confidence'], 0.0);
      expect((diagnostics['routeEvidence'] as Map)['domesticTls'], 0);
      expect((diagnostics['routeEvidence'] as Map)['domesticIpv6'], 0);
    });

    test('clamps impossible UDP, CDN, compatibility and capability counters', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordUdpDiscovery(
        probes: 2, responses: 9, rangeComplete: true,
        fullInventoryComplete: true,
      );
      KingNatCapabilityOrchestrator.recordCdnValidation(
        candidates: 2, successfulHandshakes: 7,
        tunnelPasses: 8, inventoryComplete: true,
      );
      KingNatCapabilityOrchestrator.recordCompatibilityEvaluation(
        evaluated: 3, accepted: 11, allResolved: true,
      );
      KingNatCapabilityOrchestrator.recordCapabilityResolution(
        resolved: -5, unresolved: -2,
      );
      final evidence = KingNatCapabilityOrchestrator.adapterEvidence();
      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final engines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(evidence['udpProbes'], 2);
      expect(evidence['udpResponses'], 2);
      expect(evidence['cdnCandidates'], 2);
      expect(evidence['cdnHandshakes'], 2);
      expect(evidence['cdnTunnelPasses'], 2);
      expect(evidence['compatibilityEvaluations'], 3);
      expect(evidence['compatibilityAccepted'], 3);
      expect(evidence['capabilityResolutions'], KingNationalScannerCapability.registry.length);
      expect(engines['capability_orchestrator']!['state'], 'completed');
      expect(engines['scanner']!['state'], 'partial');
    });

    test('resumed UDP and CDN journal totals do not multiply across slices', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (var slice = 0; slice < 3; slice++) {
        KingNatCapabilityOrchestrator.recordUdpDiscovery(
          probes: 18, responses: 6, rangeComplete: false,
          fullInventoryComplete: false,
        );
        KingNatCapabilityOrchestrator.recordCdnValidation(
          candidates: 24, successfulHandshakes: 3,
          tunnelPasses: 0, inventoryComplete: false,
        );
      }
      final evidence = KingNatCapabilityOrchestrator.adapterEvidence();
      expect(evidence['udpProbes'], 18);
      expect(evidence['udpResponses'], 6);
      expect(evidence['cdnCandidates'], 24);
      expect(evidence['cdnHandshakes'], 3);
    });

    test('network intelligence completes on a fully verified route class, not success ratio alone', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.recordNetworkEvidence(
        domesticTls: 3,
        globalTls: 0,
        domesticIpv6: 0,
        globalIpv6: 0,
        confidence: 0.2325,
        routeClassificationVerified: true,
      );
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['network_intelligence']!['state'], 'completed');
      expect(
        (KingNatCapabilityOrchestrator.diagnostics()['routeEvidence'] as Map)['classificationVerified'],
        isTrue,
      );
    });

    test('does not mark preflight-only work as real tunnel validation', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['real_traffic_validator']!['state'], 'deferred');
      expect(
        engines['real_traffic_validator']!['detail'],
        'requires_connected_tunnel_probe',
      );
    });

    test('rejects stale asynchronous lifecycle and adapter evidence after a newer run starts', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNatCapabilityOrchestrator.runToken;
      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 30000);

      KingNatCapabilityOrchestrator.restoreCompletedPhases(
        const <String>['dns', 'ip'],
        runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.phaseStarted('dns', runToken: staleToken);
      KingNatCapabilityOrchestrator.phaseCompleted('dns', evidence: 5, runToken: staleToken);
      KingNatCapabilityOrchestrator.recordConfigPlan(12, runToken: staleToken);
      KingNatCapabilityOrchestrator.finishRun(
        cancelled: false, yielded: false, deferred: false,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordUdpDiscovery(
        probes: 20, responses: 8, rangeComplete: true,
        fullInventoryComplete: true, runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordCdnValidation(
        candidates: 10, successfulHandshakes: 4, tunnelPasses: 0,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordCompatibilityEvaluation(
        evaluated: 10, accepted: 8, allResolved: true, runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordAdapterInvocation(
        adapterId: 'stale_adapter', succeeded: true,
        allRequiredAdaptersConnected: true, runToken: staleToken,
      );

      final evidence = KingNatCapabilityOrchestrator.adapterEvidence();
      expect(evidence['udpProbes'], 0);
      expect((KingNatCapabilityOrchestrator.diagnostics()['plannedVariants']), 0);
      expect(evidence['udpResponses'], 0);
      expect(evidence['cdnCandidates'], 0);
      expect(evidence['cdnHandshakes'], 0);
      expect(evidence['compatibilityEvaluations'], 0);
      expect(evidence['adapterInvocations'], 0);
      expect(evidence['activeAdapters'], isEmpty);
      final engines = {
        for (final row in KingNatCapabilityOrchestrator.diagnostics()['engines'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['scanner']!['state'], 'idle');
      expect(KingNatCapabilityOrchestrator.diagnostics()['completedPhases'], isEmpty);
      expect(engines['connection_orchestrator']!['state'], 'running');
      expect(engines['compatibility']!['state'], 'idle');
      expect(engines['multi_engine_connector']!['state'], 'running');
    });

    test('rejects stale network, inventory and resource snapshots after a newer run starts', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNatCapabilityOrchestrator.runToken;
      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNatCapabilityOrchestrator.recordNetworkIdentity(
        fingerprintHash: 'a' * 64,
        operatorIdentity: 'mci',
        runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordNetworkEvidence(
        domesticTls: 5,
        globalTls: 0,
        domesticIpv6: 4,
        globalIpv6: 0,
        confidence: 1,
        routeClassificationVerified: true,
        runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordDiscoveryInventory(
        ipv4Resources: 100,
        ipv6Resources: 200,
        runToken: staleToken,
      );
      KingNatCapabilityOrchestrator.recordResourceBudget(
        workers: 64,
        sliceBudgetMs: 60000,
        batchPorts: 128,
        runToken: staleToken,
      );

      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      expect(diagnostics['networkFingerprintHash'], isEmpty);
      expect(diagnostics['operatorIdentity'], 'unknown');
      expect(diagnostics['inventory'], <String, int>{
        'ipv4Resources': 0,
        'ipv6Prefixes': 0,
      });
      expect(diagnostics['routeEvidence'], <String, Object?>{
        'domesticTls': 0,
        'globalTls': 0,
        'domesticIpv6': 0,
        'globalIpv6': 0,
        'confidence': 0.0,
        'classificationVerified': false,
      });
      expect(diagnostics['workers'], 0);
      expect(diagnostics['sliceBudgetMs'], 45000);
      expect(diagnostics['batchPorts'], 0);
    });

    test('rejects stale asynchronous tunnel and repair evidence after a newer run starts', () {
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNatCapabilityOrchestrator.runToken;

      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      expect(
        KingNatCapabilityOrchestrator.recordTrafficValidation(
          true,
          mode: 'national',
          destinations: 2,
          stable: true,
          runToken: staleToken,
        ),
        isFalse,
      );
      KingNatCapabilityOrchestrator.recordRepairEvaluation(
        strategyId: 'stale-national-repair',
        evaluated: true,
        changed: true,
        tunnelImproved: true,
        coverageComplete: true,
        runToken: staleToken,
      );

      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final engines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(engines['real_traffic_validator']!['state'], 'idle');
      expect(engines['connection_orchestrator']!['state'], 'running');
      expect(
        KingNatCapabilityOrchestrator.adapterEvidence()['validatedRepairs'],
        isEmpty,
      );
      expect(
        (diagnostics['trafficValidation'] as Map)['stablePassed'],
        0,
      );
      expect(diagnostics['staleEvidenceRejected'], 2);
    });

    test('repair promotion requires a measured improvement over a prior tunnel variant', () async {
      await KingNationalScannerCapability.resetForTesting();
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final token = KingNatCapabilityOrchestrator.runToken;

      final firstSuccess = KingNationalScannerCapability.recordVariantOutcome(
        0, true, profile: 'same-profile', latencyMs: 240, runToken: token,
      );
      expect(firstSuccess, isFalse, reason: 'no baseline exists yet');

      final unrelatedProfile = KingNationalScannerCapability.recordVariantOutcome(
        1, true, profile: 'other-profile', latencyMs: 100, runToken: token,
      );
      expect(unrelatedProfile, isFalse, reason: 'profiles must not share baselines');

      final improved = KingNationalScannerCapability.recordVariantOutcome(
        1, true, profile: 'same-profile', latencyMs: 220, runToken: token,
      );
      expect(improved, isTrue, reason: '220 ms beats the same-profile 240 ms baseline by more than five percent');

      final notImproved = KingNationalScannerCapability.recordVariantOutcome(
        2, true, profile: 'same-profile', latencyMs: 235, runToken: token,
      );
      expect(notImproved, isFalse, reason: 'a slower alternative is not a repair');
    });

    test('generation-fences transformation and strategy-learning callbacks', () async {
      await KingNationalScannerCapability.resetForTesting();
      KingNatCapabilityOrchestrator.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final oldRun = KingNatCapabilityOrchestrator.runToken;
      KingNatCapabilityOrchestrator.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNatCapabilityOrchestrator.recordTransformationExecution(
        adapterId: 'stale-fragment-adapter',
        applied: true,
        tunnelTrafficPassed: true,
        coverageComplete: true,
        runToken: oldRun,
      );
      KingNationalScannerCapability.recordVariantOutcome(
        1,
        true,
        profile: 'stale-profile',
        latencyMs: 120,
        runToken: oldRun,
      );
      KingNatCapabilityOrchestrator.recordFailure(
        'stale-run-failure',
        runToken: oldRun,
      );

      final diagnostics = KingNatCapabilityOrchestrator.diagnostics();
      final engines = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['staleEvidenceRejected'], 3);
      expect(engines['dpi_traffic_transformation']!['state'], 'idle');
      expect(engines['compatibility']!['state'], 'idle');
      expect(diagnostics['lastFailure'], '');
      expect(KingNatCapabilityOrchestrator.adapterEvidence()['transformAttempts'], 0);
      expect(KingNationalScannerCapability.diagnostics()['recordCount'], 0);
    });
  });
}
