import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  group('KING Net Melli capability runtime', () {
    test('registers all thirteen Net Melli capability records under the universal engine', () {
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilities = diagnostics['capabilities'] as List;
      final ids = capabilities.map((row) => (row as Map)['id']).toSet();
      expect(capabilities, hasLength(13));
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
        'multi_capability_connector',
        'ai_repair_optimization',
        'resource_health_manager',
      }));
    });

    test('routes evidence and phase execution through the capability orchestrator', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 60000);
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 2,
        globalTls: 0,
        domesticIpv6: 1,
        globalIpv6: 0,
        confidence: 0.75,
      );
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'a').join(),
        operatorIdentity: 'mob|AS12345',
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 60000,
        batchPorts: 4,
      );
      KingNetMelliCapabilityRuntime.phaseStarted('config');
      KingNetMelliCapabilityRuntime.recordConfigPlan(12);
      KingNetMelliCapabilityRuntime.phaseCompleted('config', evidence: 12);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true,
        mode: 'national',
        destinations: 2,
      );
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: true,
        deferred: false,
        inventoryComplete: false,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['nationalMode'], isTrue);
      expect(diagnostics['plannedVariants'], 12);
      expect(diagnostics['workers'], 8);
      expect(diagnostics['operatorIdentity'], 'mob|AS12345');
      expect(diagnostics['networkFingerprintHash'], List<String>.filled(64, 'a').join());
      expect((diagnostics['trafficValidation'] as Map)['passed'], 1);
      expect((diagnostics['inventory'] as Map)['ipv4Resources'], 2400);

      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      // Successful probes and a high ratio are not enough to classify the
      // domestic/global split without the independent route-classification gate.
      expect(capabilityRows['network_intelligence']!['state'], 'partial');
      // A yielded slice is resumable work, not a failed/partial inventory.
      expect(capabilityRows['discovery']!['state'], 'deferred');
      expect(capabilityRows['scanner']!['state'], 'deferred');
      expect(capabilityRows['real_traffic_validator']!['state'], 'partial');
      expect(
        capabilityRows['real_traffic_validator']!['detail'],
        'mode_national_passed_destinations_2_probe_only',
      );
      expect(capabilityRows['resource_health_manager']!['state'], 'deferred');
      expect(capabilityRows['config_intelligence']!['state'], 'completed');
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'partial');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'partial');
      expect(capabilityRows['compatibility']!['state'], 'partial');
      expect(
        capabilityRows.values.every((row) => row['state'] != 'running'),
        isTrue,
      );
    });

    test('preserves adaptive resource budgets without coordinator-level fixed caps', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 256,
        sliceBudgetMs: 7200000,
        batchPorts: 100000,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['workers'], 256);
      expect(diagnostics['sliceBudgetMs'], 7200000);
      expect(diagnostics['batchPorts'], 100000);
    });

    test('a completed scan phase does not falsely complete the full scanner or inventory', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.phaseStarted('ip');
      KingNetMelliCapabilityRuntime.phaseCompleted('ip', evidence: 2400);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: false,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['discovery']!['state'], 'partial');
      expect(capabilityRows['scanner']!['state'], 'partial');
      expect(
        capabilityRows['discovery']!['detail'],
        'inventory_continues_from_durable_cursor',
      );
    });

    test('clears prior route and inventory evidence at the next scan start', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 3,
        globalTls: 1,
        domesticIpv6: 2,
        globalIpv6: 1,
        confidence: 0.9,
      );
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 900,
        ipv6Resources: 40,
      );
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'b').join(),
        operatorIdentity: 'mob|AS64500',
      );

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
        expect(wifiProfile, matches(RegExp(r'^[a-f0-9]{64}
      } finally {
        natOpKey = previous;
      }
    });

    test('network identity keeps hashed fingerprint separate from operator metadata', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'c').join(),
        operatorIdentity: 'wifi|AS12880',
      );
      var diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['networkFingerprintHash'], List<String>.filled(64, 'c').join());
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880');

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: 'not-a-hash',
        operatorIdentity: 'wifi|AS12880<script>',
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['networkFingerprintHash'], '');
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880script');
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      // A known operator cannot substitute for a stable network fingerprint.
      expect(capabilityRows['network_identity']!['state'], 'partial');

      // An unavailable route/interface snapshot must not become SHA-256(empty).
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: '',
        operatorIdentity: 'unknown',
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final emptyIdentityCapabilities = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['networkFingerprintHash'], '');
      expect(emptyIdentityCapabilities['network_identity']!['state'], 'partial');
    });

    test('scanner completes only after all phases and durable inventory finish', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['discovery']!['state'], 'completed');
      expect(capabilityRows['scanner']!['state'], 'completed');
      expect(capabilityRows['resource_health_manager']!['state'], 'completed');
    });

    test('resumed scan restores earlier completed phases from its durable journal', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.restoreCompletedPhases(const ['dns', 'domain']);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'completed');
      expect(
        KingNetMelliCapabilityRuntime.diagnostics()['completedPhases'],
        containsAll(const ['dns', 'domain', 'ip', 'sni']),
      );
    });

    test('all phase markers still cannot complete scanner with a pending inventory cursor', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: false,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'partial');
      expect(capabilityRows['discovery']!['state'], 'partial');
    });

    test('single-destination traffic success is probe evidence, not stable validation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 1,
      );
      var diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      var validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['passed'], 1);
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 0);

      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'completed');
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 1);
    });

    test('stable flag cannot complete validation with fewer than two destinations', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'global', destinations: 1, stable: true,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['stableFailed'], 1);
    });

    test('UDP, CDN, transformation and repair require adapter-backed evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(probes: 10, responses: 0, rangeComplete: true, fullInventoryComplete: false);
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 0, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: false, coverageComplete: false,
      );
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true, tunnelImproved: false, coverageComplete: false,
      );
      var capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'partial');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'partial');
      expect(capabilityRows['compatibility']!['state'], 'partial');

      KingNetMelliCapabilityRuntime.recordUdpDiscovery(probes: 10, responses: 2, rangeComplete: true, fullInventoryComplete: true);
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 2, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: true, coverageComplete: true,
      );
      // A preliminary result cannot register a pending repair.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: false, coverageComplete: true,
      );
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
        isEmpty,
      );
      // The exact changed strategy is registered immediately before the
      // stable multi-destination proof; that proof validates only this ID.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(evaluated: 5, accepted: 4, allResolved: true);
      capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'completed');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'completed');
      expect(capabilityRows['compatibility']!['state'], 'completed');
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpResponses'], 2);
      expect(evidence['cdnTunnelPasses'], 2);
      expect(evidence['validatedTransformations'], contains('fragment-v1'));
      expect(evidence['validatedRepairs'], contains('repair-a'));
      // A stable traffic proof is single-use; it cannot validate a second
      // strategy without another fresh multi-destination check.
      // A proof that happened before registration is stale and cannot be
      // replayed to validate a later repair strategy.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-b', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
        isNot(contains('repair-b')),
      );
    });

    test('capability catalog is resolved once per run without claiming adapters are active', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final initialResolutions = KingNetMelliCapabilityRuntime.adapterEvidence()['capabilityResolutions'];
      expect(initialResolutions, KingNationalScannerCapability.registry.length);
      KingNetMelliCapabilityRuntime.recordConfigPlan(8);
      KingNetMelliCapabilityRuntime.recordConfigPlan(8);
      expect(KingNetMelliCapabilityRuntime.adapterEvidence()['capabilityResolutions'], initialResolutions);
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      expect(capabilityRows['multi_capability_connector']!['state'], 'running');
      expect((diagnostics['adapterEvidence'] as Map)['adapterInvocations'], 0);
    });

    test('capability and capability connector require successful resolution/invocation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(resolved: 3, unresolved: 1);
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: false, allRequiredAdaptersConnected: false);
      var capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'partial');
      expect(capabilityRows['multi_capability_connector']!['state'], 'partial');
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(resolved: 4, unresolved: 0);
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: true, allRequiredAdaptersConnected: true);
      capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      // One successful adapter and a caller assertion cannot complete the
      // aggregate connector without all durable phases and stable TUN proof.
      expect(capabilityRows['multi_capability_connector']!['state'], 'partial');
    });

    test('capability connector requires every scan adapter and stable tunnel evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 1);
      }
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      var connector = (KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_capability_connector');
      expect(connector['state'], 'partial');

      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNetMelliCapabilityRuntime.recordAdapterInvocation(
          adapterId: 'net_melli_scan_phase_$phase',
          succeeded: true,
          allRequiredAdaptersConnected: false,
        );
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      connector = (KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_capability_connector');
      expect(connector['state'], 'completed');
    });

    test('adapter evidence is reset between independent network runs', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1',
        applied: true,
        tunnelTrafficPassed: true,
        coverageComplete: true,
      );
      final beforeReset = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(beforeReset['transformAttempts'], 1);
      expect(beforeReset['validatedTransformations'], contains('fragment-v1'));

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['transformAttempts'], 0);
      expect(evidence['validatedTransformations'], isEmpty);
      expect(evidence['validatedRepairs'], isEmpty);
    });

    test('rejects empty success and sanitizes malformed route evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 0, stable: true,
      );
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: -4,
        globalTls: 0,
        domesticIpv6: -2,
        globalIpv6: 0,
        confidence: double.nan,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(
        probes: 2, responses: 9, rangeComplete: true,
        fullInventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 2, successfulHandshakes: 7,
        tunnelPasses: 8, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(
        evaluated: 3, accepted: 11, allResolved: true,
      );
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(
        resolved: -5, unresolved: -2,
      );
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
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
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      expect(capabilityRows['scanner']!['state'], 'partial');
    });

    test('resumed UDP and CDN journal totals do not multiply across slices', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (var slice = 0; slice < 3; slice++) {
        KingNetMelliCapabilityRuntime.recordUdpDiscovery(
          probes: 18, responses: 6, rangeComplete: false,
          fullInventoryComplete: false,
        );
        KingNetMelliCapabilityRuntime.recordCdnValidation(
          candidates: 24, successfulHandshakes: 3,
          tunnelPasses: 0, inventoryComplete: false,
        );
      }
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpProbes'], 18);
      expect(evidence['udpResponses'], 6);
      expect(evidence['cdnCandidates'], 24);
      expect(evidence['cdnHandshakes'], 3);
    });

    test('network intelligence completes on a fully verified route class, not success ratio alone', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 3,
        globalTls: 0,
        domesticIpv6: 0,
        globalIpv6: 0,
        confidence: 0.2325,
        routeClassificationVerified: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['network_intelligence']!['state'], 'completed');
      expect(
        (KingNetMelliCapabilityRuntime.diagnostics()['routeEvidence'] as Map)['classificationVerified'],
        isTrue,
      );
    });

    test('does not mark preflight-only work as real tunnel validation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['real_traffic_validator']!['state'], 'deferred');
      expect(
        capabilityRows['real_traffic_validator']!['detail'],
        'requires_connected_tunnel_probe',
      );
    });

    test('rejects stale asynchronous lifecycle and adapter evidence after a newer run starts', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);

      KingNetMelliCapabilityRuntime.restoreCompletedPhases(
        const <String>['dns', 'ip'],
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.phaseStarted('dns', runToken: staleToken);
      KingNetMelliCapabilityRuntime.phaseCompleted('dns', evidence: 5, runToken: staleToken);
      KingNetMelliCapabilityRuntime.recordConfigPlan(12, runToken: staleToken);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(
        probes: 20, responses: 8, rangeComplete: true,
        fullInventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 10, successfulHandshakes: 4, tunnelPasses: 0,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(
        evaluated: 10, accepted: 8, allResolved: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(
        adapterId: 'stale_adapter', succeeded: true,
        allRequiredAdaptersConnected: true, runToken: staleToken,
      );

      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpProbes'], 0);
      expect((KingNetMelliCapabilityRuntime.diagnostics()['plannedVariants']), 0);
      expect(evidence['udpResponses'], 0);
      expect(evidence['cdnCandidates'], 0);
      expect(evidence['cdnHandshakes'], 0);
      expect(evidence['compatibilityEvaluations'], 0);
      expect(evidence['adapterInvocations'], 0);
      expect(evidence['activeAdapters'], isEmpty);
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'idle');
      expect(KingNetMelliCapabilityRuntime.diagnostics()['completedPhases'], isEmpty);
      expect(capabilityRows['connection_orchestrator']!['state'], 'running');
      expect(capabilityRows['compatibility']!['state'], 'idle');
      expect(capabilityRows['multi_capability_connector']!['state'], 'running');
    });

    test('rejects stale network, inventory and resource snapshots after a newer run starts', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: 'a' * 64,
        operatorIdentity: 'mci',
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 5,
        globalTls: 0,
        domesticIpv6: 4,
        globalIpv6: 0,
        confidence: 1,
        routeClassificationVerified: true,
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 100,
        ipv6Resources: 200,
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 64,
        sliceBudgetMs: 60000,
        batchPorts: 128,
        runToken: staleToken,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      expect(
        KingNetMelliCapabilityRuntime.recordTrafficValidation(
          true,
          mode: 'national',
          destinations: 2,
          stable: true,
          runToken: staleToken,
        ),
        isFalse,
      );
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'stale-national-repair',
        evaluated: true,
        changed: true,
        tunnelImproved: true,
        coverageComplete: true,
        runToken: staleToken,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['real_traffic_validator']!['state'], 'idle');
      expect(capabilityRows['connection_orchestrator']!['state'], 'running');
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final token = KingNetMelliCapabilityRuntime.runToken;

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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final oldRun = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNetMelliCapabilityRuntime.recordTransformationExecution(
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
      KingNetMelliCapabilityRuntime.recordFailure(
        'stale-run-failure',
        runToken: oldRun,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['staleEvidenceRejected'], 3);
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'idle');
      expect(capabilityRows['compatibility']!['state'], 'idle');
      expect(diagnostics['lastFailure'], '');
      expect(KingNetMelliCapabilityRuntime.adapterEvidence()['transformAttempts'], 0);
      expect(KingNationalScannerCapability.diagnostics()['recordCount'], 0);
    });
  });
}
)));
        expect(mobileProfile, matches(RegExp(r'^[a-f0-9]{64}
      } finally {
        natOpKey = previous;
      }
    });

    test('network identity keeps hashed fingerprint separate from operator metadata', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'c').join(),
        operatorIdentity: 'wifi|AS12880',
      );
      var diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['networkFingerprintHash'], List<String>.filled(64, 'c').join());
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880');

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: 'not-a-hash',
        operatorIdentity: 'wifi|AS12880<script>',
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['networkFingerprintHash'], '');
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880script');
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      // A known operator cannot substitute for a stable network fingerprint.
      expect(capabilityRows['network_identity']!['state'], 'partial');

      // An unavailable route/interface snapshot must not become SHA-256(empty).
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: '',
        operatorIdentity: 'unknown',
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final emptyIdentityCapabilities = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['networkFingerprintHash'], '');
      expect(emptyIdentityCapabilities['network_identity']!['state'], 'partial');
    });

    test('scanner completes only after all phases and durable inventory finish', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['discovery']!['state'], 'completed');
      expect(capabilityRows['scanner']!['state'], 'completed');
      expect(capabilityRows['resource_health_manager']!['state'], 'completed');
    });

    test('resumed scan restores earlier completed phases from its durable journal', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.restoreCompletedPhases(const ['dns', 'domain']);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'completed');
      expect(
        KingNetMelliCapabilityRuntime.diagnostics()['completedPhases'],
        containsAll(const ['dns', 'domain', 'ip', 'sni']),
      );
    });

    test('all phase markers still cannot complete scanner with a pending inventory cursor', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: false,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'partial');
      expect(capabilityRows['discovery']!['state'], 'partial');
    });

    test('single-destination traffic success is probe evidence, not stable validation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 1,
      );
      var diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      var validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['passed'], 1);
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 0);

      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'completed');
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 1);
    });

    test('stable flag cannot complete validation with fewer than two destinations', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'global', destinations: 1, stable: true,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['stableFailed'], 1);
    });

    test('UDP, CDN, transformation and repair require adapter-backed evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(probes: 10, responses: 0, rangeComplete: true, fullInventoryComplete: false);
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 0, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: false, coverageComplete: false,
      );
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true, tunnelImproved: false, coverageComplete: false,
      );
      var capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'partial');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'partial');
      expect(capabilityRows['compatibility']!['state'], 'partial');

      KingNetMelliCapabilityRuntime.recordUdpDiscovery(probes: 10, responses: 2, rangeComplete: true, fullInventoryComplete: true);
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 2, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: true, coverageComplete: true,
      );
      // A preliminary result cannot register a pending repair.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: false, coverageComplete: true,
      );
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
        isEmpty,
      );
      // The exact changed strategy is registered immediately before the
      // stable multi-destination proof; that proof validates only this ID.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(evaluated: 5, accepted: 4, allResolved: true);
      capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'completed');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'completed');
      expect(capabilityRows['compatibility']!['state'], 'completed');
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpResponses'], 2);
      expect(evidence['cdnTunnelPasses'], 2);
      expect(evidence['validatedTransformations'], contains('fragment-v1'));
      expect(evidence['validatedRepairs'], contains('repair-a'));
      // A stable traffic proof is single-use; it cannot validate a second
      // strategy without another fresh multi-destination check.
      // A proof that happened before registration is stale and cannot be
      // replayed to validate a later repair strategy.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-b', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
        isNot(contains('repair-b')),
      );
    });

    test('capability catalog is resolved once per run without claiming adapters are active', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final initialResolutions = KingNetMelliCapabilityRuntime.adapterEvidence()['capabilityResolutions'];
      expect(initialResolutions, KingNationalScannerCapability.registry.length);
      KingNetMelliCapabilityRuntime.recordConfigPlan(8);
      KingNetMelliCapabilityRuntime.recordConfigPlan(8);
      expect(KingNetMelliCapabilityRuntime.adapterEvidence()['capabilityResolutions'], initialResolutions);
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      expect(capabilityRows['multi_capability_connector']!['state'], 'running');
      expect((diagnostics['adapterEvidence'] as Map)['adapterInvocations'], 0);
    });

    test('capability and capability connector require successful resolution/invocation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(resolved: 3, unresolved: 1);
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: false, allRequiredAdaptersConnected: false);
      var capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'partial');
      expect(capabilityRows['multi_capability_connector']!['state'], 'partial');
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(resolved: 4, unresolved: 0);
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: true, allRequiredAdaptersConnected: true);
      capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      // One successful adapter and a caller assertion cannot complete the
      // aggregate connector without all durable phases and stable TUN proof.
      expect(capabilityRows['multi_capability_connector']!['state'], 'partial');
    });

    test('capability connector requires every scan adapter and stable tunnel evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 1);
      }
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      var connector = (KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_capability_connector');
      expect(connector['state'], 'partial');

      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNetMelliCapabilityRuntime.recordAdapterInvocation(
          adapterId: 'net_melli_scan_phase_$phase',
          succeeded: true,
          allRequiredAdaptersConnected: false,
        );
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      connector = (KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_capability_connector');
      expect(connector['state'], 'completed');
    });

    test('adapter evidence is reset between independent network runs', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1',
        applied: true,
        tunnelTrafficPassed: true,
        coverageComplete: true,
      );
      final beforeReset = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(beforeReset['transformAttempts'], 1);
      expect(beforeReset['validatedTransformations'], contains('fragment-v1'));

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['transformAttempts'], 0);
      expect(evidence['validatedTransformations'], isEmpty);
      expect(evidence['validatedRepairs'], isEmpty);
    });

    test('rejects empty success and sanitizes malformed route evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 0, stable: true,
      );
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: -4,
        globalTls: 0,
        domesticIpv6: -2,
        globalIpv6: 0,
        confidence: double.nan,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(
        probes: 2, responses: 9, rangeComplete: true,
        fullInventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 2, successfulHandshakes: 7,
        tunnelPasses: 8, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(
        evaluated: 3, accepted: 11, allResolved: true,
      );
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(
        resolved: -5, unresolved: -2,
      );
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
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
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      expect(capabilityRows['scanner']!['state'], 'partial');
    });

    test('resumed UDP and CDN journal totals do not multiply across slices', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (var slice = 0; slice < 3; slice++) {
        KingNetMelliCapabilityRuntime.recordUdpDiscovery(
          probes: 18, responses: 6, rangeComplete: false,
          fullInventoryComplete: false,
        );
        KingNetMelliCapabilityRuntime.recordCdnValidation(
          candidates: 24, successfulHandshakes: 3,
          tunnelPasses: 0, inventoryComplete: false,
        );
      }
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpProbes'], 18);
      expect(evidence['udpResponses'], 6);
      expect(evidence['cdnCandidates'], 24);
      expect(evidence['cdnHandshakes'], 3);
    });

    test('network intelligence completes on a fully verified route class, not success ratio alone', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 3,
        globalTls: 0,
        domesticIpv6: 0,
        globalIpv6: 0,
        confidence: 0.2325,
        routeClassificationVerified: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['network_intelligence']!['state'], 'completed');
      expect(
        (KingNetMelliCapabilityRuntime.diagnostics()['routeEvidence'] as Map)['classificationVerified'],
        isTrue,
      );
    });

    test('does not mark preflight-only work as real tunnel validation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['real_traffic_validator']!['state'], 'deferred');
      expect(
        capabilityRows['real_traffic_validator']!['detail'],
        'requires_connected_tunnel_probe',
      );
    });

    test('rejects stale asynchronous lifecycle and adapter evidence after a newer run starts', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);

      KingNetMelliCapabilityRuntime.restoreCompletedPhases(
        const <String>['dns', 'ip'],
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.phaseStarted('dns', runToken: staleToken);
      KingNetMelliCapabilityRuntime.phaseCompleted('dns', evidence: 5, runToken: staleToken);
      KingNetMelliCapabilityRuntime.recordConfigPlan(12, runToken: staleToken);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(
        probes: 20, responses: 8, rangeComplete: true,
        fullInventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 10, successfulHandshakes: 4, tunnelPasses: 0,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(
        evaluated: 10, accepted: 8, allResolved: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(
        adapterId: 'stale_adapter', succeeded: true,
        allRequiredAdaptersConnected: true, runToken: staleToken,
      );

      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpProbes'], 0);
      expect((KingNetMelliCapabilityRuntime.diagnostics()['plannedVariants']), 0);
      expect(evidence['udpResponses'], 0);
      expect(evidence['cdnCandidates'], 0);
      expect(evidence['cdnHandshakes'], 0);
      expect(evidence['compatibilityEvaluations'], 0);
      expect(evidence['adapterInvocations'], 0);
      expect(evidence['activeAdapters'], isEmpty);
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'idle');
      expect(KingNetMelliCapabilityRuntime.diagnostics()['completedPhases'], isEmpty);
      expect(capabilityRows['connection_orchestrator']!['state'], 'running');
      expect(capabilityRows['compatibility']!['state'], 'idle');
      expect(capabilityRows['multi_capability_connector']!['state'], 'running');
    });

    test('rejects stale network, inventory and resource snapshots after a newer run starts', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: 'a' * 64,
        operatorIdentity: 'mci',
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 5,
        globalTls: 0,
        domesticIpv6: 4,
        globalIpv6: 0,
        confidence: 1,
        routeClassificationVerified: true,
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 100,
        ipv6Resources: 200,
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 64,
        sliceBudgetMs: 60000,
        batchPorts: 128,
        runToken: staleToken,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      expect(
        KingNetMelliCapabilityRuntime.recordTrafficValidation(
          true,
          mode: 'national',
          destinations: 2,
          stable: true,
          runToken: staleToken,
        ),
        isFalse,
      );
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'stale-national-repair',
        evaluated: true,
        changed: true,
        tunnelImproved: true,
        coverageComplete: true,
        runToken: staleToken,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['real_traffic_validator']!['state'], 'idle');
      expect(capabilityRows['connection_orchestrator']!['state'], 'running');
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final token = KingNetMelliCapabilityRuntime.runToken;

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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final oldRun = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNetMelliCapabilityRuntime.recordTransformationExecution(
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
      KingNetMelliCapabilityRuntime.recordFailure(
        'stale-run-failure',
        runToken: oldRun,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['staleEvidenceRejected'], 3);
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'idle');
      expect(capabilityRows['compatibility']!['state'], 'idle');
      expect(diagnostics['lastFailure'], '');
      expect(KingNetMelliCapabilityRuntime.adapterEvidence()['transformAttempts'], 0);
      expect(KingNationalScannerCapability.diagnostics()['recordCount'], 0);
    });
  });
}
)));
        expect(wifiProfile, isNot(contains('wifi|AS12880')));
        expect(mobileProfile, isNot(contains('mob|AS12345')));
        expect(wifiProfile, isNot(contains('example.com')));
      } finally {
        natOpKey = previous;
      }
    });

    test('network identity keeps hashed fingerprint separate from operator metadata', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: List<String>.filled(64, 'c').join(),
        operatorIdentity: 'wifi|AS12880',
      );
      var diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['networkFingerprintHash'], List<String>.filled(64, 'c').join());
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880');

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: 'not-a-hash',
        operatorIdentity: 'wifi|AS12880<script>',
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      expect(diagnostics['networkFingerprintHash'], '');
      expect(diagnostics['operatorIdentity'], 'wifi|AS12880script');
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      // A known operator cannot substitute for a stable network fingerprint.
      expect(capabilityRows['network_identity']!['state'], 'partial');

      // An unavailable route/interface snapshot must not become SHA-256(empty).
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: '',
        operatorIdentity: 'unknown',
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final emptyIdentityCapabilities = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['networkFingerprintHash'], '');
      expect(emptyIdentityCapabilities['network_identity']!['state'], 'partial');
    });

    test('scanner completes only after all phases and durable inventory finish', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['discovery']!['state'], 'completed');
      expect(capabilityRows['scanner']!['state'], 'completed');
      expect(capabilityRows['resource_health_manager']!['state'], 'completed');
    });

    test('resumed scan restores earlier completed phases from its durable journal', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.restoreCompletedPhases(const ['dns', 'domain']);
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 2400,
        ipv6Resources: 36,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 8,
        sliceBudgetMs: 30000,
        batchPorts: 4,
      );
      for (final phase in const ['ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'completed');
      expect(
        KingNetMelliCapabilityRuntime.diagnostics()['completedPhases'],
        containsAll(const ['dns', 'domain', 'ip', 'sni']),
      );
    });

    test('all phase markers still cannot complete scanner with a pending inventory cursor', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 10);
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: false,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'partial');
      expect(capabilityRows['discovery']!['state'], 'partial');
    });

    test('single-destination traffic success is probe evidence, not stable validation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 1,
      );
      var diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      var validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['passed'], 1);
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 0);

      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'completed');
      expect((diagnostics['trafficValidation'] as Map)['stablePassed'], 1);
    });

    test('stable flag cannot complete validation with fewer than two destinations', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'global', destinations: 1, stable: true,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final validator = (diagnostics['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'real_traffic_validator');
      expect(validator['state'], 'partial');
      expect((diagnostics['trafficValidation'] as Map)['stableFailed'], 1);
    });

    test('UDP, CDN, transformation and repair require adapter-backed evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(probes: 10, responses: 0, rangeComplete: true, fullInventoryComplete: false);
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 0, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: false, coverageComplete: false,
      );
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true, tunnelImproved: false, coverageComplete: false,
      );
      var capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'partial');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'partial');
      expect(capabilityRows['compatibility']!['state'], 'partial');

      KingNetMelliCapabilityRuntime.recordUdpDiscovery(probes: 10, responses: 2, rangeComplete: true, fullInventoryComplete: true);
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 5, successfulHandshakes: 3, tunnelPasses: 2, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1', applied: true, tunnelTrafficPassed: true, coverageComplete: true,
      );
      // A preliminary result cannot register a pending repair.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: false, coverageComplete: true,
      );
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
        isEmpty,
      );
      // The exact changed strategy is registered immediately before the
      // stable multi-destination proof; that proof validates only this ID.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-a', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(evaluated: 5, accepted: 4, allResolved: true);
      capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'completed');
      expect(capabilityRows['ai_repair_optimization']!['state'], 'completed');
      expect(capabilityRows['compatibility']!['state'], 'completed');
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpResponses'], 2);
      expect(evidence['cdnTunnelPasses'], 2);
      expect(evidence['validatedTransformations'], contains('fragment-v1'));
      expect(evidence['validatedRepairs'], contains('repair-a'));
      // A stable traffic proof is single-use; it cannot validate a second
      // strategy without another fresh multi-destination check.
      // A proof that happened before registration is stale and cannot be
      // replayed to validate a later repair strategy.
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'repair-b', evaluated: true, changed: true,
        tunnelImproved: true, coverageComplete: true,
      );
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
        isNot(contains('repair-b')),
      );
    });

    test('capability catalog is resolved once per run without claiming adapters are active', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final initialResolutions = KingNetMelliCapabilityRuntime.adapterEvidence()['capabilityResolutions'];
      expect(initialResolutions, KingNationalScannerCapability.registry.length);
      KingNetMelliCapabilityRuntime.recordConfigPlan(8);
      KingNetMelliCapabilityRuntime.recordConfigPlan(8);
      expect(KingNetMelliCapabilityRuntime.adapterEvidence()['capabilityResolutions'], initialResolutions);
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      expect(capabilityRows['multi_capability_connector']!['state'], 'running');
      expect((diagnostics['adapterEvidence'] as Map)['adapterInvocations'], 0);
    });

    test('capability and capability connector require successful resolution/invocation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(resolved: 3, unresolved: 1);
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: false, allRequiredAdaptersConnected: false);
      var capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'partial');
      expect(capabilityRows['multi_capability_connector']!['state'], 'partial');
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(resolved: 4, unresolved: 0);
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(adapterId: 'dns-adapter', succeeded: true, allRequiredAdaptersConnected: true);
      capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      // One successful adapter and a caller assertion cannot complete the
      // aggregate connector without all durable phases and stable TUN proof.
      expect(capabilityRows['multi_capability_connector']!['state'], 'partial');
    });

    test('capability connector requires every scan adapter and stable tunnel evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNetMelliCapabilityRuntime.phaseStarted(phase);
        KingNetMelliCapabilityRuntime.phaseCompleted(phase, evidence: 1);
      }
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 2, stable: true,
      );
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      var connector = (KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_capability_connector');
      expect(connector['state'], 'partial');

      for (final phase in const ['dns', 'domain', 'ip', 'sni', 'config', 'complete']) {
        KingNetMelliCapabilityRuntime.recordAdapterInvocation(
          adapterId: 'net_melli_scan_phase_$phase',
          succeeded: true,
          allRequiredAdaptersConnected: false,
        );
      }
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false, inventoryComplete: true,
      );
      connector = (KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          .cast<Map>()
          .firstWhere((row) => row['id'] == 'multi_capability_connector');
      expect(connector['state'], 'completed');
    });

    test('adapter evidence is reset between independent network runs', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTransformationExecution(
        adapterId: 'fragment-v1',
        applied: true,
        tunnelTrafficPassed: true,
        coverageComplete: true,
      );
      final beforeReset = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(beforeReset['transformAttempts'], 1);
      expect(beforeReset['validatedTransformations'], contains('fragment-v1'));

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['transformAttempts'], 0);
      expect(evidence['validatedTransformations'], isEmpty);
      expect(evidence['validatedRepairs'], isEmpty);
    });

    test('rejects empty success and sanitizes malformed route evidence', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordTrafficValidation(
        true, mode: 'national', destinations: 0, stable: true,
      );
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: -4,
        globalTls: 0,
        domesticIpv6: -2,
        globalIpv6: 0,
        confidence: double.nan,
      );
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(
        probes: 2, responses: 9, rangeComplete: true,
        fullInventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 2, successfulHandshakes: 7,
        tunnelPasses: 8, inventoryComplete: true,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(
        evaluated: 3, accepted: 11, allResolved: true,
      );
      KingNetMelliCapabilityRuntime.recordCapabilityResolution(
        resolved: -5, unresolved: -2,
      );
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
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
      expect(capabilityRows['capability_orchestrator']!['state'], 'completed');
      expect(capabilityRows['scanner']!['state'], 'partial');
    });

    test('resumed UDP and CDN journal totals do not multiply across slices', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      for (var slice = 0; slice < 3; slice++) {
        KingNetMelliCapabilityRuntime.recordUdpDiscovery(
          probes: 18, responses: 6, rangeComplete: false,
          fullInventoryComplete: false,
        );
        KingNetMelliCapabilityRuntime.recordCdnValidation(
          candidates: 24, successfulHandshakes: 3,
          tunnelPasses: 0, inventoryComplete: false,
        );
      }
      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpProbes'], 18);
      expect(evidence['udpResponses'], 6);
      expect(evidence['cdnCandidates'], 24);
      expect(evidence['cdnHandshakes'], 3);
    });

    test('network intelligence completes on a fully verified route class, not success ratio alone', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 3,
        globalTls: 0,
        domesticIpv6: 0,
        globalIpv6: 0,
        confidence: 0.2325,
        routeClassificationVerified: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['network_intelligence']!['state'], 'completed');
      expect(
        (KingNetMelliCapabilityRuntime.diagnostics()['routeEvidence'] as Map)['classificationVerified'],
        isTrue,
      );
    });

    test('does not mark preflight-only work as real tunnel validation', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false,
        yielded: false,
        deferred: false,
        inventoryComplete: true,
      );
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['real_traffic_validator']!['state'], 'deferred');
      expect(
        capabilityRows['real_traffic_validator']!['detail'],
        'requires_connected_tunnel_probe',
      );
    });

    test('rejects stale asynchronous lifecycle and adapter evidence after a newer run starts', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);

      KingNetMelliCapabilityRuntime.restoreCompletedPhases(
        const <String>['dns', 'ip'],
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.phaseStarted('dns', runToken: staleToken);
      KingNetMelliCapabilityRuntime.phaseCompleted('dns', evidence: 5, runToken: staleToken);
      KingNetMelliCapabilityRuntime.recordConfigPlan(12, runToken: staleToken);
      KingNetMelliCapabilityRuntime.finishRun(
        cancelled: false, yielded: false, deferred: false,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordUdpDiscovery(
        probes: 20, responses: 8, rangeComplete: true,
        fullInventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordCdnValidation(
        candidates: 10, successfulHandshakes: 4, tunnelPasses: 0,
        inventoryComplete: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordCompatibilityEvaluation(
        evaluated: 10, accepted: 8, allResolved: true, runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordAdapterInvocation(
        adapterId: 'stale_adapter', succeeded: true,
        allRequiredAdaptersConnected: true, runToken: staleToken,
      );

      final evidence = KingNetMelliCapabilityRuntime.adapterEvidence();
      expect(evidence['udpProbes'], 0);
      expect((KingNetMelliCapabilityRuntime.diagnostics()['plannedVariants']), 0);
      expect(evidence['udpResponses'], 0);
      expect(evidence['cdnCandidates'], 0);
      expect(evidence['cdnHandshakes'], 0);
      expect(evidence['compatibilityEvaluations'], 0);
      expect(evidence['adapterInvocations'], 0);
      expect(evidence['activeAdapters'], isEmpty);
      final capabilityRows = {
        for (final row in KingNetMelliCapabilityRuntime.diagnostics()['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['scanner']!['state'], 'idle');
      expect(KingNetMelliCapabilityRuntime.diagnostics()['completedPhases'], isEmpty);
      expect(capabilityRows['connection_orchestrator']!['state'], 'running');
      expect(capabilityRows['compatibility']!['state'], 'idle');
      expect(capabilityRows['multi_capability_connector']!['state'], 'running');
    });

    test('rejects stale network, inventory and resource snapshots after a newer run starts', () {
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: 'a' * 64,
        operatorIdentity: 'mci',
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordNetworkEvidence(
        domesticTls: 5,
        globalTls: 0,
        domesticIpv6: 4,
        globalIpv6: 0,
        confidence: 1,
        routeClassificationVerified: true,
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordDiscoveryInventory(
        ipv4Resources: 100,
        ipv6Resources: 200,
        runToken: staleToken,
      );
      KingNetMelliCapabilityRuntime.recordResourceBudget(
        workers: 64,
        sliceBudgetMs: 60000,
        batchPorts: 128,
        runToken: staleToken,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final staleToken = KingNetMelliCapabilityRuntime.runToken;

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 30000);
      expect(
        KingNetMelliCapabilityRuntime.recordTrafficValidation(
          true,
          mode: 'national',
          destinations: 2,
          stable: true,
          runToken: staleToken,
        ),
        isFalse,
      );
      KingNetMelliCapabilityRuntime.recordRepairEvaluation(
        strategyId: 'stale-national-repair',
        evaluated: true,
        changed: true,
        tunnelImproved: true,
        coverageComplete: true,
        runToken: staleToken,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(capabilityRows['real_traffic_validator']!['state'], 'idle');
      expect(capabilityRows['connection_orchestrator']!['state'], 'running');
      expect(
        KingNetMelliCapabilityRuntime.adapterEvidence()['validatedRepairs'],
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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final token = KingNetMelliCapabilityRuntime.runToken;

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
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 30000);
      final oldRun = KingNetMelliCapabilityRuntime.runToken;
      KingNetMelliCapabilityRuntime.beginRun(nationalMode: false, sliceBudgetMs: 45000);

      KingNetMelliCapabilityRuntime.recordTransformationExecution(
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
      KingNetMelliCapabilityRuntime.recordFailure(
        'stale-run-failure',
        runToken: oldRun,
      );

      final diagnostics = KingNetMelliCapabilityRuntime.diagnostics();
      final capabilityRows = {
        for (final row in diagnostics['capabilities'] as List)
          (row as Map)['id'] as String: row,
      };
      expect(diagnostics['staleEvidenceRejected'], 3);
      expect(capabilityRows['dpi_traffic_transformation']!['state'], 'idle');
      expect(capabilityRows['compatibility']!['state'], 'idle');
      expect(diagnostics['lastFailure'], '');
      expect(KingNetMelliCapabilityRuntime.adapterEvidence()['transformAttempts'], 0);
      expect(KingNationalScannerCapability.diagnostics()['recordCount'], 0);
    });
  });
}
