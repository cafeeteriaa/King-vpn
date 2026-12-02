import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_capability_registry.dart';
import 'package:king_vpn/king_auto_switch.dart';
import 'package:king_vpn/king_network_engines.dart';

void main() {
  group('KING capability registry evidence contract', () {
    test('stable IDs and aliases resolve', () {
      final registry = KingCapabilityRegistry();
      final ids = registry.all.map((entry) => entry.id).toList();
      expect(ids.toSet(), hasLength(ids.length));
      expect(registry['sni-preservation']?.id, 'tls.sni_host_preservation');
      expect(registry['net-melli-detection']?.id,
          'network.global_domestic_evidence');
      expect(registry[' TLS.SNI_HOST_PRESERVATION ']?.id,
          'tls.sni_host_preservation');
      expect(registry['Tls.Sni_Host_Preservation']?.id,
          'tls.sni_host_preservation');
    });

    test('configuration alone cannot be VERIFIED', () {
      final registry = KingCapabilityRegistry();
      expect(
        () => registry.register(const KingCapabilityDescriptor(
          id: 'test.fake',
          name: 'Fake',
          category: 'test',
          description: 'No evidence',
          owner: 'test',
          status: KingCapabilityStatus.verified,
          securityClass: KingCapabilitySecurityClass.standard,
          evidence: KingCapabilityEvidence(configurationApplied: true),
        )),
        throwsArgumentError,
      );
    });

    test('VERIFIED requires runtime, traffic, leak checks and traceable evidence', () {
      const incomplete = KingCapabilityEvidence(
        configurationApplied: true,
        runtimeObserved: true,
        tunnelTrafficVerified: true,
        dnsLeakCheckPassed: true,
        ipLeakCheckPassed: true,
        testReference: 'device-lab-run-001',
      );
      expect(incomplete.supportsVerification, isFalse);
      final complete = KingCapabilityEvidence(
        configurationApplied: true,
        runtimeObserved: true,
        tunnelTrafficVerified: true,
        dnsLeakCheckPassed: true,
        ipLeakCheckPassed: true,
        testReference: 'device-lab-run-001',
        observedAt: DateTime.utc(2026, 12, 2),
      );
      expect(complete.supportsVerification, isTrue);
    });

    test('duplicate IDs, ID-to-alias collisions and alias collisions are rejected', () {
      final registry = KingCapabilityRegistry();
      const descriptor = KingCapabilityDescriptor(
        id: 'custom.one',
        name: 'One',
        category: 'test',
        description: 'x',
        owner: 'test',
        status: KingCapabilityStatus.pending,
        securityClass: KingCapabilitySecurityClass.standard,
        aliases: ['custom-alias'],
      );
      registry.register(descriptor);
      expect(() => registry.register(descriptor), throwsArgumentError);
      expect(
        () => registry.register(const KingCapabilityDescriptor(
          id: 'custom.two',
          name: 'Two',
          category: 'test',
          description: 'x',
          owner: 'test',
          status: KingCapabilityStatus.pending,
          securityClass: KingCapabilitySecurityClass.standard,
          aliases: ['custom-alias'],
        )),
        throwsArgumentError,
      );
      expect(
        () => registry.register(const KingCapabilityDescriptor(
          id: 'custom-alias',
          name: 'Collision',
          category: 'test',
          description: 'x',
          owner: 'test',
          status: KingCapabilityStatus.pending,
          securityClass: KingCapabilitySecurityClass.standard,
        )),
        throwsArgumentError,
      );
    });

    test('aliases resolve case-insensitively and updates are atomic', () {
      final registry = KingCapabilityRegistry();
      expect(registry['SNI-PRESERVATION']?.id, 'tls.sni_host_preservation');
      const conflicting = KingCapabilityDescriptor(
        id: 'tls.sni_host_preservation',
        name: 'SNI conflict',
        category: 'tls',
        description: 'must not steal another descriptor alias',
        owner: 'test',
        status: KingCapabilityStatus.pending,
        securityClass: KingCapabilitySecurityClass.standard,
        aliases: ['net-melli-detection'],
      );
      expect(() => registry.update(conflicting), throwsArgumentError);
      expect(registry['sni-preservation']?.id, 'tls.sni_host_preservation');
      expect(registry['net-melli-detection']?.id,
          'network.global_domestic_evidence');
      const replacement = KingCapabilityDescriptor(
        id: 'tls.sni_host_preservation',
        name: 'SNI',
        category: 'tls',
        description: 'updated',
        owner: 'test',
        status: KingCapabilityStatus.pending,
        securityClass: KingCapabilitySecurityClass.standard,
        aliases: ['replacement-alias'],
      );
      registry.update(replacement);
      expect(registry['sni-preservation'], isNull);
      expect(registry['REPLACEMENT-ALIAS']?.id,
          'tls.sni_host_preservation');
    });

    test('master catalog covers source modes, DNS, route, TLS and adapter gaps', () {
      final registry = KingCapabilityRegistry();
      for (final id in [
        'source.online_catalog',
        'source.offline_store',
        'source.personal_server',
        'source.personal_folder_discovery',
        'dns.doh_compatibility',
        'dns.dot_compatibility',
        'route.dynamic_mtu_discovery',
        'route.per_app_routing',
        'tls.http3_quic_compatibility',
        'adapter.masque',
        'dpi.packet_confusion_simulation',
      ]) {
        expect(registry[id], isNotNull, reason: 'Missing capability $id');
      }
      expect(registry['adapter.masque']?.status,
          KingCapabilityStatus.unsupported);
      expect(registry['dpi.packet_confusion_simulation']?.securityClass,
          KingCapabilitySecurityClass.isolatedLabOnly);
    });
  });

  group('single unified runtime', () {
    test('callback adapter delegates existing runtime and verifies its data plane', () async {
      var starts = 0;
      var verifications = 0;
      var stops = 0;
      final adapter = KingCallbackConnectionAdapter(
        id: 'xray',
        connectAndVerify: () async { starts++; return true; },
        verifyTraffic: () async { verifications++; return true; },
        disconnect: () async { stops++; },
      );
      final engine = KingUnifiedEngine(
        adapters: [adapter],
        catalog: KingNetworkEngineCatalog(),
      );
      final result = await engine.connect();
      expect(result.connected, isTrue);
      expect(result.engine, 'xray');
      expect(starts, 1);
      expect(verifications, 1);
      final activeGeneration = engine.generation;
      expect(engine.isCurrentGeneration(activeGeneration), isTrue);
      await engine.disconnect();
      expect(stops, 1);
      expect(engine.isCurrentGeneration(activeGeneration), isFalse);
    });

    test('failed second traffic verification rejects connection and releases adapter', () async {
      var stops = 0;
      final adapter = KingCallbackConnectionAdapter(
        id: 'xray',
        connectAndVerify: () async => true,
        verifyTraffic: () async => false,
        disconnect: () async { stops++; },
      );
      final engine = KingUnifiedEngine(
        adapters: [adapter],
        catalog: KingNetworkEngineCatalog(),
      );
      final result = await engine.connect();
      expect(result.connected, isFalse);
      expect(result.engine, isNull);
      expect(engine.activeEngine, isNull);
      expect(stops, 1);
    });

    test('callback adapter propagates an unconfirmed TUN release', () async {
      final adapter = KingCallbackConnectionAdapter(
        id: 'xray',
        connectAndVerify: () async => true,
        verifyTraffic: () async => true,
        disconnect: () async {
          throw StateError('TUN release unconfirmed');
        },
      );
      final engine = KingUnifiedEngine(
        adapters: [adapter],
        catalog: KingNetworkEngineCatalog(),
      );
      expect((await engine.connect()).connected, isTrue);
      await expectLater(engine.disconnect(), throwsStateError);
      expect(engine.activeEngine, isNull);
    });

    test('one lifecycle controller owns all adapter integrations', () {
      final engine = KingUnifiedEngine(
        adapters: const [],
        catalog: KingNetworkEngineCatalog(),
      );
      expect(engine.lifecycleOwnerCount, 1);
      expect(engine.registeredAdapterIds, isEmpty);
      expect(engine.capabilities['ech-preservation']?.status,
          KingCapabilityStatus.supported);
    });
  });
}
