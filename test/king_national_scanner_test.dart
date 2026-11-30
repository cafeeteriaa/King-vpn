import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';
import 'package:king_vpn/nnie_core.dart';
import 'package:king_vpn/prefs_store.dart';

void main() {
  group('KING National Scanner Engine capability registry', () {
    test('TLS reachability flags use the same strict-majority quorum as route health', () {
      expect(
        PilotNetworkProbe.tlsReachabilityVerified([12, 14, null, null, null]),
        isFalse,
      );
      expect(
        PilotNetworkProbe.tlsReachabilityVerified([12, 14, 16, null, null]),
        isTrue,
      );
      expect(
        PilotNetworkProbe.tlsReachabilityVerified([null, null, null, null, null]),
        isFalse,
      );
    });

    test('network intelligence rejects raw endpoint identifiers before persistence', () async {
      final key = NationalNetworkIntelligence.keyFor(
        'vless://user-secret@example.org:443',
        'xray',
      );
      expect(RegExp(r'^[0-9a-f]{64}
    test('registers existing SNI, fragmentation and DNS adapters', () {
      final ids = KingNationalScannerCapability.registry.map((e) => e.id).toSet();
      expect(ids, contains('sni_override'));
      expect(ids, contains('tls_hello_fragmentation'));
      expect(ids, contains('doh_resolver'));
      expect(ids, contains('tcp_segmentation_compatibility'));
    });

    test('keeps fake packet techniques explicit and does not mislabel them as implemented', () {
      final rows = {
        for (final row in KingNationalScannerCapability.registry) row.id: row,
      };
      expect(rows, contains('fake_tcp_packet'));
      expect(rows['fake_tcp_packet']!.status,
          KingNatCapabilityStatus.researchOnly);
      expect(rows['fake_tls_packet']!.status,
          KingNatCapabilityStatus.researchOnly);
      expect(rows['multi_disorder']!.status,
          KingNatCapabilityStatus.researchOnly);
    });

    test('distinguishes bridge-dependent transports from client adapters', () {
      final rows = {
        for (final row in KingNationalScannerCapability.registry) row.id: row,
      };
      expect(rows['transport_obfs4']!.status,
          KingNatCapabilityStatus.requiresServerInfrastructure);
      expect(rows['refraction_conjure']!.status,
          KingNatCapabilityStatus.requiresServerInfrastructure);
    });

    test('scanner mode uses independent network evidence and preserves unknown state', () {
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.domesticOnlyLikely,
        domesticTlsSuccesses: 2,
        globalTlsSuccesses: 0,
      ), isTrue);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.globalReachable,
        domesticTlsSuccesses: 0,
        globalTlsSuccesses: 2,
      ), isFalse);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.unknown,
        domesticTlsSuccesses: 0,
        globalTlsSuccesses: 0,
      ), isNull);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.domesticOnlyLikely,
        domesticTlsSuccesses: 1,
        globalTlsSuccesses: 0,
      ), isNull);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.globalReachable,
        domesticTlsSuccesses: 2,
        globalTlsSuccesses: 2,
      ), isNull);
    });

    test('scan report exposes route evidence separately from config validation', () {
      const report = KingNatScanReport(
        completed: true,
        timedOut: false,
        networkClass: NatNetworkClass.domesticOnlyLikely,
        nationalMode: true,
        dnsResolvers: 2,
        domainEndpoints: 3,
        ipEndpoints: 4,
        sniHandshakes: 5,
        alpnNegotiations: 2,
        configsValidated: 8,
        elapsedMs: 900,
        domesticTlsSuccesses: 3,
        globalTlsSuccesses: 0,
        domesticLatencyMs: 110,
        networkConfidence: 0.55,
        domesticIpv6Successes: 2,
        globalIpv6Successes: 0,
        domesticIpv6LatencyMs: 90,
        inventoryPassComplete: false,
        sliceYielded: true,
      );
      final map = report.toMap();
      expect(map['domesticTlsSuccesses'], 3);
      expect(map['globalTlsSuccesses'], 0);
      expect(map['inventoryPassComplete'], isFalse);
      expect(map['sliceYielded'], isTrue);
      expect(map['domesticIpv6Successes'], 2);
      expect(map['globalIpv6Successes'], 0);
      expect(map['domesticIpv6LatencyMs'], 90);
      expect(map['configsValidated'], 8);
    });

    test('disabled padding noise and unsupported fake packets are not claimed as ready', () {
      final rows = {
        for (final row in KingNationalScannerCapability.registry) row.id: row,
      };
      expect(rows['padding_noise']!.status, KingNatCapabilityStatus.incompatible);
      expect(rows['fake_tcp_packet']!.status, KingNatCapabilityStatus.researchOnly);
      expect(rows['udp_packet_forgery']!.status, KingNatCapabilityStatus.researchOnly);
    });

    test('restores baseline variant zero and bounds corrupted evidence', () async {
      await KingNationalScannerCapability.resetForTesting();
      SharedPreferences.setMockInitialValues(<String, Object>{
        'king_nat_strategy_memory_v1': jsonEncode(<String, Object?>{
          'version': 3,
          'profiles': <String, Object?>{
            'persisted-baseline-profile': <String, Object?>{
              '0': <String, Object?>{'a': 4, 's': 2, 'f': 2, 'l': 95, 't': 1760000000000},
              '1': <String, Object?>{'a': 2, 's': 99, 'f': 99, 'l': 80, 't': 1760000000001},
            },
          },
          'sni': <String, Object?>{},
          'alpn': <String, Object?>{},
          'sniEvidence': 7,
          'alpnEvidence': 9,
        }),
      });
      await KingNationalScannerCapability.load();
      final report = KingNationalScannerCapability.diagnostics();
      expect(report['attempts'], 6);
      expect(report['realTrafficSuccesses'], 4);
      expect(report['realTrafficFailures'], 2);
      expect(report['sniProbeEvidence'], 7);
      expect(report['alpnProbeEvidence'], 9);
    });

    test('records baseline variant zero in real-traffic learning', () {
      final before = KingNationalScannerCapability.diagnostics();
      KingNationalScannerCapability.recordVariantOutcome(
        0,
        true,
        profile: 'unit-test-baseline-profile',
        latencyMs: 120,
      );
      final after = KingNationalScannerCapability.diagnostics();

      expect(after['attempts'], (before['attempts'] as int) + 1);
      expect(after['realTrafficSuccesses'],
          (before['realTrafficSuccesses'] as int) + 1);
    });

    test('rejects invalid variant outcomes without changing learning counters', () {
      final before = KingNationalScannerCapability.diagnostics();
      KingNationalScannerCapability.recordVariantOutcome(
        -1,
        true,
        profile: 'invalid-negative',
      );
      KingNationalScannerCapability.recordVariantOutcome(
        1 << 30,
        false,
        profile: 'invalid-large',
      );
      final after = KingNationalScannerCapability.diagnostics();

      expect(after['attempts'], before['attempts']);
      expect(after['realTrafficSuccesses'], before['realTrafficSuccesses']);
      expect(after['realTrafficFailures'], before['realTrafficFailures']);
    });

    test('network identity accepts only an exact SHA-256 fingerprint', () {
      const valid = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const invalid = <String>[
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaax',
        'xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaag',
      ];

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 1000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: valid.toUpperCase(),
        operatorIdentity: 'mci',
      );
      expect(KingNetMelliCapabilityRuntime.diagnostics()['networkFingerprintHash'], valid);

      for (final fingerprint in invalid) {
        KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 1000);
        KingNetMelliCapabilityRuntime.recordNetworkIdentity(
          fingerprintHash: fingerprint,
          operatorIdentity: 'mci',
        );
        expect(
          KingNetMelliCapabilityRuntime.diagnostics()['networkFingerprintHash'],
          isEmpty,
          reason: 'Rejected malformed fingerprint: $fingerprint',
        );
      }
    });

    test('diagnostics never expose raw endpoints or credentials', () {
      final report = KingNationalScannerCapability.diagnostics();
      expect(report, contains('variantCatalogSize'));
      expect(report, contains('realTrafficSuccesses'));
      expect(report, contains('routeEvidence'));
      expect((report['routeEvidence'] as Map), contains('domesticIpv6Successes'));
      expect(report, isNot(contains('uuid')));
      expect(report, isNot(contains('vless://')));
      expect(report, isNot(contains('password')));
    });
  });
}
).hasMatch(key), isTrue);
      expect(
        NationalNetworkIntelligence.memoryFor('vless://user-secret@example.org:443').attempts,
        0,
      );
      await expectLater(
        NationalNetworkIntelligence.record(
          endpointKey: 'vless://user-secret@example.org:443',
          success: true,
          elapsedMs: 120,
          stableForFiveMinutes: false,
        ),
        throwsArgumentError,
      );
      expect(
        () => NationalNetworkIntelligence.keyFor('', 'xray'),
        throwsArgumentError,
      );
    });


    test('registers existing SNI, fragmentation and DNS adapters', () {
      final ids = KingNationalScannerCapability.registry.map((e) => e.id).toSet();
      expect(ids, contains('sni_override'));
      expect(ids, contains('tls_hello_fragmentation'));
      expect(ids, contains('doh_resolver'));
      expect(ids, contains('tcp_segmentation_compatibility'));
    });

    test('keeps fake packet techniques explicit and does not mislabel them as implemented', () {
      final rows = {
        for (final row in KingNationalScannerCapability.registry) row.id: row,
      };
      expect(rows, contains('fake_tcp_packet'));
      expect(rows['fake_tcp_packet']!.status,
          KingNatCapabilityStatus.researchOnly);
      expect(rows['fake_tls_packet']!.status,
          KingNatCapabilityStatus.researchOnly);
      expect(rows['multi_disorder']!.status,
          KingNatCapabilityStatus.researchOnly);
    });

    test('distinguishes bridge-dependent transports from client adapters', () {
      final rows = {
        for (final row in KingNationalScannerCapability.registry) row.id: row,
      };
      expect(rows['transport_obfs4']!.status,
          KingNatCapabilityStatus.requiresServerInfrastructure);
      expect(rows['refraction_conjure']!.status,
          KingNatCapabilityStatus.requiresServerInfrastructure);
    });

    test('scanner mode uses independent network evidence and preserves unknown state', () {
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.domesticOnlyLikely,
        domesticTlsSuccesses: 2,
        globalTlsSuccesses: 0,
      ), isTrue);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.globalReachable,
        domesticTlsSuccesses: 0,
        globalTlsSuccesses: 2,
      ), isFalse);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.unknown,
        domesticTlsSuccesses: 0,
        globalTlsSuccesses: 0,
      ), isNull);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.domesticOnlyLikely,
        domesticTlsSuccesses: 1,
        globalTlsSuccesses: 0,
      ), isNull);
      expect(KingNationalScannerCapability.chooseNationalMode(
        diagnosis: NatNetworkClass.globalReachable,
        domesticTlsSuccesses: 2,
        globalTlsSuccesses: 2,
      ), isNull);
    });

    test('scan report exposes route evidence separately from config validation', () {
      const report = KingNatScanReport(
        completed: true,
        timedOut: false,
        networkClass: NatNetworkClass.domesticOnlyLikely,
        nationalMode: true,
        dnsResolvers: 2,
        domainEndpoints: 3,
        ipEndpoints: 4,
        sniHandshakes: 5,
        alpnNegotiations: 2,
        configsValidated: 8,
        elapsedMs: 900,
        domesticTlsSuccesses: 3,
        globalTlsSuccesses: 0,
        domesticLatencyMs: 110,
        networkConfidence: 0.55,
        domesticIpv6Successes: 2,
        globalIpv6Successes: 0,
        domesticIpv6LatencyMs: 90,
        inventoryPassComplete: false,
        sliceYielded: true,
      );
      final map = report.toMap();
      expect(map['domesticTlsSuccesses'], 3);
      expect(map['globalTlsSuccesses'], 0);
      expect(map['inventoryPassComplete'], isFalse);
      expect(map['sliceYielded'], isTrue);
      expect(map['domesticIpv6Successes'], 2);
      expect(map['globalIpv6Successes'], 0);
      expect(map['domesticIpv6LatencyMs'], 90);
      expect(map['configsValidated'], 8);
    });

    test('disabled padding noise and unsupported fake packets are not claimed as ready', () {
      final rows = {
        for (final row in KingNationalScannerCapability.registry) row.id: row,
      };
      expect(rows['padding_noise']!.status, KingNatCapabilityStatus.incompatible);
      expect(rows['fake_tcp_packet']!.status, KingNatCapabilityStatus.researchOnly);
      expect(rows['udp_packet_forgery']!.status, KingNatCapabilityStatus.researchOnly);
    });

    test('restores baseline variant zero and bounds corrupted evidence', () async {
      await KingNationalScannerCapability.resetForTesting();
      SharedPreferences.setMockInitialValues(<String, Object>{
        'king_nat_strategy_memory_v1': jsonEncode(<String, Object?>{
          'version': 3,
          'profiles': <String, Object?>{
            'persisted-baseline-profile': <String, Object?>{
              '0': <String, Object?>{'a': 4, 's': 2, 'f': 2, 'l': 95, 't': 1760000000000},
              '1': <String, Object?>{'a': 2, 's': 99, 'f': 99, 'l': 80, 't': 1760000000001},
            },
          },
          'sni': <String, Object?>{},
          'alpn': <String, Object?>{},
          'sniEvidence': 7,
          'alpnEvidence': 9,
        }),
      });
      await KingNationalScannerCapability.load();
      final report = KingNationalScannerCapability.diagnostics();
      expect(report['attempts'], 6);
      expect(report['realTrafficSuccesses'], 4);
      expect(report['realTrafficFailures'], 2);
      expect(report['sniProbeEvidence'], 7);
      expect(report['alpnProbeEvidence'], 9);
    });

    test('records baseline variant zero in real-traffic learning', () {
      final before = KingNationalScannerCapability.diagnostics();
      KingNationalScannerCapability.recordVariantOutcome(
        0,
        true,
        profile: 'unit-test-baseline-profile',
        latencyMs: 120,
      );
      final after = KingNationalScannerCapability.diagnostics();

      expect(after['attempts'], (before['attempts'] as int) + 1);
      expect(after['realTrafficSuccesses'],
          (before['realTrafficSuccesses'] as int) + 1);
    });

    test('rejects invalid variant outcomes without changing learning counters', () {
      final before = KingNationalScannerCapability.diagnostics();
      KingNationalScannerCapability.recordVariantOutcome(
        -1,
        true,
        profile: 'invalid-negative',
      );
      KingNationalScannerCapability.recordVariantOutcome(
        1 << 30,
        false,
        profile: 'invalid-large',
      );
      final after = KingNationalScannerCapability.diagnostics();

      expect(after['attempts'], before['attempts']);
      expect(after['realTrafficSuccesses'], before['realTrafficSuccesses']);
      expect(after['realTrafficFailures'], before['realTrafficFailures']);
    });

    test('network identity accepts only an exact SHA-256 fingerprint', () {
      const valid = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const invalid = <String>[
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaax',
        'xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaag',
      ];

      KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 1000);
      KingNetMelliCapabilityRuntime.recordNetworkIdentity(
        fingerprintHash: valid.toUpperCase(),
        operatorIdentity: 'mci',
      );
      expect(KingNetMelliCapabilityRuntime.diagnostics()['networkFingerprintHash'], valid);

      for (final fingerprint in invalid) {
        KingNetMelliCapabilityRuntime.beginRun(nationalMode: true, sliceBudgetMs: 1000);
        KingNetMelliCapabilityRuntime.recordNetworkIdentity(
          fingerprintHash: fingerprint,
          operatorIdentity: 'mci',
        );
        expect(
          KingNetMelliCapabilityRuntime.diagnostics()['networkFingerprintHash'],
          isEmpty,
          reason: 'Rejected malformed fingerprint: $fingerprint',
        );
      }
    });

    test('diagnostics never expose raw endpoints or credentials', () {
      final report = KingNationalScannerCapability.diagnostics();
      expect(report, contains('variantCatalogSize'));
      expect(report, contains('realTrafficSuccesses'));
      expect(report, contains('routeEvidence'));
      expect((report['routeEvidence'] as Map), contains('domesticIpv6Successes'));
      expect(report, isNot(contains('uuid')));
      expect(report, isNot(contains('vless://')));
      expect(report, isNot(contains('password')));
    });
  });
}
