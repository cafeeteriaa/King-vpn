import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart' show corroboratePilotStrategy, PilotNetworkProbe, NatNetworkDiagnosis, KingNetworkState, KingNetworkStateClassifier;
import 'package:king_vpn/nnie_core.dart' show NatNetworkClass;
import 'package:king_vpn/network_health.dart';

void main() {
  group('Smart Pilot route policy', () {
    test('independent network diagnosis also requires a strict majority', () {
      expect(NatNetworkDiagnosis.hasRouteQuorum(<bool>[true, true, false, false, false]), isFalse);
      expect(NatNetworkDiagnosis.hasRouteQuorum(<bool>[true, true, true, false, false]), isTrue);
      expect(NatNetworkDiagnosis.hasRouteQuorum(const <bool>[]), isFalse);
    });

    test('route classifier requires a strict majority and preserves unknown empty samples', () {
      expect(PilotNetworkProbe.classifySamples(<int?>[12, 14, null, null, null]), LinkHealth.degraded);
      expect(PilotNetworkProbe.classifySamples(<int?>[12, 14, 16, null, null]), LinkHealth.healthy);
      expect(PilotNetworkProbe.classifySamples(<int?>[null, null, null, null, null]), LinkHealth.unreachable);
      expect(PilotNetworkProbe.classifySamples(const <int?>[]), LinkHealth.unknown);
    });

    test('production route matrix uses the complete distinct domestic and global inventories', () {
      expect(PilotNetworkProbe.domesticTargets.toSet(), hasLength(PilotNetworkProbe.domesticTargets.length));
      expect(PilotNetworkProbe.globalTargets.toSet(), hasLength(PilotNetworkProbe.globalTargets.length));
      expect(PilotNetworkProbe.domesticTargets, contains('www.aparat.com'));
      expect(PilotNetworkProbe.domesticTargets, contains('www.filimo.com'));
      expect(PilotNetworkProbe.globalTargets, contains('www.cloudflare.com'));
      expect(PilotNetworkProbe.globalTargets, contains('www.youtube.com'));
      expect(
        PilotNetworkProbe.domesticTargets.toSet().intersection(
          PilotNetworkProbe.globalTargets.toSet(),
        ),
        isEmpty,
      );
    });

    test('route classifier requires a strict majority and preserves unknown empty samples', () {
      expect(
        PilotNetworkProbe.classifySamples(<int?>[12, 14, null, null, null]),
        LinkHealth.degraded,
      );
      expect(
        PilotNetworkProbe.classifySamples(<int?>[12, 14, 16, null, null]),
        LinkHealth.healthy,
      );
      expect(
        PilotNetworkProbe.classifySamples(<int?>[null, null, null, null, null]),
        LinkHealth.unreachable,
      );
      expect(PilotNetworkProbe.classifySamples(const <int?>[]), LinkHealth.unknown);
    });

    test('decisive domestic-only and offline classes are verified with complete samples', () {
      const domesticOnly = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 3,
        globalSuccesses: 0,
        domesticTlsReachabilityVerified: true,
      );
      const offline = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
      );
      const partial = NetworkEvidence(
        domestic: LinkHealth.degraded,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 2,
      );
      expect(domesticOnly.classificationVerified, isTrue);
      expect(offline.mode, DetectedNetworkMode.offline);
      expect(offline.classificationVerified, isTrue);
      expect(partial.classificationVerified, isFalse);
      expect(domesticOnly.toMap()['classificationVerified'], isTrue);
    });

    test('expanded route confidence scales to the actual ten-probe sample set', () {
      final evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 3,
        globalSuccesses: 0,
        domesticTlsReachabilityVerified: true,
      );
      expect(evidence.mode, DetectedNetworkMode.domesticOnly);
      expect(evidence.confidence, closeTo(0.2325, 0.0001));
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.domestic);
    });

    test('two of five successful TLS targets do not meet the production majority quorum', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.degraded,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 2,
        globalSuccesses: 0,
      );
      expect(evidence.mode, DetectedNetworkMode.unknown);
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });


    test('TLS acceptance and confidence require valid majority-sized evidence', () {
      const insufficient = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 2,
        globalSamples: 2,
        domesticSuccesses: 2,
        globalSuccesses: 2,
        domesticTlsReachabilityVerified: true,
        globalTlsReachabilityVerified: true,
      );
      expect(insufficient.acceptsTlsReachability(nationalOnly: true), isFalse);
      expect(insufficient.acceptsTlsReachability(nationalOnly: false), isFalse);
      expect(insufficient.confidence, closeTo(0.55, 0.0001));

      const impossibleCounters = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 4,
        globalSuccesses: 3,
        domesticTlsReachabilityVerified: true,
        globalTlsReachabilityVerified: true,
      );
      expect(impossibleCounters.confidence, 0);
      expect(impossibleCounters.classificationVerified, isFalse);
    });

    test('confidence reaches 1.0 when all six dedicated probes are verified', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        globalSuccesses: 3,
        domesticTlsReachabilityVerified: true,
        globalTlsReachabilityVerified: true,
      );
      expect(evidence.confidence, 1.0);
    });

    test('healthy routes require verified TLS and malformed aggregate evidence is rejected', () {
      const unverifiedHealthy = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 3,
      );
      expect(unverifiedHealthy.mode, DetectedNetworkMode.unknown);
      expect(unverifiedHealthy.classificationVerified, isFalse);
      expect(choosePilotNetworkStrategy(unverifiedHealthy),
          PilotNetworkStrategy.preserve);

      const expandedIpv6Inventory = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticIpv6Successes: 16,
        globalIpv6Successes: 11,
      );
      expect(expandedIpv6Inventory.hasValidCounters, isTrue);
      expect(choosePilotNetworkStrategy(expandedIpv6Inventory),
          PilotNetworkStrategy.preserve);

      const invalidLatency = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 5,
        globalSuccesses: 5,
        domesticLatencyMs: -1,
        domesticTlsReachabilityVerified: true,
        globalTlsReachabilityVerified: true,
      );
      expect(invalidLatency.mode, DetectedNetworkMode.unknown);
      expect(choosePilotNetworkStrategy(invalidLatency),
          PilotNetworkStrategy.preserve);
    });

    test('confidence remains bounded and lower when probe coverage is partial', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.degraded,
        global: LinkHealth.unknown,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 1,
        globalSuccesses: 0,
      );
      expect(evidence.confidence, greaterThan(0));
      expect(evidence.confidence, lessThan(1));
    });

    test('keeps IPv6 reachability separate from TLS route classification', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        globalSuccesses: 0,
        domesticTlsReachabilityVerified: true,
        domesticIpv6Successes: 2,
        globalIpv6Successes: 0,
        domesticIpv6LatencyMs: 85,
      );
      expect(evidence.mode, DetectedNetworkMode.domesticOnly);
      expect(evidence.toMap()['domesticIpv6Successes'], 2);
      expect(evidence.toMap()['globalIpv6Successes'], 0);
      expect(evidence.toMap()['domesticIpv6LatencyMs'], 85);
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.domestic);
    });

    test('failed attempts do not inflate reachability confidence', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 0,
        globalSuccesses: 0,
      );
      expect(evidence.confidence, 0);
      expect(evidence.mode, DetectedNetworkMode.offline);
    });

    test('one successful handshake gives only proportional confidence', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.degraded,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 1,
        globalSuccesses: 0,
      );
      expect(evidence.confidence, closeTo(0.55 / 6, 0.0001));
    });

    test('selects domestic only when global probes fail', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        globalSuccesses: 0,
        domesticLatencyMs: 140,
        domesticTlsReachabilityVerified: true,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.domestic);
    });

    test('selects global only when domestic probes fail', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.healthy,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 0,
        globalSuccesses: 3,
        globalLatencyMs: 190,
        globalTlsReachabilityVerified: true,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.global);
    });

    test('chooses materially faster route when both are reachable', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        globalSuccesses: 3,
        domesticLatencyMs: 120,
        globalLatencyMs: 280,
        domesticTlsReachabilityVerified: true,
        globalTlsReachabilityVerified: true,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.domestic);
    });

    test('preserves strategy when latency difference is insignificant', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        globalSuccesses: 3,
        domesticLatencyMs: 180,
        globalLatencyMs: 200,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });


    test('invalid latency and contradictory counters never select a faster route', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.healthy,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        globalSuccesses: 3,
        domesticLatencyMs: -10,
        globalLatencyMs: 200,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);

      const contradictory = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 1,
        globalSuccesses: 0,
      );
      expect(contradictory.mode, DetectedNetworkMode.unknown);
      expect(contradictory.classificationVerified, isFalse);
      expect(choosePilotNetworkStrategy(contradictory), PilotNetworkStrategy.preserve);
    });

    test('reports unknown mode when only one domestic endpoint responds', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.degraded,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
      );
      expect(evidence.mode, DetectedNetworkMode.unknown);
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });

    test('does not switch on a single responding endpoint', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.degraded,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticTlsReachabilityVerified: false,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });

    test('does not classify domestic-only when global IPv6 path is independently reachable', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        domesticTlsReachabilityVerified: true,
        globalIpv6Successes: 2,
      );
      expect(evidence.mode, DetectedNetworkMode.unknown);
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });

    test('endpoint-level TLS evidence survives IPv6 enrichment without aggregation', () {
      final at = DateTime.utc(2026, 11, 29, 9);
      final sample = PilotRouteEndpointSample(
        route: 'domestic',
        sourceId: 'pilot_tls:domestic:example.test',
        sampledAt: at,
        attempted: true,
        tlsSucceeded: true,
        latencyMs: 42,
      );
      final evidence = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 3,
        endpointSamples: <PilotRouteEndpointSample>[sample],
      );
      final enriched = evidence.withIpv6Evidence(
        domesticIpv6Successes: 1,
        globalIpv6Successes: 0,
      );
      expect(enriched.endpointSamples, hasLength(1));
      expect(enriched.endpointSamples.single.sourceId, sample.sourceId);
      expect(enriched.endpointSamples.single.latencyMs, 42);
      expect(enriched.toMap()['endpointEvidenceCount'], 1);
    });
    test('merges independent IPv6 hints before Smart Pilot route selection', () {
      const tlsOnly = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticSuccesses: 3,
        domesticTlsReachabilityVerified: true,
      );
      final merged = tlsOnly.withIpv6Evidence(
        domesticIpv6Successes: 0,
        globalIpv6Successes: 2,
      );
      expect(merged.mode, DetectedNetworkMode.unknown);
      expect(choosePilotNetworkStrategy(merged), PilotNetworkStrategy.preserve);
    });

    test('does not classify offline when global IPv6 path has independent reachability', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        globalIpv6Successes: 2,
      );
      expect(evidence.mode, DetectedNetworkMode.unknown);
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.global);
    });

    test('independent DNS diagnosis vetoes contradictory domestic-only selection', () {
      expect(
        corroboratePilotStrategy(
          PilotNetworkStrategy.domestic,
          NatNetworkClass.globalReachable,
        ),
        PilotNetworkStrategy.preserve,
      );
    });

    test('independent DNS diagnosis vetoes contradictory global-only selection', () {
      expect(
        corroboratePilotStrategy(
          PilotNetworkStrategy.global,
          NatNetworkClass.domesticOnlyLikely,
        ),
        PilotNetworkStrategy.preserve,
      );
    });

    test('transport-only DNS evidence does not override the dedicated offline quorum', () {
      expect(
        corroboratePilotStrategy(
          PilotNetworkStrategy.offline,
          NatNetworkClass.transportRestricted,
        ),
        PilotNetworkStrategy.offline,
      );
    });

    test('corroborated offline strategy remains eligible when diagnosis is unknown', () {
      expect(
        corroboratePilotStrategy(
          PilotNetworkStrategy.offline,
          NatNetworkClass.unknown,
        ),
        PilotNetworkStrategy.offline,
      );
    });

    test('DNS or transport degradation does not veto corroborated local-source fallback', () {
      for (final diagnosis in <NatNetworkClass>[
        NatNetworkClass.dnsDegraded,
        NatNetworkClass.transportRestricted,
      ]) {
        expect(
          corroboratePilotStrategy(PilotNetworkStrategy.offline, diagnosis),
          PilotNetworkStrategy.offline,
        );
      }
    });

    test('positive domestic or global diagnosis vetoes contradictory offline inference', () {
      for (final diagnosis in <NatNetworkClass>[
        NatNetworkClass.globalReachable,
        NatNetworkClass.domesticOnlyLikely,
      ]) {
        expect(
          corroboratePilotStrategy(PilotNetworkStrategy.offline, diagnosis),
          PilotNetworkStrategy.preserve,
        );
      }
    });

    test('does not infer offline from missing evidence', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unknown,
        global: LinkHealth.unknown,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });

    test('selects offline only after both route groups fail', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.offline);
    });

    test('uses directional IPv6 quorum to prioritize domestic source pool when TLS is filtered', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticIpv6Successes: 2,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.domestic);
    });

    test('uses directional IPv6 quorum to prioritize global source pool when TLS is filtered', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        globalIpv6Successes: 2,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.global);
    });

    test('preserves previous route when both IPv6 route groups are reachable but TLS is filtered', () {
      const evidence = NetworkEvidence(
        domestic: LinkHealth.unreachable,
        global: LinkHealth.unreachable,
        domesticSamples: 3,
        globalSamples: 3,
        domesticIpv6Successes: 2,
        globalIpv6Successes: 2,
      );
      expect(choosePilotNetworkStrategy(evidence), PilotNetworkStrategy.preserve);
    });
  });
  group('Net Melli network-change guard', () {
    test('fingerprint is stable regardless of interface ordering', () {
      final first = KingNetworkFingerprint.fromInterfaces(
        const <KingNetworkInterfaceSnapshot>[
          KingNetworkInterfaceSnapshot(name: 'wlan0', addresses: <String>['192.168.1.10', 'fe80::1']),
          KingNetworkInterfaceSnapshot(name: 'rmnet_data0', addresses: <String>['10.20.30.40']),
        ],
      );
      final second = KingNetworkFingerprint.fromInterfaces(
        const <KingNetworkInterfaceSnapshot>[
          KingNetworkInterfaceSnapshot(name: 'rmnet_data0', addresses: <String>['10.20.30.40']),
          KingNetworkInterfaceSnapshot(name: 'wlan0', addresses: <String>['fe80::1', '192.168.1.10']),
        ],
      );
      expect(first, second);
      expect(first, isNotEmpty);
    });

    test('VPN tunnel interfaces are excluded from the physical fingerprint', () {
      final physical = KingNetworkFingerprint.fromInterfaces(
        const <KingNetworkInterfaceSnapshot>[
          KingNetworkInterfaceSnapshot(name: 'wlan0', addresses: <String>['192.168.1.10']),
        ],
      );
      final withTunnel = KingNetworkFingerprint.fromInterfaces(
        const <KingNetworkInterfaceSnapshot>[
          KingNetworkInterfaceSnapshot(name: 'wlan0', addresses: <String>['192.168.1.10']),
          KingNetworkInterfaceSnapshot(name: 'tun0', addresses: <String>['10.8.0.2']),
          KingNetworkInterfaceSnapshot(name: 'xray0', addresses: <String>['10.8.0.3']),
          KingNetworkInterfaceSnapshot(name: 'v2ray0', addresses: <String>['10.8.0.4']),
          KingNetworkInterfaceSnapshot(name: 'wg0', addresses: <String>['10.8.0.5']),
        ],
      );
      expect(withTunnel, physical);
    });

    test('Android IPsec and XFRM VPN interfaces are excluded from physical fingerprint', () {
      expect(KingNetworkFingerprint.isVpnInterfaceName('ipsec0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('xfrm0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('tailscale0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('xray0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('v2ray0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('wg0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('awg0'), isTrue);
      expect(KingNetworkFingerprint.isActiveVpnServiceInterfaceName('awg0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('tunnel0'), isFalse);
      expect(KingNetworkFingerprint.isVpnInterfaceName('vpn-helper'), isFalse);
      expect(KingNetworkFingerprint.isVpnInterfaceName('gre0'), isTrue);
      expect(KingNetworkFingerprint.isVpnInterfaceName('warp0'), isTrue);
      expect(KingNetworkFingerprint.isActiveVpnServiceInterfaceName('tun0'), isTrue);
      expect(KingNetworkFingerprint.isActiveVpnServiceInterfaceName('wg0'), isTrue);
      expect(KingNetworkFingerprint.isActiveVpnServiceInterfaceName('gre0'), isFalse);
      expect(KingNetworkFingerprint.isActiveVpnServiceInterfaceName('warp0'), isFalse);
      expect(KingNetworkFingerprint.isVpnInterfaceName('rmnet_data0'), isFalse);
      final physical = KingNetworkFingerprint.fromInterfaces(
        const <KingNetworkInterfaceSnapshot>[
          KingNetworkInterfaceSnapshot(name: 'rmnet_data0', addresses: <String>['10.20.30.40']),
        ],
      );
      final withVpn = KingNetworkFingerprint.fromInterfaces(
        const <KingNetworkInterfaceSnapshot>[
          KingNetworkInterfaceSnapshot(name: 'rmnet_data0', addresses: <String>['10.20.30.40']),
          KingNetworkInterfaceSnapshot(name: 'ipsec0', addresses: <String>['10.0.0.2']),
          KingNetworkInterfaceSnapshot(name: 'xfrm0', addresses: <String>['10.0.0.3']),
          KingNetworkInterfaceSnapshot(name: 'tailscale0', addresses: <String>['100.64.0.1']),
        ],
      );
      expect(withVpn, physical);
    });

    test('missing interface and route evidence fails closed with an empty fingerprint', () {
      expect(KingNetworkFingerprint.withDefaultRoutes('', const <String>[]), isEmpty);
      final guard = KingNetworkScanGuard(initialFingerprint:
          KingNetworkFingerprint.withDefaultRoutes('', const <String>[]));
      expect(guard.shouldCancel, isTrue);
    });

    test('missing either physical interfaces or default-route evidence fails closed', () {
      expect(
        KingNetworkFingerprint.withDefaultRoutes(
          'wlan0|192.168.1.10', const <String>[],
        ),
        isEmpty,
      );
      expect(
        KingNetworkFingerprint.withDefaultRoutes(
          '', const <String>['v4:wlan0:0101A8C0:00000064'],
        ),
        isEmpty,
      );
      final noRoute = KingNetworkScanGuard(
        initialFingerprint: KingNetworkFingerprint.withDefaultRoutes(
          'wlan0|192.168.1.10', const <String>[],
        ),
      );
      expect(noRoute.shouldCancel, isTrue);
    });

    test('operator network type follows default-route interfaces, not all active links', () {
      expect(
        KingNetworkFingerprint.classifyDefaultRouteInterfaces(
          const <String>['v4:wlan0:0101A8C0:00000064'],
        ),
        'wifi',
      );
      expect(
        KingNetworkFingerprint.classifyDefaultRouteInterfaces(
          const <String>['v4:rmnet_data0:281E140A:00000032'],
        ),
        'mob',
      );
      expect(
        KingNetworkFingerprint.classifyDefaultRouteInterfaces(
          const <String>[
            'v4:wlan0:0101A8C0:00000064',
            'v6:rmnet_data0:281E140A:00000032',
          ],
        ),
        'mixed',
      );
      expect(
        KingNetworkFingerprint.classifyDefaultRouteInterfaces(
          const <String>['v4:tun0:0101A8C0:00000064'],
        ),
        'unknown',
      );
    });

    test('default route changes are detected even when both interfaces stay up', () {
      const interfaces = 'rmnet_data0|10.20.30.40;wlan0|192.168.1.10';
      final wifiRoute = KingNetworkFingerprint.withDefaultRoutes(
        interfaces, const <String>['v4:wlan0:0101A8C0:00000064']);
      final cellularRoute = KingNetworkFingerprint.withDefaultRoutes(
        interfaces, const <String>['v4:rmnet_data0:281E140A:00000032']);
      expect(KingNetworkFingerprint.changed(wifiRoute, cellularRoute), isTrue);
    });

    test('default-route parser ignores VPN tunnel routes and non-default routes', () {
      final routes = KingNetworkFingerprint.parseDefaultRoutes(
        ipv4Lines: const <String>[
          'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT',
          'wlan0 00000000 0101A8C0 0001 0 0 100 00000000 0 0 0',
          'tun0 00000000 0100000A 0001 0 0 1 00000000 0 0 0',
          'wlan0 0001A8C0 00000000 0001 0 0 100 00FFFFFF 0 0 0',
        ],
      );
      expect(routes, <String>['v4:wlan0:0101A8C0:100']);
    });

    test('IPv6 default route parser rejects non-zero source-prefix routes', () {
      final zero = List<String>.filled(32, '0').join();
      final routes = KingNetworkFingerprint.parseDefaultRoutes(
        ipv6Lines: <String>[
          '$zero 00 $zero 00 $zero 00000064 00000000 00000000 00000001 wlan0',
          '$zero 00 $zero 40 $zero 00000064 00000000 00000000 00000001 wlan0',
          '$zero 00 $zero 00 $zero 00000001 00000000 00000000 00000001 tun0',
        ],
      );
      expect(routes, <String>['v6:wlan0:$zero:00000064']);
    });

    test('network handover cancels the scan monotonically', () {
      const initial = 'wlan0|192.168.1.10';
      final guard = KingNetworkScanGuard(initialFingerprint: initial);
      expect(guard.shouldCancel, isFalse);
      guard.observe(vpnInterfaceActive: false, currentFingerprint: initial);
      expect(guard.shouldCancel, isFalse);
      guard.observe(
        vpnInterfaceActive: false,
        currentFingerprint: 'rmnet_data0|10.20.30.40',
      );
      expect(guard.shouldCancel, isTrue);
      guard.observe(vpnInterfaceActive: false, currentFingerprint: initial);
      expect(guard.shouldCancel, isTrue);
    });

    test('VPN start and missing network evidence both fail closed', () {
      final guard = KingNetworkScanGuard(
        initialFingerprint: 'wlan0|192.168.1.10',
      );
      guard.observe(
        vpnInterfaceActive: true,
        currentFingerprint: 'wlan0|192.168.1.10',
      );
      expect(guard.shouldCancel, isTrue);
      final unknown = KingNetworkScanGuard(initialFingerprint: '');
      expect(unknown.shouldCancel, isTrue);
    });
  });


  group('KING evidence-backed network state classifier', () {
    final at = DateTime.utc(2026, 11, 30, 12);
    NetworkEvidence evidence({
      required int domesticSuccesses,
      required int globalSuccesses,
      Duration age = Duration.zero,
      int? overrideDomesticCount,
    }) {
      final samples = <PilotRouteEndpointSample>[
        for (var i = 0; i < 5; i++)
          PilotRouteEndpointSample(
            route: 'domestic',
            sourceId: 'pilot_tls:domestic:host-$i',
            sampledAt: at.subtract(age),
            attempted: true,
            tlsSucceeded: i < domesticSuccesses,
            latencyMs: i < domesticSuccesses ? 35 + i : null,
          ),
        for (var i = 0; i < 5; i++)
          PilotRouteEndpointSample(
            route: 'global',
            sourceId: 'pilot_tls:global:host-$i',
            sampledAt: at.subtract(age),
            attempted: true,
            tlsSucceeded: i < globalSuccesses,
            latencyMs: i < globalSuccesses ? 45 + i : null,
          ),
      ];
      LinkHealth health(int successes) => successes >= 3
          ? LinkHealth.healthy
          : successes == 0
              ? LinkHealth.unreachable
              : LinkHealth.degraded;
      return NetworkEvidence(
        domestic: health(domesticSuccesses),
        global: health(globalSuccesses),
        domesticSamples: overrideDomesticCount ?? 5,
        globalSamples: 5,
        domesticSuccesses: domesticSuccesses,
        globalSuccesses: globalSuccesses,
        domesticTlsReachabilityVerified: domesticSuccesses >= 3,
        globalTlsReachabilityVerified: globalSuccesses >= 3,
        endpointSamples: samples,
      );
    }

    test('requires independent fresh TLS endpoint quorum on both routes', () {
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 3, globalSuccesses: 0), now: at),
        KingNetworkState.domesticOnly,
      );
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 0, globalSuccesses: 3), now: at),
        KingNetworkState.globalOnly,
      );
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 3, globalSuccesses: 3), now: at),
        KingNetworkState.dualStack,
      );
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 0, globalSuccesses: 0), now: at),
        KingNetworkState.chaos,
      );
    });

    test('degraded, stale, future and missing endpoint evidence remain unknown', () {
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 2, globalSuccesses: 0), now: at),
        KingNetworkState.unknown,
      );
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 3, globalSuccesses: 0,
            age: const Duration(minutes: 3)), now: at),
        KingNetworkState.unknown,
      );
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 3, globalSuccesses: 0,
            age: const Duration(seconds: -1)), now: at),
        KingNetworkState.unknown,
      );
      const noSamples = NetworkEvidence(
        domestic: LinkHealth.healthy,
        global: LinkHealth.unreachable,
        domesticSamples: 5,
        globalSamples: 5,
        domesticSuccesses: 3,
        domesticTlsReachabilityVerified: true,
      );
      expect(KingNetworkStateClassifier.classify(noSamples, now: at),
          KingNetworkState.unknown);
    });

    test('rejects duplicate source identities and aggregate counter mismatch', () {
      final valid = evidence(domesticSuccesses: 3, globalSuccesses: 0);
      final duplicated = NetworkEvidence(
        domestic: valid.domestic,
        global: valid.global,
        domesticSamples: valid.domesticSamples,
        globalSamples: valid.globalSamples,
        domesticSuccesses: valid.domesticSuccesses,
        globalSuccesses: valid.globalSuccesses,
        domesticTlsReachabilityVerified: true,
        endpointSamples: <PilotRouteEndpointSample>[
          ...valid.endpointSamples,
          valid.endpointSamples.first,
        ],
      );
      expect(KingNetworkStateClassifier.classify(duplicated, now: at),
          KingNetworkState.unknown);
      final missingTlsFlag = NetworkEvidence(
        domestic: valid.domestic,
        global: valid.global,
        domesticSamples: valid.domesticSamples,
        globalSamples: valid.globalSamples,
        domesticSuccesses: valid.domesticSuccesses,
        globalSuccesses: valid.globalSuccesses,
        domesticTlsReachabilityVerified: false,
        endpointSamples: valid.endpointSamples,
      );
      expect(KingNetworkStateClassifier.classify(missingTlsFlag, now: at),
          KingNetworkState.unknown);
      expect(
        KingNetworkStateClassifier.classify(
          evidence(domesticSuccesses: 3, globalSuccesses: 0,
            overrideDomesticCount: 4), now: at),
        KingNetworkState.unknown,
      );
    });

    test('rejects malformed endpoint latency, duplicate cross-route IDs and mixed-time snapshots', () {
      final valid = evidence(domesticSuccesses: 3, globalSuccesses: 0);

      final missingSuccessLatency = List<PilotRouteEndpointSample>.from(
        valid.endpointSamples,
      );
      final first = missingSuccessLatency.first;
      missingSuccessLatency[0] = PilotRouteEndpointSample(
        route: first.route,
        sourceId: first.sourceId,
        sampledAt: first.sampledAt,
        attempted: first.attempted,
        tlsSucceeded: first.tlsSucceeded,
        latencyMs: null,
      );
      final missingLatency = NetworkEvidence(
        domestic: valid.domestic,
        global: valid.global,
        domesticSamples: valid.domesticSamples,
        globalSamples: valid.globalSamples,
        domesticSuccesses: valid.domesticSuccesses,
        globalSuccesses: valid.globalSuccesses,
        domesticTlsReachabilityVerified: true,
        endpointSamples: missingSuccessLatency,
      );
      expect(KingNetworkStateClassifier.classify(missingLatency, now: at),
          KingNetworkState.unknown);

      final duplicateAcrossRoutes = List<PilotRouteEndpointSample>.from(
        valid.endpointSamples,
      );
      final globalSample = duplicateAcrossRoutes[5];
      duplicateAcrossRoutes[5] = PilotRouteEndpointSample(
        route: globalSample.route,
        sourceId: duplicateAcrossRoutes.first.sourceId,
        sampledAt: globalSample.sampledAt,
        attempted: globalSample.attempted,
        tlsSucceeded: globalSample.tlsSucceeded,
        latencyMs: globalSample.latencyMs,
      );
      final duplicate = NetworkEvidence(
        domestic: valid.domestic,
        global: valid.global,
        domesticSamples: valid.domesticSamples,
        globalSamples: valid.globalSamples,
        domesticSuccesses: valid.domesticSuccesses,
        globalSuccesses: valid.globalSuccesses,
        domesticTlsReachabilityVerified: true,
        endpointSamples: duplicateAcrossRoutes,
      );
      expect(KingNetworkStateClassifier.classify(duplicate, now: at),
          KingNetworkState.unknown);

      final spreadSamples = List<PilotRouteEndpointSample>.from(
        valid.endpointSamples,
      );
      final old = spreadSamples.first;
      spreadSamples[0] = PilotRouteEndpointSample(
        route: old.route,
        sourceId: old.sourceId,
        sampledAt: old.sampledAt.subtract(const Duration(seconds: 31)),
        attempted: old.attempted,
        tlsSucceeded: old.tlsSucceeded,
        latencyMs: old.latencyMs,
      );
      final mixedTime = NetworkEvidence(
        domestic: valid.domestic,
        global: valid.global,
        domesticSamples: valid.domesticSamples,
        globalSamples: valid.globalSamples,
        domesticSuccesses: valid.domesticSuccesses,
        globalSuccesses: valid.globalSuccesses,
        domesticTlsReachabilityVerified: true,
        endpointSamples: spreadSamples,
      );
      expect(KingNetworkStateClassifier.classify(mixedTime, now: at),
          KingNetworkState.unknown);
    });

    test('IPv6 path hints veto false domestic-only and offline labels', () {
      final domestic = evidence(domesticSuccesses: 3, globalSuccesses: 0);
      final withGlobalIpv6 = domestic.withIpv6Evidence(
        domesticIpv6Successes: 0, globalIpv6Successes: 2);
      expect(KingNetworkStateClassifier.classify(withGlobalIpv6, now: at),
          KingNetworkState.unknown);
      final offline = evidence(domesticSuccesses: 0, globalSuccesses: 0)
          .withIpv6Evidence(domesticIpv6Successes: 0, globalIpv6Successes: 2);
      expect(KingNetworkStateClassifier.classify(offline, now: at),
          KingNetworkState.unknown);
    });

    test('unknown evidence is not converted into protocol-filtered or offline state', () {
      const unknown = NetworkEvidence(
        domestic: LinkHealth.unknown,
        global: LinkHealth.unknown,
      );
      expect(KingNetworkStateClassifier.classify(unknown, now: at),
          KingNetworkState.unknown);
      expect(KingNetworkStateClassifier.label(KingNetworkState.unknown),
          contains('شواهد کافی نیست'));
    });
  });

}
