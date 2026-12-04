import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import '../lib/king_routing_control_plane.dart';

KingRouteAdvertisement route({
  String prefix = '10.20.1.0/24',
  String nextHop = '10.20.0.1',
  KingRoutingProtocol protocol = KingRoutingProtocol.bgp,
  KingRpkiState rpki = KingRpkiState.valid,
  bool authenticated = true,
  bool tunnelHealthy = true,
  List<int> asPath = const [64520, 64530],
}) {
  return KingRouteAdvertisement(
    prefix: KingIpPrefix.parse(prefix),
    nextHop: InternetAddress.tryParse(nextHop)!,
    protocol: protocol,
    rpkiState: rpki,
    peerAuthenticated: authenticated,
    tunnelHealthy: tunnelHealthy,
    asPath: asPath,
  );
}

KingRoutingPolicy policy({
  int localAs = 64512,
  int maxPrefixes = 8,
  bool allowDefault = true,
}) => KingRoutingPolicy(
  allowedPrefixes: [
    KingIpPrefix.parse('10.20.0.0/16'),
    KingIpPrefix.parse('2001:db8:20::/48'),
  ],
  localAs: localAs,
  maximumPrefixes: maxPrefixes,
  allowDefaultRoute: allowDefault,
);

void main() {
  group('KING dual-stack routing policy engine', () {
    test('canonicalizes IPv4 and IPv6 network prefixes', () {
      expect(KingIpPrefix.parse('10.20.3.99/24').toString(), '10.20.3.0/24');
      expect(
        KingIpPrefix.parse('2001:db8:20:1::abcd/48').toString(),
        '2001:db8:20::/48',
      );
    });

    test('accepts authenticated healthy BGP routes inside owner prefix scope', () {
      final result = policy().evaluate(route());
      expect(result.accepted, isTrue);
      expect(result.rejection, KingRouteRejection.none);
    });

    test('rejects unauthenticated peers, unhealthy tunnels and RPKI-invalid BGP', () {
      expect(
        policy().evaluate(route(authenticated: false)).rejection,
        KingRouteRejection.unauthenticatedPeer,
      );
      expect(
        policy().evaluate(route(tunnelHealthy: false)).rejection,
        KingRouteRejection.unhealthyTunnel,
      );
      expect(
        policy().evaluate(route(rpki: KingRpkiState.invalid)).rejection,
        KingRouteRejection.invalidRpki,
      );
    });

    test('keeps default-route support enabled and lets the owner disable it', () {
      final unrestricted = KingRoutingPolicy(localAs: 64512);
      expect(
        unrestricted.evaluate(route(prefix: '0.0.0.0/0')).accepted,
        isTrue,
      );
      final restrictedByOwner = KingRoutingPolicy(
        localAs: 64512,
        allowDefaultRoute: false,
      );
      expect(
        restrictedByOwner.evaluate(route(prefix: '0.0.0.0/0')).rejection,
        KingRouteRejection.defaultRouteNotAuthorized,
      );
      expect(
        policy().evaluate(route(prefix: '192.0.2.0/24')).rejection,
        KingRouteRejection.prefixNotAllowed,
      );
    });

    test('rejects BGP AS-path loops and next-hop family mismatch', () {
      expect(
        policy().evaluate(route(asPath: [64530, 64512, 64540])).rejection,
        KingRouteRejection.asPathLoop,
      );
      expect(
        policy().evaluate(route(nextHop: '2001:db8::1')).rejection,
        KingRouteRejection.nextHopFamilyMismatch,
      );
    });

    test('enforces max-prefix and duplicate-prefix limits in a route plan', () {
      final planner = policy(maxPrefixes: 1);
      final decisions = planner.plan([route(), route(prefix: '10.20.2.0/24')]);
      expect(decisions.first.accepted, isTrue);
      expect(decisions.last.rejection, KingRouteRejection.maximumPrefixExceeded);

      final duplicate = policy().plan([route(), route()]);
      expect(duplicate.first.accepted, isTrue);
      expect(duplicate.last.rejection, KingRouteRejection.duplicatePrefix);
    });

    test('keeps distinct next-hop paths for multipath while rejecting invalid ASNs', () {
      final multipath = policy().plan([
        route(nextHop: '10.20.0.1'),
        route(nextHop: '10.20.0.2'),
      ]);
      expect(multipath.every((decision) => decision.accepted), isTrue);

      expect(
        policy().evaluate(route(asPath: [0, 64530])).rejection,
        KingRouteRejection.invalidAsPath,
      );
    });

    test('supports IPv6 routes and OSPF without applying BGP RPKI semantics', () {
      final ipv6 = policy().evaluate(route(
        prefix: '2001:db8:20:1::/64',
        nextHop: '2001:db8:20::1',
      ));
      expect(ipv6.accepted, isTrue);

      final ospf = policy().evaluate(route(
        protocol: KingRoutingProtocol.ospf,
        rpki: KingRpkiState.invalid,
        asPath: const [],
      ));
      expect(ospf.accepted, isTrue);
    });

    test('allows owner override of the RPKI-invalid route rejection policy', () {
      final overridePolicy = KingRoutingPolicy(
        localAs: 64512,
        rejectInvalidRpki: false,
      );
      expect(
        overridePolicy.evaluate(route(rpki: KingRpkiState.invalid)).accepted,
        isTrue,
      );
      expect(
        policy().evaluate(route(rpki: KingRpkiState.invalid)).rejection,
        KingRouteRejection.invalidRpki,
      );
    });

    test('selects only verified healthy gateways and retains current on small score changes', () {
      final decision = policy().evaluate(route());
      final current = KingGatewayCandidate(
        gatewayId: 'gateway-a',
        routeDecision: decision,
        tunnelVerified: true,
        latencyMs: 80,
      );
      final slightlyBetter = KingGatewayCandidate(
        gatewayId: 'gateway-b',
        routeDecision: decision,
        tunnelVerified: true,
        latencyMs: 40,
      );
      final held = selectKingGateway(
        [current, slightlyBetter],
        currentGatewayId: 'gateway-a',
        switchMargin: 100,
      );
      expect(held.selected!.gatewayId, 'gateway-a');
      expect(held.retainedCurrentGateway, isTrue);

      final muchBetter = KingGatewayCandidate(
        gatewayId: 'gateway-c',
        routeDecision: decision,
        tunnelVerified: true,
        latencyMs: 1,
      );
      final switched = selectKingGateway(
        [current, muchBetter],
        currentGatewayId: 'gateway-a',
        switchMargin: 50,
      );
      expect(switched.selected!.gatewayId, 'gateway-c');
      expect(switched.retainedCurrentGateway, isFalse);
    });

    test('never selects unverified or rejected gateways; failure history is not a hard cutoff', () {
      final accepted = policy().evaluate(route());
      final denied = policy().evaluate(route(authenticated: false));
      final result = selectKingGateway([
        KingGatewayCandidate(
          gatewayId: 'unverified',
          routeDecision: accepted,
          tunnelVerified: false,
        ),
        KingGatewayCandidate(
          gatewayId: 'policy-denied',
          routeDecision: denied,
          tunnelVerified: true,
        ),
        KingGatewayCandidate(
          gatewayId: 'unstable',
          routeDecision: accepted,
          tunnelVerified: true,
          consecutiveFailures: 3,
        ),
      ]);
      expect(result.selected?.gatewayId, 'unstable');
      expect(result.rejectedGatewayIds, containsAll([
        'unverified', 'policy-denied',
      ]));
      expect(
        KingGatewayCandidate(
          gatewayId: 'high-preference',
          routeDecision: accepted,
          tunnelVerified: true,
          preference: 50000,
        ).score,
        lessThan(KingGatewayCandidate(
          gatewayId: 'low-preference',
          routeDecision: accepted,
          tunnelVerified: true,
          preference: 10,
        ).score),
      );
    });

    test('does not impose an implicit prefix ceiling or mandatory allowlist', () {
      final unrestricted = KingRoutingPolicy(localAs: 64512);
      final routes = unrestricted.plan([
        route(prefix: '10.20.1.0/24'),
        route(prefix: '192.0.2.0/24'),
        route(prefix: '198.51.100.0/24'),
      ]);
      expect(routes.every((decision) => decision.accepted), isTrue);
      expect(unrestricted.maximumPrefixes, isNull);
      expect(unrestricted.allowedPrefixes, isEmpty);
    });

    test('operator-selected prefix ceiling remains configurable without a hard maximum', () {
      final highLimit = KingRoutingPolicy(
        localAs: 64512,
        maximumPrefixes: 250000,
      );
      expect(highLimit.maximumPrefixes, 250000);
      expect(
        () => KingRoutingPolicy(localAs: 64512, maximumPrefixes: 0),
        throwsArgumentError,
      );
    });

    test('gateway eligibility has no arbitrary preference or three-failure cutoff', () {
      final accepted = policy().evaluate(route());
      final candidate = KingGatewayCandidate(
        gatewayId: 'gateway-long-lived',
        routeDecision: accepted,
        tunnelVerified: true,
        preference: 50000,
        consecutiveFailures: 7,
      );
      expect(candidate.eligible, isTrue);
    });

    test('rejects malformed prefixes and invalid policy bounds', () {
      expect(() => KingIpPrefix.parse('10.0.0.0/33'), throwsFormatException);
      expect(() => KingIpPrefix.parse('not-an-ip/24'), throwsFormatException);
      expect(
        () => KingRoutingPolicy(
          allowedPrefixes: [KingIpPrefix.parse('10.0.0.0/8')],
          localAs: 0,
        ),
        throwsArgumentError,
      );
    });
  });
}
