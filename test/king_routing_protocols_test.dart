import 'package:flutter_test/flutter_test.dart';
import '../lib/king_routing_protocols.dart';
import '../lib/king_routing_types.dart' show KingRoutingProtocol;

void main() {
  group('BGP / OSPF / BFD offline profiles', () {
    test('validates BGP neighbor timers and ASN', () {
      expect(const KingBgpPeerConfig(
        neighborAddress: '192.0.2.2',
        localAs: 64512,
        remoteAs: 64513,
        routerId: '192.0.2.1',
      ).validate(), isEmpty);
      expect(const KingBgpPeerConfig(
        neighborAddress: '192.0.2.2',
        localAs: 64512,
        remoteAs: 64513,
        routerId: '192.0.2.1',
        holdSeconds: 0,
        keepaliveSeconds: 10,
      ).validate().any((issue) => issue.field == 'keepaliveSeconds'), isTrue);
      expect(const KingBgpPeerConfig(
        neighborAddress: 'not-an-ip',
        localAs: 0,
        remoteAs: 64513,
        routerId: '192.0.2.1',
      ).validate(), isNotEmpty);
    });

    test('validates OSPF interface and timers', () {
      expect(const KingOspfInterfaceConfig(
        interfaceName: 'eth0',
        areaId: '0.0.0.0',
      ).validate(), isEmpty);
      expect(const KingOspfInterfaceConfig(
        interfaceName: '../bad',
        areaId: 'not-an-area',
        helloSeconds: 20,
        deadSeconds: 10,
      ).validate(), isNotEmpty);
    });

    test('calculates and validates BFD detection profile', () {
      const profile = KingBfdProfile(
        transmitIntervalMs: 200,
        receiveIntervalMs: 250,
        multiplier: 3,
      );
      expect(profile.validate(), isEmpty);
      expect(profile.detectionTimeMs, 750);
      expect(const KingBfdProfile(transmitIntervalMs: 1).validate(), isNotEmpty);
    });
  });

  group('runtime evidence', () {
    final now = DateTime.utc(2026, 12, 4, 12);
    test('does not treat stale or non-operational peers as verified', () {
      final observations = [
        KingRoutingPeerObservation(
          protocol: KingRoutingProtocol.bgp,
          peerAddress: '192.0.2.2',
          state: 'Established',
          observedAt: now.subtract(const Duration(minutes: 2)),
        ),
        KingRoutingPeerObservation(
          protocol: KingRoutingProtocol.ospf,
          peerAddress: '192.0.2.3',
          state: 'Init',
          observedAt: now,
        ),
      ];
      final health = const KingRoutingHealthEvaluator().evaluate(
        observations,
        now: now,
      );
      expect(health.staleObservations, 1);
      expect(health.downPeers, 1);
      expect(health.operationalPeers, 0);
    });

    test('counts only fresh operational protocol observations', () {
      final item = KingRoutingPeerObservation(
        protocol: KingRoutingProtocol.bfd,
        peerAddress: '2001:db8::2',
        state: 'Up',
        observedAt: now,
      );
      expect(item.isVerified(now: now), isTrue);
    });
  });

  group('local route selection', () {
    final now = DateTime.utc(2026, 12, 4, 12);
    KingRouteCandidate route({
      required String prefix,
      required String nextHop,
      required KingRoutingProtocol protocol,
      required String state,
      int distance = 110,
      int preference = 100,
      int metric = 10,
      bool bfd = false,
      String? bfdState,
      DateTime? observedAt,
    }) => KingRouteCandidate(
      prefix: prefix,
      nextHop: nextHop,
      protocol: protocol,
      protocolState: state,
      metric: metric,
      administrativeDistance: distance,
      localPreference: preference,
      observedAt: observedAt ?? now,
      bfdRequired: bfd,
      bfdState: bfdState,
    );

    test('prefers longest prefix among fresh operational routes', () {
      final selected = const KingRouteSelector().select([
        route(prefix: '10.0.0.0/8', nextHop: '192.0.2.1',
          protocol: KingRoutingProtocol.ospf, state: 'Full'),
        route(prefix: '10.1.0.0/16', nextHop: '192.0.2.2',
          protocol: KingRoutingProtocol.bgp, state: 'Established'),
      ], now: now);
      expect(selected.route?.prefix, '10.1.0.0/16');
    });

    test('retains ordered eligible standby routes for failover planning', () {
      final selected = const KingRouteSelector().select([
        route(prefix: '10.0.0.0/8', nextHop: '192.0.2.1',
          protocol: KingRoutingProtocol.bgp, state: 'Established',
          distance: 20, metric: 10),
        route(prefix: '10.0.0.0/8', nextHop: '192.0.2.2',
          protocol: KingRoutingProtocol.ospf, state: 'Full',
          distance: 110, metric: 20),
        route(prefix: '10.0.0.0/8', nextHop: '192.0.2.3',
          protocol: KingRoutingProtocol.bgp, state: 'Established',
          distance: 20, metric: 30),
      ], now: now);
      expect(selected.route?.nextHop, '192.0.2.1');
      expect(selected.standbyRoutes.map((item) => item.nextHop),
          ['192.0.2.3', '192.0.2.2']);
    });

    test('rejects BFD-required route unless BFD is Up', () {
      final selected = const KingRouteSelector().select([
        route(prefix: '10.0.0.0/8', nextHop: '192.0.2.1',
          protocol: KingRoutingProtocol.bgp, state: 'Established',
          bfd: true, bfdState: 'Down'),
      ], now: now);
      expect(selected.route, isNull);
    });

    test('rejects invalid and stale routes', () {
      final selected = const KingRouteSelector().select([
        route(prefix: '10.0.0.0/99', nextHop: '192.0.2.1',
          protocol: KingRoutingProtocol.bgp, state: 'Established'),
        route(prefix: '10.0.0.0/8', nextHop: '192.0.2.2',
          protocol: KingRoutingProtocol.bgp, state: 'Established',
          observedAt: now.subtract(const Duration(minutes: 1))),
      ], now: now);
      expect(selected.route, isNull);
    });

    test('plans failover to a fresh standby when the active route is stale', () {
      final active = route(
        prefix: '10.0.0.0/8', nextHop: '192.0.2.1',
        protocol: KingRoutingProtocol.bgp, state: 'Established',
        distance: 20,
        observedAt: now.subtract(const Duration(minutes: 2)),
      );
      final standby = route(
        prefix: '10.0.0.0/8', nextHop: '192.0.2.2',
        protocol: KingRoutingProtocol.ospf, state: 'Full', distance: 110,
      );
      final decision = const KingRouteFailoverPlanner().evaluate(
        activeRoute: active, candidates: [active, standby], now: now,
      );
      expect(decision.action, KingRouteFailoverAction.switchToStandby);
      expect(decision.requiresRuntimeSwitch, isTrue);
      expect(decision.route?.nextHop, '192.0.2.2');
    });

    test('keeps a healthy active route to prevent route flapping', () {
      final active = route(
        prefix: '10.0.0.0/8', nextHop: '192.0.2.1',
        protocol: KingRoutingProtocol.bgp, state: 'Established', distance: 20,
      );
      final preferredAlternative = route(
        prefix: '10.0.0.0/8', nextHop: '192.0.2.2',
        protocol: KingRoutingProtocol.bgp, state: 'Established', distance: 10,
      );
      final decision = const KingRouteFailoverPlanner().evaluate(
        activeRoute: active,
        candidates: [preferredAlternative, active],
        now: now,
      );
      expect(decision.action, KingRouteFailoverAction.keepCurrent);
      expect(decision.route?.nextHop, '192.0.2.1');
      expect(decision.standbyRoutes.single.nextHop, '192.0.2.2');
    });
  });
}
