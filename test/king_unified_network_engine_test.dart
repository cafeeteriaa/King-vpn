import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_capability_registry.dart';
import 'package:king_vpn/king_unified_network_engine.dart';
import 'package:king_vpn/king_unified_phase_adapters.dart';

class _Recorder implements KingNetworkPhaseAdapter {
  _Recorder(this.phase,this.order,{this.status=KingNetworkPhaseStatus.completed});
  @override final KingNetworkPhase phase;
  final List<KingNetworkPhase> order;
  final KingNetworkPhaseStatus status;
  @override Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    order.add(phase);
    return KingNetworkPhaseResult(phase:phase,status:status,
      committedCursor:status==KingNetworkPhaseStatus.completed?'cursor-'+phase.id:null);
  }
}
class _BlockingRecorder implements KingNetworkPhaseAdapter {
  _BlockingRecorder(this.phase, this.order, this.entered, this.release);
  @override final KingNetworkPhase phase;
  final List<KingNetworkPhase> order;
  final Completer<void> entered;
  final Completer<void> release;
  @override
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    order.add(phase);
    if (!entered.isCompleted) entered.complete();
    await release.future;
    return KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.completed);
  }
}
class _FakeIpResolver implements KingIpAddressResolver {
  _FakeIpResolver(this.answers);
  final Map<String, List<KingDiscoveredIp>> answers;
  final List<String> calls = <String>[];
  @override
  Future<List<KingDiscoveredIp>> resolve(String hostname) async {
    calls.add(hostname);
    return answers[hostname] ?? const <KingDiscoveredIp>[];
  }
}
class _DeferredRouter implements KingAuthorizedRoutingTelemetry {
  @override
  bool isAuthorized = true;
  final Completer<KingRoutingObservation?> response =
      Completer<KingRoutingObservation?>();
  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) =>
      response.future;
}
class _Router implements KingAuthorizedRoutingTelemetry {
  _Router(this.isAuthorized, {this.fields = const {'neighbor_count': 2}});
  @override bool isAuthorized;
  final Map<String, Object?> fields;
  int reads=0;
  @override Future<KingRoutingObservation?> read(KingRoutingProtocol p) async {
    reads++;
    return KingRoutingObservation(protocol:p,observedAt:DateTime.now().toUtc(),
      sourceId:'router-lab',fields:fields);
  }
}
KingNetworkRunRequest _request({KingNetworkPolicy policy=KingNetworkPolicy.netMelli,int priority=50,bool routing=true,bool tunnelDown=false}) =>
  KingNetworkRunRequest(profile:const KingConnectionProfile(id:'profile',scope:KingConnectionScope.vpn),
    policy:policy,networkFingerprint:'network-a',priority:priority,allowAuthorizedRoutingTelemetry:routing,tunnelDownConfirmed:tunnelDown);

void main() {

    test('configuration transformation reports prepared profile separately from live core binding', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-a',
          fingerprint: 'transformed-fingerprint',
          coreId: 'xray',
          variantId: '7',
          syntacticallyValid: true,
          applied: false,
          transformationApplied: true,
          runtimeBound: false,
          rollbackAvailable: true,
          rollbackFingerprint: 'baseline-fingerprint',
        ),
      );
      final request = KingNetworkRunRequest(
        profile: const KingConnectionProfile(
          id: 'profile-a', scope: KingConnectionScope.vpn,
        ),
        policy: KingNetworkPolicy.netMelli,
        networkFingerprint: 'test-network',
        tunnelDownConfirmed: true,
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: request,
        phase: KingNetworkPhase.configurationTransformation,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const <KingNetworkPhase, KingNetworkPhaseResult>{},
      ));

      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.evidence.metadata['transformation_applied'], isTrue);
      expect(result.evidence.metadata['runtime_bound'], isFalse);
      expect(result.evidence.metadata['rollback_available'], isTrue);
      expect(result.evidence.metadata['rollback_fingerprint'], 'baseline-fingerprint');
    });

    test('configuration phase remains partial when no transformation was applied', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-a',
          fingerprint: 'valid-fingerprint',
          coreId: 'xray',
          variantId: '0',
          syntacticallyValid: true,
          applied: false,
          transformationApplied: false,
          runtimeBound: false,
          rollbackAvailable: false,
        ),
      );
      final request = KingNetworkRunRequest(
        profile: const KingConnectionProfile(
          id: 'profile-a', scope: KingConnectionScope.vpn,
        ),
        policy: KingNetworkPolicy.globalInternet,
        networkFingerprint: 'test-network',
        tunnelDownConfirmed: true,
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: request,
        phase: KingNetworkPhase.configurationTransformation,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const <KingNetworkPhase, KingNetworkPhaseResult>{},
      ));

      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.metadata['transformation_applied'], isFalse);
    });

  group('KING unified network engine', () {
    test('does not resolve partial restriction from one-sided sparse evidence', () {
      const resolver = KingNetworkPolicyResolver(minimumSamplesPerSide: 2);
      const sparse = KingNetworkReachabilityEvidence(
        domesticSuccesses: 1, domesticSamples: 1,
        globalSuccesses: 4, globalSamples: 4,
        globalTlsTrafficVerified: true,
        domesticDnsHealthy: true, globalDnsHealthy: true,
      );
      expect(sparse.state, KingDetectedNetworkState.dualReachable);
      expect(resolver.resolve(sparse), isNull);
    });

    test('resolves partial restriction after both sides meet sample threshold', () {
      const resolver = KingNetworkPolicyResolver(minimumSamplesPerSide: 2);
      const corroborated = KingNetworkReachabilityEvidence(
        domesticSuccesses: 1, domesticSamples: 2,
        globalSuccesses: 4, globalSamples: 4,
        globalTlsTrafficVerified: true,
        domesticDnsHealthy: true, globalDnsHealthy: true,
      );
      expect(corroborated.state, KingDetectedNetworkState.partiallyRestricted);
      expect(resolver.resolve(corroborated), KingNetworkPolicy.globalInternet);
    });

    test('IP discovery resolves only allowlisted hosts and deduplicates addresses', () async {
      final resolver = _FakeIpResolver({
        'one.example.com': const [
          KingDiscoveredIp(address: '192.0.2.10', ipv6: false),
          KingDiscoveredIp(address: '2001:db8::10', ipv6: true),
          KingDiscoveredIp(address: '999.1.1.1', ipv6: false),
        ],
        'two.example.com': const [
          KingDiscoveredIp(address: '192.0.2.10', ipv6: false),
          KingDiscoveredIp(address: '198.51.100.20', ipv6: false),
        ],
      });
      final configured = KingIpDiscoveryPhaseAdapter(
        resolver: resolver,
        allowedHosts: const [
          'ONE.example.com',
          'two.example.com',
          'bad host',
          '192.0.2.1',
          'invalid.123',
          'one.example.com',
        ],
      );
      final context = KingNetworkPhaseContext(
        request: _request(tunnelDown: true),
        phase: KingNetworkPhase.ipDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
      );
      final result = await configured.execute(context);
      final ips = result.evidence.metadata['discovered_ips'] as List;
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(resolver.calls, ['one.example.com', 'two.example.com']);
      expect(ips, hasLength(3));
      expect(result.evidence.ipv4Available, isTrue);
      expect(result.evidence.ipv6Available, isTrue);
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.committedCursor, 'two.example.com');
    });

    test('IP discovery selects only the allowlist for the active network policy', () async {
      final resolver = _FakeIpResolver({
        'domestic.example.ir': const [
          KingDiscoveredIp(address: '192.0.2.11', ipv6: false),
        ],
        'global.example.com': const [
          KingDiscoveredIp(address: '198.51.100.11', ipv6: false),
        ],
      });
      final adapter = KingIpDiscoveryPhaseAdapter(
        resolver: resolver,
        allowedHosts: const ['fallback.example.com'],
        policyHosts: const {
          KingNetworkPolicy.netMelli: ['domestic.example.ir'],
          KingNetworkPolicy.globalInternet: ['global.example.com'],
        },
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(tunnelDown: true),
        phase: KingNetworkPhase.ipDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
      ));
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(resolver.calls, ['domestic.example.ir']);
    });

    test('IP discovery refuses to probe while the VPN tunnel is not confirmed down', () async {
      final resolver = _FakeIpResolver(const {});
      final adapter = KingIpDiscoveryPhaseAdapter(
        resolver: resolver,
        allowedHosts: const ['one.example.com'],
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(tunnelDown: false),
        phase: KingNetworkPhase.ipDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
      ));
      expect(result.status, KingNetworkPhaseStatus.unavailable);
      expect(resolver.calls, isEmpty);
    });

    test('IP discovery wraps a completed cursor for periodic revalidation', () async {
      final resolver = _FakeIpResolver({
        'one.example.com': const [KingDiscoveredIp(address: '192.0.2.1', ipv6: false)],
        'two.example.com': const [KingDiscoveredIp(address: '192.0.2.2', ipv6: false)],
      });
      final adapter = KingIpDiscoveryPhaseAdapter(
        resolver: resolver,
        allowedHosts: const ['one.example.com', 'two.example.com'],
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(tunnelDown: true),
        phase: KingNetworkPhase.ipDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
        cursor: 'two.example.com',
      ));
      expect(resolver.calls, ['one.example.com', 'two.example.com']);
      expect(result.status, KingNetworkPhaseStatus.completed);
    });

    test('IP discovery commits an empty completed pass so transient DNS failures do not restart forever', () async {
      final resolver = _FakeIpResolver(const {});
      final adapter = KingIpDiscoveryPhaseAdapter(
        resolver: resolver,
        allowedHosts: const ['one.example.com', 'two.example.com'],
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(tunnelDown: true),
        phase: KingNetworkPhase.ipDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
      ));
      expect(resolver.calls, ['one.example.com', 'two.example.com']);
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(result.committedCursor, 'two.example.com');
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.evidence.metadata['resolved_host_count'], 0);
    });

    test('IP discovery resumes after its last committed host cursor', () async {
      final resolver = _FakeIpResolver({
        'one.example.com': const [KingDiscoveredIp(address: '192.0.2.1', ipv6: false)],
        'two.example.com': const [KingDiscoveredIp(address: '192.0.2.2', ipv6: false)],
        'three.example.com': const [KingDiscoveredIp(address: '192.0.2.3', ipv6: false)],
      });
      final adapter = KingIpDiscoveryPhaseAdapter(
        resolver: resolver,
        allowedHosts: const [
          'one.example.com',
          'two.example.com',
          'three.example.com',
        ],
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(tunnelDown: true),
        phase: KingNetworkPhase.ipDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
        cursor: 'one.example.com',
      ));
      expect(resolver.calls, ['two.example.com', 'three.example.com']);
      expect(result.committedCursor, 'three.example.com');
    });


    test('camouflage discovery builds a stable structured fingerprint from independent evidence', () async {
      final adapter = const KingCamouflageDiscoveryPhaseAdapter();
      final previous = <KingNetworkPhase, KingNetworkPhaseResult>{
        KingNetworkPhase.sniIntelligence: KingNetworkPhaseResult(
          phase: KingNetworkPhase.sniIntelligence,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(metadata: {
            'sni_hits': [
              {'sni': 'WWW.Example.com.'},
              {'hostname': 'cdn.example.net'},
              {'sni': 'bad host'},
            ],
          }),
        ),
        KingNetworkPhase.tlsAlpnIntelligence: KingNetworkPhaseResult(
          phase: KingNetworkPhase.tlsAlpnIntelligence,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(metadata: {
            'negotiated_alpn': ['h2', 'http/1.1', 'invalid protocol!'],
            'negotiated_tls_versions': ['TLS 1.3', 'TLS 1.2', 'SSL 3.0'],
          }),
        ),
        KingNetworkPhase.dnsIntelligence: KingNetworkPhaseResult(
          phase: KingNetworkPhase.dnsIntelligence,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(metadata: {
            'resolver_hits': [{'resolver': 'resolver.example'}],
          }),
        ),
        KingNetworkPhase.natCdnIntelligence: KingNetworkPhaseResult(
          phase: KingNetworkPhase.natCdnIntelligence,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(metadata: {
            'cdn_markers': ['cloudflare'],
            'host_observations': [{'host': 'cdn.example.net'}],
          }),
        ),
      };
      Future<KingNetworkPhaseResult> run() => adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.camouflageDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: previous,
      ));

      final first = await run();
      final second = await run();
      final metadata = first.evidence.metadata;
      expect(first.status, KingNetworkPhaseStatus.completed);
      expect(first.evidence.confidence, 1.0);
      expect(metadata['sni_hostnames'], ['cdn.example.net', 'www.example.com']);
      expect(metadata['negotiated_alpn'], ['h2', 'http/1.1']);
      expect(metadata['negotiated_tls_versions'], ['tls1.2', 'tls1.3']);
      expect(metadata['candidate_profile_hints'], ['alpn-modern']);
      expect(metadata['fingerprint_id'], second.evidence.metadata['fingerprint_id']);
      expect((metadata['fingerprint_id'] as String), matches(RegExp(r'^[a-f0-9]{64}
      expect(KingNetworkEngineDomain.values,hasLength(9));
      expect(KingUnifiedNetworkEngine.orderedPhases,hasLength(19));
      expect(KingUnifiedNetworkEngine.orderedPhases.map((p)=>p.domain).toSet().length,9);
    });
    test('declares all 19 phases and the three camouflage points', () {
      expect(KingUnifiedNetworkEngine.orderedPhases,hasLength(19));
      expect(KingNetworkPhase.camouflageDiscovery.camouflageStage,KingCamouflageStage.discovery);
      expect(KingNetworkPhase.configurationTransformation.camouflageStage,KingCamouflageStage.transformation);
      expect(KingNetworkPhase.adaptiveRecovery.camouflageStage,KingCamouflageStage.verificationRecovery);
    });
    test('executes adapters serially under one owner', () async {
      final order=<KingNetworkPhase>[];
      final phases=[KingNetworkPhase.networkDetection,KingNetworkPhase.domesticGlobalReachability,KingNetworkPhase.realTransportVerification];
      final engine=KingUnifiedNetworkEngine(adapters:[for(final p in phases)_Recorder(p,order)]);
      final result=await engine.scan(_request());
      expect(result.status,KingNetworkRunStatus.partial);
      expect(order,phases);
      expect(engine.lifecycleOwnerCount,1);
      expect(engine.resources.maximumObservedConcurrency,1);
      await engine.close();
    });
    test('deduplicates identical in-flight full network scans', () async {
      final order=<KingNetworkPhase>[];
      final phases=[KingNetworkPhase.networkDetection];
      final engine=KingUnifiedNetworkEngine(adapters:[_Recorder(phases.first,order)]);
      final first=engine.scan(_request());
      final duplicate=engine.scan(_request());
      final results=await Future.wait([first,duplicate]);
      expect(order,[KingNetworkPhase.networkDetection]);
      expect(results[0].phases.keys,results[1].phases.keys);
      await engine.close();
    });
    test('does not deduplicate scans with different tunnel authority', () async {
      final order=<KingNetworkPhase>[];
      final engine=KingUnifiedNetworkEngine(adapters:[
        _Recorder(KingNetworkPhase.networkDetection,order),
      ]);
      await Future.wait([
        engine.scan(_request(tunnelDown:false)),
        engine.scan(_request(tunnelDown:true)),
      ]);
      expect(order,[KingNetworkPhase.networkDetection,KingNetworkPhase.networkDetection]);
      await engine.close();
    });
    test('cancels queued and active default scans through one lifecycle API', () async {
      final entered = Completer<void>();
      final release = Completer<void>();
      final order = <KingNetworkPhase>[];
      final engine = KingUnifiedNetworkEngine(adapters: [
        _BlockingRecorder(
          KingNetworkPhase.networkDetection, order, entered, release,
        ),
      ]);
      final first = engine.scan(_request());
      await entered.future;
      final queuedRequest = KingNetworkRunRequest(
        profile: const KingConnectionProfile(
          id: 'queued-profile', scope: KingConnectionScope.vpn,
        ),
        policy: KingNetworkPolicy.netMelli,
        networkFingerprint: 'network-a',
      );
      final queued = engine.scan(queuedRequest);
      engine.cancelPendingScans('test network handover');
      release.complete();
      final firstResult = await first;
      final queuedResult = await queued;
      expect(firstResult.status, KingNetworkRunStatus.cancelled);
      expect(queuedResult.status, KingNetworkRunStatus.cancelled);
      expect(queuedResult.phases[KingNetworkPhase.networkDetection], isNull);
      await engine.close();
    });

    test('phase-filtered preflight skips unrequested heavy phases', () async {
      final order=<KingNetworkPhase>[];
      final engine=KingUnifiedNetworkEngine(adapters:[
        _Recorder(KingNetworkPhase.networkDetection,order),
        _Recorder(KingNetworkPhase.dnsIntelligence,order),
      ]);
      final request=_request();
      final filtered=KingNetworkRunRequest(
        profile:request.profile,
        policy:request.policy,
        networkFingerprint:request.networkFingerprint,
        phases:const {KingNetworkPhase.networkDetection},
      );
      final result=await engine.scan(filtered);
      expect(order,[KingNetworkPhase.networkDetection]);
      expect(result.phases[KingNetworkPhase.dnsIntelligence]?.status,KingNetworkPhaseStatus.skipped);
      await engine.close();
    });
    test('commits cursors only for completed phases', () async {
      final store=KingMemoryCheckpointStore();
      final order=<KingNetworkPhase>[];
      final engine=KingUnifiedNetworkEngine(checkpointStore:store,adapters:[
        _Recorder(KingNetworkPhase.networkDetection,order),
        _Recorder(KingNetworkPhase.dnsIntelligence,order,status:KingNetworkPhaseStatus.failed),
      ]);
      await engine.scan(_request());
      expect(await store.readCursor(_request().identity,KingNetworkPhase.networkDetection),'cursor-network-detection');
      expect(await store.readCursor(_request().identity,KingNetworkPhase.dnsIntelligence),isNull);
      await engine.close();
    });
    test('does not infer policy from one low-confidence probe', () {
      const resolver=KingNetworkPolicyResolver();
      const one=KingNetworkReachabilityEvidence(domesticSuccesses:1,domesticSamples:1,globalSamples:1);
      expect(resolver.resolve(one),isNull);
      const domestic=KingNetworkReachabilityEvidence(domesticSuccesses:3,domesticSamples:3,globalSamples:3,
        domesticTlsTrafficVerified:true,domesticDnsHealthy:true);
      expect(resolver.resolve(domestic),KingNetworkPolicy.netMelli);
    });
    test('global scoring emphasizes throughput while Net Melli emphasizes reachability', () {
      const fast=KingNetworkResourceMetrics(availabilityRatio:0.7,throughputMbps:300,downloadMbps:250,uploadMbps:80,
        latencyMs:30,packetLossRatio:0,stabilityRatio:0.8,dnsHealthRatio:1,ipv4Available:true,ipv6Available:true,transportReliability:1);
      const stable=KingNetworkResourceMetrics(availabilityRatio:1,throughputMbps:5,downloadMbps:4,uploadMbps:1,
        latencyMs:90,packetLossRatio:0,stabilityRatio:1,dnsHealthRatio:1,ipv4Available:true,transportReliability:1);
      expect(KingNetworkResourcePool.score(fast,KingNetworkPolicy.globalInternet),
        greaterThan(KingNetworkResourcePool.score(stable,KingNetworkPolicy.globalInternet)));
      expect(KingNetworkResourcePool.score(stable,KingNetworkPolicy.netMelli),
        greaterThan(KingNetworkResourcePool.score(fast,KingNetworkPolicy.netMelli)));
    });
    test('retains transient failures until three independent confirmations', () {
      final pool=KingNetworkResourcePool()..upsert(KingNetworkResourceRecord(id:'endpoint',
        kind:KingNetworkResourceKind.vpnEndpoint,state:KingNetworkResourceState.verified,
        metrics:const KingNetworkResourceMetrics(availabilityRatio:1),lastTestAt:DateTime.utc(2026,12,2)));
      pool.recordFailure('endpoint','e1');
      expect(pool['endpoint']?.state,KingNetworkResourceState.temporarilyFailed);
      expect(pool.pruneConfirmedRejected(),0);
      pool.recordFailure('endpoint','e2');
      expect(pool['endpoint']?.state,KingNetworkResourceState.degraded);
      pool.recordFailure('endpoint','e3');
      expect(pool['endpoint']?.state,KingNetworkResourceState.rejected);
      expect(pool.pruneConfirmedRejected(),1);
    });
    test('BGP OSPF and BFD phases are explicitly registered and fail closed without an authorized source', () async {
      final engine = KingUnifiedNetworkEngine(adapters: [
        for (final protocol in KingRoutingProtocol.values)
          KingRoutingTelemetryAdapter(
            protocol: protocol,
            telemetry: KingRoutingTelemetryProvider(),
          ),
      ]);
      final request = _request();
      final result = await engine.scan(KingNetworkRunRequest(
        profile: request.profile,
        policy: request.policy,
        networkFingerprint: request.networkFingerprint,
        allowAuthorizedRoutingTelemetry: true,
        phases: const {
          KingNetworkPhase.bgpIntelligence,
          KingNetworkPhase.ospfIntelligence,
          KingNetworkPhase.bfdIntelligence,
        },
      ));
      for (final phase in const [
        KingNetworkPhase.bgpIntelligence,
        KingNetworkPhase.ospfIntelligence,
        KingNetworkPhase.bfdIntelligence,
      ]) {
        expect(result.phases[phase]?.status, KingNetworkPhaseStatus.unavailable);
      }
      await engine.close();
    });

    test('clearing the routing gateway rejects an in-flight telemetry response', () async {
      final provider = KingRoutingTelemetryProvider();
      final source = _DeferredRouter();
      provider.configure(source);
      final pending = provider.read(KingRoutingProtocol.bgp);
      provider.clear();
      source.response.complete(KingRoutingObservation(
        protocol: KingRoutingProtocol.bgp,
        observedAt: DateTime.utc(2026, 12, 2),
        fields: const {'prefix_count': 1},
        sourceId: 'authorized-test-fixture',
      ));
      expect(await pending, isNull);
    });

    test('routing telemetry gateway rejects unauthorized sources and can be cleared', () async {
      final provider = KingRoutingTelemetryProvider();
      expect(provider.isAuthorized, isFalse);
      expect(() => provider.configure(_Router(false)), throwsArgumentError);
      final authorized = _Router(true);
      provider.configure(authorized);
      expect(provider.isAuthorized, isTrue);
      final observation = await provider.read(KingRoutingProtocol.bgp);
      expect(observation?.protocol, KingRoutingProtocol.bgp);
      expect(authorized.reads, 1);
      authorized.isAuthorized = false;
      expect(provider.isAuthorized, isFalse);
      expect(await provider.read(KingRoutingProtocol.bgp), isNull);
      expect(authorized.reads, 1);
      provider.clear();
      expect(provider.isAuthorized, isFalse);
      expect(await provider.read(KingRoutingProtocol.bgp), isNull);
      expect(authorized.reads, 1);
    });

    test('routing telemetry is read-only and authorization-gated', () async {
      final denied=_Router(false);
      final adapter=KingRoutingTelemetryAdapter(protocol:KingRoutingProtocol.bgp,telemetry:denied);
      final context=KingNetworkPhaseContext(request:_request(),phase:KingNetworkPhase.bgpIntelligence,
        cancellation:KingNetworkCancellationToken(),previousResults:const {});
      expect((await adapter.execute(context)).status,KingNetworkPhaseStatus.unavailable);
      expect(denied.reads,0);
      final allowed=_Router(true);
      final bfd=KingRoutingTelemetryAdapter(protocol:KingRoutingProtocol.bfd,telemetry:allowed);
      final ok=await bfd.execute(KingNetworkPhaseContext(request:_request(),phase:KingNetworkPhase.bfdIntelligence,
        cancellation:KingNetworkCancellationToken(),previousResults:const {}));
      expect(ok.status,KingNetworkPhaseStatus.completed);
      expect(allowed.reads,1);
    });
    test('routing telemetry adapter evaluates typed peers and selects a usable route', () async {
      final now = DateTime.now().toUtc();
      final router = _Router(true, fields: {
        'peers': [
          {
            'peer_address': '192.0.2.2',
            'state': 'Established',
            'observed_at': now.toIso8601String(),
          },
        ],
        'routes': [
          {
            'prefix': '10.20.0.0/16',
            'next_hop': '192.0.2.2',
            'protocol': 'bgp',
            'protocol_state': 'Established',
            'metric': 20,
            'administrative_distance': 20,
            'local_preference': 150,
            'observed_at': now.toIso8601String(),
          },
          {
            'prefix': '10.0.0.0/8',
            'next_hop': '192.0.2.3',
            'protocol': 'bgp',
            'protocol_state': 'Active',
            'metric': 5,
            'administrative_distance': 20,
            'observed_at': now.toIso8601String(),
          },
        ],
      });
      final provider = KingRoutingTelemetryProvider()..configure(router);
      final adapter = KingRoutingTelemetryAdapter(
        protocol: KingRoutingProtocol.bgp,
        telemetry: provider,
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
      ));

      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.evidence.metadata['routing_peer_count'], 1);
      expect(result.evidence.metadata['routing_operational_peer_count'], 1);
      expect(result.evidence.metadata['routing_peer_evidence_verified'], isTrue);
      expect(result.evidence.metadata['routing_route_count'], 2);
      final selected = result.evidence.metadata['routing_selected_route'] as Map;
      expect(selected['prefix'], '10.20.0.0/16');
      expect(result.evidence.metadata['routing_route_installation_performed'], isFalse);
      expect(router.reads, 1);
    });

    test('OSPF phase makes one cross-protocol BGP and OSPF route decision', () async {
      final now = DateTime.now().toUtc();
      final bgpCandidate = <String, Object?>{
        'prefix': '10.40.0.0/16',
        'next_hop': '192.0.2.40',
        'protocol': 'bgp',
        'protocol_state': 'Established',
        'metric': 5,
        'administrative_distance': 20,
        'local_preference': 100,
        'observed_at': now.toIso8601String(),
        'bfd_required': false,
        'bfd_state': null,
      };
      final bgpResult = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bgpIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(metadata: {
          'routing_route_candidates': [bgpCandidate],
        }),
      );
      final ospfRouter = _Router(true, fields: {
        'active_route': {
          'prefix': '10.40.0.0/16',
          'next_hop': '192.0.2.41',
          'protocol': 'ospf',
          'protocol_state': 'Full',
          'metric': 10,
          'administrative_distance': 110,
          'observed_at': now.subtract(const Duration(minutes: 2)).toIso8601String(),
        },
        'routes': [
          {
            'prefix': '10.40.0.0/16',
            'next_hop': '192.0.2.41',
            'protocol': 'ospf',
            'protocol_state': 'Full',
            'metric': 10,
            'administrative_distance': 110,
            'observed_at': now.toIso8601String(),
          },
        ],
      });
      final adapter = KingRoutingTelemetryAdapter(
        protocol: KingRoutingProtocol.ospf,
        telemetry: KingRoutingTelemetryProvider()..configure(ospfRouter),
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.ospfIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {
          KingNetworkPhase.bgpIntelligence: bgpResult,
        },
      ));

      expect(result.evidence.metadata['routing_decision_scope'],
          'cross_protocol_bgp_ospf');
      expect(result.evidence.metadata['routing_route_count'], 2);
      final selected = result.evidence.metadata['routing_selected_route'] as Map;
      expect(selected['protocol'], 'bgp');
      expect(selected['next_hop'], '192.0.2.40');
      expect(result.evidence.metadata['routing_active_route_observed'], isTrue);
      expect(result.evidence.metadata['routing_failover_action'], 'switchToStandby');
      expect(result.evidence.metadata['routing_failover_required'], isTrue);
      expect(result.evidence.metadata['routing_failover_execution_performed'], isFalse);
      final failoverTarget = result.evidence.metadata['routing_failover_target'] as Map;
      expect(failoverTarget['next_hop'], '192.0.2.40');
    });

    test('BFD evidence gates BGP routes and runs before route evaluation phases', () async {
      final order = KingUnifiedNetworkEngine.orderedPhases;
      expect(order.indexOf(KingNetworkPhase.bfdIntelligence),
          lessThan(order.indexOf(KingNetworkPhase.bgpIntelligence)));
      expect(order.indexOf(KingNetworkPhase.bfdIntelligence),
          lessThan(order.indexOf(KingNetworkPhase.ospfIntelligence)));

      final now = DateTime.now().toUtc();
      final router = _Router(true, fields: {
        'routes': [
          {
            'prefix': '10.30.0.0/16',
            'next_hop': '192.0.2.30',
            'protocol': 'bgp',
            'protocol_state': 'Established',
            'metric': 10,
            'administrative_distance': 20,
            'bfd_required': true,
            'bfd_state': 'Up',
            'observed_at': now.toIso8601String(),
          },
        ],
      });
      final adapter = KingRoutingTelemetryAdapter(
        protocol: KingRoutingProtocol.bgp,
        telemetry: KingRoutingTelemetryProvider()..configure(router),
      );
      final bfdUp = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bfdIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(
          observedAt: now,
          metadata: const {
            'sessions': [
              {'peer_address': '192.0.2.30', 'state': 'Up'},
            ],
          },
        ),
      );
      final context = KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {KingNetworkPhase.bfdIntelligence: bfdUp},
      );
      final accepted = await adapter.execute(context);
      final selected = accepted.evidence.metadata['routing_selected_route'] as Map;
      expect(selected['prefix'], '10.30.0.0/16');

      final bfdDown = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bfdIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: const KingNetworkEvidence(metadata: {
          'sessions': [
            {'peer_address': '192.0.2.30', 'state': 'Down'},
          ],
        }),
      );
      final rejected = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {KingNetworkPhase.bfdIntelligence: bfdDown},
      ));
      expect(rejected.evidence.metadata['routing_selected_route'], isNull);

      final staleBfd = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bfdIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(
          observedAt: now.subtract(const Duration(minutes: 2)),
          metadata: const {
            'sessions': [
              {'peer_address': '192.0.2.30', 'state': 'Up'},
            ],
          },
        ),
      );
      final staleRejected = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {KingNetworkPhase.bfdIntelligence: staleBfd},
      ));
      expect(staleRejected.evidence.metadata['routing_selected_route'], isNull);
    });

    test('adds capability descriptors without marking them verified', () {
      final registry=KingCapabilityRegistry();
      final before=registry.all.length;
      KingUnifiedNetworkCapabilityCatalog.installInto(registry);
      expect(registry.all.length,before+KingUnifiedNetworkCapabilityCatalog.descriptors.length);
      expect(registry['routing.bgp.read_only_intelligence']?.status,KingCapabilityStatus.pending);
    });
    test('resource manager deduplicates identical in-flight scanner work', () async {
      final manager=KingCentralExecutionResourceManager();
      var calls=0;
      Future<int> work() async { calls++; await Future<void>.delayed(const Duration(milliseconds:5)); return 42; }
      final first=manager.submit<int>(priority:10,dedupeKey:'same-scan',action:work);
      final duplicate=manager.submit<int>(priority:1,dedupeKey:'same-scan',action:work);
      expect(await first,42);
      expect(await duplicate,42);
      expect(calls,1);
    });
    test('profile identity isolates protocol provider country and source', () {
      const base=KingConnectionProfile(id:'profile',scope:KingConnectionScope.protocol,protocolId:'vless',providerId:'p1',countryCode:'DE',sourceId:'online-a');
      const other=KingConnectionProfile(id:'profile',scope:KingConnectionScope.protocol,protocolId:'vmess',providerId:'p1',countryCode:'DE',sourceId:'online-a');
      final a=KingNetworkRunRequest(profile:base,policy:KingNetworkPolicy.globalInternet,networkFingerprint:'net');
      final b=KingNetworkRunRequest(profile:other,policy:KingNetworkPolicy.globalInternet,networkFingerprint:'net');
      expect(a.identity,isNot(b.identity));
    });
    test('resource manager sorts priority and preserves FIFO ties', () async {
      final manager=KingCentralExecutionResourceManager();
      final order=<String>[];
      final low=manager.submit(priority:20,action:() async {order.add('low');});
      final highA=manager.submit(priority:1,action:() async {order.add('high-a');});
      final highB=manager.submit(priority:1,action:() async {order.add('high-b');});
      await Future.wait([low,highA,highB]);
      expect(order,['high-a','high-b','low']);
    });
  });
}
)));
      expect(metadata['raw_client_hello_available'], isFalse);
      expect(metadata['real_tunnel_verification_required'], isTrue);
      expect(first.evidence.realTrafficVerified, isFalse);
    });

    test('camouflage discovery preserves partial evidence and never invents packet fingerprints', () async {
      const adapter = KingCamouflageDiscoveryPhaseAdapter();
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.camouflageDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {
          KingNetworkPhase.tlsAlpnIntelligence: KingNetworkPhaseResult(
            phase: KingNetworkPhase.tlsAlpnIntelligence,
            status: KingNetworkPhaseStatus.partial,
            evidence: KingNetworkEvidence(metadata: {'negotiated_alpn': ['h2']}),
          ),
        },
      ));
      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.confidence, 0.25);
      expect(result.evidence.metadata['candidate_profile_hints'], ['alpn-h2']);
      expect(result.evidence.metadata['fingerprint_is_packet_level'], isFalse);
    });

    test('camouflage discovery rejects malformed observations and respects cancellation', () async {
      const adapter = KingCamouflageDiscoveryPhaseAdapter();
      final empty = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.camouflageDiscovery,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {
          KingNetworkPhase.sniIntelligence: KingNetworkPhaseResult(
            phase: KingNetworkPhase.sniIntelligence,
            status: KingNetworkPhaseStatus.completed,
            evidence: KingNetworkEvidence(metadata: {'sni_hits': ['bad host', '192.0.2.1']}),
          ),
        },
      ));
      expect(empty.status, KingNetworkPhaseStatus.unavailable);
      final cancelled = KingNetworkCancellationToken()..cancel('test cancellation');
      await expectLater(
        adapter.execute(KingNetworkPhaseContext(
          request: _request(),
          phase: KingNetworkPhase.camouflageDiscovery,
          cancellation: cancelled,
          previousResults: const {},
        )),
        throwsA(isA<StateError>()),
      );
    });

    test('declares nine logical domains and maps all nineteen phases', () {
      expect(KingNetworkEngineDomain.values,hasLength(9));
      expect(KingUnifiedNetworkEngine.orderedPhases,hasLength(19));
      expect(KingUnifiedNetworkEngine.orderedPhases.map((p)=>p.domain).toSet().length,9);
    });
    test('declares all 19 phases and the three camouflage points', () {
      expect(KingUnifiedNetworkEngine.orderedPhases,hasLength(19));
      expect(KingNetworkPhase.camouflageDiscovery.camouflageStage,KingCamouflageStage.discovery);
      expect(KingNetworkPhase.configurationTransformation.camouflageStage,KingCamouflageStage.transformation);
      expect(KingNetworkPhase.adaptiveRecovery.camouflageStage,KingCamouflageStage.verificationRecovery);
    });
    test('executes adapters serially under one owner', () async {
      final order=<KingNetworkPhase>[];
      final phases=[KingNetworkPhase.networkDetection,KingNetworkPhase.domesticGlobalReachability,KingNetworkPhase.realTransportVerification];
      final engine=KingUnifiedNetworkEngine(adapters:[for(final p in phases)_Recorder(p,order)]);
      final result=await engine.scan(_request());
      expect(result.status,KingNetworkRunStatus.partial);
      expect(order,phases);
      expect(engine.lifecycleOwnerCount,1);
      expect(engine.resources.maximumObservedConcurrency,1);
      await engine.close();
    });
    test('deduplicates identical in-flight full network scans', () async {
      final order=<KingNetworkPhase>[];
      final phases=[KingNetworkPhase.networkDetection];
      final engine=KingUnifiedNetworkEngine(adapters:[_Recorder(phases.first,order)]);
      final first=engine.scan(_request());
      final duplicate=engine.scan(_request());
      final results=await Future.wait([first,duplicate]);
      expect(order,[KingNetworkPhase.networkDetection]);
      expect(results[0].phases.keys,results[1].phases.keys);
      await engine.close();
    });
    test('does not deduplicate scans with different tunnel authority', () async {
      final order=<KingNetworkPhase>[];
      final engine=KingUnifiedNetworkEngine(adapters:[
        _Recorder(KingNetworkPhase.networkDetection,order),
      ]);
      await Future.wait([
        engine.scan(_request(tunnelDown:false)),
        engine.scan(_request(tunnelDown:true)),
      ]);
      expect(order,[KingNetworkPhase.networkDetection,KingNetworkPhase.networkDetection]);
      await engine.close();
    });
    test('cancels queued and active default scans through one lifecycle API', () async {
      final entered = Completer<void>();
      final release = Completer<void>();
      final order = <KingNetworkPhase>[];
      final engine = KingUnifiedNetworkEngine(adapters: [
        _BlockingRecorder(
          KingNetworkPhase.networkDetection, order, entered, release,
        ),
      ]);
      final first = engine.scan(_request());
      await entered.future;
      final queuedRequest = KingNetworkRunRequest(
        profile: const KingConnectionProfile(
          id: 'queued-profile', scope: KingConnectionScope.vpn,
        ),
        policy: KingNetworkPolicy.netMelli,
        networkFingerprint: 'network-a',
      );
      final queued = engine.scan(queuedRequest);
      engine.cancelPendingScans('test network handover');
      release.complete();
      final firstResult = await first;
      final queuedResult = await queued;
      expect(firstResult.status, KingNetworkRunStatus.cancelled);
      expect(queuedResult.status, KingNetworkRunStatus.cancelled);
      expect(queuedResult.phases[KingNetworkPhase.networkDetection], isNull);
      await engine.close();
    });

    test('phase-filtered preflight skips unrequested heavy phases', () async {
      final order=<KingNetworkPhase>[];
      final engine=KingUnifiedNetworkEngine(adapters:[
        _Recorder(KingNetworkPhase.networkDetection,order),
        _Recorder(KingNetworkPhase.dnsIntelligence,order),
      ]);
      final request=_request();
      final filtered=KingNetworkRunRequest(
        profile:request.profile,
        policy:request.policy,
        networkFingerprint:request.networkFingerprint,
        phases:const {KingNetworkPhase.networkDetection},
      );
      final result=await engine.scan(filtered);
      expect(order,[KingNetworkPhase.networkDetection]);
      expect(result.phases[KingNetworkPhase.dnsIntelligence]?.status,KingNetworkPhaseStatus.skipped);
      await engine.close();
    });
    test('commits cursors only for completed phases', () async {
      final store=KingMemoryCheckpointStore();
      final order=<KingNetworkPhase>[];
      final engine=KingUnifiedNetworkEngine(checkpointStore:store,adapters:[
        _Recorder(KingNetworkPhase.networkDetection,order),
        _Recorder(KingNetworkPhase.dnsIntelligence,order,status:KingNetworkPhaseStatus.failed),
      ]);
      await engine.scan(_request());
      expect(await store.readCursor(_request().identity,KingNetworkPhase.networkDetection),'cursor-network-detection');
      expect(await store.readCursor(_request().identity,KingNetworkPhase.dnsIntelligence),isNull);
      await engine.close();
    });
    test('does not infer policy from one low-confidence probe', () {
      const resolver=KingNetworkPolicyResolver();
      const one=KingNetworkReachabilityEvidence(domesticSuccesses:1,domesticSamples:1,globalSamples:1);
      expect(resolver.resolve(one),isNull);
      const domestic=KingNetworkReachabilityEvidence(domesticSuccesses:3,domesticSamples:3,globalSamples:3,
        domesticTlsTrafficVerified:true,domesticDnsHealthy:true);
      expect(resolver.resolve(domestic),KingNetworkPolicy.netMelli);
    });
    test('global scoring emphasizes throughput while Net Melli emphasizes reachability', () {
      const fast=KingNetworkResourceMetrics(availabilityRatio:0.7,throughputMbps:300,downloadMbps:250,uploadMbps:80,
        latencyMs:30,packetLossRatio:0,stabilityRatio:0.8,dnsHealthRatio:1,ipv4Available:true,ipv6Available:true,transportReliability:1);
      const stable=KingNetworkResourceMetrics(availabilityRatio:1,throughputMbps:5,downloadMbps:4,uploadMbps:1,
        latencyMs:90,packetLossRatio:0,stabilityRatio:1,dnsHealthRatio:1,ipv4Available:true,transportReliability:1);
      expect(KingNetworkResourcePool.score(fast,KingNetworkPolicy.globalInternet),
        greaterThan(KingNetworkResourcePool.score(stable,KingNetworkPolicy.globalInternet)));
      expect(KingNetworkResourcePool.score(stable,KingNetworkPolicy.netMelli),
        greaterThan(KingNetworkResourcePool.score(fast,KingNetworkPolicy.netMelli)));
    });
    test('retains transient failures until three independent confirmations', () {
      final pool=KingNetworkResourcePool()..upsert(KingNetworkResourceRecord(id:'endpoint',
        kind:KingNetworkResourceKind.vpnEndpoint,state:KingNetworkResourceState.verified,
        metrics:const KingNetworkResourceMetrics(availabilityRatio:1),lastTestAt:DateTime.utc(2026,12,2)));
      pool.recordFailure('endpoint','e1');
      expect(pool['endpoint']?.state,KingNetworkResourceState.temporarilyFailed);
      expect(pool.pruneConfirmedRejected(),0);
      pool.recordFailure('endpoint','e2');
      expect(pool['endpoint']?.state,KingNetworkResourceState.degraded);
      pool.recordFailure('endpoint','e3');
      expect(pool['endpoint']?.state,KingNetworkResourceState.rejected);
      expect(pool.pruneConfirmedRejected(),1);
    });
    test('BGP OSPF and BFD phases are explicitly registered and fail closed without an authorized source', () async {
      final engine = KingUnifiedNetworkEngine(adapters: [
        for (final protocol in KingRoutingProtocol.values)
          KingRoutingTelemetryAdapter(
            protocol: protocol,
            telemetry: KingRoutingTelemetryProvider(),
          ),
      ]);
      final request = _request();
      final result = await engine.scan(KingNetworkRunRequest(
        profile: request.profile,
        policy: request.policy,
        networkFingerprint: request.networkFingerprint,
        allowAuthorizedRoutingTelemetry: true,
        phases: const {
          KingNetworkPhase.bgpIntelligence,
          KingNetworkPhase.ospfIntelligence,
          KingNetworkPhase.bfdIntelligence,
        },
      ));
      for (final phase in const [
        KingNetworkPhase.bgpIntelligence,
        KingNetworkPhase.ospfIntelligence,
        KingNetworkPhase.bfdIntelligence,
      ]) {
        expect(result.phases[phase]?.status, KingNetworkPhaseStatus.unavailable);
      }
      await engine.close();
    });

    test('clearing the routing gateway rejects an in-flight telemetry response', () async {
      final provider = KingRoutingTelemetryProvider();
      final source = _DeferredRouter();
      provider.configure(source);
      final pending = provider.read(KingRoutingProtocol.bgp);
      provider.clear();
      source.response.complete(KingRoutingObservation(
        protocol: KingRoutingProtocol.bgp,
        observedAt: DateTime.utc(2026, 12, 2),
        fields: const {'prefix_count': 1},
        sourceId: 'authorized-test-fixture',
      ));
      expect(await pending, isNull);
    });

    test('routing telemetry gateway rejects unauthorized sources and can be cleared', () async {
      final provider = KingRoutingTelemetryProvider();
      expect(provider.isAuthorized, isFalse);
      expect(() => provider.configure(_Router(false)), throwsArgumentError);
      final authorized = _Router(true);
      provider.configure(authorized);
      expect(provider.isAuthorized, isTrue);
      final observation = await provider.read(KingRoutingProtocol.bgp);
      expect(observation?.protocol, KingRoutingProtocol.bgp);
      expect(authorized.reads, 1);
      authorized.isAuthorized = false;
      expect(provider.isAuthorized, isFalse);
      expect(await provider.read(KingRoutingProtocol.bgp), isNull);
      expect(authorized.reads, 1);
      provider.clear();
      expect(provider.isAuthorized, isFalse);
      expect(await provider.read(KingRoutingProtocol.bgp), isNull);
      expect(authorized.reads, 1);
    });

    test('routing telemetry is read-only and authorization-gated', () async {
      final denied=_Router(false);
      final adapter=KingRoutingTelemetryAdapter(protocol:KingRoutingProtocol.bgp,telemetry:denied);
      final context=KingNetworkPhaseContext(request:_request(),phase:KingNetworkPhase.bgpIntelligence,
        cancellation:KingNetworkCancellationToken(),previousResults:const {});
      expect((await adapter.execute(context)).status,KingNetworkPhaseStatus.unavailable);
      expect(denied.reads,0);
      final allowed=_Router(true);
      final bfd=KingRoutingTelemetryAdapter(protocol:KingRoutingProtocol.bfd,telemetry:allowed);
      final ok=await bfd.execute(KingNetworkPhaseContext(request:_request(),phase:KingNetworkPhase.bfdIntelligence,
        cancellation:KingNetworkCancellationToken(),previousResults:const {}));
      expect(ok.status,KingNetworkPhaseStatus.completed);
      expect(allowed.reads,1);
    });
    test('routing telemetry adapter evaluates typed peers and selects a usable route', () async {
      final now = DateTime.now().toUtc();
      final router = _Router(true, fields: {
        'peers': [
          {
            'peer_address': '192.0.2.2',
            'state': 'Established',
            'observed_at': now.toIso8601String(),
          },
        ],
        'routes': [
          {
            'prefix': '10.20.0.0/16',
            'next_hop': '192.0.2.2',
            'protocol': 'bgp',
            'protocol_state': 'Established',
            'metric': 20,
            'administrative_distance': 20,
            'local_preference': 150,
            'observed_at': now.toIso8601String(),
          },
          {
            'prefix': '10.0.0.0/8',
            'next_hop': '192.0.2.3',
            'protocol': 'bgp',
            'protocol_state': 'Active',
            'metric': 5,
            'administrative_distance': 20,
            'observed_at': now.toIso8601String(),
          },
        ],
      });
      final provider = KingRoutingTelemetryProvider()..configure(router);
      final adapter = KingRoutingTelemetryAdapter(
        protocol: KingRoutingProtocol.bgp,
        telemetry: provider,
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: const {},
      ));

      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.evidence.metadata['routing_peer_count'], 1);
      expect(result.evidence.metadata['routing_operational_peer_count'], 1);
      expect(result.evidence.metadata['routing_peer_evidence_verified'], isTrue);
      expect(result.evidence.metadata['routing_route_count'], 2);
      final selected = result.evidence.metadata['routing_selected_route'] as Map;
      expect(selected['prefix'], '10.20.0.0/16');
      expect(result.evidence.metadata['routing_route_installation_performed'], isFalse);
      expect(router.reads, 1);
    });

    test('OSPF phase makes one cross-protocol BGP and OSPF route decision', () async {
      final now = DateTime.now().toUtc();
      final bgpCandidate = <String, Object?>{
        'prefix': '10.40.0.0/16',
        'next_hop': '192.0.2.40',
        'protocol': 'bgp',
        'protocol_state': 'Established',
        'metric': 5,
        'administrative_distance': 20,
        'local_preference': 100,
        'observed_at': now.toIso8601String(),
        'bfd_required': false,
        'bfd_state': null,
      };
      final bgpResult = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bgpIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(metadata: {
          'routing_route_candidates': [bgpCandidate],
        }),
      );
      final ospfRouter = _Router(true, fields: {
        'active_route': {
          'prefix': '10.40.0.0/16',
          'next_hop': '192.0.2.41',
          'protocol': 'ospf',
          'protocol_state': 'Full',
          'metric': 10,
          'administrative_distance': 110,
          'observed_at': now.subtract(const Duration(minutes: 2)).toIso8601String(),
        },
        'routes': [
          {
            'prefix': '10.40.0.0/16',
            'next_hop': '192.0.2.41',
            'protocol': 'ospf',
            'protocol_state': 'Full',
            'metric': 10,
            'administrative_distance': 110,
            'observed_at': now.toIso8601String(),
          },
        ],
      });
      final adapter = KingRoutingTelemetryAdapter(
        protocol: KingRoutingProtocol.ospf,
        telemetry: KingRoutingTelemetryProvider()..configure(ospfRouter),
      );
      final result = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.ospfIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {
          KingNetworkPhase.bgpIntelligence: bgpResult,
        },
      ));

      expect(result.evidence.metadata['routing_decision_scope'],
          'cross_protocol_bgp_ospf');
      expect(result.evidence.metadata['routing_route_count'], 2);
      final selected = result.evidence.metadata['routing_selected_route'] as Map;
      expect(selected['protocol'], 'bgp');
      expect(selected['next_hop'], '192.0.2.40');
      expect(result.evidence.metadata['routing_active_route_observed'], isTrue);
      expect(result.evidence.metadata['routing_failover_action'], 'switchToStandby');
      expect(result.evidence.metadata['routing_failover_required'], isTrue);
      expect(result.evidence.metadata['routing_failover_execution_performed'], isFalse);
      final failoverTarget = result.evidence.metadata['routing_failover_target'] as Map;
      expect(failoverTarget['next_hop'], '192.0.2.40');
    });

    test('BFD evidence gates BGP routes and runs before route evaluation phases', () async {
      final order = KingUnifiedNetworkEngine.orderedPhases;
      expect(order.indexOf(KingNetworkPhase.bfdIntelligence),
          lessThan(order.indexOf(KingNetworkPhase.bgpIntelligence)));
      expect(order.indexOf(KingNetworkPhase.bfdIntelligence),
          lessThan(order.indexOf(KingNetworkPhase.ospfIntelligence)));

      final now = DateTime.now().toUtc();
      final router = _Router(true, fields: {
        'routes': [
          {
            'prefix': '10.30.0.0/16',
            'next_hop': '192.0.2.30',
            'protocol': 'bgp',
            'protocol_state': 'Established',
            'metric': 10,
            'administrative_distance': 20,
            'bfd_required': true,
            'bfd_state': 'Up',
            'observed_at': now.toIso8601String(),
          },
        ],
      });
      final adapter = KingRoutingTelemetryAdapter(
        protocol: KingRoutingProtocol.bgp,
        telemetry: KingRoutingTelemetryProvider()..configure(router),
      );
      final bfdUp = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bfdIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(
          observedAt: now,
          metadata: const {
            'sessions': [
              {'peer_address': '192.0.2.30', 'state': 'Up'},
            ],
          },
        ),
      );
      final context = KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {KingNetworkPhase.bfdIntelligence: bfdUp},
      );
      final accepted = await adapter.execute(context);
      final selected = accepted.evidence.metadata['routing_selected_route'] as Map;
      expect(selected['prefix'], '10.30.0.0/16');

      final bfdDown = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bfdIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: const KingNetworkEvidence(metadata: {
          'sessions': [
            {'peer_address': '192.0.2.30', 'state': 'Down'},
          ],
        }),
      );
      final rejected = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {KingNetworkPhase.bfdIntelligence: bfdDown},
      ));
      expect(rejected.evidence.metadata['routing_selected_route'], isNull);

      final staleBfd = KingNetworkPhaseResult(
        phase: KingNetworkPhase.bfdIntelligence,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(
          observedAt: now.subtract(const Duration(minutes: 2)),
          metadata: const {
            'sessions': [
              {'peer_address': '192.0.2.30', 'state': 'Up'},
            ],
          },
        ),
      );
      final staleRejected = await adapter.execute(KingNetworkPhaseContext(
        request: _request(),
        phase: KingNetworkPhase.bgpIntelligence,
        cancellation: KingNetworkCancellationToken(),
        previousResults: {KingNetworkPhase.bfdIntelligence: staleBfd},
      ));
      expect(staleRejected.evidence.metadata['routing_selected_route'], isNull);
    });

    test('adds capability descriptors without marking them verified', () {
      final registry=KingCapabilityRegistry();
      final before=registry.all.length;
      KingUnifiedNetworkCapabilityCatalog.installInto(registry);
      expect(registry.all.length,before+KingUnifiedNetworkCapabilityCatalog.descriptors.length);
      expect(registry['routing.bgp.read_only_intelligence']?.status,KingCapabilityStatus.pending);
    });
    test('resource manager deduplicates identical in-flight scanner work', () async {
      final manager=KingCentralExecutionResourceManager();
      var calls=0;
      Future<int> work() async { calls++; await Future<void>.delayed(const Duration(milliseconds:5)); return 42; }
      final first=manager.submit<int>(priority:10,dedupeKey:'same-scan',action:work);
      final duplicate=manager.submit<int>(priority:1,dedupeKey:'same-scan',action:work);
      expect(await first,42);
      expect(await duplicate,42);
      expect(calls,1);
    });
    test('profile identity isolates protocol provider country and source', () {
      const base=KingConnectionProfile(id:'profile',scope:KingConnectionScope.protocol,protocolId:'vless',providerId:'p1',countryCode:'DE',sourceId:'online-a');
      const other=KingConnectionProfile(id:'profile',scope:KingConnectionScope.protocol,protocolId:'vmess',providerId:'p1',countryCode:'DE',sourceId:'online-a');
      final a=KingNetworkRunRequest(profile:base,policy:KingNetworkPolicy.globalInternet,networkFingerprint:'net');
      final b=KingNetworkRunRequest(profile:other,policy:KingNetworkPolicy.globalInternet,networkFingerprint:'net');
      expect(a.identity,isNot(b.identity));
    });
    test('resource manager sorts priority and preserves FIFO ties', () async {
      final manager=KingCentralExecutionResourceManager();
      final order=<String>[];
      final low=manager.submit(priority:20,action:() async {order.add('low');});
      final highA=manager.submit(priority:1,action:() async {order.add('high-a');});
      final highB=manager.submit(priority:1,action:() async {order.add('high-b');});
      await Future.wait([low,highA,highB]);
      expect(order,['high-a','high-b','low']);
    });
  });
}
