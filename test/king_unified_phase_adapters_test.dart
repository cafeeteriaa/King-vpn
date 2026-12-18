import 'dart:convert';
import 'dart:typed_data';

import 'package:king_vpn/prefs_store.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_capability_registry.dart';
import 'package:king_vpn/king_dpi_chain.dart';
import 'package:king_vpn/king_network_engines.dart';
import 'package:king_vpn/king_unified_network_engine.dart';
import 'package:king_vpn/king_unified_phase_adapters.dart';

KingNetworkRunRequest _request({bool tunnelDown = false, String? coreId = 'xray'}) =>
    KingNetworkRunRequest(
      profile: KingConnectionProfile(
        id: 'profile-hash', scope: KingConnectionScope.vpn,
        coreId: coreId, protocolId: 'vless',
      ),
      policy: KingNetworkPolicy.globalInternet,
      networkFingerprint: 'network-hash',
      tunnelDownConfirmed: tunnelDown,
    );

KingNetworkPhaseContext _context({
  required KingNetworkRunRequest request,
  required KingNetworkPhase phase,
  Map<KingNetworkPhase, KingNetworkPhaseResult> previous = const {},
}) => KingNetworkPhaseContext(
  request: request,
  phase: phase,
  cancellation: KingNetworkCancellationToken(),
  previousResults: previous,
);

void main() {
  group('KING unified runtime phase adapters', () {
    test('reports the exact active candidate source without claiming traffic verification', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-hash',
          fingerprint: 'config-hash',
          coreId: 'xray',
          variantId: '23',
          syntacticallyValid: true,
          applied: true,
          rollbackAvailable: true,
          transformationApplied: true,
          runtimeBound: true,
          protocolId: 'vless',
          runtimeCandidateSource: 'generated-profile',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.configurationTransformation,
      ));
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(
        result.evidence.metadata['runtime_candidate_source'],
        'generated-profile',
      );
      expect(result.evidence.realTrafficVerified, isFalse);
    });

    test('does not attribute an active generated transformation to own-config or relay fallbacks', () async {
      for (final source in const <String>[
        'own-config', 'relay', 'unknown', 'not-active',
      ]) {
        final adapter = KingConfigurationTransformationPhaseAdapter(
          build: (_) async => KingConfigurationProfileProposal(
            profileId: 'profile-hash',
            fingerprint: 'config-hash',
            coreId: 'xray',
            variantId: '23',
            syntacticallyValid: true,
            applied: true,
            rollbackAvailable: true,
            transformationApplied: true,
            runtimeBound: true,
            protocolId: 'vless',
            runtimeCandidateSource: source,
          ),
        );
        final result = await adapter.execute(_context(
          request: _request(),
          phase: KingNetworkPhase.configurationTransformation,
        ));
        expect(result.status, KingNetworkPhaseStatus.partial, reason: source);
        expect(result.evidence.metadata['transformation_applied'], isTrue);
        expect(
          result.evidence.metadata['runtime_transformation_provenance_matches'],
          isFalse,
          reason: source,
        );
        expect(result.evidence.realTrafficVerified, isFalse);
      }
    });

    test('keeps prepared transformations distinct from active runtime provenance', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-hash',
          fingerprint: 'config-hash',
          coreId: 'xray',
          variantId: '23',
          syntacticallyValid: true,
          applied: true,
          rollbackAvailable: true,
          transformationApplied: true,
          runtimeBound: false,
          protocolId: 'vless',
          runtimeCandidateSource: 'not-active',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.configurationTransformation,
      ));
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(
        result.evidence.metadata['runtime_transformation_provenance_matches'],
        isTrue,
      );
      expect(result.evidence.realTrafficVerified, isFalse);
    });

    test('resource pool persists evidence history and keeps verified records on rediscovery', () async {
      SharedPreferences.setMockInitialValues({});
      final request = _request();
      final pool = KingNetworkResourcePool();
      final verificationTime = DateTime.utc(2026, 12, 17, 18);
      final verified = KingNetworkPhaseResult(
        phase: KingNetworkPhase.realTransportVerification,
        status: KingNetworkPhaseStatus.completed,
        evidence: KingNetworkEvidence(
          observedAt: verificationTime,
          latencyMs: 42,
          realTrafficVerified: true,
          confidence: 1,
          testReference: 'test-bidirectional-traffic',
          metadata: const {
            'probe_scope': 'active_app_owned_tunnel',
            'bidirectional_http_request_response': true,
            'successful_samples': 2,
            'total_samples': 2,
            'upload_bytes': 128,
            'download_bytes': 512,
          },
        ),
      );
      final adapter = KingPersistentResourcePoolPhaseAdapter(
        pool: pool,
        clock: () => verificationTime.add(const Duration(seconds: 5)),
      );
      await adapter.execute(_context(
        request: request,
        phase: KingNetworkPhase.resourcePoolMaintenance,
        previous: {KingNetworkPhase.realTransportVerification: verified},
      ));
      expect(pool.all, hasLength(1));
      expect(pool.all.single.state, KingNetworkResourceState.verified);
      expect(pool.all.single.history, hasLength(1));

      final restoredPool = KingNetworkResourcePool();
      final restoredAdapter = KingPersistentResourcePoolPhaseAdapter(
        pool: restoredPool,
        clock: () => verificationTime.add(const Duration(seconds: 5)),
      );
      await restoredAdapter.execute(_context(
        request: request,
        phase: KingNetworkPhase.resourcePoolMaintenance,
        previous: {KingNetworkPhase.realTransportVerification: verified},
      ));
      expect(restoredPool.all, hasLength(1));
      expect(restoredPool.all.single.state, KingNetworkResourceState.verified);
      expect(restoredPool.all.single.history, hasLength(2));
      expect(restoredPool.all.single.history.last.testReference, 'test-bidirectional-traffic');
      expect(restoredPool.all.single.history.last.metadata['upload_bytes'], 128);
    });

    test('restored verified resources expire when their bidirectional evidence is stale', () async {
      final now = DateTime.utc(2026, 12, 17, 18);
      final metadata = <String, Object?>{
        'probe_scope': 'active_app_owned_tunnel',
        'bidirectional_http_request_response': true,
        'successful_samples': 2,
        'total_samples': 2,
        'upload_bytes': 128,
        'download_bytes': 512,
      };
      Map<String, Object?> persistedRecord(DateTime observedAt) => {
        'id': 'cached-resource',
        'kind': 'vpnEndpoint',
        'state': 'verified',
        'last_test': observedAt.toIso8601String(),
        'failures': <String>[],
        'history': [{
          'observed_at': observedAt.toIso8601String(),
          'real_traffic_verified': true,
          'confidence': 1,
          'test_reference': 'persisted-bidirectional-probe',
          'metadata': metadata,
        }],
        'metrics': <String, Object?>{
          'availability': 1, 'throughput': 1, 'download': 1, 'upload': 1,
          'latency': 42, 'loss': 0, 'stability': 1, 'dns': 1,
          'ipv4': true, 'ipv6': false, 'transport': 1,
        },
      };

      SharedPreferences.setMockInitialValues({
        'king_unified_resource_pool_v1': jsonEncode([
          persistedRecord(now.subtract(const Duration(minutes: 3))),
        ]),
      });
      final stalePool = KingNetworkResourcePool();
      final staleAdapter = KingPersistentResourcePoolPhaseAdapter(
        pool: stalePool, clock: () => now,
      );
      await staleAdapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.resourcePoolMaintenance,
      ));
      expect(stalePool.all, hasLength(1));
      expect(
        stalePool.all.single.state,
        KingNetworkResourceState.pendingVerification,
      );

      SharedPreferences.setMockInitialValues({
        'king_unified_resource_pool_v1': jsonEncode([
          persistedRecord(now.subtract(const Duration(seconds: 20))),
        ]),
      });
      final freshPool = KingNetworkResourcePool();
      final freshAdapter = KingPersistentResourcePoolPhaseAdapter(
        pool: freshPool, clock: () => now,
      );
      await freshAdapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.resourcePoolMaintenance,
      ));
      expect(freshPool.all, hasLength(1));
      expect(freshPool.all.single.state, KingNetworkResourceState.verified);
    });

    test('resource pool rejects stale, incomplete, and non-completed verification evidence', () async {
      final now = DateTime.utc(2026, 12, 17, 18);
      final validMetadata = <String, Object?>{
        'probe_scope': 'active_app_owned_tunnel',
        'bidirectional_http_request_response': true,
        'successful_samples': 2,
        'total_samples': 2,
        'upload_bytes': 128,
        'download_bytes': 512,
      };
      final cases = <String, KingNetworkPhaseResult>{
        'stale evidence': KingNetworkPhaseResult(
          phase: KingNetworkPhase.realTransportVerification,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(
            observedAt: now.subtract(const Duration(minutes: 3)),
            realTrafficVerified: true, confidence: 1,
            testReference: 'stale', metadata: validMetadata,
          ),
        ),
        'missing reverse traffic': KingNetworkPhaseResult(
          phase: KingNetworkPhase.realTransportVerification,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(
            observedAt: now, realTrafficVerified: true, confidence: 1,
            testReference: 'one-way',
            metadata: {...validMetadata, 'download_bytes': 0},
          ),
        ),
        'missing probe scope': KingNetworkPhaseResult(
          phase: KingNetworkPhase.realTransportVerification,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(
            observedAt: now, realTrafficVerified: true, confidence: 1,
            testReference: 'unscoped',
            metadata: {...validMetadata}..remove('probe_scope'),
          ),
        ),
        'partial phase cannot promote': KingNetworkPhaseResult(
          phase: KingNetworkPhase.realTransportVerification,
          status: KingNetworkPhaseStatus.partial,
          evidence: KingNetworkEvidence(
            observedAt: now, realTrafficVerified: true, confidence: 1,
            testReference: 'partial', metadata: validMetadata,
          ),
        ),
        'future evidence outside tolerance': KingNetworkPhaseResult(
          phase: KingNetworkPhase.realTransportVerification,
          status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(
            observedAt: now.add(const Duration(minutes: 1)),
            realTrafficVerified: true, confidence: 1,
            testReference: 'future', metadata: validMetadata,
          ),
        ),
      };

      for (final entry in cases.entries) {
        SharedPreferences.setMockInitialValues({});
        final pool = KingNetworkResourcePool();
        final adapter = KingPersistentResourcePoolPhaseAdapter(
          pool: pool,
          clock: () => now,
        );
        final result = await adapter.execute(_context(
          request: _request(),
          phase: KingNetworkPhase.resourcePoolMaintenance,
          previous: {KingNetworkPhase.realTransportVerification: entry.value},
        ));
        expect(pool.all, isEmpty, reason: entry.key);
        expect(
          result.evidence.metadata['verification_evidence_accepted'],
          isFalse,
          reason: entry.key,
        );
      }
    });

    test('resource pool evidence validator rejects malformed sample counters and confidence', () {
      final now = DateTime.utc(2026, 12, 17, 18);
      final base = KingNetworkEvidence(
        observedAt: now,
        realTrafficVerified: true,
        confidence: 1,
        testReference: 'complete',
        metadata: const {
          'probe_scope': 'active_app_owned_tunnel',
          'bidirectional_http_request_response': true,
          'successful_samples': 3,
          'total_samples': 2,
          'upload_bytes': 128,
          'download_bytes': 512,
        },
      );
      expect(isFreshVerifiedNetworkEvidence(base, now), isFalse);
      expect(
        isFreshVerifiedNetworkEvidence(
          KingNetworkEvidence(
            observedAt: now,
            realTrafficVerified: true,
            confidence: 1.1,
            testReference: 'bad-confidence',
            metadata: {
              'probe_scope': 'active_app_owned_tunnel',
              'bidirectional_http_request_response': true,
              'successful_samples': 1,
              'total_samples': 1,
              'upload_bytes': 1,
              'download_bytes': 1,
            },
          ),
          now,
        ),
        isFalse,
      );
    });

    test('parses a matching RFC5389 XOR-MAPPED-ADDRESS response', () {
      const transaction = <int>[0,1,2,3,4,5,6,7,8,9,10,11];
      final bytes = Uint8List(32);
      final view = ByteData.sublistView(bytes);
      view.setUint16(0, 0x0101, Endian.big);
      view.setUint16(2, 12, Endian.big);
      view.setUint32(4, 0x2112A442, Endian.big);
      bytes.setRange(8, 20, transaction);
      view.setUint16(20, 0x0020, Endian.big);
      view.setUint16(22, 8, Endian.big);
      bytes[24] = 0;
      bytes[25] = 1;
      const mappedPort = 45678;
      view.setUint16(26, mappedPort ^ 0x2112, Endian.big);
      const mapped = <int>[203,0,113,7];
      const cookie = <int>[0x21,0x12,0xA4,0x42];
      for (var i=0;i<4;i++) { bytes[28+i] = mapped[i] ^ cookie[i]; }
      final result = KingStunDatagramProbe.parseBindingResponse(
        bytes, transactionId: transaction, server: 'stun.example.test', port: 3478,
      );
      expect(result?.mappedAddress, '203.0.113.7');
      expect(result?.mappedPort, mappedPort);
    });


    test('decodes IPv6 XOR-MAPPED-ADDRESS responses', () {
      const transaction = <int>[0,1,2,3,4,5,6,7,8,9,10,11];
      final mapped = Uint8List(44);
      final view = ByteData.sublistView(mapped);
      view.setUint16(0, 0x0101, Endian.big);
      view.setUint16(2, 24, Endian.big);
      view.setUint32(4, 0x2112A442, Endian.big);
      mapped.setRange(8, 20, transaction);
      view.setUint16(20, 0x0020, Endian.big);
      view.setUint16(22, 20, Endian.big);
      mapped[24] = 0;
      mapped[25] = 2;
      const port = 45678;
      view.setUint16(26, port ^ 0x2112, Endian.big);
      final raw = <int>[
        0x20,0x01,0x0d,0xb8,0,0,0,0,
        0,0,0,0,0,0,0,1,
      ];
      const cookie = <int>[0x21,0x12,0xA4,0x42];
      for (var i = 0; i < raw.length; i++) {
        final mask = i < 4 ? cookie[i] : transaction[i - 4];
        mapped[28 + i] = raw[i] ^ mask;
      }
      final result = KingStunDatagramProbe.parseBindingResponse(
        mapped,
        transactionId: transaction,
        server: 'stun.example.test',
        port: 3478,
      );
      expect(result?.mappedAddress, '2001:db8::1');
      expect(result?.mappedPort, port);
    });


    test('supports standards-based MAPPED-ADDRESS fallback when XOR mapping is absent', () {
      const transaction = <int>[0,1,2,3,4,5,6,7,8,9,10,11];
      final bytes = Uint8List(32);
      final view = ByteData.sublistView(bytes);
      view.setUint16(0, 0x0101, Endian.big);
      view.setUint16(2, 12, Endian.big);
      view.setUint32(4, 0x2112A442, Endian.big);
      bytes.setRange(8, 20, transaction);
      view.setUint16(20, 0x0001, Endian.big);
      view.setUint16(22, 8, Endian.big);
      bytes[24] = 0;
      bytes[25] = 1;
      view.setUint16(26, 3478, Endian.big);
      bytes.setRange(28, 32, <int>[198, 51, 100, 8]);
      final result = KingStunDatagramProbe.parseBindingResponse(
        bytes,
        transactionId: transaction,
        server: 'stun.example.test',
        port: 3478,
      );
      expect(result?.mappedAddress, '198.51.100.8');
      expect(result?.mappedPort, 3478);
    });

    test('rejects truncated, overlong and misaligned STUN message lengths', () {
      for (final declaredLength in <int>[16, 8, 2]) {
        final bytes = Uint8List(32);
        final view = ByteData.sublistView(bytes);
        view.setUint16(0, 0x0101, Endian.big);
        view.setUint16(2, declaredLength, Endian.big);
        view.setUint32(4, 0x2112A442, Endian.big);
        bytes.setRange(8, 20, List<int>.generate(12, (i) => i));
        expect(
          KingStunDatagramProbe.parseBindingResponse(
            bytes,
            transactionId: List<int>.generate(12, (i) => i),
            server: 'stun.example.test',
            port: 3478,
          ),
          isNull,
          reason: 'declared STUN message length: $declaredLength',
        );
      }
    });

    test('rejects malformed address family and attribute padding', () {
      final bytes = Uint8List(32);
      final view = ByteData.sublistView(bytes);
      view.setUint16(0, 0x0101, Endian.big);
      view.setUint16(2, 12, Endian.big);
      view.setUint32(4, 0x2112A442, Endian.big);
      bytes.setRange(8, 20, List<int>.generate(12, (i) => i));
      view.setUint16(20, 0x0020, Endian.big);
      view.setUint16(22, 8, Endian.big);
      bytes[24] = 0;
      bytes[25] = 3;
      expect(
        KingStunDatagramProbe.parseBindingResponse(
          bytes,
          transactionId: List<int>.generate(12, (i) => i),
          server: 'stun.example.test',
          port: 3478,
        ),
        isNull,
      );
      final truncatedPadding = Uint8List(28);
      final paddingView = ByteData.sublistView(truncatedPadding);
      paddingView.setUint16(0, 0x0101, Endian.big);
      paddingView.setUint16(2, 8, Endian.big);
      paddingView.setUint32(4, 0x2112A442, Endian.big);
      truncatedPadding.setRange(8, 20, List<int>.generate(12, (i) => i));
      paddingView.setUint16(20, 0x8022, Endian.big); // Unknown comprehension-optional attribute.
      paddingView.setUint16(22, 5, Endian.big);
      expect(
        KingStunDatagramProbe.parseBindingResponse(
          truncatedPadding,
          transactionId: List<int>.generate(12, (i) => i),
          server: 'stun.example.test',
          port: 3478,
        ),
        isNull,
      );
    });


    test('rejects a success response that contains no mapped-address evidence', () {
      final bytes = Uint8List(20);
      final view = ByteData.sublistView(bytes);
      view.setUint16(0, 0x0101, Endian.big);
      view.setUint32(4, 0x2112A442, Endian.big);
      expect(
        KingStunDatagramProbe.parseBindingResponse(
          bytes,
          transactionId: List<int>.generate(12, (i) => i),
          server: 'stun.example.test',
          port: 3478,
        ),
        isNull,
      );
    });

    test('rejects a STUN response with a mismatched transaction id', () {
      final bytes = Uint8List(20);
      final view = ByteData.sublistView(bytes);
      view.setUint16(0, 0x0101, Endian.big);
      view.setUint32(4, 0x2112A442, Endian.big);
      expect(KingStunDatagramProbe.parseBindingResponse(
        bytes, transactionId: List<int>.filled(12, 1),
        server: 'stun.example.test', port: 3478,
      ), isNull);
    });

    test('does not claim tunnel verification when the tunnel is down', () async {
      final adapter = KingTunnelTrafficVerificationPhaseAdapter(
        isActive: () => true,
        verify: (_) async => KingTunnelTrafficEvidence(
          passed: true, observedAt: DateTime.now(),
          successfulSamples: 1, totalSamples: 1, testReference: 'fixture',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(tunnelDown: true),
        phase: KingNetworkPhase.realTransportVerification,
      ));
      expect(result.status, KingNetworkPhaseStatus.unavailable);
      expect(result.evidence.realTrafficVerified, isFalse);
    });


    test('rejects stale and future tunnel traffic evidence', () async {
      final now = DateTime.utc(2026, 12, 15, 12);
      for (final observedAt in <DateTime>[
        now.subtract(const Duration(minutes: 3)),
        now.add(const Duration(minutes: 2)),
      ]) {
        final adapter = KingTunnelTrafficVerificationPhaseAdapter(
          isActive: () => true,
          clock: () => now,
          verify: (_) async => KingTunnelTrafficEvidence(
            passed: true,
            observedAt: observedAt,
            successfulSamples: 1,
            totalSamples: 1,
            testReference: 'stale-or-future',
            uploadBytes: 64,
            downloadBytes: 128,
          ),
        );
        final result = await adapter.execute(_context(
          request: _request(),
          phase: KingNetworkPhase.realTransportVerification,
        ));
        expect(result.status, KingNetworkPhaseStatus.failed);
        expect(result.evidence.realTrafficVerified, isFalse);
        expect(result.evidence.confidence, 0);
        expect(
          result.evidence.metadata['bidirectional_http_request_response'],
          isFalse,
        );
      }
    });

    test('rejects impossible counters, missing probe identity and invalid latency', () async {
      final now = DateTime.utc(2026, 12, 15, 12);
      final invalid = <KingTunnelTrafficEvidence>[
        KingTunnelTrafficEvidence(
          passed: true, observedAt: now, successfulSamples: 3, totalSamples: 2,
          testReference: 'invalid-counter', uploadBytes: 64, downloadBytes: 128,
        ),
        KingTunnelTrafficEvidence(
          passed: true, observedAt: now, successfulSamples: 1, totalSamples: 1,
          testReference: 'negative-upload', uploadBytes: -1, downloadBytes: 128,
        ),
        KingTunnelTrafficEvidence(
          passed: true, observedAt: now, successfulSamples: 1, totalSamples: 1,
          testReference: '   ', uploadBytes: 64, downloadBytes: 128,
        ),
        KingTunnelTrafficEvidence(
          passed: true, observedAt: now, successfulSamples: 1, totalSamples: 1,
          testReference: 'nan-latency', uploadBytes: 64, downloadBytes: 128,
          latencyMs: double.nan,
        ),
      ];
      for (final evidence in invalid) {
        final adapter = KingTunnelTrafficVerificationPhaseAdapter(
          isActive: () => true,
          clock: () => now,
          verify: (_) async => evidence,
        );
        final result = await adapter.execute(_context(
          request: _request(),
          phase: KingNetworkPhase.realTransportVerification,
        ));
        expect(result.status, KingNetworkPhaseStatus.failed);
        expect(result.evidence.realTrafficVerified, isFalse);
      }
    });

    test('requires an active tunnel and successful request/response evidence', () async {
      final adapter = KingTunnelTrafficVerificationPhaseAdapter(
        isActive: () => true,
        verify: (_) async => KingTunnelTrafficEvidence(
          passed: true, observedAt: DateTime.now(),
          successfulSamples: 2, totalSamples: 2,
          testReference: 'fixture-http-through-tun',
          downloadBytes: 512, uploadBytes: 128,
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.realTransportVerification,
      ));
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(result.evidence.realTrafficVerified, isTrue);
      expect(result.evidence.metadata['bidirectional_http_request_response'], isTrue);
    });


    test('requires byte-counted bidirectional traffic evidence', () async {
      final adapter = KingTunnelTrafficVerificationPhaseAdapter(
        isActive: () => true,
        verify: (_) async => KingTunnelTrafficEvidence(
          passed: true,
          observedAt: DateTime.now(),
          successfulSamples: 1,
          totalSamples: 1,
          testReference: 'boolean-only-probe',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.realTransportVerification,
      ));
      expect(result.status, KingNetworkPhaseStatus.failed);
      expect(result.evidence.realTrafficVerified, isFalse);
    });

    test('executes the DPI chain in the unified recovery phase', () async {
      final chain = KingDpiChain(
        adapters: const <KingDpiAdapter>[],
        pathProvider: () async => KingDpiPathEvidence(
          isMetered: false,
          ipv4Available: true,
          ipv6Available: true,
          observedAt: DateTime.now(),
        ),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => KingDpiAdapterResult(
          success: true,
          evidence: <KingDpiEvidence>[
            KingDpiEvidence(
              kind: KingDpiEvidenceKind.tunnelResponseReceived,
              at: DateTime.now(),
              adapterId: 'king.tunnel.verifier',
              bytesSent: 96,
              bytesReceived: 384,
            ),
          ],
        ),
        recoveryHandler: (_, __) async => false,
      );
      final chainResult = await chain.run(
        const KingDpiProfile(
          id: 'phase-test-profile',
          mode: KingTrafficMode.globalSpeed,
          coreId: 'xray',
          protocolId: 'vless',
          destinationHost: 'vpn.example.test',
          destinationPort: 443,
          requireTlsValidation: false,
          configurationTransformed: true,
          configurationFingerprint: 'sha256:phase-test',
        ),
      );
      final adapter = KingAdaptiveRecoveryPhaseAdapter(
        recover: (_) async => const KingAdaptiveRecoveryResult(
          recovered: false,
          detail: 'not invoked',
        ),
        runDpiChain: (_) async => chainResult,
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.adaptiveRecovery,
      ));
      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.realTrafficVerified, isTrue);
      expect(result.evidence.metadata['dpi_chain_success'], isTrue);
      expect(result.evidence.metadata['dpi_transformations_complete'], isFalse);
      expect(
        result.evidence.metadata['dpi_unavailable_strategy_reasons'],
        isA<Map<String, String>>(),
      );
      expect(
        (result.evidence.metadata['dpi_unavailable_strategy_reasons'] as Map)
            .keys,
        contains('configurationTransform'),
      );
      expect(
        result.evidence.metadata['dpi_bidirectional_traffic_verified'],
        isTrue,
      );
    });

    test('does not call recovery successful without fresh bidirectional traffic proof', () async {
      final failedVerification = KingNetworkPhaseResult(
        phase: KingNetworkPhase.realTransportVerification,
        status: KingNetworkPhaseStatus.failed,
        evidence: const KingNetworkEvidence(realTrafficVerified: false),
      );
      final adapter = KingAdaptiveRecoveryPhaseAdapter(
        recover: (_) async => const KingAdaptiveRecoveryResult(
          recovered: true,
          detail: 'connection lifecycle restarted',
        ),
        verifyRecovered: (_) async => KingTunnelTrafficEvidence(
          passed: true,
          observedAt: DateTime.now(),
          successfulSamples: 1,
          totalSamples: 1,
          testReference: 'no-byte-proof',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.adaptiveRecovery,
        previous: {KingNetworkPhase.realTransportVerification: failedVerification},
      ));
      expect(result.status, KingNetworkPhaseStatus.failed);
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.evidence.metadata['recovery_callback_succeeded'], isTrue);
      expect(result.evidence.metadata['fresh_verification_passed'], isFalse);
    });


    test('does not accept stale byte counts as recovery verification', () async {
      final now = DateTime.utc(2026, 12, 15, 12);
      final adapter = KingAdaptiveRecoveryPhaseAdapter(
        clock: () => now,
        recover: (_) async => const KingAdaptiveRecoveryResult(
          recovered: true,
          detail: 'restart acknowledged',
        ),
        verifyRecovered: (_) async => KingTunnelTrafficEvidence(
          passed: true,
          observedAt: now.subtract(const Duration(minutes: 3)),
          successfulSamples: 1,
          totalSamples: 1,
          testReference: 'cached-before-recovery',
          uploadBytes: 64,
          downloadBytes: 128,
        ),
      );
      final failedVerification = KingNetworkPhaseResult(
        phase: KingNetworkPhase.realTransportVerification,
        status: KingNetworkPhaseStatus.failed,
        evidence: const KingNetworkEvidence(realTrafficVerified: false),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.adaptiveRecovery,
        previous: {KingNetworkPhase.realTransportVerification: failedVerification},
      ));
      expect(result.status, KingNetworkPhaseStatus.failed);
      expect(result.evidence.realTrafficVerified, isFalse);
      expect(result.evidence.metadata['recovery_callback_succeeded'], isTrue);
      expect(result.evidence.metadata['fresh_verification_passed'], isFalse);
    });

    test('marks recovery complete only after fresh bidirectional byte evidence', () async {
      final failedVerification = KingNetworkPhaseResult(
        phase: KingNetworkPhase.realTransportVerification,
        status: KingNetworkPhaseStatus.failed,
        evidence: const KingNetworkEvidence(realTrafficVerified: false),
      );
      final adapter = KingAdaptiveRecoveryPhaseAdapter(
        recover: (_) async => const KingAdaptiveRecoveryResult(
          recovered: true,
          detail: 'connection lifecycle restarted',
        ),
        verifyRecovered: (_) async => KingTunnelTrafficEvidence(
          passed: true,
          observedAt: DateTime.now(),
          successfulSamples: 2,
          totalSamples: 2,
          testReference: 'fresh-bidirectional-proof',
          uploadBytes: 96,
          downloadBytes: 384,
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.adaptiveRecovery,
        previous: {KingNetworkPhase.realTransportVerification: failedVerification},
      ));
      expect(result.status, KingNetworkPhaseStatus.completed);
      expect(result.evidence.realTrafficVerified, isTrue);
      expect(result.evidence.metadata['fresh_verification_passed'], isTrue);
      expect(result.evidence.metadata['upload_bytes'], 96);
      expect(result.evidence.metadata['download_bytes'], 384);
    });

    test('rejects a transformed proposal bound to a different profile or protocol', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'some-other-profile',
          fingerprint: 'config-hash',
          coreId: 'xray',
          variantId: 'baseline',
          syntacticallyValid: true,
          applied: true,
          rollbackAvailable: true,
          transformationApplied: true,
          runtimeBound: true,
          protocolId: 'vmess',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.configurationTransformation,
      ));

      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.metadata['request_binding_matches'], isFalse);
      expect(result.evidence.metadata['profile_binding_matches'], isFalse);
      expect(result.evidence.metadata['protocol_binding_matches'], isFalse);
      expect(result.evidence.metadata['transformation_applied'], isTrue);
      expect(result.evidence.realTrafficVerified, isFalse);
    });

    test('rejects a transformed proposal bound to a different core', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-hash',
          fingerprint: 'config-hash',
          coreId: 'sing-box',
          variantId: 'baseline',
          syntacticallyValid: true,
          applied: true,
          rollbackAvailable: true,
          transformationApplied: true,
          runtimeBound: true,
          protocolId: 'vless',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(coreId: 'xray'),
        phase: KingNetworkPhase.configurationTransformation,
      ));

      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.metadata['profile_binding_matches'], isTrue);
      expect(result.evidence.metadata['core_binding_matches'], isFalse);
      expect(result.evidence.metadata['protocol_binding_matches'], isTrue);
      expect(result.evidence.metadata['request_binding_matches'], isFalse);
      expect(result.evidence.realTrafficVerified, isFalse);
    });

    test('fails closed when the request omits its core identity', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-hash',
          fingerprint: 'config-hash',
          coreId: 'xray',
          variantId: 'baseline',
          syntacticallyValid: true,
          applied: true,
          rollbackAvailable: true,
          transformationApplied: true,
          runtimeBound: true,
          protocolId: 'vless',
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(coreId: null),
        phase: KingNetworkPhase.configurationTransformation,
      ));

      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.metadata['core_binding_matches'], isFalse);
      expect(result.evidence.metadata['request_binding_matches'], isFalse);
    });

    test('does not report a configuration proposal as applied', () async {
      final adapter = KingConfigurationTransformationPhaseAdapter(
        build: (_) async => const KingConfigurationProfileProposal(
          profileId: 'profile-hash', fingerprint: 'config-hash',
          coreId: 'xray', variantId: 'baseline',
          syntacticallyValid: true, applied: false, rollbackAvailable: false,
        ),
      );
      final result = await adapter.execute(_context(
        request: _request(), phase: KingNetworkPhase.configurationTransformation,
      ));
      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.metadata['applied'], isFalse);
    });

    test('does not invoke recovery after successful traffic verification', () async {
      var called = false;
      final verified = KingNetworkPhaseResult(
        phase: KingNetworkPhase.realTransportVerification,
        status: KingNetworkPhaseStatus.completed,
        evidence: const KingNetworkEvidence(realTrafficVerified: true),
      );
      final adapter = KingAdaptiveRecoveryPhaseAdapter(recover: (_) async {
        called = true;
        return const KingAdaptiveRecoveryResult(recovered: true, detail: 'recovered');
      });
      final result = await adapter.execute(_context(
        request: _request(),
        phase: KingNetworkPhase.adaptiveRecovery,
        previous: {KingNetworkPhase.realTransportVerification: verified},
      ));
      expect(called, isFalse);
      expect(result.status, KingNetworkPhaseStatus.skipped);
    });

    test('does not promote catalogue-only protocol support to runtime completion', () async {
      final adapter = KingProtocolTransportPhaseAdapter(
        catalog: KingNetworkEngineCatalog(),
        capabilities: KingCapabilityRegistry(<KingCapabilityDescriptor>[
          const KingCapabilityDescriptor(
            id: 'vless',
            name: 'VLESS',
            category: 'protocol',
            owner: 'test',
            description: 'Catalogue-only fixture',
            status: KingCapabilityStatus.supported,
            securityClass: KingCapabilitySecurityClass.standard,
            supportedCores: <String>['xray'],
          ),
        ]),
      );
      final result = await adapter.execute(_context(
        request: _request(coreId: 'xray'),
        phase: KingNetworkPhase.protocolTransportIntelligence,
      ));
      expect(result.status, KingNetworkPhaseStatus.partial);
      expect(result.evidence.metadata['profile_specific_runtime_validated'], isFalse);
      expect(result.detail, contains('real tunnel traffic are still required'));
    });

    test('allows eligible PARTIAL protocol inventory to reach independent DPI verification', () {
      final partial = KingNetworkPhaseResult(
        phase: KingNetworkPhase.protocolTransportIntelligence,
        status: KingNetworkPhaseStatus.partial,
        evidence: KingNetworkEvidence(metadata: <String, Object?>{
          'core_id': 'xray',
          'protocol_id': 'vless',
          'runtime_adapter_id': 'xray.runtime',
          'runtime_group': 'xray',
          'core_runtime_eligible': true,
          'matching_capability_ids': <String>['vless'],
          'profile_specific_runtime_validated': false,
        }),
      );
      expect(kingProtocolTransportEligibleForDpiRuntimeVerification(
        result: partial,
        expectedCoreId: 'xray',
        expectedProtocolId: 'VLESS',
        expectedRuntimeAdapterId: 'xray.runtime',
        expectedRuntimeGroup: 'xray',
      ), isTrue);
      expect(partial.status, KingNetworkPhaseStatus.partial);
      expect(partial.evidence.metadata['profile_specific_runtime_validated'], isFalse);
    });

    test('rejects protocol eligibility when the core, adapter or capability binding differs', () {
      final partial = KingNetworkPhaseResult(
        phase: KingNetworkPhase.protocolTransportIntelligence,
        status: KingNetworkPhaseStatus.partial,
        evidence: KingNetworkEvidence(metadata: <String, Object?>{
          'core_id': 'xray', 'protocol_id': 'vless',
          'runtime_adapter_id': 'xray.runtime', 'runtime_group': 'xray',
          'core_runtime_eligible': true,
          'matching_capability_ids': <String>['vless'],
        }),
      );
      expect(kingProtocolTransportEligibleForDpiRuntimeVerification(
        result: partial, expectedCoreId: 'sing-box',
        expectedProtocolId: 'vless', expectedRuntimeAdapterId: 'xray.runtime',
        expectedRuntimeGroup: 'xray',
      ), isFalse);
      expect(kingProtocolTransportEligibleForDpiRuntimeVerification(
        result: partial, expectedCoreId: 'xray',
        expectedProtocolId: 'vless', expectedRuntimeAdapterId: 'wrong.adapter',
        expectedRuntimeGroup: 'xray',
      ), isFalse);
    });

    test('does not treat an unintegrated full-device core as runnable', () async {
      final adapter = KingProtocolTransportPhaseAdapter(
        catalog: KingNetworkEngineCatalog(),
        capabilities: KingCapabilityRegistry(),
      );
      final result = await adapter.execute(_context(
        request: _request(coreId: 'sing_box'),
        phase: KingNetworkPhase.protocolTransportIntelligence,
      ));
      expect(result.status, KingNetworkPhaseStatus.unavailable);
    });
  });
}
