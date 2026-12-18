import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_dpi_chain.dart';

class _FakeAdapter extends KingDpiAdapter {
  _FakeAdapter({
    required this.id,
    required this.strategy,
    required this.resultFor,
    this.throwOnExecute = false,
  });

  @override
  final String id;

  @override
  final KingDpiStrategy strategy;

  final KingDpiAdapterResult Function(KingDpiStage stage) resultFor;
  final bool throwOnExecute;

  @override
  bool supports(KingDpiProfile profile) => true;

  @override
  Future<KingDpiAdapterResult> execute({
    required KingDpiProfile profile,
    required KingDpiStage stage,
    required KingDpiPathEvidence path,
    required bool Function() isCancelled,
  }) async {
    if (isCancelled()) {
      return const KingDpiAdapterResult(
        success: false,
        evidence: <KingDpiEvidence>[],
        reason: 'cancelled',
      );
    }
    if (throwOnExecute) throw StateError('simulated optional adapter failure');
    final result = resultFor(stage);
    return KingDpiAdapterResult(
      success: result.success,
      evidence: result.evidence
          .map((item) => KingDpiEvidence(
                kind: item.kind,
                at: item.at,
                adapterId: id,
                detail: item.detail,
                bytesSent: item.bytesSent,
                bytesReceived: item.bytesReceived,
                latency: item.latency,
              ))
          .toList(growable: false),
      reason: result.reason,
    );
  }
}

KingDpiProfile _profile() => const KingDpiProfile(
      id: 'test-profile',
      mode: KingTrafficMode.globalSpeed,
      coreId: 'xray',
      protocolId: 'vless',
      destinationHost: 'vpn.example.test',
      destinationPort: 443,
    );

KingDpiPathEvidence _path() => KingDpiPathEvidence(
      isMetered: false,
      ipv4Available: true,
      ipv6Available: true,
      observedAt: DateTime.now(),
    );

KingDpiEvidence _proof(
  KingDpiEvidenceKind kind, {
  int sent = 0,
  int received = 0,
}) =>
    KingDpiEvidence(
      kind: kind,
      at: DateTime.now(),
      adapterId: 'king.tunnel.verifier',
      bytesSent: sent,
      bytesReceived: received,
    );

KingDpiAdapterResult _success(
  KingDpiEvidenceKind kind, {
  int sent = 0,
  int received = 0,
}) =>
    KingDpiAdapterResult(
      success: true,
      evidence: <KingDpiEvidence>[
        _proof(kind, sent: sent, received: received),
      ],
    );

KingDpiChain _chain({
  required bool compatible,
  required KingDpiAdapterResult tlsResult,
  required KingDpiAdapterResult trafficResult,
  KingDpiConfigurationTransformationVerifier? configurationTransformationVerifier,
}) =>
    KingDpiChain(
      adapters: <KingDpiAdapter>[
        _FakeAdapter(
          id: 'tls-adapter',
          strategy: KingDpiStrategy.tlsTransport,
          resultFor: (stage) => stage == KingDpiStage.validateTls
              ? tlsResult
              : const KingDpiAdapterResult(
                  success: true,
                  evidence: <KingDpiEvidence>[],
                ),
        ),
        _FakeAdapter(
          id: 'fragment-adapter',
          strategy: KingDpiStrategy.streamSegmentation,
          resultFor: (_) => _success(
            KingDpiEvidenceKind.transformationApplied,
          ),
        ),
      ],
      pathProvider: () async => _path(),
      coreCompatibilityCheck: (_) async => compatible,
      tunnelVerifier: (_, __) async => trafficResult,
      configurationTransformationVerifier: configurationTransformationVerifier,
      recoveryHandler: (_, __) async => false,
    );

void main() {
  group('KingDpiChain', () {
    test('plans only strategies with a registered compatible adapter', () {
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 128,
          received: 256,
        ),
      );

      final plan = chain.plan(_profile());

      expect(
        plan.steps.any(
          (step) => step.strategy == KingDpiStrategy.streamSegmentation,
        ),
        isTrue,
      );
      final unavailablePadding = plan.steps.singleWhere(
        (step) => step.strategy == KingDpiStrategy.boundedPadding,
      );
      expect(unavailablePadding.available, isFalse);
      expect(unavailablePadding.adapterId, 'unavailable.boundedPadding');
      expect(
        plan.steps.where((step) => !step.available).map((step) => step.strategy),
        containsAll(<KingDpiStrategy>[
          KingDpiStrategy.boundedPadding,
          KingDpiStrategy.alternateTransport,
        ]),
      );
      final unavailableTls = plan.steps.singleWhere(
        (step) => step.stage == KingDpiStage.validateTls,
      );
      expect(unavailableTls.available, isTrue); // _chain registers a TLS adapter.
      expect(plan.steps.last.stage, KingDpiStage.evaluateRecovery);
    });

    test('keeps tunnel health separate from missing native transformations', () async {
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 128,
          received: 256,
        ),
      );

      final result = await chain.run(_profile());

      expect(result.success, isTrue);
      expect(result.hasVerifiedBidirectionalTraffic, isTrue);
      expect(result.transformationsComplete, isFalse);
      expect(
        result.unavailableStrategies,
        containsAll(<KingDpiStrategy>[
          KingDpiStrategy.boundedPadding,
          KingDpiStrategy.alternateTransport,
        ]),
      );
      expect(
        result.completedStages,
        isNot(contains(KingDpiStage.applySupportedPadding)),
      );
    });

    test('marks a registered but failing optional transformation incomplete', () async {
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[
          _FakeAdapter(
            id: 'tls-adapter',
            strategy: KingDpiStrategy.tlsTransport,
            resultFor: (_) => _success(KingDpiEvidenceKind.tlsPeerValidated),
          ),
          _FakeAdapter(
            id: 'fragment-adapter',
            strategy: KingDpiStrategy.streamSegmentation,
            throwOnExecute: true,
            resultFor: (_) => _success(KingDpiEvidenceKind.transformationApplied),
          ),
        ],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 128,
          received: 256,
        ),
        recoveryHandler: (_, __) async => false,
      );

      final result = await chain.run(_profile());

      expect(result.success, isTrue);
      expect(result.hasVerifiedBidirectionalTraffic, isTrue);
      expect(result.transformationsComplete, isFalse);
      expect(
        result.unavailableStrategies,
        contains(KingDpiStrategy.streamSegmentation),
      );
    });

    test('fails closed when the core/protocol pair is not supported', () async {
      final chain = _chain(
        compatible: false,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 128,
          received: 256,
        ),
      );

      final result = await chain.run(_profile());

      expect(result.success, isFalse);
      expect(result.failureReason, 'core-protocol-pair-not-supported');
      expect(result.recoveryRequired, isTrue);
      expect(result.recoveryAttempted, isTrue);
      expect(result.recoverySucceeded, isFalse);
      expect(result.hasVerifiedBidirectionalTraffic, isFalse);
    });

    test('does not pass TLS stage without peer-validation evidence', () async {
      final chain = _chain(
        compatible: true,
        tlsResult: const KingDpiAdapterResult(
          success: true,
          evidence: <KingDpiEvidence>[],
        ),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 128,
          received: 256,
        ),
      );

      final result = await chain.run(_profile());

      expect(result.success, isFalse);
      expect(result.failureReason, 'tls-peer-validation-failed');
    });

    test('does not call a tunnel successful without bidirectional bytes',
        () async {
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 0,
          received: 0,
        ),
      );

      final result = await chain.run(_profile());

      expect(result.success, isFalse);
      expect(
        result.failureReason,
        'bidirectional-tunnel-traffic-not-proven',
      );
    });

    test('succeeds only with core, TLS and bidirectional traffic evidence',
        () async {
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 1024,
          received: 2048,
        ),
      );

      final result = await chain.run(_profile());

      expect(result.success, isTrue);
      expect(result.recoveryRequired, isFalse);
      expect(result.tlsPeerValidated, isTrue);
      expect(result.hasVerifiedBidirectionalTraffic, isTrue);
      expect(
        result.completedStages,
        contains(KingDpiStage.verifyTunnelTraffic),
      );
    });

    test('rejects invalid destination ports before building a plan', () {
      const invalid = KingDpiProfile(
        id: 'invalid',
        mode: KingTrafficMode.manual,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 70000,
      );
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 1,
          received: 1,
        ),
      );

      expect(() => chain.plan(invalid), throwsArgumentError);
    });

    test('preserves all seven target core identities and shared-runtime groups', () {
      expect(KingDpiCoreMatrix.preservesSevenTargets(), isTrue);
      expect(
        KingDpiCoreMatrix.targets.map((item) => item.id).toList(),
        <String>[
          'xray', 'sing_box', 'amneziawg', 'nthlink',
          'hysteria2', 'wireguard', 'shadowsocks',
        ],
      );
      expect(
        KingDpiCoreMatrix.targets.map((item) => item.id).toList(),
        KingDpiCoreMatrix.developmentOrder,
      );
      expect(KingDpiCoreMatrix.resolve('sing-box')?.id, 'sing_box');
      expect(KingDpiCoreMatrix.resolve('leaf')?.id, 'nthlink');
      expect(KingDpiCoreMatrix.resolve('awg')?.id, 'amneziawg');
      expect(
        KingDpiCoreMatrix.targets
            .where((item) => item.runtimeGroup == 'libbox')
            .map((item) => item.id).toSet(),
        <String>{'sing_box', 'hysteria2', 'shadowsocks', 'wireguard'},
      );
    });


    test('supports non-TLS core profiles without inventing a TLS handshake', () async {
      final profile = KingDpiProfile(
        id: 'wireguard-profile',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'wireguard',
        protocolId: 'wireguard',
        destinationHost: 'vpn.example.test',
        destinationPort: 51820,
        requireTlsValidation: false,
        tlsOwnedByCore: false,
      );
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 512,
          received: 1024,
        ),
        recoveryHandler: (_, __) async => false,
      );
      final result = await chain.run(profile);
      expect(result.success, isTrue);
      expect(result.tlsPeerValidated, isFalse);
      expect(result.hasVerifiedBidirectionalTraffic, isTrue);
      final transportState = result.evidence.singleWhere(
        (item) => item.kind == KingDpiEvidenceKind.transportStateUnverified,
      );
      expect(transportState.detail, contains('does not use TLS'));
      expect(result.evidence.any(
        (item) => item.kind == KingDpiEvidenceKind.transportEstablished,
      ), isFalse);
    });

    test('marks unknown core identities invalid before planning', () {
      const invalid = KingDpiProfile(
        id: 'unknown-core',
        mode: KingTrafficMode.manual,
        coreId: 'made_up_core',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
      );
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 1,
          received: 1,
        ),
      );
      expect(() => chain.plan(invalid), throwsArgumentError);
    });

    test('records successful recovery after a failed core compatibility check', () async {
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => false,
        tunnelVerifier: (_, __) async => const KingDpiAdapterResult(
          success: false, evidence: <KingDpiEvidence>[],
        ),
        recoveryHandler: (_, __) async => true,
      );
      final result = await chain.run(_profile());
      expect(result.success, isFalse);
      expect(result.recoveryAttempted, isTrue);
      // The recovery callback only confirms that its lifecycle action ran.
      // Without fresh bidirectional tunnel bytes, recovery is not verified.
      expect(result.recoverySucceeded, isFalse);
      expect(result.recoveryRequired, isTrue);
      expect(result.failureReason, contains('post-recovery tunnel traffic was not verified'));
    });

    test('rejects duplicate adapter identities', () {
      final adapter = _FakeAdapter(
        id: 'duplicate',
        strategy: KingDpiStrategy.streamSegmentation,
        resultFor: (_) => _success(KingDpiEvidenceKind.transformationApplied),
      );
      expect(
        () => KingDpiChain(
          adapters: <KingDpiAdapter>[adapter, adapter],
          pathProvider: () async => _path(),
          coreCompatibilityCheck: (_) async => true,
          tunnelVerifier: (_, __) async => _success(
            KingDpiEvidenceKind.tunnelResponseReceived,
            sent: 1,
            received: 1,
          ),
          recoveryHandler: (_, __) async => false,
        ),
        throwsArgumentError,
      );
    });

    test('bounds a stalled path provider by the profile execution budget', () async {
      final profile = KingDpiProfile(
        id: 'deadline-profile',
        mode: KingTrafficMode.manual,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
        maxExecutionTime: const Duration(milliseconds: 25),
      );
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[],
        pathProvider: () => Completer<KingDpiPathEvidence>().future,
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 1,
          received: 1,
        ),
        recoveryHandler: (_, __) async => false,
      );
      final result = await chain.run(profile);
      expect(result.success, isFalse);
      expect(result.failureReason, contains('timed out'));
      expect(result.recoveryAttempted, isTrue);
    });

    test('rejects path evidence without an available address family', () async {
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[],
        pathProvider: () async => KingDpiPathEvidence(
          isMetered: false,
          ipv4Available: false,
          ipv6Available: false,
          observedAt: DateTime.now(),
        ),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 1,
          received: 1,
        ),
        recoveryHandler: (_, __) async => false,
      );
      final result = await chain.run(_profile());
      expect(result.success, isFalse);
      expect(result.failureReason, 'invalid-or-stale-path-evidence');
    });

    test('does not treat a caller boolean as proof of configuration transformation', () async {
      final profile = KingDpiProfile(
        id: 'transformed-profile',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
        requireTlsValidation: false,
        configurationTransformed: true,
        configurationFingerprint: 'sha256:profile',
      );
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 12,
          received: 64,
        ),
      );
      final result = await chain.run(profile);
      expect(result.success, isTrue);
      expect(result.completedStages, isNot(contains(KingDpiStage.applyConfigurationProfile)));
      expect(result.transformationsComplete, isFalse);
      expect(result.unavailableStrategies,
          contains(KingDpiStrategy.configurationTransform));
      expect(
        result.evidence.any((item) =>
            item.kind == KingDpiEvidenceKind.configurationTransformationApplied),
        isFalse,
      );
    });

    test('accepts configuration transformation only with fresh adapter evidence', () async {
      final profile = KingDpiProfile(
        id: 'adapter-transformed-profile',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
        requireTlsValidation: false,
        configurationTransformed: true,
        configurationFingerprint: 'sha256:profile',
      );
      final chain = _chain(
        compatible: true,
        tlsResult: _success(KingDpiEvidenceKind.tlsPeerValidated),
        trafficResult: _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 12,
          received: 64,
        ),
        configurationTransformationVerifier: (_, __) async => KingDpiAdapterResult(
          success: true,
          evidence: <KingDpiEvidence>[
            KingDpiEvidence(
              kind: KingDpiEvidenceKind.configurationTransformationApplied,
              at: DateTime.now(),
              adapterId: 'king.configuration.transformation',
              detail: 'sha256:profile',
            ),
          ],
        ),
      );
      final result = await chain.run(profile);
      expect(result.completedStages, contains(KingDpiStage.applyConfigurationProfile));
      expect(result.unavailableStrategies,
          isNot(contains(KingDpiStrategy.configurationTransform)));
    });

    test('reports requested transformations without registered native adapters', () async {
      final profile = KingDpiProfile(
        id: 'adapter-gap-profile',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
        requireTlsValidation: false,
        allowSegmentation: true,
        allowPadding: true,
        allowAlternateTransport: true,
      );
      final chain = KingDpiChain(
        adapters: const <KingDpiAdapter>[],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 64,
          received: 128,
        ),
        recoveryHandler: (_, __) async => false,
      );

      final result = await chain.run(profile);

      expect(result.success, isTrue);
      expect(result.hasVerifiedBidirectionalTraffic, isTrue);
      expect(result.transformationsComplete, isFalse);
      expect(
        result.unavailableStrategies,
        containsAll(<KingDpiStrategy>[
          KingDpiStrategy.streamSegmentation,
          KingDpiStrategy.boundedPadding,
          KingDpiStrategy.alternateTransport,
        ]),
      );
      expect(
        result.unavailableStrategyReasons.keys,
        containsAll(<KingDpiStrategy>[
          KingDpiStrategy.streamSegmentation,
          KingDpiStrategy.boundedPadding,
          KingDpiStrategy.alternateTransport,
        ]),
      );
      expect(
        result.unavailableStrategyReasons.values,
        everyElement(contains('adapter')),
      );
    });

    test('rejects successful optional adapters with evidence for the wrong stage', () async {
      final adapter = _FakeAdapter(
        id: 'fragment-adapter',
        strategy: KingDpiStrategy.streamSegmentation,
        resultFor: (_) => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 64,
          received: 128,
        ),
      );
      final profile = KingDpiProfile(
        id: 'wrong-stage-evidence',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
        requireTlsValidation: false,
        allowSegmentation: true,
        allowPadding: false,
        allowAlternateTransport: false,
      );
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[adapter],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 64,
          received: 128,
        ),
        recoveryHandler: (_, __) async => false,
      );

      final result = await chain.run(profile);

      expect(result.success, isFalse);
      expect(result.failureReason, contains('adapter-evidence-kind-mismatch'));
      expect(result.completedStages,
          isNot(contains(KingDpiStage.applySupportedSegmentation)));
    });

    test('reports optional transformations as unavailable when execution fails', () async {
      for (final throwOnExecute in <bool>[false, true]) {
        final adapter = _FakeAdapter(
          id: 'fragment-adapter',
          strategy: KingDpiStrategy.streamSegmentation,
          throwOnExecute: throwOnExecute,
          resultFor: (_) => const KingDpiAdapterResult(
            success: false,
            evidence: <KingDpiEvidence>[],
            reason: 'segmentation-not-applied',
          ),
        );
        final profile = KingDpiProfile(
          id: 'optional-adapter-failure',
          mode: KingTrafficMode.globalSpeed,
          coreId: 'xray',
          protocolId: 'vless',
          destinationHost: 'vpn.example.test',
          destinationPort: 443,
          requireTlsValidation: false,
          allowSegmentation: true,
          allowPadding: false,
          allowAlternateTransport: false,
        );
        final chain = KingDpiChain(
          adapters: <KingDpiAdapter>[adapter],
          pathProvider: () async => _path(),
          coreCompatibilityCheck: (_) async => true,
          tunnelVerifier: (_, __) async => _success(
            KingDpiEvidenceKind.tunnelResponseReceived,
            sent: 64,
            received: 128,
          ),
          recoveryHandler: (_, __) async => false,
        );

        final result = await chain.run(profile);

        expect(result.success, isTrue);
        expect(result.hasVerifiedBidirectionalTraffic, isTrue);
        expect(result.transformationsComplete, isFalse);
        expect(
          result.unavailableStrategies,
          contains(KingDpiStrategy.streamSegmentation),
        );
        expect(
          result.unavailableStrategyReasons[KingDpiStrategy.streamSegmentation],
          isNotNull,
        );
        expect(
          result.unavailableStrategyReasons[KingDpiStrategy.streamSegmentation],
          isNot(contains('segmentation-not-applied')),
        );
        expect(
          result.completedStages,
          isNot(contains(KingDpiStage.applySupportedSegmentation)),
        );
      }
    });

    test('reports missing TLS peer-validation adapter instead of implying validation', () async {
      final profile = KingDpiProfile(
        id: 'missing-tls-adapter',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'xray',
        protocolId: 'vless',
        destinationHost: 'vpn.example.test',
        destinationPort: 443,
        requireTlsValidation: true,
      );
      final chain = KingDpiChain(
        adapters: const <KingDpiAdapter>[],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async => _success(
          KingDpiEvidenceKind.tunnelResponseReceived,
          sent: 64,
          received: 128,
        ),
        recoveryHandler: (_, __) async => false,
      );

      final plan = chain.plan(profile);
      final tlsStep = plan.steps.singleWhere(
        (step) => step.stage == KingDpiStage.validateTls,
      );
      expect(tlsStep.available, isFalse);
      expect(tlsStep.unavailableReason, contains('not connected'));
      final result = await chain.run(profile);

      expect(result.success, isFalse);
      expect(result.failureReason, 'no-tls-validation-adapter-registered');
      expect(
        result.unavailableStrategies,
        contains(KingDpiStrategy.tlsTransport),
      );
    });

    test('rejects stale and future tunnel-verifier evidence', () async {
      for (final observedAt in <DateTime>[
        DateTime.now().subtract(const Duration(minutes: 3)),
        DateTime.now().add(const Duration(minutes: 2)),
      ]) {
        final chain = KingDpiChain(
          adapters: const <KingDpiAdapter>[],
          pathProvider: () async => _path(),
          coreCompatibilityCheck: (_) async => true,
          tunnelVerifier: (_, __) async => KingDpiAdapterResult(
            success: true,
            evidence: <KingDpiEvidence>[
              KingDpiEvidence(
                kind: KingDpiEvidenceKind.tunnelResponseReceived,
                at: observedAt,
                adapterId: 'king.tunnel.verifier',
                bytesSent: 32,
                bytesReceived: 64,
              ),
            ],
          ),
          recoveryHandler: (_, __) async => false,
        );
        final profile = KingDpiProfile(
          id: 'freshness-profile',
          mode: KingTrafficMode.globalSpeed,
          coreId: 'wireguard',
          protocolId: 'wireguard',
          destinationHost: 'vpn.example.test',
          destinationPort: 51820,
          requireTlsValidation: false,
        );
        final result = await chain.run(profile);
        expect(result.success, isFalse);
        expect(result.failureReason,
            'tunnel-verifier-evidence-provenance-or-timestamp-invalid');
        expect(result.hasVerifiedBidirectionalTraffic, isFalse);
      }
    });

    test('does not accept cached pre-recovery bytes as fresh recovery proof', () async {
      var probes = 0;
      final stale = KingDpiEvidence(
        kind: KingDpiEvidenceKind.tunnelResponseReceived,
        at: DateTime.now().subtract(const Duration(minutes: 3)),
        adapterId: 'king.tunnel.verifier',
        bytesSent: 32,
        bytesReceived: 128,
      );
      final chain = KingDpiChain(
        adapters: const <KingDpiAdapter>[],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async {
          probes++;
          return probes == 1
              ? const KingDpiAdapterResult(
                  success: false,
                  evidence: <KingDpiEvidence>[],
                  reason: 'before recovery',
                )
              : KingDpiAdapterResult(
                  success: true,
                  evidence: <KingDpiEvidence>[stale],
                );
        },
        recoveryHandler: (_, __) async => true,
      );
      final profile = KingDpiProfile(
        id: 'stale-recovery-profile',
        mode: KingTrafficMode.globalSpeed,
        coreId: 'wireguard',
        protocolId: 'wireguard',
        destinationHost: 'vpn.example.test',
        destinationPort: 51820,
        requireTlsValidation: false,
      );
      final result = await chain.run(profile);
      expect(result.success, isFalse);
      expect(result.recoverySucceeded, isFalse);
      expect(result.recoveryRequired, isTrue);
      expect(probes, 2);
    });

    test('recovery succeeds only after a fresh bidirectional verification', () async {
      var probes = 0;
      final tlsAdapter = _FakeAdapter(
        id: 'tls-adapter',
        strategy: KingDpiStrategy.tlsTransport,
        resultFor: (_) => _success(KingDpiEvidenceKind.tlsPeerValidated),
      );
      final chain = KingDpiChain(
        adapters: <KingDpiAdapter>[tlsAdapter],
        pathProvider: () async => _path(),
        coreCompatibilityCheck: (_) async => true,
        tunnelVerifier: (_, __) async {
          probes++;
          return probes == 1
              ? const KingDpiAdapterResult(
                  success: false,
                  evidence: <KingDpiEvidence>[],
                  reason: 'before recovery',
                )
              : _success(
                  KingDpiEvidenceKind.tunnelResponseReceived,
                  sent: 32,
                  received: 128,
                );
        },
        recoveryHandler: (_, __) async => true,
      );
      final result = await chain.run(_profile());
      expect(result.success, isTrue);
      expect(result.recoverySucceeded, isTrue);
      expect(result.recoveryRequired, isFalse);
      expect(probes, 2);
    });
  });
}
