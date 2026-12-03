import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_dpi_chain.dart';

class _FakeAdapter extends KingDpiAdapter {
  _FakeAdapter({
    required this.id,
    required this.strategy,
    required this.resultFor,
  });

  @override
  final String id;

  @override
  final KingDpiStrategy strategy;

  final KingDpiAdapterResult Function(KingDpiStage stage) resultFor;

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
    return resultFor(stage);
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
      observedAt: DateTime.utc(2026, 12, 3),
    );

KingDpiEvidence _proof(
  KingDpiEvidenceKind kind, {
  int sent = 0,
  int received = 0,
}) =>
    KingDpiEvidence(
      kind: kind,
      at: DateTime.utc(2026, 12, 3),
      adapterId: 'fake',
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
      expect(
        plan.steps.any(
          (step) => step.strategy == KingDpiStrategy.boundedPadding,
        ),
        isFalse,
      );
      expect(plan.steps.last.stage, KingDpiStage.evaluateRecovery);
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
  });
}
