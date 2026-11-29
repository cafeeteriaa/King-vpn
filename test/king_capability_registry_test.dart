import 'package:flutter_test/flutter_test.dart';
import '../lib/king_capability_registry.dart';

void main() {
  group('KingCapabilityRegistry', () {
    late KingCapabilityRegistry registry;

    setUp(() {
      registry = KingCapabilityRegistry.withProjectBaseline();
    });

    void makeIpv4RuntimeReady() {
      registry
        ..recordEvidence(
          'ipv4_ipv6',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.sourceAudit,
            reference: 'audit://ipv4-ipv6/source',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..recordEvidence(
          'ipv4_ipv6',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.integrationTest,
            reference: 'test://ipv4-ipv6/integration',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..promote('ipv4_ipv6', KingCapabilityState.runtimeReady);
    }

    test('existing features are recorded as integrated, not verified', () {
      expect(registry['xray']?.state, KingCapabilityState.integrated);
      expect(registry['dns_doh']?.state, KingCapabilityState.integrated);
      expect(registry['tls_fragment']?.state, KingCapabilityState.integrated);
      expect(registry['per_app_routing']?.state, KingCapabilityState.integrated);
      expect(registry['xray']?.state, isNot(KingCapabilityState.deviceVerified));
    });

    test('planned capability cannot be enabled as runtime-ready', () {
      final decision = registry.evaluate(
        'lan_proxy',
        platform: KingPlatform.android,
      );
      expect(decision.allowed, isFalse);
      expect(
        decision.reasons,
        contains('Capability has not reached runtime-ready maturity'),
      );
    });

    test('MASQUE requires both runtime maturity and a compatible server', () {
      final withoutServer = registry.evaluate(
        'masque',
        platform: KingPlatform.android,
        serverConfigured: false,
      );
      expect(withoutServer.allowed, isFalse);
      expect(
        withoutServer.reasons,
        contains('A compatible server endpoint is required'),
      );
    });

    test('unknown capabilities fail closed', () {
      final decision = registry.evaluate(
        'not_registered',
        platform: KingPlatform.android,
      );
      expect(decision.allowed, isFalse);
      expect(decision.state, KingCapabilityState.unavailable);
    });

    test('cannot skip integration or runtime-ready maturity stages', () {
      expect(
        () => registry.promote('mtu_intelligence', KingCapabilityState.runtimeReady),
        throwsStateError,
      );
      registry.promote('mtu_intelligence', KingCapabilityState.integrated);
      registry.recordEvidence(
        'mtu_intelligence',
        KingCapabilityEvidence(
          kind: KingEvidenceKind.unitTest,
          reference: 'test://mtu/early-unit',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
      );
      expect(
        () => registry.promote('mtu_intelligence', KingCapabilityState.tested),
        throwsStateError,
      );
    });

    test('cannot register a new capability as already runtime-ready', () {
      expect(
        () => registry.register(KingCapabilityDescriptor(
          id: 'unverified_external_engine',
          title: 'Unverified external engine',
          state: KingCapabilityState.deviceVerified,
        )),
        throwsStateError,
      );
    });

    test('runtime-ready promotion requires source and integration evidence', () {
      makeIpv4RuntimeReady();
      registry.promote('mtu_intelligence', KingCapabilityState.integrated);
      expect(
        () => registry.promote(
          'mtu_intelligence',
          KingCapabilityState.runtimeReady,
        ),
        throwsStateError,
      );

      registry
        ..recordEvidence(
          'mtu_intelligence',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.sourceAudit,
            reference: 'audit://mtu/source-review',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..recordEvidence(
          'mtu_intelligence',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.integrationTest,
            reference: 'test://mtu/integration',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        );
      registry.promote('mtu_intelligence', KingCapabilityState.runtimeReady);
      expect(
        registry['mtu_intelligence']?.state,
        KingCapabilityState.runtimeReady,
      );
    });

    test('dependent capability cannot become runtime-ready before its prerequisite', () {
      registry.promote('lan_proxy', KingCapabilityState.integrated);
      registry
        ..recordEvidence(
          'lan_proxy',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.sourceAudit,
            reference: 'audit://lan/dependency-gate',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..recordEvidence(
          'lan_proxy',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.integrationTest,
            reference: 'test://lan/dependency-gate',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..recordEvidence(
          'lan_proxy',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.securityReview,
            reference: 'review://lan/dependency-gate',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        );
      expect(
        () => registry.promote('lan_proxy', KingCapabilityState.runtimeReady),
        throwsStateError,
      );
    });

    test('security-critical runtime promotion requires security review', () {
      registry.promote('localhost_socks', KingCapabilityState.integrated);
      registry
        ..recordEvidence(
          'localhost_socks',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.sourceAudit,
            reference: 'audit://localhost-socks/source',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..recordEvidence(
          'localhost_socks',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.integrationTest,
            reference: 'test://localhost-socks/integration',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        );
      registry.promote('localhost_socks', KingCapabilityState.runtimeReady);

      registry.promote('lan_proxy', KingCapabilityState.integrated);
      registry
        ..recordEvidence(
          'lan_proxy',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.sourceAudit,
            reference: 'audit://lan/source',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        )
        ..recordEvidence(
          'lan_proxy',
          KingCapabilityEvidence(
            kind: KingEvidenceKind.integrationTest,
            reference: 'test://lan/integration',
            observedAt: DateTime.utc(2026, 11, 29),
          ),
        );
      expect(
        () => registry.promote('lan_proxy', KingCapabilityState.runtimeReady),
        throwsStateError,
      );

      registry.recordEvidence(
        'lan_proxy',
        KingCapabilityEvidence(
          kind: KingEvidenceKind.securityReview,
          reference: 'review://lan/security',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
      );
      registry.promote('lan_proxy', KingCapabilityState.runtimeReady);
      expect(registry['lan_proxy']?.state, KingCapabilityState.runtimeReady);
    });

    test('device verification requires real device, network, security and resource evidence', () {
      makeIpv4RuntimeReady();
      registry.promote('mtu_intelligence', KingCapabilityState.integrated);
      for (final item in <KingCapabilityEvidence>[
        KingCapabilityEvidence(
          kind: KingEvidenceKind.sourceAudit,
          reference: 'audit://mtu/source',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
        KingCapabilityEvidence(
          kind: KingEvidenceKind.integrationTest,
          reference: 'test://mtu/integration',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
        KingCapabilityEvidence(
          kind: KingEvidenceKind.unitTest,
          reference: 'test://mtu/unit',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
      ]) {
        registry.recordEvidence('mtu_intelligence', item);
      }
      registry.promote('mtu_intelligence', KingCapabilityState.runtimeReady);
      registry.promote('mtu_intelligence', KingCapabilityState.tested);
      expect(
        () => registry.promote(
          'mtu_intelligence',
          KingCapabilityState.deviceVerified,
        ),
        throwsStateError,
      );

      for (final item in <KingCapabilityEvidence>[
        KingCapabilityEvidence(
          kind: KingEvidenceKind.realDevice,
          reference: 'device://mtu/phone-run',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
        KingCapabilityEvidence(
          kind: KingEvidenceKind.realNetwork,
          reference: 'network://mtu/wifi-mobile',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
        KingCapabilityEvidence(
          kind: KingEvidenceKind.securityReview,
          reference: 'review://mtu/security',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
        KingCapabilityEvidence(
          kind: KingEvidenceKind.resourceReview,
          reference: 'review://mtu/resources',
          observedAt: DateTime.utc(2026, 11, 29),
        ),
      ]) {
        registry.recordEvidence('mtu_intelligence', item);
      }
      registry.promote('mtu_intelligence', KingCapabilityState.deviceVerified);
      expect(
        registry['mtu_intelligence']?.state,
        KingCapabilityState.deviceVerified,
      );
    });
  });
}
