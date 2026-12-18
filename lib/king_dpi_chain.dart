import 'dart:async';

/// Ordered KING VPN traffic-transformation pipeline.
///
/// Concrete protocol-core adapters are required for every executable strategy.
/// This coordinator does not forge service identities, certificates, TLS
/// fingerprints, or remote responses. Planning a strategy is not proof of
/// execution; success requires bidirectional tunnel traffic evidence and TLS
/// peer validation whenever the selected profile explicitly requires it.
enum KingTrafficMode { globalSpeed, netMelli, manual }

enum KingDpiStage {
  inspectProfile,
  detectPath,
  resolveCoreCompatibility,
  applyConfigurationProfile,
  negotiateTransport,
  applySupportedSegmentation,
  applySupportedPadding,
  validateTls,
  verifyTunnelTraffic,
  evaluateRecovery,
}


/// The seven project-owned core identities. Several protocol identities share
/// the same libbox process, but remain distinct profiles and adapter IDs.
class KingDpiCoreBinding {
  const KingDpiCoreBinding({
    required this.id,
    required this.runtimeAdapterId,
    required this.runtimeGroup,
  });

  final String id;
  final String runtimeAdapterId;
  final String runtimeGroup;
}

class KingDpiCoreMatrix {
  /// Owner-defined implementation sequence. This is ordering metadata only:
  /// listing a later core never means its implementation phase has started.
  static const List<String> developmentOrder = <String>[
    'xray',
    'sing_box',
    'amneziawg',
    'nthlink',
    'hysteria2',
    'wireguard',
    'shadowsocks',
  ];

  static const List<KingDpiCoreBinding> targets = <KingDpiCoreBinding>[
    KingDpiCoreBinding(
      id: 'xray', runtimeAdapterId: 'xray', runtimeGroup: 'libv2ray',
    ),
    KingDpiCoreBinding(
      id: 'sing_box', runtimeAdapterId: 'sing_box', runtimeGroup: 'libbox',
    ),
    KingDpiCoreBinding(
      id: 'amneziawg', runtimeAdapterId: 'amneziawg', runtimeGroup: 'awg-go',
    ),
    KingDpiCoreBinding(
      id: 'nthlink', runtimeAdapterId: 'nthlink', runtimeGroup: 'leaf',
    ),
    KingDpiCoreBinding(
      id: 'hysteria2', runtimeAdapterId: 'hysteria2', runtimeGroup: 'libbox',
    ),
    KingDpiCoreBinding(
      id: 'wireguard', runtimeAdapterId: 'wireguard', runtimeGroup: 'libbox',
    ),
    KingDpiCoreBinding(
      id: 'shadowsocks', runtimeAdapterId: 'shadowsocks', runtimeGroup: 'libbox',
    ),
  ];

  static const Map<String, String> _aliases = <String, String>{
    'sing-box': 'sing_box',
    'v2ray': 'xray',
    'hy2': 'hysteria2',
    'ss': 'shadowsocks',
    'wg': 'wireguard',
    'awg': 'amneziawg',
    'leaf': 'nthlink',
  };

  static String canonicalId(String value) {
    final key = value.trim().toLowerCase();
    return _aliases[key] ?? key;
  }

  static KingDpiCoreBinding? resolve(String value) {
    final id = canonicalId(value);
    for (final target in targets) {
      if (target.id == id) return target;
    }
    return null;
  }

  static bool contains(String value) => resolve(value) != null;

  static bool preservesSevenTargets() =>
      targets.length == developmentOrder.length &&
      targets.map((item) => item.id).toSet().length == developmentOrder.length &&
      targets.map((item) => item.runtimeAdapterId).toSet().length ==
          developmentOrder.length &&
      targets.map((item) => item.id).join('|') == developmentOrder.join('|');
}

enum KingDpiStrategy {
  nativeProtocol,
  tlsTransport,
  streamSegmentation,
  boundedPadding,
  alternateTransport,
  configurationTransform,
}

enum KingDpiEvidenceKind {
  profileValidated,
  pathObserved,
  coreCompatible,
  configurationTransformationApplied,
  transportEstablished,
  /// Transport ownership or TLS peer-validation state is not independently
  /// attested by this coordinator.
  transportStateUnverified,
  transformationApplied,
  tlsPeerValidated,
  tunnelRequestSucceeded,
  tunnelResponseReceived,
}

class KingDpiProfile {
  const KingDpiProfile({
    required this.id,
    required this.mode,
    required this.coreId,
    required this.protocolId,
    required this.destinationHost,
    required this.destinationPort,
    this.alpn = const <String>[],
    this.allowSegmentation = true,
    this.allowPadding = true,
    this.allowAlternateTransport = true,
    this.requireTlsValidation = true,
    this.tlsOwnedByCore = true,
    this.configurationTransformed = false,
    this.configurationFingerprint = '',
    this.maxPaddingBytes = 256,
    this.maxExecutionTime = const Duration(seconds: 20),
  });

  final String id;
  final KingTrafficMode mode;
  final String coreId;
  final String protocolId;
  final String destinationHost;
  final int destinationPort;
  final List<String> alpn;
  final bool allowSegmentation;
  final bool allowPadding;
  final bool allowAlternateTransport;
  final bool requireTlsValidation;
  final bool tlsOwnedByCore;
  final bool configurationTransformed;
  final String configurationFingerprint;
  final int maxPaddingBytes;
  final Duration maxExecutionTime;

  bool get isValid =>
      id.trim().isNotEmpty &&
      KingDpiCoreMatrix.contains(coreId) &&
      protocolId.trim().isNotEmpty &&
      destinationHost.trim().isNotEmpty &&
      destinationHost == destinationHost.trim() &&
      !destinationHost.contains(RegExp(r'[\s/?#@]')) &&
      alpn.length <= 16 &&
      alpn.every((value) => value.trim().isNotEmpty && value.length <= 255) &&
      alpn.toSet().length == alpn.length &&
      destinationPort > 0 &&
      destinationPort <= 65535 &&
      (!configurationTransformed || configurationFingerprint.trim().isNotEmpty) &&
      maxPaddingBytes >= 0 &&
      maxPaddingBytes <= 4096 &&
      maxExecutionTime > Duration.zero;
}

class KingDpiPathEvidence {
  const KingDpiPathEvidence({
    required this.isMetered,
    required this.ipv4Available,
    required this.ipv6Available,
    required this.observedAt,
    this.rtt,
    this.packetLoss,
  });

  final bool isMetered;
  final bool ipv4Available;
  final bool ipv6Available;
  final DateTime observedAt;
  final Duration? rtt;
  final double? packetLoss;
}

class KingDpiEvidence {
  const KingDpiEvidence({
    required this.kind,
    required this.at,
    required this.adapterId,
    this.detail = '',
    this.bytesSent = 0,
    this.bytesReceived = 0,
    this.latency,
  });

  final KingDpiEvidenceKind kind;
  final DateTime at;
  final String adapterId;
  final String detail;
  final int bytesSent;
  final int bytesReceived;
  final Duration? latency;

  bool get provesBidirectionalTraffic =>
      kind == KingDpiEvidenceKind.tunnelResponseReceived &&
      bytesSent > 0 &&
      bytesReceived > 0;
}

class KingDpiStep {
  const KingDpiStep({
    required this.stage,
    required this.strategy,
    required this.adapterId,
    required this.required,
    this.available = true,
    this.unavailableReason,
  });

  final KingDpiStage stage;
  final KingDpiStrategy strategy;
  final String adapterId;
  final bool required;
  /// False means the requested strategy is visible in the plan but has no
  /// compatible registered adapter for this profile. It is never executable.
  final bool available;
  /// Safe, non-sensitive explanation when this planned step cannot run.
  final String? unavailableReason;
}

class KingDpiPlan {
  const KingDpiPlan({
    required this.profileId,
    required this.steps,
    required this.createdAt,
  });

  final String profileId;
  final List<KingDpiStep> steps;
  final DateTime createdAt;
}

class KingDpiAdapterResult {
  const KingDpiAdapterResult({
    required this.success,
    required this.evidence,
    this.reason = '',
  });

  final bool success;
  final List<KingDpiEvidence> evidence;
  final String reason;
}

/// A strategy is runnable only when a concrete core adapter implements it.
abstract class KingDpiAdapter {
  String get id;
  KingDpiStrategy get strategy;
  bool supports(KingDpiProfile profile);

  Future<KingDpiAdapterResult> execute({
    required KingDpiProfile profile,
    required KingDpiStage stage,
    required KingDpiPathEvidence path,
    required bool Function() isCancelled,
  });
}

class KingDpiRunResult {
  const KingDpiRunResult({
    required this.plan,
    required this.evidence,
    required this.completedStages,
    required this.success,
    required this.recoveryRequired,
    this.recoveryAttempted = false,
    this.recoverySucceeded = false,
    this.failureReason = '',
    this.unavailableStrategies = const <KingDpiStrategy>[],
    this.unavailableStrategyReasons = const <KingDpiStrategy, String>{},
  });

  final KingDpiPlan plan;
  final List<KingDpiEvidence> evidence;
  final List<KingDpiStage> completedStages;
  final bool success;
  final bool recoveryRequired;
  final bool recoveryAttempted;
  final bool recoverySucceeded;
  final String failureReason;
  /// Requested optional transformations that have no compatible native adapter.
  /// Tunnel health can still be verified, but the DPI transformation set is partial.
  final List<KingDpiStrategy> unavailableStrategies;
  /// Non-sensitive reason for each requested strategy that did not execute.
  final Map<KingDpiStrategy, String> unavailableStrategyReasons;
  bool get transformationsComplete => unavailableStrategies.isEmpty;

  bool get hasVerifiedBidirectionalTraffic => evidence.any(
        (item) => item.adapterId == 'king.tunnel.verifier' &&
            item.provesBidirectionalTraffic,
      );

  bool get tlsPeerValidated => evidence.any(
        (item) => item.kind == KingDpiEvidenceKind.tlsPeerValidated,
      );
}

typedef KingDpiPathProvider = Future<KingDpiPathEvidence> Function();
typedef KingDpiCoreCompatibilityCheck = Future<bool> Function(
  KingDpiProfile profile,
);
typedef KingDpiTunnelVerifier = Future<KingDpiAdapterResult> Function(
  KingDpiProfile profile,
  bool Function() isCancelled,
);
typedef KingDpiConfigurationTransformationVerifier = Future<KingDpiAdapterResult> Function(
  KingDpiProfile profile,
  bool Function() isCancelled,
);
typedef KingDpiRecoveryHandler = Future<bool> Function(
  KingDpiProfile profile,
  String reason,
);
class KingDpiChain {
  KingDpiChain({
    required Iterable<KingDpiAdapter> adapters,
    required KingDpiPathProvider pathProvider,
    required KingDpiCoreCompatibilityCheck coreCompatibilityCheck,
    required KingDpiTunnelVerifier tunnelVerifier,
    this.configurationTransformationVerifier,
    required KingDpiRecoveryHandler recoveryHandler,
    DateTime Function()? clock,
    this.recoveryTimeout = const Duration(seconds: 5),
    this.recoveryVerificationTimeout = const Duration(seconds: 8),
  })  : _adapters = List<KingDpiAdapter>.unmodifiable(adapters),
        _pathProvider = pathProvider,
        _coreCompatibilityCheck = coreCompatibilityCheck,
        _tunnelVerifier = tunnelVerifier,
        _recoveryHandler = recoveryHandler,
        _clock = clock ?? DateTime.now {
    final ids = _adapters.map((adapter) => adapter.id.trim()).toList();
    if (ids.any((id) => id.isEmpty) || ids.toSet().length != ids.length) {
      throw ArgumentError('DPI adapter IDs must be non-empty and unique');
    }
    if (recoveryTimeout <= Duration.zero || recoveryVerificationTimeout <= Duration.zero) {
      throw ArgumentError('DPI recovery timeouts must be positive');
    }
  }

  final List<KingDpiAdapter> _adapters;
  final KingDpiPathProvider _pathProvider;
  final KingDpiCoreCompatibilityCheck _coreCompatibilityCheck;
  final KingDpiTunnelVerifier _tunnelVerifier;
  final KingDpiConfigurationTransformationVerifier? configurationTransformationVerifier;
  final KingDpiRecoveryHandler _recoveryHandler;
  final DateTime Function() _clock;
  final Duration recoveryTimeout;
  final Duration recoveryVerificationTimeout;

  KingDpiPlan plan(KingDpiProfile profile) {
    if (!profile.isValid) {
      throw ArgumentError.value(profile.id, 'profile', 'Invalid DPI profile');
    }

    final steps = <KingDpiStep>[
      const KingDpiStep(
        stage: KingDpiStage.inspectProfile,
        strategy: KingDpiStrategy.nativeProtocol,
        adapterId: 'king.profile.validator',
        required: true,
      ),
      const KingDpiStep(
        stage: KingDpiStage.detectPath,
        strategy: KingDpiStrategy.nativeProtocol,
        adapterId: 'king.path.observer',
        required: true,
      ),
      const KingDpiStep(
        stage: KingDpiStage.resolveCoreCompatibility,
        strategy: KingDpiStrategy.nativeProtocol,
        adapterId: 'king.core.compatibility',
        required: true,
      ),
      if (profile.configurationTransformed)
        const KingDpiStep(
          stage: KingDpiStage.applyConfigurationProfile,
          strategy: KingDpiStrategy.configurationTransform,
          adapterId: 'king.configuration.transformation',
          required: false,
          available: configurationTransformationVerifier != null,
          unavailableReason: configurationTransformationVerifier == null
              ? 'No configuration-transformation verifier is connected.'
              : null,
        ),
    ];

    void addRequestedStrategy(KingDpiStage stage, KingDpiStrategy strategy) {
      final adapter = _findAdapter(strategy, profile);
      // Keep every requested strategy visible. Omitting unavailable steps made
      // the plan look smaller than the user's requested transformation set.
      // The runner still skips these entries and reports them as unavailable.
      steps.add(KingDpiStep(
        stage: stage,
        strategy: strategy,
        adapterId: adapter?.id ?? 'unavailable.${strategy.name}',
        required: false,
        available: adapter != null,
        unavailableReason: adapter == null
            ? 'No compatible native adapter is registered for this profile.'
            : null,
      ));
    }

    if (profile.allowSegmentation) {
      addRequestedStrategy(
        KingDpiStage.applySupportedSegmentation,
        KingDpiStrategy.streamSegmentation,
      );
    }
    if (profile.allowPadding) {
      addRequestedStrategy(
        KingDpiStage.applySupportedPadding,
        KingDpiStrategy.boundedPadding,
      );
    }
    if (profile.allowAlternateTransport) {
      addRequestedStrategy(
        KingDpiStage.negotiateTransport,
        KingDpiStrategy.alternateTransport,
      );
    }

    steps.addAll(<KingDpiStep>[
      KingDpiStep(
        stage: KingDpiStage.validateTls,
        strategy: KingDpiStrategy.tlsTransport,
        adapterId: 'king.tls.peer-validator',
        required: profile.requireTlsValidation,
        available: !profile.requireTlsValidation ||
            _findAdapter(KingDpiStrategy.tlsTransport, profile) != null,
        unavailableReason: profile.requireTlsValidation &&
                _findAdapter(KingDpiStrategy.tlsTransport, profile) == null
            ? 'TLS peer-validation adapter is not connected; core-owned TLS is not independent peer evidence.'
            : null,
      ),
      const KingDpiStep(
        stage: KingDpiStage.verifyTunnelTraffic,
        strategy: KingDpiStrategy.nativeProtocol,
        adapterId: 'king.tunnel.verifier',
        required: true,
      ),
      const KingDpiStep(
        stage: KingDpiStage.evaluateRecovery,
        strategy: KingDpiStrategy.nativeProtocol,
        adapterId: 'king.recovery.coordinator',
        required: true,
      ),
    ]);

    return KingDpiPlan(
      profileId: profile.id,
      steps: List<KingDpiStep>.unmodifiable(steps),
      createdAt: _clock(),
    );
  }

  KingDpiAdapter? _findAdapter(
    KingDpiStrategy strategy,
    KingDpiProfile profile,
  ) {
    for (final adapter in _adapters) {
      if (adapter.strategy == strategy && adapter.supports(profile)) {
        return adapter;
      }
    }
    return null;
  }

  Future<KingDpiRunResult> run(
    KingDpiProfile profile, {
    bool Function()? isCancelled,
  }) async {
    final cancelled = isCancelled ?? () => false;
    final runPlan = plan(profile);
    final unavailableStrategies = <KingDpiStrategy>[
      if (profile.configurationTransformed && configurationTransformationVerifier == null)
        KingDpiStrategy.configurationTransform,
      if (profile.allowSegmentation &&
          _findAdapter(KingDpiStrategy.streamSegmentation, profile) == null)
        KingDpiStrategy.streamSegmentation,
      if (profile.allowPadding &&
          _findAdapter(KingDpiStrategy.boundedPadding, profile) == null)
        KingDpiStrategy.boundedPadding,
      if (profile.allowAlternateTransport &&
          _findAdapter(KingDpiStrategy.alternateTransport, profile) == null)
        KingDpiStrategy.alternateTransport,
      if (profile.requireTlsValidation &&
          _findAdapter(KingDpiStrategy.tlsTransport, profile) == null)
        KingDpiStrategy.tlsTransport,
    ];
    final unavailableStrategyReasons = <KingDpiStrategy, String>{};
    for (final step in runPlan.steps) {
      if (!step.available && step.strategy != KingDpiStrategy.nativeProtocol) {
        unavailableStrategyReasons[step.strategy] = step.unavailableReason ??
            'Requested strategy is unavailable for this profile.';
      }
    }
    final evidence = <KingDpiEvidence>[];
    final completed = <KingDpiStage>[];
    final startedAt = _clock();

    bool expired() =>
        _clock().difference(startedAt) >= profile.maxExecutionTime;

    Duration remainingBudget() {
      final remaining = profile.maxExecutionTime - _clock().difference(startedAt);
      if (remaining <= Duration.zero) {
        throw TimeoutException('DPI execution budget exceeded');
      }
      return remaining;
    }

    // Accept only observations from this run. This prevents cached counters
    // from a previous connection from proving the health of the current tunnel.
    bool isFreshEvidence(KingDpiEvidence item, {DateTime? notBefore}) {
      final now = _clock();
      final earliest = (notBefore ?? startedAt)
          .subtract(const Duration(seconds: 30));
      return !item.at.isBefore(earliest) &&
          !item.at.isAfter(now.add(const Duration(seconds: 30))) &&
          now.difference(item.at) <= const Duration(minutes: 2);
    }

    Future<T> withinBudget<T>(Future<T> future, String stage) {
      return future.timeout(
        remainingBudget(),
        onTimeout: () => throw TimeoutException('DPI stage timed out: $stage'),
      );
    }

    Future<KingDpiRunResult> fail(
      String reason, {
      bool recover = true,
    }) async {
      var attempted = false;
      var recovered = false;
      var recoveryTrafficVerified = false;
      var finalReason = reason;
      if (recover) {
        attempted = true;
        try {
          recovered = await _recoveryHandler(profile, reason).timeout(
            recoveryTimeout,
            onTimeout: () => throw TimeoutException('DPI recovery timed out'),
          );
        } catch (error) {
          finalReason = '$reason; recovery-handler-failed: $error';
        }
      }
      if (recovered && !cancelled()) {
        try {
          final verificationStartedAt = _clock();
          final postRecovery = await _tunnelVerifier(profile, cancelled).timeout(
            recoveryVerificationTimeout,
            onTimeout: () => throw TimeoutException('Post-recovery tunnel verification timed out'),
          );
          evidence.addAll(postRecovery.evidence);
          final postRecoveryEvidenceValid =
              postRecovery.evidence.isNotEmpty &&
              postRecovery.evidence.every((item) =>
                  item.adapterId == 'king.tunnel.verifier' &&
                  isFreshEvidence(item, notBefore: verificationStartedAt));
          final postRecoveryProof = postRecovery.success &&
              postRecoveryEvidenceValid &&
              postRecovery.evidence.any((item) =>
                  item.provesBidirectionalTraffic);
          if (postRecoveryProof) {
            recoveryTrafficVerified = true;
            completed.add(KingDpiStage.verifyTunnelTraffic);
            completed.add(KingDpiStage.evaluateRecovery);
            return KingDpiRunResult(
              plan: runPlan,
              evidence: List<KingDpiEvidence>.unmodifiable(evidence),
              completedStages: List<KingDpiStage>.unmodifiable(completed),
              success: true,
              recoveryRequired: false,
              recoveryAttempted: true,
              recoverySucceeded: true,
              unavailableStrategies: List<KingDpiStrategy>.unmodifiable(
                unavailableStrategies,
              ),
              unavailableStrategyReasons: Map<KingDpiStrategy, String>.unmodifiable(
                unavailableStrategyReasons,
              ),
            );
          }
          finalReason = '$reason; post-recovery tunnel traffic was not verified';
        } catch (error) {
          finalReason = '$reason; post-recovery verification failed: $error';
        }
      }
      return KingDpiRunResult(
        plan: runPlan,
        evidence: List<KingDpiEvidence>.unmodifiable(evidence),
        completedStages: List<KingDpiStage>.unmodifiable(completed),
        success: false,
        recoveryRequired: recover,
        recoveryAttempted: attempted,
        recoverySucceeded: recoveryTrafficVerified,
        failureReason: finalReason,
        unavailableStrategies: List<KingDpiStrategy>.unmodifiable(
          unavailableStrategies,
        ),
        unavailableStrategyReasons: Map<KingDpiStrategy, String>.unmodifiable(
          unavailableStrategyReasons,
        ),
      );
    }

    if (cancelled()) return fail('cancelled', recover: false);

    evidence.add(KingDpiEvidence(
      kind: KingDpiEvidenceKind.profileValidated,
      at: _clock(),
      adapterId: 'king.profile.validator',
    ));
    completed.add(KingDpiStage.inspectProfile);

    late final KingDpiPathEvidence path;
    try {
      path = await withinBudget(_pathProvider(), 'path-detection');
    } catch (error) {
      return fail('path-detection-failed: ' + error.toString());
    }
    if (cancelled()) return fail('cancelled', recover: false);
    if (expired()) return fail('execution-budget-exceeded');
    final pathAge = _clock().difference(path.observedAt);
    if ((!path.ipv4Available && !path.ipv6Available) ||
        pathAge < const Duration(seconds: -30) ||
        pathAge > const Duration(minutes: 2) ||
        (path.packetLoss != null &&
            (!path.packetLoss!.isFinite ||
                path.packetLoss! < 0 ||
                path.packetLoss! > 1))) {
      return fail('invalid-or-stale-path-evidence');
    }

    evidence.add(KingDpiEvidence(
      kind: KingDpiEvidenceKind.pathObserved,
      at: _clock(),
      adapterId: 'king.path.observer',
      detail: 'ipv4=' +
          path.ipv4Available.toString() +
          ';ipv6=' +
          path.ipv6Available.toString() +
          ';metered=' +
          path.isMetered.toString(),
    ));
    completed.add(KingDpiStage.detectPath);

    late final bool compatible;
    try {
      compatible = await withinBudget(
        _coreCompatibilityCheck(profile), 'core-compatibility',
      );
    } catch (error) {
      return fail('core-compatibility-check-failed: ' + error.toString());
    }
    if (!compatible) return fail('core-protocol-pair-not-supported');
    if (cancelled()) return fail('cancelled', recover: false);
    if (expired()) return fail('execution-budget-exceeded');

    evidence.add(KingDpiEvidence(
      kind: KingDpiEvidenceKind.coreCompatible,
      at: _clock(),
      adapterId: 'king.core.compatibility',
      detail: profile.coreId + '/' + profile.protocolId,
    ));
    completed.add(KingDpiStage.resolveCoreCompatibility);
    if (profile.configurationTransformed && configurationTransformationVerifier != null) {
      try {
        final transformed = await withinBudget(
          configurationTransformationVerifier!(
            profile,
            () => cancelled() || expired(),
          ),
          'configuration-transformation',
        );
        final validEvidence = transformed.evidence.isNotEmpty &&
            transformed.evidence.every((item) =>
                item.adapterId == 'king.configuration.transformation' &&
                item.kind == KingDpiEvidenceKind.configurationTransformationApplied &&
                isFreshEvidence(item));
        if (transformed.success && validEvidence) {
          evidence.addAll(transformed.evidence);
          completed.add(KingDpiStage.applyConfigurationProfile);
        } else if (!unavailableStrategies.contains(
            KingDpiStrategy.configurationTransform)) {
          unavailableStrategies.add(KingDpiStrategy.configurationTransform);
        }
        unavailableStrategyReasons[KingDpiStrategy.configurationTransform] =
            'Configuration transformation did not produce fresh runtime-binding evidence.';
      } catch (_) {
        if (!unavailableStrategies.contains(
            KingDpiStrategy.configurationTransform)) {
          unavailableStrategies.add(KingDpiStrategy.configurationTransform);
        }
        unavailableStrategyReasons[KingDpiStrategy.configurationTransform] =
            'Configuration transformation verifier failed.';
      }
    }

    for (final step in runPlan.steps) {
      if (step.stage == KingDpiStage.inspectProfile ||
          step.stage == KingDpiStage.detectPath ||
          step.stage == KingDpiStage.resolveCoreCompatibility ||
          step.stage == KingDpiStage.applyConfigurationProfile ||
          step.stage == KingDpiStage.validateTls ||
          step.stage == KingDpiStage.verifyTunnelTraffic ||
          step.stage == KingDpiStage.evaluateRecovery) {
        continue;
      }

      if (cancelled()) return fail('cancelled', recover: false);
      if (expired()) return fail('execution-budget-exceeded');

      final matches = _adapters.where((item) => item.id == step.adapterId);
      if (matches.isEmpty) continue;

      late final KingDpiAdapterResult result;
      try {
        result = await withinBudget(
          matches.first.execute(
            profile: profile,
            stage: step.stage,
            path: path,
            isCancelled: () => cancelled() || expired(),
          ),
          'adapter:' + step.adapterId,
        );
      } catch (error) {
        if (step.required) {
          return fail('adapter-execution-failed:' + step.adapterId + ':' + error.toString());
        }
        // Optional strategies remain incomplete when a registered adapter fails.
        if (!unavailableStrategies.contains(step.strategy)) {
          unavailableStrategies.add(step.strategy);
        }
        unavailableStrategyReasons[step.strategy] =
            'Registered adapter execution failed.';
        continue;
      }
      final evidenceProvenanceValid = result.evidence.isNotEmpty &&
          result.evidence.every((item) => item.adapterId == matches.first.id);
      final stageEvidenceValid = switch (step.stage) {
        KingDpiStage.applySupportedSegmentation ||
        KingDpiStage.applySupportedPadding =>
          result.evidence.any((item) =>
              item.kind == KingDpiEvidenceKind.transformationApplied),
        KingDpiStage.negotiateTransport => result.evidence.any((item) =>
            item.kind == KingDpiEvidenceKind.transportEstablished),
        _ => true,
      };
      if (result.evidence.isNotEmpty && !evidenceProvenanceValid) {
        return fail('adapter-evidence-provenance-mismatch:' + step.adapterId);
      }
      if (result.evidence.isNotEmpty &&
          !result.evidence.every(isFreshEvidence)) {
        return fail('adapter-evidence-timestamp-invalid:' + step.adapterId);
      }
      if (result.success && !evidenceProvenanceValid) {
        return fail('adapter-success-without-evidence:' + step.adapterId);
      }
      if (result.success && !stageEvidenceValid) {
        return fail('adapter-evidence-kind-mismatch:' + step.adapterId);
      }
      evidence.addAll(result.evidence);
      if (cancelled()) return fail('cancelled', recover: false);
      if (expired()) return fail('execution-budget-exceeded');
      if (!result.success) {
        if (step.required) {
          return fail(result.reason.isEmpty
              ? 'adapter-failed:' + step.adapterId
              : result.reason);
        }
        if (!unavailableStrategies.contains(step.strategy)) {
          unavailableStrategies.add(step.strategy);
        }
        unavailableStrategyReasons[step.strategy] =
            result.reason.isEmpty ? 'Registered adapter declined or failed the requested operation.' :
                'Registered adapter reported an unsuccessful operation.';
        continue;
      }
      completed.add(step.stage);
    }

    if (cancelled()) return fail('cancelled', recover: false);
    if (expired()) return fail('execution-budget-exceeded');

    if (profile.requireTlsValidation) {
      final tlsAdapter = _findAdapter(KingDpiStrategy.tlsTransport, profile);
      if (tlsAdapter == null) {
        return fail('no-tls-validation-adapter-registered');
      }
      late final KingDpiAdapterResult tls;
      try {
        tls = await withinBudget(
          tlsAdapter.execute(
            profile: profile,
            stage: KingDpiStage.validateTls,
            path: path,
            isCancelled: () => cancelled() || expired(),
          ),
          'tls-peer-validation',
        );
      } catch (error) {
        return fail('tls-validation-execution-failed:' + error.toString());
      }
      final tlsEvidenceValid = tls.evidence.isNotEmpty &&
          tls.evidence.every((item) =>
              item.adapterId == tlsAdapter.id && isFreshEvidence(item));
      if (tls.evidence.isNotEmpty && !tlsEvidenceValid) {
        return fail('tls-evidence-provenance-or-timestamp-invalid');
      }
      evidence.addAll(tls.evidence);
      final hasTlsProof = tlsEvidenceValid && tls.evidence.any(
        (item) => item.kind == KingDpiEvidenceKind.tlsPeerValidated &&
            item.adapterId == tlsAdapter.id,
      );
      if (!tls.success || !hasTlsProof) {
        return fail(tls.reason.isEmpty ? 'tls-peer-validation-failed' : tls.reason);
      }
      completed.add(KingDpiStage.validateTls);
    } else {
      evidence.add(KingDpiEvidence(
        kind: KingDpiEvidenceKind.transportStateUnverified,
        at: _clock(),
        adapterId: 'king.core.transport',
        detail: profile.tlsOwnedByCore
            ? 'The selected core owns TLS transport setup; independent peer-validation telemetry is unavailable'
            : 'The selected transport does not use TLS; TLS peer validation is not applicable',
      ));
    }

    if (cancelled()) return fail('cancelled', recover: false);
    if (expired()) return fail('execution-budget-exceeded');

    late final KingDpiAdapterResult traffic;
    try {
      traffic = await withinBudget(
        _tunnelVerifier(profile, () => cancelled() || expired()),
        'bidirectional-tunnel-verification',
      );
    } catch (error) {
      return fail('tunnel-verification-execution-failed:' + error.toString());
    }
    final trafficEvidenceValid = traffic.evidence.isNotEmpty &&
        traffic.evidence.every((item) =>
            item.adapterId == 'king.tunnel.verifier' &&
            isFreshEvidence(item));
    if (traffic.evidence.isNotEmpty && !trafficEvidenceValid) {
      return fail('tunnel-verifier-evidence-provenance-or-timestamp-invalid');
    }
    evidence.addAll(traffic.evidence);
    if (!traffic.success ||
        !trafficEvidenceValid ||
        !traffic.evidence.any((item) =>
            item.adapterId == 'king.tunnel.verifier' &&
            item.provesBidirectionalTraffic)) {
      return fail(traffic.reason.isEmpty
          ? 'bidirectional-tunnel-traffic-not-proven'
          : traffic.reason);
    }
    completed.add(KingDpiStage.verifyTunnelTraffic);
    completed.add(KingDpiStage.evaluateRecovery);

    return KingDpiRunResult(
      plan: runPlan,
      evidence: List<KingDpiEvidence>.unmodifiable(evidence),
      completedStages: List<KingDpiStage>.unmodifiable(completed),
      success: true,
      recoveryRequired: false,
      unavailableStrategies: List<KingDpiStrategy>.unmodifiable(
        unavailableStrategies,
      ),
      unavailableStrategyReasons: Map<KingDpiStrategy, String>.unmodifiable(
        unavailableStrategyReasons,
      ),
    );
  }
}
