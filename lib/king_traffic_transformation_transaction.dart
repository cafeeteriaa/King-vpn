import 'dart:convert';

import 'config_forgery_engine.dart';

/// Result of an all-or-nothing KING traffic transformation transaction.
///
/// A successful commit means the requested settings were serialized and
/// passed local structural checks. It is not evidence of a live handshake,
/// packet transformation, DPI outcome, or tunnel throughput.
class KingTrafficTransformationTransactionResult {
  final bool committed;
  final Map<String, dynamic> config;
  final Map<String, dynamic> adapterReport;
  final List<String> reasons;

  const KingTrafficTransformationTransactionResult({
    required this.committed,
    required this.config,
    required this.adapterReport,
    required this.reasons,
  });

  Map<String, Object?> toJson() => <String, Object?>{
    'committed': committed,
    'config': config,
    'adapterReport': adapterReport,
    'reasons': List<String>.unmodifiable(reasons),
    'evidenceLevel': committed ? 'LOCAL_CONFIG_COMMIT' : 'ROLLED_BACK',
    'runtimeTrafficVerified': false,
  };
}

/// Atomic coordinator for the existing loss-preserving Xray transformation
/// engine. It prevents partial application when one requested adapter is
/// invalid/unsupported or when a transform introduces structural errors.
class KingTrafficTransformationTransaction {
  static const _blockedStates = <String>{
    KingConfigProfileTransformationEngine.invalid,
    KingConfigProfileTransformationEngine.unsupported,
    KingConfigProfileTransformationEngine.validationFailed,
  };

  static int _errorCount(Map analysis) {
    final consistency = analysis['consistency'];
    if (consistency is! Map) return 0;
    final count = consistency['errorCount'];
    return count is int ? count : int.tryParse(count?.toString() ?? '') ?? 0;
  }

  static Map<String, dynamic> _report(Map config) =>
      KingConfigProfileTransformationEngine.reportFrom(config);

  static List<String> _requestedFailures(
    KingConfigTransformationProfile profile,
    Map<String, dynamic> report,
  ) {
    final failures = <String>[];
    for (final key in profile.requestedKeys) {
      // DPI compatibility is a separate live-network outcome, not a
      // configuration adapter. Its UNSUPPORTED state must never roll back
      // otherwise-valid local TLS/transport/header serialization.
      if (key == 'DPI Compatibility') continue;
      final raw = report[key];
      final state = raw is Map ? raw['status']?.toString() : null;
      const commitEligible = <String>{
        KingConfigProfileTransformationEngine.applied,
        KingConfigProfileTransformationEngine.supported,
        KingConfigProfileTransformationEngine.verified,
      };
      if (state == null || !commitEligible.contains(state) ||
          _blockedStates.contains(state)) {
        failures.add('$key: ${state ?? 'NO_ADAPTER_EVIDENCE'}');
      }
    }
    return failures;
  }

  /// Applies a profile to a deep copy and commits only when every requested
  /// adapter reports an acceptable state and no new consistency errors appear.
  /// The original source map is never mutated.
  static KingTrafficTransformationTransactionResult execute(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) {
    final original = KingConfigProfileTransformationEngine.clone(source);
    try {
      final baseline = KingTrafficConsistencyAnalyzer.analyze(original);
      final candidate = KingConfigProfileTransformationEngine.apply(
        original,
        profile,
        outboundTag: outboundTag,
      );
      final adapterReport = _report(candidate);
      final reasons = _requestedFailures(profile, adapterReport);
      final after = KingTrafficConsistencyAnalyzer.analyze(candidate);
      if (_errorCount(after) > _errorCount(baseline)) {
        reasons.add('Transformation introduced new Xray structural errors');
      }
      // Ensure the candidate is serializable before exposing it as committed.
      try {
        jsonEncode(candidate);
      } catch (_) {
        reasons.add('Transformed configuration is not JSON serializable');
      }
      if (reasons.isNotEmpty) {
        return KingTrafficTransformationTransactionResult(
          committed: false,
          config: original,
          adapterReport: adapterReport,
          reasons: List<String>.unmodifiable(reasons),
        );
      }
      return KingTrafficTransformationTransactionResult(
        committed: true,
        config: candidate,
        adapterReport: adapterReport,
        reasons: const <String>[],
      );
    } catch (error) {
      return KingTrafficTransformationTransactionResult(
        committed: false,
        config: original,
        adapterReport: <String, dynamic>{
          'transaction': <String, String>{
            'status': 'ROLLED_BACK',
            'detail': 'Transformation failed before commit: ${error.runtimeType}',
          },
        },
        reasons: <String>['Transformation failed before commit'],
      );
    }
  }
  /// Applies one profile to every proxy outbound as one atomic operation.
  /// Temporary tags make target selection deterministic even when imported
  /// configs omit tags; original tags (including absence) are restored before
  /// the candidate is returned. Direct/blackhole/DNS outbounds are untouched.
  static KingTrafficTransformationTransactionResult executeForAllProxyOutbounds(
    Map source,
    KingConfigTransformationProfile profile,
  ) {
    final original = KingConfigProfileTransformationEngine.clone(source);
    final candidate = KingConfigProfileTransformationEngine.clone(source);
    final rawOutbounds = candidate['outbounds'];
    if (rawOutbounds is! List || rawOutbounds.isEmpty) {
      return KingTrafficTransformationTransactionResult(
        committed: false,
        config: original,
        adapterReport: const <String, dynamic>{},
        reasons: const <String>['Configuration has no outbound list'],
      );
    }

    final originalTags = <String, Map<String, Object?>>{};
    final targets = <String>[];
    final occupied = rawOutbounds.whereType<Map>()
        .map((outbound) => outbound['tag']?.toString() ?? '')
        .where((tag) => tag.isNotEmpty).toSet();
    for (var index = 0; index < rawOutbounds.length; index++) {
      final raw = rawOutbounds[index];
      if (raw is! Map) continue;
      final outbound = Map<String, dynamic>.from(raw);
      final protocol = outbound['protocol']?.toString().trim().toLowerCase() ?? '';
      // Match the exact proxy protocol allow-list used by the Xray adapter;
      // selectors, balancers and unknown outbounds are not transform targets.
      if (!const {'vmess', 'vless', 'trojan', 'shadowsocks', 'socks'}
          .contains(protocol)) continue;
      var temporaryTag = '__king_transaction_target_$index';
      var suffix = 0;
      while (occupied.contains(temporaryTag)) {
        suffix++;
        temporaryTag = '__king_transaction_target_${index}_$suffix';
      }
      occupied.add(temporaryTag);
      originalTags[temporaryTag] = <String, Object?>{
        'hadTag': outbound.containsKey('tag'),
        'value': outbound['tag'],
      };
      outbound['tag'] = temporaryTag;
      rawOutbounds[index] = outbound;
      targets.add(temporaryTag);
    }

    if (targets.isEmpty) {
      return KingTrafficTransformationTransactionResult(
        committed: false,
        config: original,
        adapterReport: const <String, dynamic>{},
        reasons: const <String>['No proxy outbound was available for transformation'],
      );
    }

    final reports = <String, dynamic>{};
    for (final tag in targets) {
      final result = execute(candidate, profile, outboundTag: tag);
      reports[tag] = result.adapterReport;
      if (!result.committed) {
        return KingTrafficTransformationTransactionResult(
          committed: false,
          config: original,
          adapterReport: reports,
          reasons: <String>[
            'Atomic multi-outbound transformation rolled back at $tag',
            ...result.reasons,
          ],
        );
      }
      candidate
        ..clear()
        ..addAll(result.config);
    }

    final committedOutbounds = candidate['outbounds'];
    if (committedOutbounds is List) {
      for (var index = 0; index < committedOutbounds.length; index++) {
        final raw = committedOutbounds[index];
        if (raw is! Map) continue;
        final outbound = Map<String, dynamic>.from(raw);
        final tag = outbound['tag']?.toString();
        if (!originalTags.containsKey(tag)) continue;
        final previous = originalTags[tag]!;
        if (previous['hadTag'] == true) {
          outbound['tag'] = previous['value'];
        } else {
          outbound.remove('tag');
        }
        committedOutbounds[index] = outbound;
      }
    }

    return KingTrafficTransformationTransactionResult(
      committed: true,
      config: candidate,
      adapterReport: <String, dynamic>{
        'multiOutbound': <String, Object?>{
          'status': KingConfigProfileTransformationEngine.applied,
          'targetCount': targets.length,
          'targetReports': reports,
        },
      },
      reasons: const <String>[],
    );
  }

  /// Commits the result of the legacy NAT/Xray profile pipeline through the
  /// same atomic structural gate. This preserves the existing strategy
  /// adapters while ensuring a malformed or newly inconsistent candidate
  /// can never replace the original configuration.
  static String commitSerializedCandidate(
    String originalJson,
    String candidateJson,
  ) {
    try {
      final originalValue = jsonDecode(originalJson);
      final candidateValue = jsonDecode(candidateJson);
      if (originalValue is! Map || candidateValue is! Map) {
        return originalJson;
      }
      final original = KingConfigProfileTransformationEngine.clone(
        originalValue,
      );
      final candidate = KingConfigProfileTransformationEngine.clone(
        candidateValue,
      );
      final baseline = KingTrafficConsistencyAnalyzer.analyze(original);
      final after = KingTrafficConsistencyAnalyzer.analyze(candidate);
      if (_errorCount(after) > _errorCount(baseline)) return originalJson;
      final serialized = jsonEncode(candidate);
      // Reparse once to reject custom/non-JSON values and malformed output.
      final roundTrip = jsonDecode(serialized);
      if (roundTrip is! Map) return originalJson;
      return serialized;
    } catch (_) {
      return originalJson;
    }
  }


}
