import 'dart:convert';

import 'king_core_config_validation.dart';

/// Loss-preserving composer for native sing-box/libbox JSON profiles.
/// Native libbox parsing and runtime startup remain the final authorities.
class KingLibboxProfileTransformationEngine {
  KingLibboxProfileTransformationEngine._();

  static const supportedCores = <String>{
    'sing_box', 'hysteria2', 'shadowsocks', 'wireguard',
  };

  static const _rootSections = <String>{
    'log', 'dns', 'ntp', 'certificate', 'experimental',
    'route', 'inbounds', 'endpoints',
  };

  static Map<String, dynamic> _cloneMap(Map source) =>
      Map<String, dynamic>.from(jsonDecode(jsonEncode(source)) as Map);

  static dynamic _cloneValue(Object? value) =>
      jsonDecode(jsonEncode(value));

  static Map<String, dynamic> _deepMerge(Map base, Map patch) {
    final result = _cloneMap(base);
    for (final entry in patch.entries) {
      final key = entry.key.toString();
      final oldValue = result[key];
      final newValue = entry.value;
      result[key] = oldValue is Map && newValue is Map
          ? _deepMerge(oldValue, newValue)
          : _cloneValue(newValue);
    }
    return result;
  }

  static Map<String, dynamic> apply({
    required Map source,
    required String coreId,
    Map<String, dynamic> rootSections = const {},
    Map<String, dynamic> outboundComponents = const {},
    List<Map<String, dynamic>> outboundAdditions = const [],
    String? targetOutboundTag,
  }) {
    final original = _cloneMap(source);
    Map<String, dynamic> result(String status, String detail,
        [Map<String, dynamic>? config, List<String> issues = const []]) =>
        <String, dynamic>{
          'config': config ?? original,
          'status': status,
          'detail': detail,
          'issues': issues,
          'coreId': coreId,
        };

    if (!supportedCores.contains(coreId)) {
      return result('UNSUPPORTED', 'No native libbox composer is registered for $coreId');
    }
    if (source['outbounds'] is! List || (source['outbounds'] as List).isEmpty) {
      return result('INVALID', 'Source must contain a non-empty native outbounds list');
    }
    if (rootSections.keys.any((key) => !_rootSections.contains(key))) {
      final rejected = rootSections.keys
          .where((key) => !_rootSections.contains(key)).toList()..sort();
      return result('UNSUPPORTED',
          'Root section is not in the explicit libbox composition allowlist: \${rejected.join(', ')}');
    }
    for (final entry in rootSections.entries) {
      if (entry.value is! Map && entry.value is! List) {
        return result('INVALID', 'Native root section \${entry.key} must be an object or array');
      }
    }

    final outbounds = (original['outbounds'] as List)
        .map((item) => item is Map ? _cloneMap(item) : item)
        .toList();
    final tags = <String>{};
    for (final item in outbounds) {
      if (item is! Map || item['type'] is! String ||
          (item['type'] as String).trim().isEmpty) {
        return result('INVALID', 'Source contains a malformed native outbound');
      }
      final tag = item['tag'];
      if (tag != null && (tag is! String || tag.isEmpty || !tags.add(tag))) {
        return result('INVALID', 'Source contains an invalid or duplicate outbound tag');
      }
    }

    if (outboundComponents.isNotEmpty) {
      if (outboundComponents.containsKey('tag')) {
        return result('INVALID', 'Outbound identity is selected by targetOutboundTag and cannot be patched');
      }
      final matches = <int>[];
      for (var index = 0; index < outbounds.length; index++) {
        final item = outbounds[index];
        if (item is Map && (targetOutboundTag == null
            ? item['type'] != 'direct' && item['type'] != 'block'
            : item['tag'] == targetOutboundTag)) {
          matches.add(index);
        }
      }
      if (matches.length != 1) {
        return result('UNSUPPORTED',
            'A unique target proxy outbound is required; found \${matches.length}');
      }
      final index = matches.single;
      final current = outbounds[index] as Map;
      if (outboundComponents.containsKey('type') &&
          outboundComponents['type'] != current['type']) {
        return result('UNSUPPORTED',
            'Changing the native outbound protocol requires its dedicated protocol builder');
      }
      final merged = _deepMerge(current, outboundComponents);
      if (merged['type'] != current['type'] || merged['tag'] != current['tag']) {
        return result('INVALID', 'Native outbound type and identity must remain stable during component composition');
      }
      outbounds[index] = merged;
    }

    for (final addition in outboundAdditions) {
      if (addition['type'] is! String ||
          (addition['type'] as String).trim().isEmpty) {
        return result('INVALID', 'Every appended native outbound requires a non-empty type');
      }
      final tag = addition['tag'];
      if (tag != null && (tag is! String || tag.isEmpty || !tags.add(tag))) {
        return result('INVALID', 'An appended native outbound has a duplicate or invalid tag');
      }
      outbounds.add(_cloneMap(addition));
    }

    final candidate = _cloneMap(original);
    for (final entry in rootSections.entries) {
      final previous = candidate[entry.key];
      candidate[entry.key] = previous is Map && entry.value is Map
          ? _deepMerge(previous, entry.value as Map)
          : _cloneValue(entry.value);
    }
    candidate['outbounds'] = outbounds;

    final issues = KingCoreConfigValidation.inspect(jsonEncode(candidate), coreId);
    if (issues.isNotEmpty) {
      return result('VALIDATION_FAILED',
          'The complete native libbox profile failed KING preflight; original profile retained',
          original, issues);
    }
    return result('APPLIED',
        'Native libbox root sections and outbound components were composed atomically; native parser, startup and traffic verification are still required',
        candidate);
  }
}
