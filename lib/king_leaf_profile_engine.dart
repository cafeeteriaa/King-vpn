import 'dart:convert';

import 'king_core_config_validation.dart';

/// Loss-preserving composer for Leaf's native JSON profile format.
/// Leaf .conf files are deliberately not rewritten by this JSON composer.
class KingLeafProfileTransformationEngine {
  KingLeafProfileTransformationEngine._();

  static const supportedRootSections = <String>{
    'log', 'dns', 'router', 'inbounds',
  };

  static Map<String, dynamic> _cloneMap(Map source) =>
      Map<String, dynamic>.from(jsonDecode(jsonEncode(source)) as Map);

  static dynamic _cloneValue(Object? value) => jsonDecode(jsonEncode(value));

  static Map<String, dynamic> _deepMerge(Map base, Map patch) {
    final result = _cloneMap(base);
    for (final entry in patch.entries) {
      final key = entry.key.toString();
      final previous = result[key];
      result[key] = previous is Map && entry.value is Map
          ? _deepMerge(previous, entry.value as Map)
          : _cloneValue(entry.value);
    }
    return result;
  }

  static Map<String, dynamic> apply({
    required Map source,
    required Map<String, dynamic> rootSections,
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
        'coreId': 'nthlink',
      };

    if (source['outbounds'] is! List || (source['outbounds'] as List).isEmpty) {
      return result('INVALID', 'Leaf JSON source must contain native protocol outbounds');
    }
    final unknownRoots = rootSections.keys
        .where((key) => !supportedRootSections.contains(key)).toList()..sort();
    if (unknownRoots.isNotEmpty) {
      return result('UNSUPPORTED',
          'Leaf root sections are outside the explicit composition allowlist: ${unknownRoots.join(', ')}');
    }
    for (final entry in rootSections.entries) {
      final expectsList = entry.key == 'inbounds';
      if (expectsList ? entry.value is! List : entry.value is! Map) {
        return result('INVALID', 'Leaf root section ${entry.key} has the wrong native JSON shape');
      }
    }

    final outbounds = (original['outbounds'] as List)
        .map((item) => item is Map ? _cloneMap(item) : item).toList();
    final tags = <String>{};
    for (final item in outbounds) {
      if (item is! Map || item['protocol'] is! String ||
          (item['protocol'] as String).trim().isEmpty) {
        return result('INVALID', 'Leaf source contains an outbound without a native protocol');
      }
      final tag = item['tag'];
      if (tag != null && (tag is! String || tag.isEmpty || !tags.add(tag))) {
        return result('INVALID', 'Leaf source contains an invalid or duplicate outbound tag');
      }
    }

    if (outboundComponents.isNotEmpty) {
      if (outboundComponents.containsKey('protocol') ||
          outboundComponents.containsKey('tag')) {
        return result('UNSUPPORTED',
            'Leaf outbound protocol and identity are immutable during component composition');
      }
      final matches = <int>[];
      for (var index = 0; index < outbounds.length; index++) {
        final item = outbounds[index];
        if (item is Map && (targetOutboundTag == null
            ? !const {'direct', 'reject', 'drop'}.contains(item['protocol'])
            : item['tag'] == targetOutboundTag)) {
          matches.add(index);
        }
      }
      if (matches.length != 1) {
        return result('UNSUPPORTED',
            'A unique Leaf proxy outbound is required; found ${matches.length}');
      }
      final index = matches.single;
      final current = outbounds[index] as Map;
      final merged = _deepMerge(current, outboundComponents);
      if (merged['protocol'] != current['protocol'] || merged['tag'] != current['tag']) {
        return result('INVALID', 'Leaf outbound identity changed during composition');
      }
      outbounds[index] = merged;
    }

    for (final addition in outboundAdditions) {
      final protocol = addition['protocol'];
      if (protocol is! String || protocol.trim().isEmpty) {
        return result('INVALID', 'Every appended Leaf outbound requires a native protocol');
      }
      final tag = addition['tag'];
      if (tag != null && (tag is! String || tag.isEmpty || !tags.add(tag))) {
        return result('INVALID', 'An appended Leaf outbound has a duplicate or invalid tag');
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

    final issues = KingCoreConfigValidation.inspect(jsonEncode(candidate), 'nthlink');
    if (issues.isNotEmpty) {
      return result('VALIDATION_FAILED',
          'The complete Leaf JSON candidate failed KING preflight; original profile retained',
          original, issues);
    }
    return result('APPLIED',
        'Leaf-native JSON sections and protocol outbounds were composed atomically' +
        '; native FFI parsing, startup and tunnel traffic verification are still required',
        candidate);
  }
}
