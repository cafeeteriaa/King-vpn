import 'dart:async';
import 'dart:convert';

import 'errjournal.dart';
import 'package:flutter/services.dart';
import 'king_libbox_profile_engine.dart';
import 'king_leaf_profile_engine.dart';

// KINGVPN: اتصال VPN با سرویس خود برنامه (کانال king/vpn)
// پیش‌فرض خاموش است. وقتی kOwnVpnService = true باشد، حالت VPN از سرویس خودمان استفاده می‌کند
// و سرویس پلاگین کنار گذاشته می‌شود. تا زمانی که روی گوشی تست نشده، false بماند.
const bool kOwnVpnService = false;


/// Detects the matching KING native engine from the supplied profile format.
/// This only selects an adapter; each native core still validates its own config.
String ownVpnDetectCoreId(String config) {
  final text = config.trim();
  final lower = text.toLowerCase();
  if (lower.startsWith('hy2://') || lower.startsWith('hysteria2://') || lower.startsWith('hysteria://')) {
    return 'hysteria2';
  }
  if (lower.startsWith('ss://') || lower.startsWith('shadowsocks://')) return 'shadowsocks';
  if (lower.startsWith('wireguard://') || lower.startsWith('wg://')) return 'wireguard';
  final hasWireGuardSections =
      RegExp(r'^\s*\[Interface\]\s*$', caseSensitive: false, multiLine: true).hasMatch(text) &&
      RegExp(r'^\s*\[Peer\]\s*$', caseSensitive: false, multiLine: true).hasMatch(text);
  if (hasWireGuardSections) {
    final awgKeys = RegExp(
      r'^\s*(?:Jc|Jmin|Jmax|S[1-4]|H[1-4]|I[1-5])\s*=',
      caseSensitive: false,
      multiLine: true,
    );
    return awgKeys.hasMatch(text) ? 'amneziawg' : 'wireguard';
  }
  if (text.contains('[General]') && text.contains('[Proxy]')) return 'nthlink';
  try {
    final decoded = jsonDecode(text);
    if (decoded is Map) {
      // Leaf's pinned FFI accepts its own JSON schema, which is identified
      // by protocol-based outbounds plus the router root (not sing-box's type/route).
      final leafOutbounds = decoded['outbounds'];
      if (leafOutbounds is List &&
          leafOutbounds.any((item) => item is Map && item['protocol'] is String) &&
          decoded.containsKey('router') && !decoded.containsKey('routing')) {
        return 'nthlink';
      }
      final outbounds = decoded['outbounds'];
      if (outbounds is List) {
        final types = outbounds
            .whereType<Map>()
            .map((item) => '${item['type'] ?? ''}'.toLowerCase())
            .where((type) => type.isNotEmpty)
            .toSet();
        if (types.contains('hysteria2')) return 'hysteria2';
        if (types.contains('shadowsocks')) return 'shadowsocks';
        if (types.contains('wireguard')) return 'wireguard';
        if (types.isNotEmpty) return 'sing_box';
      }
      final inbounds = decoded['inbounds'];
      if (inbounds is List &&
          inbounds.any((item) => item is Map && item['protocol'] == 'tun')) {
        return 'nthlink';
      }
    }
  } catch (_) {
    // Non-JSON formats fall back to the explicit URI/INI checks above.
  }
  return 'xray';
}

/// Applies an explicit native libbox profile patch without passing it through
/// the Xray-specific NAT/config-forgery serializer. The caller must persist or
/// start the returned config only after checking the returned status.
Map<String, dynamic> ownVpnApplyLibboxProfileTransformation({
  required String config,
  Map<String, dynamic> rootSections = const {},
  Map<String, dynamic> outboundComponents = const {},
  List<Map<String, dynamic>> outboundAdditions = const [],
  String? targetOutboundTag,
}) {
  final coreId = ownVpnDetectCoreId(config);
  if (!KingLibboxProfileTransformationEngine.supportedCores.contains(coreId)) {
    return <String, dynamic>{
      'config': config,
      'status': 'UNSUPPORTED',
      'detail': 'The detected profile is not a supported native libbox JSON profile: $coreId',
      'coreId': coreId,
      'issues': <String>[],
    };
  }
  try {
    final decoded = jsonDecode(config);
    if (decoded is! Map) {
      return <String, dynamic>{
        'config': config,
        'status': 'INVALID',
        'detail': 'Native libbox profile root must be a JSON object',
        'coreId': coreId,
        'issues': <String>['invalid_json_root'],
      };
    }
    final result = KingLibboxProfileTransformationEngine.apply(
      source: decoded,
      coreId: coreId,
      rootSections: rootSections,
      outboundComponents: outboundComponents,
      outboundAdditions: outboundAdditions,
      targetOutboundTag: targetOutboundTag,
    );
    return <String, dynamic>{
      ...result,
      'config': result['status'] == 'APPLIED'
          ? const JsonEncoder.withIndent('  ').convert(result['config'])
          : config,
    };
  } on FormatException {
    return <String, dynamic>{
      'config': config,
      'status': 'INVALID',
      'detail': 'Native libbox profile is not valid JSON',
      'coreId': coreId,
      'issues': <String>['invalid_json'],
    };
  }
}

/// Applies explicit patches to a Leaf-native JSON profile. Native .conf profiles
/// remain unchanged and report UNSUPPORTED rather than being rewritten as JSON.
Map<String, dynamic> ownVpnApplyLeafProfileTransformation({
  required String config,
  Map<String, dynamic> rootSections = const {},
  Map<String, dynamic> outboundComponents = const {},
  List<Map<String, dynamic>> outboundAdditions = const [],
  String? targetOutboundTag,
}) {
  final coreId = ownVpnDetectCoreId(config);
  if (coreId != 'nthlink' || !config.trimLeft().startsWith('{')) {
    return <String, dynamic>{
      'config': config,
      'status': 'UNSUPPORTED',
      'detail': 'Leaf transformation requires a Leaf-native JSON profile; native .conf input is preserved unchanged',
      'coreId': coreId,
      'issues': <String>[],
    };
  }
  try {
    final decoded = jsonDecode(config);
    if (decoded is! Map) {
      return <String, dynamic>{
        'config': config,
        'status': 'INVALID',
        'detail': 'Leaf JSON profile root must be an object',
        'coreId': coreId,
        'issues': <String>['leaf_invalid_json_root'],
      };
    }
    final result = KingLeafProfileTransformationEngine.apply(
      source: decoded,
      rootSections: rootSections,
      outboundComponents: outboundComponents,
      outboundAdditions: outboundAdditions,
      targetOutboundTag: targetOutboundTag,
    );
    return <String, dynamic>{
      ...result,
      'config': result['status'] == 'APPLIED'
          ? const JsonEncoder.withIndent('  ').convert(result['config'])
          : config,
    };
  } on FormatException {
    return <String, dynamic>{
      'config': config,
      'status': 'INVALID',
      'detail': 'Leaf profile is not valid JSON',
      'coreId': coreId,
      'issues': <String>['leaf_invalid_json'],
    };
  }
}

const MethodChannel _kingVpnChannel = MethodChannel('king/vpn');

// جدید: the native service reports the real outcome of a start through the 'status' call:
// 'CONNECTED', 'FAILED' or 'STOPPED'. The plugin's status events are not used for this path.
Completer<String>? _startWaiter;
bool _handlerSet = false;
// FIX #83: each start gets an id. The native service echoes it in every status message,
// so a late CONNECTED/FAILED from an earlier attempt cannot complete the current waiter.
// Id 0 (service restart/resume) and -1 (stop) never complete a waiter (مشکل ۹).
int _ownAttemptSeq = 0;
int _ownAttemptCurrent = 0;

void _ensureStatusHandler() {
  if (_handlerSet) return;
  _handlerSet = true;
  _kingVpnChannel.setMethodCallHandler((call) async {
    if (call.method != 'status') return null;
    final args = call.arguments;
    final state = args is Map ? '${args['state'] ?? ''}' : '';
    final err = args is Map ? '${args['error'] ?? ''}' : '';
    final attemptRaw = args is Map ? args['attempt'] : null;
    final attempt = attemptRaw is int ? attemptRaw : 0;
    // مشکل ۹: فقط شناسه‌ی همین تلاش؛ شناسه‌ی ۰ یا STOP (-1) هیچ waiterی را کامل نمی‌کند.
    if (attempt != _ownAttemptCurrent) {
      return null;
    }
    if (state != 'CONNECTED') {
      errJournalAdd(StateError('king/vpn status $state: $err'), kind: 'OWNVPN');
    }
    final w = _startWaiter;
    if (w != null && !w.isCompleted) w.complete(state);
    return null;
  });
}

/// Returns true only when the native service reports CONNECTED.
/// Returns false on FAILED, STOPPED, a platform error, or after 190 s without an answer.
Future<bool> ownVpnStart({
  required String config,
  required String remark,
  String addr = '',
  String port = '',
  String coreId = 'xray',
  String backups = '', // KINGFAILOVER: JSON list of backup servers
  bool national = false, // NATPROBE: national mode skips the international health probe
  String sourceKind = 'ONLINE',
  String sourceId = 'start-payload',
}) async {
  _ensureStatusHandler();
  final waiter = Completer<String>();
  _startWaiter = waiter;
  final attemptId = ++_ownAttemptSeq;
  _ownAttemptCurrent = attemptId;
  try {
    final ok = await _kingVpnChannel.invokeMethod<bool>('start', {
      'config': config,
      'remark': remark,
      'addr': addr,
      'port': port,
      'coreId': coreId,
      'sourceKind': sourceKind,
      'sourceId': sourceId,
      'backups': backups,
      'national': national,
      'attempt': attemptId,
    });
    if (ok != true) {
      errJournalAdd(StateError('king/vpn start returned ${ok ?? 'null'}'), kind: 'OWNVPN');
      return false;
    }
    // Wait for real tunnel evidence; allow server attempts plus the bounded startup traffic probe.
    final state = await waiter.future
        .timeout(const Duration(seconds: 240), onTimeout: () => 'TIMEOUT');
    if (state == 'CONNECTED') return true;
    errJournalAdd(StateError('king/vpn start ended with $state'), kind: 'OWNVPN');
    if (state == 'TIMEOUT') await ownVpnStop();
    return false;
  } catch (e, st) {
    errJournalAdd(e, kind: 'OWNVPN', st: st);
    return false;
  } finally {
    if (identical(_startWaiter, waiter)) _startWaiter = null;
  }
}

/// Returns the latest native process-resource sample from KingVpnService.
/// Invalid measurements are preserved as -1; an unavailable service is not reported as zero.
Future<Map<String, dynamic>> ownVpnResourceSnapshot() async {
  try {
    final raw = await _kingVpnChannel.invokeMapMethod<Object?, Object?>('resources');
    if (raw == null) return <String, dynamic>{'available': false};
    return raw.map((key, value) => MapEntry('$key', value));
  } catch (e, st) {
    errJournalAdd(e, kind: 'OWNVPN_RESOURCE', st: st);
    return <String, dynamic>{'available': false, 'error': '$e'};
  }
}

Future<void> ownVpnStop() async {
  // جدید: release a start that is still waiting for its result
  final w = _startWaiter;
  if (w != null && !w.isCompleted) w.complete('STOPPED');
  try {
    await _kingVpnChannel.invokeMethod<bool>('stop');
  } catch (e, st) {
    errJournalAdd(e, kind: 'OWNVPN', st: st); // جدید: was SILENT-LIB, now carries the stack
  }
}
