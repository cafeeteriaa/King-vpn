import 'dart:async';

import 'errjournal.dart';
import 'king_forgery_runtime_evidence.dart';
import 'package:flutter/services.dart';

// KINGVPN: اتصال VPN با سرویس خود برنامه (کانال king/vpn)
// پیش‌فرض خاموش است. وقتی kOwnVpnService = true باشد، حالت VPN از سرویس خودمان استفاده می‌کند
// و سرویس پلاگین کنار گذاشته می‌شود. تا زمانی که روی گوشی تست نشده، false بماند.
const bool kOwnVpnService = false;

const MethodChannel _kingVpnChannel = MethodChannel('king/vpn');

// جدید: the native service reports the real outcome of a start through the 'status' call:
// 'CONNECTED', 'FAILED' or 'STOPPED'. The plugin's status events are not used for this path.
Completer<String>? _startWaiter;
final StreamController<Map<String, dynamic>> _runtimeEvidenceController =
    StreamController<Map<String, dynamic>>.broadcast();

/// Native service lifecycle observations. These are not authenticated proof,
/// packet counters, or privacy/leak verification.
Stream<Map<String, dynamic>> get ownVpnRuntimeEvidence =>
    _runtimeEvidenceController.stream;

final StreamController<Map<String, dynamic>> _runtimeEvidenceReportsController =
    StreamController<Map<String, dynamic>>.broadcast();
StreamSubscription<Map<String, dynamic>>? _runtimeEvidenceAuthSubscription;

/// Verifies each native event exactly once before broadcasting the same report
/// to all listeners. A per-listener asyncMap would consume the native replay
/// nonce once per subscriber and make a second listener see a false rejection.
Stream<Map<String, dynamic>> get ownVpnRuntimeEvidenceReports {
  _ensureStatusHandler();
  return _runtimeEvidenceReportsController.stream;
}

Future<void> _publishRuntimeEvidenceReport(Map<String, dynamic> evidence) async {
  var authenticated = false;
  try {
    authenticated = await _kingVpnChannel.invokeMethod<bool>(
          'verifyRuntimeEvidence', evidence) ==
      true;
  } catch (error, stackTrace) {
    errJournalAdd(error, kind: 'RUNTIME_EVIDENCE_AUTH', st: stackTrace);
  }
  _runtimeEvidenceReportsController.add(
    KingForgeryRuntimeEvidence.analyze(
      evidence,
      verifyEvidence: (_) => authenticated,
    ),
  );
}

bool _handlerSet = false;
// FIX #83: each start gets an id. The native service echoes it in every status message,
// so a late CONNECTED/FAILED from an earlier attempt cannot complete the current waiter.
// Id 0 (service restart/resume) and -1 (stop) never complete a waiter (مشکل ۹).
// Seed from wall-clock microseconds so a process restart cannot reuse a small
// counter value while the sticky native service is still delivering old events.
int _ownAttemptSeq = DateTime.now().microsecondsSinceEpoch;
int _ownAttemptCurrent = 0;

void _ensureStatusHandler() {
  if (_handlerSet) return;
  _handlerSet = true;
  // One upstream subscription owns HMAC/replay verification for each event.
  _runtimeEvidenceAuthSubscription ??= _runtimeEvidenceController.stream.listen(
    (evidence) => unawaited(_publishRuntimeEvidenceReport(evidence)),
  );
  _kingVpnChannel.setMethodCallHandler((call) async {
    if (call.method == 'runtimeEvidence') {
      final raw = call.arguments;
      if (raw is Map) {
        _runtimeEvidenceController.add(<String, dynamic>{
          for (final entry in raw.entries) entry.key.toString(): entry.value,
        });
      }
      return null;
    }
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
  String backups = '', // KINGFAILOVER: JSON list of backup servers
  bool national = false, // NATPROBE: national mode skips the international health probe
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
      'backups': backups,
      'national': national,
      'attempt': attemptId,
    });
    if (ok != true) {
      errJournalAdd(StateError('king/vpn start returned ${ok ?? 'null'}'), kind: 'OWNVPN');
      return false;
    }
    // جدید: wait for the real result. 190 s covers up to 9 servers at the native 20 s cap.
    final state = await waiter.future
        .timeout(const Duration(seconds: 190), onTimeout: () => 'TIMEOUT');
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
