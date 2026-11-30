import 'dart:async';
import 'dart:convert';

import 'errjournal.dart';
import 'package:flutter/services.dart';

// KINGVPN: اتصال VPN با سرویس خود برنامه (کانال king/vpn).
// این مسیر تا وقتی روی دستگاه واقعی اعتبارسنجی نشده فعال نمی‌شود.
const bool kOwnVpnService = false;

const MethodChannel _kingVpnChannel = MethodChannel('king/vpn');

Completer<String>? _startWaiter;
bool _handlerSet = false;
int _ownAttemptSeq = 0;
int _ownAttemptCurrent = 0;

// Every native start/stop request is serialized through one dispatch queue.
// Waiting for CONNECTED stays outside the queue so a newer request can supersede it.
Future<void> _ownVpnDispatchQueue = Future<void>.value();

// Each native server attempt has a 20-second hard startup timeout. A fixed
// 190-second Dart waiter silently cancelled failover lists longer than about
// nine entries even though the native worker was still trying them. Derive
// the caller deadline from the actual backup inventory instead of imposing a
// hidden server-count ceiling.
int _ownVpnConnectTimeoutSeconds(String backups) {
  var backupCount = 0;
  if (backups.trim().isNotEmpty) {
    try {
      final decoded = jsonDecode(backups);
      if (decoded is List) backupCount = decoded.length;
    } catch (_) {
      // The native parser remains the authority for malformed backup payloads.
      // Keep the conservative legacy timeout when the inventory cannot be read.
    }
  }

  final estimatedSeconds = (backupCount + 1) * 25 + 30;
  return estimatedSeconds < 190 ? 190 : estimatedSeconds;
}

void _completeWaiter(Completer<String>? waiter, String state) {
  if (waiter != null && !waiter.isCompleted) {
    waiter.complete(state);
  }
}

void _ensureStatusHandler() {
  if (_handlerSet) return;
  _kingVpnChannel.setMethodCallHandler((call) async {
    if (call.method != 'status') return null;
    final args = call.arguments;
    if (args is! Map) return null;

    final rawState = args['state'];
    final state = rawState is String ? rawState.trim().toUpperCase() : '';
    final rawError = args['error'];
    final error = rawError is String ? rawError : '';
    final rawAttempt = args['attempt'];
    final attempt = rawAttempt is int ? rawAttempt : 0;

    // Ignore service-resume and stop notifications, as well as late outcomes
    // from a superseded connection attempt.
    if (attempt != _ownAttemptCurrent || attempt <= 0) return null;
    if (state != 'CONNECTED' && state != 'FAILED' && state != 'STOPPED') {
      errJournalAdd(
        StateError('king/vpn received unknown status "$state": $error'),
        kind: 'OWNVPN',
      );
      _completeWaiter(_startWaiter, 'FAILED');
      return null;
    }

    if (state != 'CONNECTED') {
      errJournalAdd(StateError('king/vpn status $state: $error'), kind: 'OWNVPN');
    }
    _completeWaiter(_startWaiter, state);
    return null;
  });
  _handlerSet = true;
}

Future<bool> _dispatchOwnVpnStart({
  required int attemptId,
  required bool stopPrevious,
  required Map<String, Object> arguments,
}) async {
  final result = Completer<bool>();

  final queued = _ownVpnDispatchQueue.then((_) async {
    if (attemptId != _ownAttemptCurrent) {
      if (!result.isCompleted) result.complete(false);
      return;
    }

    try {
      if (stopPrevious) {
        // requestStop() fences the old native attempt immediately; the native
        // single-worker queue completes shutdown before processing this start.
        await _kingVpnChannel
            .invokeMethod<bool>('stop')
            .timeout(const Duration(seconds: 8));
      }
      if (attemptId != _ownAttemptCurrent) {
        if (!result.isCompleted) result.complete(false);
        return;
      }

      final ok = await _kingVpnChannel
          .invokeMethod<bool>('start', arguments)
          .timeout(const Duration(seconds: 15));
      if (!result.isCompleted) result.complete(ok == true);
    } catch (e, st) {
      errJournalAdd(e, kind: 'OWNVPN', st: st);
      if (!result.isCompleted) result.completeError(e, st);
    }
  });

  // Keep the dispatch chain usable after an individual platform failure.
  _ownVpnDispatchQueue = queued.then<void>(
    (_) {},
    onError: (Object error, StackTrace stack) {
      errJournalAdd(error, kind: 'OWNVPN', st: stack);
    },
  );
  return result.future;
}

Future<void> _dispatchOwnVpnStop() {
  // Enqueue stop synchronously before returning. A subsequent start therefore
  // cannot overtake this stop and then be killed by its late platform call.
  final queued = _ownVpnDispatchQueue.then((_) async {
    try {
      await _kingVpnChannel
          .invokeMethod<bool>('stop')
          .timeout(const Duration(seconds: 8));
    } catch (e, st) {
      errJournalAdd(e, kind: 'OWNVPN', st: st);
    }
  });
  _ownVpnDispatchQueue = queued;
  return queued;
}

Future<void> _stopOwnVpnForAttempt(int attemptId) async {
  if (_ownAttemptCurrent != attemptId) return;

  // Invalidate before queueing native stop so a late CONNECTED cannot revive
  // a caller that has already timed out or failed.
  _ownAttemptCurrent = ++_ownAttemptSeq;
  final waiter = _startWaiter;
  _completeWaiter(waiter, 'STOPPED');

  await _dispatchOwnVpnStop();
}

/// Returns true only after the native service reports CONNECTED.
/// A newer start or explicit stop immediately supersedes the pending waiter.
Future<bool> ownVpnStart({
  required String config,
  required String remark,
  String addr = '',
  String port = '',
  String backups = '',
  bool national = false,
}) async {
  _ensureStatusHandler();

  final previousAttempt = _ownAttemptCurrent;
  final previousWaiter = _startWaiter;
  _completeWaiter(previousWaiter, 'SUPERSEDED');

  final waiter = Completer<String>();
  final attemptId = ++_ownAttemptSeq;
  _ownAttemptCurrent = attemptId;
  _startWaiter = waiter;

  try {
    final ok = await _dispatchOwnVpnStart(
      attemptId: attemptId,
      stopPrevious: previousAttempt != 0,
      arguments: <String, Object>{
        'config': config,
        'remark': remark,
        'addr': addr,
        'port': port,
        'backups': backups,
        'national': national,
        'attempt': attemptId,
      },
    );
    if (!ok) {
      if (_ownAttemptCurrent == attemptId) {
        errJournalAdd(
          StateError('king/vpn start was not accepted by the platform'),
          kind: 'OWNVPN',
        );
        await _stopOwnVpnForAttempt(attemptId);
      }
      return false;
    }

    final connectTimeout = Duration(
      seconds: _ownVpnConnectTimeoutSeconds(backups),
    );
    final state = await waiter.future.timeout(
      connectTimeout,
      onTimeout: () => 'TIMEOUT',
    );
    if (state == 'CONNECTED') return true;

    if (state == 'TIMEOUT') {
      errJournalAdd(
        TimeoutException(
          'king/vpn start timed out waiting for native CONNECTED '
          'after ${connectTimeout.inSeconds}s '
          '(${_ownVpnConnectTimeoutSeconds(backups)}s inventory estimate)',
          connectTimeout,
        ),
        kind: 'OWNVPN',
      );
      await _stopOwnVpnForAttempt(attemptId);
    } else if (state != 'SUPERSEDED' && state != 'STOPPED') {
      errJournalAdd(
        StateError('king/vpn start ended with $state'),
        kind: 'OWNVPN',
      );
    }
    return false;
  } catch (e, st) {
    errJournalAdd(e, kind: 'OWNVPN', st: st);
    await _stopOwnVpnForAttempt(attemptId);
    return false;
  } finally {
    if (identical(_startWaiter, waiter)) _startWaiter = null;
  }
}

Future<void> ownVpnStop() async {
  // Invalidate synchronously, before the asynchronous platform round trip.
  _ownAttemptCurrent = ++_ownAttemptSeq;
  _completeWaiter(_startWaiter, 'STOPPED');

  await _dispatchOwnVpnStop();
}
