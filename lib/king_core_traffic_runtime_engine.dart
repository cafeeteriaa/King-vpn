/// Live traffic-counter adapter for the active Xray/V2Ray callback.
///
/// This consumes byte counters reported by the running core. It does not
/// synthesize traffic, modify packets, or infer DPI/application identity.
class KingCoreTrafficRuntimeSnapshot {
  final String coreId;
  final String state;
  final DateTime observedAt;
  final int downloadBytes;
  final int uploadBytes;
  final double downloadBytesPerSecond;
  final double uploadBytesPerSecond;
  final String measurementStatus;
  final bool countersReset;

  const KingCoreTrafficRuntimeSnapshot({
    required this.coreId,
    required this.state,
    required this.observedAt,
    required this.downloadBytes,
    required this.uploadBytes,
    required this.downloadBytesPerSecond,
    required this.uploadBytesPerSecond,
    required this.measurementStatus,
    required this.countersReset,
  });

  Map<String, Object?> toJson() => <String, Object?>{
    'engine': 'KING_CORE_TRAFFIC_RUNTIME',
    'coreId': coreId,
    'state': state,
    'observedAt': observedAt.toUtc().toIso8601String(),
    'downloadBytes': downloadBytes,
    'uploadBytes': uploadBytes,
    'downloadBytesPerSecond': downloadBytesPerSecond,
    'uploadBytesPerSecond': uploadBytesPerSecond,
    'measurementStatus': measurementStatus,
    'countersReset': countersReset,
    'evidenceBoundary':
        'Live byte counters supplied by the active core callback; not a completed speed test, packet-level proof, or DPI/application identity result.',
  };
}

class KingCoreTrafficRuntimeEngine {
  KingCoreTrafficRuntimeEngine._();
  static final KingCoreTrafficRuntimeEngine instance =
      KingCoreTrafficRuntimeEngine._();

  static const String pending = 'PENDING_BASELINE';
  static const String measured = 'LIVE_COUNTER_DELTA';
  static const String inactive = 'CORE_NOT_CONNECTED';
  static const String invalid = 'INVALID_COUNTERS';
  static const String counterReset = 'COUNTER_RESET';
  static const String outOfOrder = 'OUT_OF_ORDER_SAMPLE';

  DateTime? _previousAt;
  int? _previousDownload;
  int? _previousUpload;
  String? _previousCore;

  KingCoreTrafficRuntimeSnapshot observe({
    required String coreId,
    required String state,
    required Object? downloadBytes,
    required Object? uploadBytes,
    required DateTime observedAt,
  }) {
    final core = coreId.trim().toLowerCase();
    final normalizedState = state.trim().toUpperCase();
    final down = _counter(downloadBytes);
    final up = _counter(uploadBytes);
    if (core.isEmpty || down == null || up == null) {
      return _snapshot(core, normalizedState, observedAt, down ?? 0, up ?? 0,
          0, 0, invalid, false);
    }
    if (normalizedState != 'CONNECTED') {
      _clearBaseline();
      return _snapshot(core, normalizedState, observedAt, down, up,
          0, 0, inactive, false);
    }

    final previousAt = _previousAt;
    if (previousAt != null && observedAt.isBefore(previousAt)) {
      // A delayed callback must not move the baseline backwards and corrupt
      // the next rate calculation. Keep the last monotonic sample untouched.
      return _snapshot(
        core, normalizedState, observedAt, down, up, 0, 0, outOfOrder, false,
      );
    }
    final previousDown = _previousDownload;
    final previousUp = _previousUpload;
    final sameCore = _previousCore == core;
    final elapsed = previousAt == null
        ? Duration.zero
        : observedAt.difference(previousAt);
    final countersWentBack = previousDown != null && down < previousDown ||
        previousUp != null && up < previousUp;
    final validWindow = !elapsed.isNegative &&
        elapsed >= const Duration(milliseconds: 100) &&
        elapsed <= const Duration(minutes: 2);

    var status = pending;
    var downRate = 0.0;
    var upRate = 0.0;
    var didReset = false;
    if (previousAt != null && sameCore && countersWentBack) {
      status = counterReset;
      didReset = true;
    } else if (previousAt != null && sameCore && validWindow &&
        previousDown != null && previousUp != null) {
      final seconds = elapsed.inMicroseconds / Duration.microsecondsPerSecond;
      downRate = (down - previousDown) / seconds;
      upRate = (up - previousUp) / seconds;
      status = measured;
    }

    _previousAt = observedAt;
    _previousDownload = down;
    _previousUpload = up;
    _previousCore = core;
    return _snapshot(core, normalizedState, observedAt, down, up,
        downRate, upRate, status, didReset);
  }

  int? _counter(Object? value) {
    if (value is int) return value >= 0 ? value : null;
    if (value is num && value.isFinite && value >= 0 &&
        value <= 9007199254740991 && value == value.roundToDouble()) {
      return value.toInt();
    }
    return null;
  }

  KingCoreTrafficRuntimeSnapshot _snapshot(
    String core, String state, DateTime at, int down, int up,
    double downRate, double upRate, String status, bool didReset,
  ) => KingCoreTrafficRuntimeSnapshot(
    coreId: core,
    state: state,
    observedAt: at,
    downloadBytes: down,
    uploadBytes: up,
    downloadBytesPerSecond: downRate,
    uploadBytesPerSecond: upRate,
    measurementStatus: status,
    countersReset: didReset,
  );

  void _clearBaseline() {
    _previousAt = null;
    _previousDownload = null;
    _previousUpload = null;
    _previousCore = null;
  }

  /// Test/session hook: discard old counter history before a new core session.
  void reset() => _clearBaseline();
}
