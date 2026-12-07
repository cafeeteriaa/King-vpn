import 'king_core_traffic_runtime_engine.dart';
import 'king_runtime_evidence_engine.dart';
import 'king_connection_quality_engine.dart';
import 'king_traffic_transformation_transaction.dart';
import 'config_forgery_engine.dart' show KingConfigTransformationProfile, KingUnifiedForgeryTrafficIdentityEngine;

/// The single orchestration boundary for KING's active VPN execution path.
///
/// Existing protocol/configuration, core telemetry, quality, and evidence
/// components remain independently testable, but application code talks to
/// this coordinator instead of wiring each component separately. It does not
/// synthesize packets, impersonate applications, or claim DPI outcomes.
class KingUnifiedExecutionSnapshot {
  final String sessionId;
  final String coreId;
  final String state;
  final DateTime observedAt;
  final KingCoreTrafficRuntimeSnapshot? traffic;
  final KingRuntimeEvidenceReport? evidence;
  final KingConnectionQualityReport? quality;
  final int sequence;

  const KingUnifiedExecutionSnapshot({
    required this.sessionId,
    required this.coreId,
    required this.state,
    required this.observedAt,
    required this.traffic,
    required this.evidence,
    required this.quality,
    required this.sequence,
  });

  Map<String, Object?> toJson() => <String, Object?>{
    'engine': 'KING_UNIFIED_EXECUTION_ENGINE',
    'sessionId': sessionId,
    'coreId': coreId,
    'state': state,
    'observedAt': observedAt.toUtc().toIso8601String(),
    'sequence': sequence,
    'traffic': traffic?.toJson(),
    'runtimeEvidence': evidence?.toJson(),
    'connectionQuality': quality?.toJson(),
    'verificationBoundary':
        'Only live core counters and explicitly supplied fresh probes are represented. Configuration commit, live counters, and quality scores are not DPI-bypass or application-identity proof.',
  };
}

class KingUnifiedExecutionEngine {
  KingUnifiedExecutionEngine._();

  static final KingUnifiedExecutionEngine instance =
      KingUnifiedExecutionEngine._();

  static const int maxEventHistory = 256;
  final KingCoreTrafficRuntimeEngine _traffic =
      KingCoreTrafficRuntimeEngine.instance;
  final List<KingUnifiedExecutionSnapshot> _history =
      <KingUnifiedExecutionSnapshot>[];

  String _sessionId = '';
  String _coreId = '';
  String _state = 'STOPPED';
  int _sequence = 0;
  KingCoreTrafficRuntimeSnapshot? _lastTraffic;
  KingRuntimeEvidenceReport? _lastEvidence;
  KingConnectionQualityReport? _lastQuality;

  String get sessionId => _sessionId;
  String get coreId => _coreId;
  String get state => _state;
  List<KingUnifiedExecutionSnapshot> get history =>
      List<KingUnifiedExecutionSnapshot>.unmodifiable(_history);

  KingUnifiedExecutionSnapshot? get latest =>
      _history.isEmpty ? null : _history.last;

  /// Starts a new logical session and clears only transient measurements.
  /// Persistent configuration, inventories, and other engine state are untouched.
  KingUnifiedExecutionSnapshot beginSession({
    required String sessionId,
    required String coreId,
    DateTime? now,
  }) {
    final sid = sessionId.trim();
    final core = coreId.trim().toLowerCase();
    if (sid.isEmpty || core.isEmpty) {
      throw ArgumentError('A non-empty sessionId and coreId are required.');
    }
    _sessionId = sid;
    _coreId = core;
    _state = 'STARTING';
    _traffic.reset();
    _lastTraffic = null;
    _lastEvidence = null;
    _lastQuality = null;
    return _publish(now ?? DateTime.now());
  }

  /// Ingests actual counters emitted by the active VPN core.
  KingUnifiedExecutionSnapshot observeCoreStatus({
    required String coreId,
    required String state,
    required Object? downloadBytes,
    required Object? uploadBytes,
    DateTime? now,
  }) {
    final core = coreId.trim().toLowerCase();
    if (_sessionId.isEmpty || core.isEmpty || core != _coreId) {
      throw StateError('Core status does not belong to the active KING session.');
    }
    final observedAt = now ?? DateTime.now();
    final current = latest;
    if (current != null && observedAt.isBefore(current.observedAt)) {
      // Reject stale lifecycle callbacks before mutating coordinator state.
      // Otherwise a delayed DISCONNECTED event could mark a live session down,
      // clear its evidence, and cause the UI to begin a false replacement session.
      return current;
    }
    _state = state.trim().toUpperCase();
    _lastTraffic = _traffic.observe(
      coreId: core,
      state: _state,
      downloadBytes: downloadBytes,
      uploadBytes: uploadBytes,
      observedAt: observedAt,
    );
    if (_state == 'DISCONNECTED' || _state == 'STOPPED' ||
        _state == 'FAILED') {
      _lastEvidence = null;
      _lastQuality = null;
    }
    return _publish(observedAt);
  }

  /// Accepts only evidence tagged for the current active session and core.
  /// Missing or mismatched evidence is never promoted to VERIFIED.
  KingRuntimeEvidenceReport recordRuntimeEvidence(
    KingRuntimeEvidenceSnapshot evidence, {
    required DateTime now,
    Duration maxAge = const Duration(seconds: 30),
  }) {
    if (_sessionId.isEmpty || evidence.sessionId != _sessionId ||
        evidence.coreId.trim().toLowerCase() != _coreId) {
      throw StateError('Runtime evidence does not belong to the active session.');
    }
    _lastEvidence = KingRuntimeEvidenceEngine.evaluate(
      evidence, now: now, maxAge: maxAge,
    );
    _publish(now);
    return _lastEvidence!;
  }

  /// Quality is evaluated from completed measurements, never inferred from ping
  /// or from byte counters alone.
  KingConnectionQualityReport evaluateConnectionQuality(
    KingConnectionQualitySample sample, {
    required DateTime now,
    KingConnectionQualitySample? baseline,
    Duration maxAge = const Duration(minutes: 2),
  }) {
    if (_sessionId.isEmpty ||
        sample.coreId.trim().toLowerCase() != _coreId) {
      throw StateError('Quality sample does not belong to the active core.');
    }
    _lastQuality = KingConnectionQualityEngine.evaluate(
      sample, baseline: baseline, now: now, maxAge: maxAge,
    );
    _publish(now);
    return _lastQuality!;
  }

  /// Produces the complete 190-component report and overlays only the
  /// three runtime-evidence rows with evidence from this active session.
  /// No config field or caller-supplied status can promote runtime verification.
  Map<String, dynamic> inspect190ComponentCoverage(Map config) {
    final report = KingUnifiedForgeryTrafficIdentityEngine.inspect(config);
    final rawRows = report['components'];
    if (rawRows is! List) {
      throw StateError('The 190-component catalog returned an invalid row list.');
    }
    final evidenceRows = <int, String>{};
    final rawEvidenceRows = _lastEvidence?.toJson()['components'];
    if (rawEvidenceRows is List) {
      for (final item in rawEvidenceRows) {
        if (item is! Map) continue;
        final id = int.tryParse(item['id']?.toString() ?? '');
        if (id != null) {
          evidenceRows[id] =
              item['status']?.toString() ?? KingRuntimeEvidenceEngine.pending;
        }
      }
    }
    final rows = rawRows.whereType<Map>().map((raw) {
      final row = Map<String, dynamic>.from(raw);
      final id = int.tryParse(row['id']?.toString() ?? '');
      if (id != null && id >= 188 && id <= 190) {
        final status = evidenceRows[id] ?? KingRuntimeEvidenceEngine.pending;
        row['runtimeEvidenceStatus'] = status;
        row['runtimeVerified'] = status == KingRuntimeEvidenceEngine.verified;
        row['runtimeEvidenceSessionId'] = _lastEvidence?.sessionId;
        row['runtimeEvidenceCoreId'] = _lastEvidence?.coreId;
        row['runtimeEvidenceFreshness'] = _lastEvidence?.freshness ?? 'MISSING';
      }
      return row;
    }).toList(growable: false);
    final result = Map<String, dynamic>.from(report)
      ..['components'] = rows
      ..['runtimeEvidenceSessionId'] = _lastEvidence?.sessionId
      ..['runtimeEvidenceCoreId'] = _lastEvidence?.coreId
      ..['runtimeTrafficVerified'] =
          evidenceRows[188] == KingRuntimeEvidenceEngine.verified
      ..['dpiBypassVerified'] = false
      ..['evidenceBoundary'] =
          'Rows 188-190 can be VERIFIED only from fresh evidence bound to this active session and core. This does not verify DPI bypass or application identity concealment.';
    return result;
  }

  /// Configuration transformation remains an atomic preparation step.
  /// A local commit is never represented as runtime verification.
  KingTrafficTransformationTransactionResult prepareXrayConfiguration(
    Map source,
    KingConfigTransformationProfile profile, {
    String? outboundTag,
  }) => KingTrafficTransformationTransaction.execute(
    source, profile, outboundTag: outboundTag,
  );

  KingUnifiedExecutionSnapshot stop({DateTime? now}) {
    _state = 'STOPPED';
    _traffic.reset();
    _lastTraffic = null;
    _lastEvidence = null;
    _lastQuality = null;
    // Publish the terminal event with its original identity, then invalidate the
    // session fence. Late callbacks from the stopped core can no longer attach
    // traffic, quality, or VERIFIED evidence to a session the user has ended.
    final stopped = _publish(now ?? DateTime.now());
    _sessionId = '';
    _coreId = '';
    return stopped;
  }

  KingUnifiedExecutionSnapshot _publish(DateTime at) {
    final event = KingUnifiedExecutionSnapshot(
      sessionId: _sessionId,
      coreId: _coreId,
      state: _state,
      observedAt: at,
      traffic: _lastTraffic,
      evidence: _lastEvidence,
      quality: _lastQuality,
      sequence: ++_sequence,
    );
    _history.add(event);
    if (_history.length > maxEventHistory) {
      _history.removeRange(0, _history.length - maxEventHistory);
    }
    return event;
  }

  /// Deterministic test/reset hook. Does not alter app preferences or configs.
  void resetForTest() {
    _sessionId = '';
    _coreId = '';
    _state = 'STOPPED';
    _sequence = 0;
    _lastTraffic = null;
    _lastEvidence = null;
    _lastQuality = null;
    _history.clear();
    _traffic.reset();
  }
}
