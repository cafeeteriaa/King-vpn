import 'king_core_traffic_runtime_engine.dart';
import 'king_runtime_evidence_engine.dart';
import 'king_connection_quality_engine.dart';
import 'king_transport_probe_engine.dart';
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
  /// Process-originated endpoint diagnostics; never proof of VPN tunnel routing.
  final KingTransportProbeReport? transport;
  final int sequence;

  const KingUnifiedExecutionSnapshot({
    required this.sessionId,
    required this.coreId,
    required this.state,
    required this.observedAt,
    required this.traffic,
    required this.evidence,
    required this.quality,
    required this.transport,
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
    'transportDiagnostics': transport?.toJson(),
    'verificationBoundary':
        'Only live core counters and explicitly supplied fresh probes are represented. Configuration commit, live counters, and quality scores are not DPI-bypass or application-identity proof.',
  };
}


/// One measured Smart Pilot candidate. Only complete, fresh transfer probes
/// are eligible; unknown, stale, or regressed samples remain visible as rejected.
class KingCoreSelectionCandidate {
  final String coreId;
  final String status;
  final double score;
  final double throughputMbps;
  final double downloadMbps;
  final double uploadMbps;
  final double latencyMs;
  final double packetLossPercent;
  final double stabilityPercent;
  final List<String> findings;

  const KingCoreSelectionCandidate({
    required this.coreId, required this.status, required this.score,
    required this.throughputMbps, required this.downloadMbps,
    required this.uploadMbps, required this.latencyMs,
    required this.packetLossPercent, required this.stabilityPercent,
    required this.findings,
  });

  Map<String, Object?> toJson() => <String, Object?>{
    'coreId': coreId, 'status': status, 'score': score,
    'throughputMbps': throughputMbps, 'downloadMbps': downloadMbps,
    'uploadMbps': uploadMbps, 'latencyMs': latencyMs,
    'packetLossPercent': packetLossPercent,
    'stabilityPercent': stabilityPercent, 'findings': findings,
  };
}

/// Measurement-backed recommendation. It never switches a live tunnel itself.
class KingCoreSelectionReport {
  final String? selectedCoreId;
  final List<KingCoreSelectionCandidate> ranked;
  final List<KingCoreSelectionCandidate> rejected;
  final DateTime evaluatedAt;

  const KingCoreSelectionReport({
    required this.selectedCoreId, required this.ranked,
    required this.rejected, required this.evaluatedAt,
  });

  Map<String, Object?> toJson() => <String, Object?>{
    'engine': 'KING_UNIFIED_EXECUTION_ENGINE',
    'decision': selectedCoreId == null ? 'NO_ELIGIBLE_CORE' : 'CORE_RECOMMENDED',
    'selectedCoreId': selectedCoreId,
    'evaluatedAt': evaluatedAt.toUtc().toIso8601String(),
    'rankingPolicy': const [
      'throughputMbps', 'directionalThroughputMbps', 'latencyMs',
      'packetLossPercent', 'stabilityPercent', 'dnsSuccessPercent',
      'transportReliabilityPercent',
    ],
    'rankedCandidates': ranked.map((item) => item.toJson()).toList(),
    'rejectedCandidates': rejected.map((item) => item.toJson()).toList(),
    'executionBoundary':
        'Recommendation only. The Android/core adapter must perform and confirm any actual core switch.',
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
  DateTime? _lastEvidenceObservedAt;
  KingConnectionQualityReport? _lastQuality;
  KingTransportProbeReport? _lastTransport;
  int _transportProbeGeneration = 0;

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
    final core = KingConnectionQualityEngine.canonicalCoreId(coreId);
    if (sid.isEmpty || core.isEmpty) {
      throw ArgumentError('A non-empty sessionId and coreId are required.');
    }
    _sessionId = sid;
    _coreId = core;
    _transportProbeGeneration++;
    _state = 'STARTING';
    _traffic.reset();
    _lastTraffic = null;
    _lastEvidence = null;
    _lastEvidenceObservedAt = null;
    _lastQuality = null;
    _lastTransport = null;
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
    final core = KingConnectionQualityEngine.canonicalCoreId(coreId);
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
      _lastEvidenceObservedAt = null;
      _lastQuality = null;
      _lastTransport = null;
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
        KingRuntimeEvidenceEngine.canonicalCoreId(evidence.coreId) != _coreId) {
      throw StateError('Runtime evidence does not belong to the active session.');
    }
    final previousEvidenceAt = _lastEvidenceObservedAt;
    if (previousEvidenceAt != null &&
        !evidence.observedAt.isAfter(previousEvidenceAt)) {
      // Runtime evidence timestamps must be strictly increasing. Equal-time
      // callbacks are ambiguous and cannot safely replace the active snapshot.
      throw StateError('Runtime evidence is not newer than the active session snapshot.');
    }
    _lastEvidence = KingRuntimeEvidenceEngine.evaluate(
      evidence, now: now, maxAge: maxAge,
    );
    _lastEvidenceObservedAt = evidence.observedAt;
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
        KingConnectionQualityEngine.canonicalCoreId(sample.coreId) != _coreId) {
      throw StateError('Quality sample does not belong to the active core.');
    }
    _lastQuality = KingConnectionQualityEngine.evaluate(
      sample, baseline: baseline, now: now, maxAge: maxAge,
    );
    _publish(now);
    return _lastQuality!;
  }

  /// Scores all supplied core candidates in one Smart Pilot pass.
  /// Only fresh completed transfer probes are eligible. Per-core baselines,
  /// when provided, enforce the existing strict no-regression gate.
  /// Ordering is lexicographic: throughput, directional throughput, latency,
  /// packet loss, stability, DNS success, then transport reliability.
  KingCoreSelectionReport selectBestCore({
    required Map<String, KingConnectionQualitySample> candidates,
    required DateTime now,
    Map<String, KingConnectionQualitySample> baselines = const {},
    Duration maxAge = const Duration(minutes: 2),
  }) {
    final eligible = <KingCoreSelectionCandidate>[];
    final rejected = <KingCoreSelectionCandidate>[];
    final normalizedSamples = <String, KingConnectionQualitySample>{};
    for (final entry in candidates.entries) {
      final key = KingConnectionQualityEngine.canonicalCoreId(entry.key);
      final sample = entry.value;
      if (normalizedSamples.containsKey(key)) {
        rejected.add(KingCoreSelectionCandidate(
          coreId: key, status: KingConnectionQualityEngine.invalid, score: 0,
          throughputMbps: sample.throughputMbps,
          downloadMbps: sample.downloadMbps, uploadMbps: sample.uploadMbps,
          latencyMs: sample.latencyMs,
          packetLossPercent: sample.packetLossPercent,
          stabilityPercent: sample.stabilityPercent,
          findings: const ['Duplicate candidate aliases resolve to the same core ID'],
        ));
        continue;
      }
      normalizedSamples[key] = sample;
      final sampleCore = KingConnectionQualityEngine.canonicalCoreId(sample.coreId);
      KingConnectionQualitySample? baseline;
      for (final item in baselines.entries) {
        if (KingConnectionQualityEngine.canonicalCoreId(item.key) == key) {
          baseline = item.value;
          break;
        }
      }
      final report = key == sampleCore &&
              KingConnectionQualityEngine.supportedCores.contains(key)
          ? KingConnectionQualityEngine.evaluate(
              sample, baseline: baseline, now: now, maxAge: maxAge,
            )
          : const KingConnectionQualityReport(
              status: KingConnectionQualityEngine.invalid,
              score: 0, normalizedMetrics: {},
              findings: ['Candidate key/core mismatch or unsupported core'],
              regressions: [],
            );
      final candidate = KingCoreSelectionCandidate(
        coreId: key, status: report.status, score: report.score,
        throughputMbps: sample.throughputMbps,
        downloadMbps: sample.downloadMbps, uploadMbps: sample.uploadMbps,
        latencyMs: sample.latencyMs,
        packetLossPercent: sample.packetLossPercent,
        stabilityPercent: sample.stabilityPercent,
        findings: List<String>.unmodifiable([
          ...report.findings,
          ...report.regressions.map((metric) => 'Regression: $metric'),
        ]),
      );
      if (report.status == KingConnectionQualityEngine.measured &&
          report.accepted) {
        eligible.add(candidate);
      } else {
        rejected.add(candidate);
      }
    }

    int descending(double a, double b) => b.compareTo(a);
    int ascending(double a, double b) => a.compareTo(b);
    eligible.sort((a, b) {
      var order = descending(a.throughputMbps, b.throughputMbps);
      if (order != 0) return order;
      order = descending(a.downloadMbps + a.uploadMbps,
          b.downloadMbps + b.uploadMbps);
      if (order != 0) return order;
      order = ascending(a.latencyMs, b.latencyMs);
      if (order != 0) return order;
      order = ascending(a.packetLossPercent, b.packetLossPercent);
      if (order != 0) return order;
      order = descending(a.stabilityPercent, b.stabilityPercent);
      if (order != 0) return order;
      final aSample = normalizedSamples[a.coreId]!;
      final bSample = normalizedSamples[b.coreId]!;
      order = descending(aSample.dnsSuccessPercent, bSample.dnsSuccessPercent);
      if (order != 0) return order;
      order = descending(aSample.transportReliabilityPercent,
          bSample.transportReliabilityPercent);
      return order != 0 ? order : a.coreId.compareTo(b.coreId);
    });
    rejected.sort((a, b) => a.coreId.compareTo(b.coreId));
    return KingCoreSelectionReport(
      selectedCoreId: eligible.isEmpty ? null : eligible.first.coreId,
      ranked: List<KingCoreSelectionCandidate>.unmodifiable(eligible),
      rejected: List<KingCoreSelectionCandidate>.unmodifiable(rejected),
      evaluatedAt: now,
    );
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

  /// Performs real process-originated DNS/TCP/TLS measurements through the
  /// unified coordinator. The report is diagnostic evidence only and is not
  /// promoted to tunnel, DPI-bypass, or application-identity verification.
  Future<KingTransportProbeReport> probeTransportEndpoint({
    required String host,
    required int port,
    bool verifyTls = true,
    bool verifyHttp = true,
    int maxHttpResponseBytes = 1024 * 1024,
    Duration timeout = const Duration(seconds: 5),
    DateTime? now,
    KingTransportProbeAdapter? adapter,
  }) => KingTransportProbeEngine(adapter: adapter).probe(
    host: host,
    port: port,
    verifyTls: verifyTls,
    verifyHttp: verifyHttp,
    maxHttpResponseBytes: maxHttpResponseBytes,
    timeout: timeout,
    now: now,
  );

  /// Runs a real endpoint probe and records it only if the originating
  /// session/core is still active when the asynchronous probe completes.
  /// Endpoint reachability is kept separate from tunnel and DPI evidence.
  Future<KingTransportProbeReport> probeAndRecordTransportEndpoint({
    required String host,
    required int port,
    bool verifyTls = true,
    bool verifyHttp = true,
    int maxHttpResponseBytes = 1024 * 1024,
    Duration timeout = const Duration(seconds: 5),
    DateTime? now,
    KingTransportProbeAdapter? adapter,
  }) async {
    final originatingSession = _sessionId;
    final originatingCore = _coreId;
    final probeGeneration = ++_transportProbeGeneration;
    if (originatingSession.isEmpty || originatingCore.isEmpty ||
        _state == 'STOPPED' || _state == 'DISCONNECTED' || _state == 'FAILED') {
      throw StateError('Transport diagnostics require an active KING session.');
    }
    final report = await KingTransportProbeEngine(adapter: adapter).probe(
      host: host,
      port: port,
      verifyTls: verifyTls,
      verifyHttp: verifyHttp,
      maxHttpResponseBytes: maxHttpResponseBytes,
      timeout: timeout,
      now: now,
    );
    if (_sessionId != originatingSession || _coreId != originatingCore ||
        _transportProbeGeneration != probeGeneration ||
        _state == 'STOPPED' || _state == 'DISCONNECTED' || _state == 'FAILED') {
      throw StateError('Transport probe completed after its originating session ended, changed, or was superseded.');
    }
    // Snapshot time is completion time; report.observedAt remains the start of
    // the bounded probe window. Ordinary live-counter updates during probing
    // must not discard an otherwise valid endpoint observation.
    _lastTransport = report;
    _publish(DateTime.now());
    return report;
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
    _transportProbeGeneration++;
    _state = 'STOPPED';
    _traffic.reset();
    _lastTraffic = null;
    _lastEvidence = null;
    _lastEvidenceObservedAt = null;
    _lastQuality = null;
    _lastTransport = null;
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
      transport: _lastTransport,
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
    _transportProbeGeneration++;
    _sessionId = '';
    _coreId = '';
    _state = 'STOPPED';
    _sequence = 0;
    _lastTraffic = null;
    _lastEvidence = null;
    _lastEvidenceObservedAt = null;
    _lastQuality = null;
    _lastTransport = null;
    _history.clear();
    _traffic.reset();
  }
}
