import 'dart:async';
import 'king_auto_switch.dart';
import 'king_capability_registry.dart';

enum KingEngineDomain { unified, trafficIntelligence, protocolTransport, networkIntelligence, smartConnection, configurationSource, scannerDiscovery, recoveryResource, verificationDiagnostics }
enum KingNetworkPolicy { netMelli, globalInternet }
enum KingConnectionCategory { vpn, proxy, protocol, provider, country, personalServer, onlineSource, offlineSource, applicationMode }
enum KingSourceKind { online, offline, personalServer, personalFolder }
enum KingNetworkVerdict { domesticAvailable, internationalAvailable, partiallyRestricted, uncertain, offline }
enum KingScanPhase { centralOrchestration, networkDetection, domesticInternationalReachability, dnsIntelligence, ipDiscovery, natCdnIntelligence, tcpPortIntelligence, udpPortIntelligence, sniIntelligence, tlsAlpnIntelligence, camouflageDiscovery, protocolTransportIntelligence, bgpIntelligence, ospfIntelligence, bfdIntelligence, configurationTransformation, realTransportVerification, adaptiveRecovery, netMelliResourcePool }
enum KingEvidenceState { discovered, pendingVerification, verified, degraded, temporarilyFailed, recoveryPending, recovered, rejected }
enum KingCamouflagePoint { discoveryFingerprint, configurationTransformation, verificationAdaptiveRecovery }
enum KingEventKind { scanStarted, phaseStarted, phaseCompleted, phaseFailed, profileSelected, profileApplied, profileRolledBack, resourceDeferred, resourceStored, recoveryStarted, recoveryCompleted, scanCancelled, scanCompleted, diagnostic }

class KingNetworkEvent {
  const KingNetworkEvent({required this.kind, required this.at, required this.sessionId, this.phase, this.detail = '', this.payload = const {}});
  final KingEventKind kind;
  final DateTime at;
  final String sessionId;
  final KingScanPhase? phase;
  final String detail;
  final Map<String, Object?> payload;
}

class KingNetworkEventBus {
  final StreamController<KingNetworkEvent> _stream = StreamController<KingNetworkEvent>.broadcast(sync: true);
  Stream<KingNetworkEvent> get events => _stream.stream;
  void emit(KingNetworkEvent event) { if (!_stream.isClosed) _stream.add(event); }
  Future<void> close() => _stream.close();
}

class KingCancellationToken {
  bool _cancelled = false;
  String _reason = '';
  bool get isCancelled => _cancelled;
  String get reason => _reason;
  void cancel([String reason = 'Cancelled']) { _cancelled = true; _reason = reason; }
  void throwIfCancelled() { if (_cancelled) throw StateError(_reason); }
}

class KingResourceSnapshot {
  const KingResourceSnapshot({this.memoryBytes = 0, this.cpuUnits = 0, this.metered = false, this.batterySaver = false});
  final int memoryBytes;
  final int cpuUnits;
  final bool metered;
  final bool batterySaver;
}

class KingResourceBudget {
  const KingResourceBudget({this.maxQueued = 256, this.maxMemoryBytes = 96 * 1024 * 1024, this.maxCpuUnits = 100, this.allowMetered = true, this.allowBatterySaver = false});
  final int maxQueued;
  final int maxMemoryBytes;
  final int maxCpuUnits;
  final bool allowMetered;
  final bool allowBatterySaver;
}

class KingCentralExecutionResourceManager {
  KingCentralExecutionResourceManager({this.budget = const KingResourceBudget(), this.snapshot = const KingResourceSnapshot()});
  final KingResourceBudget budget;
  KingResourceSnapshot snapshot;
  final List<_Task<dynamic>> _queue = [];
  final Map<String, Future<Object?>> _inFlight = {};
  bool _draining = false;
  bool _closed = false;
  int _sequence = 0;
  int get queuedCount => _queue.length;
  bool get canRunHeavyWork => !_closed && snapshot.memoryBytes < budget.maxMemoryBytes && snapshot.cpuUnits < budget.maxCpuUnits && (!snapshot.metered || budget.allowMetered) && (!snapshot.batterySaver || budget.allowBatterySaver);

  Future<T> submit<T>({required String key, required Future<T> Function() task, int priority = 100, KingCancellationToken? cancellation, bool heavy = false}) {
    if (_closed) return Future<T>.error(StateError('Central manager closed'));
    final old = _inFlight[key];
    if (old != null) return old.then((v) => v as T);
    if (_queue.length >= budget.maxQueued) return Future<T>.error(StateError('Central queue full'));
    if (heavy && !canRunHeavyWork) return Future<T>.error(StateError('Resource budget deferred work'));
    final c = Completer<T>();
    _queue.add(_Task<T>(key, priority, _sequence++, task, c, cancellation));
    final shared = c.future.then<Object?>((v) => v);
    _inFlight[key] = shared;
    unawaited(shared.catchError((Object _) => null));
    _queue.sort((a,b) => a.priority != b.priority ? a.priority.compareTo(b.priority) : a.sequence.compareTo(b.sequence));
    unawaited(_drain());
    return c.future;
  }

  Future<void> _drain() async {
    if (_draining || _closed) return;
    _draining = true;
    try {
      while (_queue.isNotEmpty && !_closed) {
        final t = _queue.removeAt(0);
        try { t.cancellation?.throwIfCancelled(); t.complete(await t.run()); }
        catch (e, st) { t.fail(e, st); }
        finally { _inFlight.remove(t.key); }
      }
    } finally { _draining = false; if (_queue.isNotEmpty && !_closed) unawaited(_drain()); }
  }

  void cancelQueued([String reason = 'Queue cancelled']) {
    for (final t in _queue) { t.cancellation?.cancel(reason); t.fail(StateError(reason), StackTrace.current); _inFlight.remove(t.key); }
    _queue.clear();
  }
  Future<void> close() async { _closed = true; cancelQueued('Central manager closed'); }
}

class _Task<T> {
  _Task(this.key, this.priority, this.sequence, this.run, this.completer, this.cancellation);
  final String key;
  final int priority;
  final int sequence;
  final Future<T> Function() run;
  final Completer<T> completer;
  final KingCancellationToken? cancellation;
  void complete(Object? value) { if (!completer.isCompleted) completer.complete(value as T); }
  void fail(Object error, StackTrace stack) { if (!completer.isCompleted) completer.completeError(error, stack); }
}

class KingScanPolicy {
  const KingScanPolicy({required this.networkPolicy, required this.category, required this.sourceKind, required this.modeId, this.protocolId, this.providerId, this.countryCode});
  final KingNetworkPolicy networkPolicy;
  final KingConnectionCategory category;
  final KingSourceKind sourceKind;
  final String modeId;
  final String? protocolId;
  final String? providerId;
  final String? countryCode;
  String get identity => [networkPolicy.name, category.name, sourceKind.name, modeId, protocolId ?? '', providerId ?? '', countryCode ?? ''].join(':');
}

class KingPhaseEvidence {
  const KingPhaseEvidence({required this.phase, required this.state, required this.observedAt, this.sourceId, this.detail = '', this.latency = Duration.zero, this.packetLossPercent, this.downloadBytesPerSecond, this.uploadBytesPerSecond, this.realTrafficVerified = false, this.confidence = 0, this.metadata = const {}});
  final KingScanPhase phase;
  final KingEvidenceState state;
  final DateTime observedAt;
  final String? sourceId;
  final String detail;
  final Duration latency;
  final double? packetLossPercent;
  final double? downloadBytesPerSecond;
  final double? uploadBytesPerSecond;
  final bool realTrafficVerified;
  final double confidence;
  final Map<String, Object?> metadata;
}

class KingNetMelliReachability {
  const KingNetMelliReachability({required this.domesticSuccesses, required this.domesticAttempts, required this.internationalSuccesses, required this.internationalAttempts, required this.httpsDataTransferObserved});
  final int domesticSuccesses, domesticAttempts, internationalSuccesses, internationalAttempts;
  final bool httpsDataTransferObserved;
  double get domesticRatio => domesticAttempts == 0 ? 0 : domesticSuccesses / domesticAttempts;
  double get internationalRatio => internationalAttempts == 0 ? 0 : internationalSuccesses / internationalAttempts;
  KingNetworkVerdict get verdict {
    if (domesticAttempts == 0 && internationalAttempts == 0) return KingNetworkVerdict.uncertain;
    if (domesticSuccesses == 0 && internationalSuccesses == 0) return KingNetworkVerdict.offline;
    if (domesticAttempts >= 2 && internationalAttempts >= 2 && domesticSuccesses > 0 && internationalSuccesses == 0) return KingNetworkVerdict.partiallyRestricted;
    if (internationalSuccesses > 0 && httpsDataTransferObserved) return KingNetworkVerdict.internationalAvailable;
    if (domesticSuccesses > 0 && internationalSuccesses == 0) return KingNetworkVerdict.uncertain;
    return domesticSuccesses > 0 ? KingNetworkVerdict.domesticAvailable : KingNetworkVerdict.uncertain;
  }
  double get confidence {
    final n = domesticAttempts + internationalAttempts;
    if (n == 0) return 0;
    final success = domesticSuccesses + internationalSuccesses;
    return (((success / n) * .55 + (domesticRatio - internationalRatio).abs() * .3 + (n / 6).clamp(0.0, 1.0) * .15) * (httpsDataTransferObserved ? 1 : .75)).toDouble();
  }
}

class KingGlobalPerformance {
  const KingGlobalPerformance({required this.downloadBytesPerSecond, required this.uploadBytesPerSecond, required this.latency, required this.packetLossPercent, required this.stability, required this.ipv4Healthy, required this.ipv6Healthy, required this.dnsHealthy, required this.transportReliable, required this.realTrafficVerified});
  final double downloadBytesPerSecond, uploadBytesPerSecond, packetLossPercent, stability;
  final Duration latency;
  final bool ipv4Healthy, ipv6Healthy, dnsHealthy, transportReliable, realTrafficVerified;
  double get score {
    final throughput = (downloadBytesPerSecond / (20 * 1024 * 1024)).clamp(0.0, 1.0) * .38 + (uploadBytesPerSecond / (8 * 1024 * 1024)).clamp(0.0, 1.0) * .17;
    final latencyScore = (1 - latency.inMilliseconds / 1200).clamp(0.0, 1.0) * .12;
    final lossScore = (1 - packetLossPercent / 30).clamp(0.0, 1.0) * .1;
    final stable = stability.clamp(0.0, 1.0) * .1;
    final compat = ((ipv4Healthy ? 1 : 0) + (ipv6Healthy ? 1 : 0) + (dnsHealthy ? 1 : 0) + (transportReliable ? 1 : 0)) / 4 * .13;
    return ((throughput + latencyScore + lossScore + stable + compat) * (realTrafficVerified ? 1 : .35)).toDouble();
  }
}

class KingNetworkResourceRecord {
  const KingNetworkResourceRecord({required this.id, required this.kind, required this.state, required this.firstSeenAt, required this.lastTestedAt, required this.policyIdentity, this.latency, this.packetLossPercent, this.realTrafficVerified = false, this.confidence = 0, this.consecutiveIndependentFailures = 0, this.history = const []});
  final String id, kind, policyIdentity;
  final KingEvidenceState state;
  final DateTime firstSeenAt, lastTestedAt;
  final Duration? latency;
  final double? packetLossPercent, confidence;
  final bool realTrafficVerified;
  final int consecutiveIndependentFailures;
  final List<KingPhaseEvidence> history;
  bool get eligibleForDeletion => state == KingEvidenceState.rejected && consecutiveIndependentFailures >= 3;
  KingNetworkResourceRecord append(KingPhaseEvidence e) => KingNetworkResourceRecord(
    id:id, kind:kind, state:e.state, firstSeenAt:firstSeenAt, lastTestedAt:e.observedAt, policyIdentity:policyIdentity,
    latency:e.latency, packetLossPercent:e.packetLossPercent, realTrafficVerified:e.realTrafficVerified, confidence:e.confidence,
    consecutiveIndependentFailures:e.state == KingEvidenceState.temporarilyFailed ? consecutiveIndependentFailures + 1 : (e.state == KingEvidenceState.verified || e.state == KingEvidenceState.recovered ? 0 : consecutiveIndependentFailures),
    history:List.unmodifiable([...history,e]));
}

class KingCamouflageProfile {
  const KingCamouflageProfile({required this.id, required this.version, required this.values, required this.compatibilityEvidence, this.parentProfileId});
  final String id;
  final int version;
  final Map<String,Object?> values;
  final List<String> compatibilityEvidence;
  final String? parentProfileId;
}

class KingCamouflageDecision {
  const KingCamouflageDecision({required this.point, required this.accepted, required this.detail, this.profile});
  final KingCamouflagePoint point;
  final bool accepted;
  final String detail;
  final KingCamouflageProfile? profile;
}

abstract interface class KingCamouflagePipeline {
  Future<KingCamouflageDecision> discover(KingPhaseEvidence evidence, KingCancellationToken token);
  Future<KingCamouflageDecision> transform(KingCamouflageDecision discovery, KingCancellationToken token);
  Future<KingCamouflageDecision> verifyAndRecover(KingCamouflageDecision transformed, KingCancellationToken token);
}

class KingRoutingTelemetry {
  const KingRoutingTelemetry({required this.source, required this.authorizedInfrastructure, this.prefix, this.asPath = const [], this.metric, this.neighborState, this.linkState, this.bfdUp, this.observedAt});
  final String source;
  final bool authorizedInfrastructure;
  final String? prefix;
  final List<int> asPath;
  final int? metric;
  final String? neighborState, linkState;
  final bool? bfdUp;
  final DateTime? observedAt;
  bool get operationallyUsable => authorizedInfrastructure && observedAt != null;
}

abstract interface class KingRoutingTelemetryProvider {
  Future<List<KingRoutingTelemetry>> readBgp();
  Future<List<KingRoutingTelemetry>> readOspf();
  Future<List<KingRoutingTelemetry>> readBfd();
}

class KingPhaseContext {
  const KingPhaseContext({required this.sessionId, required this.phase, required this.policy, required this.cancellation, required this.priorEvidence, required this.resourceSnapshot});
  final String sessionId;
  final KingScanPhase phase;
  final KingScanPolicy policy;
  final KingCancellationToken cancellation;
  final List<KingPhaseEvidence> priorEvidence;
  final KingResourceSnapshot resourceSnapshot;
}

abstract interface class KingNetworkPhaseProbe {
  KingScanPhase get phase;
  int get priority;
  bool get requiresHeavyResources;
  Future<KingPhaseEvidence> execute(KingPhaseContext context);
}

class KingScanResult {
  const KingScanResult({required this.sessionId, required this.policy, required this.startedAt, required this.completedAt, required this.evidence, required this.verdict, required this.confidence, required this.cancelled, this.detail = ''});
  final String sessionId;
  final KingScanPolicy policy;
  final DateTime startedAt, completedAt;
  final List<KingPhaseEvidence> evidence;
  final KingNetworkVerdict verdict;
  final double confidence;
  final bool cancelled;
  final String detail;
  bool get hasVerifiedRealTraffic => evidence.any((e) => e.realTrafficVerified && e.state == KingEvidenceState.verified);
}

class KingUnifiedIntelligentNetworkEngine {
  KingUnifiedIntelligentNetworkEngine({required this.lifecycle, required Iterable<KingNetworkPhaseProbe> probes, KingCentralExecutionResourceManager? resourceManager, KingNetworkEventBus? eventBus, this.camouflage, this.routingTelemetry, this.capabilities})
    : resourceManager = resourceManager ?? KingCentralExecutionResourceManager(),
      eventBus = eventBus ?? KingNetworkEventBus(),
      _probes = _indexProbes(probes);

  /// Wraps the existing lifecycle owner. No second VpnService or TUN is created.
  final KingUnifiedEngine lifecycle;
  final KingCentralExecutionResourceManager resourceManager;
  final KingNetworkEventBus eventBus;
  final KingCamouflagePipeline? camouflage;
  final KingRoutingTelemetryProvider? routingTelemetry;
  final KingCapabilityRegistry? capabilities;
  final Map<KingScanPhase,KingNetworkPhaseProbe> _probes;
  final Map<String,KingNetworkResourceRecord> _pool = {};
  final Map<String,KingScanResult> _completed = {};
  KingCancellationToken? _active;
  bool _disposed = false;

  static Map<KingScanPhase,KingNetworkPhaseProbe> _indexProbes(Iterable<KingNetworkPhaseProbe> probes) {
    final result = <KingScanPhase,KingNetworkPhaseProbe>{};
    for (final p in probes) {
      if (result.containsKey(p.phase)) throw ArgumentError('Duplicate central phase probe: ' + p.phase.name);
      result[p.phase] = p;
    }
    return result;
  }

  int get lifecycleOwnerCount => lifecycle.lifecycleOwnerCount;
  int get registeredProbeCount => _probes.length;
  int get resourcePoolSize => _pool.length;
  Iterable<KingNetworkResourceRecord> get resources => List.unmodifiable(_pool.values);
  void updateResourceSnapshot(KingResourceSnapshot value) { resourceManager.snapshot = value; }
  double scoreGlobal(KingGlobalPerformance value) => value.score;

  Future<KingScanResult> scan({required String sessionId, required KingScanPolicy policy, KingCancellationToken? cancellation}) async {
    if (_disposed) throw StateError('Engine disposed');
    final cached = _completed[sessionId];
    if (cached != null) return cached;
    final token = cancellation ?? KingCancellationToken();
    _active?.cancel('Superseded by newer scan');
    _active = token;
    final started = DateTime.now();
    final evidence = <KingPhaseEvidence>[];
    eventBus.emit(KingNetworkEvent(kind:KingEventKind.scanStarted,at:started,sessionId:sessionId,detail:policy.identity));
    var cancelled = false;
    var detail = '';
    for (final phase in KingScanPhase.values) {
      if (token.isCancelled) { cancelled = true; detail = token.reason; break; }
      final probe = _probes[phase];
      if (probe == null || phase == KingScanPhase.centralOrchestration) continue;
      try {
        final item = await resourceManager.submit<KingPhaseEvidence>(
          key:sessionId + ':' + phase.name, priority:probe.priority, cancellation:token, heavy:probe.requiresHeavyResources,
          task:() async {
            token.throwIfCancelled();
            eventBus.emit(KingNetworkEvent(kind:KingEventKind.phaseStarted,at:DateTime.now(),sessionId:sessionId,phase:phase));
            final result = await probe.execute(KingPhaseContext(sessionId:sessionId,phase:phase,policy:policy,cancellation:token,priorEvidence:List.unmodifiable(evidence),resourceSnapshot:resourceManager.snapshot));
            token.throwIfCancelled();
            if (result.phase != phase) throw StateError('Probe returned wrong phase');
            return result;
          });
        evidence.add(item);
        eventBus.emit(KingNetworkEvent(kind:KingEventKind.phaseCompleted,at:DateTime.now(),sessionId:sessionId,phase:phase,detail:item.detail,payload:{'state':item.state.name,'confidence':item.confidence,'realTrafficVerified':item.realTrafficVerified}));
        if (phase == KingScanPhase.camouflageDiscovery && camouflage != null && item.state != KingEvidenceState.rejected) await _runCamouflage(sessionId,item,token);
        if (phase == KingScanPhase.bgpIntelligence || phase == KingScanPhase.ospfIntelligence || phase == KingScanPhase.bfdIntelligence) await _readRoutingTelemetry(sessionId,phase,token);
        if (phase == KingScanPhase.netMelliResourcePool) _store(policy,evidence,sessionId);
      } catch (error) {
        if (token.isCancelled) { cancelled = true; detail = token.reason; break; }
        eventBus.emit(KingNetworkEvent(kind:KingEventKind.phaseFailed,at:DateTime.now(),sessionId:sessionId,phase:phase,detail:error.toString()));
      }
    }
    KingNetMelliReachability? reach;
    for (final item in evidence) {
      final candidate = item.metadata['reachability'];
      if (candidate is KingNetMelliReachability) { reach = candidate; break; }
    }
    final verdict = reach?.verdict ?? KingNetworkVerdict.uncertain;
    final confidence = reach?.confidence ?? (evidence.isEmpty ? 0 : evidence.map((e)=>e.confidence).reduce((a,b)=>a+b)/evidence.length);
    final result = KingScanResult(sessionId:sessionId,policy:policy,startedAt:started,completedAt:DateTime.now(),evidence:List.unmodifiable(evidence),verdict:verdict,confidence:confidence,cancelled:cancelled,detail:detail);
    if (!cancelled) _completed[sessionId] = result;
    eventBus.emit(KingNetworkEvent(kind:cancelled?KingEventKind.scanCancelled:KingEventKind.scanCompleted,at:DateTime.now(),sessionId:sessionId,detail:detail,payload:{'verdict':verdict.name,'confidence':confidence,'realTrafficVerified':result.hasVerifiedRealTraffic}));
    if (identical(_active,token)) _active = null;
    return result;
  }

  Future<void> _runCamouflage(String session, KingPhaseEvidence evidence, KingCancellationToken token) async {
    final d = await camouflage!.discover(evidence,token); _emitCamouflage(session,d);
    if (!d.accepted) return;
    token.throwIfCancelled();
    final t = await camouflage!.transform(d,token); _emitCamouflage(session,t);
    if (!t.accepted) return;
    token.throwIfCancelled();
    final v = await camouflage!.verifyAndRecover(t,token); _emitCamouflage(session,v);
  }

  void _emitCamouflage(String session, KingCamouflageDecision d) {
    final kind = d.point == KingCamouflagePoint.verificationAdaptiveRecovery && !d.accepted ? KingEventKind.profileRolledBack : d.point == KingCamouflagePoint.configurationTransformation ? KingEventKind.profileApplied : KingEventKind.profileSelected;
    eventBus.emit(KingNetworkEvent(kind:kind,at:DateTime.now(),sessionId:session,detail:d.detail,payload:{'point':d.point.name,'accepted':d.accepted,'profile':d.profile?.id,'version':d.profile?.version}));
  }

  Future<void> _readRoutingTelemetry(String session, KingScanPhase phase, KingCancellationToken token) async {
    final provider = routingTelemetry; if (provider == null) return;
    token.throwIfCancelled();
    final values = phase == KingScanPhase.bgpIntelligence ? await provider.readBgp() : phase == KingScanPhase.ospfIntelligence ? await provider.readOspf() : await provider.readBfd();
    final authorized = values.where((e)=>e.operationallyUsable).length;
    eventBus.emit(KingNetworkEvent(kind:KingEventKind.diagnostic,at:DateTime.now(),sessionId:session,phase:phase,detail:authorized.toString() + ' authorized read-only telemetry records; carrier route control is not implied',payload:{'records':values.length,'authorized':authorized}));
  }

  void _store(KingScanPolicy policy,List<KingPhaseEvidence> evidence,String session) {
    for (final e in evidence) {
      final id=e.sourceId; if(id==null || id.trim().isEmpty) continue;
      final old=_pool[id] ?? KingNetworkResourceRecord(id:id,kind:e.phase.name,state:KingEvidenceState.discovered,firstSeenAt:e.observedAt,lastTestedAt:e.observedAt,policyIdentity:policy.identity);
      _pool[id]=old.append(e);
      eventBus.emit(KingNetworkEvent(kind:KingEventKind.resourceStored,at:DateTime.now(),sessionId:session,phase:e.phase,detail:id));
    }
  }

  List<KingNetworkResourceRecord> rankedResources(KingNetworkPolicy policy) {
    final list=_pool.values.toList();
    list.sort((a,b) {
      if(policy==KingNetworkPolicy.netMelli) { final c=(b.confidence??0).compareTo(a.confidence??0); if(c!=0)return c; }
      final traffic=(b.realTrafficVerified?1:0).compareTo(a.realTrafficVerified?1:0);
      if(traffic!=0)return traffic;
      return (a.latency?.inMilliseconds??1<<30).compareTo(b.latency?.inMilliseconds??1<<30);
    });
    return List.unmodifiable(list);
  }
  bool mayDeleteResource(String id) => _pool[id]?.eligibleForDeletion ?? false;
  void cancelActiveScan([String reason='Cancelled by owner']) { _active?.cancel(reason); resourceManager.cancelQueued(reason); }
  Future<void> dispose() async { if(_disposed)return; _disposed=true; cancelActiveScan('Engine disposed'); await resourceManager.close(); await eventBus.close(); }
}
