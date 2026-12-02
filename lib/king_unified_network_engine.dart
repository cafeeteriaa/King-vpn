import 'dart:async';
import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'prefs_store.dart';
import 'king_capability_registry.dart';

enum KingNetworkPolicy { netMelli, globalInternet }
enum KingDetectedNetworkState { domesticOnly, globalOnly, dualReachable, partiallyRestricted, offline, uncertain }
enum KingNetworkPhase {
  centralOrchestration, networkDetection, domesticGlobalReachability, dnsIntelligence,
  ipDiscovery, natCdnIntelligence, tcpPortIntelligence, udpPortIntelligence,
  sniIntelligence, tlsAlpnIntelligence, camouflageDiscovery, protocolTransportIntelligence,
  bgpIntelligence, ospfIntelligence, bfdIntelligence, configurationTransformation,
  realTransportVerification, adaptiveRecovery, resourcePoolMaintenance,
}
enum KingNetworkEngineDomain {
  unified, trafficIntelligence, protocolTransport, networkIntelligence,
  smartConnection, configurationSource, scannerDiscovery, recoveryResource,
  verificationDiagnostics,
}
extension KingNetworkPhaseDomain on KingNetworkPhase {
  KingNetworkEngineDomain get domain => switch (this) {
    KingNetworkPhase.centralOrchestration => KingNetworkEngineDomain.unified,
    KingNetworkPhase.networkDetection ||
    KingNetworkPhase.domesticGlobalReachability => KingNetworkEngineDomain.smartConnection,
    KingNetworkPhase.dnsIntelligence ||
    KingNetworkPhase.natCdnIntelligence ||
    KingNetworkPhase.bgpIntelligence ||
    KingNetworkPhase.ospfIntelligence ||
    KingNetworkPhase.bfdIntelligence => KingNetworkEngineDomain.networkIntelligence,
    KingNetworkPhase.ipDiscovery => KingNetworkEngineDomain.scannerDiscovery,
    KingNetworkPhase.tcpPortIntelligence ||
    KingNetworkPhase.udpPortIntelligence ||
    KingNetworkPhase.protocolTransportIntelligence => KingNetworkEngineDomain.protocolTransport,
    KingNetworkPhase.sniIntelligence ||
    KingNetworkPhase.tlsAlpnIntelligence ||
    KingNetworkPhase.camouflageDiscovery => KingNetworkEngineDomain.trafficIntelligence,
    KingNetworkPhase.configurationTransformation => KingNetworkEngineDomain.configurationSource,
    KingNetworkPhase.realTransportVerification => KingNetworkEngineDomain.verificationDiagnostics,
    KingNetworkPhase.adaptiveRecovery ||
    KingNetworkPhase.resourcePoolMaintenance => KingNetworkEngineDomain.recoveryResource,
  };
}
enum KingCamouflageStage { discovery, transformation, verificationRecovery }
enum KingNetworkPhaseStatus { completed, partial, unavailable, skipped, failed }
enum KingNetworkRunStatus { completed, partial, cancelled, failed }
enum KingNetworkResourceState { discovered, pendingVerification, verified, degraded, temporarilyFailed, recoveryPending, recovered, rejected }
enum KingNetworkResourceKind { vpnEndpoint, proxyEndpoint, dnsResolver, ipEndpoint, sniProfile, transportProfile, configurationProfile, routeObservation }
enum KingConnectionScope { vpn, proxy, protocol, provider, country, personalServer, onlineSource, offlineSource, customMode }

extension KingNetworkPhaseMetadata on KingNetworkPhase {
  String get id => switch (this) {
    KingNetworkPhase.centralOrchestration => 'orchestration',
    KingNetworkPhase.networkDetection => 'network-detection',
    KingNetworkPhase.domesticGlobalReachability => 'reachability',
    KingNetworkPhase.dnsIntelligence => 'dns',
    KingNetworkPhase.ipDiscovery => 'ip',
    KingNetworkPhase.natCdnIntelligence => 'nat-cdn',
    KingNetworkPhase.tcpPortIntelligence => 'tcp',
    KingNetworkPhase.udpPortIntelligence => 'udp',
    KingNetworkPhase.sniIntelligence => 'sni',
    KingNetworkPhase.tlsAlpnIntelligence => 'tls-alpn',
    KingNetworkPhase.camouflageDiscovery => 'camouflage-discovery',
    KingNetworkPhase.protocolTransportIntelligence => 'protocol-transport',
    KingNetworkPhase.bgpIntelligence => 'bgp',
    KingNetworkPhase.ospfIntelligence => 'ospf',
    KingNetworkPhase.bfdIntelligence => 'bfd',
    KingNetworkPhase.configurationTransformation => 'configuration-transform',
    KingNetworkPhase.realTransportVerification => 'real-transport-verification',
    KingNetworkPhase.adaptiveRecovery => 'adaptive-recovery',
    KingNetworkPhase.resourcePoolMaintenance => 'resource-pool',
  };
  KingCamouflageStage? get camouflageStage => switch (this) {
    KingNetworkPhase.camouflageDiscovery => KingCamouflageStage.discovery,
    KingNetworkPhase.configurationTransformation => KingCamouflageStage.transformation,
    KingNetworkPhase.adaptiveRecovery => KingCamouflageStage.verificationRecovery,
    _ => null,
  };
}

class KingNetworkReachabilityEvidence {
  const KingNetworkReachabilityEvidence({
    this.domesticSuccesses = 0, this.domesticSamples = 0, this.globalSuccesses = 0,
    this.globalSamples = 0, this.domesticTlsTrafficVerified = false,
    this.globalTlsTrafficVerified = false, this.domesticDnsHealthy = false,
    this.globalDnsHealthy = false,
  });
  final int domesticSuccesses, domesticSamples, globalSuccesses, globalSamples;
  final bool domesticTlsTrafficVerified, globalTlsTrafficVerified, domesticDnsHealthy, globalDnsHealthy;
  double get domesticRatio => domesticSamples <= 0 ? 0 : domesticSuccesses / domesticSamples;
  double get globalRatio => globalSamples <= 0 ? 0 : globalSuccesses / globalSamples;
  double get confidence {
    final count = domesticSamples + globalSamples;
    if (count == 0) return 0;
    final sampleFactor = (count / 8).clamp(0.0, 1.0);
    final corroboration = [
      domesticTlsTrafficVerified || globalTlsTrafficVerified,
      domesticDnsHealthy || globalDnsHealthy,
      domesticSamples >= 2 && globalSamples >= 2,
    ].where((v) => v).length / 3;
    return (sampleFactor * 0.55 + corroboration * 0.45).clamp(0.0, 1.0).toDouble();
  }
  KingDetectedNetworkState get state {
    if (domesticSamples == 0 && globalSamples == 0) return KingDetectedNetworkState.uncertain;
    final domestic = domesticSuccesses > 0, global = globalSuccesses > 0;
    if (!domestic && !global) return KingDetectedNetworkState.offline;
    if (domestic && global) {
      return domesticRatio < 0.5 || globalRatio < 0.5
          ? KingDetectedNetworkState.partiallyRestricted : KingDetectedNetworkState.dualReachable;
    }
    if (domestic) return KingDetectedNetworkState.domesticOnly;
    if (global) return KingDetectedNetworkState.globalOnly;
    return KingDetectedNetworkState.uncertain;
  }
}
class KingNetworkPolicyResolver {
  const KingNetworkPolicyResolver({this.minimumSamplesPerSide = 2, this.minimumConfidence = 0.45});
  final int minimumSamplesPerSide;
  final double minimumConfidence;
  KingNetworkPolicy? resolve(KingNetworkReachabilityEvidence e, {KingNetworkPolicy? explicitPreference}) {
    if (explicitPreference != null) return explicitPreference;
    if (e.confidence < minimumConfidence) return null;
    switch (e.state) {
      case KingDetectedNetworkState.domesticOnly:
        return e.domesticSamples >= minimumSamplesPerSide && e.domesticTlsTrafficVerified ? KingNetworkPolicy.netMelli : null;
      case KingDetectedNetworkState.globalOnly:
      case KingDetectedNetworkState.dualReachable:
        return e.globalSamples >= minimumSamplesPerSide && e.globalTlsTrafficVerified ? KingNetworkPolicy.globalInternet : null;
      case KingDetectedNetworkState.partiallyRestricted:
        // Require independent evidence from both sides before policy selection.
        if (e.domesticSamples < minimumSamplesPerSide ||
            e.globalSamples < minimumSamplesPerSide) {
          return null;
        }
        if (e.globalTlsTrafficVerified) return KingNetworkPolicy.globalInternet;
        if (e.domesticTlsTrafficVerified) return KingNetworkPolicy.netMelli;
        return null;
      case KingDetectedNetworkState.offline:
      case KingDetectedNetworkState.uncertain:
        return null;
    }
  }
}

class KingConnectionProfile {
  const KingConnectionProfile({required this.id, required this.scope, this.protocolId, this.providerId, this.countryCode, this.sourceId});
  final String id;
  final KingConnectionScope scope;
  final String? protocolId, providerId, countryCode, sourceId;
}
class KingNetworkRunRequest {
  const KingNetworkRunRequest({
    required this.profile, required this.policy, required this.networkFingerprint,
    this.priority = 50, this.noRepeatCooldown = const Duration(minutes: 5),
    this.allowAuthorizedRoutingTelemetry = true, this.tunnelDownConfirmed = false,
    this.phases,
  });
  final KingConnectionProfile profile;
  final KingNetworkPolicy policy;
  final String networkFingerprint;
  final int priority;
  final Duration noRepeatCooldown;
  final bool allowAuthorizedRoutingTelemetry;
  final bool tunnelDownConfirmed;
  final Set<KingNetworkPhase>? phases;
  String get identity {
    final phaseIdentity = phases == null
        ? '*'
        : (phases!.map((phase) => phase.id).toList()..sort()).join(',');
    return [
      profile.scope.name,
      profile.id,
      policy.name,
      networkFingerprint,
      profile.protocolId ?? '',
      profile.providerId ?? '',
      profile.countryCode ?? '',
      profile.sourceId ?? '',
      phaseIdentity,
    ].join(':');
  }
}
class KingNetworkCancellationToken {
  bool _cancelled = false;
  String? reason;
  bool get isCancelled => _cancelled;
  void cancel([String reason = 'cancelled']) { _cancelled = true; this.reason = reason; }
  void throwIfCancelled() { if (_cancelled) throw StateError(reason ?? 'cancelled'); }
}
class KingNetworkEvidence {
  const KingNetworkEvidence({
    this.observedAt, this.networkType, this.latencyMs, this.packetLossRatio,
    this.downloadMbps, this.uploadMbps, this.throughputMbps, this.stabilityRatio,
    this.ipv4Available, this.ipv6Available, this.dnsHealthy, this.realTrafficVerified = false,
    this.confidence = 0, this.failureCode, this.testReference, this.metadata = const <String, Object?>{},
  });
  final DateTime? observedAt;
  final String? networkType;
  final double? latencyMs, packetLossRatio, downloadMbps, uploadMbps, throughputMbps, stabilityRatio;
  final bool? ipv4Available, ipv6Available, dnsHealthy;
  final bool realTrafficVerified;
  final double confidence;
  final String? failureCode, testReference;
  final Map<String, Object?> metadata;
}
class KingNetworkPhaseResult {
  const KingNetworkPhaseResult({
    required this.phase, required this.status, this.evidence = const KingNetworkEvidence(),
    this.committedCursor, this.failureReason, this.detail = '',
  });
  final KingNetworkPhase phase;
  final KingNetworkPhaseStatus status;
  final KingNetworkEvidence evidence;
  final String? committedCursor, failureReason;
  final String detail;
}
class KingNetworkPhaseContext {
  const KingNetworkPhaseContext({
    required this.request, required this.phase, required this.cancellation,
    required this.previousResults, this.cursor,
  });
  final KingNetworkRunRequest request;
  final KingNetworkPhase phase;
  final KingNetworkCancellationToken cancellation;
  final Map<KingNetworkPhase, KingNetworkPhaseResult> previousResults;
  final String? cursor;
}
abstract interface class KingNetworkPhaseAdapter {
  KingNetworkPhase get phase;
  Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context);
}

class KingDiscoveredIp {
  const KingDiscoveredIp({required this.address, required this.ipv6});
  final String address;
  final bool ipv6;
}

abstract interface class KingIpAddressResolver {
  Future<List<KingDiscoveredIp>> resolve(String hostname);
}

/// Bounded, allowlist-only IP discovery. It performs DNS resolution for
/// explicitly configured service domains; it never sweeps arbitrary ranges.
class KingIpDiscoveryPhaseAdapter implements KingNetworkPhaseAdapter {
  const KingIpDiscoveryPhaseAdapter({
    required this.resolver,
    required this.allowedHosts,
    this.perHostTimeout = const Duration(seconds: 4),
  });

  final KingIpAddressResolver resolver;
  final List<String> allowedHosts;
  final Duration perHostTimeout;

  @override
  KingNetworkPhase get phase => KingNetworkPhase.ipDiscovery;

  bool _validAddress(KingDiscoveredIp value) {
    final address = value.address.trim();
    if (address.isEmpty || address != value.address) return false;
    return value.ipv6
        ? RegExp(r'^[0-9a-fA-F:.%]+abstract interface class KingNetworkCheckpointStore {
  Future<String?> readCursor(String identity, KingNetworkPhase phase);
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor);
}
class KingMemoryCheckpointStore implements KingNetworkCheckpointStore {
  final Map<String, String> _cursors = {};
  String _key(String identity, KingNetworkPhase phase) => identity + ':' + phase.id;
  @override Future<String?> readCursor(String identity, KingNetworkPhase phase) async => _cursors[_key(identity, phase)];
  @override Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async { _cursors[_key(identity, phase)] = cursor; }
}
class KingSharedPreferencesCheckpointStore implements KingNetworkCheckpointStore {
  static const String _prefix = 'king_unified_network_cursor_v1_';
  String _key(String identity, KingNetworkPhase phase) {
    final digest = sha256.convert(utf8.encode(identity)).toString();
    return _prefix + digest + '_' + phase.id;
  }
  @override
  Future<String?> readCursor(String identity, KingNetworkPhase phase) async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_key(identity, phase));
  }
  @override
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_key(identity, phase), cursor);
  }
}

abstract class _KingQueuedTask {
  String? get dedupeKey;
  int get priority;
  int get sequence;
  Future<void> execute();
}
class _KingTypedQueuedTask<T> implements _KingQueuedTask {
  _KingTypedQueuedTask({required this.priority, required this.sequence, required this.action, required this.completer, this.dedupeKey});
  @override final String? dedupeKey;
  @override final int priority;
  @override final int sequence;
  final Future<T> Function() action;
  final Completer<T> completer;
  @override Future<void> execute() async {
    try { completer.complete(await action()); }
    catch (error, stack) { completer.completeError(error, stack); }
  }
}
/// One serial priority queue. Lower values run first; equal priorities are FIFO.
class KingCentralExecutionResourceManager {
  final List<_KingQueuedTask> _queue = [];
  final Map<String, Future<Object?>> _inFlight = {};
  int _sequence = 0;
  bool _draining = false, _drainScheduled = false;
  int _activeTasks = 0, _maximumObservedConcurrency = 0;
  int get queuedTasks => _queue.length;
  int get activeTasks => _activeTasks;
  int get maximumObservedConcurrency => _maximumObservedConcurrency;
  Future<T> submit<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) {
    // Include the result type in the in-flight identity: a caller must never
    // receive another task's value through an unchecked generic cast.
    final flightKey = dedupeKey == null ? null : '$dedupeKey|${T.toString()}';
    if (flightKey != null) {
      final existing = _inFlight[flightKey];
      if (existing != null) return existing.then((value) => value as T);
    }
    final completer = Completer<T>();
    _queue.add(_KingTypedQueuedTask<T>(priority: priority, sequence: _sequence++, action: action, completer: completer, dedupeKey: flightKey));
    if (flightKey != null) {
      final shared = completer.future.then<Object?>((value) => value);
      _inFlight[flightKey] = shared;
      unawaited(shared.catchError((Object _) => null));
    }
    _queue.sort((a, b) { final p = a.priority.compareTo(b.priority); return p != 0 ? p : a.sequence.compareTo(b.sequence); });
    if (!_draining && !_drainScheduled) {
      _drainScheduled = true;
      scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
    }
    return completer.future;
  }
  Future<void> _drain() async {
    if (_draining) return;
    _draining = true;
    try {
      while (_queue.isNotEmpty) {
        final task = _queue.removeAt(0);
        _activeTasks = 1;
        if (_activeTasks > _maximumObservedConcurrency) _maximumObservedConcurrency = _activeTasks;
        await task.execute();
        if (task.dedupeKey != null) _inFlight.remove(task.dedupeKey);
        _activeTasks = 0;
      }
    } finally {
      _activeTasks = 0;
      _draining = false;
      if (_queue.isNotEmpty && !_drainScheduled) {
        _drainScheduled = true;
        scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
      }
    }
  }
}
class KingNetworkEvent {
  const KingNetworkEvent({required this.runIdentity, required this.phase, required this.status, required this.at, this.detail = ''});
  final String runIdentity;
  final KingNetworkPhase phase;
  final KingNetworkPhaseStatus status;
  final DateTime at;
  final String detail;
}
class KingNetworkScanResult {
  const KingNetworkScanResult({required this.request, required this.status, required this.phases, this.cancelReason});
  final KingNetworkRunRequest request;
  final KingNetworkRunStatus status;
  final Map<KingNetworkPhase, KingNetworkPhaseResult> phases;
  final String? cancelReason;
}

class KingUnifiedNetworkEngine {
  KingUnifiedNetworkEngine({
    Iterable<KingNetworkPhaseAdapter> adapters = const <KingNetworkPhaseAdapter>[],
    KingNetworkCheckpointStore? checkpointStore, KingCentralExecutionResourceManager? resourceManager,
    KingCapabilityRegistry? capabilities, DateTime Function()? clock,
  }) : checkpointStore = checkpointStore ?? KingMemoryCheckpointStore(),
       resources = resourceManager ?? KingCentralExecutionResourceManager(),
       capabilities = capabilities ?? KingCapabilityRegistry(),
       _clock = clock ?? DateTime.now {
    KingUnifiedNetworkCapabilityCatalog.installInto(this.capabilities);
    for (final adapter in adapters) {
      if (_adapters.containsKey(adapter.phase)) throw ArgumentError('Duplicate adapter for phase ' + adapter.phase.id);
      _adapters[adapter.phase] = adapter;
    }
  }
  final KingNetworkCheckpointStore checkpointStore;
  final KingCentralExecutionResourceManager resources;
  final KingCapabilityRegistry capabilities;
  final DateTime Function() _clock;
  final Map<KingNetworkPhase, KingNetworkPhaseAdapter> _adapters = {};
  final Map<String, DateTime> _lastFailureAt = {};
  final StreamController<KingNetworkEvent> _events = StreamController<KingNetworkEvent>.broadcast(sync: true);
  Stream<KingNetworkEvent> get events => _events.stream;
  int get lifecycleOwnerCount => 1;
  int get registeredPhaseAdapterCount => _adapters.length;
  Future<T> runExclusive<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) => resources.submit<T>(priority: priority, action: action, dedupeKey: dedupeKey);
  static const List<KingNetworkPhase> orderedPhases = [
    KingNetworkPhase.centralOrchestration, KingNetworkPhase.networkDetection,
    KingNetworkPhase.domesticGlobalReachability, KingNetworkPhase.dnsIntelligence,
    KingNetworkPhase.ipDiscovery, KingNetworkPhase.natCdnIntelligence,
    KingNetworkPhase.tcpPortIntelligence, KingNetworkPhase.udpPortIntelligence,
    KingNetworkPhase.sniIntelligence, KingNetworkPhase.tlsAlpnIntelligence,
    KingNetworkPhase.camouflageDiscovery, KingNetworkPhase.protocolTransportIntelligence,
    KingNetworkPhase.bgpIntelligence, KingNetworkPhase.ospfIntelligence,
    KingNetworkPhase.bfdIntelligence, KingNetworkPhase.configurationTransformation,
    KingNetworkPhase.realTransportVerification, KingNetworkPhase.adaptiveRecovery,
    KingNetworkPhase.resourcePoolMaintenance,
  ];
  Future<KingNetworkScanResult> scan(KingNetworkRunRequest request, {KingNetworkCancellationToken? cancellation}) =>
    resources.submit<KingNetworkScanResult>(
      priority: request.priority,
      // Requests with different tunnel/routing authority must never share evidence.
      // Caller-owned cancellation tokens also remain isolated from deduplicated work.
      dedupeKey: cancellation == null
          ? 'network-scan:${request.identity}:tun=${request.tunnelDownConfirmed}:route=${request.allowAuthorizedRoutingTelemetry}'
          : null,
      action: () => _scanNow(request, cancellation ?? KingNetworkCancellationToken()),
    );
  Future<KingNetworkScanResult> _scanNow(KingNetworkRunRequest request, KingNetworkCancellationToken cancellation) async {
    final results = <KingNetworkPhase, KingNetworkPhaseResult>{};
    var hadFailure = false, hadUnavailable = false;
    for (final phase in orderedPhases) {
      if (cancellation.isCancelled) {
        return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
          phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
      }
      if (phase == KingNetworkPhase.centralOrchestration) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(observedAt: _clock(), confidence: 1,
            metadata: const {'single_scheduler': true, 'single_lifecycle_owner': true}),
          detail: 'Central orchestration owns this run');
        results[phase] = result; _emit(request, result); continue;
      }
      if (request.phases != null && !request.phases!.contains(phase)) {
        final result = KingNetworkPhaseResult(
          phase: phase,
          status: KingNetworkPhaseStatus.skipped,
          detail: 'Phase not requested by this run profile',
        );
        results[phase] = result;
        _emit(request, result);
        continue;
      }
      if ((phase == KingNetworkPhase.bgpIntelligence || phase == KingNetworkPhase.ospfIntelligence || phase == KingNetworkPhase.bfdIntelligence) &&
          !request.allowAuthorizedRoutingTelemetry) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'Authorized routing telemetry was not enabled');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final adapter = _adapters[phase];
      if (adapter == null) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'No executable phase adapter is registered');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final repeatKey = request.identity + ':' + phase.id + ':' + adapter.runtimeType.toString();
      final lastFailure = _lastFailureAt[repeatKey];
      if (lastFailure != null && _clock().difference(lastFailure) < request.noRepeatCooldown) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.skipped, detail: 'Suppressed by KING-NO-REPEAT cooldown');
        results[phase] = result; _emit(request, result); continue;
      }
      try {
        cancellation.throwIfCancelled();
        final cursor = await checkpointStore.readCursor(request.identity, phase);
        final result = await adapter.execute(KingNetworkPhaseContext(request: request, phase: phase,
          cancellation: cancellation, previousResults: Map.unmodifiable(results), cursor: cursor));
        if (result.phase != phase) throw StateError('Adapter phase mismatch for ' + phase.id);
        if (result.status == KingNetworkPhaseStatus.failed) {
          hadFailure = true;
          _lastFailureAt[repeatKey] = _clock();
        } else {
          _lastFailureAt.remove(repeatKey);
          if (result.status == KingNetworkPhaseStatus.partial ||
              result.status == KingNetworkPhaseStatus.unavailable ||
              result.status == KingNetworkPhaseStatus.skipped) {
            hadUnavailable = true;
          }
        }
        if (result.committedCursor != null && result.status == KingNetworkPhaseStatus.completed) {
          await checkpointStore.commitCursor(request.identity, phase, result.committedCursor!);
        }
        results[phase] = result; _emit(request, result);
      } catch (error) {
        if (cancellation.isCancelled) {
          return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
            phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
        }
        hadFailure = true; _lastFailureAt[repeatKey] = _clock();
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.failed,
          failureReason: error.toString(), detail: 'Phase adapter failed');
        results[phase] = result; _emit(request, result);
      }
    }
    return KingNetworkScanResult(request: request,
      status: hadFailure || hadUnavailable ? KingNetworkRunStatus.partial : KingNetworkRunStatus.completed,
      phases: Map.unmodifiable(results));
  }
  void _emit(KingNetworkRunRequest request, KingNetworkPhaseResult result) {
    if (!_events.isClosed) _events.add(KingNetworkEvent(runIdentity: request.identity,
      phase: result.phase, status: result.status, at: _clock(), detail: result.detail));
  }
  Future<void> close() => _events.close();
}

class KingNetworkResourceMetrics {
  const KingNetworkResourceMetrics({
    this.availabilityRatio = 0, this.throughputMbps = 0, this.downloadMbps = 0,
    this.uploadMbps = 0, this.latencyMs = 0, this.packetLossRatio = 1,
    this.stabilityRatio = 0, this.dnsHealthRatio = 0, this.ipv4Available = false,
    this.ipv6Available = false, this.transportReliability = 0,
  });
  final double availabilityRatio, throughputMbps, downloadMbps, uploadMbps, latencyMs,
    packetLossRatio, stabilityRatio, dnsHealthRatio, transportReliability;
  final bool ipv4Available, ipv6Available;
}
class KingNetworkResourceRecord {
  const KingNetworkResourceRecord({
    required this.id, required this.kind, required this.state, required this.metrics,
    required this.lastTestAt, this.independentFailureEvidence = const <String>{},
    this.history = const <KingNetworkEvidence>[],
  });
  final String id;
  final KingNetworkResourceKind kind;
  final KingNetworkResourceState state;
  final KingNetworkResourceMetrics metrics;
  final DateTime lastTestAt;
  final Set<String> independentFailureEvidence;
  final List<KingNetworkEvidence> history;
  KingNetworkResourceRecord copyWith({
    KingNetworkResourceState? state, KingNetworkResourceMetrics? metrics, DateTime? lastTestAt,
    Set<String>? independentFailureEvidence, List<KingNetworkEvidence>? history,
  }) => KingNetworkResourceRecord(id:id, kind:kind, state:state??this.state,
    metrics:metrics??this.metrics, lastTestAt:lastTestAt??this.lastTestAt,
    independentFailureEvidence:independentFailureEvidence??this.independentFailureEvidence,
    history:history??this.history);
}
class KingNetworkResourcePool {
  final Map<String, KingNetworkResourceRecord> _records = {};
  List<KingNetworkResourceRecord> get all => List.unmodifiable(_records.values);
  void upsert(KingNetworkResourceRecord record) { _records[record.id] = record; }
  KingNetworkResourceRecord? operator [](String id) => _records[id];
  void recordFailure(String id, String independentEvidenceId) {
    final old = _records[id];
    if (old == null || independentEvidenceId.trim().isEmpty) return;
    final failures = <String>{...old.independentFailureEvidence, independentEvidenceId.trim()};
    final state = failures.length >= 3 ? KingNetworkResourceState.rejected
      : failures.length >= 2 ? KingNetworkResourceState.degraded : KingNetworkResourceState.temporarilyFailed;
    _records[id] = old.copyWith(state:state, independentFailureEvidence:Set.unmodifiable(failures));
  }
  int pruneConfirmedRejected() {
    final before = _records.length;
    _records.removeWhere((_, record) => record.state == KingNetworkResourceState.rejected && record.independentFailureEvidence.length >= 3);
    return before - _records.length;
  }
  List<KingNetworkResourceRecord> rank(KingNetworkPolicy policy) {
    final values = _records.values.toList()..sort((a,b)=>score(b.metrics,policy).compareTo(score(a.metrics,policy)));
    return List.unmodifiable(values);
  }
  static double score(KingNetworkResourceMetrics m, KingNetworkPolicy policy) {
    double unit(double v) => v.clamp(0.0,1.0).toDouble();
    double speed(double v) => v <= 0 ? 0 : v/(v+25);
    final latency = m.latencyMs <= 0 ? 0 : 1/(1+m.latencyMs/250);
    final loss = 1-unit(m.packetLossRatio);
    final families = [m.ipv4Available,m.ipv6Available].where((v)=>v).length/2;
    if (policy == KingNetworkPolicy.globalInternet) {
      return unit(speed(m.throughputMbps)*0.28 + speed(m.downloadMbps)*0.22 + speed(m.uploadMbps)*0.10 +
        latency*0.13 + loss*0.08 + unit(m.stabilityRatio)*0.08 + unit(m.dnsHealthRatio)*0.05 +
        families*0.03 + unit(m.transportReliability)*0.03);
    }
    return unit(unit(m.availabilityRatio)*0.30 + unit(m.stabilityRatio)*0.24 + loss*0.12 +
      latency*0.10 + unit(m.dnsHealthRatio)*0.10 + unit(m.transportReliability)*0.08 + families*0.06);
  }
}

enum KingRoutingProtocol { bgp, ospf, bfd }
class KingRoutingObservation {
  const KingRoutingObservation({required this.protocol, required this.observedAt, required this.fields, this.sourceId});
  final KingRoutingProtocol protocol;
  final DateTime observedAt;
  final String? sourceId;
  final Map<String, Object?> fields;
}
/// Read-only only. No router configuration or route-control operations are exposed.
abstract interface class KingAuthorizedRoutingTelemetry {
  bool get isAuthorized;
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol);
}
/// Explicit fail-closed default used until an owner-authorized router telemetry
/// provider is configured. It never probes public carrier infrastructure.
class KingUnavailableAuthorizedRoutingTelemetry implements KingAuthorizedRoutingTelemetry {
  const KingUnavailableAuthorizedRoutingTelemetry();
  @override
  bool get isAuthorized => false;
  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async => null;
}
/// Single injectable, fail-closed gateway shared by BGP, OSPF and BFD.
/// A source is accepted only when it explicitly reports authorized access;
/// authorization is re-checked before every read.
class KingRoutingTelemetryProvider implements KingAuthorizedRoutingTelemetry {
  KingRoutingTelemetryProvider([KingAuthorizedRoutingTelemetry? source]) {
    if (source != null) configure(source);
  }

  KingAuthorizedRoutingTelemetry? _source;

  void configure(KingAuthorizedRoutingTelemetry source) {
    if (!source.isAuthorized) {
      throw ArgumentError('Router telemetry source is not authorized');
    }
    _source = source;
  }

  void clear() {
    _source = null;
  }

  @override
  bool get isAuthorized => _source?.isAuthorized ?? false;

  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async {
    final source = _source;
    if (source == null || !source.isAuthorized) return null;
    final observation = await source.read(protocol);
    if (!identical(_source, source) ||
        !source.isAuthorized ||
        observation?.protocol != protocol) {
      return null;
    }
    return observation;
  }
}
class KingRoutingTelemetryAdapter implements KingNetworkPhaseAdapter {
  const KingRoutingTelemetryAdapter({required this.protocol, required this.telemetry});
  final KingRoutingProtocol protocol;
  final KingAuthorizedRoutingTelemetry telemetry;
  @override KingNetworkPhase get phase => switch (protocol) {
    KingRoutingProtocol.bgp => KingNetworkPhase.bgpIntelligence,
    KingRoutingProtocol.ospf => KingNetworkPhase.ospfIntelligence,
    KingRoutingProtocol.bfd => KingNetworkPhase.bfdIntelligence,
  };
  @override Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    if (!context.request.allowAuthorizedRoutingTelemetry || !telemetry.isAuthorized) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'No authorized router telemetry source is available');
    }
    final observation = await telemetry.read(protocol);
    if (observation == null || observation.protocol != protocol) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'Router telemetry did not provide a matching observation');
    }
    return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.completed,
      evidence:KingNetworkEvidence(observedAt:observation.observedAt,confidence:1,testReference:observation.sourceId,metadata:Map.unmodifiable(observation.fields)),
      detail:protocol.name.toUpperCase() + ' read-only telemetry received');
  }
}

class KingUnifiedNetworkCapabilityCatalog {
  static const List<KingCapabilityDescriptor> descriptors = [
    KingCapabilityDescriptor(id:'unified.phase.network_detection',name:'Unified network detection',category:'network',owner:'KING Unified Network Engine',description:'Detect underlay, address families and network changes.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.domestic_global_evidence',name:'Domestic and global reachability evidence',category:'network',owner:'KING Network Intelligence',description:'Use independent multi-destination reachability and traffic evidence.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.dns',name:'DNS intelligence',category:'dns',owner:'KING Network Intelligence',description:'Discover and validate resolvers and answers.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.ip',name:'IP discovery',category:'discovery',owner:'KING Scanner & Discovery',description:'Discover permitted IPv4/IPv6 endpoints with durable cursors.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.nat_cdn',name:'NAT and CDN intelligence',category:'network',owner:'KING Network Intelligence',description:'Analyze reachable NAT/CDN paths and compatibility.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.tcp_udp',name:'TCP and UDP intelligence',category:'transport',owner:'KING Protocol & Transport',description:'Probe explicitly permitted service endpoints and transports.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.sni_tls_alpn',name:'SNI, TLS and ALPN intelligence',category:'tls',owner:'KING Traffic Intelligence',description:'Validate negotiated TLS identity, version and ALPN behavior.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.camouflage.discovery',name:'Camouflage discovery stage',category:'traffic',owner:'KING Traffic Intelligence',description:'Analyze observed fingerprints before profile construction.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.transformation',name:'Camouflage transformation stage',category:'traffic',owner:'KING Configuration & Traffic Transformation',description:'Build compatible supported profiles with versioning and rollback.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.verification_recovery',name:'Camouflage verification and recovery stage',category:'recovery',owner:'KING Verification & Adaptive Recovery',description:'Verify real tunnel traffic and roll back unhealthy profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.phase.protocol_transport',name:'Protocol and transport compatibility',category:'transport',owner:'KING Protocol & Transport',description:'Validate runtime compatibility before selection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.configuration',name:'Configuration transformation',category:'configuration',owner:'KING Configuration & Source',description:'Build loss-preserving profiles and retain rollback state.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.real_traffic_verification',name:'Real transport traffic verification',category:'verification',owner:'KING Verification & Diagnostics',description:'Require data-plane evidence rather than handshake-only success.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.adaptive_recovery',name:'Adaptive recovery',category:'recovery',owner:'KING Recovery & Resource',description:'Diagnose failures, retry safely and roll back bad profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.resource_pool',name:'Verified resource pool',category:'resource',owner:'KING Configuration & Source',description:'Retain resources until independent evidence confirms rejection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'routing.bgp.read_only_intelligence',name:'BGP read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted prefix, AS-path and route-change telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.ospf.read_only_intelligence',name:'OSPF read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted neighbor, link-state and metric telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.bfd.read_only_intelligence',name:'BFD read-only intelligence',category:'routing',owner:'KING Recovery & Resource',description:'Consume permitted liveness telemetry for recovery decisions.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
  ];
  static void installInto(KingCapabilityRegistry registry) {
    for (final item in descriptors) { if (registry[item.id] == null) registry.register(item); }
  }
}
).hasMatch(address) && address.contains(':')
        : RegExp(r'^[0-9.]+abstract interface class KingNetworkCheckpointStore {
  Future<String?> readCursor(String identity, KingNetworkPhase phase);
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor);
}
class KingMemoryCheckpointStore implements KingNetworkCheckpointStore {
  final Map<String, String> _cursors = {};
  String _key(String identity, KingNetworkPhase phase) => identity + ':' + phase.id;
  @override Future<String?> readCursor(String identity, KingNetworkPhase phase) async => _cursors[_key(identity, phase)];
  @override Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async { _cursors[_key(identity, phase)] = cursor; }
}
class KingSharedPreferencesCheckpointStore implements KingNetworkCheckpointStore {
  static const String _prefix = 'king_unified_network_cursor_v1_';
  String _key(String identity, KingNetworkPhase phase) {
    final digest = sha256.convert(utf8.encode(identity)).toString();
    return _prefix + digest + '_' + phase.id;
  }
  @override
  Future<String?> readCursor(String identity, KingNetworkPhase phase) async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_key(identity, phase));
  }
  @override
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_key(identity, phase), cursor);
  }
}

abstract class _KingQueuedTask {
  String? get dedupeKey;
  int get priority;
  int get sequence;
  Future<void> execute();
}
class _KingTypedQueuedTask<T> implements _KingQueuedTask {
  _KingTypedQueuedTask({required this.priority, required this.sequence, required this.action, required this.completer, this.dedupeKey});
  @override final String? dedupeKey;
  @override final int priority;
  @override final int sequence;
  final Future<T> Function() action;
  final Completer<T> completer;
  @override Future<void> execute() async {
    try { completer.complete(await action()); }
    catch (error, stack) { completer.completeError(error, stack); }
  }
}
/// One serial priority queue. Lower values run first; equal priorities are FIFO.
class KingCentralExecutionResourceManager {
  final List<_KingQueuedTask> _queue = [];
  final Map<String, Future<Object?>> _inFlight = {};
  int _sequence = 0;
  bool _draining = false, _drainScheduled = false;
  int _activeTasks = 0, _maximumObservedConcurrency = 0;
  int get queuedTasks => _queue.length;
  int get activeTasks => _activeTasks;
  int get maximumObservedConcurrency => _maximumObservedConcurrency;
  Future<T> submit<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) {
    // Include the result type in the in-flight identity: a caller must never
    // receive another task's value through an unchecked generic cast.
    final flightKey = dedupeKey == null ? null : '$dedupeKey|${T.toString()}';
    if (flightKey != null) {
      final existing = _inFlight[flightKey];
      if (existing != null) return existing.then((value) => value as T);
    }
    final completer = Completer<T>();
    _queue.add(_KingTypedQueuedTask<T>(priority: priority, sequence: _sequence++, action: action, completer: completer, dedupeKey: flightKey));
    if (flightKey != null) {
      final shared = completer.future.then<Object?>((value) => value);
      _inFlight[flightKey] = shared;
      unawaited(shared.catchError((Object _) => null));
    }
    _queue.sort((a, b) { final p = a.priority.compareTo(b.priority); return p != 0 ? p : a.sequence.compareTo(b.sequence); });
    if (!_draining && !_drainScheduled) {
      _drainScheduled = true;
      scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
    }
    return completer.future;
  }
  Future<void> _drain() async {
    if (_draining) return;
    _draining = true;
    try {
      while (_queue.isNotEmpty) {
        final task = _queue.removeAt(0);
        _activeTasks = 1;
        if (_activeTasks > _maximumObservedConcurrency) _maximumObservedConcurrency = _activeTasks;
        await task.execute();
        if (task.dedupeKey != null) _inFlight.remove(task.dedupeKey);
        _activeTasks = 0;
      }
    } finally {
      _activeTasks = 0;
      _draining = false;
      if (_queue.isNotEmpty && !_drainScheduled) {
        _drainScheduled = true;
        scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
      }
    }
  }
}
class KingNetworkEvent {
  const KingNetworkEvent({required this.runIdentity, required this.phase, required this.status, required this.at, this.detail = ''});
  final String runIdentity;
  final KingNetworkPhase phase;
  final KingNetworkPhaseStatus status;
  final DateTime at;
  final String detail;
}
class KingNetworkScanResult {
  const KingNetworkScanResult({required this.request, required this.status, required this.phases, this.cancelReason});
  final KingNetworkRunRequest request;
  final KingNetworkRunStatus status;
  final Map<KingNetworkPhase, KingNetworkPhaseResult> phases;
  final String? cancelReason;
}

class KingUnifiedNetworkEngine {
  KingUnifiedNetworkEngine({
    Iterable<KingNetworkPhaseAdapter> adapters = const <KingNetworkPhaseAdapter>[],
    KingNetworkCheckpointStore? checkpointStore, KingCentralExecutionResourceManager? resourceManager,
    KingCapabilityRegistry? capabilities, DateTime Function()? clock,
  }) : checkpointStore = checkpointStore ?? KingMemoryCheckpointStore(),
       resources = resourceManager ?? KingCentralExecutionResourceManager(),
       capabilities = capabilities ?? KingCapabilityRegistry(),
       _clock = clock ?? DateTime.now {
    KingUnifiedNetworkCapabilityCatalog.installInto(this.capabilities);
    for (final adapter in adapters) {
      if (_adapters.containsKey(adapter.phase)) throw ArgumentError('Duplicate adapter for phase ' + adapter.phase.id);
      _adapters[adapter.phase] = adapter;
    }
  }
  final KingNetworkCheckpointStore checkpointStore;
  final KingCentralExecutionResourceManager resources;
  final KingCapabilityRegistry capabilities;
  final DateTime Function() _clock;
  final Map<KingNetworkPhase, KingNetworkPhaseAdapter> _adapters = {};
  final Map<String, DateTime> _lastFailureAt = {};
  final StreamController<KingNetworkEvent> _events = StreamController<KingNetworkEvent>.broadcast(sync: true);
  Stream<KingNetworkEvent> get events => _events.stream;
  int get lifecycleOwnerCount => 1;
  int get registeredPhaseAdapterCount => _adapters.length;
  Future<T> runExclusive<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) => resources.submit<T>(priority: priority, action: action, dedupeKey: dedupeKey);
  static const List<KingNetworkPhase> orderedPhases = [
    KingNetworkPhase.centralOrchestration, KingNetworkPhase.networkDetection,
    KingNetworkPhase.domesticGlobalReachability, KingNetworkPhase.dnsIntelligence,
    KingNetworkPhase.ipDiscovery, KingNetworkPhase.natCdnIntelligence,
    KingNetworkPhase.tcpPortIntelligence, KingNetworkPhase.udpPortIntelligence,
    KingNetworkPhase.sniIntelligence, KingNetworkPhase.tlsAlpnIntelligence,
    KingNetworkPhase.camouflageDiscovery, KingNetworkPhase.protocolTransportIntelligence,
    KingNetworkPhase.bgpIntelligence, KingNetworkPhase.ospfIntelligence,
    KingNetworkPhase.bfdIntelligence, KingNetworkPhase.configurationTransformation,
    KingNetworkPhase.realTransportVerification, KingNetworkPhase.adaptiveRecovery,
    KingNetworkPhase.resourcePoolMaintenance,
  ];
  Future<KingNetworkScanResult> scan(KingNetworkRunRequest request, {KingNetworkCancellationToken? cancellation}) =>
    resources.submit<KingNetworkScanResult>(
      priority: request.priority,
      // Requests with different tunnel/routing authority must never share evidence.
      // Caller-owned cancellation tokens also remain isolated from deduplicated work.
      dedupeKey: cancellation == null
          ? 'network-scan:${request.identity}:tun=${request.tunnelDownConfirmed}:route=${request.allowAuthorizedRoutingTelemetry}'
          : null,
      action: () => _scanNow(request, cancellation ?? KingNetworkCancellationToken()),
    );
  Future<KingNetworkScanResult> _scanNow(KingNetworkRunRequest request, KingNetworkCancellationToken cancellation) async {
    final results = <KingNetworkPhase, KingNetworkPhaseResult>{};
    var hadFailure = false, hadUnavailable = false;
    for (final phase in orderedPhases) {
      if (cancellation.isCancelled) {
        return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
          phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
      }
      if (phase == KingNetworkPhase.centralOrchestration) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(observedAt: _clock(), confidence: 1,
            metadata: const {'single_scheduler': true, 'single_lifecycle_owner': true}),
          detail: 'Central orchestration owns this run');
        results[phase] = result; _emit(request, result); continue;
      }
      if (request.phases != null && !request.phases!.contains(phase)) {
        final result = KingNetworkPhaseResult(
          phase: phase,
          status: KingNetworkPhaseStatus.skipped,
          detail: 'Phase not requested by this run profile',
        );
        results[phase] = result;
        _emit(request, result);
        continue;
      }
      if ((phase == KingNetworkPhase.bgpIntelligence || phase == KingNetworkPhase.ospfIntelligence || phase == KingNetworkPhase.bfdIntelligence) &&
          !request.allowAuthorizedRoutingTelemetry) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'Authorized routing telemetry was not enabled');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final adapter = _adapters[phase];
      if (adapter == null) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'No executable phase adapter is registered');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final repeatKey = request.identity + ':' + phase.id + ':' + adapter.runtimeType.toString();
      final lastFailure = _lastFailureAt[repeatKey];
      if (lastFailure != null && _clock().difference(lastFailure) < request.noRepeatCooldown) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.skipped, detail: 'Suppressed by KING-NO-REPEAT cooldown');
        results[phase] = result; _emit(request, result); continue;
      }
      try {
        cancellation.throwIfCancelled();
        final cursor = await checkpointStore.readCursor(request.identity, phase);
        final result = await adapter.execute(KingNetworkPhaseContext(request: request, phase: phase,
          cancellation: cancellation, previousResults: Map.unmodifiable(results), cursor: cursor));
        if (result.phase != phase) throw StateError('Adapter phase mismatch for ' + phase.id);
        if (result.status == KingNetworkPhaseStatus.failed) {
          hadFailure = true;
          _lastFailureAt[repeatKey] = _clock();
        } else {
          _lastFailureAt.remove(repeatKey);
          if (result.status == KingNetworkPhaseStatus.partial ||
              result.status == KingNetworkPhaseStatus.unavailable ||
              result.status == KingNetworkPhaseStatus.skipped) {
            hadUnavailable = true;
          }
        }
        if (result.committedCursor != null && result.status == KingNetworkPhaseStatus.completed) {
          await checkpointStore.commitCursor(request.identity, phase, result.committedCursor!);
        }
        results[phase] = result; _emit(request, result);
      } catch (error) {
        if (cancellation.isCancelled) {
          return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
            phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
        }
        hadFailure = true; _lastFailureAt[repeatKey] = _clock();
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.failed,
          failureReason: error.toString(), detail: 'Phase adapter failed');
        results[phase] = result; _emit(request, result);
      }
    }
    return KingNetworkScanResult(request: request,
      status: hadFailure || hadUnavailable ? KingNetworkRunStatus.partial : KingNetworkRunStatus.completed,
      phases: Map.unmodifiable(results));
  }
  void _emit(KingNetworkRunRequest request, KingNetworkPhaseResult result) {
    if (!_events.isClosed) _events.add(KingNetworkEvent(runIdentity: request.identity,
      phase: result.phase, status: result.status, at: _clock(), detail: result.detail));
  }
  Future<void> close() => _events.close();
}

class KingNetworkResourceMetrics {
  const KingNetworkResourceMetrics({
    this.availabilityRatio = 0, this.throughputMbps = 0, this.downloadMbps = 0,
    this.uploadMbps = 0, this.latencyMs = 0, this.packetLossRatio = 1,
    this.stabilityRatio = 0, this.dnsHealthRatio = 0, this.ipv4Available = false,
    this.ipv6Available = false, this.transportReliability = 0,
  });
  final double availabilityRatio, throughputMbps, downloadMbps, uploadMbps, latencyMs,
    packetLossRatio, stabilityRatio, dnsHealthRatio, transportReliability;
  final bool ipv4Available, ipv6Available;
}
class KingNetworkResourceRecord {
  const KingNetworkResourceRecord({
    required this.id, required this.kind, required this.state, required this.metrics,
    required this.lastTestAt, this.independentFailureEvidence = const <String>{},
    this.history = const <KingNetworkEvidence>[],
  });
  final String id;
  final KingNetworkResourceKind kind;
  final KingNetworkResourceState state;
  final KingNetworkResourceMetrics metrics;
  final DateTime lastTestAt;
  final Set<String> independentFailureEvidence;
  final List<KingNetworkEvidence> history;
  KingNetworkResourceRecord copyWith({
    KingNetworkResourceState? state, KingNetworkResourceMetrics? metrics, DateTime? lastTestAt,
    Set<String>? independentFailureEvidence, List<KingNetworkEvidence>? history,
  }) => KingNetworkResourceRecord(id:id, kind:kind, state:state??this.state,
    metrics:metrics??this.metrics, lastTestAt:lastTestAt??this.lastTestAt,
    independentFailureEvidence:independentFailureEvidence??this.independentFailureEvidence,
    history:history??this.history);
}
class KingNetworkResourcePool {
  final Map<String, KingNetworkResourceRecord> _records = {};
  List<KingNetworkResourceRecord> get all => List.unmodifiable(_records.values);
  void upsert(KingNetworkResourceRecord record) { _records[record.id] = record; }
  KingNetworkResourceRecord? operator [](String id) => _records[id];
  void recordFailure(String id, String independentEvidenceId) {
    final old = _records[id];
    if (old == null || independentEvidenceId.trim().isEmpty) return;
    final failures = <String>{...old.independentFailureEvidence, independentEvidenceId.trim()};
    final state = failures.length >= 3 ? KingNetworkResourceState.rejected
      : failures.length >= 2 ? KingNetworkResourceState.degraded : KingNetworkResourceState.temporarilyFailed;
    _records[id] = old.copyWith(state:state, independentFailureEvidence:Set.unmodifiable(failures));
  }
  int pruneConfirmedRejected() {
    final before = _records.length;
    _records.removeWhere((_, record) => record.state == KingNetworkResourceState.rejected && record.independentFailureEvidence.length >= 3);
    return before - _records.length;
  }
  List<KingNetworkResourceRecord> rank(KingNetworkPolicy policy) {
    final values = _records.values.toList()..sort((a,b)=>score(b.metrics,policy).compareTo(score(a.metrics,policy)));
    return List.unmodifiable(values);
  }
  static double score(KingNetworkResourceMetrics m, KingNetworkPolicy policy) {
    double unit(double v) => v.clamp(0.0,1.0).toDouble();
    double speed(double v) => v <= 0 ? 0 : v/(v+25);
    final latency = m.latencyMs <= 0 ? 0 : 1/(1+m.latencyMs/250);
    final loss = 1-unit(m.packetLossRatio);
    final families = [m.ipv4Available,m.ipv6Available].where((v)=>v).length/2;
    if (policy == KingNetworkPolicy.globalInternet) {
      return unit(speed(m.throughputMbps)*0.28 + speed(m.downloadMbps)*0.22 + speed(m.uploadMbps)*0.10 +
        latency*0.13 + loss*0.08 + unit(m.stabilityRatio)*0.08 + unit(m.dnsHealthRatio)*0.05 +
        families*0.03 + unit(m.transportReliability)*0.03);
    }
    return unit(unit(m.availabilityRatio)*0.30 + unit(m.stabilityRatio)*0.24 + loss*0.12 +
      latency*0.10 + unit(m.dnsHealthRatio)*0.10 + unit(m.transportReliability)*0.08 + families*0.06);
  }
}

enum KingRoutingProtocol { bgp, ospf, bfd }
class KingRoutingObservation {
  const KingRoutingObservation({required this.protocol, required this.observedAt, required this.fields, this.sourceId});
  final KingRoutingProtocol protocol;
  final DateTime observedAt;
  final String? sourceId;
  final Map<String, Object?> fields;
}
/// Read-only only. No router configuration or route-control operations are exposed.
abstract interface class KingAuthorizedRoutingTelemetry {
  bool get isAuthorized;
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol);
}
/// Explicit fail-closed default used until an owner-authorized router telemetry
/// provider is configured. It never probes public carrier infrastructure.
class KingUnavailableAuthorizedRoutingTelemetry implements KingAuthorizedRoutingTelemetry {
  const KingUnavailableAuthorizedRoutingTelemetry();
  @override
  bool get isAuthorized => false;
  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async => null;
}
/// Single injectable, fail-closed gateway shared by BGP, OSPF and BFD.
/// A source is accepted only when it explicitly reports authorized access;
/// authorization is re-checked before every read.
class KingRoutingTelemetryProvider implements KingAuthorizedRoutingTelemetry {
  KingRoutingTelemetryProvider([KingAuthorizedRoutingTelemetry? source]) {
    if (source != null) configure(source);
  }

  KingAuthorizedRoutingTelemetry? _source;

  void configure(KingAuthorizedRoutingTelemetry source) {
    if (!source.isAuthorized) {
      throw ArgumentError('Router telemetry source is not authorized');
    }
    _source = source;
  }

  void clear() {
    _source = null;
  }

  @override
  bool get isAuthorized => _source?.isAuthorized ?? false;

  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async {
    final source = _source;
    if (source == null || !source.isAuthorized) return null;
    final observation = await source.read(protocol);
    if (!identical(_source, source) ||
        !source.isAuthorized ||
        observation?.protocol != protocol) {
      return null;
    }
    return observation;
  }
}
class KingRoutingTelemetryAdapter implements KingNetworkPhaseAdapter {
  const KingRoutingTelemetryAdapter({required this.protocol, required this.telemetry});
  final KingRoutingProtocol protocol;
  final KingAuthorizedRoutingTelemetry telemetry;
  @override KingNetworkPhase get phase => switch (protocol) {
    KingRoutingProtocol.bgp => KingNetworkPhase.bgpIntelligence,
    KingRoutingProtocol.ospf => KingNetworkPhase.ospfIntelligence,
    KingRoutingProtocol.bfd => KingNetworkPhase.bfdIntelligence,
  };
  @override Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    if (!context.request.allowAuthorizedRoutingTelemetry || !telemetry.isAuthorized) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'No authorized router telemetry source is available');
    }
    final observation = await telemetry.read(protocol);
    if (observation == null || observation.protocol != protocol) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'Router telemetry did not provide a matching observation');
    }
    return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.completed,
      evidence:KingNetworkEvidence(observedAt:observation.observedAt,confidence:1,testReference:observation.sourceId,metadata:Map.unmodifiable(observation.fields)),
      detail:protocol.name.toUpperCase() + ' read-only telemetry received');
  }
}

class KingUnifiedNetworkCapabilityCatalog {
  static const List<KingCapabilityDescriptor> descriptors = [
    KingCapabilityDescriptor(id:'unified.phase.network_detection',name:'Unified network detection',category:'network',owner:'KING Unified Network Engine',description:'Detect underlay, address families and network changes.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.domestic_global_evidence',name:'Domestic and global reachability evidence',category:'network',owner:'KING Network Intelligence',description:'Use independent multi-destination reachability and traffic evidence.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.dns',name:'DNS intelligence',category:'dns',owner:'KING Network Intelligence',description:'Discover and validate resolvers and answers.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.ip',name:'IP discovery',category:'discovery',owner:'KING Scanner & Discovery',description:'Discover permitted IPv4/IPv6 endpoints with durable cursors.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.nat_cdn',name:'NAT and CDN intelligence',category:'network',owner:'KING Network Intelligence',description:'Analyze reachable NAT/CDN paths and compatibility.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.tcp_udp',name:'TCP and UDP intelligence',category:'transport',owner:'KING Protocol & Transport',description:'Probe explicitly permitted service endpoints and transports.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.sni_tls_alpn',name:'SNI, TLS and ALPN intelligence',category:'tls',owner:'KING Traffic Intelligence',description:'Validate negotiated TLS identity, version and ALPN behavior.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.camouflage.discovery',name:'Camouflage discovery stage',category:'traffic',owner:'KING Traffic Intelligence',description:'Analyze observed fingerprints before profile construction.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.transformation',name:'Camouflage transformation stage',category:'traffic',owner:'KING Configuration & Traffic Transformation',description:'Build compatible supported profiles with versioning and rollback.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.verification_recovery',name:'Camouflage verification and recovery stage',category:'recovery',owner:'KING Verification & Adaptive Recovery',description:'Verify real tunnel traffic and roll back unhealthy profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.phase.protocol_transport',name:'Protocol and transport compatibility',category:'transport',owner:'KING Protocol & Transport',description:'Validate runtime compatibility before selection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.configuration',name:'Configuration transformation',category:'configuration',owner:'KING Configuration & Source',description:'Build loss-preserving profiles and retain rollback state.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.real_traffic_verification',name:'Real transport traffic verification',category:'verification',owner:'KING Verification & Diagnostics',description:'Require data-plane evidence rather than handshake-only success.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.adaptive_recovery',name:'Adaptive recovery',category:'recovery',owner:'KING Recovery & Resource',description:'Diagnose failures, retry safely and roll back bad profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.resource_pool',name:'Verified resource pool',category:'resource',owner:'KING Configuration & Source',description:'Retain resources until independent evidence confirms rejection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'routing.bgp.read_only_intelligence',name:'BGP read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted prefix, AS-path and route-change telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.ospf.read_only_intelligence',name:'OSPF read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted neighbor, link-state and metric telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.bfd.read_only_intelligence',name:'BFD read-only intelligence',category:'routing',owner:'KING Recovery & Resource',description:'Consume permitted liveness telemetry for recovery decisions.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
  ];
  static void installInto(KingCapabilityRegistry registry) {
    for (final item in descriptors) { if (registry[item.id] == null) registry.register(item); }
  }
}
).hasMatch(address) &&
            address.split('.').length == 4 &&
            address.split('.').every((part) {
              final octet = int.tryParse(part);
              return octet != null && octet >= 0 && octet <= 255;
            });
  }

  @override
  Future<KingNetworkPhaseResult> execute(
    KingNetworkPhaseContext context,
  ) async {
    context.cancellation.throwIfCancelled();
    if (!context.request.tunnelDownConfirmed) {
      return KingNetworkPhaseResult(
        phase: phase,
        status: KingNetworkPhaseStatus.unavailable,
        detail: 'IP discovery requires an explicitly confirmed underlay path',
      );
    }
    final hosts = allowedHosts
        .map((host) => host.trim().toLowerCase())
        .where((host) => RegExp(
              r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}abstract interface class KingNetworkCheckpointStore {
  Future<String?> readCursor(String identity, KingNetworkPhase phase);
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor);
}
class KingMemoryCheckpointStore implements KingNetworkCheckpointStore {
  final Map<String, String> _cursors = {};
  String _key(String identity, KingNetworkPhase phase) => identity + ':' + phase.id;
  @override Future<String?> readCursor(String identity, KingNetworkPhase phase) async => _cursors[_key(identity, phase)];
  @override Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async { _cursors[_key(identity, phase)] = cursor; }
}
class KingSharedPreferencesCheckpointStore implements KingNetworkCheckpointStore {
  static const String _prefix = 'king_unified_network_cursor_v1_';
  String _key(String identity, KingNetworkPhase phase) {
    final digest = sha256.convert(utf8.encode(identity)).toString();
    return _prefix + digest + '_' + phase.id;
  }
  @override
  Future<String?> readCursor(String identity, KingNetworkPhase phase) async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_key(identity, phase));
  }
  @override
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_key(identity, phase), cursor);
  }
}

abstract class _KingQueuedTask {
  String? get dedupeKey;
  int get priority;
  int get sequence;
  Future<void> execute();
}
class _KingTypedQueuedTask<T> implements _KingQueuedTask {
  _KingTypedQueuedTask({required this.priority, required this.sequence, required this.action, required this.completer, this.dedupeKey});
  @override final String? dedupeKey;
  @override final int priority;
  @override final int sequence;
  final Future<T> Function() action;
  final Completer<T> completer;
  @override Future<void> execute() async {
    try { completer.complete(await action()); }
    catch (error, stack) { completer.completeError(error, stack); }
  }
}
/// One serial priority queue. Lower values run first; equal priorities are FIFO.
class KingCentralExecutionResourceManager {
  final List<_KingQueuedTask> _queue = [];
  final Map<String, Future<Object?>> _inFlight = {};
  int _sequence = 0;
  bool _draining = false, _drainScheduled = false;
  int _activeTasks = 0, _maximumObservedConcurrency = 0;
  int get queuedTasks => _queue.length;
  int get activeTasks => _activeTasks;
  int get maximumObservedConcurrency => _maximumObservedConcurrency;
  Future<T> submit<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) {
    // Include the result type in the in-flight identity: a caller must never
    // receive another task's value through an unchecked generic cast.
    final flightKey = dedupeKey == null ? null : '$dedupeKey|${T.toString()}';
    if (flightKey != null) {
      final existing = _inFlight[flightKey];
      if (existing != null) return existing.then((value) => value as T);
    }
    final completer = Completer<T>();
    _queue.add(_KingTypedQueuedTask<T>(priority: priority, sequence: _sequence++, action: action, completer: completer, dedupeKey: flightKey));
    if (flightKey != null) {
      final shared = completer.future.then<Object?>((value) => value);
      _inFlight[flightKey] = shared;
      unawaited(shared.catchError((Object _) => null));
    }
    _queue.sort((a, b) { final p = a.priority.compareTo(b.priority); return p != 0 ? p : a.sequence.compareTo(b.sequence); });
    if (!_draining && !_drainScheduled) {
      _drainScheduled = true;
      scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
    }
    return completer.future;
  }
  Future<void> _drain() async {
    if (_draining) return;
    _draining = true;
    try {
      while (_queue.isNotEmpty) {
        final task = _queue.removeAt(0);
        _activeTasks = 1;
        if (_activeTasks > _maximumObservedConcurrency) _maximumObservedConcurrency = _activeTasks;
        await task.execute();
        if (task.dedupeKey != null) _inFlight.remove(task.dedupeKey);
        _activeTasks = 0;
      }
    } finally {
      _activeTasks = 0;
      _draining = false;
      if (_queue.isNotEmpty && !_drainScheduled) {
        _drainScheduled = true;
        scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
      }
    }
  }
}
class KingNetworkEvent {
  const KingNetworkEvent({required this.runIdentity, required this.phase, required this.status, required this.at, this.detail = ''});
  final String runIdentity;
  final KingNetworkPhase phase;
  final KingNetworkPhaseStatus status;
  final DateTime at;
  final String detail;
}
class KingNetworkScanResult {
  const KingNetworkScanResult({required this.request, required this.status, required this.phases, this.cancelReason});
  final KingNetworkRunRequest request;
  final KingNetworkRunStatus status;
  final Map<KingNetworkPhase, KingNetworkPhaseResult> phases;
  final String? cancelReason;
}

class KingUnifiedNetworkEngine {
  KingUnifiedNetworkEngine({
    Iterable<KingNetworkPhaseAdapter> adapters = const <KingNetworkPhaseAdapter>[],
    KingNetworkCheckpointStore? checkpointStore, KingCentralExecutionResourceManager? resourceManager,
    KingCapabilityRegistry? capabilities, DateTime Function()? clock,
  }) : checkpointStore = checkpointStore ?? KingMemoryCheckpointStore(),
       resources = resourceManager ?? KingCentralExecutionResourceManager(),
       capabilities = capabilities ?? KingCapabilityRegistry(),
       _clock = clock ?? DateTime.now {
    KingUnifiedNetworkCapabilityCatalog.installInto(this.capabilities);
    for (final adapter in adapters) {
      if (_adapters.containsKey(adapter.phase)) throw ArgumentError('Duplicate adapter for phase ' + adapter.phase.id);
      _adapters[adapter.phase] = adapter;
    }
  }
  final KingNetworkCheckpointStore checkpointStore;
  final KingCentralExecutionResourceManager resources;
  final KingCapabilityRegistry capabilities;
  final DateTime Function() _clock;
  final Map<KingNetworkPhase, KingNetworkPhaseAdapter> _adapters = {};
  final Map<String, DateTime> _lastFailureAt = {};
  final StreamController<KingNetworkEvent> _events = StreamController<KingNetworkEvent>.broadcast(sync: true);
  Stream<KingNetworkEvent> get events => _events.stream;
  int get lifecycleOwnerCount => 1;
  int get registeredPhaseAdapterCount => _adapters.length;
  Future<T> runExclusive<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) => resources.submit<T>(priority: priority, action: action, dedupeKey: dedupeKey);
  static const List<KingNetworkPhase> orderedPhases = [
    KingNetworkPhase.centralOrchestration, KingNetworkPhase.networkDetection,
    KingNetworkPhase.domesticGlobalReachability, KingNetworkPhase.dnsIntelligence,
    KingNetworkPhase.ipDiscovery, KingNetworkPhase.natCdnIntelligence,
    KingNetworkPhase.tcpPortIntelligence, KingNetworkPhase.udpPortIntelligence,
    KingNetworkPhase.sniIntelligence, KingNetworkPhase.tlsAlpnIntelligence,
    KingNetworkPhase.camouflageDiscovery, KingNetworkPhase.protocolTransportIntelligence,
    KingNetworkPhase.bgpIntelligence, KingNetworkPhase.ospfIntelligence,
    KingNetworkPhase.bfdIntelligence, KingNetworkPhase.configurationTransformation,
    KingNetworkPhase.realTransportVerification, KingNetworkPhase.adaptiveRecovery,
    KingNetworkPhase.resourcePoolMaintenance,
  ];
  Future<KingNetworkScanResult> scan(KingNetworkRunRequest request, {KingNetworkCancellationToken? cancellation}) =>
    resources.submit<KingNetworkScanResult>(
      priority: request.priority,
      // Requests with different tunnel/routing authority must never share evidence.
      // Caller-owned cancellation tokens also remain isolated from deduplicated work.
      dedupeKey: cancellation == null
          ? 'network-scan:${request.identity}:tun=${request.tunnelDownConfirmed}:route=${request.allowAuthorizedRoutingTelemetry}'
          : null,
      action: () => _scanNow(request, cancellation ?? KingNetworkCancellationToken()),
    );
  Future<KingNetworkScanResult> _scanNow(KingNetworkRunRequest request, KingNetworkCancellationToken cancellation) async {
    final results = <KingNetworkPhase, KingNetworkPhaseResult>{};
    var hadFailure = false, hadUnavailable = false;
    for (final phase in orderedPhases) {
      if (cancellation.isCancelled) {
        return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
          phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
      }
      if (phase == KingNetworkPhase.centralOrchestration) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(observedAt: _clock(), confidence: 1,
            metadata: const {'single_scheduler': true, 'single_lifecycle_owner': true}),
          detail: 'Central orchestration owns this run');
        results[phase] = result; _emit(request, result); continue;
      }
      if (request.phases != null && !request.phases!.contains(phase)) {
        final result = KingNetworkPhaseResult(
          phase: phase,
          status: KingNetworkPhaseStatus.skipped,
          detail: 'Phase not requested by this run profile',
        );
        results[phase] = result;
        _emit(request, result);
        continue;
      }
      if ((phase == KingNetworkPhase.bgpIntelligence || phase == KingNetworkPhase.ospfIntelligence || phase == KingNetworkPhase.bfdIntelligence) &&
          !request.allowAuthorizedRoutingTelemetry) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'Authorized routing telemetry was not enabled');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final adapter = _adapters[phase];
      if (adapter == null) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'No executable phase adapter is registered');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final repeatKey = request.identity + ':' + phase.id + ':' + adapter.runtimeType.toString();
      final lastFailure = _lastFailureAt[repeatKey];
      if (lastFailure != null && _clock().difference(lastFailure) < request.noRepeatCooldown) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.skipped, detail: 'Suppressed by KING-NO-REPEAT cooldown');
        results[phase] = result; _emit(request, result); continue;
      }
      try {
        cancellation.throwIfCancelled();
        final cursor = await checkpointStore.readCursor(request.identity, phase);
        final result = await adapter.execute(KingNetworkPhaseContext(request: request, phase: phase,
          cancellation: cancellation, previousResults: Map.unmodifiable(results), cursor: cursor));
        if (result.phase != phase) throw StateError('Adapter phase mismatch for ' + phase.id);
        if (result.status == KingNetworkPhaseStatus.failed) {
          hadFailure = true;
          _lastFailureAt[repeatKey] = _clock();
        } else {
          _lastFailureAt.remove(repeatKey);
          if (result.status == KingNetworkPhaseStatus.partial ||
              result.status == KingNetworkPhaseStatus.unavailable ||
              result.status == KingNetworkPhaseStatus.skipped) {
            hadUnavailable = true;
          }
        }
        if (result.committedCursor != null && result.status == KingNetworkPhaseStatus.completed) {
          await checkpointStore.commitCursor(request.identity, phase, result.committedCursor!);
        }
        results[phase] = result; _emit(request, result);
      } catch (error) {
        if (cancellation.isCancelled) {
          return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
            phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
        }
        hadFailure = true; _lastFailureAt[repeatKey] = _clock();
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.failed,
          failureReason: error.toString(), detail: 'Phase adapter failed');
        results[phase] = result; _emit(request, result);
      }
    }
    return KingNetworkScanResult(request: request,
      status: hadFailure || hadUnavailable ? KingNetworkRunStatus.partial : KingNetworkRunStatus.completed,
      phases: Map.unmodifiable(results));
  }
  void _emit(KingNetworkRunRequest request, KingNetworkPhaseResult result) {
    if (!_events.isClosed) _events.add(KingNetworkEvent(runIdentity: request.identity,
      phase: result.phase, status: result.status, at: _clock(), detail: result.detail));
  }
  Future<void> close() => _events.close();
}

class KingNetworkResourceMetrics {
  const KingNetworkResourceMetrics({
    this.availabilityRatio = 0, this.throughputMbps = 0, this.downloadMbps = 0,
    this.uploadMbps = 0, this.latencyMs = 0, this.packetLossRatio = 1,
    this.stabilityRatio = 0, this.dnsHealthRatio = 0, this.ipv4Available = false,
    this.ipv6Available = false, this.transportReliability = 0,
  });
  final double availabilityRatio, throughputMbps, downloadMbps, uploadMbps, latencyMs,
    packetLossRatio, stabilityRatio, dnsHealthRatio, transportReliability;
  final bool ipv4Available, ipv6Available;
}
class KingNetworkResourceRecord {
  const KingNetworkResourceRecord({
    required this.id, required this.kind, required this.state, required this.metrics,
    required this.lastTestAt, this.independentFailureEvidence = const <String>{},
    this.history = const <KingNetworkEvidence>[],
  });
  final String id;
  final KingNetworkResourceKind kind;
  final KingNetworkResourceState state;
  final KingNetworkResourceMetrics metrics;
  final DateTime lastTestAt;
  final Set<String> independentFailureEvidence;
  final List<KingNetworkEvidence> history;
  KingNetworkResourceRecord copyWith({
    KingNetworkResourceState? state, KingNetworkResourceMetrics? metrics, DateTime? lastTestAt,
    Set<String>? independentFailureEvidence, List<KingNetworkEvidence>? history,
  }) => KingNetworkResourceRecord(id:id, kind:kind, state:state??this.state,
    metrics:metrics??this.metrics, lastTestAt:lastTestAt??this.lastTestAt,
    independentFailureEvidence:independentFailureEvidence??this.independentFailureEvidence,
    history:history??this.history);
}
class KingNetworkResourcePool {
  final Map<String, KingNetworkResourceRecord> _records = {};
  List<KingNetworkResourceRecord> get all => List.unmodifiable(_records.values);
  void upsert(KingNetworkResourceRecord record) { _records[record.id] = record; }
  KingNetworkResourceRecord? operator [](String id) => _records[id];
  void recordFailure(String id, String independentEvidenceId) {
    final old = _records[id];
    if (old == null || independentEvidenceId.trim().isEmpty) return;
    final failures = <String>{...old.independentFailureEvidence, independentEvidenceId.trim()};
    final state = failures.length >= 3 ? KingNetworkResourceState.rejected
      : failures.length >= 2 ? KingNetworkResourceState.degraded : KingNetworkResourceState.temporarilyFailed;
    _records[id] = old.copyWith(state:state, independentFailureEvidence:Set.unmodifiable(failures));
  }
  int pruneConfirmedRejected() {
    final before = _records.length;
    _records.removeWhere((_, record) => record.state == KingNetworkResourceState.rejected && record.independentFailureEvidence.length >= 3);
    return before - _records.length;
  }
  List<KingNetworkResourceRecord> rank(KingNetworkPolicy policy) {
    final values = _records.values.toList()..sort((a,b)=>score(b.metrics,policy).compareTo(score(a.metrics,policy)));
    return List.unmodifiable(values);
  }
  static double score(KingNetworkResourceMetrics m, KingNetworkPolicy policy) {
    double unit(double v) => v.clamp(0.0,1.0).toDouble();
    double speed(double v) => v <= 0 ? 0 : v/(v+25);
    final latency = m.latencyMs <= 0 ? 0 : 1/(1+m.latencyMs/250);
    final loss = 1-unit(m.packetLossRatio);
    final families = [m.ipv4Available,m.ipv6Available].where((v)=>v).length/2;
    if (policy == KingNetworkPolicy.globalInternet) {
      return unit(speed(m.throughputMbps)*0.28 + speed(m.downloadMbps)*0.22 + speed(m.uploadMbps)*0.10 +
        latency*0.13 + loss*0.08 + unit(m.stabilityRatio)*0.08 + unit(m.dnsHealthRatio)*0.05 +
        families*0.03 + unit(m.transportReliability)*0.03);
    }
    return unit(unit(m.availabilityRatio)*0.30 + unit(m.stabilityRatio)*0.24 + loss*0.12 +
      latency*0.10 + unit(m.dnsHealthRatio)*0.10 + unit(m.transportReliability)*0.08 + families*0.06);
  }
}

enum KingRoutingProtocol { bgp, ospf, bfd }
class KingRoutingObservation {
  const KingRoutingObservation({required this.protocol, required this.observedAt, required this.fields, this.sourceId});
  final KingRoutingProtocol protocol;
  final DateTime observedAt;
  final String? sourceId;
  final Map<String, Object?> fields;
}
/// Read-only only. No router configuration or route-control operations are exposed.
abstract interface class KingAuthorizedRoutingTelemetry {
  bool get isAuthorized;
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol);
}
/// Explicit fail-closed default used until an owner-authorized router telemetry
/// provider is configured. It never probes public carrier infrastructure.
class KingUnavailableAuthorizedRoutingTelemetry implements KingAuthorizedRoutingTelemetry {
  const KingUnavailableAuthorizedRoutingTelemetry();
  @override
  bool get isAuthorized => false;
  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async => null;
}
/// Single injectable, fail-closed gateway shared by BGP, OSPF and BFD.
/// A source is accepted only when it explicitly reports authorized access;
/// authorization is re-checked before every read.
class KingRoutingTelemetryProvider implements KingAuthorizedRoutingTelemetry {
  KingRoutingTelemetryProvider([KingAuthorizedRoutingTelemetry? source]) {
    if (source != null) configure(source);
  }

  KingAuthorizedRoutingTelemetry? _source;

  void configure(KingAuthorizedRoutingTelemetry source) {
    if (!source.isAuthorized) {
      throw ArgumentError('Router telemetry source is not authorized');
    }
    _source = source;
  }

  void clear() {
    _source = null;
  }

  @override
  bool get isAuthorized => _source?.isAuthorized ?? false;

  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async {
    final source = _source;
    if (source == null || !source.isAuthorized) return null;
    final observation = await source.read(protocol);
    if (!identical(_source, source) ||
        !source.isAuthorized ||
        observation?.protocol != protocol) {
      return null;
    }
    return observation;
  }
}
class KingRoutingTelemetryAdapter implements KingNetworkPhaseAdapter {
  const KingRoutingTelemetryAdapter({required this.protocol, required this.telemetry});
  final KingRoutingProtocol protocol;
  final KingAuthorizedRoutingTelemetry telemetry;
  @override KingNetworkPhase get phase => switch (protocol) {
    KingRoutingProtocol.bgp => KingNetworkPhase.bgpIntelligence,
    KingRoutingProtocol.ospf => KingNetworkPhase.ospfIntelligence,
    KingRoutingProtocol.bfd => KingNetworkPhase.bfdIntelligence,
  };
  @override Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    if (!context.request.allowAuthorizedRoutingTelemetry || !telemetry.isAuthorized) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'No authorized router telemetry source is available');
    }
    final observation = await telemetry.read(protocol);
    if (observation == null || observation.protocol != protocol) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'Router telemetry did not provide a matching observation');
    }
    return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.completed,
      evidence:KingNetworkEvidence(observedAt:observation.observedAt,confidence:1,testReference:observation.sourceId,metadata:Map.unmodifiable(observation.fields)),
      detail:protocol.name.toUpperCase() + ' read-only telemetry received');
  }
}

class KingUnifiedNetworkCapabilityCatalog {
  static const List<KingCapabilityDescriptor> descriptors = [
    KingCapabilityDescriptor(id:'unified.phase.network_detection',name:'Unified network detection',category:'network',owner:'KING Unified Network Engine',description:'Detect underlay, address families and network changes.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.domestic_global_evidence',name:'Domestic and global reachability evidence',category:'network',owner:'KING Network Intelligence',description:'Use independent multi-destination reachability and traffic evidence.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.dns',name:'DNS intelligence',category:'dns',owner:'KING Network Intelligence',description:'Discover and validate resolvers and answers.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.ip',name:'IP discovery',category:'discovery',owner:'KING Scanner & Discovery',description:'Discover permitted IPv4/IPv6 endpoints with durable cursors.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.nat_cdn',name:'NAT and CDN intelligence',category:'network',owner:'KING Network Intelligence',description:'Analyze reachable NAT/CDN paths and compatibility.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.tcp_udp',name:'TCP and UDP intelligence',category:'transport',owner:'KING Protocol & Transport',description:'Probe explicitly permitted service endpoints and transports.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.sni_tls_alpn',name:'SNI, TLS and ALPN intelligence',category:'tls',owner:'KING Traffic Intelligence',description:'Validate negotiated TLS identity, version and ALPN behavior.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.camouflage.discovery',name:'Camouflage discovery stage',category:'traffic',owner:'KING Traffic Intelligence',description:'Analyze observed fingerprints before profile construction.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.transformation',name:'Camouflage transformation stage',category:'traffic',owner:'KING Configuration & Traffic Transformation',description:'Build compatible supported profiles with versioning and rollback.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.verification_recovery',name:'Camouflage verification and recovery stage',category:'recovery',owner:'KING Verification & Adaptive Recovery',description:'Verify real tunnel traffic and roll back unhealthy profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.phase.protocol_transport',name:'Protocol and transport compatibility',category:'transport',owner:'KING Protocol & Transport',description:'Validate runtime compatibility before selection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.configuration',name:'Configuration transformation',category:'configuration',owner:'KING Configuration & Source',description:'Build loss-preserving profiles and retain rollback state.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.real_traffic_verification',name:'Real transport traffic verification',category:'verification',owner:'KING Verification & Diagnostics',description:'Require data-plane evidence rather than handshake-only success.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.adaptive_recovery',name:'Adaptive recovery',category:'recovery',owner:'KING Recovery & Resource',description:'Diagnose failures, retry safely and roll back bad profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.resource_pool',name:'Verified resource pool',category:'resource',owner:'KING Configuration & Source',description:'Retain resources until independent evidence confirms rejection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'routing.bgp.read_only_intelligence',name:'BGP read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted prefix, AS-path and route-change telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.ospf.read_only_intelligence',name:'OSPF read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted neighbor, link-state and metric telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.bfd.read_only_intelligence',name:'BFD read-only intelligence',category:'routing',owner:'KING Recovery & Resource',description:'Consume permitted liveness telemetry for recovery decisions.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
  ];
  static void installInto(KingCapabilityRegistry registry) {
    for (final item in descriptors) { if (registry[item.id] == null) registry.register(item); }
  }
}
,
            ).hasMatch(host))
        .toSet()
        .toList(growable: false);
    if (hosts.isEmpty) {
      return KingNetworkPhaseResult(
        phase: phase,
        status: KingNetworkPhaseStatus.unavailable,
        detail: 'No valid allowlisted discovery host is configured',
      );
    }
    var start = 0;
    final cursor = context.cursor;
    if (cursor != null) {
      final previous = hosts.indexOf(cursor);
      if (previous >= 0) start = previous + 1;
      if (start >= hosts.length) start = 0;
    }
    final found = <String, KingDiscoveredIp>{};
    var resolvedHosts = 0;
    var lastHost = cursor;
    for (var index = start; index < hosts.length; index++) {
      context.cancellation.throwIfCancelled();
      final host = hosts[index];
      lastHost = host;
      try {
        final addresses = await resolver
            .resolve(host)
            .timeout(perHostTimeout);
        var hostResolved = false;
        for (final address in addresses) {
          if (!_validAddress(address)) continue;
          found.putIfAbsent(address.address, () => address);
          hostResolved = true;
        }
        if (hostResolved) resolvedHosts++;
      } on TimeoutException {
        // A single DNS timeout is transient; continue with the other allowlisted hosts.
      } catch (_) {
        // Preserve the failure as missing evidence, not as proof the host is dead.
      }
    }
    context.cancellation.throwIfCancelled();
    final ipv4 = found.values.any((value) => !value.ipv6);
    final ipv6 = found.values.any((value) => value.ipv6);
    final complete = found.isNotEmpty;
    return KingNetworkPhaseResult(
      phase: phase,
      status: complete
          ? KingNetworkPhaseStatus.completed
          : KingNetworkPhaseStatus.partial,
      committedCursor: complete ? lastHost : null,
      detail: complete
          ? 'Resolved allowlisted service hosts to distinct IP addresses'
          : 'No allowlisted host resolved; transient failures are retained',
      evidence: KingNetworkEvidence(
        observedAt: DateTime.now(),
        ipv4Available: ipv4,
        ipv6Available: ipv6,
        confidence: resolvedHosts / hosts.length,
        realTrafficVerified: false,
        metadata: <String, Object?>{
          'discovered_ips': found.values
              .map((value) => <String, Object?>{
                    'address': value.address,
                    'family': value.ipv6 ? 'IPv6' : 'IPv4',
                  })
              .toList(growable: false),
          'resolved_host_count': resolvedHosts,
          'attempted_host_count': hosts.length - start,
          'allowlist_only': true,
          'probe_type': 'dns_resolution_not_transport_verification',
        },
      ),
    );
  }
}
abstract interface class KingNetworkCheckpointStore {
  Future<String?> readCursor(String identity, KingNetworkPhase phase);
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor);
}
class KingMemoryCheckpointStore implements KingNetworkCheckpointStore {
  final Map<String, String> _cursors = {};
  String _key(String identity, KingNetworkPhase phase) => identity + ':' + phase.id;
  @override Future<String?> readCursor(String identity, KingNetworkPhase phase) async => _cursors[_key(identity, phase)];
  @override Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async { _cursors[_key(identity, phase)] = cursor; }
}
class KingSharedPreferencesCheckpointStore implements KingNetworkCheckpointStore {
  static const String _prefix = 'king_unified_network_cursor_v1_';
  String _key(String identity, KingNetworkPhase phase) {
    final digest = sha256.convert(utf8.encode(identity)).toString();
    return _prefix + digest + '_' + phase.id;
  }
  @override
  Future<String?> readCursor(String identity, KingNetworkPhase phase) async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_key(identity, phase));
  }
  @override
  Future<void> commitCursor(String identity, KingNetworkPhase phase, String cursor) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_key(identity, phase), cursor);
  }
}

abstract class _KingQueuedTask {
  String? get dedupeKey;
  int get priority;
  int get sequence;
  Future<void> execute();
}
class _KingTypedQueuedTask<T> implements _KingQueuedTask {
  _KingTypedQueuedTask({required this.priority, required this.sequence, required this.action, required this.completer, this.dedupeKey});
  @override final String? dedupeKey;
  @override final int priority;
  @override final int sequence;
  final Future<T> Function() action;
  final Completer<T> completer;
  @override Future<void> execute() async {
    try { completer.complete(await action()); }
    catch (error, stack) { completer.completeError(error, stack); }
  }
}
/// One serial priority queue. Lower values run first; equal priorities are FIFO.
class KingCentralExecutionResourceManager {
  final List<_KingQueuedTask> _queue = [];
  final Map<String, Future<Object?>> _inFlight = {};
  int _sequence = 0;
  bool _draining = false, _drainScheduled = false;
  int _activeTasks = 0, _maximumObservedConcurrency = 0;
  int get queuedTasks => _queue.length;
  int get activeTasks => _activeTasks;
  int get maximumObservedConcurrency => _maximumObservedConcurrency;
  Future<T> submit<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) {
    // Include the result type in the in-flight identity: a caller must never
    // receive another task's value through an unchecked generic cast.
    final flightKey = dedupeKey == null ? null : '$dedupeKey|${T.toString()}';
    if (flightKey != null) {
      final existing = _inFlight[flightKey];
      if (existing != null) return existing.then((value) => value as T);
    }
    final completer = Completer<T>();
    _queue.add(_KingTypedQueuedTask<T>(priority: priority, sequence: _sequence++, action: action, completer: completer, dedupeKey: flightKey));
    if (flightKey != null) {
      final shared = completer.future.then<Object?>((value) => value);
      _inFlight[flightKey] = shared;
      unawaited(shared.catchError((Object _) => null));
    }
    _queue.sort((a, b) { final p = a.priority.compareTo(b.priority); return p != 0 ? p : a.sequence.compareTo(b.sequence); });
    if (!_draining && !_drainScheduled) {
      _drainScheduled = true;
      scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
    }
    return completer.future;
  }
  Future<void> _drain() async {
    if (_draining) return;
    _draining = true;
    try {
      while (_queue.isNotEmpty) {
        final task = _queue.removeAt(0);
        _activeTasks = 1;
        if (_activeTasks > _maximumObservedConcurrency) _maximumObservedConcurrency = _activeTasks;
        await task.execute();
        if (task.dedupeKey != null) _inFlight.remove(task.dedupeKey);
        _activeTasks = 0;
      }
    } finally {
      _activeTasks = 0;
      _draining = false;
      if (_queue.isNotEmpty && !_drainScheduled) {
        _drainScheduled = true;
        scheduleMicrotask(() { _drainScheduled = false; unawaited(_drain()); });
      }
    }
  }
}
class KingNetworkEvent {
  const KingNetworkEvent({required this.runIdentity, required this.phase, required this.status, required this.at, this.detail = ''});
  final String runIdentity;
  final KingNetworkPhase phase;
  final KingNetworkPhaseStatus status;
  final DateTime at;
  final String detail;
}
class KingNetworkScanResult {
  const KingNetworkScanResult({required this.request, required this.status, required this.phases, this.cancelReason});
  final KingNetworkRunRequest request;
  final KingNetworkRunStatus status;
  final Map<KingNetworkPhase, KingNetworkPhaseResult> phases;
  final String? cancelReason;
}

class KingUnifiedNetworkEngine {
  KingUnifiedNetworkEngine({
    Iterable<KingNetworkPhaseAdapter> adapters = const <KingNetworkPhaseAdapter>[],
    KingNetworkCheckpointStore? checkpointStore, KingCentralExecutionResourceManager? resourceManager,
    KingCapabilityRegistry? capabilities, DateTime Function()? clock,
  }) : checkpointStore = checkpointStore ?? KingMemoryCheckpointStore(),
       resources = resourceManager ?? KingCentralExecutionResourceManager(),
       capabilities = capabilities ?? KingCapabilityRegistry(),
       _clock = clock ?? DateTime.now {
    KingUnifiedNetworkCapabilityCatalog.installInto(this.capabilities);
    for (final adapter in adapters) {
      if (_adapters.containsKey(adapter.phase)) throw ArgumentError('Duplicate adapter for phase ' + adapter.phase.id);
      _adapters[adapter.phase] = adapter;
    }
  }
  final KingNetworkCheckpointStore checkpointStore;
  final KingCentralExecutionResourceManager resources;
  final KingCapabilityRegistry capabilities;
  final DateTime Function() _clock;
  final Map<KingNetworkPhase, KingNetworkPhaseAdapter> _adapters = {};
  final Map<String, DateTime> _lastFailureAt = {};
  final StreamController<KingNetworkEvent> _events = StreamController<KingNetworkEvent>.broadcast(sync: true);
  Stream<KingNetworkEvent> get events => _events.stream;
  int get lifecycleOwnerCount => 1;
  int get registeredPhaseAdapterCount => _adapters.length;
  Future<T> runExclusive<T>({required int priority, required Future<T> Function() action, String? dedupeKey}) => resources.submit<T>(priority: priority, action: action, dedupeKey: dedupeKey);
  static const List<KingNetworkPhase> orderedPhases = [
    KingNetworkPhase.centralOrchestration, KingNetworkPhase.networkDetection,
    KingNetworkPhase.domesticGlobalReachability, KingNetworkPhase.dnsIntelligence,
    KingNetworkPhase.ipDiscovery, KingNetworkPhase.natCdnIntelligence,
    KingNetworkPhase.tcpPortIntelligence, KingNetworkPhase.udpPortIntelligence,
    KingNetworkPhase.sniIntelligence, KingNetworkPhase.tlsAlpnIntelligence,
    KingNetworkPhase.camouflageDiscovery, KingNetworkPhase.protocolTransportIntelligence,
    KingNetworkPhase.bgpIntelligence, KingNetworkPhase.ospfIntelligence,
    KingNetworkPhase.bfdIntelligence, KingNetworkPhase.configurationTransformation,
    KingNetworkPhase.realTransportVerification, KingNetworkPhase.adaptiveRecovery,
    KingNetworkPhase.resourcePoolMaintenance,
  ];
  Future<KingNetworkScanResult> scan(KingNetworkRunRequest request, {KingNetworkCancellationToken? cancellation}) =>
    resources.submit<KingNetworkScanResult>(
      priority: request.priority,
      // Requests with different tunnel/routing authority must never share evidence.
      // Caller-owned cancellation tokens also remain isolated from deduplicated work.
      dedupeKey: cancellation == null
          ? 'network-scan:${request.identity}:tun=${request.tunnelDownConfirmed}:route=${request.allowAuthorizedRoutingTelemetry}'
          : null,
      action: () => _scanNow(request, cancellation ?? KingNetworkCancellationToken()),
    );
  Future<KingNetworkScanResult> _scanNow(KingNetworkRunRequest request, KingNetworkCancellationToken cancellation) async {
    final results = <KingNetworkPhase, KingNetworkPhaseResult>{};
    var hadFailure = false, hadUnavailable = false;
    for (final phase in orderedPhases) {
      if (cancellation.isCancelled) {
        return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
          phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
      }
      if (phase == KingNetworkPhase.centralOrchestration) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.completed,
          evidence: KingNetworkEvidence(observedAt: _clock(), confidence: 1,
            metadata: const {'single_scheduler': true, 'single_lifecycle_owner': true}),
          detail: 'Central orchestration owns this run');
        results[phase] = result; _emit(request, result); continue;
      }
      if (request.phases != null && !request.phases!.contains(phase)) {
        final result = KingNetworkPhaseResult(
          phase: phase,
          status: KingNetworkPhaseStatus.skipped,
          detail: 'Phase not requested by this run profile',
        );
        results[phase] = result;
        _emit(request, result);
        continue;
      }
      if ((phase == KingNetworkPhase.bgpIntelligence || phase == KingNetworkPhase.ospfIntelligence || phase == KingNetworkPhase.bfdIntelligence) &&
          !request.allowAuthorizedRoutingTelemetry) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'Authorized routing telemetry was not enabled');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final adapter = _adapters[phase];
      if (adapter == null) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.unavailable, detail: 'No executable phase adapter is registered');
        results[phase] = result; hadUnavailable = true; _emit(request, result); continue;
      }
      final repeatKey = request.identity + ':' + phase.id + ':' + adapter.runtimeType.toString();
      final lastFailure = _lastFailureAt[repeatKey];
      if (lastFailure != null && _clock().difference(lastFailure) < request.noRepeatCooldown) {
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.skipped, detail: 'Suppressed by KING-NO-REPEAT cooldown');
        results[phase] = result; _emit(request, result); continue;
      }
      try {
        cancellation.throwIfCancelled();
        final cursor = await checkpointStore.readCursor(request.identity, phase);
        final result = await adapter.execute(KingNetworkPhaseContext(request: request, phase: phase,
          cancellation: cancellation, previousResults: Map.unmodifiable(results), cursor: cursor));
        if (result.phase != phase) throw StateError('Adapter phase mismatch for ' + phase.id);
        if (result.status == KingNetworkPhaseStatus.failed) {
          hadFailure = true;
          _lastFailureAt[repeatKey] = _clock();
        } else {
          _lastFailureAt.remove(repeatKey);
          if (result.status == KingNetworkPhaseStatus.partial ||
              result.status == KingNetworkPhaseStatus.unavailable ||
              result.status == KingNetworkPhaseStatus.skipped) {
            hadUnavailable = true;
          }
        }
        if (result.committedCursor != null && result.status == KingNetworkPhaseStatus.completed) {
          await checkpointStore.commitCursor(request.identity, phase, result.committedCursor!);
        }
        results[phase] = result; _emit(request, result);
      } catch (error) {
        if (cancellation.isCancelled) {
          return KingNetworkScanResult(request: request, status: KingNetworkRunStatus.cancelled,
            phases: Map.unmodifiable(results), cancelReason: cancellation.reason);
        }
        hadFailure = true; _lastFailureAt[repeatKey] = _clock();
        final result = KingNetworkPhaseResult(phase: phase, status: KingNetworkPhaseStatus.failed,
          failureReason: error.toString(), detail: 'Phase adapter failed');
        results[phase] = result; _emit(request, result);
      }
    }
    return KingNetworkScanResult(request: request,
      status: hadFailure || hadUnavailable ? KingNetworkRunStatus.partial : KingNetworkRunStatus.completed,
      phases: Map.unmodifiable(results));
  }
  void _emit(KingNetworkRunRequest request, KingNetworkPhaseResult result) {
    if (!_events.isClosed) _events.add(KingNetworkEvent(runIdentity: request.identity,
      phase: result.phase, status: result.status, at: _clock(), detail: result.detail));
  }
  Future<void> close() => _events.close();
}

class KingNetworkResourceMetrics {
  const KingNetworkResourceMetrics({
    this.availabilityRatio = 0, this.throughputMbps = 0, this.downloadMbps = 0,
    this.uploadMbps = 0, this.latencyMs = 0, this.packetLossRatio = 1,
    this.stabilityRatio = 0, this.dnsHealthRatio = 0, this.ipv4Available = false,
    this.ipv6Available = false, this.transportReliability = 0,
  });
  final double availabilityRatio, throughputMbps, downloadMbps, uploadMbps, latencyMs,
    packetLossRatio, stabilityRatio, dnsHealthRatio, transportReliability;
  final bool ipv4Available, ipv6Available;
}
class KingNetworkResourceRecord {
  const KingNetworkResourceRecord({
    required this.id, required this.kind, required this.state, required this.metrics,
    required this.lastTestAt, this.independentFailureEvidence = const <String>{},
    this.history = const <KingNetworkEvidence>[],
  });
  final String id;
  final KingNetworkResourceKind kind;
  final KingNetworkResourceState state;
  final KingNetworkResourceMetrics metrics;
  final DateTime lastTestAt;
  final Set<String> independentFailureEvidence;
  final List<KingNetworkEvidence> history;
  KingNetworkResourceRecord copyWith({
    KingNetworkResourceState? state, KingNetworkResourceMetrics? metrics, DateTime? lastTestAt,
    Set<String>? independentFailureEvidence, List<KingNetworkEvidence>? history,
  }) => KingNetworkResourceRecord(id:id, kind:kind, state:state??this.state,
    metrics:metrics??this.metrics, lastTestAt:lastTestAt??this.lastTestAt,
    independentFailureEvidence:independentFailureEvidence??this.independentFailureEvidence,
    history:history??this.history);
}
class KingNetworkResourcePool {
  final Map<String, KingNetworkResourceRecord> _records = {};
  List<KingNetworkResourceRecord> get all => List.unmodifiable(_records.values);
  void upsert(KingNetworkResourceRecord record) { _records[record.id] = record; }
  KingNetworkResourceRecord? operator [](String id) => _records[id];
  void recordFailure(String id, String independentEvidenceId) {
    final old = _records[id];
    if (old == null || independentEvidenceId.trim().isEmpty) return;
    final failures = <String>{...old.independentFailureEvidence, independentEvidenceId.trim()};
    final state = failures.length >= 3 ? KingNetworkResourceState.rejected
      : failures.length >= 2 ? KingNetworkResourceState.degraded : KingNetworkResourceState.temporarilyFailed;
    _records[id] = old.copyWith(state:state, independentFailureEvidence:Set.unmodifiable(failures));
  }
  int pruneConfirmedRejected() {
    final before = _records.length;
    _records.removeWhere((_, record) => record.state == KingNetworkResourceState.rejected && record.independentFailureEvidence.length >= 3);
    return before - _records.length;
  }
  List<KingNetworkResourceRecord> rank(KingNetworkPolicy policy) {
    final values = _records.values.toList()..sort((a,b)=>score(b.metrics,policy).compareTo(score(a.metrics,policy)));
    return List.unmodifiable(values);
  }
  static double score(KingNetworkResourceMetrics m, KingNetworkPolicy policy) {
    double unit(double v) => v.clamp(0.0,1.0).toDouble();
    double speed(double v) => v <= 0 ? 0 : v/(v+25);
    final latency = m.latencyMs <= 0 ? 0 : 1/(1+m.latencyMs/250);
    final loss = 1-unit(m.packetLossRatio);
    final families = [m.ipv4Available,m.ipv6Available].where((v)=>v).length/2;
    if (policy == KingNetworkPolicy.globalInternet) {
      return unit(speed(m.throughputMbps)*0.28 + speed(m.downloadMbps)*0.22 + speed(m.uploadMbps)*0.10 +
        latency*0.13 + loss*0.08 + unit(m.stabilityRatio)*0.08 + unit(m.dnsHealthRatio)*0.05 +
        families*0.03 + unit(m.transportReliability)*0.03);
    }
    return unit(unit(m.availabilityRatio)*0.30 + unit(m.stabilityRatio)*0.24 + loss*0.12 +
      latency*0.10 + unit(m.dnsHealthRatio)*0.10 + unit(m.transportReliability)*0.08 + families*0.06);
  }
}

enum KingRoutingProtocol { bgp, ospf, bfd }
class KingRoutingObservation {
  const KingRoutingObservation({required this.protocol, required this.observedAt, required this.fields, this.sourceId});
  final KingRoutingProtocol protocol;
  final DateTime observedAt;
  final String? sourceId;
  final Map<String, Object?> fields;
}
/// Read-only only. No router configuration or route-control operations are exposed.
abstract interface class KingAuthorizedRoutingTelemetry {
  bool get isAuthorized;
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol);
}
/// Explicit fail-closed default used until an owner-authorized router telemetry
/// provider is configured. It never probes public carrier infrastructure.
class KingUnavailableAuthorizedRoutingTelemetry implements KingAuthorizedRoutingTelemetry {
  const KingUnavailableAuthorizedRoutingTelemetry();
  @override
  bool get isAuthorized => false;
  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async => null;
}
/// Single injectable, fail-closed gateway shared by BGP, OSPF and BFD.
/// A source is accepted only when it explicitly reports authorized access;
/// authorization is re-checked before every read.
class KingRoutingTelemetryProvider implements KingAuthorizedRoutingTelemetry {
  KingRoutingTelemetryProvider([KingAuthorizedRoutingTelemetry? source]) {
    if (source != null) configure(source);
  }

  KingAuthorizedRoutingTelemetry? _source;

  void configure(KingAuthorizedRoutingTelemetry source) {
    if (!source.isAuthorized) {
      throw ArgumentError('Router telemetry source is not authorized');
    }
    _source = source;
  }

  void clear() {
    _source = null;
  }

  @override
  bool get isAuthorized => _source?.isAuthorized ?? false;

  @override
  Future<KingRoutingObservation?> read(KingRoutingProtocol protocol) async {
    final source = _source;
    if (source == null || !source.isAuthorized) return null;
    final observation = await source.read(protocol);
    if (!identical(_source, source) ||
        !source.isAuthorized ||
        observation?.protocol != protocol) {
      return null;
    }
    return observation;
  }
}
class KingRoutingTelemetryAdapter implements KingNetworkPhaseAdapter {
  const KingRoutingTelemetryAdapter({required this.protocol, required this.telemetry});
  final KingRoutingProtocol protocol;
  final KingAuthorizedRoutingTelemetry telemetry;
  @override KingNetworkPhase get phase => switch (protocol) {
    KingRoutingProtocol.bgp => KingNetworkPhase.bgpIntelligence,
    KingRoutingProtocol.ospf => KingNetworkPhase.ospfIntelligence,
    KingRoutingProtocol.bfd => KingNetworkPhase.bfdIntelligence,
  };
  @override Future<KingNetworkPhaseResult> execute(KingNetworkPhaseContext context) async {
    if (!context.request.allowAuthorizedRoutingTelemetry || !telemetry.isAuthorized) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'No authorized router telemetry source is available');
    }
    final observation = await telemetry.read(protocol);
    if (observation == null || observation.protocol != protocol) {
      return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.unavailable,detail:'Router telemetry did not provide a matching observation');
    }
    return KingNetworkPhaseResult(phase:phase,status:KingNetworkPhaseStatus.completed,
      evidence:KingNetworkEvidence(observedAt:observation.observedAt,confidence:1,testReference:observation.sourceId,metadata:Map.unmodifiable(observation.fields)),
      detail:protocol.name.toUpperCase() + ' read-only telemetry received');
  }
}

class KingUnifiedNetworkCapabilityCatalog {
  static const List<KingCapabilityDescriptor> descriptors = [
    KingCapabilityDescriptor(id:'unified.phase.network_detection',name:'Unified network detection',category:'network',owner:'KING Unified Network Engine',description:'Detect underlay, address families and network changes.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.domestic_global_evidence',name:'Domestic and global reachability evidence',category:'network',owner:'KING Network Intelligence',description:'Use independent multi-destination reachability and traffic evidence.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.dns',name:'DNS intelligence',category:'dns',owner:'KING Network Intelligence',description:'Discover and validate resolvers and answers.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.ip',name:'IP discovery',category:'discovery',owner:'KING Scanner & Discovery',description:'Discover permitted IPv4/IPv6 endpoints with durable cursors.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.nat_cdn',name:'NAT and CDN intelligence',category:'network',owner:'KING Network Intelligence',description:'Analyze reachable NAT/CDN paths and compatibility.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.tcp_udp',name:'TCP and UDP intelligence',category:'transport',owner:'KING Protocol & Transport',description:'Probe explicitly permitted service endpoints and transports.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.sni_tls_alpn',name:'SNI, TLS and ALPN intelligence',category:'tls',owner:'KING Traffic Intelligence',description:'Validate negotiated TLS identity, version and ALPN behavior.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.camouflage.discovery',name:'Camouflage discovery stage',category:'traffic',owner:'KING Traffic Intelligence',description:'Analyze observed fingerprints before profile construction.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.transformation',name:'Camouflage transformation stage',category:'traffic',owner:'KING Configuration & Traffic Transformation',description:'Build compatible supported profiles with versioning and rollback.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.camouflage.verification_recovery',name:'Camouflage verification and recovery stage',category:'recovery',owner:'KING Verification & Adaptive Recovery',description:'Verify real tunnel traffic and roll back unhealthy profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.defensive),
    KingCapabilityDescriptor(id:'unified.phase.protocol_transport',name:'Protocol and transport compatibility',category:'transport',owner:'KING Protocol & Transport',description:'Validate runtime compatibility before selection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.configuration',name:'Configuration transformation',category:'configuration',owner:'KING Configuration & Source',description:'Build loss-preserving profiles and retain rollback state.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.real_traffic_verification',name:'Real transport traffic verification',category:'verification',owner:'KING Verification & Diagnostics',description:'Require data-plane evidence rather than handshake-only success.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.adaptive_recovery',name:'Adaptive recovery',category:'recovery',owner:'KING Recovery & Resource',description:'Diagnose failures, retry safely and roll back bad profiles.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'unified.phase.resource_pool',name:'Verified resource pool',category:'resource',owner:'KING Configuration & Source',description:'Retain resources until independent evidence confirms rejection.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard),
    KingCapabilityDescriptor(id:'routing.bgp.read_only_intelligence',name:'BGP read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted prefix, AS-path and route-change telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.ospf.read_only_intelligence',name:'OSPF read-only intelligence',category:'routing',owner:'KING Network Intelligence',description:'Inspect permitted neighbor, link-state and metric telemetry.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
    KingCapabilityDescriptor(id:'routing.bfd.read_only_intelligence',name:'BFD read-only intelligence',category:'routing',owner:'KING Recovery & Resource',description:'Consume permitted liveness telemetry for recovery decisions.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,requiredParameters:['authorizedRouterTelemetry']),
  ];
  static void installInto(KingCapabilityRegistry registry) {
    for (final item in descriptors) { if (registry[item.id] == null) registry.register(item); }
  }
}
