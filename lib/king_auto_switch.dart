import 'king_network_engines.dart';
import 'king_capability_registry.dart';

abstract final class KingEngineId {
  static const xray = 'xray';
  static const hysteria2 = 'hysteria2';
  static const singBox = 'sing_box';
  static const nthLink = 'nthlink';
  static const shroudly = 'shroudly';
  static const byeDpi = 'byedpi';
  static const powerTunnel = 'powertunnel';
  static const amneziaWg = 'amneziawg';
  static const openVpn = 'openvpn';
  static const shadowsocks = 'shadowsocks';
  static const openConnect = 'openconnect';
  static const wireGuard = 'wireguard';
}

class KingEngineConnectResult {
  const KingEngineConnectResult({
    required this.started,
    required this.trafficVerified,
    this.elapsed = Duration.zero,
    this.detail = '',
  });
  final bool started;
  final bool trafficVerified;
  final Duration elapsed;
  final String detail;
  bool get healthy => started && trafficVerified;
}

abstract interface class KingConnectionAdapter {
  String get id;
  bool get available;
  Future<KingEngineConnectResult> connect();
  Future<bool> verifyTraffic();
  Future<void> disconnect();
}

/// Callback adapter for wrapping an already-shipped runtime without adding a
/// second VPN core or a second TUN owner. The wrapped connect callback must
/// return true only after its existing data-plane checks have passed.
class KingCallbackConnectionAdapter implements KingConnectionAdapter {
  const KingCallbackConnectionAdapter({
    required this.id,
    required this.connectAndVerify,
    required Future<bool> Function() verifyTraffic,
    required Future<void> Function() disconnect,
    this.available = true,
  }) : _verifyTraffic = verifyTraffic,
       _disconnect = disconnect;

  @override
  final String id;
  @override
  final bool available;
  final Future<bool> Function() connectAndVerify;
  final Future<bool> Function() _verifyTraffic;
  final Future<void> Function() _disconnect;

  @override
  Future<bool> verifyTraffic() => _verifyTraffic();

  @override
  Future<void> disconnect() => _disconnect();

  @override
  Future<KingEngineConnectResult> connect() async {
    final passed = await connectAndVerify();
    return KingEngineConnectResult(
      started: passed,
      trafficVerified: passed,
      detail: passed ? 'Existing runtime passed its data-plane gate' : 'Existing runtime did not pass its data-plane gate',
    );
  }
}

class KingAutoSwitchResult {
  const KingAutoSwitchResult({
    required this.engine,
    required this.connected,
    required this.attempts,
    this.detail = '',
  });
  final String? engine;
  final bool connected;
  final List<KingEngineConnectResult> attempts;
  final String detail;
}

enum KingEngineRuntimeStatus {
  ready,
  active,
  starting,
  teardownBlocked,
  adapterNotRegistered,
  adapterUnavailable,
  integrationPending,
  notFullDeviceVpn,
  catalogEntryMissing,
}

/// A read-only view of one engine's integration and runtime state.
/// It deliberately distinguishes source/catalog presence from an executable,
/// registered adapter and from an active, data-plane-verified connection.
class KingEngineRuntimeEntry {
  const KingEngineRuntimeEntry({
    required this.id,
    required this.status,
    required this.adapterRegistered,
    required this.adapterAvailable,
    this.name,
    this.role,
    this.integrationState,
    this.priority,
    this.summary,
  });

  final String id;
  final String? name;
  final KingEngineRole? role;
  final KingIntegrationState? integrationState;
  final int? priority;
  final String? summary;
  final KingEngineRuntimeStatus status;
  final bool adapterRegistered;
  final bool adapterAvailable;

  bool get canBeSelected => status == KingEngineRuntimeStatus.ready ||
      status == KingEngineRuntimeStatus.active;
  bool get isConnected => status == KingEngineRuntimeStatus.active;
}

/// Immutable diagnostic snapshot. Reading it never probes the network, starts
/// a core, changes selection, or acquires/releases Android's TUN interface.
class KingEngineRuntimeSnapshot {
  KingEngineRuntimeSnapshot({
    required this.lifecycleOwnerCount,
    required this.generation,
    required this.isConnecting,
    required this.stoppedByUser,
    required this.activeEngineId,
    required this.startingEngineId,
    required this.teardownBlockedEngineId,
    required Iterable<String> suppliedAdapterIds,
    required Iterable<String> selectableAdapterIds,
    required Iterable<KingEngineRuntimeEntry> engines,
  }) : suppliedAdapterIds = List.unmodifiable(suppliedAdapterIds),
       selectableAdapterIds = List.unmodifiable(selectableAdapterIds),
       engines = List.unmodifiable(engines);

  final int lifecycleOwnerCount;
  final int generation;
  final bool isConnecting;
  final bool stoppedByUser;
  final String? activeEngineId;
  final String? startingEngineId;
  final String? teardownBlockedEngineId;
  final List<String> suppliedAdapterIds;
  final List<String> selectableAdapterIds;
  final List<KingEngineRuntimeEntry> engines;

  int get readyCount => engines.where((e) => e.canBeSelected).length;
  int get activeCount => engines.where((e) => e.isConnected).length;
  int get pendingIntegrationCount => engines
      .where((e) => e.status == KingEngineRuntimeStatus.integrationPending)
      .length;
  int get missingAdapterCount => engines
      .where((e) => e.status == KingEngineRuntimeStatus.adapterNotRegistered)
      .length;

  KingEngineRuntimeEntry? operator [](String id) {
    for (final engine in engines) {
      if (engine.id == id) return engine;
    }
    return null;
  }
}

/// Unified lifecycle controller for the app's public connect/connectRow
/// entrypoints. The Xray callback adapter wraps the existing
/// _doConnectLegacy/_start runtime and its end-to-end data-plane checks; it
/// does not introduce another VPN core. Protocol/core integrations are
/// adapters owned by this controller, not independent orchestration engines.
/// The controller serializes startup, teardown, recovery and verification and
/// enforces Android's single TUN-owner invariant. Only adapters backed by a
/// real registered full-device VPN runtime can be selected.
class KingUnifiedEngine {
  factory KingUnifiedEngine({
    required List<KingConnectionAdapter> adapters,
    KingNetworkEngineCatalog? catalog,
    KingCapabilityRegistry? capabilities,
  }) {
    final registry = catalog ?? KingNetworkEngineCatalog();
    final indexed = adapters.asMap().entries.toList()
      ..sort((a, b) {
        final byPriority = registry.priorityOf(a.value.id)
            .compareTo(registry.priorityOf(b.value.id));
        return byPriority != 0 ? byPriority : a.key.compareTo(b.key);
      });
    final supplied = indexed.map((entry) => entry.value).toList(growable: false);
    final ids = supplied.map((adapter) => adapter.id).toList();
    if (ids.toSet().length != ids.length) {
      throw ArgumentError('Each engine must have exactly one adapter');
    }
    // The unified controller owns Android's single full-device VPN/TUN slot.
    // Only catalog entries explicitly marked integrated may be selected.
    // Parser-only, research and not-yet-built adapters are never fallback owners.
    final sorted = supplied.where((adapter) {
      final descriptor = registry[adapter.id];
      return descriptor?.role == KingEngineRole.fullDeviceVpn &&
          descriptor?.state == KingIntegrationState.integrated;
    }).toList(growable: false);
    return KingUnifiedEngine._(sorted, supplied, registry, capabilities ?? KingCapabilityRegistry());
  }

  KingUnifiedEngine._(this._adapters, this._suppliedAdapters, this.catalog, this.capabilities);

  final List<KingConnectionAdapter> _adapters;
  final List<KingConnectionAdapter> _suppliedAdapters;
  final KingNetworkEngineCatalog catalog;
  final KingCapabilityRegistry capabilities;
  int get lifecycleOwnerCount => 1;
  bool get isConnecting => _flight != null;
  int get generation => _generation;
  bool isCurrentGeneration(int value) => !_stoppedByUser && value == _generation;
  List<String> get registeredAdapterIds => List.unmodifiable(_adapters.map((adapter) => adapter.id));
  List<String> get suppliedAdapterIds =>
      List.unmodifiable(_suppliedAdapters.map((adapter) => adapter.id));

  /// Reports every catalog engine, including engines that are intentionally
  /// not selectable yet, plus any supplied adapter missing from the catalog.
  /// This makes incomplete integrations visible without enabling them.
  KingEngineRuntimeSnapshot get runtimeSnapshot {
    final supplied = {for (final adapter in _suppliedAdapters) adapter.id: adapter};
    final accepted = {for (final adapter in _adapters) adapter.id: adapter};
    final descriptors = {for (final descriptor in catalog.all) descriptor.id: descriptor};
    final ids = <String>{...descriptors.keys, ...supplied.keys}.toList()..sort();
    final entries = <KingEngineRuntimeEntry>[];
    for (final id in ids) {
      final descriptor = descriptors[id];
      final adapter = supplied[id];
      final selectable = accepted[id];
      final status = identical(_active, selectable) && selectable != null
          ? KingEngineRuntimeStatus.active
          : identical(_starting, selectable) && selectable != null
              ? KingEngineRuntimeStatus.starting
              : identical(_teardownBlocked, selectable) && selectable != null
                  ? KingEngineRuntimeStatus.teardownBlocked
                  : descriptor == null
                      ? KingEngineRuntimeStatus.catalogEntryMissing
                      : descriptor.role != KingEngineRole.fullDeviceVpn
                          ? KingEngineRuntimeStatus.notFullDeviceVpn
                          : descriptor.state != KingIntegrationState.integrated
                              ? KingEngineRuntimeStatus.integrationPending
                              : adapter == null
                                  ? KingEngineRuntimeStatus.adapterNotRegistered
                                  : !adapter.available
                                      ? KingEngineRuntimeStatus.adapterUnavailable
                                      : KingEngineRuntimeStatus.ready;
      entries.add(KingEngineRuntimeEntry(
        id: id,
        name: descriptor?.name,
        role: descriptor?.role,
        integrationState: descriptor?.state,
        priority: descriptor?.priority,
        summary: descriptor?.summary,
        status: status,
        adapterRegistered: adapter != null,
        adapterAvailable: adapter?.available ?? false,
      ));
    }
    return KingEngineRuntimeSnapshot(
      lifecycleOwnerCount: lifecycleOwnerCount,
      generation: _generation,
      isConnecting: _flight != null,
      stoppedByUser: _stoppedByUser,
      activeEngineId: _active?.id,
      startingEngineId: _starting?.id,
      teardownBlockedEngineId: _teardownBlocked?.id,
      suppliedAdapterIds: _suppliedAdapters.map((adapter) => adapter.id),
      selectableAdapterIds: _adapters.map((adapter) => adapter.id),
      engines: entries,
    );
  }

  KingConnectionAdapter? _active;
  KingConnectionAdapter? _starting;
  Future<KingAutoSwitchResult>? _flight;
  int _generation = 0;
  bool _stoppedByUser = false;
  KingConnectionAdapter? _teardownBlocked;

  Future<String?> _releaseForHandoff(KingConnectionAdapter adapter) async {
    try {
      await adapter.disconnect();
      if (identical(_teardownBlocked, adapter)) _teardownBlocked = null;
      return null;
    } catch (error) {
      // Never start another VPN owner until the previous TUN owner is released.
      _teardownBlocked = adapter;
      return error.toString();
    }
  }

  String? get activeEngine => _active?.id;

  Future<KingAutoSwitchResult> connect() async {
    final pending = _flight;
    if (pending != null) {
      if (!_stoppedByUser) return pending;
      await pending;
      return connect();
    }
    _stoppedByUser = false;
    final generation = ++_generation;
    late final Future<KingAutoSwitchResult> tracked;
    tracked = _connectInOrder(generation, _adapters).whenComplete(() {
      if (identical(_flight, tracked)) _flight = null;
    });
    _flight = tracked;
    return tracked;
  }

  Future<KingAutoSwitchResult> _connectInOrder(
    int generation,
    List<KingConnectionAdapter> adapters,
  ) async {
    final attempts = <KingEngineConnectResult>[];
    final blocked = _teardownBlocked;
    if (blocked != null) {
      final teardownError = await _releaseForHandoff(blocked);
      if (teardownError != null) {
        return KingAutoSwitchResult(
          engine: null,
          connected: false,
          attempts: List.unmodifiable(attempts),
          detail: 'TUN teardown failed for ${blocked.id}: $teardownError',
        );
      }
    }
    for (final adapter in adapters) {
      if (_stoppedByUser || generation != _generation) {
        return KingAutoSwitchResult(engine: null, connected: false,
            attempts: List.unmodifiable(attempts), detail: 'Connection attempt cancelled');
      }
      if (!adapter.available) continue;
      final previous = _active;
      _active = null;
      if (previous != null) {
        final teardownError = await _releaseForHandoff(previous);
        if (teardownError != null) {
          return KingAutoSwitchResult(
            engine: null,
            connected: false,
            attempts: List.unmodifiable(attempts),
            detail: 'TUN teardown failed for ${previous.id}: $teardownError',
          );
        }
      }
      _starting = adapter;
      try {
        final result = await adapter.connect();
        attempts.add(result);
        if (_stoppedByUser || generation != _generation) {
          final teardownError = await _releaseForHandoff(adapter);
          if (identical(_starting, adapter)) _starting = null;
          return KingAutoSwitchResult(
            engine: null,
            connected: false,
            attempts: List.unmodifiable(attempts),
            detail: teardownError == null
                ? 'Connection attempt cancelled'
                : 'Connection cancelled; TUN teardown failed for ${adapter.id}: $teardownError',
          );
        }
        final trafficOk = result.healthy && await adapter.verifyTraffic();
        if (_stoppedByUser || generation != _generation) {
          final teardownError = await _releaseForHandoff(adapter);
          if (identical(_starting, adapter)) _starting = null;
          return KingAutoSwitchResult(
            engine: null,
            connected: false,
            attempts: List.unmodifiable(attempts),
            detail: teardownError == null
                ? 'Connection attempt cancelled'
                : 'Connection cancelled; TUN teardown failed for ${adapter.id}: $teardownError',
          );
        }
        if (trafficOk) {
          _starting = null;
          _active = adapter;
          return KingAutoSwitchResult(engine: adapter.id, connected: true,
              attempts: List.unmodifiable(attempts));
        }
      } catch (error) {
        if (identical(_starting, adapter)) _starting = null;
        attempts.add(KingEngineConnectResult(started: false,
            trafficVerified: false, detail: error.toString()));
      }
      if (identical(_starting, adapter)) _starting = null;
      final teardownError = await _releaseForHandoff(adapter);
      if (teardownError != null) {
        return KingAutoSwitchResult(
          engine: null,
          connected: false,
          attempts: List.unmodifiable(attempts),
          detail: 'TUN teardown failed for ${adapter.id}: $teardownError',
        );
      }
    }
    return KingAutoSwitchResult(engine: null, connected: false,
        attempts: List.unmodifiable(attempts),
        detail: 'No engine passed end-to-end traffic verification');
  }

  Future<KingAutoSwitchResult> recoverFromTrafficFailure() {
    final pending = _flight;
    if (pending != null) return pending;
    late final Future<KingAutoSwitchResult> tracked;
    tracked = _recoverFromTrafficFailure().whenComplete(() {
      if (identical(_flight, tracked)) _flight = null;
    });
    _flight = tracked;
    return tracked;
  }

  Future<KingAutoSwitchResult> _recoverFromTrafficFailure() async {
    final generationAtStart = _generation;
    if (_stoppedByUser) {
      return const KingAutoSwitchResult(engine: null, connected: false,
          attempts: [], detail: 'Connection attempt cancelled');
    }
    final active = _active;
    if (active == null) return _connectInOrder(++_generation, _adapters);
    var healthy = false;
    try { healthy = await active.verifyTraffic(); } catch (_) {}
    if (_stoppedByUser || generationAtStart != _generation) {
      return const KingAutoSwitchResult(engine: null, connected: false,
          attempts: [], detail: 'Connection attempt cancelled');
    }
    if (healthy) {
      return KingAutoSwitchResult(engine: active.id, connected: true,
          attempts: const [], detail: 'Active engine remains healthy');
    }
    _active = null;
    final teardownError = await _releaseForHandoff(active);
    if (teardownError != null) {
      return KingAutoSwitchResult(
        engine: null,
        connected: false,
        attempts: const [],
        detail: 'recovery halted: TUN teardown failed for ${active.id}: $teardownError',
      );
    }
    if (_stoppedByUser || generationAtStart != _generation) {
      return const KingAutoSwitchResult(engine: null, connected: false,
          attempts: [], detail: 'Connection attempt cancelled');
    }
    final generation = ++_generation;
    return _connectInOrder(generation,
        _adapters.where((adapter) => !identical(adapter, active)).toList());
  }

  Future<void> disconnect() async {
    _stoppedByUser = true;
    ++_generation;
    final active = _active;
    final starting = _starting;
    _active = null;
    _starting = null;
    if (active != null) {
      final error = await _releaseForHandoff(active);
      if (error != null) throw StateError('TUN teardown failed for ${active.id}: $error');
    }
    if (starting != null && !identical(starting, active)) {
      final error = await _releaseForHandoff(starting);
      if (error != null) throw StateError('TUN teardown failed for ${starting.id}: $error');
    }
  }
}

class KingProbeResult<R> {
  const KingProbeResult.success(this.value) : error = null, stackTrace = null;
  const KingProbeResult.failure(this.error, this.stackTrace) : value = null;
  final R? value;
  final Object? error;
  final StackTrace? stackTrace;
  bool get succeeded => error == null;
}

/// Consumes the complete iterable; batch size is an execution parameter,
/// never an inventory or result-count ceiling.
class KingAdaptiveBatchRunner {
  static Future<List<KingProbeResult<R>>> run<T, R>({
    required Iterable<T> items,
    required Future<R> Function(T item) probe,
    int initialBatchSize = 20,
    int Function(int previousBatchSize, int completedCount)? nextBatchSize,
  }) async {
    if (initialBatchSize < 1) {
      throw ArgumentError.value(initialBatchSize, 'initialBatchSize');
    }
    final iterator = items.iterator;
    final results = <KingProbeResult<R>>[];
    var batchSize = initialBatchSize;
    var completed = 0;
    while (true) {
      final batch = <T>[];
      while (batch.length < batchSize && iterator.moveNext()) {
        batch.add(iterator.current);
      }
      if (batch.isEmpty) break;
      final batchResults = await Future.wait(batch.map((item) async {
        try {
          return KingProbeResult<R>.success(await probe(item));
        } catch (error, stackTrace) {
          return KingProbeResult<R>.failure(error, stackTrace);
        }
      }));
      results.addAll(batchResults);
      completed += batch.length;
      final next = nextBatchSize?.call(batchSize, completed) ?? batchSize;
      if (next < 1) throw ArgumentError.value(next, 'nextBatchSize result');
      batchSize = next;
    }
    return List.unmodifiable(results);
  }
}


/// Backwards-compatible name for the single unified runtime controller.
/// This is an API alias, not a second engine or a second lifecycle owner.
typedef KingAutoSwitchCoordinator = KingUnifiedEngine;
