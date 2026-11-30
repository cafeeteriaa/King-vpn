part of 'main.dart';

// King VPN - National Network Intelligence Engine (NNIE)
// This module is deliberately additive: it records evidence and ranks candidates;
// it does not rewrite a V2Ray URI or claim that a probe proves tunnel reachability.

/// One process-wide budget for all network-intelligence probes.
/// Smart Pilot, IPv6 and the legacy diagnosis share this FIFO gate so their
/// concurrent refreshes cannot multiply socket bursts on mobile devices.
class NatProbeScheduler {
  NatProbeScheduler._();

  static int get maxConcurrent => max(1, natAdaptiveWorkers()).toInt();
  static int _active = 0;
  static final List<Completer<void>> _waiters = <Completer<void>>[];

  static int get activeCount => _active;
  static int get queuedCount => _waiters.length;

  static Future<void> _acquire() async {
    if (_active < maxConcurrent && _waiters.isEmpty) {
      _active++;
      return;
    }
    final waiter = Completer<void>();
    _waiters.add(waiter);
    await waiter.future;
  }

  static void _release() {
    if (_waiters.isNotEmpty) {
      _waiters.removeAt(0).complete();
    } else if (_active > 0) {
      _active--;
    }
  }

  static Future<T> run<T>(Future<T> Function() operation) async {
    await _acquire();
    try {
      return await operation();
    } finally {
      _release();
    }
  }
}

/// Complete, privacy-preserving history. Only a SHA-256 key is persisted, never
/// the raw V2Ray link, UUID, password, server name, or full endpoint string.
class NationalNetworkIntelligence {
  static const String _prefsKey = 'nnie_profiles_v2'; // Legacy migration source; new writes use the disk snapshot.
  static Future<void> _saveTail = Future<void>.value();
  static Map<String, NatEndpointMemory> _memory = <String, NatEndpointMemory>{};
  static bool _loaded = false;
  static Future<void>? _loading;
  static final RegExp _endpointKeyPattern = RegExp(r'^[0-9a-f]{64}$');
  static bool _isSafeEndpointKey(String value) =>
      _endpointKeyPattern.hasMatch(value);

  /// Entries are insertion ordered. The complete history is retained; the
  /// on-disk journal is streamed so snapshot size never becomes a record cap.
  static void _remember(String key, NatEndpointMemory value) {
    _memory.remove(key);
    _memory[key] = value;
  }

  static Future<void> load() async {
    if (_loaded) return;
    _loading ??= _loadImpl();
    await _loading;
  }

  static Future<File> _evidenceFile() async {
    final directory = await getApplicationSupportDirectory();
    return File('${directory.path}/king_nat_strategy_evidence_v2.jsonl');
  }

  static Future<File> _legacyEvidenceFile() async {
    final directory = await getApplicationSupportDirectory();
    return File('${directory.path}/king_nat_strategy_evidence_v1.json');
  }

  static bool _restoreMemory(String raw) {
    final decoded = jsonDecode(raw);
    if (decoded is! Map) {
      throw const FormatException('Invalid endpoint evidence map.');
    }
    _memory.clear();
    var sanitized = false;
    for (final entry in decoded.entries) {
      final key = entry.key;
      if (key is! String || !_isSafeEndpointKey(key)) {
        // Never keep a raw endpoint, URI, UUID or credential-bearing key.
        sanitized = true;
        continue;
      }
      try {
        _remember(key, NatEndpointMemory.fromJson(entry.value));
      } catch (entryError, entryStack) {
        logError(entryError, entryStack);
        sanitized = true;
      }
    }
    return sanitized;
  }

  static Future<bool> _restoreJournal(File file) async {
    var sanitized = false;
    await for (final line in file
        .openRead()
        .transform(utf8.decoder)
        .transform(const LineSplitter())) {
      if (line.trim().isEmpty) continue;
      try {
        final decoded = jsonDecode(line);
        if (decoded is! Map) {
          sanitized = true;
          continue;
        }
        final key = decoded['key'];
        if (key is! String || !_isSafeEndpointKey(key) ||
            !decoded.containsKey('value')) {
          sanitized = true;
          continue;
        }
        _remember(key, NatEndpointMemory.fromJson(decoded['value']));
      } catch (entryError, entryStack) {
        logError(entryError, entryStack);
        sanitized = true;
      }
    }
    return sanitized;
  }

  static Future<void> _loadImpl() async {
    var rewriteSnapshot = false;
    try {
      final file = await _evidenceFile();
      final legacyFile = await _legacyEvidenceFile();
      if (await file.exists()) {
        rewriteSnapshot = await _restoreJournal(file);
      } else if (await legacyFile.exists()) {
        try {
          _restoreMemory(await legacyFile.readAsString());
          rewriteSnapshot = true;
        } catch (e, st) {
          logError(e, st);
          _memory.clear();
          rewriteSnapshot = true;
        }
      } else {
        try {
          final prefs = await SharedPreferences.getInstance();
          final legacy = prefs.getString(_prefsKey);
          if (legacy != null && legacy.isNotEmpty) {
            try {
              _restoreMemory(legacy);
              rewriteSnapshot = true;
            } catch (e, st) {
              logError(e, st);
              _memory.clear();
              rewriteSnapshot = true;
            }
          }
        } catch (e, st) {
          logError(e, st);
        }
      }

      if (rewriteSnapshot || !(await file.exists())) {
        await _save();
      }
    } catch (e, st) {
      logError(e, st);
    } finally {
      _loaded = true;
      _loading = null;
    }
  }

  /// Key = hash(transport + TLS flag + canonical endpoint). The raw link is never stored.
  static String keyOfServer(Server s) =>
      keyFor(s.key, '${s.net}|${s.tls ? 'tls' : 'plain'}');

  static String keyFor(String canonicalEndpoint, String transport) {
    if (canonicalEndpoint.trim().isEmpty || transport.trim().isEmpty) {
      throw ArgumentError('Transport and canonical endpoint must not be empty.');
    }
    final raw = '${transport.toLowerCase()}|${canonicalEndpoint.trim().toLowerCase()}';
    return sha256.convert(utf8.encode(raw)).toString();
  }

  static NatEndpointMemory memoryFor(String endpointKey) =>
      (_isSafeEndpointKey(endpointKey) ? _memory[endpointKey] : null) ?? const NatEndpointMemory(
        attempts: 0, successes: 0, failStreak: 0,
        ewmaConnectMs: 0, lastSuccessMs: 0, stableSuccesses: 0,
      );

  static double scoreFor(String endpointKey) => memoryFor(endpointKey).score;

  static Future<void> record({
    required String endpointKey,
    required bool success,
    required int elapsedMs,
    required bool stableForFiveMinutes,
  }) async {
    if (!_isSafeEndpointKey(endpointKey)) {
      throw ArgumentError.value(endpointKey, 'endpointKey', 'Expected a SHA-256 endpoint key.');
    }
    if (elapsedMs < 0) {
      throw ArgumentError.value(elapsedMs, 'elapsedMs', 'Elapsed time must not be negative.');
    }
    await load();
    final old = memoryFor(endpointKey);
    final attempts = old.attempts + 1;
    final successes = min(attempts, old.successes + (success ? 1 : 0));
    final ewma = success
        ? (old.ewmaConnectMs <= 0 ? elapsedMs.toDouble() : old.ewmaConnectMs * 0.75 + elapsedMs * 0.25)
        : old.ewmaConnectMs;
    _remember(endpointKey, NatEndpointMemory(
      attempts: attempts,
      successes: successes,
      failStreak: success ? 0 : old.failStreak + 1,
      ewmaConnectMs: ewma,
      lastSuccessMs: success ? DateTime.now().millisecondsSinceEpoch : old.lastSuccessMs,
      stableSuccesses: success && stableForFiveMinutes
          ? old.stableSuccesses + 1
          : old.stableSuccesses,
    ));
    await _save();
  }

  static Timer? _stableTimer;

  /// Counts a stable run only after five minutes AND a fresh end-to-end
  /// traffic verification. A CONNECTED state alone is not stable-traffic proof.
  static void armStable(
    String endpointKey,
    Future<bool> Function() verifyStableTraffic,
  ) {
    if (!_isSafeEndpointKey(endpointKey)) return;
    _stableTimer?.cancel();
    _stableTimer = Timer(const Duration(minutes: 5), () {
      _stableTimer = null;
      unawaited(() async {
        try {
          if (await verifyStableTraffic()) await recordStable(endpointKey);
        } catch (_) {
          // Missing probe evidence is never counted as a successful stable run.
        }
      }());
    });
  }

  static Future<void> recordStable(String endpointKey) async {
    if (!_isSafeEndpointKey(endpointKey)) return;
    await load();
    final old = _memory[endpointKey];
    if (old == null) return; // only extend entries that already have a real success
    _remember(endpointKey, NatEndpointMemory(
      attempts: old.attempts, successes: old.successes, failStreak: old.failStreak,
      ewmaConnectMs: old.ewmaConnectMs, lastSuccessMs: old.lastSuccessMs,
      stableSuccesses: old.stableSuccesses + 1,
    ));
    await _save();
  }

  static Future<void> _save() {
    final next = _saveTail.then((_) async {
      final file = await _evidenceFile();
      final temporary = File('${file.path}.tmp');
      final sink = temporary.openWrite(mode: FileMode.writeOnly);
      try {
        // JSONL permits streaming restore/write without a global byte or
        // entry ceiling. Each endpoint contributes exactly one compact row.
        for (final entry in _memory.entries) {
          sink.writeln(jsonEncode(<String, Object?>{
            'key': entry.key,
            'value': entry.value.toJson(),
          }));
        }
        await sink.flush();
      } finally {
        await sink.close();
      }
      await temporary.rename(file.path);
    });
    _saveTail = next.catchError((Object error, StackTrace stack) {
      logError(error, stack);
    });
    return next;
  }

  /// First stage is cheap and broad; expensive transports are deferred until
  /// cheap compatible candidates have been exhausted. The stage is a ranking
  /// hint, never a hard ban on a valid user-supplied configuration.
  static NatAttemptStage stageFor({required int variantIndex, required bool isKcp,
      required bool isKnownWinner, required bool isCdnCompatible}) =>
      natStageFor(variantIndex: variantIndex, isKcp: isKcp,
          isKnownWinner: isKnownWinner, isCdnCompatible: isCdnCompatible);

  static List<T> rank<T>(Iterable<T> items, String Function(T) key) {
    return natStableSorted(items,
        (a, b) => scoreFor(key(b)).compareTo(scoreFor(key(a))));
  }
}

/// Multi-source reachability check (NNIE section A). Advisory only: it never
/// disables the VPN, never changes user settings and never blocks a connect.
/// Caller must run it while the tunnel is down, otherwise probes go through it.
class NatNetworkDiagnosis {
  // Re-evaluate more frequently so a mobile carrier route change is not
  // hidden behind a long-lived classification cache.
  static const Duration _ttl = Duration(minutes: 2);
  static const List<String> _domesticHosts = <String>[
    'www.aparat.com',
    'www.digikala.com',
    'divar.ir',
    'www.snapp.ir',
    'www.tsetmc.com',
    'www.irna.ir',
    'www.isna.ir',
    'www.tasnimnews.com',
    'www.cafebazaar.ir',
    'www.irancell.ir',
    'www.mci.ir',
    'www.tci.ir',
    'www.ito.gov.ir',
    'www.shaparak.ir',
    'www.time.ir',
    'www.varzesh3.com',
    'www.zoomit.ir',
    'www.filimo.com',
    'www.tapsi.ir',
    'www.rubika.ir',
    'eitaa.com',
    'balad.ir',
    'www.samanbank.ir',
    'www.farsnews.ir',
    'www.mehrnews.com',
    'www.khabaronline.ir',
    'www.shaparak.ir',
    'www.irib.ir',
    'www.technolife.ir',
  ];
  static const List<String> _globalHosts = <String>[
    'www.google.com',
    'www.cloudflare.com',
    'github.com',
    'www.wikipedia.org',
    'www.microsoft.com',
    'www.apple.com',
    'www.mozilla.org',
    'www.amazon.com',
    'www.fastly.com',
    'www.digitalocean.com',
    'www.youtube.com',
    'www.telegram.org',
    'www.reddit.com',
    'www.oracle.com',
    'www.debian.org',
    'www.kernel.org',
    'www.python.org',
    'www.npmjs.com',
    'www.docker.com',
  ];
  static const List<String> _globalResolvers = <String>[
    '8.8.8.8',
    '1.1.1.1',
    '9.9.9.9',
    '208.67.222.222',
    '8.26.56.26',
    '94.140.14.14',
  ];
  // Dedicated domestic DNS probes belong to this engine; they do not reuse
  // the general-purpose DNS scanner, its ranges, or its cached IP inventory.
  static const List<String> _domesticResolvers = <String>[
    '178.22.122.100', '185.51.200.2', '78.157.42.100',
    '78.157.42.101', '10.202.10.10', '10.202.10.11',
  ];
  static const List<String> _domesticDnsNames = <String>[
    'aparat.com', 'digikala.com', 'divar.ir', 'snapp.ir',
    'irna.ir', 'isna.ir', 'tsetmc.com', 'cafebazaar.ir',
  ];

  static NatNetworkClass current = NatNetworkClass.unknown;
  static DateTime? _checkedAt;
  static String? _identityAtCheck;
  static bool _running = false;
  static final NatSingleFlight<NatNetworkClass> _refreshFlight =
      NatSingleFlight<NatNetworkClass>();

  /// Network identity from local interfaces (no native code). Hashed, so the
  /// cache can tell "same network" from "network changed" without storing IPs.
  /// Public privacy-safe fingerprint for the 13-engine identity registry.
  /// Uses the shared physical-interface + default-route snapshot and returns
  /// only SHA-256; raw interface addresses never leave this method.
  static Future<String> identityFingerprint() => _identityHash();

  static Future<String> _identityHash() async {
    try {
      // Include active IPv4/IPv6 default routes. Interface addresses alone
      // miss Wi-Fi↔cellular egress changes when both links remain connected.
      final fingerprint = await KingNetworkFingerprint.capture();
      if (fingerprint.trim().isEmpty) return '';
      return sha256.convert(utf8.encode(fingerprint)).toString();
    } catch (_) {
      return '';
    }
  }

  /// A TCP SYN/ACK is not enough to call a route reachable. Complete a
  /// certificate-validated TLS handshake against the intended hostname.
  static Future<bool> _tlsOk(String host) =>
      NatProbeScheduler.run(() async {
    SecureSocket? socket;
    try {
      socket = await SecureSocket.connect(
        host,
        443,
        timeout: const Duration(seconds: 4),
      );
      return socket.peerCertificate != null;
    } catch (_) {
      return false;
    } finally {
      socket?.destroy();
    }
  });

  /// Used only as a secondary DNS-answer diagnostic. It is deliberately not
  /// treated as proof that the hostname's HTTPS service is healthy.
  static Future<bool> _tcpOpen(String host) =>
      NatProbeScheduler.run(() async {
    Socket? socket;
    try {
      socket = await Socket.connect(
        host,
        443,
        timeout: const Duration(seconds: 3),
      );
      return true;
    } catch (_) {
      return false;
    } finally {
      socket?.destroy();
    }
  });

  /// True when the national network is up but the international one is cut.
  /// Read by the search ordering (main.dart): Iran-hosted sources go first.
  static bool get preferDomestic =>
      current == NatNetworkClass.domesticOnlyLikely ||
      current == NatNetworkClass.dnsDegraded ||
      current == NatNetworkClass.transportRestricted;

  /// A strict majority is required for route reachability. Partial TLS
  /// success is preserved as partial evidence by NatProbeEvidence below.
  static bool hasRouteQuorum(Iterable<bool> samples) {
    final values = samples.toList(growable: false);
    if (values.isEmpty) return false;
    final successes = values.where((value) => value).length;
    return successes >= (values.length ~/ 2) + 1;
  }

  static Future<NatNetworkClass> refresh({bool force = false}) =>
      _refreshFlight.run(() => _refreshImpl(force: force));

  static Future<NatNetworkClass> _refreshImpl({bool force = false}) async {
    if (_running) return current;
    // Mark as running BEFORE the first await, so two callers cannot both pass
    // the guard while the identity hash is being computed.
    _running = true;
    try {
      final at = _checkedAt;
      final id = await _identityHash();
      if (!force && id.isNotEmpty && at != null && id == _identityAtCheck &&
          DateTime.now().difference(at) < _ttl) {
        return current;
      }
      // All probes start together. Awaiting the groups one after another made
      // the total time the SUM of their timeouts (a black-holed TCP connect
      // waits the full timeout), so the caller's deadline usually expired first.
      final domesticF = Future.wait(_domesticHosts.map(_tlsOk));
      final globalF = Future.wait(_globalHosts.map(_tlsOk));
      final globalDnsF = Future.wait(
          _globalResolvers.map((r) => NatProbeScheduler.run(() => NatDnsWireProbe.probe(r, 'google.com'))));
      final domesticDnsF = Future.wait([
        for (final resolver in _domesticResolvers)
          for (final domain in _domesticDnsNames)
            NatProbeScheduler.run(() => NatDnsWireProbe.probe(resolver, domain)),
      ]);
      final domesticTcp = await domesticF;
      final globalTcp = await globalF;
      final globalDnsRes = await globalDnsF;
      final domesticDnsRes = await domesticDnsF;
      final domesticDnsOk = domesticDnsRes.any((x) => x.ok);
      final globalDnsOk = globalDnsRes.any((x) => x.ok);
      final domesticTlsSuccesses = domesticTcp.where((x) => x).length;
      final globalTlsSuccesses = globalTcp.where((x) => x).length;
      final domesticTcpOk = hasRouteQuorum(domesticTcp);
      final globalTcpOk = hasRouteQuorum(globalTcp);
      // DNS poisoning / blockpage check: a resolver returned a public A answer,
      // yet no independent global TLS target completed a handshake, while the
      // domestic route has a majority. Two partial global successes must not
      // be mistaken for zero live targets merely because they missed quorum.
      var poison = false;
      final independentGlobalDnsResponders =
          globalDnsRes.where((result) => result.ok)
              .map((result) => result.server).toSet().length;
      if (independentGlobalDnsResponders >= 2 &&
          globalTlsSuccesses == 0 && domesticTcpOk) {
        final answered = [
          for (final result in globalDnsRes)
            if (result.ok) ...result.addresses,
        ].toSet().toList(growable: false);
        final reach = await Future.wait(answered.map(_tcpOpen));
        // A single resolver or one unresponsive CDN address is not enough to
        // claim poisoning. Require multiple independent resolver answers and
        // at least two separately checked destination IPs.
        poison = reach.length >= 2 && !reach.any((value) => value);
      }
      final afterIdentity = await _identityHash();
      if (id != afterIdentity && (id.isNotEmpty || afterIdentity.isNotEmpty)) {
        // The probe set crossed a Wi-Fi/cellular/default-route transition.
        // Discard the mixed snapshot; the next refresh samples the new path.
        current = NatNetworkClass.unknown;
        _checkedAt = null;
        _identityAtCheck = null;
        return current;
      }
      final ev = NatProbeEvidence(
        domesticDnsOk: domesticDnsOk,
        domesticTcpOk: domesticTcpOk,
        globalDnsOk: globalDnsOk,
        globalTcpOk: globalTcpOk,
        dnsPoisonSuspected: poison,
        sampleCount: domesticTcp.length + globalTcp.length +
            globalDnsRes.length + domesticDnsRes.length,
        domesticTlsSuccesses: domesticTlsSuccesses,
        domesticTlsSamples: domesticTcp.length,
        globalTlsSuccesses: globalTlsSuccesses,
        globalTlsSamples: globalTcp.length,
      );
      current = ev.classify();
      _checkedAt = DateTime.now();
      _identityAtCheck = id;
      dbg('NNIE-DIAG: ${natNetworkClassLabel(current)} '
          '(domesticTls=${domesticTcp.where((x) => x).length}/${domesticTcp.length} '
          'domesticDns=$domesticDnsOk globalTls=${globalTcp.where((x) => x).length}/${globalTcp.length} '
          'globalDns=${ev.globalDnsOk} poison=$poison)');
    } catch (e, st) {
      logError(e, st);
      current = NatNetworkClass.unknown;
    } finally {
      _running = false;
    }
    return current;
  }
}

/// Dedicated Smart Pilot link scanner. It verifies TLS handshakes against
/// fixed HTTPS targets and combines an independent IPv6 path probe. Its target
/// inventory is separate from general DNS/IP/SNI scanners; it never sweeps subnets.
class PilotNetworkProbe {
  // Reuse the complete independently curated route inventories. The route
  // quorum is computed from the actual number of destinations, so adding a
  // source never requires changing a hidden sample-count constant.
  static const List<String> domesticTargets = NatNetworkDiagnosis._domesticHosts;
  static const List<String> globalTargets = NatNetworkDiagnosis._globalHosts;
  static const Duration _timeout = Duration(milliseconds: 2600);
  static DateTime? _lastAt;
  static String? _lastIdentity;
  static NetworkEvidence _last = const NetworkEvidence(
    domestic: LinkHealth.unknown,
    global: LinkHealth.unknown,
  );
  static Future<NetworkEvidence>? _flight;
  static NetworkEvidence get current => _last;

  static void invalidate() {
    _last = const NetworkEvidence(
      domestic: LinkHealth.unknown,
      global: LinkHealth.unknown,
    );
    _lastAt = null;
    _lastIdentity = null;
  }

  static Future<NetworkEvidence> refresh({bool force = false}) async {
    final active = _flight;
    if (active != null) return active;
    final future = _refresh(force: force);
    _flight = future;
    try {
      return await future;
    } finally {
      if (identical(_flight, future)) _flight = null;
    }
  }

  /// Classifies only the attempted endpoint set. A strict majority is
  /// required for healthy; partial reachability stays degraded and an empty
  /// set stays unknown rather than being mistaken for an outage.
  static LinkHealth classifySamples(List<int?> samples) {
    if (samples.isEmpty) return LinkHealth.unknown;
    final successes = samples.whereType<int>().length;
    final quorum = (samples.length ~/ 2) + 1;
    if (successes >= quorum) return LinkHealth.healthy;
    if (successes > 0) return LinkHealth.degraded;
    return LinkHealth.unreachable;
  }

  /// The same strict-majority rule drives both LinkHealth and the exported
  /// TLS verification flags. Two of five successes remain degraded evidence.
  static bool tlsReachabilityVerified(List<int?> samples) =>
      classifySamples(samples) == LinkHealth.healthy;

  static Future<NetworkEvidence> _refresh({required bool force}) async {
    final identity = await _networkIdentity();
    final lastAt = _lastAt;
    if (!force && identity.isNotEmpty && lastAt != null &&
        identity == _lastIdentity &&
        DateTime.now().difference(lastAt) < const Duration(minutes: 2)) {
      return _last;
    }
    final domesticFuture = Future.wait(domesticTargets.map(_probeHttps));
    final globalFuture = Future.wait(globalTargets.map(_probeHttps));
    final domestic = await domesticFuture;
    final global = await globalFuture;
    // IPv6 path probes are independent of the TLS quorum. They can veto a
    // false "offline/domestic-only" inference, but never count as TLS success.
    final ipv6 = await PilotIpv6Probe.refresh(force: force);
    final afterIdentity = await _networkIdentity();
    if (identity != afterIdentity &&
        (identity.isNotEmpty || afterIdentity.isNotEmpty)) {
      _last = const NetworkEvidence(
        domestic: LinkHealth.unknown,
        global: LinkHealth.unknown,
      );
      _lastAt = null;
      _lastIdentity = null;
      return _last;
    }
    LinkHealth health(List<int?> samples) => classifySamples(samples);
    final sampledAt = DateTime.now();
    final endpointSamples = <PilotRouteEndpointSample>[
      for (var i = 0; i < domesticTargets.length; i++)
        PilotRouteEndpointSample(
          route: 'domestic',
          sourceId: 'pilot_tls:domestic:' + domesticTargets[i].toLowerCase(),
          sampledAt: sampledAt,
          attempted: true,
          tlsSucceeded: domestic[i] != null,
          latencyMs: domestic[i],
        ),
      for (var i = 0; i < globalTargets.length; i++)
        PilotRouteEndpointSample(
          route: 'global',
          sourceId: 'pilot_tls:global:' + globalTargets[i].toLowerCase(),
          sampledAt: sampledAt,
          attempted: true,
          tlsSucceeded: global[i] != null,
          latencyMs: global[i],
        ),
    ];
    _last = NetworkEvidence(
      domestic: health(domestic),
      global: health(global),
      domesticSamples: domestic.length,
      globalSamples: global.length,
      domesticSuccesses: domestic.whereType<int>().length,
      globalSuccesses: global.whereType<int>().length,
      domesticLatencyMs: _median(domestic),
      globalLatencyMs: _median(global),
      domesticTlsReachabilityVerified: tlsReachabilityVerified(domestic),
      globalTlsReachabilityVerified: tlsReachabilityVerified(global),
      domesticIpv6Successes: ipv6.domesticIpv6Successes,
      globalIpv6Successes: ipv6.globalIpv6Successes,
      domesticIpv6LatencyMs: ipv6.domesticIpv6LatencyMs,
      globalIpv6LatencyMs: ipv6.globalIpv6LatencyMs,
      endpointSamples: List<PilotRouteEndpointSample>.unmodifiable(endpointSamples),
    );
    _lastAt = DateTime.now();
    _lastIdentity = identity;
    dbg('PILOT-TLS-PROBE: domestic=${domestic.whereType<int>().length}/${domestic.length} '
        'global=${global.whereType<int>().length}/${global.length} '
        'latencyDomestic=${_median(domestic)}ms latencyGlobal=${_median(global)}ms '
        'ipv6Domestic=${ipv6.domesticIpv6Successes} ipv6Global=${ipv6.globalIpv6Successes}');
    return _last;
  }

  static Future<int?> _probeHttps(String host) =>
      NatProbeScheduler.run(() async {
    final watch = Stopwatch()..start();
    SecureSocket? socket;
    try {
      socket = await SecureSocket.connect(host, 443, timeout: _timeout);
      watch.stop();
      return watch.elapsedMilliseconds;
    } catch (_) {
      return null;
    } finally {
      socket?.destroy();
    }
  });

  static int? _median(List<int?> values) {
    final sorted = values.whereType<int>().toList()..sort();
    return sorted.isEmpty ? null : sorted[sorted.length ~/ 2];
  }

  static Future<String> _networkIdentity() async {
    try {
      // Share the route-aware physical fingerprint with the scan guard so
      // cached TLS/IPv6 evidence expires immediately after default-egress
      // changes even when Wi-Fi and cellular interfaces are both still up.
      final fingerprint = await KingNetworkFingerprint.capture();
      if (fingerprint.trim().isEmpty) return '';
      return sha256.convert(utf8.encode(fingerprint)).toString();
    } catch (_) {
      return '';
    }
  }
}

/// IPv6 reachability is deliberately independent from the TLS route quorum.
/// A successful IPv6 TCP connect is path evidence only, not proof of HTTPS or
/// successful VPN tunnel traffic.
class PilotIpv6Evidence {
  const PilotIpv6Evidence({
    this.domesticIpv6Successes = 0,
    this.globalIpv6Successes = 0,
    this.domesticIpv6LatencyMs,
    this.globalIpv6LatencyMs,
  });

  final int domesticIpv6Successes;
  final int globalIpv6Successes;
  final int? domesticIpv6LatencyMs;
  final int? globalIpv6LatencyMs;

  Map<String, Object?> toMap() => <String, Object?>{
    'domesticIpv6Successes': domesticIpv6Successes,
    'globalIpv6Successes': globalIpv6Successes,
    'domesticIpv6LatencyMs': domesticIpv6LatencyMs,
    'globalIpv6LatencyMs': globalIpv6LatencyMs,
  };
}

class PilotIpv6Probe {
  static const Duration _timeout = Duration(milliseconds: 2600);
  static DateTime? _lastAt;
  static String? _lastIdentity;
  static PilotIpv6Evidence _last = const PilotIpv6Evidence();
  static Future<PilotIpv6Evidence>? _flight;

  static PilotIpv6Evidence get current => _last;

  static void invalidate() {
    _last = const PilotIpv6Evidence();
    _lastAt = null;
    _lastIdentity = null;
  }

  static Future<PilotIpv6Evidence> refresh({bool force = false}) async {
    final active = _flight;
    if (active != null) return active;
    final future = _refresh(force: force);
    _flight = future;
    try {
      return await future;
    } finally {
      if (identical(_flight, future)) _flight = null;
    }
  }

  static Future<PilotIpv6Evidence> _refresh({required bool force}) async {
    final identity = await PilotNetworkProbe._networkIdentity();
    final lastAt = _lastAt;
    if (!force && identity.isNotEmpty && lastAt != null &&
        identity == _lastIdentity &&
        DateTime.now().difference(lastAt) < const Duration(minutes: 2)) {
      return _last;
    }
    final domesticFuture = Future.wait(
      PilotNetworkProbe.domesticTargets.map(_probeIpv6),
    );
    final globalFuture = Future.wait(
      PilotNetworkProbe.globalTargets.map(_probeIpv6),
    );
    final domestic = await domesticFuture;
    final global = await globalFuture;
    final afterIdentity = await PilotNetworkProbe._networkIdentity();
    if (identity != afterIdentity &&
        (identity.isNotEmpty || afterIdentity.isNotEmpty)) {
      _last = const PilotIpv6Evidence();
      _lastAt = null;
      _lastIdentity = null;
      return _last;
    }
    _last = PilotIpv6Evidence(
      domesticIpv6Successes: domestic.whereType<int>().length,
      globalIpv6Successes: global.whereType<int>().length,
      domesticIpv6LatencyMs: _median(domestic),
      globalIpv6LatencyMs: _median(global),
    );
    _lastAt = DateTime.now();
    _lastIdentity = identity;
    dbg('PILOT-IPV6-PROBE: domestic=${_last.domesticIpv6Successes}/${domestic.length} '
        'global=${_last.globalIpv6Successes}/${global.length} '
        'latencyDomestic=${_last.domesticIpv6LatencyMs}ms '
        'latencyGlobal=${_last.globalIpv6LatencyMs}ms');
    return _last;
  }

  static Future<int?> _probeIpv6(String host) =>
      NatProbeScheduler.run(() async {
    final watch = Stopwatch()..start();
    try {
      final addresses = await InternetAddress.lookup(
        host,
        type: InternetAddressType.IPv6,
      ).timeout(_timeout);
      for (final address in addresses) {
        if (address.type != InternetAddressType.IPv6) continue;
        Socket? socket;
        try {
          socket = await Socket.connect(address, 443, timeout: _timeout);
          watch.stop();
          return watch.elapsedMilliseconds;
        } catch (_) {
          // Try another AAAA address for the same endpoint.
        } finally {
          socket?.destroy();
        }
      }
      return null;
    } catch (_) {
      return null;
    }
  });

  static int? _median(List<int?> values) {
    final sorted = values.whereType<int>().toList()..sort();
    return sorted.isEmpty ? null : sorted[sorted.length ~/ 2];
  }
}

/// Corroborates Smart Pilot's TLS/IPv6 evidence with the independent
/// DNS + multi-host diagnosis. A contradiction preserves the last route;
/// weaker DNS/transport evidence never overrides a verified TLS quorum.
PilotNetworkStrategy corroboratePilotStrategy(
  PilotNetworkStrategy pilot,
  NatNetworkClass diagnosis,
) {
  if (pilot == PilotNetworkStrategy.domestic &&
      diagnosis == NatNetworkClass.globalReachable) {
    return PilotNetworkStrategy.preserve;
  }
  if (pilot == PilotNetworkStrategy.global &&
      diagnosis == NatNetworkClass.domesticOnlyLikely) {
    return PilotNetworkStrategy.preserve;
  }
  if (pilot == PilotNetworkStrategy.offline &&
      (diagnosis == NatNetworkClass.globalReachable ||
       diagnosis == NatNetworkClass.domesticOnlyLikely)) {
    // A positive multi-host TLS diagnosis contradicts the dedicated probe's
    // all-failed quorum. DNS degradation or transport restriction alone is
    // weaker evidence: it must not suppress local-source fallback when every
    // domestic/global TLS target and both IPv6 path groups failed.
    return PilotNetworkStrategy.preserve;
  }
  return pilot;
}

bool _pilotEvidenceTimesMatch(
  DateTime? routeAt,
  DateTime? ipv6At, {
  DateTime? now,
}) {
  final at = now ?? DateTime.now();
  if (routeAt == null || ipv6At == null ||
      routeAt.isAfter(at) || ipv6At.isAfter(at) ||
      at.difference(routeAt) > const Duration(minutes: 2) ||
      at.difference(ipv6At) > const Duration(minutes: 2)) {
    return false;
  }
  final spread = routeAt.isAfter(ipv6At)
      ? routeAt.difference(ipv6At)
      : ipv6At.difference(routeAt);
  return spread <= const Duration(seconds: 30);
}

NetworkEvidence currentPilotNetworkEvidence() {
  final routeIdentity = PilotNetworkProbe._lastIdentity;
  final ipv6Identity = PilotIpv6Probe._lastIdentity;
  final routeAt = PilotNetworkProbe._lastAt;
  final ipv6At = PilotIpv6Probe._lastAt;
  if (routeIdentity == null ||
      routeIdentity.isEmpty ||
      routeIdentity != ipv6Identity ||
      !_pilotEvidenceTimesMatch(routeAt, ipv6At)) {
    return const NetworkEvidence(
      domestic: LinkHealth.unknown,
      global: LinkHealth.unknown,
    );
  }
  return PilotNetworkProbe.current.withIpv6Evidence(
    domesticIpv6Successes: PilotIpv6Probe.current.domesticIpv6Successes,
    globalIpv6Successes: PilotIpv6Probe.current.globalIpv6Successes,
    domesticIpv6LatencyMs: PilotIpv6Probe.current.domesticIpv6LatencyMs,
    globalIpv6LatencyMs: PilotIpv6Probe.current.globalIpv6LatencyMs,
  );
}

Future<NetworkEvidence> refreshPilotNetworkEvidence({bool force = false}) async {
  final identityBefore = await PilotNetworkProbe._networkIdentity();
  if (identityBefore.isEmpty) {
    PilotNetworkProbe.invalidate();
    PilotIpv6Probe.invalidate();
    return const NetworkEvidence(
      domestic: LinkHealth.unknown,
      global: LinkHealth.unknown,
    );
  }
  final samples = await Future.wait<Object>(<Future<Object>>[
    PilotNetworkProbe.refresh(force: force),
    PilotIpv6Probe.refresh(force: force),
  ]);
  final identityAfter = await PilotNetworkProbe._networkIdentity();
  if (identityAfter.isEmpty ||
      identityBefore != identityAfter ||
      PilotNetworkProbe._lastIdentity != identityBefore ||
      PilotIpv6Probe._lastIdentity != identityBefore ||
      !_pilotEvidenceTimesMatch(
        PilotNetworkProbe._lastAt,
        PilotIpv6Probe._lastAt,
      )) {
    // The TLS and IPv6 passes must belong to one physical egress snapshot.
    // Never combine results collected across Wi-Fi/cellular handover.
    PilotNetworkProbe.invalidate();
    PilotIpv6Probe.invalidate();
    return const NetworkEvidence(
      domestic: LinkHealth.unknown,
      global: LinkHealth.unknown,
    );
  }
  final route = samples[0] as NetworkEvidence;
  final ipv6 = samples[1] as PilotIpv6Evidence;
  final merged = route.withIpv6Evidence(
    domesticIpv6Successes: ipv6.domesticIpv6Successes,
    globalIpv6Successes: ipv6.globalIpv6Successes,
    domesticIpv6LatencyMs: ipv6.domesticIpv6LatencyMs,
    globalIpv6LatencyMs: ipv6.globalIpv6LatencyMs,
  );
  KingUniversalEngine.ingestPilotNetworkEvidence(merged);
  return merged;
}

String natNetworkClassLabel(NatNetworkClass value) => switch (value) {
      NatNetworkClass.globalReachable => 'دسترسی جهانی برقرار',
      NatNetworkClass.domesticOnlyLikely => 'احتمالاً فقط مسیرهای داخلی فعال‌اند',
      NatNetworkClass.dnsDegraded => 'اختلال یا دست‌کاری DNS محتمل است',
      NatNetworkClass.transportRestricted => 'محدودیت مسیر یا پروتکل محتمل است',
      NatNetworkClass.unknown => 'وضعیت شبکه نامشخص است',
    };

/// NNIE-UI: shows the national-network diagnosis to the user (it used to exist
/// only in the debug log). Visible only while disconnected, because the probes
/// must run with the tunnel down. It never changes a setting by itself.
class NatNetHintCard extends StatefulWidget {
  const NatNetHintCard({super.key, required this.enabled});

  final bool enabled;

  @override
  State<NatNetHintCard> createState() => _NatNetHintCardState();
}

class _NatNetHintCardState extends State<NatNetHintCard> {
  NatNetworkClass _cls = NatNetworkDiagnosis.current;
  bool _checking = false;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _check();
    _timer = Timer.periodic(const Duration(seconds: 90), (_) => _check());
  }

  @override
  void didUpdateWidget(covariant NatNetHintCard old) {
    super.didUpdateWidget(old);
    // Re-check at the moment the user disconnects, not only on the timer.
    if (widget.enabled && !old.enabled) _check();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _check() async {
    if (!widget.enabled || _checking) return;
    _checking = true;
    try {
      final c = await NatNetworkDiagnosis.refresh()
          .timeout(const Duration(seconds: 6), onTimeout: () => NatNetworkDiagnosis.current);
      if (mounted) setState(() => _cls = c);
    } catch (e, st) {
      logError(e, st);
    } finally {
      _checking = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.enabled) return const SizedBox.shrink();
    final nationalLikely = _cls == NatNetworkClass.domesticOnlyLikely ||
        _cls == NatNetworkClass.dnsDegraded ||
        _cls == NatNetworkClass.transportRestricted;
    final label = _checking && _cls == NatNetworkClass.unknown
        ? 'در حال بررسی شبکه…'
        : natNetworkClassLabel(_cls);
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 2, 12, 4),
      child: Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(12),
          border: Border.all(
              color: nationalLikely ? const Color(0xFFD9AE55) : Colors.grey.withOpacity(0.4)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('وضعیت شبکه: $label',
                textAlign: TextAlign.center, style: const TextStyle(fontSize: 12)),
            if (nationalLikely) ...[
              const SizedBox(height: 6),
              const Text(
                'اینترنت جهانی محدود به نظر می‌رسد؛ خلبان هوشمند اصلی به‌صورت خودکار راهبرد داخلی را انتخاب می‌کند. '
                'برنامه سرورهای ایران‌محور را در اولویت قرار می‌دهد.',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 12),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
