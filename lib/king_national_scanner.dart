part of 'main.dart';

// KING NATIONAL SCANNER (KNS)
// Unified registry/strategy layer over the existing national scanners.
// It preserves nip_scan, DNS/IP/SNI scanners and the Xray variant compiler.

enum KingNatCapabilityStatus {
  implementedVerified,
  implementedUntested,
  adapterAvailable,
  requiresServerInfrastructure,
  researchOnly,
  incompatible,
  rejectedForSecurityReasons,
}

class KingNatCapability {
  const KingNatCapability({
    required this.id,
    required this.family,
    required this.status,
    required this.source,
    required this.note,
    this.android = true,
    this.evidenceCount = 0,
    this.variantCount = 0,
  });

  final String id;
  final String family;
  final KingNatCapabilityStatus status;
  final String source;
  final String note;
  final bool android;
  final int evidenceCount;
  final int variantCount;

  String get statusLabel {
    switch (status) {
      case KingNatCapabilityStatus.implementedVerified:
        return 'Implemented & Verified';
      case KingNatCapabilityStatus.implementedUntested:
        return 'Implemented but Untested';
      case KingNatCapabilityStatus.adapterAvailable:
        return 'Adapter Available';
      case KingNatCapabilityStatus.requiresServerInfrastructure:
        return 'Requires Server Infrastructure';
      case KingNatCapabilityStatus.researchOnly:
        return 'Research Only';
      case KingNatCapabilityStatus.incompatible:
        return 'Incompatible';
      case KingNatCapabilityStatus.rejectedForSecurityReasons:
        return 'Rejected for Security Reasons';
    }
  }

  Map<String, Object?> toMap() => <String, Object?>{
        'id': id,
        'family': family,
        'status': statusLabel,
        'source': source,
        'note': note,
        'android': android,
        'evidenceCount': evidenceCount,
        'variantCount': variantCount,
      };
}

class _KingNatVariantStats {
  int attempts = 0;
  int successes = 0;
  int failures = 0;
  double? latencyEwmaMs;
  DateTime? lastAt;
  double get confidence => (successes + 1) / (attempts + 2);
}

/// A distinct fourth connection mode; it is not Smart/Auto.
bool scannerMode = false;
bool? _scannerTargetNationalMode;

enum KingNatScanPhase { idle, diagnosis, dns, domain, ip, sniAlpn, config, complete, cancelled }

class KingNatScanReport {
  const KingNatScanReport({
    required this.completed, required this.timedOut, required this.networkClass,
    required this.nationalMode, required this.dnsResolvers, required this.domainEndpoints,
    required this.ipEndpoints, required this.sniHandshakes, required this.alpnNegotiations,
    required this.configsValidated, required this.elapsedMs, this.warnings = const <String>[],
    this.domesticTlsSuccesses = 0, this.globalTlsSuccesses = 0,
    this.domesticLatencyMs, this.globalLatencyMs,
    this.networkConfidence = 0, this.inventoryPassComplete = false,
    this.sliceYielded = false,
    this.domesticIpv6Successes = 0, this.globalIpv6Successes = 0,
    this.domesticIpv6LatencyMs, this.globalIpv6LatencyMs,
  });
  final bool completed, timedOut, nationalMode;
  final NatNetworkClass networkClass;
  final int dnsResolvers, domainEndpoints, ipEndpoints;
  final int sniHandshakes, alpnNegotiations, configsValidated, elapsedMs;
  final int domesticTlsSuccesses, globalTlsSuccesses;
  final int? domesticLatencyMs, globalLatencyMs;
  final double networkConfidence;
  final bool inventoryPassComplete, sliceYielded;
  final int domesticIpv6Successes, globalIpv6Successes;
  final int? domesticIpv6LatencyMs, globalIpv6LatencyMs;
  final List<String> warnings;
  String get summary => 'اسکن این نوبت: DNS $dnsResolvers • دامنه/IP $domainEndpoints • IP $ipEndpoints • SNI $sniHandshakes • ALPN $alpnNegotiations • IPv6 داخلی/جهانی $domesticIpv6Successes/$globalIpv6Successes • کانفیگ ساختاری $configsValidated • موجودی IP: ${inventoryPassComplete ? 'کامل' : 'ادامه از Cursor ذخیره‌شده'}';
  Map<String, Object?> toMap() => <String, Object?>{
    'completed': completed, 'timedOut': timedOut,
    'networkClass': natNetworkClassLabel(networkClass), 'nationalMode': nationalMode,
    'dnsResolvers': dnsResolvers, 'domainEndpoints': domainEndpoints, 'ipEndpoints': ipEndpoints,
    'sniHandshakes': sniHandshakes, 'alpnNegotiations': alpnNegotiations,
    'configsValidated': configsValidated,
    'configsStructurallyValidated': configsValidated,
    'domesticTlsSuccesses': domesticTlsSuccesses,
    'globalTlsSuccesses': globalTlsSuccesses,
    'domesticLatencyMs': domesticLatencyMs,
    'globalLatencyMs': globalLatencyMs,
    'networkConfidence': networkConfidence,
    'inventoryPassComplete': inventoryPassComplete,
    'sliceYielded': sliceYielded,
    'domesticIpv6Successes': domesticIpv6Successes,
    'globalIpv6Successes': globalIpv6Successes,
    'domesticIpv6LatencyMs': domesticIpv6LatencyMs,
    'globalIpv6LatencyMs': globalIpv6LatencyMs,
    'elapsedMs': elapsedMs, 'warnings': warnings,
  };
}

class KingNationalScannerEngine {
  KingNationalScannerEngine._();

  static const String _prefsKey = 'king_nat_strategy_memory_v1';
  static final Map<String, Map<int, _KingNatVariantStats>> _history =
      <String, Map<int, _KingNatVariantStats>>{};
  static final Map<String, int> _featureEvidence = <String, int>{};
  static final Map<String, int> _sniPreferences = <String, int>{};
  static final Map<String, String> _alpnPreferences = <String, String>{};
  static int _sniProbeEvidence = 0, _alpnProbeEvidence = 0;
  static int _recordCount = 0;
  static KingNatScanPhase _scanPhase = KingNatScanPhase.idle;
  static KingNatScanReport? _lastScanReport;
  static Future<KingNatScanReport>? _scanFlight;
  static String _lastPlanKey = '';
  static bool _loaded = false;
  static bool _persistDirty = false;
  static Future<void>? _loadFlight;
  static Future<void>? _persistFlight;

  /// Legacy profile key used to read learning saved before operator-aware
  /// strategy partitioning. New outcomes are written only to the scoped key.
  static String _legacyProfileKey(Server s) {
    final protocol = s.link.contains('://')
        ? s.link.substring(0, s.link.indexOf('://')).toLowerCase()
        : 'unknown';
    final network = nationalMode ? 'national' : 'global';
    final transport = s.net.toLowerCase();
    final security = s.reality ? 'reality' : (s.cdn ? 'cdn-tls' : 'direct');
    final hostHash =
        sha256.convert(utf8.encode(s.host.toLowerCase())).toString().substring(0, 16);
    return <String>[
      network, protocol, transport, security, s.port.toString(), hostHash
    ].join('|');
  }

  /// Privacy-preserving strategy profile. Raw host, UUID, credentials, and
  /// raw config are never persisted. Operator/ASN context separates Wi-Fi and
  /// carrier-specific learning while the legacy profile remains a read fallback.
  static String profileKey(Server s) {
    final protocol = s.link.contains('://')
        ? s.link.substring(0, s.link.indexOf('://')).toLowerCase()
        : 'unknown';
    final network = nationalMode ? 'national' : 'global';
    final operator = natOpKey.trim().replaceAll(
      RegExp(r'[^a-zA-Z0-9_|:-]'), '',
    );
    final operatorKey = operator.isEmpty || operator == 'x'
        ? 'unknown'
        : operator;
    final transport = s.net.toLowerCase();
    final security = s.reality ? 'reality' : (s.cdn ? 'cdn-tls' : 'direct');
    final hostHash =
        sha256.convert(utf8.encode(s.host.toLowerCase())).toString().substring(0, 16);
    return <String>[
      network, operatorKey, protocol, transport, security, s.port.toString(), hostHash
    ].join('|');
  }

  static Future<void> load() async {
    if (_loaded) return;
    final active = _loadFlight;
    if (active != null) { await active; return; }
    final future = _loadFromPreferences();
    _loadFlight = future;
    try {
      await future;
      if (_persistDirty) _schedulePersist();
    } finally {
      if (identical(_loadFlight, future)) _loadFlight = null;
    }
  }

  /// Isolates preference-backed learning tests from previous process runs.
  static Future<void> resetForTesting() async {
    final pending = _persistFlight;
    if (pending != null) {
      try { await pending; } catch (_) {}
    }
    _history.clear();
    _featureEvidence.clear();
    _sniPreferences.clear();
    _alpnPreferences.clear();
    _sniProbeEvidence = 0;
    _alpnProbeEvidence = 0;
    _recordCount = 0;
    _scanPhase = KingNatScanPhase.idle;
    _lastScanReport = null;
    _lastPlanKey = '';
    _loaded = false;
    _persistDirty = false;
    _loadFlight = null;
    _persistFlight = null;
    // Unit tests may run without a platform path-provider binding. Resetting
    // in-memory learning must still work in that environment; production disk
    // persistence remains covered by the normal loader/writer path.
    try {
      final file = await _strategyStoreFile();
      if (await file.exists()) await file.delete();
    } catch (_) {}
  }

  static Future<void> _loadFromPreferences() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      var hasDiskStore = false;
      String? raw;
      try {
        final storeFile = await _strategyStoreFile();
        hasDiskStore = await storeFile.exists();
        if (hasDiskStore) raw = await storeFile.readAsString();
      } catch (_) {
        // Platform storage may be unavailable in pure unit tests or during
        // transient Android storage failures. Fall back to preferences.
      }
      raw ??= prefs.getString(_prefsKey);
      if (raw == null || raw.isEmpty) return;
      final decoded = jsonDecode(raw);
      if (decoded is! Map || (decoded['version'] != 1 && decoded['version'] != 2 && decoded['version'] != 3 && decoded['version'] != 4)) return;
      final profiles = decoded['profiles'];
      if (profiles is! Map) return;
      final rawSni = decoded['sni'];
      if (rawSni is Map) {
        for (final entry in rawSni.entries) {
          final key = entry.key.toString();
          final index = entry.value;
          if (key.isNotEmpty && key.length <= 256 && index is num &&
              index.toInt() >= 0 && index.toInt() < natFrontSnis.length &&
              InternetAddress.tryParse(natFrontSnis[index.toInt()]) == null) {
            _sniPreferences[key] = index.toInt();
          }
        }
      }
      final rawSniEvidence = decoded['sniEvidence'];
      if (rawSniEvidence is num && rawSniEvidence >= 0) {
        _sniProbeEvidence = rawSniEvidence.toInt();
      }
      final rawAlpn = decoded['alpn'];
      if (rawAlpn is Map) {
        for (final entry in rawAlpn.entries) {
          final key = entry.key.toString();
          final value = entry.value?.toString() ?? '';
          if (key.isNotEmpty && key.length <= 256 &&
              (value == 'h2' || value == 'http/1.1')) {
            _alpnPreferences[key] = value;
          }
        }
      }
      final rawAlpnEvidence = decoded['alpnEvidence'];
      if (rawAlpnEvidence is num && rawAlpnEvidence >= 0) {
        _alpnProbeEvidence = rawAlpnEvidence.toInt();
      }
      final orderedProfiles = profiles.entries.where((entry) =>
          entry.key.toString().isNotEmpty && entry.key.toString().length <= 256 &&
          entry.value is Map).toList()
        ..sort((a, b) {
          DateTime newest(Object? raw) {
            var result = DateTime.fromMillisecondsSinceEpoch(0);
            if (raw is Map) {
              for (final value in raw.values) {
                if (value is Map && value['t'] is num) {
                  final stamp = (value['t'] as num).toInt();
                  if (stamp > result.millisecondsSinceEpoch) {
                    result = DateTime.fromMillisecondsSinceEpoch(stamp);
                  }
                }
              }
            }
            return result;
          }
          return newest(b.value).compareTo(newest(a.value));
        });
      for (final profileEntry in orderedProfiles) {
        final rawVariants = profileEntry.value;
        if (rawVariants is! Map) continue;
        final variants = <int, _KingNatVariantStats>{};
        for (final variantEntry
            in rawVariants.entries) {
          final variant = int.tryParse(variantEntry.key.toString());
          final values = variantEntry.value;
          if (variant == null ||
              variant < 0 ||
              variant >= _natSpecs.length ||
              values is! Map) continue;
          final attempts = values['a'];
          final successes = values['s'];
          final failures = values['f'];
          if (attempts is! num || successes is! num || failures is! num) continue;
          final safeAttempts = attempts.toInt().clamp(0, 0x7fffffffffffffff).toInt();
          final safeSuccesses = successes.toInt().clamp(0, safeAttempts).toInt();
          final safeFailures = failures.toInt()
              .clamp(0, safeAttempts - safeSuccesses).toInt();
          final stat = _KingNatVariantStats()
            ..attempts = safeAttempts
            ..successes = safeSuccesses
            ..failures = safeFailures;
          final latency = values['l'];
          if (latency is num && latency > 0) stat.latencyEwmaMs = latency.toDouble();
          final stamp = values['t'];
          if (stamp is num && stamp > 0) {
            stat.lastAt = DateTime.fromMillisecondsSinceEpoch(stamp.toInt());
          }
          variants[variant] = stat;
          if (stat.successes > 0) {
            for (final id in _featuresFor(_natSpecs[variant])) {
              _featureEvidence[id] = (_featureEvidence[id] ?? 0) + stat.successes;
            }
          }
        }
        if (variants.isNotEmpty) {
          _history[profileEntry.key.toString()] = variants;
        }
      }
      _rebuildLearningTotals();
      if (!hasDiskStore && raw != null && raw.isNotEmpty) {
        _persistDirty = true;
      }
    } catch (e, st) {
      logError(e, st);
    } finally {
      _loaded = true;
    }
  }

  static void _schedulePersist() {
    _persistDirty = true;
    if (_persistFlight != null) return;
    final future = _persistLoop();
    _persistFlight = future;
    future.whenComplete(() {
      if (identical(_persistFlight, future)) _persistFlight = null;
      if (_persistDirty) _schedulePersist();
    });
  }

  static Future<File> _strategyStoreFile() async {
    final directory = await getApplicationSupportDirectory();
    return File('${directory.path}/king_nat_strategy_memory_v1.json');
  }

  static Future<void> _persistLoop() async {
    while (_persistDirty) {
      _persistDirty = false;
      try {
        final profiles = <String, Object?>{};
        for (final profileEntry in _history.entries) {
          final variants = <String, Object?>{};
          for (final variantEntry in profileEntry.value.entries) {
            final stat = variantEntry.value;
            variants[variantEntry.key.toString()] = <String, Object?>{
              'a': stat.attempts,
              's': stat.successes,
              'f': stat.failures,
              'l': stat.latencyEwmaMs,
              't': stat.lastAt?.millisecondsSinceEpoch ?? 0,
            };
          }
          profiles[profileEntry.key] = variants;
        }
        final file = await _strategyStoreFile();
        final temporary = File('${file.path}.tmp');
        await temporary.writeAsString(
          jsonEncode(<String, Object?>{
            'version': 4,
            'profiles': profiles,
            'sni': _sniPreferences,
            'alpn': _alpnPreferences,
            'sniEvidence': _sniProbeEvidence,
            'alpnEvidence': _alpnProbeEvidence,
          }),
          flush: true,
        );
        // Same-directory rename replaces the previous snapshot atomically on Android.
        await temporary.rename(file.path);
      } catch (e, st) {
        logError(e, st);
      }
    }
  }

  static int _strategyCost(_NatSpec x) {
    var cost = 0;
    if (x.fp != null) cost += 1;
    if (x.alpn != null) cost += 1;
    if (x.frag != null) cost += 3;
    if (x.sniSwap != null) cost += 4;
    if (x.sniHost) cost += 2;
    if (x.other) cost += 3;
    if (x.port) cost += 3;
    if (x.clean) cost += 4;
    if (x.doh != null) cost += 2;
    if (x.noise) cost += 2;
    if (x.ed) cost += 2;
    if (x.mode != null) cost += 5;
    if (x.mss != null) cost += 1;
    return cost;
  }

  /// Uses the existing variant generator as source of truth. The plain
  /// configuration stays first; compatible candidates are then ranked using
  /// per-destination evidence, negative learning and transformation cost.
  static List<int> planVariants(Server server, {bool full = false}) {
    final proposed = _natOrder(server, full: full);
    final facts = _NatFacts(server);
    final result = <int>[];
    final seen = <int>{};

    for (final code in proposed) {
      final variant = code % _natCodeBase;
      if (variant < 0 || variant >= _natSpecs.length) continue;
      if (!seen.add(code)) continue;
      if (variant != 0) {
        if (natRetired(variant) || natVariantCooling(variant)) continue;
        if (!_natAppliesF(facts, variant)) continue;
        if (server.reality && _natChangesAddr(variant)) continue;
      }
      result.add(code);
    }

    if (!result.any((v) => v % _natCodeBase == 0)) {
      result.insert(0, 0);
    } else {
      final baseAt = result.indexWhere((v) => v % _natCodeBase == 0);
      if (baseAt > 0) result.insert(0, result.removeAt(baseAt));
    }

    final activeProfileKey = profileKey(server);
    final legacyProfileKey = _legacyProfileKey(server);
    final profile = _history[activeProfileKey];
    final legacyProfile = _history[legacyProfileKey];
    if (((profile?.isNotEmpty ?? false) ||
            (legacyProfile?.isNotEmpty ?? false)) &&
        result.length > 3) {
      // Preserve the original config and the first cached/priority candidate.
      final fixedPrefix = result.take(2).toList();
      final tail = result.skip(fixedPrefix.length).toList();
      tail.sort((a, b) {
        double score(int code, int position) {
          final variant = code % _natCodeBase;
          final stats = profile?[variant] ?? legacyProfile?[variant];
          if (stats == null || stats.attempts < 2) {
            return -position * 0.001;
          }
          var value = (stats.confidence * 100) -
              (stats.failures * 2.5) -
              _strategyCost(_natSpecs[variant]) -
              (position * 0.001);
          final latency = stats.latencyEwmaMs;
          if (latency != null) value -= min(20.0, latency / 100.0).toDouble();
          final preferredSni = _sniPreferences[activeProfileKey] ??
              _sniPreferences[legacyProfileKey];
          if (preferredSni != null && _natSpecs[variant].sniSwap == preferredSni) value += 18;
          final preferredAlpn = _alpnPreferences[activeProfileKey] ??
              _alpnPreferences[legacyProfileKey];
          final candidateAlpn = _natSpecs[variant].alpn;
          if (preferredAlpn != null && candidateAlpn != null &&
              candidateAlpn.split(',').contains(preferredAlpn)) value += 8;
          return value;
        }
        return score(b, result.indexOf(b))
            .compareTo(score(a, result.indexOf(a)));
      });
      result
        ..clear()
        ..addAll(fixedPrefix)
        ..addAll(tail);
    }

    final key = profileKey(server) + '|n=' + result.length.toString();
    if (_lastPlanKey != key) {
      _lastPlanKey = key;
      dbg('KNS-PLAN: profile=' + profileKey(server) +
          ' • candidates=' + result.length.toString() +
          ' • registry=' + registry.length.toString() +
          ' • original-first=1');
    }
    return List<int>.unmodifiable(result);
  }

  /// Called only after CONNECTED + Android TUN + a real outbound traffic probe.
  /// Core delay alone is never recorded as a successful strategy.
  static void recordVariantOutcome(
    int variant,
    bool success, {
    String? profile,
    int? latencyMs,
  }) {
    if (variant < 0 || variant >= _natSpecs.length) return;
    final key = (profile == null || profile.isEmpty) ? 'default' : profile;
    final profiles =
        _history.putIfAbsent(key, () => <int, _KingNatVariantStats>{});
    final stats = profiles.putIfAbsent(variant, _KingNatVariantStats.new);
    stats.attempts++;
    KingNatSubsystemEngine.recordCompatibilityEvaluation(
      evaluated: 1,
      accepted: success ? 1 : 0,
      allResolved: false,
    );
    if (success) {
      stats.successes++;
      for (final id in _featuresFor(_natSpecs[variant])) {
        _featureEvidence[id] = (_featureEvidence[id] ?? 0) + 1;
        if (id == 'tls_hello_fragmentation') {
          // recordVariantOutcome is called only after CONNECTED + TUN + real traffic.
          KingNatSubsystemEngine.recordTransformationExecution(
            adapterId: 'xray_freedom_tls_fragment',
            applied: true,
            tunnelTrafficPassed: true,
            coverageComplete: false,
          );
        }
      }
    } else {
      stats.failures++;
    }
    if (latencyMs != null && latencyMs > 0) {
      final oldLatency = stats.latencyEwmaMs;
      stats.latencyEwmaMs = oldLatency == null ? latencyMs.toDouble() : oldLatency * 0.75 + latencyMs * 0.25;
    }
    stats.lastAt = DateTime.now();
    _recordCount++;
    _schedulePersist();

    _rebuildLearningTotals();
  }

  static void _rebuildLearningTotals() {
    _featureEvidence.clear();
    var records = 0;
    for (final variants in _history.values) {
      for (final entry in variants.entries) {
        final stat = entry.value;
        records += stat.attempts;
        if (stat.successes <= 0) continue;
        final features = _featuresFor(_natSpecs[entry.key]);
        // A combined variant cannot independently prove each of its features.
        // Only single-feature variants contribute to per-capability verification.
        if (features.length != 1) continue;
        final id = features.single;
        _featureEvidence[id] =
            (_featureEvidence[id] ?? 0) + stat.successes;
      }
    }
    _recordCount = records;
  }

  static Set<String> _featuresFor(_NatSpec x) {
    final out = <String>{};
    if (x.fp != null) out.add('tls_fingerprint');
    if (x.alpn != null) out.add('alpn_negotiation');
    if (x.frag != null) {
      out
        ..add('tls_hello_fragmentation')
        ..add('tcp_segmentation_compatibility');
    }
    if (x.sniSwap != null) out.add('sni_override');
    if (x.sniHost) out.add('sni_host_alignment');
    if (x.other) out.add('endpoint_fallback');
    if (x.port) out.add('cdn_port_fallback');
    if (x.clean) out.add('clean_endpoint_substitution');
    if (x.doh != null) out.add('doh_resolver');
    if (x.v4) out.add('ipv4_preference');
    if (x.tfo) out.add('tcp_fast_open');
    if (x.nodelay) out.add('tcp_nodelay');
    if (x.keep != null) out.add('tcp_keepalive');
    if (x.ed) out.add('early_data_compatibility');
    if (x.mss != null) out.add('mss_adaptation');
    if (x.mode != null) out.add('transport_mode');
    return out;
  }

  static int _variantCount(String feature) {
    var count = 0;
    for (final x in _natSpecs) {
      if (_featuresFor(x).contains(feature)) count++;
    }
    return count;
  }

  static int _evidence(String feature) => _featureEvidence[feature] ?? 0;

  static List<KingNatCapability> get registry {
    final rows = <String, KingNatCapability>{};

    void reference(
      String id,
      String family,
      KingNatCapabilityStatus status,
      String note, {
      bool android = true,
      String source = 'Reference catalog; not activated by this registry',
    }) {
      rows[id] = KingNatCapability(
        id: id,
        family: family,
        status: status,
        source: source,
        note: note,
        android: android,
      );
    }

    void implemented(
      String id,
      String family, {
      required String note,
      String source = 'lib/nat_ultra.dart → _NatSpec / natCfg',
      bool android = true,
    }) {
      final evidence = _evidence(id);
      rows[id] = KingNatCapability(
        id: id,
        family: family,
        status: evidence > 0
            ? KingNatCapabilityStatus.implementedVerified
            : KingNatCapabilityStatus.implementedUntested,
        source: source,
        note: note,
        android: android,
        evidenceCount: evidence,
        variantCount: _variantCount(id),
      );
    }

    implemented('tls_fingerprint', 'TLS identity',
        note: 'Core fingerprint profiles; selected only when endpoint TLS is compatible.');
    implemented('alpn_negotiation', 'TLS negotiation',
        note: 'ALPN candidates are generated by the existing Xray config matrix.');
    implemented('tls_hello_fragmentation', 'Traffic transformation',
        note: 'Existing Xray freedom fragment adapter; no raw Android packet injection.');
    reference('tcp_segmentation_compatibility', 'Traffic transformation',
        KingNatCapabilityStatus.adapterAvailable,
        'The current Core adapter fragments TLS ClientHello; generic TCP segmentation is not exposed.');
    implemented('sni_override', 'Destination identity / SNI',
        note: 'Existing CDN-only SNI swap; ECH and REALITY endpoints are excluded.');
    implemented('sni_host_alignment', 'Destination identity / SNI',
        note: 'Existing SNI-from-host profile; it does not claim to rewrite every HTTP Host header.');
    implemented('endpoint_fallback', 'Destination mapping',
        note: 'Existing alternate endpoint fallback; REALITY address substitution is blocked.');
    implemented('cdn_port_fallback', 'CDN compatibility',
        note: 'Existing compatible CDN port matrix; only supported endpoint families.');
    implemented('clean_endpoint_substitution', 'Destination mapping',
        note: 'Existing clean-IP substitution; original SNI/Host identity is preserved.');
    implemented('doh_resolver', 'DNS intelligence',
        note: 'Existing DoH candidates; resolver reachability is not treated as tunnel success.');
    implemented('ipv4_preference', 'Transport compatibility',
        note: 'Existing IPv4 preference variant.');
    implemented('tcp_fast_open', 'Transport compatibility',
        note: 'Existing TCP Fast Open socket option candidate.');
    implemented('tcp_nodelay', 'Transport compatibility',
        note: 'Existing TCP_NODELAY candidate.');
    implemented('tcp_keepalive', 'Transport compatibility',
        note: 'Existing keepalive candidates.');
    implemented('early_data_compatibility', 'Transport compatibility',
        note: 'Existing early-data candidates; only compatible WebSocket/TLS configurations.');
    reference('padding_noise', 'Traffic transformation',
        KingNatCapabilityStatus.incompatible,
        'Noise variants are deliberately blocked by the current compatibility guard; no padding is applied.');
    implemented('mss_adaptation', 'Transport compatibility',
        note: 'MSS candidates are registered only when present in the current variant catalog.');
    implemented('transport_mode', 'Transport compatibility',
        note: 'Existing transport-mode variants; actual core support remains authoritative.');

    // Fake-packet and packet-state techniques are explicit, not disguised as
    // implemented config flags. A future adapter must pass protocol/security tests.
    reference('fake_tcp_packet', 'Fake packet',
        KingNatCapabilityStatus.researchOnly,
        'No independent raw TCP fake-packet adapter is present in the current Android Core.');
    reference('fake_tls_packet', 'Fake packet',
        KingNatCapabilityStatus.researchOnly,
        'Fake TLS packet generation is not implemented as a standalone adapter.');
    reference('fake_http_request', 'Fake packet',
        KingNatCapabilityStatus.researchOnly,
        'HTTP request forgery is not enabled; Host/SNI compatibility is tracked separately.');
    reference('sequence_number_manipulation', 'TCP state transformation',
        KingNatCapabilityStatus.researchOnly,
        'Requires a packet-level transport adapter and sequence-space validation.');
    reference('ack_window_adaptation', 'TCP state transformation',
        KingNatCapabilityStatus.researchOnly,
        'Requires a packet-level adapter; not safe as a config-only rewrite.');
    reference('checksum_validation', 'Packet integrity',
        KingNatCapabilityStatus.researchOnly,
        'No raw packet checksum inspection hook is exposed by the current Core adapter.');
    reference('multi_split', 'DPI transformation',
        KingNatCapabilityStatus.adapterAvailable,
        'Existing fragment adapter is available; multi-split semantics require Core verification.');
    reference('multi_disorder', 'DPI transformation',
        KingNatCapabilityStatus.researchOnly,
        'Packet reordering requires a stateful transport adapter and reassembly validation.');
    reference('tls_record_segmentation', 'DPI transformation',
        KingNatCapabilityStatus.adapterAvailable,
        'TLS-hello fragmentation is available; arbitrary TLS-record segmentation is not claimed.');
    reference('sni_fragmentation', 'DPI transformation',
        KingNatCapabilityStatus.adapterAvailable,
        'SNI-bearing ClientHello fragmentation is available through the existing fragment profile.');
    reference('adaptive_padding', 'DPI transformation',
        KingNatCapabilityStatus.researchOnly,
        'A general adaptive-padding engine is not exposed by the active Android Core.');
    reference('timing_jitter', 'DPI transformation',
        KingNatCapabilityStatus.researchOnly,
        'No independent packet scheduler/timing adapter is exposed.');
    reference('udp_datagram_transformation', 'UDP transport',
        KingNatCapabilityStatus.researchOnly,
        'No generic UDP packet rewrite adapter is present.');
    reference('quic_compatibility', 'QUIC transport',
        KingNatCapabilityStatus.researchOnly,
        'Requires an explicitly supported QUIC Core and endpoint handshake validation.');
    reference('ech_compatibility', 'TLS identity',
        KingNatCapabilityStatus.researchOnly,
        'ECH negotiation and outer/inner-name policy are not exposed by the current Core adapter.');
    reference('domain_fronting', 'Destination compatibility',
        KingNatCapabilityStatus.researchOnly,
        'SNI override alone is not domain fronting; matching CDN routing and server behavior are required.');
    reference('http_authority_rewrite', 'HTTP identity',
        KingNatCapabilityStatus.researchOnly,
        'No independent HTTP Host/:authority rewrite adapter is exposed by the active Core.');
    reference('dnssec_validation', 'DNS security',
        KingNatCapabilityStatus.researchOnly,
        'The current DNS probe validates response structure, not DNSSEC signatures.');
    reference('dns_over_tls', 'DNS transport',
        KingNatCapabilityStatus.researchOnly,
        'No dedicated DoT resolver adapter is connected to the active Core.');
    reference('dns_over_quic', 'DNS transport',
        KingNatCapabilityStatus.researchOnly,
        'No dedicated DoQ resolver adapter is connected to the active Core.');
    reference('ipv6_path_validation', 'IP routing',
        KingNatCapabilityStatus.researchOnly,
        'IPv6 path selection and leak behavior require device-level dual-stack validation.');
    reference('udp_packet_forgery', 'Fake packet',
        KingNatCapabilityStatus.researchOnly,
        'No packet-level UDP forgery adapter is present in the active Android Core.');

    for (final id in const ['vless', 'vmess', 'trojan', 'shadowsocks']) {
      reference('protocol_' + id, 'Proxy protocol',
          KingNatCapabilityStatus.implementedUntested,
          'Existing Xray config path; this registry does not infer a successful handshake.');
    }
    for (final id in const [
      'websocket', 'grpc', 'http2', 'httpupgrade', 'xhttp', 'mkcp',
      'tcp_tls', 'reality', 'xtls_vision'
    ]) {
      reference('transport_' + id, 'Xray transport',
          KingNatCapabilityStatus.implementedUntested,
          'Existing config adapter path; endpoint-specific compatibility is checked at runtime.');
    }
    for (final id in const [
      'hysteria2', 'tuic_v4', 'tuic_v5', 'shadow_tls', 'naiveproxy',
      'anytls', 'juicity', 'cloak', 'brook', 'mieru', 'trusttunnel',
      'masque', 'shadowsocks_2022', 'amneziawg', 'proteus', 'upgen'
    ]) {
      reference('protocol_' + id, 'External/native protocol',
          KingNatCapabilityStatus.researchOnly,
          'No verified native Core adapter was found in the inspected app integration.');
    }
    for (final id in const [
      'obfs2', 'obfs3', 'obfs4', 'meek', 'meek_amazon', 'meek_azure',
      'meek_google', 'snowflake', 'webtunnel', 'scramblesuit', 'fte',
      'flashproxy', 'marionette'
    ]) {
      reference('transport_' + id, 'Pluggable transport',
          KingNatCapabilityStatus.requiresServerInfrastructure,
          'Requires matching bridge/server infrastructure and a maintained client adapter.');
    }
    for (final id in const [
      'conjure', 'telex', 'tapdance', 'slitheen', 'cirripede',
      'curveball', 'rebound'
    ]) {
      reference('refraction_' + id, 'Refraction networking',
          KingNatCapabilityStatus.requiresServerInfrastructure,
          'Research architecture requiring coordinated infrastructure beyond a standalone client.');
    }
    for (final id in const [
      'zapret', 'byedpi', 'goodbyedpi', 'slipnet', 'zerodpi', 'b4',
      'sni_proxy', 'ciadpi', 'spoofdpi', 'greentunnel', 'geneva',
      'symtcp', 'ghostcp', 'dpi_tunnel', 'bypass_dpi', 'egcit'
    ]) {
      reference('reference_' + id, 'DPI research source',
          KingNatCapabilityStatus.researchOnly,
          'Reference-only: evaluate individual techniques and licensing; do not embed the tool blindly.',
          android: false);
    }

    return List<KingNatCapability>.unmodifiable(
      rows.values.toList()..sort((a, b) => a.id.compareTo(b.id)),
    );
  }

  static bool? chooseNationalMode({
    required NatNetworkClass diagnosis,
    required int domesticTlsSuccesses,
    required int globalTlsSuccesses,
  }) {
    if (domesticTlsSuccesses >= 2 && globalTlsSuccesses == 0) return true;
    if (globalTlsSuccesses >= 2 && domesticTlsSuccesses == 0) return false;
    // Dual-route networks are decided by measured latency, not forced to Global.
    if (domesticTlsSuccesses >= 2 && globalTlsSuccesses >= 2) return null;
    switch (diagnosis) {
      case NatNetworkClass.domesticOnlyLikely:
      case NatNetworkClass.dnsDegraded:
      case NatNetworkClass.transportRestricted:
        return domesticTlsSuccesses >= 2 && globalTlsSuccesses == 0 ? true : null;
      case NatNetworkClass.globalReachable:
      case NatNetworkClass.unknown:
        return null;
    }
  }

  static Future<bool?> detectNationalMode() async {
    try {
      final results = await Future.wait<Object>(<Future<Object>>[
        NatNetworkDiagnosis.refresh(force: true),
        refreshPilotNetworkEvidence(force: true),
      ]);
      final diagnosis = results[0] as NatNetworkClass;
      final tls = results[1] as NetworkEvidence;
      final strategy = choosePilotNetworkStrategy(tls);
      final decision = switch (strategy) {
        PilotNetworkStrategy.domestic => true,
        PilotNetworkStrategy.global => false,
        PilotNetworkStrategy.offline => null,
        PilotNetworkStrategy.preserve => chooseNationalMode(
          diagnosis: diagnosis,
          domesticTlsSuccesses: tls.domesticSuccesses,
          globalTlsSuccesses: tls.globalSuccesses,
        ),
      };
      dbg('KNS-MODE: ' + natNetworkClassLabel(diagnosis) +
          ' domesticTLS=' + tls.domesticSuccesses.toString() +
          ' globalTLS=' + tls.globalSuccesses.toString() +
          ' domesticMs=' + (tls.domesticLatencyMs?.toString() ?? '-') +
          ' globalMs=' + (tls.globalLatencyMs?.toString() ?? '-') +
          ' confidence=' + tls.confidence.toStringAsFixed(2) +
          ' strategy=' + strategy.name +
          ' decision=' + (decision == null ? 'unknown/preserve' : (decision ? 'national' : 'global')));
      return decision;
    } catch (e, st) {
      logError(e, st);
      return null;
    }
  }

  static KingNatScanPhase get scanPhase => _scanPhase;
  static KingNatScanReport? get lastScanReport => _lastScanReport;
  static bool get isScanning => _scanFlight != null;

  static void recordSniProbe(String profile, int index) {
    if (profile.isEmpty || index < 0 || index >= natFrontSnis.length ||
        InternetAddress.tryParse(natFrontSnis[index]) != null) return;
    _sniPreferences[profile] = index;
    _sniProbeEvidence++;
    _schedulePersist();
  }

  static void recordAlpnProbe(String profile, String alpn) {
    if (profile.isEmpty || (alpn != 'h2' && alpn != 'http/1.1')) return;
    _alpnPreferences[profile] = alpn;
    _alpnProbeEvidence++;
    _schedulePersist();
  }

  /// Flushes strategy evidence before the scan journal advances its cursor.
  static Future<void> flushLearning() async {
    await load();
    while (_persistDirty || _persistFlight != null) {
      if (_persistFlight == null) _schedulePersist();
      final pending = _persistFlight;
      if (pending != null) await pending;
    }
  }

  /// Validates configured DNS resolvers over real UDP datagrams. This is
  /// resolver evidence only; it is never promoted to VPN tunnel evidence.
  static Future<Map<String, int>> probeUdpDnsInventory({
    required bool Function() cancelled,
    int? concurrency,
  }) async {
    final resolvers = <String>{
      ..._natDnsList,
      ...dnsxBestCache,
    }.where((value) {
      final address = InternetAddress.tryParse(value.trim());
      return address != null &&
          (address.type == InternetAddressType.IPv4 ||
              address.type == InternetAddressType.IPv6);
    }).map((value) => value.trim()).toList(growable: false);
    const domains = <String>['example.com', 'digikala.com'];
    const queryTypes = <int>[1, 28];
    final jobs = <({String resolver, String domain, int type})>[
      for (final resolver in resolvers)
        for (final domain in domains)
          for (final type in queryTypes)
            (resolver: resolver, domain: domain, type: type),
    ];
    var next = 0;
    var probes = 0;
    var responses = 0;
    final workerCount = min(
      jobs.length,
      max(1, concurrency ?? natAdaptiveWorkers()),
    ).toInt();
    Future<void> worker() async {
      while (!cancelled()) {
        if (next >= jobs.length) return;
        final job = jobs[next++];
        probes++;
        final result = await NatDnsWireProbe.probe(
          job.resolver,
          job.domain,
          queryType: job.type,
          timeout: const Duration(milliseconds: 1800),
          cancelled: cancelled,
        );
        if (result.ok) responses++;
      }
    }
    await Future.wait(List<Future<void>>.generate(workerCount, (_) => worker()));
    return <String, int>{
      'probes': probes,
      'responses': responses,
      'expected': jobs.length,
      'resolvers': resolvers.length,
    };
  }

  /// SNI/ALPN preflight is cancellable at both TCP connect and TLS
  /// negotiation. Socket.startConnect exposes a cancellable connection task;
  /// closing the raw socket aborts a TLS handshake already in progress.
  static Future<String?> _probeSniAlpn(
    String ip,
    int port,
    String sni, {
    required bool Function() cancelled,
  }) async {
    Future<ConnectionTask<Socket>>? connectionFuture;
    ConnectionTask<Socket>? connection;
    Socket? raw;
    SecureSocket? secure;
    Timer? cancellationWatcher;
    final cancellation = Completer<void>();

    void observeCancellation() {
      var shouldCancel = false;
      try {
        shouldCancel = cancelled();
      } catch (_) {
        shouldCancel = true;
      }
      if (!shouldCancel || cancellation.isCompleted) return;
      cancellation.complete();
      secure?.destroy();
      raw?.destroy();
      // ConnectionTask.cancel() returns void in the pinned Dart SDK.
      if (connection != null && raw == null) connection!.cancel();
    }

    try {
      observeCancellation();
      if (cancellation.isCompleted) return null;
      cancellationWatcher = Timer.periodic(
        const Duration(milliseconds: 100),
        (_) => observeCancellation(),
      );

      connectionFuture = Socket.startConnect(ip, port);
      // If cancellation wins before startConnect resolves, cancel the task as
      // soon as the Future produces it; never leave a late socket connect alive.
      unawaited(connectionFuture!.then<void>(
        (task) {
          if (cancellation.isCompleted && raw == null) task.cancel();
        },
        onError: (Object error, StackTrace stack) {},
      ));
      connection = await Future.any<ConnectionTask<Socket>>(
        <Future<ConnectionTask<Socket>>>[
          connectionFuture!,
          cancellation.future.then<ConnectionTask<Socket>>(
            (_) => throw StateError('SNI probe cancelled'),
          ),
        ],
      ).timeout(const Duration(seconds: 2));
      raw = await Future.any<Socket>(<Future<Socket>>[
        connection!.socket,
        cancellation.future.then<Socket>(
          (_) => throw StateError('SNI probe cancelled'),
        ),
      ]).timeout(const Duration(seconds: 2));
      observeCancellation();
      if (cancellation.isCompleted) return null;

      secure = await Future.any<SecureSocket>(<Future<SecureSocket>>[
        SecureSocket.secure(
          raw!,
          host: sni,
          supportedProtocols: const <String>['h2', 'http/1.1'],
        ),
        cancellation.future.then<SecureSocket>(
          (_) => throw StateError('SNI probe cancelled'),
        ),
      ]).timeout(const Duration(seconds: 3));
      observeCancellation();
      if (cancellation.isCompleted) return null;
      return secure!.selectedProtocol ?? '';
    } catch (_) {
      return null;
    } finally {
      cancellationWatcher?.cancel();
      secure?.destroy();
      raw?.destroy();
      if (connection != null && raw == null) {
        connection!.cancel();
      }
    }
  }
  static Future<KingNatScanReport> runPreflight({
    required List<Server> knownServers,
    required void Function(String) onStatus,
    required bool Function() cancelled,
    required Future<void> Function(List<String>) addDiscovered,
    Duration sliceBudget = const Duration(seconds: 60),
    bool scheduleContinuation = true,
  }) async {
    final active = _scanFlight;
    if (active != null) return active;
    final future = _runPreflight(
      knownServers: knownServers, onStatus: onStatus,
      cancelled: cancelled, addDiscovered: addDiscovered,
      sliceBudget: sliceBudget,
    );
    _scanFlight = future;
    try {
      final report = await future;
      _lastScanReport = report;
      // Do not enqueue a continuation after a VPN start or network handover.
      var cancellationRequested = false;
      try {
        cancellationRequested = cancelled();
      } catch (_) {
        cancellationRequested = true;
      }
      if (scheduleContinuation && !cancellationRequested &&
          (report.sliceYielded ||
           report.warnings.contains('ip_inventory_cursor_preserved_for_next_slice'))) {
        try {
          await KingAiBackgroundSupervisor.scheduleNationalScannerContinuation(
            cancelled: cancelled,
          );
        } catch (e, st) {
          logError(e, st);
        }
      }
      return report;
    } finally {
      if (identical(_scanFlight, future)) _scanFlight = null;
      if (_scanPhase != KingNatScanPhase.cancelled) _scanPhase = KingNatScanPhase.complete;
    }
  }

  static Future<KingNatScanReport> _runPreflight({
    required List<Server> knownServers,
    required void Function(String) onStatus,
    required bool Function() cancelled,
    required Future<void> Function(List<String>) addDiscovered,
    required Duration sliceBudget,
  }) async {
    final clock = Stopwatch()..start();
    final modeSnapshot = nationalMode;
    // Each call is a resumable slice; the total inventory has no pass ceiling.
    bool expired() => clock.elapsed >= sliceBudget;
    bool stopped() => cancelled() || nationalMode != modeSnapshot;
    bool shouldYield() => expired() && !stopped();
    final warnings = <String>[];
    var ownsScannerLease = false;
    var domainHits = 0, ipHits = 0, sniHits = 0, alpnHits = 0;
    var configsValidated = 0, dnsCount = 0;
    var udpProbes = 0, udpResponses = 0, udpExpected = 0;
    var cdnCandidateAttempts = 0;
    var networkEvidence = PilotNetworkProbe.current;
    var ipv6Evidence = PilotIpv6Probe.current;
    var phaseDeferred = false;
    File? processLeaseFile;
    var ownsProcessLease = false;
    KingScanJournal? journal;
    String resumePhase = '';
    Map<String, Object?> resumeCursor = <String, Object?>{};
    const phaseOrder = <String>['dns', 'domain', 'ip', 'sni', 'config', 'complete'];
    int phaseRank(String phase) => phaseOrder.indexOf(phase);
    bool shouldRunPhase(String phase) =>
        resumePhase.isEmpty || phaseRank(phase) >= phaseRank(resumePhase);
    Future<void> persistPhase(
      String phase, {
      required bool completed,
      Map<String, Object?> cursor = const <String, Object?>{},
    }) async {
      final store = journal;
      if (store == null) return;
      try {
        await store.commit(
          phase: phase,
          phaseCompleted: completed,
          cursor: cursor,
          counters: <String, int>{
            'dnsResolvers': dnsCount,
            'domainEndpoints': domainHits,
            'ipEndpoints': ipHits,
            'sniHandshakes': sniHits,
            'alpnNegotiations': alpnHits,
            'configsValidated': configsValidated,
            'udpProbes': udpProbes,
            'udpResponses': udpResponses,
            'udpExpected': udpExpected,
            'cdnCandidates': cdnCandidateAttempts,
          },
        );
      } catch (e, st) {
        logError(e, st);
        warnings.add('scan_journal_write_failed');
        journal = null;
      }
    }
    Future<void> beginPhase(String phase) async {
      KingNatSubsystemEngine.phaseStarted(phase);
      await persistPhase(
        phase,
        completed: false,
        cursor: resumePhase == phase ? resumeCursor : const <String, Object?>{},
      );
    }
    Future<void> completePhase(String phase) async {
      await persistPhase(phase, completed: true);
      KingNatSubsystemEngine.phaseCompleted(
        phase,
        evidence: switch (phase) {
          'dns' => dnsCount,
          'domain' => domainHits,
          'ip' => ipHits,
          'sni' => sniHits + alpnHits,
          'config' => configsValidated,
          _ => 1,
        },
      );
      KingNatSubsystemEngine.recordAdapterInvocation(
        adapterId: 'net_melli_scan_phase_$phase',
        succeeded: true,
        allRequiredAdaptersConnected: false,
      );
    }
    void status(KingNatScanPhase phase, String message) {
      _scanPhase = phase;
      if (!stopped()) onStatus(message);
    }

    try {
      KingNatSubsystemEngine.beginRun(
        nationalMode: modeSnapshot,
        sliceBudgetMs: sliceBudget.inMilliseconds,
      );
      await load();
      await NationalNetworkIntelligence.load();
      try {
        final samples = await Future.wait<Object>(<Future<Object>>[
          NatNetworkDiagnosis.refresh(),
          refreshPilotNetworkEvidence(),
          natDetectOperator().then<Object>((_) => true),
        ]).timeout(const Duration(seconds: 12));
        networkEvidence = samples[1] as NetworkEvidence;
        ipv6Evidence = PilotIpv6Probe.current;
        // Store only the hash of the physical-interface/default-route
        // fingerprint. The raw addresses and interface identifiers never
        // enter engine diagnostics or persistent strategy state.
        final networkIdentity = await NatNetworkDiagnosis._identityHash()
            .timeout(const Duration(seconds: 2), onTimeout: () => '');
        KingNatSubsystemEngine.recordNetworkIdentity(
          fingerprintHash: networkIdentity,
          operatorIdentity: natOpKey,
        );
        if (networkIdentity.isEmpty) {
          warnings.add('network_identity_unavailable');
        }
        KingNatSubsystemEngine.recordNetworkEvidence(
          domesticTls: networkEvidence.domesticSuccesses,
          globalTls: networkEvidence.globalSuccesses,
          domesticIpv6: ipv6Evidence.domesticIpv6Successes,
          globalIpv6: ipv6Evidence.globalIpv6Successes,
          confidence: networkEvidence.confidence,
        );
      } catch (e, st) {
        logError(e, st);
        warnings.add('network_evidence_incomplete');
      }
      // The in-memory scanner lease is isolate-local. A small atomic
      // file lease also prevents the foreground app and WorkManager isolate
      // from traversing the same inventory concurrently.
      try {
        final directory = await getApplicationSupportDirectory();
        final lockFile = File('${directory.path}/king_national_scanner.lock');
        if (await lockFile.exists()) {
          final age = DateTime.now().difference(await lockFile.lastModified());
          if (age < const Duration(minutes: 15)) {
            warnings.add('another_scanner_process_running');
            phaseDeferred = true;
          } else {
            await lockFile.delete();
          }
        }
        if (!phaseDeferred) {
          try {
            await lockFile.create(exclusive: true);
            processLeaseFile = lockFile;
            ownsProcessLease = true;
            await lockFile.writeAsString(
              DateTime.now().millisecondsSinceEpoch.toString(),
              flush: true,
            );
          } on FileSystemException {
            warnings.add('another_scanner_process_running');
            phaseDeferred = true;
          }
        }
      } catch (e, st) {
        logError(e, st);
        // If path-provider is unavailable in a test/headless environment,
        // the existing in-isolate single-flight/lease remains in force.
        warnings.add('cross_process_lease_unavailable');
      }
      try {
        final networkClass = NatNetworkDiagnosis.current.name;
        journal = await KingScanJournal.open(
          jobId: 'scanner-${modeSnapshot ? 'national' : 'global'}-$networkClass',
        );
        final previous = journal!.latestCheckpoint;
        if (previous != null) {
          final previousPhase = previous['phase']?.toString() ?? '';
          final previousRank = phaseRank(previousPhase);
          final wasCompleted = previous['phaseCompleted'] == true;
          final nextRank = previousRank < 0 ? 0 : previousRank + (wasCompleted ? 1 : 0);
          resumePhase = nextRank >= 0 && nextRank < phaseOrder.length
              ? phaseOrder[nextRank] : '';
          KingNatSubsystemEngine.restoreCompletedPhases(
            phaseOrder.take(nextRank.clamp(0, phaseOrder.length).toInt()),
          );
          if (!wasCompleted && previous['cursor'] is Map) {
            resumeCursor = Map<String, Object?>.from(previous['cursor'] as Map);
          }
          final previousCounters = previous['counters'];
          if (previousCounters is Map) {
            int restored(String key) {
              final value = previousCounters[key];
              return value is int && value >= 0 ? value : 0;
            }
            dnsCount = restored('dnsResolvers');
            domainHits = restored('domainEndpoints');
            ipHits = restored('ipEndpoints');
            sniHits = restored('sniHandshakes');
            alpnHits = restored('alpnNegotiations');
            configsValidated = restored('configsValidated');
            udpProbes = restored('udpProbes');
            udpResponses = restored('udpResponses');
            udpExpected = restored('udpExpected');
            cdnCandidateAttempts = restored('cdnCandidates');
          }
          if (resumePhase.isNotEmpty) warnings.add('resuming_from_$resumePhase');
        }
      } catch (e, st) {
        logError(e, st);
        warnings.add('scan_journal_unavailable');
        journal = null;
      }
      // One shared lease serializes Scanner mode with DNS, IP-auto and the
      // generic scanner. The lease is represented by dnsxManualBusy so legacy
      // scanner entry points already respect it; only this coordinator's DNS
      // call is allowed through the lease.
      bool externalScannerBusy() =>
          dnsxManualBusy || _dnsxAutoBusy || ipAutoBusy ||
          _natRangeScanBusy || _autoScanRunning;
      while (externalScannerBusy() && !stopped() && !shouldYield()) {
        await Future.delayed(const Duration(milliseconds: 200));
      }
      if (stopped()) {
        _scanPhase = KingNatScanPhase.cancelled;
        return KingNatScanReport(
          completed: false, timedOut: expired(),
          networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
          dnsResolvers: 0, domainEndpoints: 0, ipEndpoints: 0,
          sniHandshakes: 0, alpnNegotiations: 0, configsValidated: 0,
          elapsedMs: clock.elapsedMilliseconds, warnings: const ['cancelled'],
        );
      }
      if (externalScannerBusy()) {
        warnings.add('another_scanner_is_still_running');
        _scanPhase = KingNatScanPhase.cancelled;
        return KingNatScanReport(
          completed: false, timedOut: false,
          networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
          dnsResolvers: 0, domainEndpoints: 0, ipEndpoints: 0,
          sniHandshakes: 0, alpnNegotiations: 0, configsValidated: 0,
          elapsedMs: clock.elapsedMilliseconds, warnings: List<String>.unmodifiable(warnings),
        );
      }
      dnsxManualBusy = true;
      ownsScannerLease = true;
      if (stopped()) {
        _scanPhase = KingNatScanPhase.cancelled;
        return KingNatScanReport(
          completed: false, timedOut: expired(),
          networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
          dnsResolvers: 0, domainEndpoints: 0, ipEndpoints: 0,
          sniHandshakes: 0, alpnNegotiations: 0, configsValidated: 0,
          elapsedMs: clock.elapsedMilliseconds, warnings: const ['cancelled'],
        );
      }

      final unique = <String, Server>{};
      for (final server in <Server>[
        ...knownServers, ...natTemplateSeeds,
      ]) {
        unique.putIfAbsent(server.key, () => server);
      }
      var seeds = unique.values.toList(growable: false);
      if (seeds.length < 8 && !stopped()) {
        try {
          final cached = await natHotNext(80, fetch: false);
          if (!stopped()) {
            for (final server in cached) unique.putIfAbsent(server.key, () => server);
            seeds = unique.values.toList(growable: false);
          }
        } catch (e, st) {
          logError(e, st);
          warnings.add('local_config_cache_unavailable');
        }
      }
      if (seeds.isNotEmpty) natTemplateSeeds = List<Server>.of(seeds);

      if (shouldRunPhase('dns') && !stopped() && !shouldYield() && !phaseDeferred) {
        await beginPhase('dns');
        status(KingNatScanPhase.dns, 'اسکنر: بررسی DNS متناسب با شبکه...');
        if (!stopped() && !shouldYield()) {
          if (_dnsxAutoBusy) {
            // A skipped adapter is not a completed phase. Keep the durable
            // checkpoint on DNS so the next slice retries instead of silently
            // advancing the scanner journal past missing resolver evidence.
            warnings.add('dns_scan_busy_deferred');
            phaseDeferred = true;
          } else {
            final dnsClock = Stopwatch()..start();
            await dnsxAutoPick(
              force: true,
              coordinatorOwned: true,
              stop: () => stopped() || shouldYield(),
            );
            if (!stopped() && !shouldYield()) {
              dnsCount = dnsxBestCache.length;
              if (dnsCount <= 0) {
                // A scan with no usable resolver is not a completed DNS phase.
                // Keep the durable cursor on DNS so the next slice can retry
                // after the network or resolver inventory changes.
                warnings.add('dns_scan_no_usable_resolver_deferred');
                phaseDeferred = true;
                await persistPhase('dns', completed: false);
              } else {
                final udpEvidence = await probeUdpDnsInventory(
                  cancelled: () => stopped() || shouldYield(),
                );
                udpProbes = udpEvidence['probes'] ?? 0;
                udpResponses = udpEvidence['responses'] ?? 0;
                udpExpected = udpEvidence['expected'] ?? 0;
                final preferences = await SharedPreferences.getInstance();
                await preferences.flush();
                if (dnsClock.elapsed >= const Duration(seconds: 60)) {
                  warnings.add('dns_phase_extended_over_60s');
                }
                await completePhase('dns');
              }
            }
          }
        }
      }

      if (shouldRunPhase('domain') && !stopped() && !shouldYield() && !phaseDeferred) {
        await beginPhase('domain');
        status(KingNatScanPhase.domain, 'اسکنر: کشف دامنه و endpointهای کانفیگ...');
        if (!stopped() && !shouldYield()) {
          if (seeds.isEmpty || !kNatIpScanOn) {
            // Do not checkpoint an empty/disabled discovery pass as complete:
            // a later slice must retry when usable seed configs are available.
            warnings.add(
              seeds.isEmpty
                  ? 'domain_scan_waiting_for_seed_configs'
                  : 'domain_scan_waiting_for_ip_discovery_enabled',
            );
            phaseDeferred = true;
          } else {
            final found = await _natDomainFirst(
              seeds, conc: max(2, natAdaptiveWorkers()).toInt(),
              stop: () => stopped() || shouldYield(),
            );
            if (!stopped() && !shouldYield()) {
              if (found.isNotEmpty) {
                domainHits = found.length;
                await addDiscovered(found);
              }
              await completePhase('domain');
            }
          }
        }
      }

      if (shouldRunPhase('ip') && !stopped() && !shouldYield() && !phaseDeferred) {
        await beginPhase('ip');
        status(KingNatScanPhase.ip, 'اسکنر: پیمایش پیوستهٔ تمام بازه‌ها و endpointها...');
        if (!stopped() && !shouldYield() && kNatIpScanOn &&
            !ipAutoBusy && !_natRangeScanBusy) {
          // Refresh the country/ISP/BGP inventory before opening a new pass.
          // A failed refresh preserves the last known-good disk inventory.
          if (!stopped() && !shouldYield()) {
            await natRefreshIranRangeInventory();
            KingNatSubsystemEngine.recordDiscoveryInventory(
              ipv4Resources: natRanges.length,
              ipv6Resources: natIranIpv6Prefixes.length,
            );
          }
          if (stopped() || shouldYield()) {
            phaseDeferred = true;
          }
          // The range scanner owns durable per-range offsets. Run as many
          // bounded batches as fit in this invocation; the complete inventory
          // remains uncapped and resumes after the process/app returns.
          if (!phaseDeferred) await natRangeStartNextPass();
          final workers = max(1, natAdaptiveWorkers()).toInt();
          final portCount = max(1, natAutoPorts(seeds).length).toInt();
          KingNatSubsystemEngine.recordResourceBudget(
            workers: workers,
            sliceBudgetMs: sliceBudget.inMilliseconds,
            batchPorts: portCount,
          );
          final batchWaves = max(
            1,
            (sliceBudget.inMilliseconds * 0.50 / (portCount * 1500)).floor(),
          ).toInt();
          final batchAddressBudget = max(1, workers * batchWaves).toInt();
          var batch = 0;
          while (!stopped() && !shouldYield() && !natRangeInventoryPassComplete) {
            batch++;
            final found = await natRangeScanStep(
              known: seeds,
              maxAddrs: batchAddressBudget,
              conc: workers,
              stop: () => stopped() || shouldYield(),
              coordinatorOwned: true,
            );
            if (stopped()) break;
            ipHits += found.length;
            if (found.isNotEmpty) await addDiscovered(found);
            await persistPhase(
              'ip',
              completed: false,
              cursor: <String, Object?>{
                'rangeIndex': _natConfiguredRangeCursor,
                'rangeCount': natRanges.length,
                'batch': batch,
              },
            );
            if (batch % 16 == 0) {
              status(KingNatScanPhase.ip,
                  'اسکنر: ادامهٔ پیمایش بازه‌ها؛ دستهٔ $batch، تعداد کشفیات $ipHits');
              await Future<void>.delayed(Duration.zero);
            }
          }
          if (!stopped() && natRangeInventoryPassComplete) await completePhase('ip');
          if (!natRangeInventoryPassComplete) {
            warnings.add('ip_inventory_cursor_preserved_for_next_slice');
          }
        } else if (!kNatIpScanOn) {
          // IP discovery is a required Net Melli inventory phase. A disabled
          // switch must remain visible as deferred work, not a green completion.
          warnings.add('ip_scan_disabled_by_policy');
          phaseDeferred = true;
        } else if (ipAutoBusy || _natRangeScanBusy) {
          warnings.add('ip_scan_busy_skipped');
          phaseDeferred = true;
        }
      }

      if (shouldRunPhase('sni') && !stopped() && !shouldYield() && !phaseDeferred) {
        await beginPhase('sni');
        status(KingNatScanPhase.sniAlpn, 'اسکنر: بررسی سازگاری SNI و ALPN...');
      if (!stopped() && !shouldYield()) {
        final targets = <Server>[
          ...seeds.where((s) => s.cdn && !s.reality && _natIsSecure(s)),
        ];
        final seenTargets = <String>{};
        final resumeServerHash = resumePhase == 'sni'
            ? resumeCursor['serverKeyHash']?.toString() : null;
        final foundResumeServer = resumeServerHash == null
            ? 0
            : targets.indexWhere((server) =>
                sha256.convert(utf8.encode(server.key)).toString() == resumeServerHash);
        final resumeServer = foundResumeServer < 0 ? 0 : foundResumeServer;
        final resumeCandidate = resumePhase == 'sni' && foundResumeServer >= 0
            ? (resumeCursor['candidateIndex'] as num?)?.toInt() ?? -1 : -1;
        final candidates = natFrontSnis.asMap().entries.where(
          (entry) => InternetAddress.tryParse(entry.value) == null,
        ).toList(growable: false);
        // Unresolved DNS targets are kept in a durable, opaque retry set.
        // They no longer block later targets in this slice (starvation), and
        // they are retried before the scanner can complete the SNI phase.
        final pendingUnresolvedHashes = <String>{};
        if (resumePhase == 'sni') {
          final savedHashes = resumeCursor['unresolvedServerHashes'];
          if (savedHashes is List) {
            for (final value in savedHashes) {
              if (value is String && RegExp(r'^[a-f0-9]{64}
          warnings.add(
            targets.isEmpty
                ? 'sni_scan_no_eligible_cdn_targets'
                : 'sni_scan_no_front_sni_candidates',
          );
        }
        for (var serverIndex = 0;
            serverIndex < targets.length && candidates.isNotEmpty;
            serverIndex++) {
          if (stopped() || shouldYield()) break;
          final server = targets[serverIndex];
          if (!seenTargets.add(server.key)) continue;
          final serverHash = sha256.convert(utf8.encode(server.key)).toString();
          final retryingUnresolved = pendingUnresolvedHashes.remove(serverHash);
          if (serverIndex < resumeServer && !retryingUnresolved) continue;
          String? ip;
          if (server.isIp) {
            ip = server.host;
          } else {
            try {
              final addresses = await InternetAddress.lookup(server.host)
                  .timeout(const Duration(seconds: 3));
              // Prefer IPv4 for compatibility, but retain an IPv6-only CDN
              // endpoint instead of treating its hostname as unresolved.
              for (final address in addresses) {
                if (address.type == InternetAddressType.IPv4) {
                  ip = address.address;
                  break;
                }
              }
              if (ip == null) {
                for (final address in addresses) {
                  if (address.type == InternetAddressType.IPv6) {
                    ip = address.address;
                    break;
                  }
                }
              }
            } catch (_) {
              ip = null;
            }
          }
          if (ip == null) {
            // Preserve this target by opaque hash, but continue to later
            // endpoints so one transient DNS failure cannot starve the whole
            // SNI inventory. The phase remains deferred until every pending
            // target is retried successfully or removed from the seed set.
            pendingUnresolvedHashes.add(serverHash);
            warnings.add('sni_target_dns_unresolved');
            await persistPhase(
              'sni',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': serverHash,
                'candidateIndex': -1,
                'unresolvedServerHashes': pendingUnresolvedHashes.toList()..sort(),
              },
            );
            continue;
          }
          if (ip != null) {
            for (var candidateIndex = 0; candidateIndex < candidates.length; candidateIndex++) {
              if (stopped() || shouldYield()) break;
              if (serverIndex == resumeServer && candidateIndex <= resumeCandidate) continue;
              final candidate = candidates[candidateIndex];
              cdnCandidateAttempts++;
              final alpn = await _probeSniAlpn(
                ip,
                server.port,
                candidate.value,
                cancelled: () => stopped() || shouldYield(),
              );
              if (stopped()) break;
              if (alpn != null) {
                recordSniProbe(profileKey(server), candidate.key);
                sniHits++;
                if (alpn.isNotEmpty) {
                  recordAlpnProbe(profileKey(server), alpn);
                  alpnHits++;
                }
                await flushLearning();
              }
              await persistPhase(
                'sni',
                completed: false,
                cursor: <String, Object?>{
                  'serverIndex': serverIndex,
                  'serverKeyHash': serverHash,
                  'candidateIndex': candidateIndex,
                  'unresolvedServerHashes': pendingUnresolvedHashes.toList()..sort(),
                },
              );
            }
          }
          if (!stopped() && !shouldYield() && pendingUnresolvedHashes.isEmpty) {
            await persistPhase(
              'sni',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': serverHash,
                'candidateIndex': candidates.length - 1,
                'unresolvedServerHashes': pendingUnresolvedHashes.toList()..sort(),
              },
            );
          }
        }
        if (!stopped() && !shouldYield()) {
          final sniInventoryComplete =
              pendingUnresolvedHashes.isEmpty &&
              targets.isNotEmpty &&
              candidates.isNotEmpty &&
              cdnCandidateAttempts > 0;
          KingNatSubsystemEngine.recordCdnValidation(
            candidates: cdnCandidateAttempts,
            successfulHandshakes: sniHits,
            tunnelPasses: 0,
            inventoryComplete: sniInventoryComplete,
          );
          if (pendingUnresolvedHashes.isNotEmpty) {
            phaseDeferred = true;
            warnings.add('sni_unresolved_targets_retry_pending');
          } else {
            // An empty eligible set is an inspected inventory, not evidence
            // that a CDN/SNI adapter successfully tested any candidate.
            await completePhase('sni');
          }
        }
      }
      }

      if (shouldRunPhase('config') && !stopped() && !shouldYield() && !phaseDeferred) {
        await beginPhase('config');
        status(KingNatScanPhase.config, 'اسکنر: اعتبارسنجی ساختار کانفیگ‌ها...');
      if (!stopped() && !shouldYield()) {
        if (seeds.isEmpty) {
          warnings.add('config_scan_waiting_for_seed_configs');
          phaseDeferred = true;
          await persistPhase('config', completed: false);
        } else {
        final resumeServerHash = resumePhase == 'config'
            ? resumeCursor['serverKeyHash']?.toString() : null;
        final foundResumeServer = resumeServerHash == null
            ? 0
            : seeds.indexWhere((server) =>
                sha256.convert(utf8.encode(server.key)).toString() == resumeServerHash);
        final resumeServer = foundResumeServer < 0 ? 0 : foundResumeServer;
        final resumeVariantCode = resumePhase == 'config' && foundResumeServer >= 0
            ? (resumeCursor['variantCode'] as num?)?.toInt() : null;
        var compatibilityEvaluated = 0;
        var compatibilityAccepted = 0;
        var compatibilityAllResolved = true;
        for (var serverIndex = 0; serverIndex < seeds.length; serverIndex++) {
          if (stopped() || shouldYield()) break;
          final server = seeds[serverIndex];
          // Compatibility is evaluated independently from whether this
          // invocation must resume config compilation at a later cursor.
          // Unsupported core formats are resolved negative results, not
          // silently skipped inventory entries.
          compatibilityEvaluated++;
          final unsupportedReason = coreUnsupportedReason(server.link);
          var variants = <int>[];
          if (unsupportedReason == null) {
            try {
              variants = planVariants(server, full: true);
              if (variants.isNotEmpty) compatibilityAccepted++;
            } catch (e, st) {
              compatibilityAllResolved = false;
              logError(e, st);
            }
          }
          if (serverIndex < resumeServer || unsupportedReason != null) continue;
          // Count the planned variant set once. Duplicate accounting here
          // inflated config/capability evidence without creating extra work.
          KingNatSubsystemEngine.recordConfigPlan(variants.length);
          final resumeVariant = serverIndex == resumeServer && resumeVariantCode != null
              ? variants.indexOf(resumeVariantCode) : -1;
          for (var variantIndex = 0; variantIndex < variants.length; variantIndex++) {
            if (stopped() || shouldYield()) break;
            if (serverIndex == resumeServer && variantIndex <= resumeVariant) continue;
            final code = variants[variantIndex];
            try {
              final variant = code % _natCodeBase;
              if (!(server.reality && _natChangesAddr(variant))) {
                final decoded = jsonDecode(natCfg(server, variant));
                if (decoded is Map && decoded['outbounds'] is List &&
                    (decoded['outbounds'] as List).isNotEmpty) configsValidated++;
              }
            } catch (e, st) {
              logError(e, st);
            }
            await persistPhase(
              'config',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': sha256.convert(utf8.encode(server.key)).toString(),
                'variantIndex': variantIndex,
                'variantCode': code,
              },
            );
          }
          if (!stopped() && !shouldYield()) {
            await persistPhase(
              'config',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': sha256.convert(utf8.encode(server.key)).toString(),
                'variantIndex': variants.length - 1,
                if (variants.isNotEmpty) 'variantCode': variants.last,
              },
            );
          }
        }
        if (!stopped() && !shouldYield()) {
          KingNatSubsystemEngine.recordCompatibilityEvaluation(
            evaluated: compatibilityEvaluated,
            accepted: compatibilityAccepted,
            allResolved: compatibilityAllResolved &&
                compatibilityEvaluated == seeds.length,
          );
          if (configsValidated > 0) {
            await completePhase('config');
          } else {
            // Exhausting an empty/invalid config set is not successful
            // configuration intelligence; retain the checkpoint for retry.
            warnings.add('config_scan_no_valid_variant_deferred');
            phaseDeferred = true;
            await persistPhase('config', completed: false);
          }
        }
        }
      }
      }

      if (udpProbes > 0) {
        KingNatSubsystemEngine.recordUdpDiscovery(
          probes: udpProbes,
          responses: udpResponses,
          rangeComplete: udpProbes == udpExpected,
          fullInventoryComplete: natRangeInventoryPassComplete,
        );
      }
      final didCancel = cancelled() || nationalMode != modeSnapshot;
      final didYield = shouldYield();
      if (!didCancel && !didYield && !phaseDeferred) {
        await beginPhase('complete');
        await completePhase('complete');
      }
      KingNatSubsystemEngine.finishRun(
        cancelled: didCancel,
        yielded: didYield,
        deferred: phaseDeferred,
        inventoryComplete: natRangeInventoryPassComplete,
      );
      _scanPhase = didCancel ? KingNatScanPhase.cancelled : KingNatScanPhase.complete;
      if (didYield) warnings.add('scan_slice_yielded_cursor_preserved');
      if (kNatIpScanOn && !natRangeInventoryPassComplete &&
          !warnings.contains('ip_inventory_cursor_preserved_for_next_slice')) {
        warnings.add('ip_inventory_cursor_preserved_for_next_slice');
      }
      final report = KingNatScanReport(
        completed: !didCancel && !didYield && !phaseDeferred, timedOut: false,
        networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
        dnsResolvers: dnsCount, domainEndpoints: domainHits, ipEndpoints: ipHits,
        sniHandshakes: sniHits, alpnNegotiations: alpnHits,
        configsValidated: configsValidated, elapsedMs: clock.elapsedMilliseconds,
        warnings: List<String>.unmodifiable(warnings),
        domesticTlsSuccesses: networkEvidence.domesticSuccesses,
        globalTlsSuccesses: networkEvidence.globalSuccesses,
        domesticLatencyMs: networkEvidence.domesticLatencyMs,
        globalLatencyMs: networkEvidence.globalLatencyMs,
        networkConfidence: networkEvidence.confidence,
        domesticIpv6Successes: ipv6Evidence.domesticIpv6Successes,
        globalIpv6Successes: ipv6Evidence.globalIpv6Successes,
        domesticIpv6LatencyMs: ipv6Evidence.domesticIpv6LatencyMs,
        globalIpv6LatencyMs: ipv6Evidence.globalIpv6LatencyMs,
        inventoryPassComplete: natRangeInventoryPassComplete,
        sliceYielded: didYield,
      );
      dbg('KNS-SCAN: ' + jsonEncode(report.toMap()));
      return report;
    } catch (e, st) {
      logError(e, st);
      warnings.add('scanner_exception');
      KingNatSubsystemEngine.recordFailure('scanner_exception');
      _scanPhase = KingNatScanPhase.complete;
      return KingNatScanReport(
        completed: false, timedOut: expired(),
        networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
        dnsResolvers: dnsCount, domainEndpoints: domainHits, ipEndpoints: ipHits,
        sniHandshakes: sniHits, alpnNegotiations: alpnHits,
        configsValidated: configsValidated, elapsedMs: clock.elapsedMilliseconds,
        warnings: List<String>.unmodifiable(warnings),
        domesticTlsSuccesses: networkEvidence.domesticSuccesses,
        globalTlsSuccesses: networkEvidence.globalSuccesses,
        domesticLatencyMs: networkEvidence.domesticLatencyMs,
        globalLatencyMs: networkEvidence.globalLatencyMs,
        networkConfidence: networkEvidence.confidence,
        domesticIpv6Successes: ipv6Evidence.domesticIpv6Successes,
        globalIpv6Successes: ipv6Evidence.globalIpv6Successes,
        domesticIpv6LatencyMs: ipv6Evidence.domesticIpv6LatencyMs,
        globalIpv6LatencyMs: ipv6Evidence.globalIpv6LatencyMs,
        inventoryPassComplete: natRangeInventoryPassComplete,
        sliceYielded: shouldYield(),
      );
    } finally {
      if (ownsScannerLease) dnsxManualBusy = false;
      if (ownsProcessLease && processLeaseFile != null) {
        try {
          if (await processLeaseFile!.exists()) await processLeaseFile!.delete();
        } catch (e, st) {
          logError(e, st);
        }
      }
    }
  }

  static Map<String, Object?> diagnostics() {
    final counts = <String, int>{};
    for (final row in registry) {
      counts[row.statusLabel] = (counts[row.statusLabel] ?? 0) + 1;
    }
    var attempts = 0;
    var successes = 0;
    var failures = 0;
    for (final profile in _history.values) {
      for (final stat in profile.values) {
        attempts += stat.attempts;
        successes += stat.successes;
        failures += stat.failures;
      }
    }
    return <String, Object?>{
      'engine': 'KING National Scanner Engine',
      'version': 2,
      'networkClass': natNetworkClassLabel(NatNetworkDiagnosis.current),
      'routeEvidence': <String, Object?>{
        ...PilotNetworkProbe.current.toMap(),
        ...PilotIpv6Probe.current.toMap(),
      },
      'nationalMode': nationalMode,
      'variantCatalogSize': _natSpecs.length,
      'profileCount': _history.length,
      'recordCount': _recordCount,
      'scanPhase': _scanPhase.name,
      'lastScan': _lastScanReport?.toMap(),
      'sniPreferenceProfiles': _sniPreferences.length,
      'alpnPreferenceProfiles': _alpnPreferences.length,
      'sniProbeEvidence': _sniProbeEvidence,
      'alpnProbeEvidence': _alpnProbeEvidence,
      'attempts': attempts,
      'realTrafficSuccesses': successes,
      'realTrafficFailures': failures,
      'capabilityStatusCounts': counts,
      'subsystemEngines': KingNatSubsystemEngine.diagnostics(),
      'registry': registry.map((e) => e.toMap()).toList(growable: false),
    };
  }
}

/// Runtime coordinator for the 13 internal KING Net Melli engines.
/// These are subsystem engines, not external VPN protocol cores. Existing
/// DNS/IP/SNI scanners, route probes, config compiler and connection traffic
/// checks remain the actual workers; this coordinator gives them one lifecycle,
/// dependency map and diagnostics surface.
enum KingNatSubsystemState { idle, running, completed, partial, failed, deferred }

class _KingNatSubsystemRuntime {
  _KingNatSubsystemRuntime(this.id, this.name, this.role);
  final String id;
  final String name;
  final String role;
  KingNatSubsystemState state = KingNatSubsystemState.idle;
  int runs = 0;
  int evidence = 0;
  String detail = 'not_started';
  DateTime? lastAt;

  void start([String value = 'running']) {
    state = KingNatSubsystemState.running;
    detail = value;
    runs++;
    lastAt = DateTime.now();
  }

  void record(int count, String value, {bool complete = true}) {
    evidence += count < 0 ? 0 : count;
    state = complete ? KingNatSubsystemState.completed : KingNatSubsystemState.partial;
    detail = value;
    lastAt = DateTime.now();
  }

  Map<String, Object?> toMap() => <String, Object?>{
    'id': id, 'name': name, 'role': role, 'state': state.name,
    'runs': runs, 'evidence': evidence, 'detail': detail,
    'lastAt': lastAt?.toIso8601String(),
  };
}

class KingNatSubsystemEngine {
  KingNatSubsystemEngine._();

  static final List<_KingNatSubsystemRuntime> _engines = <_KingNatSubsystemRuntime>[
    _KingNatSubsystemRuntime('connection_orchestrator', 'Connection Orchestrator', 'pipeline_and_recovery'),
    _KingNatSubsystemRuntime('network_intelligence', 'Network Intelligence', 'domestic_global_and_ipv6_evidence'),
    _KingNatSubsystemRuntime('discovery', 'Discovery', 'iran_ip_dns_domain_and_endpoint_inventory'),
    _KingNatSubsystemRuntime('scanner', 'Scanner', 'dns_ip_sni_alpn_and_port_scans'),
    _KingNatSubsystemRuntime('compatibility', 'Compatibility', 'operator_and_transport_compatibility'),
    _KingNatSubsystemRuntime('real_traffic_validator', 'Real Traffic Validator', 'connected_tun_end_to_end_evidence'),
    _KingNatSubsystemRuntime('config_intelligence', 'Config Intelligence', 'config_compile_and_variant_planning'),
    _KingNatSubsystemRuntime('network_identity', 'Network Identity', 'network_type_and_operator_asn'),
    _KingNatSubsystemRuntime('dpi_traffic_transformation', 'DPI & Traffic Transformation', 'supported_transformations_and_evidence'),
    _KingNatSubsystemRuntime('capability_orchestrator', 'Capability Orchestrator', 'capability_registry_and_dependency_selection'),
    _KingNatSubsystemRuntime('multi_engine_connector', 'Multi-Engine Connector', 'internal_scanner_and_probe_adapters'),
    _KingNatSubsystemRuntime('ai_repair_optimization', 'AI Repair & Optimization', 'evidence_ranked_strategy_learning'),
    _KingNatSubsystemRuntime('resource_health_manager', 'Resource & Health Manager', 'adaptive_workers_slices_and_cancellation'),
  ];

  static int _run = 0;
  static bool _nationalMode = false;
  static int _sliceBudgetMs = 0;
  static int _workers = 0;
  static int _batchPorts = 0;
  static int _trafficPasses = 0;
  static int _trafficFailures = 0;
  static int _stableTrafficPasses = 0;
  static int _stableTrafficFailures = 0;
  static String? _pendingRepairStrategyId;
  static bool _pendingRepairCoverageComplete = false;
  static int _ipv4Resources = 0;
  static int _ipv6Resources = 0;
  static int _plannedVariants = 0;
  static int _domesticTls = 0, _globalTls = 0;
  static int _domesticIpv6 = 0, _globalIpv6 = 0;
  static double _confidence = 0;
  static String _operatorIdentity = 'unknown';
  static String _networkFingerprintHash = '';
  static String _lastFailure = '';
  static bool _lastInventoryComplete = false;
  static bool _lastScanPipelineComplete = false;
  static final Set<String> _completedPhases = <String>{};

  static _KingNatSubsystemRuntime _get(String id) =>
      _engines.firstWhere((engine) => engine.id == id);

  static void beginRun({required bool nationalMode, required int sliceBudgetMs}) {
    _run++;
    _nationalMode = nationalMode;
    _sliceBudgetMs = sliceBudgetMs;
    _workers = 0;
    _batchPorts = 0;
    _trafficPasses = 0;
    _trafficFailures = 0;
    _stableTrafficPasses = 0;
    _stableTrafficFailures = 0;
    _pendingRepairStrategyId = null;
    _pendingRepairCoverageComplete = false;
    _ipv4Resources = 0;
    _ipv6Resources = 0;
    _plannedVariants = 0;
    _domesticTls = 0;
    _globalTls = 0;
    _domesticIpv6 = 0;
    _globalIpv6 = 0;
    _confidence = 0;
    _operatorIdentity = 'unknown';
    _networkFingerprintHash = '';
    _lastFailure = '';
    _lastInventoryComplete = false;
    _lastScanPipelineComplete = false;
    _completedPhases.clear();
    _adapterEvidence.updateAll((key, value) => 0);
    _activeAdapters.clear();
    _validatedTransformations.clear();
    _validatedRepairs.clear();
    for (final engine in _engines) {
      engine.state = KingNatSubsystemState.idle;
      engine.evidence = 0;
      engine.detail = 'waiting_for_dependency';
      engine.lastAt = null;
    }
    _get('connection_orchestrator').start('preflight_started');
    _get('resource_health_manager').start('slice_budget_initialized');
    _get('multi_engine_connector').start('shared_scanner_lease_initialized');
    // Resolve the static capability catalog once per run. A catalog entry is
    // resolved when its support state is explicitly classified (including
    // research-only/infrastructure-dependent states), not when it is active.
    recordCapabilityResolution(
      resolved: KingNationalScannerEngine.registry.length,
      unresolved: 0,
    );
  }

  /// Restores phases already completed in the durable journal before this
  /// invocation's resume point. Without this, a multi-slice scan could never
  /// complete its aggregate Scanner state after process restart.
  static void restoreCompletedPhases(Iterable<String> phases) {
    const known = <String>{'dns', 'domain', 'ip', 'sni', 'config', 'complete'};
    for (final phase in phases) {
      if (!known.contains(phase)) continue;
      _completedPhases.add(phase);
      // A completed phase restored from the durable journal is also a
      // completed adapter invocation. Rebuild this dependency edge after
      // process restart; otherwise multi-slice runs can never satisfy the
      // connector's aggregate dependency set.
      _activeAdapters.add('net_melli_scan_phase_$phase');
    }
  }

  static void phaseStarted(String phase) {
    final ids = switch (phase) {
      'dns' => const ['discovery', 'scanner'],
      'domain' => const ['discovery', 'scanner', 'multi_engine_connector'],
      'ip' => const ['discovery', 'scanner', 'resource_health_manager'],
      'sni' => const ['scanner', 'compatibility', 'dpi_traffic_transformation'],
      'config' => const ['config_intelligence', 'compatibility', 'capability_orchestrator', 'dpi_traffic_transformation', 'ai_repair_optimization'],
      'complete' => const ['connection_orchestrator'],
      _ => const <String>[],
    };
    for (final id in ids) {
      final engine = _get(id);
      if (engine.state != KingNatSubsystemState.completed) engine.start('phase_$phase');
    }
  }

  static void phaseCompleted(String phase, {required int evidence}) {
    _completedPhases.add(phase);
    // A phase finishing means this slice finished that phase; it does not
    // prove the complete discovery inventory or the whole scanner pipeline.
    final ids = switch (phase) {
      'dns' => const ['discovery', 'scanner'],
      'domain' => const ['discovery', 'scanner', 'multi_engine_connector'],
      'ip' => const ['discovery', 'scanner', 'resource_health_manager'],
      'sni' => const ['scanner'],
      'config' => const ['config_intelligence', 'capability_orchestrator'],
      'complete' => const ['connection_orchestrator'],
      _ => const <String>[],
    };
    for (final id in ids) {
      final engine = _get(id);
      final isPhaseLocalCompletion = phase == 'config';
      final detail = phase == 'complete'
          ? 'preflight_pipeline_completed_waiting_for_stable_tunnel_proof'
          : 'phase_$phase completed${isPhaseLocalCompletion ? '' : '_slice_only'}';
      engine.record(
        evidence,
        detail,
        complete: isPhaseLocalCompletion,
      );
    }
    if (phase == 'sni' || phase == 'config') {
      for (final id in const ['compatibility', 'dpi_traffic_transformation', 'ai_repair_optimization']) {
        final engine = _get(id);
        if (engine.state != KingNatSubsystemState.completed) {
          engine.record(
            evidence,
            'structural_or_handshake_evidence_only_not_end_to_end_verified',
            complete: false,
          );
        }
      }
    }
  }

  static void recordNetworkEvidence({
    required int domesticTls, required int globalTls,
    required int domesticIpv6, required int globalIpv6,
    required double confidence,
  }) {
    _domesticTls = _nonNegative(domesticTls);
    _globalTls = _nonNegative(globalTls);
    _domesticIpv6 = _nonNegative(domesticIpv6);
    _globalIpv6 = _nonNegative(globalIpv6);
    _confidence = confidence.isFinite
        ? confidence.clamp(0.0, 1.0).toDouble()
        : 0.0;
    final totalEvidence =
        _domesticTls + _globalTls + _domesticIpv6 + _globalIpv6;
    _get('network_intelligence').record(
      totalEvidence,
      'route_evidence_confidence_${_confidence.toStringAsFixed(2)}',
      complete: totalEvidence >= 2 && _confidence >= 0.60,
    );
  }

  static void recordDiscoveryInventory({required int ipv4Resources, required int ipv6Resources}) {
    _ipv4Resources = ipv4Resources < 0 ? 0 : ipv4Resources;
    _ipv6Resources = ipv6Resources < 0 ? 0 : ipv6Resources;
    // A non-empty prefix list is an inventory hint, not proof that every
    // durable cursor/range has been traversed.
    _get('discovery').record(
      _ipv4Resources + _ipv6Resources,
      'inventory_observed_ipv4_${_ipv4Resources}_ipv6_prefixes_${_ipv6Resources}_completion_pending',
      complete: false,
    );
  }

  /// Separates a privacy-safe SHA-256 network fingerprint from operator metadata.
  static void recordNetworkIdentity({
    required String fingerprintHash,
    required String operatorIdentity,
  }) {
    final fingerprint = fingerprintHash.trim().toLowerCase();
    final validFingerprint = fingerprint.length == 64 &&
        RegExp(r'^[a-f0-9]{64}').hasMatch(fingerprint);
    _networkFingerprintHash = validFingerprint ? fingerprint : '';
    final safeOperator = operatorIdentity.trim().replaceAll(
      RegExp(r'[^a-zA-Z0-9_|:-]'), '',
    );
    _operatorIdentity = safeOperator.isEmpty || safeOperator == 'x'
        ? 'unknown'
        : safeOperator.substring(0, safeOperator.length.clamp(0, 96).toInt());
    final available = _networkFingerprintHash.isNotEmpty ||
        _operatorIdentity != 'unknown';
    _get('network_identity').record(
      available ? 1 : 0,
      'fingerprint_${_networkFingerprintHash.isEmpty ? 'unavailable' : 'sha256'}_operator_$_operatorIdentity',
      complete: available,
    );
  }

  static void recordResourceBudget({required int workers, required int sliceBudgetMs, required int batchPorts}) {
    // The scheduler computes these values from live device capacity. Preserve
    // them exactly here; policy caps belong in the adaptive scheduler, not in
    // this diagnostics/coordinator layer.
    _workers = workers > 0 ? workers : 0;
    _sliceBudgetMs = sliceBudgetMs > 0 ? sliceBudgetMs : 0;
    _batchPorts = batchPorts > 0 ? batchPorts : 0;
    _get('resource_health_manager').record(
      _workers,
      'workers_${_workers}_ports_${_batchPorts}_slice_ms_${_sliceBudgetMs}',
      complete: _workers > 0 && _sliceBudgetMs > 0 && _batchPorts > 0,
    );
  }

  static void recordConfigPlan(int variants) {
    final safe = variants < 0 ? 0 : variants;
    _plannedVariants += safe;
    _get('config_intelligence').record(
      safe,
      'variants_planned_${safe}_validation_pending',
      complete: false,
    );
    _get('compatibility').record(
      safe, 'compatibility_variants_planned_$safe',
      complete: false,
    );
    // Capability catalog resolution is recorded once at beginRun, not once
    // per server/config plan. This method accounts only planned variants.
    _get('dpi_traffic_transformation').record(
      safe, 'existing_transformations_structurally_planned_not_tunnel_verified',
      complete: false,
    );
    _get('ai_repair_optimization').record(
      safe, 'strategy_ranking_active_ai_repair_not_connected',
      complete: false,
    );
  }

  /// Records a real request through the active core/TUN, never a preflight probe.
  /// A single successful destination confirms connectivity, but it is not
  /// sufficient to mark the validator complete. Completion requires an
  /// explicit stable multi-destination check (at least two destinations).
  static void recordTrafficValidation(
    bool success, {
    required String mode,
    required int destinations,
    bool stable = false,
  }) {
    final safeDestinations = _nonNegative(destinations);
    // An empty/invalid destination set cannot become a successful traffic sample.
    final validSuccess = success && safeDestinations > 0;
    if (validSuccess) {
      _trafficPasses++;
    } else {
      _trafficFailures++;
    }
    final stableProof = stable && validSuccess && safeDestinations >= 2;
    if (stable) {
      if (stableProof) {
        _stableTrafficPasses++;
        final pendingRepair = _pendingRepairStrategyId;
        if (pendingRepair != null) {
          _incrementEvidence('repairTunnelImprovements', 1);
          _validatedRepairs.add(pendingRepair);
          _get('ai_repair_optimization').record(
            _validatedRepairs.length,
            'evaluated_${_adapterEvidence['repairEvaluations']}_validated_improvements_${_validatedRepairs.length}',
            complete: _pendingRepairCoverageComplete &&
                _validatedRepairs.isNotEmpty,
          );
        }
      } else {
        _stableTrafficFailures++;
      }
      // A stable check (pass or fail) closes the pending repair attempt. A
      // later unrelated success must never be able to validate this strategy.
      _pendingRepairStrategyId = null;
      _pendingRepairCoverageComplete = false;
    }
    _get('real_traffic_validator').record(
      safeDestinations,
      'mode_${mode}_${validSuccess ? 'passed' : 'failed'}_destinations_${safeDestinations}_${stableProof ? 'stable' : 'probe_only'}',
      complete: stableProof,
    );
    if (stableProof) _promoteStableTunnelDependents();
  }

  /// Promote aggregate engines only after a stable request has passed through
  /// the active TUN/core. Preflight completion, TLS handshakes, and config
  /// compilation are deliberately insufficient for this transition.
  static void _promoteStableTunnelDependents() {
    if (_stableTrafficPasses <= 0) return;
    _get('connection_orchestrator').record(
      _stableTrafficPasses,
      'connected_tunnel_verified_by_stable_multi_destination_traffic',
      complete: true,
    );
    const requiredPhases = <String>{
      'dns', 'domain', 'ip', 'sni', 'config', 'complete',
    };
    const requiredAdapters = <String>{
      'net_melli_scan_phase_dns',
      'net_melli_scan_phase_domain',
      'net_melli_scan_phase_ip',
      'net_melli_scan_phase_sni',
      'net_melli_scan_phase_config',
      'net_melli_scan_phase_complete',
    };
    if (_lastInventoryComplete &&
        _lastScanPipelineComplete &&
        _completedPhases.containsAll(requiredPhases) &&
        _activeAdapters.containsAll(requiredAdapters)) {
      _get('multi_engine_connector').record(
        _adapterEvidence['adapterInvocations'] ?? 0,
        'all_scan_adapters_and_stable_tunnel_validation_completed',
        complete: true,
      );
    }
  }

  // Adapter-level evidence counters. Planning/config parsing never increments these.
  static final Map<String, int> _adapterEvidence = <String, int>{
    'udpProbes': 0, 'udpResponses': 0, 'cdnCandidates': 0,
    'cdnHandshakes': 0, 'cdnTunnelPasses': 0, 'transformAttempts': 0,
    'transformTunnelPasses': 0, 'compatibilityEvaluations': 0,
    'compatibilityAccepted': 0, 'repairEvaluations': 0,
    'repairTunnelImprovements': 0, 'capabilityResolutions': 0,
    'adapterInvocations': 0,
  };
  static final Set<String> _activeAdapters = <String>{};
  static final Set<String> _validatedTransformations = <String>{};
  static final Set<String> _validatedRepairs = <String>{};

  static int _nonNegative(int value) => value < 0 ? 0 : value;

  static void _incrementEvidence(String key, int amount) {
    _adapterEvidence[key] =
        (_adapterEvidence[key] ?? 0) + _nonNegative(amount);
  }

  /// UDP discovery is complete only after the supplied durable range is exhausted.
  /// A socket open or outbound datagram alone is not a discovered endpoint.
  static void recordUdpDiscovery({
    required int probes, required int responses, required bool rangeComplete,
    required bool fullInventoryComplete,
  }) {
    final safeProbes = _nonNegative(probes);
    final safeResponses = responses.clamp(0, safeProbes).toInt();
    // The scanner restores cumulative counters from its durable journal on
    // every slice; replace the run snapshot instead of adding it repeatedly.
    _adapterEvidence['udpProbes'] = safeProbes;
    _adapterEvidence['udpResponses'] = safeResponses;
    final valid = safeProbes > 0 && safeResponses > 0;
    final engine = _get('scanner');
    engine.record(
      safeResponses,
      'udp_responses_${safeResponses}_probes_${safeProbes}',
      complete: rangeComplete && fullInventoryComplete && valid &&
          _completedPhases.containsAll(const {'dns','domain','ip','sni'}),
    );
    if (!rangeComplete || safeResponses != responses) {
      engine.state = KingNatSubsystemState.partial;
      engine.detail = 'udp_evidence_inconsistent_or_range_incomplete';
    }
  }

  /// CDN validation distinguishes DNS/TLS reachability from traffic through TUN.
  static void recordCdnValidation({
    required int candidates, required int successfulHandshakes,
    required int tunnelPasses, required bool inventoryComplete,
  }) {
    final safeCandidates = _nonNegative(candidates);
    final safeHandshakes =
        successfulHandshakes.clamp(0, safeCandidates).toInt();
    final safeTunnelPasses =
        tunnelPasses.clamp(0, safeHandshakes).toInt();
    // CDN counts are cumulative journal totals restored for this slice.
    // Assign the snapshot so repeated resumptions cannot multiply evidence.
    _adapterEvidence['cdnCandidates'] = safeCandidates;
    _adapterEvidence['cdnHandshakes'] = safeHandshakes;
    _adapterEvidence['cdnTunnelPasses'] = safeTunnelPasses;
    final engine = _get('compatibility');
    engine.record(
      safeTunnelPasses,
      'cdn_candidates_${safeCandidates}_tls_${safeHandshakes}_tun_${safeTunnelPasses}_inventory_complete_${inventoryComplete}',
      complete: false,
    ); // CDN evidence is one compatibility dimension, not the whole matrix.
  }

  /// Only a transformation applied by a real active-core adapter and followed
  /// by successful tunnel traffic counts as implemented runtime evidence.
  static void recordTransformationExecution({
    required String adapterId, required bool applied,
    required bool tunnelTrafficPassed, required bool coverageComplete,
  }) {
    final id = adapterId.trim();
    if (id.isEmpty) return;
    _incrementEvidence('transformAttempts', 1);
    if (applied) _activeAdapters.add(id);
    if (applied && tunnelTrafficPassed) {
      _incrementEvidence('transformTunnelPasses', 1);
      _validatedTransformations.add(id);
    }
    final engine = _get('dpi_traffic_transformation');
    engine.record(_validatedTransformations.length,
      'runtime_adapters_${_activeAdapters.length}_tunnel_validated_${_validatedTransformations.length}',
      complete: coverageComplete && _validatedTransformations.isNotEmpty);
  }

  /// Repair learning is accepted only when a changed strategy improves a
  /// measured request through the connected tunnel; scores alone are not proof.
  static void recordRepairEvaluation({
    required String strategyId, required bool evaluated,
    required bool changed, required bool tunnelImproved,
    required bool coverageComplete,
  }) {
    final id = strategyId.trim();
    if (!evaluated || id.isEmpty) return;
    _incrementEvidence('repairEvaluations', 1);
    // Register the exact strategy immediately before its stable traffic
    // check. The next stable check consumes this one-shot association; an
    // earlier or unrelated proof cannot be replayed for a later strategy.
    _pendingRepairStrategyId =
        changed && tunnelImproved ? id : null;
    _pendingRepairCoverageComplete =
        _pendingRepairStrategyId != null && coverageComplete;
    final engine = _get('ai_repair_optimization');
    engine.record(_validatedRepairs.length,
      'evaluated_${_adapterEvidence['repairEvaluations']}_validated_improvements_${_validatedRepairs.length}_awaiting_fresh_tunnel_proof',
      // Only recordTrafficValidation may promote this engine after consuming
      // the exact pending strategy with a fresh stable multi-destination pass.
      complete: false);
  }

  static void recordCompatibilityEvaluation({
    required int evaluated, required int accepted, required bool allResolved,
  }) {
    final safeEvaluated = _nonNegative(evaluated);
    final safeAccepted = accepted.clamp(0, safeEvaluated).toInt();
    _incrementEvidence('compatibilityEvaluations', safeEvaluated);
    _incrementEvidence('compatibilityAccepted', safeAccepted);
    _get('compatibility').record(
      safeAccepted,
      'evaluated_${safeEvaluated}_accepted_${safeAccepted}',
      complete: safeEvaluated > 0 && allResolved,
    );
  }

  static void recordCapabilityResolution({
    required int resolved,
    required int unresolved,
  }) {
    final safeResolved = _nonNegative(resolved);
    final safeUnresolved = _nonNegative(unresolved);
    // Zero after sanitization carries no new classification evidence. Do not
    // erase a previously resolved catalog because a malformed counter was
    // supplied by a later diagnostic path.
    if (safeResolved == 0 && safeUnresolved == 0) return;
    _incrementEvidence('capabilityResolutions', safeResolved);
    _get('capability_orchestrator').record(
      safeResolved,
      'resolved_${safeResolved}_unresolved_${safeUnresolved}',
      complete: safeResolved > 0 && safeUnresolved == 0,
    );
  }

  static void recordAdapterInvocation({required String adapterId, required bool succeeded,
    required bool allRequiredAdaptersConnected}) {
    final id = adapterId.trim();
    if (id.isEmpty) return;
    _incrementEvidence('adapterInvocations', 1);
    if (succeeded) _activeAdapters.add(id);
    _get('multi_engine_connector').record(
      _adapterEvidence['adapterInvocations'] ?? 0,
      'adapter_${id}_${succeeded ? 'invoked' : 'failed'}_aggregate_proof_pending_${allRequiredAdaptersConnected}',
      complete: false,
    );
    // A caller-supplied "all connected" flag is advisory only. The aggregate
    // connector is promoted by _promoteStableTunnelDependents after the
    // durable phase set, complete inventory, and stable TUN traffic all agree.
    if (succeeded && allRequiredAdaptersConnected && _stableTrafficPasses > 0) {
      _promoteStableTunnelDependents();
    }
  }

  static Map<String, Object?> adapterEvidence() => <String, Object?>{
    ..._adapterEvidence,
    'activeAdapters': _activeAdapters.toList()..sort(),
    'validatedTransformations': _validatedTransformations.toList()..sort(),
    'validatedRepairs': _validatedRepairs.toList()..sort(),
  };

  static void finishRun({
    required bool cancelled, required bool yielded,
    required bool deferred, required bool inventoryComplete,
  }) {
    final partial = cancelled || yielded || deferred;
    final resource = _get('resource_health_manager');
    if (yielded || deferred || cancelled) {
      resource.state = KingNatSubsystemState.deferred;
      resource.detail = 'yielded_with_cursor_preserved';
    } else if (inventoryComplete && _workers > 0 && _sliceBudgetMs > 0 && _batchPorts > 0) {
      resource.record(
        _workers,
        'resource_budget_applied_and_inventory_pass_finished',
        complete: true,
      );
    } else {
      resource.state = KingNatSubsystemState.partial;
      resource.detail = 'resource_budget_applied_inventory_or_phase_work_remains';
    }
    final discovery = _get('discovery');
    if (inventoryComplete && !partial) {
      discovery.record(
        _ipv4Resources + _ipv6Resources,
        'durable_inventory_pass_complete',
        complete: true,
      );
    } else {
      discovery.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      discovery.detail = 'inventory_continues_from_durable_cursor';
    }
    final scanner = _get('scanner');
    const requiredScanPhases = <String>{'dns', 'domain', 'ip', 'sni'};
    if (!partial && inventoryComplete && _completedPhases.containsAll(requiredScanPhases)) {
      scanner.record(
        _completedPhases.length,
        'all_required_scan_phases_completed',
        complete: true,
      );
    } else if (scanner.state != KingNatSubsystemState.failed) {
      scanner.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      scanner.detail = 'scan_pipeline_incomplete_or_resumable';
    }
    final validator = _get('real_traffic_validator');
    if (validator.state == KingNatSubsystemState.idle) {
      validator.state = KingNatSubsystemState.deferred;
      validator.detail = 'requires_connected_tunnel_probe';
    }
    final connector = _get('multi_engine_connector');
    const requiredScanAdapters = <String>{
      'net_melli_scan_phase_dns',
      'net_melli_scan_phase_domain',
      'net_melli_scan_phase_ip',
      'net_melli_scan_phase_sni',
      'net_melli_scan_phase_config',
      'net_melli_scan_phase_complete',
    };
    _lastInventoryComplete = !partial && inventoryComplete;
    _lastScanPipelineComplete = !partial &&
        inventoryComplete &&
        _completedPhases.containsAll(const {
          'dns', 'domain', 'ip', 'sni', 'config', 'complete',
        }) &&
        _activeAdapters.containsAll(requiredScanAdapters);
    if (connector.state != KingNatSubsystemState.failed) {
      connector.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      connector.detail = 'adapter_coverage_or_stable_tunnel_validation_pending';
    }
    final orchestrator = _get('connection_orchestrator');
    if (_stableTrafficPasses > 0) {
      _promoteStableTunnelDependents();
    } else if (orchestrator.state != KingNatSubsystemState.failed) {
      orchestrator.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      orchestrator.detail = partial
          ? 'preflight_slice_preserved_waiting_for_stable_tunnel_proof'
          : 'preflight_completed_waiting_for_stable_tunnel_proof';
    }
    final identity = _get('network_identity');
    if (identity.state == KingNatSubsystemState.idle) {
      identity.state = KingNatSubsystemState.deferred;
      identity.detail = 'operator_identity_not_refreshed_in_preflight';
    }
    final intelligence = _get('network_intelligence');
    if (intelligence.state == KingNatSubsystemState.idle) {
      intelligence.state = KingNatSubsystemState.deferred;
      intelligence.detail = 'route_evidence_unavailable';
    }
    for (final engine in _engines.where((item) => item.state == KingNatSubsystemState.running)) {
      engine.state = partial ? KingNatSubsystemState.deferred : KingNatSubsystemState.partial;
      engine.detail = partial ? 'not_run_in_yielded_slice' : 'phase_not_executed_in_this_preflight';
    }
  }

  static void recordFailure(String reason) {
    _lastFailure = reason;
    for (final engine in _engines.where((item) => item.state == KingNatSubsystemState.running)) {
      engine.state = KingNatSubsystemState.failed;
      engine.detail = reason;
    }
  }

  static Map<String, Object?> diagnostics() => <String, Object?>{
    'version': 1,
    'run': _run,
    'nationalMode': _nationalMode,
    'sliceBudgetMs': _sliceBudgetMs,
    'workers': _workers,
    'batchPorts': _batchPorts,
    'inventory': <String, int>{'ipv4Resources': _ipv4Resources, 'ipv6Prefixes': _ipv6Resources},
    'routeEvidence': <String, Object?>{
      'domesticTls': _domesticTls, 'globalTls': _globalTls,
      'domesticIpv6': _domesticIpv6, 'globalIpv6': _globalIpv6,
      'confidence': _confidence,
    },
    'operatorIdentity': _operatorIdentity,
    'networkFingerprintHash': _networkFingerprintHash,
    'trafficValidation': <String, int>{
      'passed': _trafficPasses, 'failed': _trafficFailures,
      'stablePassed': _stableTrafficPasses, 'stableFailed': _stableTrafficFailures,
    },
    'plannedVariants': _plannedVariants,
    'completedPhases': _completedPhases.toList()..sort(),
    'lastFailure': _lastFailure,
    'adapterEvidence': adapterEvidence(),
    'engines': _engines.map((engine) => engine.toMap()).toList(growable: false),
  };
}
).hasMatch(value)) {
                pendingUnresolvedHashes.add(value);
              }
            }
          }
        }
        final targetHashes = targets.map((server) =>
          sha256.convert(utf8.encode(server.key)).toString()).toSet();
        pendingUnresolvedHashes.retainAll(targetHashes);
        if (targets.isEmpty || candidates.isEmpty) {
          warnings.add(
            targets.isEmpty
                ? 'sni_scan_no_eligible_cdn_targets'
                : 'sni_scan_no_front_sni_candidates',
          );
        }
        for (var serverIndex = 0;
            serverIndex < targets.length && candidates.isNotEmpty;
            serverIndex++) {
          if (stopped() || shouldYield()) break;
          final server = targets[serverIndex];
          if (serverIndex < resumeServer || !seenTargets.add(server.key)) continue;
          String? ip;
          if (server.isIp) {
            ip = server.host;
          } else {
            try {
              final addresses = await InternetAddress.lookup(server.host)
                  .timeout(const Duration(seconds: 3));
              // Prefer IPv4 for compatibility, but retain an IPv6-only CDN
              // endpoint instead of treating its hostname as unresolved.
              for (final address in addresses) {
                if (address.type == InternetAddressType.IPv4) {
                  ip = address.address;
                  break;
                }
              }
              if (ip == null) {
                for (final address in addresses) {
                  if (address.type == InternetAddressType.IPv6) {
                    ip = address.address;
                    break;
                  }
                }
              }
            } catch (_) {
              ip = null;
            }
          }
          if (ip == null) {
            // Do not advance the durable cursor past a target whose address
            // could not be resolved. Later targets must not make this one
            // disappear from the next slice.
            sniResolutionDeferred = true;
            warnings.add('sni_target_dns_unresolved');
            await persistPhase(
              'sni',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': sha256.convert(utf8.encode(server.key)).toString(),
                'candidateIndex': -1,
              },
            );
            break;
          }
          if (ip != null) {
            for (var candidateIndex = 0; candidateIndex < candidates.length; candidateIndex++) {
              if (stopped() || shouldYield()) break;
              if (serverIndex == resumeServer && candidateIndex <= resumeCandidate) continue;
              final candidate = candidates[candidateIndex];
              cdnCandidateAttempts++;
              final alpn = await _probeSniAlpn(
                ip,
                server.port,
                candidate.value,
                cancelled: () => stopped() || shouldYield(),
              );
              if (stopped()) break;
              if (alpn != null) {
                recordSniProbe(profileKey(server), candidate.key);
                sniHits++;
                if (alpn.isNotEmpty) {
                  recordAlpnProbe(profileKey(server), alpn);
                  alpnHits++;
                }
                await flushLearning();
              }
              await persistPhase(
                'sni',
                completed: false,
                cursor: <String, Object?>{
                  'serverIndex': serverIndex,
                  'serverKeyHash': serverHash,
                  'candidateIndex': candidateIndex,
                  'unresolvedServerHashes': pendingUnresolvedHashes.toList()..sort(),
                },
              );
            }
          }
          if (!stopped() && !shouldYield() && pendingUnresolvedHashes.isEmpty) {
            await persistPhase(
              'sni',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': serverHash,
                'candidateIndex': candidates.length - 1,
                'unresolvedServerHashes': pendingUnresolvedHashes.toList()..sort(),
              },
            );
          }
        }
        if (!stopped() && !shouldYield()) {
          final sniInventoryComplete =
              pendingUnresolvedHashes.isEmpty &&
              targets.isNotEmpty &&
              candidates.isNotEmpty &&
              cdnCandidateAttempts > 0;
          KingNatSubsystemEngine.recordCdnValidation(
            candidates: cdnCandidateAttempts,
            successfulHandshakes: sniHits,
            tunnelPasses: 0,
            inventoryComplete: sniInventoryComplete,
          );
          if (pendingUnresolvedHashes.isNotEmpty) {
            phaseDeferred = true;
          } else {
            // An empty eligible set is an inspected inventory, not evidence
            // that a CDN/SNI adapter successfully tested any candidate.
            await completePhase('sni');
          }
        }
      }
      }

      if (shouldRunPhase('config') && !stopped() && !shouldYield() && !phaseDeferred) {
        await beginPhase('config');
        status(KingNatScanPhase.config, 'اسکنر: اعتبارسنجی ساختار کانفیگ‌ها...');
      if (!stopped() && !shouldYield()) {
        if (seeds.isEmpty) {
          warnings.add('config_scan_waiting_for_seed_configs');
          phaseDeferred = true;
          await persistPhase('config', completed: false);
        } else {
        final resumeServerHash = resumePhase == 'config'
            ? resumeCursor['serverKeyHash']?.toString() : null;
        final foundResumeServer = resumeServerHash == null
            ? 0
            : seeds.indexWhere((server) =>
                sha256.convert(utf8.encode(server.key)).toString() == resumeServerHash);
        final resumeServer = foundResumeServer < 0 ? 0 : foundResumeServer;
        final resumeVariantCode = resumePhase == 'config' && foundResumeServer >= 0
            ? (resumeCursor['variantCode'] as num?)?.toInt() : null;
        var compatibilityEvaluated = 0;
        var compatibilityAccepted = 0;
        var compatibilityAllResolved = true;
        for (var serverIndex = 0; serverIndex < seeds.length; serverIndex++) {
          if (stopped() || shouldYield()) break;
          final server = seeds[serverIndex];
          // Compatibility is evaluated independently from whether this
          // invocation must resume config compilation at a later cursor.
          // Unsupported core formats are resolved negative results, not
          // silently skipped inventory entries.
          compatibilityEvaluated++;
          final unsupportedReason = coreUnsupportedReason(server.link);
          var variants = <int>[];
          if (unsupportedReason == null) {
            try {
              variants = planVariants(server, full: true);
              if (variants.isNotEmpty) compatibilityAccepted++;
            } catch (e, st) {
              compatibilityAllResolved = false;
              logError(e, st);
            }
          }
          if (serverIndex < resumeServer || unsupportedReason != null) continue;
          // Count the planned variant set once. Duplicate accounting here
          // inflated config/capability evidence without creating extra work.
          KingNatSubsystemEngine.recordConfigPlan(variants.length);
          final resumeVariant = serverIndex == resumeServer && resumeVariantCode != null
              ? variants.indexOf(resumeVariantCode) : -1;
          for (var variantIndex = 0; variantIndex < variants.length; variantIndex++) {
            if (stopped() || shouldYield()) break;
            if (serverIndex == resumeServer && variantIndex <= resumeVariant) continue;
            final code = variants[variantIndex];
            try {
              final variant = code % _natCodeBase;
              if (!(server.reality && _natChangesAddr(variant))) {
                final decoded = jsonDecode(natCfg(server, variant));
                if (decoded is Map && decoded['outbounds'] is List &&
                    (decoded['outbounds'] as List).isNotEmpty) configsValidated++;
              }
            } catch (e, st) {
              logError(e, st);
            }
            await persistPhase(
              'config',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': sha256.convert(utf8.encode(server.key)).toString(),
                'variantIndex': variantIndex,
                'variantCode': code,
              },
            );
          }
          if (!stopped() && !shouldYield()) {
            await persistPhase(
              'config',
              completed: false,
              cursor: <String, Object?>{
                'serverIndex': serverIndex,
                'serverKeyHash': sha256.convert(utf8.encode(server.key)).toString(),
                'variantIndex': variants.length - 1,
                if (variants.isNotEmpty) 'variantCode': variants.last,
              },
            );
          }
        }
        if (!stopped() && !shouldYield()) {
          KingNatSubsystemEngine.recordCompatibilityEvaluation(
            evaluated: compatibilityEvaluated,
            accepted: compatibilityAccepted,
            allResolved: compatibilityAllResolved &&
                compatibilityEvaluated == seeds.length,
          );
          if (configsValidated > 0) {
            await completePhase('config');
          } else {
            // Exhausting an empty/invalid config set is not successful
            // configuration intelligence; retain the checkpoint for retry.
            warnings.add('config_scan_no_valid_variant_deferred');
            phaseDeferred = true;
            await persistPhase('config', completed: false);
          }
        }
        }
      }
      }

      if (udpProbes > 0) {
        KingNatSubsystemEngine.recordUdpDiscovery(
          probes: udpProbes,
          responses: udpResponses,
          rangeComplete: udpProbes == udpExpected,
          fullInventoryComplete: natRangeInventoryPassComplete,
        );
      }
      final didCancel = cancelled() || nationalMode != modeSnapshot;
      final didYield = shouldYield();
      if (!didCancel && !didYield && !phaseDeferred) {
        await beginPhase('complete');
        await completePhase('complete');
      }
      KingNatSubsystemEngine.finishRun(
        cancelled: didCancel,
        yielded: didYield,
        deferred: phaseDeferred,
        inventoryComplete: natRangeInventoryPassComplete,
      );
      _scanPhase = didCancel ? KingNatScanPhase.cancelled : KingNatScanPhase.complete;
      if (didYield) warnings.add('scan_slice_yielded_cursor_preserved');
      if (kNatIpScanOn && !natRangeInventoryPassComplete &&
          !warnings.contains('ip_inventory_cursor_preserved_for_next_slice')) {
        warnings.add('ip_inventory_cursor_preserved_for_next_slice');
      }
      final report = KingNatScanReport(
        completed: !didCancel && !didYield && !phaseDeferred, timedOut: false,
        networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
        dnsResolvers: dnsCount, domainEndpoints: domainHits, ipEndpoints: ipHits,
        sniHandshakes: sniHits, alpnNegotiations: alpnHits,
        configsValidated: configsValidated, elapsedMs: clock.elapsedMilliseconds,
        warnings: List<String>.unmodifiable(warnings),
        domesticTlsSuccesses: networkEvidence.domesticSuccesses,
        globalTlsSuccesses: networkEvidence.globalSuccesses,
        domesticLatencyMs: networkEvidence.domesticLatencyMs,
        globalLatencyMs: networkEvidence.globalLatencyMs,
        networkConfidence: networkEvidence.confidence,
        domesticIpv6Successes: ipv6Evidence.domesticIpv6Successes,
        globalIpv6Successes: ipv6Evidence.globalIpv6Successes,
        domesticIpv6LatencyMs: ipv6Evidence.domesticIpv6LatencyMs,
        globalIpv6LatencyMs: ipv6Evidence.globalIpv6LatencyMs,
        inventoryPassComplete: natRangeInventoryPassComplete,
        sliceYielded: didYield,
      );
      dbg('KNS-SCAN: ' + jsonEncode(report.toMap()));
      return report;
    } catch (e, st) {
      logError(e, st);
      warnings.add('scanner_exception');
      KingNatSubsystemEngine.recordFailure('scanner_exception');
      _scanPhase = KingNatScanPhase.complete;
      return KingNatScanReport(
        completed: false, timedOut: expired(),
        networkClass: NatNetworkDiagnosis.current, nationalMode: modeSnapshot,
        dnsResolvers: dnsCount, domainEndpoints: domainHits, ipEndpoints: ipHits,
        sniHandshakes: sniHits, alpnNegotiations: alpnHits,
        configsValidated: configsValidated, elapsedMs: clock.elapsedMilliseconds,
        warnings: List<String>.unmodifiable(warnings),
        domesticTlsSuccesses: networkEvidence.domesticSuccesses,
        globalTlsSuccesses: networkEvidence.globalSuccesses,
        domesticLatencyMs: networkEvidence.domesticLatencyMs,
        globalLatencyMs: networkEvidence.globalLatencyMs,
        networkConfidence: networkEvidence.confidence,
        domesticIpv6Successes: ipv6Evidence.domesticIpv6Successes,
        globalIpv6Successes: ipv6Evidence.globalIpv6Successes,
        domesticIpv6LatencyMs: ipv6Evidence.domesticIpv6LatencyMs,
        globalIpv6LatencyMs: ipv6Evidence.globalIpv6LatencyMs,
        inventoryPassComplete: natRangeInventoryPassComplete,
        sliceYielded: shouldYield(),
      );
    } finally {
      if (ownsScannerLease) dnsxManualBusy = false;
      if (ownsProcessLease && processLeaseFile != null) {
        try {
          if (await processLeaseFile!.exists()) await processLeaseFile!.delete();
        } catch (e, st) {
          logError(e, st);
        }
      }
    }
  }

  static Map<String, Object?> diagnostics() {
    final counts = <String, int>{};
    for (final row in registry) {
      counts[row.statusLabel] = (counts[row.statusLabel] ?? 0) + 1;
    }
    var attempts = 0;
    var successes = 0;
    var failures = 0;
    for (final profile in _history.values) {
      for (final stat in profile.values) {
        attempts += stat.attempts;
        successes += stat.successes;
        failures += stat.failures;
      }
    }
    return <String, Object?>{
      'engine': 'KING National Scanner Engine',
      'version': 2,
      'networkClass': natNetworkClassLabel(NatNetworkDiagnosis.current),
      'routeEvidence': <String, Object?>{
        ...PilotNetworkProbe.current.toMap(),
        ...PilotIpv6Probe.current.toMap(),
      },
      'nationalMode': nationalMode,
      'variantCatalogSize': _natSpecs.length,
      'profileCount': _history.length,
      'recordCount': _recordCount,
      'scanPhase': _scanPhase.name,
      'lastScan': _lastScanReport?.toMap(),
      'sniPreferenceProfiles': _sniPreferences.length,
      'alpnPreferenceProfiles': _alpnPreferences.length,
      'sniProbeEvidence': _sniProbeEvidence,
      'alpnProbeEvidence': _alpnProbeEvidence,
      'attempts': attempts,
      'realTrafficSuccesses': successes,
      'realTrafficFailures': failures,
      'capabilityStatusCounts': counts,
      'subsystemEngines': KingNatSubsystemEngine.diagnostics(),
      'registry': registry.map((e) => e.toMap()).toList(growable: false),
    };
  }
}

/// Runtime coordinator for the 13 internal KING Net Melli engines.
/// These are subsystem engines, not external VPN protocol cores. Existing
/// DNS/IP/SNI scanners, route probes, config compiler and connection traffic
/// checks remain the actual workers; this coordinator gives them one lifecycle,
/// dependency map and diagnostics surface.
enum KingNatSubsystemState { idle, running, completed, partial, failed, deferred }

class _KingNatSubsystemRuntime {
  _KingNatSubsystemRuntime(this.id, this.name, this.role);
  final String id;
  final String name;
  final String role;
  KingNatSubsystemState state = KingNatSubsystemState.idle;
  int runs = 0;
  int evidence = 0;
  String detail = 'not_started';
  DateTime? lastAt;

  void start([String value = 'running']) {
    state = KingNatSubsystemState.running;
    detail = value;
    runs++;
    lastAt = DateTime.now();
  }

  void record(int count, String value, {bool complete = true}) {
    evidence += count < 0 ? 0 : count;
    state = complete ? KingNatSubsystemState.completed : KingNatSubsystemState.partial;
    detail = value;
    lastAt = DateTime.now();
  }

  Map<String, Object?> toMap() => <String, Object?>{
    'id': id, 'name': name, 'role': role, 'state': state.name,
    'runs': runs, 'evidence': evidence, 'detail': detail,
    'lastAt': lastAt?.toIso8601String(),
  };
}

class KingNatSubsystemEngine {
  KingNatSubsystemEngine._();

  static final List<_KingNatSubsystemRuntime> _engines = <_KingNatSubsystemRuntime>[
    _KingNatSubsystemRuntime('connection_orchestrator', 'Connection Orchestrator', 'pipeline_and_recovery'),
    _KingNatSubsystemRuntime('network_intelligence', 'Network Intelligence', 'domestic_global_and_ipv6_evidence'),
    _KingNatSubsystemRuntime('discovery', 'Discovery', 'iran_ip_dns_domain_and_endpoint_inventory'),
    _KingNatSubsystemRuntime('scanner', 'Scanner', 'dns_ip_sni_alpn_and_port_scans'),
    _KingNatSubsystemRuntime('compatibility', 'Compatibility', 'operator_and_transport_compatibility'),
    _KingNatSubsystemRuntime('real_traffic_validator', 'Real Traffic Validator', 'connected_tun_end_to_end_evidence'),
    _KingNatSubsystemRuntime('config_intelligence', 'Config Intelligence', 'config_compile_and_variant_planning'),
    _KingNatSubsystemRuntime('network_identity', 'Network Identity', 'network_type_and_operator_asn'),
    _KingNatSubsystemRuntime('dpi_traffic_transformation', 'DPI & Traffic Transformation', 'supported_transformations_and_evidence'),
    _KingNatSubsystemRuntime('capability_orchestrator', 'Capability Orchestrator', 'capability_registry_and_dependency_selection'),
    _KingNatSubsystemRuntime('multi_engine_connector', 'Multi-Engine Connector', 'internal_scanner_and_probe_adapters'),
    _KingNatSubsystemRuntime('ai_repair_optimization', 'AI Repair & Optimization', 'evidence_ranked_strategy_learning'),
    _KingNatSubsystemRuntime('resource_health_manager', 'Resource & Health Manager', 'adaptive_workers_slices_and_cancellation'),
  ];

  static int _run = 0;
  static bool _nationalMode = false;
  static int _sliceBudgetMs = 0;
  static int _workers = 0;
  static int _batchPorts = 0;
  static int _trafficPasses = 0;
  static int _trafficFailures = 0;
  static int _stableTrafficPasses = 0;
  static int _stableTrafficFailures = 0;
  static String? _pendingRepairStrategyId;
  static bool _pendingRepairCoverageComplete = false;
  static int _ipv4Resources = 0;
  static int _ipv6Resources = 0;
  static int _plannedVariants = 0;
  static int _domesticTls = 0, _globalTls = 0;
  static int _domesticIpv6 = 0, _globalIpv6 = 0;
  static double _confidence = 0;
  static String _operatorIdentity = 'unknown';
  static String _networkFingerprintHash = '';
  static String _lastFailure = '';
  static bool _lastInventoryComplete = false;
  static bool _lastScanPipelineComplete = false;
  static final Set<String> _completedPhases = <String>{};

  static _KingNatSubsystemRuntime _get(String id) =>
      _engines.firstWhere((engine) => engine.id == id);

  static void beginRun({required bool nationalMode, required int sliceBudgetMs}) {
    _run++;
    _nationalMode = nationalMode;
    _sliceBudgetMs = sliceBudgetMs;
    _workers = 0;
    _batchPorts = 0;
    _trafficPasses = 0;
    _trafficFailures = 0;
    _stableTrafficPasses = 0;
    _stableTrafficFailures = 0;
    _pendingRepairStrategyId = null;
    _pendingRepairCoverageComplete = false;
    _ipv4Resources = 0;
    _ipv6Resources = 0;
    _plannedVariants = 0;
    _domesticTls = 0;
    _globalTls = 0;
    _domesticIpv6 = 0;
    _globalIpv6 = 0;
    _confidence = 0;
    _operatorIdentity = 'unknown';
    _networkFingerprintHash = '';
    _lastFailure = '';
    _lastInventoryComplete = false;
    _lastScanPipelineComplete = false;
    _completedPhases.clear();
    _adapterEvidence.updateAll((key, value) => 0);
    _activeAdapters.clear();
    _validatedTransformations.clear();
    _validatedRepairs.clear();
    for (final engine in _engines) {
      engine.state = KingNatSubsystemState.idle;
      engine.evidence = 0;
      engine.detail = 'waiting_for_dependency';
      engine.lastAt = null;
    }
    _get('connection_orchestrator').start('preflight_started');
    _get('resource_health_manager').start('slice_budget_initialized');
    _get('multi_engine_connector').start('shared_scanner_lease_initialized');
  }

  /// Restores phases already completed in the durable journal before this
  /// invocation's resume point. Without this, a multi-slice scan could never
  /// complete its aggregate Scanner state after process restart.
  static void restoreCompletedPhases(Iterable<String> phases) {
    const known = <String>{'dns', 'domain', 'ip', 'sni', 'config', 'complete'};
    for (final phase in phases) {
      if (!known.contains(phase)) continue;
      _completedPhases.add(phase);
      // A completed phase restored from the durable journal is also a
      // completed adapter invocation. Rebuild this dependency edge after
      // process restart; otherwise multi-slice runs can never satisfy the
      // connector's aggregate dependency set.
      _activeAdapters.add('net_melli_scan_phase_$phase');
    }
  }

  static void phaseStarted(String phase) {
    final ids = switch (phase) {
      'dns' => const ['discovery', 'scanner'],
      'domain' => const ['discovery', 'scanner', 'multi_engine_connector'],
      'ip' => const ['discovery', 'scanner', 'resource_health_manager'],
      'sni' => const ['scanner', 'compatibility', 'dpi_traffic_transformation'],
      'config' => const ['config_intelligence', 'compatibility', 'capability_orchestrator', 'dpi_traffic_transformation', 'ai_repair_optimization'],
      'complete' => const ['connection_orchestrator'],
      _ => const <String>[],
    };
    for (final id in ids) {
      final engine = _get(id);
      if (engine.state != KingNatSubsystemState.completed) engine.start('phase_$phase');
    }
  }

  static void phaseCompleted(String phase, {required int evidence}) {
    _completedPhases.add(phase);
    // A phase finishing means this slice finished that phase; it does not
    // prove the complete discovery inventory or the whole scanner pipeline.
    final ids = switch (phase) {
      'dns' => const ['discovery', 'scanner'],
      'domain' => const ['discovery', 'scanner', 'multi_engine_connector'],
      'ip' => const ['discovery', 'scanner', 'resource_health_manager'],
      'sni' => const ['scanner'],
      'config' => const ['config_intelligence', 'capability_orchestrator'],
      'complete' => const ['connection_orchestrator'],
      _ => const <String>[],
    };
    for (final id in ids) {
      final engine = _get(id);
      final isPhaseLocalCompletion = phase == 'config';
      final detail = phase == 'complete'
          ? 'preflight_pipeline_completed_waiting_for_stable_tunnel_proof'
          : 'phase_$phase completed${isPhaseLocalCompletion ? '' : '_slice_only'}';
      engine.record(
        evidence,
        detail,
        complete: isPhaseLocalCompletion,
      );
    }
    if (phase == 'sni' || phase == 'config') {
      for (final id in const ['compatibility', 'dpi_traffic_transformation', 'ai_repair_optimization']) {
        final engine = _get(id);
        if (engine.state != KingNatSubsystemState.completed) {
          engine.record(
            evidence,
            'structural_or_handshake_evidence_only_not_end_to_end_verified',
            complete: false,
          );
        }
      }
    }
  }

  static void recordNetworkEvidence({
    required int domesticTls, required int globalTls,
    required int domesticIpv6, required int globalIpv6,
    required double confidence,
  }) {
    _domesticTls = _nonNegative(domesticTls);
    _globalTls = _nonNegative(globalTls);
    _domesticIpv6 = _nonNegative(domesticIpv6);
    _globalIpv6 = _nonNegative(globalIpv6);
    _confidence = confidence.isFinite
        ? confidence.clamp(0.0, 1.0).toDouble()
        : 0.0;
    final totalEvidence =
        _domesticTls + _globalTls + _domesticIpv6 + _globalIpv6;
    _get('network_intelligence').record(
      totalEvidence,
      'route_evidence_confidence_${_confidence.toStringAsFixed(2)}',
      complete: totalEvidence >= 2 && _confidence >= 0.60,
    );
  }

  static void recordDiscoveryInventory({required int ipv4Resources, required int ipv6Resources}) {
    _ipv4Resources = ipv4Resources < 0 ? 0 : ipv4Resources;
    _ipv6Resources = ipv6Resources < 0 ? 0 : ipv6Resources;
    // A non-empty prefix list is an inventory hint, not proof that every
    // durable cursor/range has been traversed.
    _get('discovery').record(
      _ipv4Resources + _ipv6Resources,
      'inventory_observed_ipv4_${_ipv4Resources}_ipv6_prefixes_${_ipv6Resources}_completion_pending',
      complete: false,
    );
  }

  /// Separates a privacy-safe SHA-256 network fingerprint from operator metadata.
  static void recordNetworkIdentity({
    required String fingerprintHash,
    required String operatorIdentity,
  }) {
    final fingerprint = fingerprintHash.trim().toLowerCase();
    final validFingerprint = fingerprint.length == 64 &&
        RegExp(r'^[a-f0-9]{64}').hasMatch(fingerprint);
    _networkFingerprintHash = validFingerprint ? fingerprint : '';
    final safeOperator = operatorIdentity.trim().replaceAll(
      RegExp(r'[^a-zA-Z0-9_|:-]'), '',
    );
    _operatorIdentity = safeOperator.isEmpty || safeOperator == 'x'
        ? 'unknown'
        : safeOperator.substring(0, safeOperator.length.clamp(0, 96).toInt());
    final available = _networkFingerprintHash.isNotEmpty ||
        _operatorIdentity != 'unknown';
    _get('network_identity').record(
      available ? 1 : 0,
      'fingerprint_${_networkFingerprintHash.isEmpty ? 'unavailable' : 'sha256'}_operator_$_operatorIdentity',
      complete: available,
    );
  }

  static void recordResourceBudget({required int workers, required int sliceBudgetMs, required int batchPorts}) {
    // The scheduler computes these values from live device capacity. Preserve
    // them exactly here; policy caps belong in the adaptive scheduler, not in
    // this diagnostics/coordinator layer.
    _workers = workers > 0 ? workers : 0;
    _sliceBudgetMs = sliceBudgetMs > 0 ? sliceBudgetMs : 0;
    _batchPorts = batchPorts > 0 ? batchPorts : 0;
    _get('resource_health_manager').record(
      _workers,
      'workers_${_workers}_ports_${_batchPorts}_slice_ms_${_sliceBudgetMs}',
      complete: _workers > 0 && _sliceBudgetMs > 0 && _batchPorts > 0,
    );
  }

  static void recordConfigPlan(int variants) {
    final safe = variants < 0 ? 0 : variants;
    _plannedVariants += safe;
    _get('config_intelligence').record(
      safe,
      'variants_planned_${safe}_validation_pending',
      complete: false,
    );
    _get('compatibility').record(
      safe, 'compatibility_variants_planned_$safe',
      complete: false,
    );
    // Every catalog entry is resolved to an explicit capability state; research-only
    // and infrastructure-dependent entries remain visible rather than being activated.
    KingNatSubsystemEngine.recordCapabilityResolution(
      resolved: KingNationalScannerEngine.registry.length,
      unresolved: 0,
    );
    _get('dpi_traffic_transformation').record(
      safe, 'existing_transformations_structurally_planned_not_tunnel_verified',
      complete: false,
    );
    _get('ai_repair_optimization').record(
      safe, 'strategy_ranking_active_ai_repair_not_connected',
      complete: false,
    );
  }

  /// Records a real request through the active core/TUN, never a preflight probe.
  /// A single successful destination confirms connectivity, but it is not
  /// sufficient to mark the validator complete. Completion requires an
  /// explicit stable multi-destination check (at least two destinations).
  static void recordTrafficValidation(
    bool success, {
    required String mode,
    required int destinations,
    bool stable = false,
  }) {
    final safeDestinations = _nonNegative(destinations);
    // An empty/invalid destination set cannot become a successful traffic sample.
    final validSuccess = success && safeDestinations > 0;
    if (validSuccess) {
      _trafficPasses++;
    } else {
      _trafficFailures++;
    }
    final stableProof = stable && validSuccess && safeDestinations >= 2;
    if (stable) {
      if (stableProof) {
        _stableTrafficPasses++;
        final pendingRepair = _pendingRepairStrategyId;
        if (pendingRepair != null) {
          _incrementEvidence('repairTunnelImprovements', 1);
          _validatedRepairs.add(pendingRepair);
          _get('ai_repair_optimization').record(
            _validatedRepairs.length,
            'evaluated_${_adapterEvidence['repairEvaluations']}_validated_improvements_${_validatedRepairs.length}',
            complete: _pendingRepairCoverageComplete &&
                _validatedRepairs.isNotEmpty,
          );
        }
      } else {
        _stableTrafficFailures++;
      }
      // A stable check (pass or fail) closes the pending repair attempt. A
      // later unrelated success must never be able to validate this strategy.
      _pendingRepairStrategyId = null;
      _pendingRepairCoverageComplete = false;
    }
    _get('real_traffic_validator').record(
      safeDestinations,
      'mode_${mode}_${validSuccess ? 'passed' : 'failed'}_destinations_${safeDestinations}_${stableProof ? 'stable' : 'probe_only'}',
      complete: stableProof,
    );
    if (stableProof) _promoteStableTunnelDependents();
  }

  /// Promote aggregate engines only after a stable request has passed through
  /// the active TUN/core. Preflight completion, TLS handshakes, and config
  /// compilation are deliberately insufficient for this transition.
  static void _promoteStableTunnelDependents() {
    if (_stableTrafficPasses <= 0) return;
    _get('connection_orchestrator').record(
      _stableTrafficPasses,
      'connected_tunnel_verified_by_stable_multi_destination_traffic',
      complete: true,
    );
    const requiredPhases = <String>{
      'dns', 'domain', 'ip', 'sni', 'config', 'complete',
    };
    const requiredAdapters = <String>{
      'net_melli_scan_phase_dns',
      'net_melli_scan_phase_domain',
      'net_melli_scan_phase_ip',
      'net_melli_scan_phase_sni',
      'net_melli_scan_phase_config',
      'net_melli_scan_phase_complete',
    };
    if (_lastInventoryComplete &&
        _lastScanPipelineComplete &&
        _completedPhases.containsAll(requiredPhases) &&
        _activeAdapters.containsAll(requiredAdapters)) {
      _get('multi_engine_connector').record(
        _adapterEvidence['adapterInvocations'] ?? 0,
        'all_scan_adapters_and_stable_tunnel_validation_completed',
        complete: true,
      );
    }
  }

  // Adapter-level evidence counters. Planning/config parsing never increments these.
  static final Map<String, int> _adapterEvidence = <String, int>{
    'udpProbes': 0, 'udpResponses': 0, 'cdnCandidates': 0,
    'cdnHandshakes': 0, 'cdnTunnelPasses': 0, 'transformAttempts': 0,
    'transformTunnelPasses': 0, 'compatibilityEvaluations': 0,
    'compatibilityAccepted': 0, 'repairEvaluations': 0,
    'repairTunnelImprovements': 0, 'capabilityResolutions': 0,
    'adapterInvocations': 0,
  };
  static final Set<String> _activeAdapters = <String>{};
  static final Set<String> _validatedTransformations = <String>{};
  static final Set<String> _validatedRepairs = <String>{};

  static int _nonNegative(int value) => value < 0 ? 0 : value;

  static void _incrementEvidence(String key, int amount) {
    _adapterEvidence[key] =
        (_adapterEvidence[key] ?? 0) + _nonNegative(amount);
  }

  /// UDP discovery is complete only after the supplied durable range is exhausted.
  /// A socket open or outbound datagram alone is not a discovered endpoint.
  static void recordUdpDiscovery({
    required int probes, required int responses, required bool rangeComplete,
    required bool fullInventoryComplete,
  }) {
    final safeProbes = _nonNegative(probes);
    final safeResponses = responses.clamp(0, safeProbes).toInt();
    _incrementEvidence('udpProbes', safeProbes);
    _incrementEvidence('udpResponses', safeResponses);
    final valid = safeProbes > 0 && safeResponses > 0;
    final engine = _get('scanner');
    engine.record(
      safeResponses,
      'udp_responses_${safeResponses}_probes_${safeProbes}',
      complete: rangeComplete && fullInventoryComplete && valid &&
          _completedPhases.containsAll(const {'dns','domain','ip','sni'}),
    );
    if (!rangeComplete || safeResponses != responses) {
      engine.state = KingNatSubsystemState.partial;
      engine.detail = 'udp_evidence_inconsistent_or_range_incomplete';
    }
  }

  /// CDN validation distinguishes DNS/TLS reachability from traffic through TUN.
  static void recordCdnValidation({
    required int candidates, required int successfulHandshakes,
    required int tunnelPasses, required bool inventoryComplete,
  }) {
    final safeCandidates = _nonNegative(candidates);
    final safeHandshakes =
        successfulHandshakes.clamp(0, safeCandidates).toInt();
    final safeTunnelPasses =
        tunnelPasses.clamp(0, safeHandshakes).toInt();
    _incrementEvidence('cdnCandidates', safeCandidates);
    _incrementEvidence('cdnHandshakes', safeHandshakes);
    _incrementEvidence('cdnTunnelPasses', safeTunnelPasses);
    final engine = _get('compatibility');
    engine.record(
      safeTunnelPasses,
      'cdn_candidates_${safeCandidates}_tls_${safeHandshakes}_tun_${safeTunnelPasses}_inventory_complete_${inventoryComplete}',
      complete: false,
    ); // CDN evidence is one compatibility dimension, not the whole matrix.
  }

  /// Only a transformation applied by a real active-core adapter and followed
  /// by successful tunnel traffic counts as implemented runtime evidence.
  static void recordTransformationExecution({
    required String adapterId, required bool applied,
    required bool tunnelTrafficPassed, required bool coverageComplete,
  }) {
    final id = adapterId.trim();
    if (id.isEmpty) return;
    _incrementEvidence('transformAttempts', 1);
    if (applied) _activeAdapters.add(id);
    if (applied && tunnelTrafficPassed) {
      _incrementEvidence('transformTunnelPasses', 1);
      _validatedTransformations.add(id);
    }
    final engine = _get('dpi_traffic_transformation');
    engine.record(_validatedTransformations.length,
      'runtime_adapters_${_activeAdapters.length}_tunnel_validated_${_validatedTransformations.length}',
      complete: coverageComplete && _validatedTransformations.isNotEmpty);
  }

  /// Repair learning is accepted only when a changed strategy improves a
  /// measured request through the connected tunnel; scores alone are not proof.
  static void recordRepairEvaluation({
    required String strategyId, required bool evaluated,
    required bool changed, required bool tunnelImproved,
    required bool coverageComplete,
  }) {
    final id = strategyId.trim();
    if (!evaluated || id.isEmpty) return;
    _incrementEvidence('repairEvaluations', 1);
    // Register the exact strategy immediately before its stable traffic
    // check. The next stable check consumes this one-shot association; an
    // earlier or unrelated proof cannot be replayed for a later strategy.
    _pendingRepairStrategyId =
        changed && tunnelImproved ? id : null;
    _pendingRepairCoverageComplete =
        _pendingRepairStrategyId != null && coverageComplete;
    final engine = _get('ai_repair_optimization');
    engine.record(_validatedRepairs.length,
      'evaluated_${_adapterEvidence['repairEvaluations']}_validated_improvements_${_validatedRepairs.length}_awaiting_fresh_tunnel_proof',
      // Only recordTrafficValidation may promote this engine after consuming
      // the exact pending strategy with a fresh stable multi-destination pass.
      complete: false);
  }

  static void recordCompatibilityEvaluation({
    required int evaluated, required int accepted, required bool allResolved,
  }) {
    final safeEvaluated = _nonNegative(evaluated);
    final safeAccepted = accepted.clamp(0, safeEvaluated).toInt();
    _incrementEvidence('compatibilityEvaluations', safeEvaluated);
    _incrementEvidence('compatibilityAccepted', safeAccepted);
    _get('compatibility').record(
      safeAccepted,
      'evaluated_${safeEvaluated}_accepted_${safeAccepted}',
      complete: safeEvaluated > 0 && allResolved,
    );
  }

  static void recordCapabilityResolution({
    required int resolved,
    required int unresolved,
  }) {
    final safeResolved = _nonNegative(resolved);
    final safeUnresolved = _nonNegative(unresolved);
    _incrementEvidence('capabilityResolutions', safeResolved);
    _get('capability_orchestrator').record(
      safeResolved,
      'resolved_${safeResolved}_unresolved_${safeUnresolved}',
      complete: safeResolved > 0 && safeUnresolved == 0,
    );
  }

  static void recordAdapterInvocation({required String adapterId, required bool succeeded,
    required bool allRequiredAdaptersConnected}) {
    final id = adapterId.trim();
    if (id.isEmpty) return;
    _incrementEvidence('adapterInvocations', 1);
    if (succeeded) _activeAdapters.add(id);
    _get('multi_engine_connector').record(
      _adapterEvidence['adapterInvocations'] ?? 0,
      'adapter_${id}_${succeeded ? 'invoked' : 'failed'}_aggregate_proof_pending_${allRequiredAdaptersConnected}',
      complete: false,
    );
    // A caller-supplied "all connected" flag is advisory only. The aggregate
    // connector is promoted by _promoteStableTunnelDependents after the
    // durable phase set, complete inventory, and stable TUN traffic all agree.
    if (succeeded && allRequiredAdaptersConnected && _stableTrafficPasses > 0) {
      _promoteStableTunnelDependents();
    }
  }

  static Map<String, Object?> adapterEvidence() => <String, Object?>{
    ..._adapterEvidence,
    'activeAdapters': _activeAdapters.toList()..sort(),
    'validatedTransformations': _validatedTransformations.toList()..sort(),
    'validatedRepairs': _validatedRepairs.toList()..sort(),
  };

  static void finishRun({
    required bool cancelled, required bool yielded,
    required bool deferred, required bool inventoryComplete,
  }) {
    final partial = cancelled || yielded || deferred;
    final resource = _get('resource_health_manager');
    if (yielded || deferred || cancelled) {
      resource.state = KingNatSubsystemState.deferred;
      resource.detail = 'yielded_with_cursor_preserved';
    } else if (inventoryComplete && _workers > 0 && _sliceBudgetMs > 0 && _batchPorts > 0) {
      resource.record(
        _workers,
        'resource_budget_applied_and_inventory_pass_finished',
        complete: true,
      );
    } else {
      resource.state = KingNatSubsystemState.partial;
      resource.detail = 'resource_budget_applied_inventory_or_phase_work_remains';
    }
    final discovery = _get('discovery');
    if (inventoryComplete && !partial) {
      discovery.record(
        _ipv4Resources + _ipv6Resources,
        'durable_inventory_pass_complete',
        complete: true,
      );
    } else {
      discovery.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      discovery.detail = 'inventory_continues_from_durable_cursor';
    }
    final scanner = _get('scanner');
    const requiredScanPhases = <String>{'dns', 'domain', 'ip', 'sni'};
    if (!partial && inventoryComplete && _completedPhases.containsAll(requiredScanPhases)) {
      scanner.record(
        _completedPhases.length,
        'all_required_scan_phases_completed',
        complete: true,
      );
    } else if (scanner.state != KingNatSubsystemState.failed) {
      scanner.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      scanner.detail = 'scan_pipeline_incomplete_or_resumable';
    }
    final validator = _get('real_traffic_validator');
    if (validator.state == KingNatSubsystemState.idle) {
      validator.state = KingNatSubsystemState.deferred;
      validator.detail = 'requires_connected_tunnel_probe';
    }
    final connector = _get('multi_engine_connector');
    const requiredScanAdapters = <String>{
      'net_melli_scan_phase_dns',
      'net_melli_scan_phase_domain',
      'net_melli_scan_phase_ip',
      'net_melli_scan_phase_sni',
      'net_melli_scan_phase_config',
      'net_melli_scan_phase_complete',
    };
    _lastInventoryComplete = !partial && inventoryComplete;
    _lastScanPipelineComplete = !partial &&
        inventoryComplete &&
        _completedPhases.containsAll(const {
          'dns', 'domain', 'ip', 'sni', 'config', 'complete',
        }) &&
        _activeAdapters.containsAll(requiredScanAdapters);
    if (connector.state != KingNatSubsystemState.failed) {
      connector.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      connector.detail = 'adapter_coverage_or_stable_tunnel_validation_pending';
    }
    final orchestrator = _get('connection_orchestrator');
    if (_stableTrafficPasses > 0) {
      _promoteStableTunnelDependents();
    } else if (orchestrator.state != KingNatSubsystemState.failed) {
      orchestrator.state = partial
          ? KingNatSubsystemState.deferred
          : KingNatSubsystemState.partial;
      orchestrator.detail = partial
          ? 'preflight_slice_preserved_waiting_for_stable_tunnel_proof'
          : 'preflight_completed_waiting_for_stable_tunnel_proof';
    }
    final identity = _get('network_identity');
    if (identity.state == KingNatSubsystemState.idle) {
      identity.state = KingNatSubsystemState.deferred;
      identity.detail = 'operator_identity_not_refreshed_in_preflight';
    }
    final intelligence = _get('network_intelligence');
    if (intelligence.state == KingNatSubsystemState.idle) {
      intelligence.state = KingNatSubsystemState.deferred;
      intelligence.detail = 'route_evidence_unavailable';
    }
    for (final engine in _engines.where((item) => item.state == KingNatSubsystemState.running)) {
      engine.state = partial ? KingNatSubsystemState.deferred : KingNatSubsystemState.partial;
      engine.detail = partial ? 'not_run_in_yielded_slice' : 'phase_not_executed_in_this_preflight';
    }
  }

  static void recordFailure(String reason) {
    _lastFailure = reason;
    for (final engine in _engines.where((item) => item.state == KingNatSubsystemState.running)) {
      engine.state = KingNatSubsystemState.failed;
      engine.detail = reason;
    }
  }

  static Map<String, Object?> diagnostics() => <String, Object?>{
    'version': 1,
    'run': _run,
    'nationalMode': _nationalMode,
    'sliceBudgetMs': _sliceBudgetMs,
    'workers': _workers,
    'batchPorts': _batchPorts,
    'inventory': <String, int>{'ipv4Resources': _ipv4Resources, 'ipv6Prefixes': _ipv6Resources},
    'routeEvidence': <String, Object?>{
      'domesticTls': _domesticTls, 'globalTls': _globalTls,
      'domesticIpv6': _domesticIpv6, 'globalIpv6': _globalIpv6,
      'confidence': _confidence,
    },
    'operatorIdentity': _operatorIdentity,
    'networkFingerprintHash': _networkFingerprintHash,
    'trafficValidation': <String, int>{
      'passed': _trafficPasses, 'failed': _trafficFailures,
      'stablePassed': _stableTrafficPasses, 'stableFailed': _stableTrafficFailures,
    },
    'plannedVariants': _plannedVariants,
    'completedPhases': _completedPhases.toList()..sort(),
    'lastFailure': _lastFailure,
    'adapterEvidence': adapterEvidence(),
    'engines': _engines.map((engine) => engine.toMap()).toList(growable: false),
  };
}
