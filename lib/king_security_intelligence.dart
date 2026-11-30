part of 'main.dart';

/// Security and operational primitives shared by the single KING lifecycle.
/// These are deterministic policy contracts; platform enforcement remains in adapters.
enum KingPolicySeverity { info, warning, block }

class KingPolicyFinding {
  const KingPolicyFinding(this.code, this.severity, this.detail);
  final String code;
  final KingPolicySeverity severity;
  final String detail;
}

class KingConfigInspection {
  const KingConfigInspection(this.findings, {this.scheme, this.host});
  final List<KingPolicyFinding> findings;
  final String? scheme;
  final String? host;
  bool get allowed => !findings.any((item) => item.severity == KingPolicySeverity.block);
}

class KingUntrustedConfigGuard {
  KingUntrustedConfigGuard._();
  static const int maxConfigBytes = 1024 * 1024;
  static const int maxLineLength = 16 * 1024;
  static const Set<String> supportedUriSchemes = <String>{
    'vless', 'vmess', 'trojan', 'ss', 'ssr', 'socks', 'http',
    'https', 'hysteria2', 'hy2', 'tuic', 'wireguard',
  };

  /// Inspects an imported URI only. It never launches a process or applies a profile.
  static KingConfigInspection inspectUri(String raw) {
    final findings = <KingPolicyFinding>[];
    if (raw.length > maxLineLength) {
      findings.add(const KingPolicyFinding('config_uri_too_long', KingPolicySeverity.block,
          'Imported URI exceeds the bounded parser input length.'));
      return KingConfigInspection(List.unmodifiable(findings));
    }
    if (raw.contains(RegExp(r'[\x00-\x08\x0B\x0C\x0E-\x1F]'))) {
      findings.add(const KingPolicyFinding('config_control_characters', KingPolicySeverity.block,
          'Control characters are not permitted in a URI.'));
      return KingConfigInspection(List.unmodifiable(findings));
    }
    final uri = Uri.tryParse(raw.trim());
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      findings.add(const KingPolicyFinding('config_uri_invalid', KingPolicySeverity.block,
          'URI must contain a supported scheme and a non-empty host.'));
      return KingConfigInspection(List.unmodifiable(findings));
    }
    final scheme = uri.scheme.toLowerCase();
    if (!supportedUriSchemes.contains(scheme)) {
      findings.add(KingPolicyFinding('config_scheme_unsupported', KingPolicySeverity.block,
          'Scheme "$scheme" is not in the explicit import allowlist.'));
    }
    if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) {
      findings.add(const KingPolicyFinding('config_port_invalid', KingPolicySeverity.block,
          'Port must be between 1 and 65535.'));
    }
    if (uri.userInfo.length > 2048) {
      findings.add(const KingPolicyFinding('config_credentials_oversized', KingPolicySeverity.block,
          'Credential field exceeds the configured bound.'));
    }
    if (uri.hasFragment) {
      findings.add(const KingPolicyFinding('config_fragment_present', KingPolicySeverity.warning,
          'Fragment is ignored by the importer and must not carry executable instructions.'));
    }
    return KingConfigInspection(List.unmodifiable(findings), scheme: scheme, host: uri.host);
  }

  /// Strict preflight for the four server-link formats currently accepted by
  /// the production parser. VMess carries base64 JSON, so only its bounded
  /// envelope is checked here; the VMess parser must validate decoded add/port.
  static KingConfigInspection inspectServerLink(String raw) {
    if (raw.length > maxLineLength) {
      return const KingConfigInspection(<KingPolicyFinding>[
        KingPolicyFinding('config_uri_too_long', KingPolicySeverity.block,
            'Imported server link exceeds the bounded parser input length.'),
      ]);
    }
    if (raw.contains(RegExp(r'[\x00-\x08\x0B\x0C\x0E-\x1F]'))) {
      return const KingConfigInspection(<KingPolicyFinding>[
        KingPolicyFinding('config_control_characters', KingPolicySeverity.block,
            'Control characters are not permitted in a server link.'),
      ]);
    }
    final value = raw.trim();
    final separator = value.indexOf('://');
    if (separator <= 0) {
      return const KingConfigInspection(<KingPolicyFinding>[
        KingPolicyFinding('config_uri_invalid', KingPolicySeverity.block,
            'Server link must include an explicit scheme.'),
      ]);
    }
    final scheme = value.substring(0, separator).toLowerCase();
    const parserSchemes = <String>{'vmess', 'vless', 'trojan', 'ss'};
    if (!parserSchemes.contains(scheme)) {
      return KingConfigInspection(<KingPolicyFinding>[
        KingPolicyFinding('config_scheme_unsupported', KingPolicySeverity.block,
            'Scheme "$scheme" is not accepted by the active server parser.'),
      ], scheme: scheme);
    }
    if (scheme == 'vmess') {
      final payload = value.substring(separator + 3);
      if (payload.isEmpty || payload.contains(RegExp(r'\s'))) {
        return const KingConfigInspection(<KingPolicyFinding>[
          KingPolicyFinding('config_vmess_payload_invalid', KingPolicySeverity.block,
              'VMess payload must be a non-empty bounded base64 envelope.'),
        ], scheme: 'vmess');
      }
      return const KingConfigInspection(<KingPolicyFinding>[], scheme: 'vmess');
    }
    return inspectUri(value);
  }

  /// Bounded text preflight for non-URI formats; protocol-specific parsing is separate.
  static List<KingPolicyFinding> inspectText(String raw) {
    final findings = <KingPolicyFinding>[];
    // Reject oversized code-unit input before allocating its UTF-8 encoding.
    if (raw.length > maxConfigBytes || utf8.encode(raw).length > maxConfigBytes) {
      findings.add(const KingPolicyFinding('config_document_too_large', KingPolicySeverity.block,
          'Configuration exceeds the 1 MiB import limit.'));
      return List.unmodifiable(findings);
    }
    if (raw.contains(String.fromCharCode(0))) {
      findings.add(const KingPolicyFinding('config_nul_byte', KingPolicySeverity.block,
          'NUL bytes are not permitted in text configuration.'));
    }
    var start = 0;
    var hasLongLine = false;
    while (start <= raw.length) {
      final newline = raw.indexOf(String.fromCharCode(10), start);
      final end = newline < 0 ? raw.length : newline;
      if (end - start > maxLineLength) {
        hasLongLine = true;
        break;
      }
      if (newline < 0) break;
      start = newline + 1;
    }
    if (hasLongLine) {
      findings.add(const KingPolicyFinding('config_lines_too_long', KingPolicySeverity.block,
          'One or more lines exceed the bounded parser line length.'));
    }
    return List.unmodifiable(findings);
  }
}

class KingSecretRedactor {
  KingSecretRedactor._();
  static final RegExp _keyValue = RegExp(
    r"""((?:password|passwd|token|secret|uuid|private[_-]?key|authorization|access[_-]?key)\s*["']?\s*[:=]\s*["']?)([^"'\s,;}]+)""",
    caseSensitive: false,
  );
  static final RegExp _uriCredentials = RegExp(r'([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@');
  static final RegExp _privateKeyBlock = RegExp(
    r'-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----',
  );

  static String redact(String input) {
    var output = input.replaceAllMapped(_privateKeyBlock, (_) => '[REDACTED_PRIVATE_KEY]');
    output = output.replaceAllMapped(_uriCredentials, (m) => '${m[1]}[REDACTED]@');
    output = output.replaceAllMapped(_keyValue, (m) => '${m[1]}[REDACTED]');
    return output;
  }
}

class KingServerTrustLedger {
  KingServerTrustLedger({
    this.quarantineThreshold = 3,
    this.quarantineDuration = const Duration(minutes: 30),
  }) : assert(quarantineThreshold > 0 && quarantineThreshold <= 100000),
       assert(quarantineDuration > Duration.zero);

  final int quarantineThreshold;
  final Duration quarantineDuration;
  final Map<String, int> _failures = <String, int>{};
  final Map<String, DateTime> _quarantinedUntil = <String, DateTime>{};
  final Set<String> _revoked = <String>{};
  static final RegExp _opaqueKeyPattern =
      RegExp(r'^[A-Za-z0-9_-]{1,128};
  static bool _validKey(Object? key) =>
      key is String && _opaqueKeyPattern.hasMatch(key);

  bool isTrusted(String key, {DateTime? now}) {
    if (!_validKey(key)) return false;
    final at = now ?? DateTime.now();
    if (_revoked.contains(key)) return false;
    final until = _quarantinedUntil[key];
    if (until == null) return true;
    if (!at.isBefore(until)) {
      _quarantinedUntil.remove(key);
      _failures.remove(key);
      return true;
    }
    return false;
  }

  int recordFailure(String key, {DateTime? now}) {
    if (!_validKey(key)) return 0;
    final previous = (_failures[key] ?? 0).clamp(0, 100000).toInt();
    final count = previous >= 100000 ? 100000 : previous + 1;
    _failures[key] = count;
    if (count >= quarantineThreshold) {
      _quarantinedUntil[key] = (now ?? DateTime.now()).add(quarantineDuration);
    }
    return count;
  }

  void recordSuccess(String key) {
    if (!_validKey(key)) return;
    final count = _failures[key] ?? 0;
    if (count <= 1) {
      _failures.remove(key);
    } else {
      _failures[key] = count - 1;
    }
  }

  void revoke(String key) {
    if (!_validKey(key)) return;
    _revoked.add(key);
    _quarantinedUntil.remove(key);
  }

  void restoreTrust(String key) {
    if (!_validKey(key)) return;
    _revoked.remove(key);
    _quarantinedUntil.remove(key);
    _failures.remove(key);
  }

  static const int maxEntries = 4096;

  /// Bounded persistence representation. Keys are opaque identifiers; callers
  /// should pass a stable digest rather than a raw server URI or credential.
  Map<String, Object?> toPersistedMap() => <String, Object?>{
    'version': 1,
    'failures': Map<String, int>.from(_failures),
    'quarantinedUntil': <String, String>{
      for (final entry in _quarantinedUntil.entries)
        entry.key: entry.value.toUtc().toIso8601String(),
    },
    'revoked': _revoked.toList(growable: false),
  };

  /// Strict, atomic restore: malformed nested values or aggregate overflow
  /// reject the entire snapshot rather than silently accepting partial trust.
  bool restorePersistedMap(Map<dynamic, dynamic> raw, {DateTime? now}) {
    if (raw['version'] != 1) return false;
    final rawFailures = raw['failures'];
    final rawQuarantine = raw['quarantinedUntil'];
    final rawRevoked = raw['revoked'];
    if ((rawFailures != null && rawFailures is! Map) ||
        (rawQuarantine != null && rawQuarantine is! Map) ||
        (rawRevoked != null && rawRevoked is! List)) {
      return false;
    }

    bool validKey(Object? key) => _validKey(key);
    final nextFailures = <String, int>{};
    final nextQuarantine = <String, DateTime>{};
    final nextRevoked = <String>{};

    if (rawFailures is Map) {
      if (rawFailures.length > maxEntries) return false;
      for (final entry in rawFailures.entries) {
        if (!validKey(entry.key) || entry.value is! int ||
            (entry.value as int) < 1 || (entry.value as int) > 100000) {
          return false;
        }
        nextFailures[entry.key as String] = entry.value as int;
      }
    }
    if (rawQuarantine is Map) {
      if (rawQuarantine.length > maxEntries) return false;
      for (final entry in rawQuarantine.entries) {
        if (!validKey(entry.key) || entry.value is! String) return false;
        final until = DateTime.tryParse(entry.value as String)?.toUtc();
        if (until == null) return false;
        nextQuarantine[entry.key as String] = until;
      }
    }
    if (rawRevoked is List) {
      if (rawRevoked.length > maxEntries) return false;
      for (final key in rawRevoked) {
        if (!validKey(key)) return false;
        nextRevoked.add(key as String);
      }
    }

    final allKeys = <String>{
      ...nextFailures.keys, ...nextQuarantine.keys, ...nextRevoked,
    };
    if (allKeys.length > maxEntries) return false;

    final at = now ?? DateTime.now().toUtc();
    nextQuarantine.removeWhere((_, until) => !until.isAfter(at));
    _failures
      ..clear()
      ..addAll(nextFailures);
    _quarantinedUntil
      ..clear()
      ..addAll(nextQuarantine);
    _revoked
      ..clear()
      ..addAll(nextRevoked);
    return true;
  }
}

/// Durable facade for the trust ledger. Every mutation is serialized and
/// flushed before success is reported; a failed write is never reported as saved.
class KingServerTrustRepository {
  KingServerTrustRepository._(
    this.ledger, this._preferences, this._persistenceHealthy,
    this._loadedStateValid,
  );

  static const String storageKey = 'king_server_trust_ledger_v1';
  static const int maxSerializedBytes = 1024 * 1024;

  final KingServerTrustLedger ledger;
  final SharedPreferences _preferences;
  bool _persistenceHealthy;
  final bool _loadedStateValid;
  bool get persistenceHealthy => _persistenceHealthy;
  Future<void> _writeTail = Future<void>.value();

  static Future<KingServerTrustRepository> load({
    SharedPreferences? preferences,
  }) async {
    final prefs = preferences ?? await SharedPreferences.getInstance();
    final ledger = KingServerTrustLedger();
    var healthy = true;
    final encoded = prefs.getString(storageKey);
    if (encoded != null) {
      if (encoded.length > maxSerializedBytes) {
        healthy = false;
      } else {
        try {
          final decoded = jsonDecode(encoded);
          if (decoded is Map && !ledger.restorePersistedMap(decoded)) {
            healthy = false;
            errJournalAdd(
              StateError('Trust ledger schema or entry bounds are invalid.'),
              kind: 'TRUST-LEDGER-SCHEMA',
            );
          } else if (decoded is! Map) {
            healthy = false;
          }
        } catch (error, stack) {
          healthy = false;
          errJournalAdd(error, kind: 'TRUST-LEDGER-LOAD', st: stack);
        }
      }
    }
    return KingServerTrustRepository._(ledger, prefs, healthy, healthy);
  }

  Future<bool> _persist() async {
    // Never overwrite an unreadable/corrupt ledger with a partial empty state.
    if (!_loadedStateValid) return false;
    final result = Completer<bool>();
    _writeTail = _writeTail.then((_) async {
      try {
        final encoded = jsonEncode(ledger.toPersistedMap());
        if (encoded.length > maxSerializedBytes) {
          throw StateError('Trust ledger exceeds the bounded persistence size.');
        }
        await _preferences.setString(storageKey, encoded);
        if (!await _preferences.flushVerified(storageKey)) {
          throw StateError('Trust ledger write could not be verified on disk.');
        }
        _persistenceHealthy = true;
        if (!result.isCompleted) result.complete(true);
      } catch (error, stack) {
        _persistenceHealthy = false;
        errJournalAdd(error, kind: 'TRUST-LEDGER-SAVE', st: stack);
        if (!result.isCompleted) result.complete(false);
      }
    });
    await _writeTail;
    return result.future;
  }

  Future<bool> recordFailure(String key, {DateTime? now}) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.recordFailure(key, now: now);
    return _persist();
  }

  Future<bool> recordSuccess(String key) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.recordSuccess(key);
    return _persist();
  }

  Future<bool> revoke(String key) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.revoke(key);
    return _persist();
  }

  Future<bool> restoreTrust(String key) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.restoreTrust(key);
    return _persist();
  }
}

class KingFailureModeRisk {
  const KingFailureModeRisk({
    required this.id,
    required this.severity,
    required this.likelihood,
    required this.detectability,
  })  : assert(severity >= 1 && severity <= 5),
        assert(likelihood >= 1 && likelihood <= 5),
        assert(detectability >= 1 && detectability <= 5);

  final String id;
  final int severity;
  final int likelihood;
  final int detectability;
  int get riskPriorityNumber => severity * likelihood * detectability;
}

class KingAtomicConfigStore<T> {
  KingAtomicConfigStore(this._current);
  T _current;
  int _revision = 0;
  T get current => _current;
  int get revision => _revision;

  KingConfigTransaction<T> begin() =>
      KingConfigTransaction<T>._(this, _revision, _current);

  bool _commit(int expectedRevision, T next, bool Function(T) validate) {
    if (expectedRevision != _revision || !validate(next)) return false;
    _current = next;
    _revision++;
    return true;
  }
}

class KingConfigTransaction<T> {
  KingConfigTransaction._(this._store, this._baseRevision, this.original);
  final KingAtomicConfigStore<T> _store;
  final int _baseRevision;
  final T original;
  T? _staged;
  bool _closed = false;

  bool get isClosed => _closed;
  void stage(T value) {
    if (_closed) throw StateError('Configuration transaction is closed.');
    _staged = value;
    _hasStaged = true;
  }

  bool commit({required bool Function(T) validate}) {
    if (_closed || !_hasStaged) return false;
    final next = _staged as T;
    final committed = _store._commit(_baseRevision, next, validate);
    _closed = true;
    return committed;
  }

  void rollback() {
    _staged = null;
    _hasStaged = false;
    _closed = true;
  }
}

/// One policy calculation for background work; the scheduler still enforces the lease.
class KingResourceBudget {
  const KingResourceBudget({
    required this.maxWorkers,
    required this.allowBackgroundScan,
    required this.maxBatchSize,
  });

  final int maxWorkers;
  final bool allowBackgroundScan;
  final int maxBatchSize;

  static KingResourceBudget calculate({
    required int processors,
    required int memoryClassMb,
    required int batteryPercent,
    required bool thermalRestricted,
    required bool metered,
    int availableMemoryMb = 0,
    int heapHeadroomMb = 0,
    bool userAllowedMeteredScan = false,
  }) {
    // Android memoryClass is the app heap ceiling. System available memory and
    // remaining process heap further reduce concurrency when the device is under
    // pressure; missing telemetry is not misinterpreted as zero available RAM.
    final effectiveMemory = memoryClassMb <= 0
        ? 3
        : (memoryClassMb < 128 ? 1 : (memoryClassMb < 256 ? 2 : 3));
    final availableBudget = availableMemoryMb <= 0
        ? 3
        : (availableMemoryMb < 160 ? 1 : (availableMemoryMb < 384 ? 2 : 3));
    final heapBudget = heapHeadroomMb <= 0
        ? 3
        : (heapHeadroomMb < 64 ? 1 : (heapHeadroomMb < 160 ? 2 : 3));
    final lowMemory = (memoryClassMb > 0 && memoryClassMb < 128) ||
        (availableMemoryMb > 0 && availableMemoryMb < 160) ||
        (heapHeadroomMb > 0 && heapHeadroomMb < 64);
    final lowBattery = batteryPercent >= 0 && batteryPercent <= 100 && batteryPercent < 20;
    // A nearly exhausted process heap is a hard background-work stop even
    // when the device reports abundant system RAM. Keep foreground connection
    // recovery available with one worker; defer optional scans until recovery.
    final heapCritical = heapHeadroomMb > 0 && heapHeadroomMb < 64;
    final blocked = thermalRestricted || lowBattery || heapCritical ||
        (metered && !userAllowedMeteredScan);
    final cpuBudget = processors.clamp(1, 4).toInt();
    final memoryBudget = [effectiveMemory, availableBudget, heapBudget]
        .reduce((a, b) => a < b ? a : b);
    final workers = blocked
        ? 1
        : (cpuBudget < memoryBudget ? cpuBudget : memoryBudget);
    return KingResourceBudget(
      maxWorkers: workers,
      allowBackgroundScan: !blocked,
      maxBatchSize: blocked ? 8 : (lowMemory ? 8 : 64),
    );
  }
}
);
  static bool _validKey(Object? key) =>
      key is String && _opaqueKeyPattern.hasMatch(key) && !key.contains('://');

  bool isTrusted(String key, {DateTime? now}) {
    if (!_validKey(key)) return false;
    final at = now ?? DateTime.now();
    if (_revoked.contains(key)) return false;
    final until = _quarantinedUntil[key];
    if (until == null) return true;
    if (!at.isBefore(until)) {
      _quarantinedUntil.remove(key);
      _failures.remove(key);
      return true;
    }
    return false;
  }

  int recordFailure(String key, {DateTime? now}) {
    if (!_validKey(key)) return 0;
    final previous = (_failures[key] ?? 0).clamp(0, 100000).toInt();
    final count = previous >= 100000 ? 100000 : previous + 1;
    _failures[key] = count;
    if (count >= quarantineThreshold) {
      _quarantinedUntil[key] = (now ?? DateTime.now()).add(quarantineDuration);
    }
    return count;
  }

  void recordSuccess(String key) {
    if (!_validKey(key)) return;
    final count = _failures[key] ?? 0;
    if (count <= 1) {
      _failures.remove(key);
    } else {
      _failures[key] = count - 1;
    }
  }

  void revoke(String key) {
    if (!_validKey(key)) return;
    _revoked.add(key);
    _quarantinedUntil.remove(key);
  }

  void restoreTrust(String key) {
    if (!_validKey(key)) return;
    _revoked.remove(key);
    _quarantinedUntil.remove(key);
    _failures.remove(key);
  }

  static const int maxEntries = 4096;

  /// Bounded persistence representation. Keys are opaque identifiers; callers
  /// should pass a stable digest rather than a raw server URI or credential.
  Map<String, Object?> toPersistedMap() => <String, Object?>{
    'version': 1,
    'failures': Map<String, int>.from(_failures),
    'quarantinedUntil': <String, String>{
      for (final entry in _quarantinedUntil.entries)
        entry.key: entry.value.toUtc().toIso8601String(),
    },
    'revoked': _revoked.toList(growable: false),
  };

  /// Strict, atomic restore: malformed nested values or aggregate overflow
  /// reject the entire snapshot rather than silently accepting partial trust.
  bool restorePersistedMap(Map<dynamic, dynamic> raw, {DateTime? now}) {
    if (raw['version'] != 1) return false;
    final rawFailures = raw['failures'];
    final rawQuarantine = raw['quarantinedUntil'];
    final rawRevoked = raw['revoked'];
    if ((rawFailures != null && rawFailures is! Map) ||
        (rawQuarantine != null && rawQuarantine is! Map) ||
        (rawRevoked != null && rawRevoked is! List)) {
      return false;
    }

    bool validKey(Object? key) => _validKey(key);
    final nextFailures = <String, int>{};
    final nextQuarantine = <String, DateTime>{};
    final nextRevoked = <String>{};

    if (rawFailures is Map) {
      if (rawFailures.length > maxEntries) return false;
      for (final entry in rawFailures.entries) {
        if (!validKey(entry.key) || entry.value is! int ||
            (entry.value as int) < 1 || (entry.value as int) > 100000) {
          return false;
        }
        nextFailures[entry.key as String] = entry.value as int;
      }
    }
    if (rawQuarantine is Map) {
      if (rawQuarantine.length > maxEntries) return false;
      for (final entry in rawQuarantine.entries) {
        if (!validKey(entry.key) || entry.value is! String) return false;
        final until = DateTime.tryParse(entry.value as String)?.toUtc();
        if (until == null) return false;
        nextQuarantine[entry.key as String] = until;
      }
    }
    if (rawRevoked is List) {
      if (rawRevoked.length > maxEntries) return false;
      for (final key in rawRevoked) {
        if (!validKey(key)) return false;
        nextRevoked.add(key as String);
      }
    }

    final allKeys = <String>{
      ...nextFailures.keys, ...nextQuarantine.keys, ...nextRevoked,
    };
    if (allKeys.length > maxEntries) return false;

    final at = now ?? DateTime.now().toUtc();
    nextQuarantine.removeWhere((_, until) => !until.isAfter(at));
    _failures
      ..clear()
      ..addAll(nextFailures);
    _quarantinedUntil
      ..clear()
      ..addAll(nextQuarantine);
    _revoked
      ..clear()
      ..addAll(nextRevoked);
    return true;
  }
}

/// Durable facade for the trust ledger. Every mutation is serialized and
/// flushed before success is reported; a failed write is never reported as saved.
class KingServerTrustRepository {
  KingServerTrustRepository._(
    this.ledger, this._preferences, this._persistenceHealthy,
    this._loadedStateValid,
  );

  static const String storageKey = 'king_server_trust_ledger_v1';
  static const int maxSerializedBytes = 1024 * 1024;

  final KingServerTrustLedger ledger;
  final SharedPreferences _preferences;
  bool _persistenceHealthy;
  final bool _loadedStateValid;
  bool get persistenceHealthy => _persistenceHealthy;
  Future<void> _writeTail = Future<void>.value();

  static Future<KingServerTrustRepository> load({
    SharedPreferences? preferences,
  }) async {
    final prefs = preferences ?? await SharedPreferences.getInstance();
    final ledger = KingServerTrustLedger();
    var healthy = true;
    final encoded = prefs.getString(storageKey);
    if (encoded != null) {
      if (encoded.length > maxSerializedBytes) {
        healthy = false;
      } else {
        try {
          final decoded = jsonDecode(encoded);
          if (decoded is Map && !ledger.restorePersistedMap(decoded)) {
            healthy = false;
            errJournalAdd(
              StateError('Trust ledger schema or entry bounds are invalid.'),
              kind: 'TRUST-LEDGER-SCHEMA',
            );
          } else if (decoded is! Map) {
            healthy = false;
          }
        } catch (error, stack) {
          healthy = false;
          errJournalAdd(error, kind: 'TRUST-LEDGER-LOAD', st: stack);
        }
      }
    }
    return KingServerTrustRepository._(ledger, prefs, healthy, healthy);
  }

  Future<bool> _persist() async {
    // Never overwrite an unreadable/corrupt ledger with a partial empty state.
    if (!_loadedStateValid) return false;
    final result = Completer<bool>();
    _writeTail = _writeTail.then((_) async {
      try {
        final encoded = jsonEncode(ledger.toPersistedMap());
        if (encoded.length > maxSerializedBytes) {
          throw StateError('Trust ledger exceeds the bounded persistence size.');
        }
        await _preferences.setString(storageKey, encoded);
        if (!await _preferences.flushVerified(storageKey)) {
          throw StateError('Trust ledger write could not be verified on disk.');
        }
        _persistenceHealthy = true;
        if (!result.isCompleted) result.complete(true);
      } catch (error, stack) {
        _persistenceHealthy = false;
        errJournalAdd(error, kind: 'TRUST-LEDGER-SAVE', st: stack);
        if (!result.isCompleted) result.complete(false);
      }
    });
    await _writeTail;
    return result.future;
  }

  Future<bool> recordFailure(String key, {DateTime? now}) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.recordFailure(key, now: now);
    return _persist();
  }

  Future<bool> recordSuccess(String key) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.recordSuccess(key);
    return _persist();
  }

  Future<bool> revoke(String key) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.revoke(key);
    return _persist();
  }

  Future<bool> restoreTrust(String key) async {
    if (!KingServerTrustLedger._validKey(key)) return false;
    ledger.restoreTrust(key);
    return _persist();
  }
}

class KingFailureModeRisk {
  const KingFailureModeRisk({
    required this.id,
    required this.severity,
    required this.likelihood,
    required this.detectability,
  })  : assert(severity >= 1 && severity <= 5),
        assert(likelihood >= 1 && likelihood <= 5),
        assert(detectability >= 1 && detectability <= 5);

  final String id;
  final int severity;
  final int likelihood;
  final int detectability;
  int get riskPriorityNumber => severity * likelihood * detectability;
}

class KingAtomicConfigStore<T> {
  KingAtomicConfigStore(this._current);
  T _current;
  int _revision = 0;
  T get current => _current;
  int get revision => _revision;

  KingConfigTransaction<T> begin() =>
      KingConfigTransaction<T>._(this, _revision, _current);

  bool _commit(int expectedRevision, T next, bool Function(T) validate) {
    if (expectedRevision != _revision || !validate(next)) return false;
    _current = next;
    _revision++;
    return true;
  }
}

class KingConfigTransaction<T> {
  KingConfigTransaction._(this._store, this._baseRevision, this.original);
  final KingAtomicConfigStore<T> _store;
  final int _baseRevision;
  final T original;
  T? _staged;
  bool _closed = false;

  bool get isClosed => _closed;
  void stage(T value) {
    if (_closed) throw StateError('Configuration transaction is closed.');
    _staged = value;
    _hasStaged = true;
  }

  bool commit({required bool Function(T) validate}) {
    if (_closed || !_hasStaged) return false;
    final next = _staged as T;
    final committed = _store._commit(_baseRevision, next, validate);
    _closed = true;
    return committed;
  }

  void rollback() {
    _staged = null;
    _hasStaged = false;
    _closed = true;
  }
}

/// One policy calculation for background work; the scheduler still enforces the lease.
class KingResourceBudget {
  const KingResourceBudget({
    required this.maxWorkers,
    required this.allowBackgroundScan,
    required this.maxBatchSize,
  });

  final int maxWorkers;
  final bool allowBackgroundScan;
  final int maxBatchSize;

  static KingResourceBudget calculate({
    required int processors,
    required int memoryClassMb,
    required int batteryPercent,
    required bool thermalRestricted,
    required bool metered,
    int availableMemoryMb = 0,
    int heapHeadroomMb = 0,
    bool userAllowedMeteredScan = false,
  }) {
    // Android memoryClass is the app heap ceiling. System available memory and
    // remaining process heap further reduce concurrency when the device is under
    // pressure; missing telemetry is not misinterpreted as zero available RAM.
    final effectiveMemory = memoryClassMb <= 0
        ? 3
        : (memoryClassMb < 128 ? 1 : (memoryClassMb < 256 ? 2 : 3));
    final availableBudget = availableMemoryMb <= 0
        ? 3
        : (availableMemoryMb < 160 ? 1 : (availableMemoryMb < 384 ? 2 : 3));
    final heapBudget = heapHeadroomMb <= 0
        ? 3
        : (heapHeadroomMb < 64 ? 1 : (heapHeadroomMb < 160 ? 2 : 3));
    final lowMemory = (memoryClassMb > 0 && memoryClassMb < 128) ||
        (availableMemoryMb > 0 && availableMemoryMb < 160) ||
        (heapHeadroomMb > 0 && heapHeadroomMb < 64);
    final lowBattery = batteryPercent >= 0 && batteryPercent <= 100 && batteryPercent < 20;
    // A nearly exhausted process heap is a hard background-work stop even
    // when the device reports abundant system RAM. Keep foreground connection
    // recovery available with one worker; defer optional scans until recovery.
    final heapCritical = heapHeadroomMb > 0 && heapHeadroomMb < 64;
    final blocked = thermalRestricted || lowBattery || heapCritical ||
        (metered && !userAllowedMeteredScan);
    final cpuBudget = processors.clamp(1, 4).toInt();
    final memoryBudget = [effectiveMemory, availableBudget, heapBudget]
        .reduce((a, b) => a < b ? a : b);
    final workers = blocked
        ? 1
        : (cpuBudget < memoryBudget ? cpuBudget : memoryBudget);
    return KingResourceBudget(
      maxWorkers: workers,
      allowBackgroundScan: !blocked,
      maxBatchSize: blocked ? 8 : (lowMemory ? 8 : 64),
    );
  }
}
