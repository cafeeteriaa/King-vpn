/// Passive, evidence-gated analyzers for KING forgery runtime components.
/// No active probing, packet rewriting, or third-party service impersonation.
typedef KingRuntimeEvidenceVerifier = bool Function(Map<String, dynamic> evidence);

class KingForgeryRuntimeEvidence {
  static const Set<String> _dpiSignals = <String>{
    'tls_handshake_reset', 'sni_rejected', 'alpn_rejected',
    'udp_unreachable', 'quic_unreachable', 'connection_timeout',
    'no_observed_interference',
  };
  static Map<String, dynamic> _map(Object? value) =>
      value is Map ? <String, dynamic>{
        for (final entry in value.entries) entry.key.toString(): entry.value,
      } : <String, dynamic>{};
  static int? _int(Object? value) {
    final n = value is int ? value : int.tryParse(value?.toString() ?? '');
    return n != null && n >= 0 ? n : null;
  }
  static bool _validEnvelope(Map<String, dynamic> e) {
    final id = e['sessionId']?.toString().trim() ?? '';
    final time = DateTime.tryParse(e['observedAt']?.toString() ?? '');
    final now = DateTime.now().toUtc();
    final evidenceId = e['evidenceId']?.toString() ?? '';
    final validEvidenceId = RegExp(
      r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
    ).hasMatch(evidenceId);
    return id.isNotEmpty && id.length <= 160 && validEvidenceId &&
        e['source'] == 'king_vpn_service' && time != null &&
        !time.isAfter(now.add(const Duration(minutes: 2))) &&
        !time.isBefore(now.subtract(const Duration(minutes: 10)));
  }
  static Map<String, dynamic> _row(int id, String name, String status,
      bool verified, List<String> findings, [Map<String, dynamic>? details]) =>
      <String, dynamic>{
        'id': id, 'name': name, 'status': status,
        'runtimeVerified': verified, 'findings': findings,
        if (details != null) 'details': details,
      };

  static Map<String, dynamic> _dpi(Map<String, dynamic> dpi) {
    final raw = dpi['signals'];
    final signals = raw is List ? raw.map((v) => v.toString()).toSet() : <String>{};
    final unknown = signals.difference(_dpiSignals).toList()..sort();
    final count = _int(dpi['sampleCount']);
    if (unknown.isNotEmpty || count == null || count == 0) {
      return _row(181, 'DPI Classification Analysis',
        'INVALID_OR_INSUFFICIENT_EVIDENCE', false, <String>[
          if (unknown.isNotEmpty) 'Unknown signal identifiers were rejected.',
          if (count == null || count == 0) 'A positive sampleCount is required.',
        ], <String, dynamic>{'unknownSignals': unknown});
    }
    final observed = signals.where((s) => s != 'no_observed_interference').toList()..sort();
    return _row(181, 'DPI Classification Analysis',
      observed.isEmpty ? 'NO_INTERFERENCE_OBSERVED' : 'CLASSIFIED', false,
      observed.isEmpty
        ? <String>['No listed transport interference was observed in the supplied samples.']
        : observed,
      <String, dynamic>{
        'sampleCount': count,
        'classification': observed.isEmpty ? 'NO_SIGNAL' : 'TRANSPORT_INTERFERENCE_SIGNAL',
      });
  }

  static Map<String, dynamic> _compatibility(Map<String, dynamic> dpi) {
    const allowed = <String>{'tcp', 'tls', 'ws', 'grpc', 'http2', 'quic', 'udp'};
    final a = dpi['successfulTransports'];
    final b = dpi['failedTransports'];
    final ok = a is List ? a.map((v) => v.toString().toLowerCase()).toSet() : <String>{};
    final bad = b is List ? b.map((v) => v.toString().toLowerCase()).toSet() : <String>{};
    final unknown = <String>{...ok.difference(allowed), ...bad.difference(allowed)}.toList()..sort();
    final overlap = ok.intersection(bad).toList()..sort();
    if (unknown.isNotEmpty || overlap.isNotEmpty || (ok.isEmpty && bad.isEmpty)) {
      return _row(182, 'DPI Compatibility Profile', 'INVALID_OR_INSUFFICIENT_EVIDENCE',
        false, <String>[
          if (unknown.isNotEmpty) 'Unknown transport identifiers were rejected.',
          if (overlap.isNotEmpty) 'A transport cannot be both successful and failed in one evidence window.',
          if (ok.isEmpty && bad.isEmpty) 'No transport outcomes were supplied.',
        ], <String, dynamic>{'unknownTransports': unknown, 'conflictingTransports': overlap});
    }
    final supported = ok.toList()..sort();
    final failed = bad.toList()..sort();
    return _row(182, 'DPI Compatibility Profile',
      supported.isEmpty ? 'NO_COMPATIBLE_TRANSPORT_OBSERVED' : 'PROFILE_BUILT',
      false, <String>[
        'Observed successful transports: ' + supported.join(', '),
        if (failed.isNotEmpty) 'Observed unsuccessful transports: ' + failed.join(', '),
      ], <String, dynamic>{
        'preferredObservedTransports': supported,
        'failedObservedTransports': failed,
        'selectionPolicy': 'Observed outcomes only; no synthetic success or bypass claim.',
      });
  }

  static Map<String, dynamic> _coreTraffic(Map<String, dynamic> raw) {
    final samples = _int(raw['sampleCount']);
    final upload = _int(raw['totalUploadBytes']);
    final download = _int(raw['totalDownloadBytes']);
    final tx = _int(raw['txBytesDelta']);
    final rx = _int(raw['rxBytesDelta']);
    final source = raw['source']?.toString() ?? '';
    final scope = raw['scope']?.toString() ?? '';
    final valid = samples != null && samples > 0 &&
        upload != null && download != null && tx != null && rx != null &&
        source == 'libv2ray_queryAllOutboundTrafficStats' &&
        raw['tunnelByteAccounting'] == false;
    final observed = valid && (tx! > 0 || rx! > 0);
    return <String, dynamic>{
      'status': !valid ? 'NO_CORE_COUNTER_SAMPLE'
          : observed ? 'CORE_COUNTER_DELTA_OBSERVED'
          : 'CORE_COUNTERS_SAMPLED_NO_DELTA',
      'sampleCount': samples ?? 0,
      'totalUploadBytes': upload ?? 0,
      'totalDownloadBytes': download ?? 0,
      'txBytesDelta': tx ?? 0,
      'rxBytesDelta': rx ?? 0,
      'source': source,
      'scope': scope.isEmpty
          ? 'Xray outbound counters; not raw TUN descriptor accounting.'
          : scope,
      'tunnelByteAccounting': false,
      'authenticated': false,
      'runtimeTrafficVerified': false,
    };
  }

  static Map<String, dynamic> _healthProbe(Map<String, dynamic> raw) {
    final samples = _int(raw['samples']);
    final successes = _int(raw['successes']);
    final failures = _int(raw['failures']);
    final last = raw['lastResult']?.toString() ?? 'unknown';
    final valid = samples != null && successes != null && failures != null &&
        samples > 0 && successes + failures == samples &&
        const <String>{'ok', 'soft_fail', 'hard_fail'}.contains(last);
    return <String, dynamic>{
      'status': !valid ? 'INSUFFICIENT_OR_INCONSISTENT_PROBE_DATA'
          : successes! > 0 ? 'PROXIED_HEALTH_PROBE_SUCCEEDED'
          : 'NO_SUCCESSFUL_PROBE_OBSERVED',
      'samples': samples ?? 0,
      'successes': successes ?? 0,
      'failures': failures ?? 0,
      'lastResult': last,
      'authenticated': false,
      'scope': 'Local-proxy HTTP health probe only; not per-app traffic, TUN byte accounting, DPI classification, or leak verification.',
    };
  }

  /// Evidence must come from the service and pass the injected authenticator.
  /// A structurally valid but unauthenticated payload is never VERIFIED.
  static Map<String, dynamic> analyze(Map? rawEvidence,
      {KingRuntimeEvidenceVerifier? verifyEvidence}) {
    final e = _map(rawEvidence);
    if (!_validEnvelope(e)) {
      const ids = <int>[181, 182, 188, 189, 190];
      const names = <String>[
        'DPI Classification Analysis', 'DPI Compatibility Profile',
        'Real Tunnel Traffic Verification', 'Leak and Privacy Verification',
        'Recovery and Failover Verification',
      ];
      return <String, dynamic>{
        'evidenceEnvelopeStatus': 'INVALID_OR_MISSING',
        'authenticated': false,
        'components': <Map<String, dynamic>>[
          for (var i = 0; i < ids.length; i++)
            _row(ids[i], names[i], 'NEEDS_AUTHENTICATED_RUNTIME_EVIDENCE',
              false, <String>['A valid service evidence envelope is required.']),
        ],
      };
    }
    var authenticated = false;
    try { authenticated = verifyEvidence?.call(e) ?? false; }
    on Object { authenticated = false; }

    final dpi = _map(e['dpi']);
    final tunnel = _map(e['tunnel']);
    final healthProbe = _healthProbe(_map(e['healthProbe']));
    final coreTraffic = _coreTraffic(_map(e['coreTraffic']));
    final privacy = _map(e['privacy']);
    final recovery = _map(e['recovery']);
    final dpiRow = _dpi(dpi);
    final compatibilityRow = _compatibility(dpi);

    final tx = _int(tunnel['txBytesDelta']);
    final rx = _int(tunnel['rxBytesDelta']);
    final connected = tunnel['state'] == 'connected';
    final trafficValid = connected && tx != null && rx != null && tx > 0 && rx > 0;
    final traffic = _row(188, 'Real Tunnel Traffic Verification',
      !trafficValid ? 'TRAFFIC_NOT_PROVEN'
        : authenticated ? 'VERIFIED' : 'OBSERVED_NOT_AUTHENTICATED',
      trafficValid && authenticated, <String>[
        if (!connected) 'The service did not report a connected tunnel.',
        if (tx == null || tx <= 0) 'Positive transmit byte delta is required.',
        if (rx == null || rx <= 0) 'Positive receive byte delta is required.',
        if (trafficValid && !authenticated) 'Counters are present but evidence is not authenticated.',
      ], <String, dynamic>{
        'state': tunnel['state']?.toString() ?? 'unknown',
        'txBytesDelta': tx ?? 0, 'rxBytesDelta': rx ?? 0,
      });

    const privacyKeys = <String>['dnsLeak', 'routeLeak', 'ipv6Leak'];
    final missing = privacyKeys.where((k) => privacy[k] is! bool).toList();
    final leaks = privacyKeys.where((k) => privacy[k] == true).toList();
    final privacyValid = missing.isEmpty && leaks.isEmpty;
    final privacyRow = _row(189, 'Leak and Privacy Verification',
      missing.isNotEmpty ? 'INCOMPLETE_PRIVACY_EVIDENCE'
        : leaks.isNotEmpty ? 'LEAK_DETECTED'
        : authenticated ? 'VERIFIED' : 'OBSERVED_NOT_AUTHENTICATED',
      privacyValid && authenticated, <String>[
        if (missing.isNotEmpty) 'Missing boolean checks: ' + missing.join(', '),
        if (leaks.isNotEmpty) 'Detected leak indicators: ' + leaks.join(', '),
        if (privacyValid && !authenticated) 'No leak indicators were supplied, but evidence is not authenticated.',
      ], <String, dynamic>{for (final k in privacyKeys) k: privacy[k]});

    final attempted = recovery['attempted'] == true;
    final recovered = recovery['recovered'] == true;
    final previous = _int(recovery['previousGeneration']);
    final active = _int(recovery['activeGeneration']);
    final failovers = _int(recovery['failoverEvents']);
    final recoveryValid = attempted && recovered && previous != null &&
      active != null && active > previous && failovers != null && failovers > 0;
    final recoveryRow = _row(190, 'Recovery and Failover Verification',
      !recoveryValid ? 'RECOVERY_NOT_PROVEN'
        : authenticated ? 'VERIFIED' : 'OBSERVED_NOT_AUTHENTICATED',
      recoveryValid && authenticated, <String>[
        if (!attempted) 'No recovery attempt was reported.',
        if (!recovered) 'Recovery completion was not reported.',
        if (previous == null || active == null || active <= previous)
          'A strictly increasing generation transition is required.',
        if (failovers == null || failovers <= 0) 'At least one failover event is required.',
        if (recoveryValid && !authenticated) 'Recovery data is present but evidence is not authenticated.',
      ], <String, dynamic>{
        'previousGeneration': previous, 'activeGeneration': active,
        'failoverEvents': failovers ?? 0,
      });

    final rows = <Map<String, dynamic>>[dpiRow, compatibilityRow, traffic, privacyRow, recoveryRow];
    return <String, dynamic>{
      'evidenceEnvelopeStatus': authenticated ? 'AUTHENTICATED' : 'UNAUTHENTICATED',
      'authenticated': authenticated,
      'components': rows,
      'serviceHealthProbe': healthProbe,
      'coreOutboundTraffic': coreTraffic,
      'verifiedComponentIds': rows.where((r) => r['runtimeVerified'] == true)
        .map((r) => r['id'] as int).toList(growable: false),
      'runtimeTrafficVerified': traffic['runtimeVerified'] == true,
      'privacyVerified': privacyRow['runtimeVerified'] == true,
      'recoveryVerified': recoveryRow['runtimeVerified'] == true,
      'dpiBypassVerified': false,
      'evidenceBoundary': 'Passive service telemetry only. Runtime VERIFIED requires an injected authenticator; DPI classification is not a bypass result.',
    };
  }
}
,
    ).hasMatch(evidenceId);
    return id.isNotEmpty && id.length <= 160 && validEvidenceId &&
        e['source'] == 'king_vpn_service' && time != null &&
        !time.isAfter(now.add(const Duration(minutes: 2))) &&
        !time.isBefore(now.subtract(const Duration(minutes: 10)));
  }
  static Map<String, dynamic> _row(int id, String name, String status,
      bool verified, List<String> findings, [Map<String, dynamic>? details]) =>
      <String, dynamic>{
        'id': id, 'name': name, 'status': status,
        'runtimeVerified': verified, 'findings': findings,
        if (details != null) 'details': details,
      };

  static Map<String, dynamic> _dpi(Map<String, dynamic> dpi) {
    final raw = dpi['signals'];
    final signals = raw is List ? raw.map((v) => v.toString()).toSet() : <String>{};
    final unknown = signals.difference(_dpiSignals).toList()..sort();
    final count = _int(dpi['sampleCount']);
    if (unknown.isNotEmpty || count == null || count == 0) {
      return _row(181, 'DPI Classification Analysis',
        'INVALID_OR_INSUFFICIENT_EVIDENCE', false, <String>[
          if (unknown.isNotEmpty) 'Unknown signal identifiers were rejected.',
          if (count == null || count == 0) 'A positive sampleCount is required.',
        ], <String, dynamic>{'unknownSignals': unknown});
    }
    final observed = signals.where((s) => s != 'no_observed_interference').toList()..sort();
    return _row(181, 'DPI Classification Analysis',
      observed.isEmpty ? 'NO_INTERFERENCE_OBSERVED' : 'CLASSIFIED', false,
      observed.isEmpty
        ? <String>['No listed transport interference was observed in the supplied samples.']
        : observed,
      <String, dynamic>{
        'sampleCount': count,
        'classification': observed.isEmpty ? 'NO_SIGNAL' : 'TRANSPORT_INTERFERENCE_SIGNAL',
      });
  }

  static Map<String, dynamic> _compatibility(Map<String, dynamic> dpi) {
    const allowed = <String>{'tcp', 'tls', 'ws', 'grpc', 'http2', 'quic', 'udp'};
    final a = dpi['successfulTransports'];
    final b = dpi['failedTransports'];
    final ok = a is List ? a.map((v) => v.toString().toLowerCase()).toSet() : <String>{};
    final bad = b is List ? b.map((v) => v.toString().toLowerCase()).toSet() : <String>{};
    final unknown = <String>{...ok.difference(allowed), ...bad.difference(allowed)}.toList()..sort();
    final overlap = ok.intersection(bad).toList()..sort();
    if (unknown.isNotEmpty || overlap.isNotEmpty || (ok.isEmpty && bad.isEmpty)) {
      return _row(182, 'DPI Compatibility Profile', 'INVALID_OR_INSUFFICIENT_EVIDENCE',
        false, <String>[
          if (unknown.isNotEmpty) 'Unknown transport identifiers were rejected.',
          if (overlap.isNotEmpty) 'A transport cannot be both successful and failed in one evidence window.',
          if (ok.isEmpty && bad.isEmpty) 'No transport outcomes were supplied.',
        ], <String, dynamic>{'unknownTransports': unknown, 'conflictingTransports': overlap});
    }
    final supported = ok.toList()..sort();
    final failed = bad.toList()..sort();
    return _row(182, 'DPI Compatibility Profile',
      supported.isEmpty ? 'NO_COMPATIBLE_TRANSPORT_OBSERVED' : 'PROFILE_BUILT',
      false, <String>[
        'Observed successful transports: ' + supported.join(', '),
        if (failed.isNotEmpty) 'Observed unsuccessful transports: ' + failed.join(', '),
      ], <String, dynamic>{
        'preferredObservedTransports': supported,
        'failedObservedTransports': failed,
        'selectionPolicy': 'Observed outcomes only; no synthetic success or bypass claim.',
      });
  }

  static Map<String, dynamic> _coreTraffic(Map<String, dynamic> raw) {
    final samples = _int(raw['sampleCount']);
    final upload = _int(raw['totalUploadBytes']);
    final download = _int(raw['totalDownloadBytes']);
    final tx = _int(raw['txBytesDelta']);
    final rx = _int(raw['rxBytesDelta']);
    final source = raw['source']?.toString() ?? '';
    final scope = raw['scope']?.toString() ?? '';
    final valid = samples != null && samples > 0 &&
        upload != null && download != null && tx != null && rx != null &&
        source == 'libv2ray_queryAllOutboundTrafficStats' &&
        raw['tunnelByteAccounting'] == false;
    final observed = valid && (tx! > 0 || rx! > 0);
    return <String, dynamic>{
      'status': !valid ? 'NO_CORE_COUNTER_SAMPLE'
          : observed ? 'CORE_COUNTER_DELTA_OBSERVED'
          : 'CORE_COUNTERS_SAMPLED_NO_DELTA',
      'sampleCount': samples ?? 0,
      'totalUploadBytes': upload ?? 0,
      'totalDownloadBytes': download ?? 0,
      'txBytesDelta': tx ?? 0,
      'rxBytesDelta': rx ?? 0,
      'source': source,
      'scope': scope.isEmpty
          ? 'Xray outbound counters; not raw TUN descriptor accounting.'
          : scope,
      'tunnelByteAccounting': false,
      'authenticated': false,
      'runtimeTrafficVerified': false,
    };
  }

  static Map<String, dynamic> _healthProbe(Map<String, dynamic> raw) {
    final samples = _int(raw['samples']);
    final successes = _int(raw['successes']);
    final failures = _int(raw['failures']);
    final last = raw['lastResult']?.toString() ?? 'unknown';
    final valid = samples != null && successes != null && failures != null &&
        samples > 0 && successes + failures == samples &&
        const <String>{'ok', 'soft_fail', 'hard_fail'}.contains(last);
    return <String, dynamic>{
      'status': !valid ? 'INSUFFICIENT_OR_INCONSISTENT_PROBE_DATA'
          : successes! > 0 ? 'PROXIED_HEALTH_PROBE_SUCCEEDED'
          : 'NO_SUCCESSFUL_PROBE_OBSERVED',
      'samples': samples ?? 0,
      'successes': successes ?? 0,
      'failures': failures ?? 0,
      'lastResult': last,
      'authenticated': false,
      'scope': 'Local-proxy HTTP health probe only; not per-app traffic, TUN byte accounting, DPI classification, or leak verification.',
    };
  }

  /// Evidence must come from the service and pass the injected authenticator.
  /// A structurally valid but unauthenticated payload is never VERIFIED.
  static Map<String, dynamic> analyze(Map? rawEvidence,
      {KingRuntimeEvidenceVerifier? verifyEvidence}) {
    final e = _map(rawEvidence);
    if (!_validEnvelope(e)) {
      const ids = <int>[181, 182, 188, 189, 190];
      const names = <String>[
        'DPI Classification Analysis', 'DPI Compatibility Profile',
        'Real Tunnel Traffic Verification', 'Leak and Privacy Verification',
        'Recovery and Failover Verification',
      ];
      return <String, dynamic>{
        'evidenceEnvelopeStatus': 'INVALID_OR_MISSING',
        'authenticated': false,
        'components': <Map<String, dynamic>>[
          for (var i = 0; i < ids.length; i++)
            _row(ids[i], names[i], 'NEEDS_AUTHENTICATED_RUNTIME_EVIDENCE',
              false, <String>['A valid service evidence envelope is required.']),
        ],
      };
    }
    var authenticated = false;
    try { authenticated = verifyEvidence?.call(e) ?? false; }
    on Object { authenticated = false; }

    final dpi = _map(e['dpi']);
    final tunnel = _map(e['tunnel']);
    final healthProbe = _healthProbe(_map(e['healthProbe']));
    final coreTraffic = _coreTraffic(_map(e['coreTraffic']));
    final privacy = _map(e['privacy']);
    final recovery = _map(e['recovery']);
    final dpiRow = _dpi(dpi);
    final compatibilityRow = _compatibility(dpi);

    final tx = _int(tunnel['txBytesDelta']);
    final rx = _int(tunnel['rxBytesDelta']);
    final connected = tunnel['state'] == 'connected';
    final trafficValid = connected && tx != null && rx != null && tx > 0 && rx > 0;
    final traffic = _row(188, 'Real Tunnel Traffic Verification',
      !trafficValid ? 'TRAFFIC_NOT_PROVEN'
        : authenticated ? 'VERIFIED' : 'OBSERVED_NOT_AUTHENTICATED',
      trafficValid && authenticated, <String>[
        if (!connected) 'The service did not report a connected tunnel.',
        if (tx == null || tx <= 0) 'Positive transmit byte delta is required.',
        if (rx == null || rx <= 0) 'Positive receive byte delta is required.',
        if (trafficValid && !authenticated) 'Counters are present but evidence is not authenticated.',
      ], <String, dynamic>{
        'state': tunnel['state']?.toString() ?? 'unknown',
        'txBytesDelta': tx ?? 0, 'rxBytesDelta': rx ?? 0,
      });

    const privacyKeys = <String>['dnsLeak', 'routeLeak', 'ipv6Leak'];
    final missing = privacyKeys.where((k) => privacy[k] is! bool).toList();
    final leaks = privacyKeys.where((k) => privacy[k] == true).toList();
    final privacyValid = missing.isEmpty && leaks.isEmpty;
    final privacyRow = _row(189, 'Leak and Privacy Verification',
      missing.isNotEmpty ? 'INCOMPLETE_PRIVACY_EVIDENCE'
        : leaks.isNotEmpty ? 'LEAK_DETECTED'
        : authenticated ? 'VERIFIED' : 'OBSERVED_NOT_AUTHENTICATED',
      privacyValid && authenticated, <String>[
        if (missing.isNotEmpty) 'Missing boolean checks: ' + missing.join(', '),
        if (leaks.isNotEmpty) 'Detected leak indicators: ' + leaks.join(', '),
        if (privacyValid && !authenticated) 'No leak indicators were supplied, but evidence is not authenticated.',
      ], <String, dynamic>{for (final k in privacyKeys) k: privacy[k]});

    final attempted = recovery['attempted'] == true;
    final recovered = recovery['recovered'] == true;
    final previous = _int(recovery['previousGeneration']);
    final active = _int(recovery['activeGeneration']);
    final failovers = _int(recovery['failoverEvents']);
    final recoveryValid = attempted && recovered && previous != null &&
      active != null && active > previous && failovers != null && failovers > 0;
    final recoveryRow = _row(190, 'Recovery and Failover Verification',
      !recoveryValid ? 'RECOVERY_NOT_PROVEN'
        : authenticated ? 'VERIFIED' : 'OBSERVED_NOT_AUTHENTICATED',
      recoveryValid && authenticated, <String>[
        if (!attempted) 'No recovery attempt was reported.',
        if (!recovered) 'Recovery completion was not reported.',
        if (previous == null || active == null || active <= previous)
          'A strictly increasing generation transition is required.',
        if (failovers == null || failovers <= 0) 'At least one failover event is required.',
        if (recoveryValid && !authenticated) 'Recovery data is present but evidence is not authenticated.',
      ], <String, dynamic>{
        'previousGeneration': previous, 'activeGeneration': active,
        'failoverEvents': failovers ?? 0,
      });

    final rows = <Map<String, dynamic>>[dpiRow, compatibilityRow, traffic, privacyRow, recoveryRow];
    return <String, dynamic>{
      'evidenceEnvelopeStatus': authenticated ? 'AUTHENTICATED' : 'UNAUTHENTICATED',
      'authenticated': authenticated,
      'components': rows,
      'serviceHealthProbe': healthProbe,
      'coreOutboundTraffic': coreTraffic,
      'verifiedComponentIds': rows.where((r) => r['runtimeVerified'] == true)
        .map((r) => r['id'] as int).toList(growable: false),
      'runtimeTrafficVerified': traffic['runtimeVerified'] == true,
      'privacyVerified': privacyRow['runtimeVerified'] == true,
      'recoveryVerified': recoveryRow['runtimeVerified'] == true,
      'dpiBypassVerified': false,
      'evidenceBoundary': 'Passive service telemetry only. Runtime VERIFIED requires an injected authenticator; DPI classification is not a bypass result.',
    };
  }
}
