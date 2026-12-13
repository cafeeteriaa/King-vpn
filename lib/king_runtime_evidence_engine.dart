/// Runtime evidence gate for KING tunnel verification components 188-190.
///
/// This engine does not create traffic, impersonate applications, or infer
/// network success from configuration. The Android/core adapters must supply
/// evidence collected from the active session. Missing evidence remains
/// PENDING_VERIFICATION; malformed evidence is REJECTED.
class KingRuntimeEvidenceSnapshot {
  final String evidenceId;
  final String sessionId;
  final String coreId;
  final DateTime observedAt;
  final bool tunnelEstablished;
  final DateTime? handshakeAt;
  final bool trafficProbeCompleted;
  /// Timestamp emitted by the adapter when the bidirectional probe completed.
  /// A boolean alone is insufficient to bind probe evidence to this session.
  final DateTime? trafficProbeAt;
  final int txBytes;
  final int rxBytes;
  final bool leakProbeCompleted;
  /// Timestamp of the completed route + DNS leak probe.
  final DateTime? leakProbeAt;
  final int routeLeakCount;
  final int dnsLeakCount;
  final int failoverAttempts;
  /// Time the active adapter began its most recent failover attempt.
  final DateTime? failoverAttemptAt;
  /// A fresh handshake observed after failover, not the pre-failover handshake.
  final DateTime? recoveryHandshakeAt;
  final bool recoveryCompleted;

  const KingRuntimeEvidenceSnapshot({
    required this.evidenceId,
    required this.sessionId,
    required this.coreId,
    required this.observedAt,
    required this.tunnelEstablished,
    required this.handshakeAt,
    required this.trafficProbeCompleted,
    this.trafficProbeAt,
    required this.txBytes,
    required this.rxBytes,
    required this.leakProbeCompleted,
    this.leakProbeAt,
    required this.routeLeakCount,
    required this.dnsLeakCount,
    required this.failoverAttempts,
    this.failoverAttemptAt,
    this.recoveryHandshakeAt,
    required this.recoveryCompleted,
  });
}

class KingRuntimeEvidenceReport {
  final String evidenceId;
  final String sessionId;
  final String coreId;
  final String freshness;
  final String tunnelTrafficStatus;
  final String privacyStatus;
  final String recoveryStatus;
  final List<String> findings;

  const KingRuntimeEvidenceReport({
    required this.evidenceId,
    required this.sessionId,
    required this.coreId,
    required this.freshness,
    required this.tunnelTrafficStatus,
    required this.privacyStatus,
    required this.recoveryStatus,
    required this.findings,
  });

  bool get allVerified =>
      tunnelTrafficStatus == KingRuntimeEvidenceEngine.verified &&
      privacyStatus == KingRuntimeEvidenceEngine.verified &&
      recoveryStatus == KingRuntimeEvidenceEngine.verified;

  Map<String, Object?> toJson() => <String, Object?>{
        'engine': 'KING_RUNTIME_EVIDENCE_ENGINE',
        'evidenceId': evidenceId,
        'sessionId': sessionId,
        'coreId': coreId,
        'freshness': freshness,
        'components': <Map<String, Object?>>[
          <String, Object?>{
            'id': 188,
            'name': 'Real Tunnel Traffic Verification',
            'status': tunnelTrafficStatus,
          },
          <String, Object?>{
            'id': 189,
            'name': 'Leak and Privacy Verification',
            'status': privacyStatus,
          },
          <String, Object?>{
            'id': 190,
            'name': 'Recovery and Failover Verification',
            'status': recoveryStatus,
          },
        ],
        'allVerified': allVerified,
        'findings': List<String>.unmodifiable(findings),
        'evidenceBoundary':
            'VERIFIED is limited to the supplied active-session evidence and its freshness window; it is not proof of DPI bypass or application identity concealment.',
      };
}

class KingRuntimeEvidenceEngine {
  static const supportedCores = <String>{
    'xray', 'sing-box', 'amneziawg', 'nthlink', 'leaf',
    'hysteria2', 'wireguard', 'shadowsocks',
  };

  /// Canonicalizes legacy core labels before evidence validation/binding.
  /// This prevents valid adapter identifiers from being rejected merely
  /// because older layers use a different spelling.
  static String canonicalCoreId(String value) {
    final id = value.trim().toLowerCase().replaceAll(' ', '').replaceAll('_', '-');
    const aliases = <String, String>{
      'singbox': 'sing-box',
      'sing-box': 'sing-box',
      'amnezia-wg': 'amneziawg',
      'amneziawg': 'amneziawg',
      'nth-link': 'nthlink',
      'nthlink': 'nthlink',
      'leaf': 'leaf',
      'hysteria-2': 'hysteria2',
      'hysteria2': 'hysteria2',
      'wire-guard': 'wireguard',
      'wireguard': 'wireguard',
      'shadowsocks-libev': 'shadowsocks',
      'shadowsocks': 'shadowsocks',
      'xray-core': 'xray',
      'xray': 'xray',
    };
    return aliases[id] ?? id;
  }

  static const pending = 'PENDING_VERIFICATION';
  static const verified = 'VERIFIED';
  static const degraded = 'DEGRADED';
  static const rejected = 'REJECTED';
  static const stale = 'STALE';

  static KingRuntimeEvidenceReport evaluate(
    KingRuntimeEvidenceSnapshot sample, {
    required DateTime now,
    Duration maxAge = const Duration(seconds: 30),
  }) {
    final findings = <String>[];
    final malformed = sample.evidenceId.trim().isEmpty ||
        sample.sessionId.trim().isEmpty ||
        !supportedCores.contains(canonicalCoreId(sample.coreId)) ||
        sample.txBytes < 0 ||
        sample.rxBytes < 0 ||
        sample.routeLeakCount < 0 ||
        sample.dnsLeakCount < 0 ||
        sample.failoverAttempts < 0 ||
        (sample.trafficProbeAt != null && sample.trafficProbeAt!.isAfter(sample.observedAt)) ||
        (sample.leakProbeAt != null && sample.leakProbeAt!.isAfter(sample.observedAt)) ||
        (sample.failoverAttemptAt != null && sample.failoverAttemptAt!.isAfter(sample.observedAt)) ||
        (sample.recoveryHandshakeAt != null && sample.recoveryHandshakeAt!.isAfter(sample.observedAt)) ||
        maxAge <= Duration.zero;

    if (malformed) {
      return KingRuntimeEvidenceReport(
        evidenceId: sample.evidenceId,
        sessionId: sample.sessionId,
        coreId: canonicalCoreId(sample.coreId),
        freshness: rejected,
        tunnelTrafficStatus: rejected,
        privacyStatus: rejected,
        recoveryStatus: rejected,
        findings: const <String>['Malformed evidence, unsupported core identifier, or invalid verification window'],
      );
    }

    final age = now.difference(sample.observedAt);
    final isFresh = !age.isNegative && age <= maxAge;
    final freshness = isFresh ? verified : stale;
    if (!isFresh) findings.add('Runtime evidence is stale or timestamped in the future');

    bool freshTimestamp(DateTime? value) {
      if (value == null || value.isAfter(now)) return false;
      final age = now.difference(value);
      return !age.isNegative && age <= maxAge;
    }

    final handshakeValid = sample.tunnelEstablished &&
        freshTimestamp(sample.handshakeAt) &&
        !sample.handshakeAt!.isAfter(sample.observedAt);

    final trafficReady = isFresh &&
        handshakeValid &&
        sample.trafficProbeCompleted &&
        freshTimestamp(sample.trafficProbeAt) &&
        !sample.trafficProbeAt!.isBefore(sample.handshakeAt!) &&
        sample.txBytes > 0 &&
        sample.rxBytes > 0;
    final tunnelStatus = trafficReady
        ? verified
        : (!isFresh || !sample.tunnelEstablished || !handshakeValid)
            ? degraded
            : pending;
    if (tunnelStatus != verified) {
      findings.add('Bidirectional tunnel traffic lacks fresh, time-bound handshake and probe evidence');
      if (sample.trafficProbeCompleted && sample.trafficProbeAt == null) {
        findings.add('Traffic probe completion has no adapter timestamp');
      }
    }

    final leakDetected =
        sample.routeLeakCount > 0 || sample.dnsLeakCount > 0;
    final privacyProbeReady = isFresh &&
        handshakeValid &&
        sample.leakProbeCompleted &&
        freshTimestamp(sample.leakProbeAt) &&
        sample.leakProbeAt!.isAfter(sample.handshakeAt!);
    // A leak-free result is meaningful only after the active tunnel handshake.
    // Probes made before the tunnel exists (or at/before its handshake) cannot
    // verify VPN privacy and must remain pending.
    final privacyStatus = !isFresh || leakDetected
        ? degraded
        : !privacyProbeReady
            ? pending
            : verified;
    if (leakDetected && isFresh) {
      findings.add('Route or DNS leak evidence reports one or more leaks');
    } else if (privacyStatus == pending) {
      findings.add('Fresh route and DNS leak probes must complete after the active tunnel handshake');
    }

    final recoveryReady = isFresh &&
        sample.failoverAttempts > 0 &&
        freshTimestamp(sample.failoverAttemptAt) &&
        freshTimestamp(sample.recoveryHandshakeAt) &&
        sample.recoveryHandshakeAt!.isAfter(sample.failoverAttemptAt!) &&
        sample.recoveryHandshakeAt!.isAfter(sample.handshakeAt!) &&
        sample.recoveryCompleted &&
        handshakeValid &&
        sample.tunnelEstablished;
    final recoveryStatus = recoveryReady
        ? verified
        : (!isFresh || (sample.failoverAttempts > 0 && !handshakeValid))
            ? degraded
            : pending;
    if (recoveryStatus != verified) {
      findings.add('No complete post-failover handshake evidence is available');
    }

    return KingRuntimeEvidenceReport(
      evidenceId: sample.evidenceId,
      sessionId: sample.sessionId,
      coreId: canonicalCoreId(sample.coreId),
      freshness: freshness,
      tunnelTrafficStatus: tunnelStatus,
      privacyStatus: privacyStatus,
      recoveryStatus: recoveryStatus,
      findings: List<String>.unmodifiable(findings),
    );
  }
}
