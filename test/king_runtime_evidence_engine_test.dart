import 'package:flutter_test/flutter_test.dart';
import '../lib/king_runtime_evidence_engine.dart';

void main() {
  final now = DateTime.utc(2026, 12, 7, 12);

  KingRuntimeEvidenceSnapshot sample({
    bool tunnelEstablished = true,
    DateTime? handshakeAt,
    bool trafficProbeCompleted = true,
    DateTime? trafficProbeAt,
    bool omitTrafficProbeTimestamp = false,
    int txBytes = 1200,
    int rxBytes = 2400,
    bool leakProbeCompleted = true,
    DateTime? leakProbeAt,
    int routeLeakCount = 0,
    int dnsLeakCount = 0,
    int failoverAttempts = 1,
    DateTime? failoverAttemptAt,
    DateTime? recoveryHandshakeAt,
    bool recoveryCompleted = true,
    DateTime? observedAt,
    String evidenceId = 'evidence-1',
  }) {
    final anchor = observedAt ?? now;
    return KingRuntimeEvidenceSnapshot(
        evidenceId: evidenceId,
        sessionId: 'session-1',
        coreId: 'xray',
        observedAt: anchor,
        tunnelEstablished: tunnelEstablished,
        handshakeAt: handshakeAt ?? anchor.subtract(const Duration(seconds: 2)),
        trafficProbeCompleted: trafficProbeCompleted,
        trafficProbeAt: omitTrafficProbeTimestamp ? null : (trafficProbeAt ?? (trafficProbeCompleted ? anchor.subtract(const Duration(seconds: 1)) : null)),
        txBytes: txBytes,
        rxBytes: rxBytes,
        leakProbeCompleted: leakProbeCompleted,
        leakProbeAt: leakProbeAt ?? (leakProbeCompleted ? anchor : null),
        routeLeakCount: routeLeakCount,
        dnsLeakCount: dnsLeakCount,
        failoverAttempts: failoverAttempts,
        failoverAttemptAt: failoverAttemptAt ?? (failoverAttempts > 0 ? anchor.subtract(const Duration(seconds: 1)) : null),
        recoveryHandshakeAt: recoveryHandshakeAt ?? (recoveryCompleted && failoverAttempts > 0 ? anchor : null),
        recoveryCompleted: recoveryCompleted,
      );
  }

  test('verifies 188-190 only with complete fresh active-session evidence', () {
    final report = KingRuntimeEvidenceEngine.evaluate(sample(), now: now);
    expect(report.allVerified, isTrue);
    final json = report.toJson();
    expect(json['runtimeTrafficVerified'], isNull);
    expect((json['components'] as List).map((e) => e['id']), [188, 189, 190]);
  });

  test('configuration-only or missing traffic evidence never verifies tunnel traffic', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(trafficProbeCompleted: false, txBytes: 0, rxBytes: 0),
      now: now,
    );
    expect(report.tunnelTrafficStatus, KingRuntimeEvidenceEngine.pending);
    expect(report.allVerified, isFalse);
  });

  test('requires a valid handshake before accepting transferred bytes', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(handshakeAt: now.add(const Duration(seconds: 1))),
      now: now,
    );
    expect(report.tunnelTrafficStatus, KingRuntimeEvidenceEngine.degraded);
  });

  test('does not verify privacy before both leak probes complete', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(leakProbeCompleted: false),
      now: now,
    );
    expect(report.privacyStatus, KingRuntimeEvidenceEngine.pending);
  });

  test('does not verify privacy without a fresh active tunnel handshake', () {
    final disconnected = KingRuntimeEvidenceEngine.evaluate(
      sample(tunnelEstablished: false),
      now: now,
    );
    final beforeHandshake = KingRuntimeEvidenceEngine.evaluate(
      sample(leakProbeAt: now.subtract(const Duration(seconds: 3))),
      now: now,
    );
    final sameInstantAsHandshake = KingRuntimeEvidenceEngine.evaluate(
      sample(leakProbeAt: now.subtract(const Duration(seconds: 2))),
      now: now,
    );
    expect(disconnected.privacyStatus, KingRuntimeEvidenceEngine.pending);
    expect(beforeHandshake.privacyStatus, KingRuntimeEvidenceEngine.pending);
    expect(sameInstantAsHandshake.privacyStatus, KingRuntimeEvidenceEngine.pending);
    expect(disconnected.allVerified, isFalse);
  });

  test('reports route and DNS leaks as degraded', () {
    final route = KingRuntimeEvidenceEngine.evaluate(
      sample(routeLeakCount: 1),
      now: now,
    );
    final dns = KingRuntimeEvidenceEngine.evaluate(
      sample(dnsLeakCount: 2),
      now: now,
    );
    expect(route.privacyStatus, KingRuntimeEvidenceEngine.degraded);
    expect(dns.privacyStatus, KingRuntimeEvidenceEngine.degraded);
  });

  test('rejects stale handshake and stale probe timestamps inside a fresh snapshot', () {
    final old = now.subtract(const Duration(minutes: 2));
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(
        handshakeAt: old,
        trafficProbeAt: old,
        leakProbeAt: old,
        failoverAttemptAt: old,
        recoveryHandshakeAt: old,
      ),
      now: now,
    );
    expect(report.tunnelTrafficStatus, KingRuntimeEvidenceEngine.degraded);
    expect(report.privacyStatus, KingRuntimeEvidenceEngine.pending);
    expect(report.recoveryStatus, KingRuntimeEvidenceEngine.degraded);
    expect(report.allVerified, isFalse);
  });

  test('does not verify a completed traffic probe without its timestamp', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(omitTrafficProbeTimestamp: true, trafficProbeCompleted: true),
      now: now,
    );
    expect(report.tunnelTrafficStatus, KingRuntimeEvidenceEngine.pending);
    expect(report.allVerified, isFalse);
  });

  test('does not verify recovery using only the pre-failover handshake', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(
        failoverAttemptAt: now.subtract(const Duration(seconds: 1)),
        recoveryHandshakeAt: now.subtract(const Duration(seconds: 2)),
      ),
      now: now,
    );
    expect(report.recoveryStatus, KingRuntimeEvidenceEngine.pending);
  });

  test('requires successful post-failover recovery', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(recoveryCompleted: false),
      now: now,
    );
    expect(report.recoveryStatus, KingRuntimeEvidenceEngine.pending);
  });

  test('marks expired evidence stale and never verified', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      sample(observedAt: now.subtract(const Duration(minutes: 2))),
      now: now,
    );
    expect(report.freshness, KingRuntimeEvidenceEngine.stale);
    expect(report.tunnelTrafficStatus, KingRuntimeEvidenceEngine.degraded);
    expect(report.privacyStatus, KingRuntimeEvidenceEngine.degraded);
    expect(report.recoveryStatus, KingRuntimeEvidenceEngine.degraded);
  });

  test('rejects runtime evidence for a core outside the seven-core registry', () {
    final report = KingRuntimeEvidenceEngine.evaluate(
      KingRuntimeEvidenceSnapshot(
        evidenceId: 'e-unknown',
        sessionId: 'session-1',
        coreId: 'unknown-core',
        observedAt: now,
        tunnelEstablished: true,
        handshakeAt: now,
        trafficProbeCompleted: true,
        trafficProbeAt: now,
        txBytes: 10,
        rxBytes: 10,
        leakProbeCompleted: true,
        leakProbeAt: now,
        routeLeakCount: 0,
        dnsLeakCount: 0,
        failoverAttempts: 1,
        failoverAttemptAt: now.subtract(const Duration(seconds: 1)),
        recoveryHandshakeAt: now,
        recoveryCompleted: true,
      ),
      now: now,
    );
    expect(report.tunnelTrafficStatus, KingRuntimeEvidenceEngine.rejected);
    expect(report.privacyStatus, KingRuntimeEvidenceEngine.rejected);
    expect(report.recoveryStatus, KingRuntimeEvidenceEngine.rejected);
  });

  test('accepts each canonical VPN core identifier in the shared evidence gate', () {
    for (final core in KingRuntimeEvidenceEngine.supportedCores) {
      final report = KingRuntimeEvidenceEngine.evaluate(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'e-$core',
          sessionId: 'session-$core',
          coreId: core,
          observedAt: now,
          tunnelEstablished: true,
          handshakeAt: now.subtract(const Duration(seconds: 2)),
          trafficProbeCompleted: true,
          trafficProbeAt: now.subtract(const Duration(seconds: 1)),
          txBytes: 100,
          rxBytes: 100,
          leakProbeCompleted: true,
          leakProbeAt: now,
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 1,
          failoverAttemptAt: now.subtract(const Duration(seconds: 1)),
          recoveryHandshakeAt: now,
          recoveryCompleted: true,
        ),
        now: now,
      );
      expect(report.allVerified, isTrue, reason: core);
    }
  });

  test('normalizes supported legacy core aliases before evidence validation', () {
    const aliases = <String, String>{
      'sing_box': 'sing-box',
      'amnezia-wg': 'amneziawg',
      'nth-link': 'nthlink',
      'hysteria-2': 'hysteria2',
      'wire-guard': 'wireguard',
      'shadowsocks-libev': 'shadowsocks',
      'xray-core': 'xray',
    };
    for (final entry in aliases.entries) {
      final report = KingRuntimeEvidenceEngine.evaluate(
        KingRuntimeEvidenceSnapshot(
          evidenceId: 'alias-${entry.key}',
          sessionId: 'session-alias',
          coreId: entry.key,
          observedAt: now,
          tunnelEstablished: true,
          handshakeAt: now.subtract(const Duration(seconds: 2)),
          trafficProbeCompleted: true,
          trafficProbeAt: now.subtract(const Duration(seconds: 1)),
          txBytes: 100,
          rxBytes: 100,
          leakProbeCompleted: true,
          leakProbeAt: now,
          routeLeakCount: 0,
          dnsLeakCount: 0,
          failoverAttempts: 1,
          failoverAttemptAt: now.subtract(const Duration(seconds: 1)),
          recoveryHandshakeAt: now,
          recoveryCompleted: true,
        ),
        now: now,
      );
      expect(report.allVerified, isTrue, reason: entry.key);
      expect(report.coreId, entry.value, reason: entry.key);
    }
  });

  test('rejects negative counters and blank evidence identifiers', () {
    final negative = KingRuntimeEvidenceEngine.evaluate(
      sample(txBytes: -1),
      now: now,
    );
    final blank = KingRuntimeEvidenceEngine.evaluate(
      sample(evidenceId: '  '),
      now: now,
    );
    expect(negative.tunnelTrafficStatus, KingRuntimeEvidenceEngine.rejected);
    expect(blank.freshness, KingRuntimeEvidenceEngine.rejected);
  });
}
