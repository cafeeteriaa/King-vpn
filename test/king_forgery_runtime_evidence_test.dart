import 'package:flutter_test/flutter_test.dart';
import '../lib/config_forgery_engine.dart';
import '../lib/king_forgery_runtime_evidence.dart';

void main() {
  Map<String, dynamic> validEvidence() => {
    'sessionId': 'unit-test-session-01',
    'evidenceId': '123e4567-e89b-42d3-a456-426614174000',
    'source': 'king_vpn_service',
    'observedAt': DateTime.now().toUtc().toIso8601String(),
    'dpi': {
      'sampleCount': 12,
      'signals': ['tls_handshake_reset', 'udp_unreachable'],
      'successfulTransports': ['tcp', 'tls', 'ws'],
      'failedTransports': ['udp', 'quic'],
    },
    'tunnel': {
      'state': 'connected',
      'interfaceDescriptorOpen': true,
      'coreRunning': true,
      'source': 'android_vpn_tun_interface',
      'tunnelByteAccounting': true,
      'txBytesDelta': 4096,
      'rxBytesDelta': 8192,
    },
    'healthProbe': {'samples': 10, 'successes': 8, 'failures': 2, 'lastResult': 'ok'},
    'coreTraffic': {
      'sampleCount': 3,
      'totalUploadBytes': 4096,
      'totalDownloadBytes': 8192,
      'txBytesDelta': 512,
      'rxBytesDelta': 1024,
      'source': 'libv2ray_queryAllOutboundTrafficStats',
      'scope': 'Xray proxy/block outbound counters; not a raw TUN descriptor byte counter',
      'tunnelByteAccounting': false,
      'authenticated': false,
    },
    'privacy': {'dnsLeak': false, 'routeLeak': false, 'ipv6Leak': false},
    'recovery': {
      'attempted': true, 'recovered': true,
      'previousGeneration': 4, 'activeGeneration': 5, 'failoverEvents': 1,
    },
  };

  test('untrusted evidence is observed but never runtime verified', () {
    final result = KingForgeryRuntimeEvidence.analyze(validEvidence());
    expect(result['authenticated'], isFalse);
    expect((result['serviceHealthProbe'] as Map)['status'], 'PROXIED_HEALTH_PROBE_SUCCEEDED');
    expect((result['serviceHealthProbe'] as Map)['authenticated'], isFalse);
    final coreTraffic = result['coreOutboundTraffic'] as Map;
    expect(coreTraffic['status'], 'CORE_COUNTER_DELTA_OBSERVED');
    expect(coreTraffic['txBytesDelta'], 512);
    expect(coreTraffic['rxBytesDelta'], 1024);
    expect(coreTraffic['tunnelByteAccounting'], isFalse);
    expect(coreTraffic['runtimeTrafficVerified'], isFalse);
    expect(result['runtimeTrafficVerified'], isFalse);
    expect(result['privacyVerified'], isFalse);
    expect(result['recoveryVerified'], isFalse);
    final rows = (result['components'] as List).cast<Map>();
    expect(rows.firstWhere((r) => r['id'] == 188)['status'],
        'OBSERVED_NOT_AUTHENTICATED');
    expect(rows.firstWhere((r) => r['id'] == 181)['status'], 'CLASSIFIED');
    expect(rows.firstWhere((r) => r['id'] == 182)['status'], 'PROFILE_BUILT');
  });

  test('authenticated TUN route-policy observations never imply leak-free status', () {
    final evidence = validEvidence()
      ..remove('privacy');
    evidence['tunnel'] = {
      'state': 'connected',
      'interfaceDescriptorOpen': true,
      'coreRunning': true,
      'ipv4DefaultRouteConfigured': true,
      'ipv6SinkholeRouteConfigured': true,
      'configuredDnsServerCount': 2,
      'routePolicyScope': 'VpnService Builder route configuration only',
    };
    final result = KingForgeryRuntimeEvidence.analyze(
      evidence,
      verifyEvidence: (_) => true,
    );
    final route = result['tunnelRoutePolicyObservation'] as Map;
    expect(route['status'], 'TUN_ROUTE_POLICY_CONFIGURED');
    expect(route['interfaceDescriptorOpen'], isTrue);
    expect(route['ipv4DefaultRouteConfigured'], isTrue);
    expect(route['ipv6SinkholeRouteConfigured'], isTrue);
    expect(route['configuredDnsServerCount'], 2);
    expect(route['dnsPolicyStatus'], 'CONFIGURED_LITERAL_DNS_SERVERS');
    expect(route['dnsLeakStatus'], 'NOT_MEASURED');
    expect(route['routeLeakStatus'], 'NOT_MEASURED');
    expect(route['ipv6LeakStatus'], 'NOT_MEASURED');
    expect(route['leakFreeVerified'], isFalse);
    expect(result['privacyVerified'], isFalse);
    final rows = (result['components'] as List).cast<Map>();
    expect(rows.firstWhere((row) => row['id'] == 189)['status'],
        'INCOMPLETE_PRIVACY_EVIDENCE');

    final partialEvidence = validEvidence()
      ..remove('privacy');
    partialEvidence['tunnel'] = {
      'state': 'connected',
      'interfaceDescriptorOpen': true,
      'coreRunning': true,
      'ipv4DefaultRouteConfigured': true,
      'ipv6SinkholeRouteConfigured': false,
      'configuredDnsServerCount': 0,
    };
    final partial = KingForgeryRuntimeEvidence.analyze(
      partialEvidence,
      verifyEvidence: (_) => true,
    );
    final partialRoute = partial['tunnelRoutePolicyObservation'] as Map;
    expect(partialRoute['status'], 'TUN_ROUTE_POLICY_PARTIAL_OR_UNKNOWN');
    expect(partialRoute['dnsPolicyStatus'], 'NO_LITERAL_DNS_SERVER_OBSERVED');
    expect(partialRoute['leakFreeVerified'], isFalse);
  });

  test('signature-shaped metadata never authenticates without the injected verifier', () {
    final evidence = validEvidence()
      ..['evidenceAuth'] = {
        'format': 'KING-HMAC-SHA256-V1',
        'keyAlias': 'king.runtime.evidence.hmac.v1',
        'mac': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      };

    final absentVerifier = KingForgeryRuntimeEvidence.analyze(evidence);
    expect(absentVerifier['authenticated'], isFalse);
    expect(absentVerifier['runtimeTrafficVerified'], isFalse);

    final rejectingVerifier = KingForgeryRuntimeEvidence.analyze(
      evidence,
      verifyEvidence: (_) => false,
    );
    expect(rejectingVerifier['authenticated'], isFalse);
    expect(rejectingVerifier['runtimeTrafficVerified'], isFalse);
    expect(rejectingVerifier['privacyVerified'], isFalse);
    expect(rejectingVerifier['recoveryVerified'], isFalse);
  });

  test('rejects envelopes without a canonical evidence ID before verification', () {
    final missingId = validEvidence()..remove('evidenceId');
    var verifierCalled = false;
    final result = KingForgeryRuntimeEvidence.analyze(
      missingId,
      verifyEvidence: (_) {
        verifierCalled = true;
        return true;
      },
    );
    expect(result['evidenceEnvelopeStatus'], 'INVALID_OR_MISSING');
    expect(result['authenticated'], isFalse);
    expect(verifierCalled, isFalse);

    final malformedId = validEvidence()..['evidenceId'] = 'replayed-event';
    final malformed = KingForgeryRuntimeEvidence.analyze(malformedId);
    expect(malformed['evidenceEnvelopeStatus'], 'INVALID_OR_MISSING');
  });

  test('rejects correctly shaped but stale runtime evidence envelopes', () {
    final stale = validEvidence()
      ..['observedAt'] = DateTime.now().toUtc()
          .subtract(const Duration(minutes: 11)).toIso8601String();
    var verifierCalled = false;
    final result = KingForgeryRuntimeEvidence.analyze(
      stale,
      verifyEvidence: (_) {
        verifierCalled = true;
        return true;
      },
    );
    expect(result['evidenceEnvelopeStatus'], 'INVALID_OR_MISSING');
    expect(result['authenticated'], isFalse);
    expect(verifierCalled, isFalse);
  });

  test('rejects torn or inconsistent health probe snapshots', () {
    final evidence = validEvidence();
    evidence['healthProbe'] = {
      'samples': 10, 'successes': 7, 'failures': 2, 'lastResult': 'ok',
    };
    final result = KingForgeryRuntimeEvidence.analyze(evidence);
    final probe = result['serviceHealthProbe'] as Map;
    expect(probe['status'], 'INSUFFICIENT_OR_INCONSISTENT_PROBE_DATA');
    expect(probe['authenticated'], isFalse);
  });

  test('core outbound counters never become raw TUN or authenticated proof', () {
    final missing = Map<String, dynamic>.from(validEvidence())..remove('coreTraffic');
    final missingResult = KingForgeryRuntimeEvidence.analyze(missing);
    expect((missingResult['coreOutboundTraffic'] as Map)['status'],
        'NO_CORE_COUNTER_SAMPLE');
    expect((missingResult['coreOutboundTraffic'] as Map)['runtimeTrafficVerified'],
        isFalse);

    final zero = validEvidence();
    zero['coreTraffic'] = {
      ...Map<String, dynamic>.from(zero['coreTraffic'] as Map),
      'txBytesDelta': 0,
      'rxBytesDelta': 0,
    };
    final zeroResult = KingForgeryRuntimeEvidence.analyze(zero);
    expect((zeroResult['coreOutboundTraffic'] as Map)['status'],
        'CORE_COUNTERS_SAMPLED_NO_DELTA');
    expect((zeroResult['coreOutboundTraffic'] as Map)['tunnelByteAccounting'],
        isFalse);

    final spoofed = validEvidence();
    spoofed['coreTraffic'] = {
      ...Map<String, dynamic>.from(spoofed['coreTraffic'] as Map),
      'source': 'uid_traffic_stats',
      'tunnelByteAccounting': true,
    };
    final spoofedResult = KingForgeryRuntimeEvidence.analyze(spoofed);
    expect((spoofedResult['coreOutboundTraffic'] as Map)['status'],
        'NO_CORE_COUNTER_SAMPLE');
    expect((spoofedResult['coreOutboundTraffic'] as Map)['runtimeTrafficVerified'],
        isFalse);
  });

  test('core outbound counter deltas alone cannot verify raw TUN traffic', () {
    final evidence = validEvidence()
      ..['tunnel'] = {
        'state': 'connected',
        'interfaceDescriptorOpen': true,
        'coreRunning': true,
        'txBytesDelta': 4096,
        'rxBytesDelta': 8192,
      };
    final result = KingForgeryRuntimeEvidence.analyze(
      evidence,
      verifyEvidence: (_) => true,
    );
    final rows = (result['components'] as List).cast<Map>();
    final traffic = rows.firstWhere((row) => row['id'] == 188);
    expect((result['coreOutboundTraffic'] as Map)['status'],
        'CORE_COUNTER_DELTA_OBSERVED');
    expect(traffic['status'], 'TRAFFIC_NOT_PROVEN');
    expect(traffic['runtimeVerified'], isFalse);
    expect((traffic['details'] as Map)['tunnelByteAccounting'], isFalse);
  });

  test('authenticated evidence validates traffic, privacy and recovery', () {
    final result = KingForgeryRuntimeEvidence.analyze(
      validEvidence(),
      verifyEvidence: (e) => e['sessionId'] == 'unit-test-session-01',
    );
    expect(result['verifiedComponentIds'], containsAll([188, 189, 190]));
    expect(result['runtimeTrafficVerified'], isTrue);
    expect((result['serviceHealthProbe'] as Map)['samples'], 10);
    expect(result['privacyVerified'], isTrue);
    expect(result['recoveryVerified'], isTrue);
    expect(result['dpiBypassVerified'], isFalse);
  });

  test('a previous failover cannot verify a same-server recovery event', () {
    final evidence = validEvidence();
    evidence['recovery'] = {
      'attempted': true,
      'recovered': true,
      'previousGeneration': 7,
      'activeGeneration': 8,
      'failoverEvents': 0,
      'totalFailoverEvents': 12,
    };
    final result = KingForgeryRuntimeEvidence.analyze(
      evidence,
      verifyEvidence: (_) => true,
    );
    final rows = (result['components'] as List).cast<Map>();
    final recovery = rows.firstWhere((row) => row['id'] == 190);
    expect(recovery['status'], 'RECOVERY_NOT_PROVEN');
    expect(recovery['runtimeVerified'], isFalse);
    expect((recovery['details'] as Map)['failoverEvents'], 0);
  });

  test('rejects zero traffic, detected leaks and non-advancing generation', () {
    final evidence = validEvidence();
    evidence['tunnel'] = {'state': 'connected', 'txBytesDelta': 0, 'rxBytesDelta': 20};
    evidence['privacy'] = {'dnsLeak': true, 'routeLeak': false, 'ipv6Leak': false};
    evidence['recovery'] = {
      'attempted': true, 'recovered': true,
      'previousGeneration': 5, 'activeGeneration': 5, 'failoverEvents': 0,
    };
    final result = KingForgeryRuntimeEvidence.analyze(
      evidence, verifyEvidence: (_) => true,
    );
    final rows = (result['components'] as List).cast<Map>();
    expect(rows.firstWhere((r) => r['id'] == 188)['runtimeVerified'], isFalse);
    expect(rows.firstWhere((r) => r['id'] == 189)['status'], 'LEAK_DETECTED');
    expect(rows.firstWhere((r) => r['id'] == 190)['runtimeVerified'], isFalse);
  });

  test('rejects missing and malformed evidence envelopes', () {
    final missing = KingForgeryRuntimeEvidence.analyze(null);
    expect(missing['evidenceEnvelopeStatus'], 'INVALID_OR_MISSING');
    final invalid = KingForgeryRuntimeEvidence.analyze({
      ...validEvidence(), 'source': 'user_supplied_json',
    }, verifyEvidence: (_) => true);
    expect(invalid['authenticated'], isFalse);
    expect(invalid['runtimeTrafficVerified'], isNull);
  });

  test('integrates authenticated runtime evidence into the 190-row report', () {
    final report = KingUnifiedForgeryTrafficIdentityEngine.inspect(
      {'outbounds': []},
      runtimeEvidence: validEvidence(),
      verifyRuntimeEvidence: (_) => true,
    );
    final rows = (report['components'] as List).cast<Map>();
    final byId = {for (final row in rows) row['id'] as int: row};
    expect(report['componentCount'], 190);
    expect(report['runtimeTrafficVerified'], isTrue);
    expect(report['privacyVerified'], isTrue);
    expect(report['recoveryVerified'], isTrue);
    for (final id in [188, 189, 190]) {
      expect(byId[id]?['runtimeVerified'], isTrue);
    }
    expect(report['dpiBypassVerified'], isFalse);
  });
}
