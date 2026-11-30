import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/prefs_store.dart';
import 'package:king_vpn/main.dart';

void main() {
  group('KING untrusted configuration guard', () {
    test('accepts known URI formats without executing imported content', () {
      final result = KingUntrustedConfigGuard.inspectUri(
        'vless://user@example.com:443?security=tls',
      );
      expect(result.allowed, isTrue);
      expect(result.scheme, 'vless');
      expect(result.host, 'example.com');
    });

    test('blocks unsupported schemes and malformed endpoints', () {
      expect(KingUntrustedConfigGuard.inspectUri('file:///etc/passwd').allowed, isFalse);
      expect(KingUntrustedConfigGuard.inspectUri('vless://').allowed, isFalse);
    });

    test('server-link preflight is parser-scoped and preserves VMess envelope semantics', () {
      expect(KingUntrustedConfigGuard.inspectServerLink('file:///etc/passwd').allowed, isFalse);
      expect(KingUntrustedConfigGuard.inspectServerLink('hysteria2://node.example:443').allowed, isFalse);
      expect(KingUntrustedConfigGuard.inspectServerLink('vmess://').allowed, isFalse);
      expect(KingUntrustedConfigGuard.inspectServerLink('vmess://YWJjZA').allowed, isTrue);
      expect(KingUntrustedConfigGuard.inspectServerLink('vless://id@example.com:443').allowed, isTrue);
      expect(
        KingUntrustedConfigGuard.inspectServerLink('vless://id@example.com:443\u0001').allowed,
        isFalse,
      );
      expect(
        KingUntrustedConfigGuard.inspectServerLink('vless://' + ('x' * KingUntrustedConfigGuard.maxLineLength) + '@example.com:443').allowed,
        isFalse,
      );
    });

    test('production parser still validates VMess decoded endpoint and accepts valid VLESS', () {
      final vmessPayload = base64.encode(utf8.encode(jsonEncode(<String, dynamic>{
        'add': 'vmess.example.com',
        'port': 443,
        'id': '00000000-0000-4000-8000-000000000001',
        'ps': 'vmess-regression',
        'tls': 'tls',
        'net': 'tcp',
      }))).replaceAll('=', '');
      expect(Server.parse('vmess://$vmessPayload'), isNotNull);
      expect(Server.parse('vmess://not-valid-base64-!'), isNull);
      final unsafeEndpoint = base64.encode(utf8.encode(jsonEncode(<String, dynamic>{
        'add': '127.0.0.1',
        'port': 443,
        'id': '00000000-0000-4000-8000-000000000001',
      })));
      expect(Server.parse('vmess://$unsafeEndpoint'), isNull);
      for (final unsafeHost in <String>[
        '10.0.0.8', '192.168.1.1', '::', '::1', '::ffff:127.0.0.1',
        'fe80::1', 'fd00::1', 'fc00::1', 'ff02::1', '2001:db8::1',
        '2001:2::1', '2001:1::1', '3fff::1', '192.0.0.8',
        '192.0.2.10', '192.88.99.1', '198.18.0.1', '198.51.100.1',
        '203.0.113.1', '224.0.0.1', '240.0.0.1',
      ]) {
        final payload = base64.encode(utf8.encode(jsonEncode(<String, dynamic>{
          'add': unsafeHost,
          'port': 443,
          'id': '00000000-0000-4000-8000-000000000001',
        })));
        expect(Server.parse('vmess://$payload'), isNull, reason: 'VMess must reject $unsafeHost');
      }
      for (final unsafeHost in <String>[
        '0.0.0.0', '100.64.0.1', '169.254.1.1', '192.0.0.8',
        '192.0.2.10', '192.88.99.1', '198.18.0.1', '198.51.100.1',
        '203.0.113.1', '224.0.0.1', '240.0.0.1', '::', '::1',
        '::ffff:127.0.0.1', 'fe80::1', 'fc00::1', 'fd00::1',
        'ff02::1', '2001:db8::1', '2001:2::1', '2001:10::1', '2001:1f::1', '2001:20::1', '2001:2f::1',
        '3fff::1', '64:ff9b::1', '64:ff9b:1::1',
      ]) {
        final authorityHost = unsafeHost.contains(':') ? '[$unsafeHost]' : unsafeHost;
        expect(
          Server.parse('vless://00000000-0000-4000-8000-000000000001@$authorityHost:443?security=tls'),
          isNull,
          reason: 'VLESS must reject non-public endpoint $unsafeHost',
        );
      }
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@1.1.1.1:443?security=tls'), isNotNull);
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@[2606:4700:4700::1111]:443?security=tls'), isNotNull);
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@10.0.0.8:443?security=tls'), isNull);
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@192.0.2.10:443?security=tls'), isNull);
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls'), isNotNull);
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@2606:4700:4700::1111:443?security=tls'), isNull,
          reason: 'IPv6 literals must be bracketed in URI authority syntax');
      expect(Server.parse('vless://00000000-0000-4000-8000-000000000001@[2606:4700:4700::1111]:443?security=tls'), isNotNull);
      expect(Server.parse('file:///etc/passwd'), isNull);
    });

    test('bounds untrusted text size, line length and NUL bytes', () {
      expect(
        KingUntrustedConfigGuard.inspectText(
          'x' * (KingUntrustedConfigGuard.maxConfigBytes + 1),
        ).single.code,
        'config_document_too_large',
      );
      expect(
        KingUntrustedConfigGuard.inspectText('bad\u0000config').single.code,
        'config_nul_byte',
      );
      expect(
        KingUntrustedConfigGuard.inspectText(
          'x' * (KingUntrustedConfigGuard.maxLineLength + 1),
        ).single.code,
        'config_lines_too_long',
      );
      expect(
        KingUntrustedConfigGuard.inspectText(String.fromCharCodes([0xD800])).single.code,
        'config_text_encoding_invalid',
      );
      expect(
        KingUntrustedConfigGuard.inspectText(String.fromCharCodes([0xDC00])).single.code,
        'config_text_encoding_invalid',
      );
      expect(
        KingUntrustedConfigGuard.inspectText(String.fromCharCodes([0xD83D, 0xDE00])),
        isEmpty,
      );
    });
  });

  test('secret redactor scrubs URI credentials, key-value secrets and PEM blocks', () {
    final safe = KingSecretRedactor.redact(
      '''vless://user:pass@example.com token=abc123 private_key=xyz
-----BEGIN PRIVATE KEY-----
secret-material
-----END PRIVATE KEY-----''',
    );
    expect(safe, isNot(contains('user:pass')));
    expect(safe, isNot(contains('abc123')));
    expect(safe, isNot(contains('xyz')));
    expect(safe, isNot(contains('secret-material')));
    expect(safe, contains('[REDACTED_PRIVATE_KEY]'));
    expect(safe, contains('[REDACTED]'));
  });

  test('server trust ledger quarantines after repeated failures and supports revocation', () {
    final ledger = KingServerTrustLedger(quarantineThreshold: 2);
    final now = DateTime.utc(2026, 11, 28);
    expect(ledger.isTrusted('node-a', now: now), isTrue);
    ledger.recordFailure('node-a', now: now);
    ledger.recordFailure('node-a', now: now);
    expect(ledger.isTrusted('node-a', now: now), isFalse);
    expect(ledger.isTrusted('node-a', now: now.add(const Duration(minutes: 31))), isTrue);
    ledger.revoke('node-a');
    expect(ledger.isTrusted('node-a', now: now.add(const Duration(days: 1))), isFalse);
    ledger.restoreTrust('node-a');
    expect(ledger.isTrusted('node-a', now: now), isTrue);
  });

  test('trust ledger refuses raw URI credentials as persisted keys', () async {
    const raw = 'vless://user:password@example.org:443';
    final ledger = KingServerTrustLedger();
    expect(ledger.isTrusted(raw), isFalse);
    expect(ledger.recordFailure(raw), 0);
    expect(ledger.isTrusted('server.example'), isFalse);
    expect(ledger.recordFailure('server.example'), 0);
    ledger.revoke(raw);
    expect(ledger.toPersistedMap()['failures'], isEmpty);
    expect(
      ledger.restorePersistedMap(<String, Object?>{
        'version': 1,
        'failures': <String, int>{raw: 3},
        'quarantinedUntil': <String, String>{},
        'revoked': <String>[],
      }),
      isFalse,
    );

    SharedPreferences.setMockInitialValues(<String, dynamic>{});
    final prefs = await SharedPreferences.getInstance();
    final repository = await KingServerTrustRepository.load(preferences: prefs);
    expect(await repository.recordFailure(raw), isFalse);
    expect(await repository.recordSuccess(raw), isFalse);
    expect(await repository.revoke(raw), isFalse);
    expect(await repository.restoreTrust(raw), isFalse);
    expect(prefs.getString(KingServerTrustRepository.storageKey), isNull);
  });

  test('server trust repository persists quarantine and revocation across reloads', () async {
    SharedPreferences.setMockInitialValues(<String, dynamic>{});
    final prefs = await SharedPreferences.getInstance();
    final repository = await KingServerTrustRepository.load(preferences: prefs);
    // Keep the quarantine window relative to the real clock used by load().
    final now = DateTime.now().toUtc();
    expect(await repository.recordFailure('server-digest', now: now), isTrue);
    expect(await repository.recordFailure('server-digest', now: now), isTrue);
    expect(await repository.recordFailure('server-digest', now: now), isTrue);
    expect(repository.ledger.isTrusted('server-digest', now: now), isFalse);

    final reloaded = await KingServerTrustRepository.load(preferences: prefs);
    expect(reloaded.ledger.isTrusted('server-digest', now: now), isFalse);
    expect(await reloaded.revoke('server-digest'), isTrue);

    final revoked = await KingServerTrustRepository.load(preferences: prefs);
    expect(revoked.ledger.isTrusted('server-digest', now: now.add(const Duration(days: 1))), isFalse);
    expect(await revoked.restoreTrust('server-digest'), isTrue);
    final restored = await KingServerTrustRepository.load(preferences: prefs);
    expect(restored.ledger.isTrusted('server-digest', now: now), isTrue);
  });

  test('corrupt persisted trust state is fail-closed and never overwritten', () async {
    SharedPreferences.setMockInitialValues(<String, dynamic>{
      KingServerTrustRepository.storageKey: '{"version":1,"revoked":"not-a-list"}',
    });
    final prefs = await SharedPreferences.getInstance();
    final repository = await KingServerTrustRepository.load(preferences: prefs);
    expect(repository.persistenceHealthy, isFalse);
    expect(await repository.revoke('new-server'), isFalse);
    expect(prefs.getString(KingServerTrustRepository.storageKey),
      '{"version":1,"revoked":"not-a-list"}');
  });

  test('nested trust-ledger corruption rejects the entire snapshot without partial restore', () {
    final ledger = KingServerTrustLedger(quarantineThreshold: 1);
    ledger.recordFailure('preexisting');
    expect(
      ledger.restorePersistedMap(<String, Object?>{
        'version': 1,
        'failures': <String, Object?>{'valid-entry': 2, 'invalid-entry': 'many'},
        'quarantinedUntil': <String, Object?>{},
        'revoked': <String>[],
      }),
      isFalse,
    );
    expect(ledger.isTrusted('preexisting'), isFalse);
    expect(ledger.isTrusted('valid-entry'), isTrue);
  });

  test('trust-ledger restore preserves every unique key without an aggregate cap', () {
    final ledger = KingServerTrustLedger();
    final failures = <String, int>{
      for (var i = 0; i < 5000; i++) 'failure-$i': 1,
    };
    final revoked = <String>['extra-revoked-key'];
    expect(
      ledger.restorePersistedMap(<String, Object?>{
        'version': 1,
        'failures': failures,
        'quarantinedUntil': <String, String>{},
        'revoked': revoked,
      }),
      isTrue,
    );
    expect(ledger.toPersistedMap()['failures'], hasLength(5000));
    expect(ledger.isTrusted('failure-4999'), isTrue);
    expect(ledger.isTrusted('extra-revoked-key'), isFalse);
  });

  test('trust-ledger per-key failure history has no artificial numeric ceiling', () {
    final ledger = KingServerTrustLedger(quarantineThreshold: 200000);
    expect(
      ledger.restorePersistedMap(<String, Object?>{
        'version': 1,
        'failures': <String, int>{'long-failure-streak': 100001},
        'quarantinedUntil': <String, String>{},
        'revoked': <String>[],
      }),
      isTrue,
    );
    expect(ledger.recordFailure('long-failure-streak'), 100002);
  });

  test('nested corrupt trust ledger is fail-closed and original bytes are preserved', () async {
    const corrupt = '{"version":1,"failures":{"valid-entry":2,"bad-entry":"oops"}}';
    SharedPreferences.setMockInitialValues(<String, dynamic>{
      KingServerTrustRepository.storageKey: corrupt,
    });
    final prefs = await SharedPreferences.getInstance();
    final repository = await KingServerTrustRepository.load(preferences: prefs);
    expect(repository.persistenceHealthy, isFalse);
    expect(await repository.recordSuccess('valid-entry'), isFalse);
    expect(prefs.getString(KingServerTrustRepository.storageKey), corrupt);
  });

  test('failure mode risk ranks severity, likelihood and detectability', () {
    const risk = KingFailureModeRisk(
      id: 'ipv6_leak', severity: 5, likelihood: 3, detectability: 4,
    );
    expect(risk.riskPriorityNumber, 60);
  });

  test('configuration transactions commit atomically and reject stale writers', () {
    final store = KingAtomicConfigStore<String>('v1');
    final first = store.begin()..stage('v2');
    final stale = store.begin()..stage('v3');
    expect(first.commit(validate: (value) => value.startsWith('v')), isTrue);
    expect(store.current, 'v2');
    expect(stale.commit(validate: (_) => true), isFalse);
    expect(store.current, 'v2');
    final invalid = store.begin()..stage('');
    expect(invalid.commit(validate: (value) => value.isNotEmpty), isFalse);
    expect(store.current, 'v2');
  });

  test('nullable configuration transactions can commit a staged null value', () {
    final store = KingAtomicConfigStore<String?>('configured');
    final transaction = store.begin()..stage(null);
    expect(transaction.commit(validate: (_) => true), isTrue);
    expect(store.current, isNull);
    expect(store.revision, 1);
  });

  test('unknown battery and memory telemetry do not fabricate low-resource state', () {
    final budget = KingResourceBudget.calculate(
      processors: 4,
      memoryClassMb: 0,
      availableMemoryMb: 0,
      heapHeadroomMb: 0,
      batteryPercent: -1,
      thermalRestricted: false,
      metered: false,
    );
    expect(budget.allowBackgroundScan, isTrue);
    expect(budget.maxWorkers, 3);
    expect(budget.maxBatchSize, 64);
  });

  test('resource policy adapts to live system memory and process heap headroom', () {
    final systemPressure = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      availableMemoryMb: 96,
      heapHeadroomMb: 300,
      batteryPercent: 90,
      thermalRestricted: false,
      metered: false,
    );
    expect(systemPressure.maxWorkers, 1);
    expect(systemPressure.allowBackgroundScan, isTrue);
    expect(systemPressure.maxBatchSize, 8);
    final heapPressure = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      availableMemoryMb: 1024,
      heapHeadroomMb: 48,
      batteryPercent: 90,
      thermalRestricted: false,
      metered: false,
    );
    expect(heapPressure.maxWorkers, 1);
    expect(heapPressure.allowBackgroundScan, isFalse);
    final recovered = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      availableMemoryMb: 1024,
      heapHeadroomMb: 512,
      batteryPercent: 90,
      thermalRestricted: false,
      metered: false,
    );
    expect(recovered.maxWorkers, 3);
    expect(recovered.allowBackgroundScan, isTrue);
  });

  test('resource policy respects thermal, battery and metered constraints', () {
    final restricted = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      batteryPercent: 10,
      thermalRestricted: false,
      metered: false,
    );
    expect(restricted.allowBackgroundScan, isFalse);
    final metered = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      batteryPercent: 80,
      thermalRestricted: false,
      metered: true,
    );
    expect(metered.allowBackgroundScan, isFalse);
    final meteredOptIn = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      batteryPercent: 80,
      thermalRestricted: false,
      metered: true,
      userAllowedMeteredScan: true,
    );
    expect(meteredOptIn.allowBackgroundScan, isTrue);
    expect(meteredOptIn.maxWorkers, 3);
    final meteredThermal = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      batteryPercent: 80,
      thermalRestricted: true,
      metered: true,
      userAllowedMeteredScan: true,
    );
    expect(meteredThermal.allowBackgroundScan, isFalse);
    final normal = KingResourceBudget.calculate(
      processors: 8,
      memoryClassMb: 512,
      batteryPercent: 80,
      thermalRestricted: false,
      metered: false,
    );
    expect(normal.maxWorkers, 3);
    expect(normal.allowBackgroundScan, isTrue);
  });
}
