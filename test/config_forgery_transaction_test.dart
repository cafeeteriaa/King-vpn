import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';

import '../lib/config_forgery_engine.dart';

void main() {
  group('KingConfigRuntimeTransaction', () {
    final source = <String, dynamic>{
      'outbounds': <dynamic>[
        <String, dynamic>{'tag': 'direct', 'protocol': 'freedom'},
      ],
    };
    final profile = KingConfigTransformationProfile(
      rootSections: <String, dynamic>{
        'log': <String, dynamic>{'loglevel': 'warning'},
      },
    );

    test('applies a validated config and returns a versioned rollback snapshot',
        () async {
      String? applied;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (serialized) async {
          applied = serialized;
          return true;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.runtimeApplied);
      expect(applied, isNotNull);
      expect(jsonDecode(applied!)['log']['loglevel'], 'warning');
      expect(result['rollbackConfig'], isA<String>());
      expect(
        result['rollbackFingerprint'],
        KingConfigRuntimeTransaction.fingerprint(
          result['rollbackConfig'] as String,
        ),
      );
      expect(source.containsKey('log'), isFalse);
      expect(
        result['detail'].toString(),
        contains('not yet VERIFIED'),
      );
    });

    test('serializes overlapping runtime mutations instead of interleaving callbacks',
        () async {
      final firstEntered = Completer<void>();
      final releaseFirst = Completer<bool>();
      final calls = <String>[];

      final first = KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (_) async {
          calls.add('first-start');
          firstEntered.complete();
          final accepted = await releaseFirst.future;
          calls.add('first-end');
          return accepted;
        },
      );
      await firstEntered.future;

      final secondEntered = Completer<void>();
      final second = KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (_) async {
          calls.add('second');
          secondEntered.complete();
          return true;
        },
      );

      await Future<void>.delayed(Duration.zero);
      expect(calls, ['first-start']);
      releaseFirst.complete(true);
      await first;
      await second;
      await secondEntered.future;
      expect(calls, ['first-start', 'first-end', 'second']);
    });

    test('restores the prior config when the candidate callback throws',
        () async {
      final calls = <String>[];
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (serialized) async {
          calls.add(serialized);
          if (calls.length == 1) {
            throw StateError(
              'candidate rejected vless://sensitive-id@edge.example:443?token=secret-token',
            );
          }
          return true;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rolledBack);
      expect(calls, hasLength(2));
      expect(jsonDecode(calls.last), equals(source));
      expect(result['applyError'], contains('candidate rejected'));
      expect(result['applyError'], contains('[CONFIG_REDACTED]'));
      expect(result['applyError'], isNot(contains('sensitive-id')));
      expect(result['applyError'], isNot(contains('secret-token')));
      expect(result['rollbackSucceeded'], isTrue);
    });

    test('reports rollback failure when restoration callback throws',
        () async {
      var calls = 0;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (_) async {
          calls++;
          if (calls == 1) return false;
          throw StateError('restore failed password=topsecret');
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rollbackFailed);
      expect(result['rollbackAttempted'], isTrue);
      expect(result['rollbackSucceeded'], isFalse);
      expect(result['rollbackError'], contains('restore failed'));
      expect(result['rollbackError'], isNot(contains('topsecret')));
      expect(result['rollbackError'], contains('[REDACTED]'));
    });

    test('reapplies the previous config when the core rejects the candidate',
        () async {
      final calls = <String>[];
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (serialized) async {
          calls.add(serialized);
          return calls.length > 1;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rolledBack);
      expect(calls, hasLength(2));
      expect(jsonDecode(calls.first)['log']['loglevel'], 'warning');
      expect(jsonDecode(calls.last), equals(source));
      expect(result['rollbackSucceeded'], isTrue);
    });

    test('refuses rollback when the active config fingerprint is stale',
        () async {
      var called = false;
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: jsonEncode(source),
        currentSerializedConfig: jsonEncode(<String, dynamic>{
          ...source,
          'log': <String, dynamic>{'loglevel': 'debug'},
        }),
        expectedCurrentFingerprint: 'stale-fingerprint',
        applyToRuntime: (_) async {
          called = true;
          return true;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.staleSource);
      expect(called, isFalse);
    });

    test('refuses rollback for structurally invalid snapshot before runtime call',
        () async {
      var called = false;
      final invalidSnapshot = jsonEncode(<String, dynamic>{
        'outbounds': <dynamic>['not-an-outbound'],
      });
      final current = jsonEncode(<String, dynamic>{
        ...source,
        'log': <String, dynamic>{'loglevel': 'debug'},
      });
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: invalidSnapshot,
        currentSerializedConfig: current,
        expectedCurrentFingerprint:
            KingConfigRuntimeTransaction.fingerprint(current),
        applyToRuntime: (_) async {
          called = true;
          return true;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rejected);
      expect(result['error'], isNot(contains('secret-api-key')));
      expect(called, isFalse);
      expect(result['detail'].toString(), contains('structurally invalid'));
    });

    test('refuses malformed rollback JSON before runtime call', () async {
      var called = false;
      final current = jsonEncode(source);
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: '{"api_key":"secret-api-key"',
        currentSerializedConfig: current,
        expectedCurrentFingerprint:
            KingConfigRuntimeTransaction.fingerprint(current),
        applyToRuntime: (_) async {
          called = true;
          return true;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rejected);
      expect(called, isFalse);
    });

    test('sanitizes secrets from explicit rollback callback errors', () async {
      final current = jsonEncode(source);
      // rollback() fingerprints its normalized JSON snapshot, not the caller's
      // arbitrary whitespace/indentation representation.
      final normalizedCurrent =
          KingConfigProfileTransformationEngine.roundTrip(current);
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: current,
        currentSerializedConfig: current,
        expectedCurrentFingerprint:
            KingConfigRuntimeTransaction.fingerprint(normalizedCurrent),
        applyToRuntime: (_) async {
          throw StateError('rollback failed api_key=secret-api-key');
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rollbackFailed);
      expect(result['error'], contains('rollback failed'));
      expect(result['error'], isNot(contains('secret-api-key')));
      expect(result['error'], contains('[REDACTED]'));
    });

    test('serializes rollback behind an in-flight apply transaction', () async {
      final currentConfig = KingConfigProfileTransformationEngine.roundTrip(
        jsonEncode(
          KingConfigProfileTransformationEngine.apply(source, profile),
        ),
      );
      final currentFingerprint =
          KingConfigRuntimeTransaction.fingerprint(currentConfig);
      final applyEntered = Completer<void>();
      final releaseApply = Completer<void>();
      final calls = <String>[];

      final applying = KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: profile,
        applyToRuntime: (_) async {
          calls.add('apply-start');
          applyEntered.complete();
          await releaseApply.future;
          calls.add('apply-end');
          return true;
        },
      );
      await applyEntered.future;

      final rollingBack = KingConfigRuntimeTransaction.rollback(
        rollbackConfig: jsonEncode(source),
        currentSerializedConfig: currentConfig,
        expectedCurrentFingerprint: currentFingerprint,
        applyToRuntime: (_) async {
          calls.add('rollback');
          return true;
        },
      );

      await Future<void>.delayed(Duration.zero);
      expect(calls, ['apply-start']);

      releaseApply.complete();
      await applying;
      final rollbackResult = await rollingBack;

      expect(rollbackResult['status'], KingConfigRuntimeTransaction.rolledBack);
      expect(calls, ['apply-start', 'apply-end', 'rollback']);
    });

    test('does not reload the core for a profile with no executable changes',
        () async {
      var called = false;
      final result = await KingConfigRuntimeTransaction.apply(
        sourceConfig: source,
        profile: const KingConfigTransformationProfile(),
        applyToRuntime: (_) async {
          called = true;
          return true;
        },
      );

      expect(result['status'], KingConfigRuntimeTransaction.rejected);
      expect(called, isFalse);
    });
  });
}
