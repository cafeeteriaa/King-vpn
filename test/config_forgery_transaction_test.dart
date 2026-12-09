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
      expect(called, isFalse);
      expect(result['detail'].toString(), contains('structurally invalid'));
    });

    test('refuses malformed rollback JSON before runtime call', () async {
      var called = false;
      final current = jsonEncode(source);
      final result = await KingConfigRuntimeTransaction.rollback(
        rollbackConfig: '{broken-json',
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
