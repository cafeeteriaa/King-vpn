import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_patch_review.dart';

void main() {
  group('KING AI three-pass patch review', () {
    test('completes all independent passes for a safe tested patch', () {
      final result = KingAiPatchReview.runThreePasses(
        originalSources: const {
          'lib/sample.dart': 'int oldValue() => 1;\n',
          'test/sample_test.dart': 'void main() {}\n',
        },
        proposedChanges: const {
          'lib/sample.dart': 'int newValue() => 2;\n',
          'test/sample_test.dart': 'void main() { test("new", () {}); }\n',
        },
      );

      expect(result.completedPasses, [
        'structural-integrity',
        'security-and-secrets',
        'regression-and-test-coverage',
      ]);
      expect(result.canSubmit, isTrue);
      expect(result.blockingCount, 0);
    });

    test('blocks changes outside the pinned source snapshot', () {
      final result = KingAiPatchReview.runThreePasses(
        originalSources: const {},
        proposedChanges: const {'lib/new_file.dart': 'void main() {}'},
      );

      expect(result.canSubmit, isFalse);
      expect(
        result.findings.any((finding) => finding.code == 'source-not-pinned'),
        isTrue,
      );
    });

    test('blocks embedded credentials and insecure TLS bypasses', () {
      final result = KingAiPatchReview.runThreePasses(
        originalSources: const {
          'lib/client.dart': 'class Client {}',
        },
        proposedChanges: const {
          'lib/client.dart':
              'const token = "ghp_' +
              'abcdefghijklmnopqrstuvwxyz123456";\n'
              'client.badCertificateCallback = (_, __, ___) => true;',
        },
      );

      expect(result.canSubmit, isFalse);
      expect(
        result.findings.any((finding) => finding.code == 'possible-credential'),
        isTrue,
      );
      expect(
        result.findings.any((finding) => finding.code == 'tls-verification-weakening'),
        isTrue,
      );
    });

    test('blocks implementation changes without a test-file change', () {
      final result = KingAiPatchReview.runThreePasses(
        originalSources: const {'lib/sample.dart': 'int value() => 1;'},
        proposedChanges: const {'lib/sample.dart': 'int value() => 2;'},
      );

      expect(result.canSubmit, isFalse);
      expect(result.blockingCount, 1);
      expect(
        result.findings.single.code,
        'missing-regression-tests',
      );
    });

    test('blocks protected trust-boundary files', () {
      final result = KingAiPatchReview.runThreePasses(
        originalSources: const {
          'lib/king_ai_free_policy.dart': 'bool allowed() => false;',
        },
        proposedChanges: const {
          'lib/king_ai_free_policy.dart': 'bool allowed() => true;',
        },
      );

      expect(result.canSubmit, isFalse);
      expect(
        result.findings.any((finding) => finding.code == 'unsafe-or-protected-path'),
        isTrue,
      );
    });
  });
}
