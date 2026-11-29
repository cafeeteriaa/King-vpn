import 'king_ai_language_policy.dart';

/// Deterministic, three-pass safety gate for owner-generated repository patches.
///
/// This is a static guardrail, not a substitute for semantic review or CI.
/// Passes are deliberately separated so a structural failure cannot be hidden
/// by a later warning-only review.
class KingAiPatchReviewFinding {
  const KingAiPatchReviewFinding({
    required this.pass,
    required this.code,
    required this.message,
    this.path,
    this.blocking = true,
  });

  final String pass;
  final String code;
  final String message;
  final String? path;
  final bool blocking;

  Map<String, Object?> toJson() => <String, Object?>{
        'pass': pass,
        'code': code,
        'message': message,
        if (path != null) 'path': path,
        'blocking': blocking,
      };
}

class KingAiPatchReviewResult {
  const KingAiPatchReviewResult({
    required this.findings,
    required this.completedPasses,
  });

  final List<KingAiPatchReviewFinding> findings;
  final List<String> completedPasses;

  bool get canSubmit => !findings.any((finding) => finding.blocking);
  int get blockingCount => findings.where((finding) => finding.blocking).length;
  int get warningCount => findings.where((finding) => !finding.blocking).length;

  Map<String, Object?> toJson() => <String, Object?>{
        'canSubmit': canSubmit,
        'blockingCount': blockingCount,
        'warningCount': warningCount,
        'completedPasses': completedPasses,
        'findings': findings.map((finding) => finding.toJson()).toList(),
      };
}

class KingAiPatchReview {
  KingAiPatchReview._();

  static const int maxChangedFiles = 18;
  static const int maxTotalContentChars = 180000;
  static const int maxSingleFileChars = 24000;

  static const Set<String> _protectedPaths = <String>{
    'lib/king_ai_owner_auth.dart',
    'lib/king_ai_console.dart',
    'lib/king_ai_background.dart',
    'lib/king_ai_ci_policy.dart',
    'lib/king_ai_research_policy.dart',
    'lib/king_ai_free_policy.dart',
    'lib/king_ai_change_pipeline.dart',
    'lib/king_command_safety.dart',
    'test/king_ai_change_pipeline_test.dart',
    'test/king_command_safety_test.dart',
    'test/test_source_guards.py',
    'test/king_ai_ci_policy_test.dart',
    'test/king_ai_research_policy_test.dart',
  };

  static final List<RegExp> _secretPatterns = <RegExp>[
    RegExp(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    RegExp(r'\bgh[pousr]_[A-Za-z0-9]{20,}\b'),
    RegExp(r'\bgithub_pat_[A-Za-z0-9_]{20,}\b'),
    RegExp(r'\bsk-[A-Za-z0-9_-]{20,}\b'),
    RegExp(r'\bAIza[0-9A-Za-z_-]{30,}\b'),
    RegExp(r'\bAKIA[0-9A-Z]{16}\b'),
    RegExp(r'\bxox[baprs]-[A-Za-z0-9-]{20,}\b'),
  ];

  static final List<RegExp> _insecureTlsPatterns = <RegExp>[
    RegExp(r'badCertificateCallback\s*='),
    RegExp(r'onBadCertificate\s*[:=]'),
    RegExp(r'allowBadCertificates\s*[:=]\s*true', caseSensitive: false),
    RegExp(r'trustAllCertificates\s*[:=]\s*true', caseSensitive: false),
    RegExp(r'SSL_VERIFYPEER\s*,\s*false', caseSensitive: false),
    RegExp(r'HostnameVerifier\s*\{\s*[^}]*true', caseSensitive: false),
  ];

  /// Runs three independent deterministic review passes over the complete
  /// proposed patch. Original source values must be pinned to the same base
  /// commit used to construct the proposal; empty originals mark new files.
  static KingAiPatchReviewResult runThreePasses({
    required Map<String, String> originalSources,
    required Map<String, String> proposedChanges,
  }) {
    final findings = <KingAiPatchReviewFinding>[];
    _structuralPass(originalSources, proposedChanges, findings);
    _securityPass(proposedChanges, findings);
    _regressionPass(proposedChanges, findings);
    return KingAiPatchReviewResult(
      findings: List<KingAiPatchReviewFinding>.unmodifiable(findings),
      completedPasses: const <String>[
        'structural-integrity',
        'security-and-secrets',
        'regression-and-test-coverage',
      ],
    );
  }

  static void _structuralPass(
    Map<String, String> originals,
    Map<String, String> changes,
    List<KingAiPatchReviewFinding> findings,
  ) {
    const pass = 'structural-integrity';
    if (changes.isEmpty) {
      findings.add(const KingAiPatchReviewFinding(
        pass: pass,
        code: 'empty-patch',
        message: 'No source changes were produced.',
      ));
      return;
    }
    if (changes.length > maxChangedFiles) {
      findings.add(const KingAiPatchReviewFinding(
        pass: pass,
        code: 'file-budget-exceeded',
        message: 'The patch exceeds the 18-file review budget.',
      ));
    }
    var total = 0;
    for (final entry in changes.entries) {
      final path = entry.key;
      final content = entry.value;
      if (!KingAiLanguagePolicy.isSafeRepositoryPath(path) ||
          _protectedPaths.contains(path)) {
        findings.add(KingAiPatchReviewFinding(
          pass: pass,
          code: 'unsafe-or-protected-path',
          message: 'The proposed path is unsupported or protected.',
          path: path,
        ));
      }
      if (!originals.containsKey(path)) {
        findings.add(KingAiPatchReviewFinding(
          pass: pass,
          code: 'source-not-pinned',
          message: 'No original source snapshot was supplied for this path.',
          path: path,
        ));
      }
      if (content.isEmpty || content.contains('\u0000')) {
        findings.add(KingAiPatchReviewFinding(
          pass: pass,
          code: 'empty-or-binary-content',
          message: 'The replacement is empty or contains a NUL byte.',
          path: path,
        ));
      }
      if (content.length > maxSingleFileChars) {
        findings.add(KingAiPatchReviewFinding(
          pass: pass,
          code: 'file-size-exceeded',
          message: 'The replacement exceeds the 24,000-character per-file limit.',
          path: path,
        ));
      }
      if (originals[path] == content) {
        findings.add(KingAiPatchReviewFinding(
          pass: pass,
          code: 'unchanged-file',
          message: 'The proposed file is identical to its pinned source.',
          path: path,
        ));
      }
      total += content.length;
    }
    if (total > maxTotalContentChars) {
      findings.add(const KingAiPatchReviewFinding(
        pass: pass,
        code: 'content-budget-exceeded',
        message: 'The combined patch exceeds the 180,000-character content budget.',
      ));
    }
  }

  static void _securityPass(
    Map<String, String> changes,
    List<KingAiPatchReviewFinding> findings,
  ) {
    const pass = 'security-and-secrets';
    for (final entry in changes.entries) {
      for (final pattern in _secretPatterns) {
        if (pattern.hasMatch(entry.value)) {
          findings.add(KingAiPatchReviewFinding(
            pass: pass,
            code: 'possible-credential',
            message: 'A credential-like value was detected; remove it and use secure runtime configuration.',
            path: entry.key,
          ));
          break;
        }
      }
      // Test fixtures may intentionally contain insecure snippets to prove
      // that this scanner catches them. They are not shipped runtime code.
      if (!entry.key.startsWith('test/')) {
        for (final pattern in _insecureTlsPatterns) {
          if (pattern.hasMatch(entry.value)) {
            findings.add(KingAiPatchReviewFinding(
              pass: pass,
              code: 'tls-verification-weakening',
              message: 'The patch appears to weaken TLS certificate or hostname verification.',
              path: entry.key,
            ));
            break;
          }
        }
      }
    }
  }

  static void _regressionPass(
    Map<String, String> changes,
    List<KingAiPatchReviewFinding> findings,
  ) {
    const pass = 'regression-and-test-coverage';
    final changedCode = changes.keys.any((path) =>
        path.startsWith('lib/') ||
        path.startsWith('android/') ||
        path.startsWith('android_src/') ||
        path.startsWith('native/') ||
        path.startsWith('rust/') ||
        path.startsWith('cpp/'));
    final changedTests = changes.keys.any((path) =>
        path.startsWith('test/') ||
        path.startsWith('android/src/test/') ||
        path.startsWith('android/src/androidTest/'));
    if (changedCode && !changedTests) {
      findings.add(const KingAiPatchReviewFinding(
        pass: pass,
        code: 'missing-regression-tests',
        message: 'Implementation files changed without a corresponding test-file change. Add regression tests before a review PR can be created.',
        blocking: true,
      ));
    }
    for (final entry in changes.entries) {
      if (KingAiLanguagePolicy.requiresPrivilegedReview(entry.key)) {
        findings.add(KingAiPatchReviewFinding(
          pass: pass,
          code: 'privileged-review-required',
          message: 'This file requires elevated human/owner review and language-specific CI validation.',
          path: entry.key,
          blocking: false,
        ));
      }
    }
  }
}
