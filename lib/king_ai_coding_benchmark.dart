import 'dart:convert';

class KingAiCodingBenchmarkCase {
  const KingAiCodingBenchmarkCase({
    required this.id,
    required this.language,
    required this.prompt,
    required this.expectedPath,
    required this.requiredFragments,
  });

  final String id;
  final String language;
  final String prompt;
  final String expectedPath;
  final List<String> requiredFragments;
}

class KingAiCodingBenchmarkCaseResult {
  const KingAiCodingBenchmarkCaseResult({
    required this.id,
    required this.language,
    required this.passed,
    required this.elapsedMs,
    required this.schemaValid,
    required this.missingFragments,
    this.outputChars = 0,
    this.error,
  });

  final String id;
  final String language;
  final bool passed;
  final int elapsedMs;
  final bool schemaValid;
  final List<String> missingFragments;
  final int outputChars;
  final String? error;

  Map<String, Object?> toJson() => <String, Object?>{
        'id': id,
        'language': language,
        'passed': passed,
        'elapsedMs': elapsedMs,
        'schemaValid': schemaValid,
        'missingFragments': missingFragments,
        'outputChars': outputChars,
        if (error != null) 'error': error,
      };
}

/// Small, repeatable on-device instruction-following benchmark.
///
/// It checks structured multi-language code-generation output. It does NOT
/// compile or execute generated code and must never be presented as a code
/// correctness, security, or Claude-parity benchmark.
class KingAiCodingBenchmark {
  KingAiCodingBenchmark._();

  static const String version = 'mobile-coding-baseline-v1';

  static const String systemPrompt = '''
You are participating in a deterministic software-engineering benchmark.
Return ONLY one valid JSON object with exactly this shape:
{"summary":"...","changes":[{"path":"...","content":"complete source file"}]}
No Markdown fences, no commentary outside JSON, no extra fields.
Implement the task completely in the requested language. Do not invent test
results or claim that code was compiled or executed.
''';

  static const List<KingAiCodingBenchmarkCase> cases =
      <KingAiCodingBenchmarkCase>[
    KingAiCodingBenchmarkCase(
      id: 'dart-positive-sum',
      language: 'Dart',
      expectedPath: 'lib/benchmark_positive_sum.dart',
      requiredFragments: <String>[
        'int sumPositive(',
        'for (',
        'total +=',
      ],
      prompt: 'Write a complete Dart source file at '
          'lib/benchmark_positive_sum.dart. Implement '
          'int sumPositive(Iterable<int> values) that returns the sum of only '
          'positive values, handles an empty iterable, and uses no packages. '
          'Return the required JSON schema.',
    ),
    KingAiCodingBenchmarkCase(
      id: 'kotlin-port-validation',
      language: 'Kotlin',
      expectedPath: 'android_src/BenchmarkPort.kt',
      requiredFragments: <String>[
        'fun normalizePort(',
        'in 1..65535',
        'null',
      ],
      prompt: 'Write a complete Kotlin source file at '
          'android_src/BenchmarkPort.kt. Implement '
          'fun normalizePort(raw: String?): Int? which trims and parses the '
          'input, returning the port only when it is in 1..65535; otherwise '
          'return null. Use Kotlin standard library only. Return JSON.',
    ),
    KingAiCodingBenchmarkCase(
      id: 'python-positive-int-cli',
      language: 'Python',
      expectedPath: 'tools/benchmark_positive_int.py',
      requiredFragments: <String>[
        'def parse_positive_int(',
        'argparse.ArgumentParser',
        'if __name__ == "__main__":',
      ],
      prompt: 'Write a complete Python 3 source file at '
          'tools/benchmark_positive_int.py. Implement '
          'parse_positive_int(value: str) that returns a positive integer '
          'and raises ValueError for zero, negative, or non-integer input. '
          'Add a small argparse CLI using argparse.ArgumentParser and a '
          '__main__ guard. Standard library only. Return JSON.',
    ),
  ];

  static KingAiCodingBenchmarkCaseResult evaluate({
    required KingAiCodingBenchmarkCase benchmarkCase,
    required String output,
    required int elapsedMs,
  }) {
    try {
      final decoded = jsonDecode(output);
      if (decoded is! Map ||
          decoded['summary'] is! String ||
          decoded['changes'] is! List) {
        return KingAiCodingBenchmarkCaseResult(
          id: benchmarkCase.id,
          language: benchmarkCase.language,
          passed: false,
          elapsedMs: elapsedMs,
          schemaValid: false,
          missingFragments: benchmarkCase.requiredFragments,
          outputChars: output.length,
          error: 'invalid-output-schema',
        );
      }
      final matching = decoded['changes'].whereType<Map>().where(
            (entry) => entry['path'] == benchmarkCase.expectedPath,
          );
      if (matching.isEmpty || matching.first['content'] is! String) {
        return KingAiCodingBenchmarkCaseResult(
          id: benchmarkCase.id,
          language: benchmarkCase.language,
          passed: false,
          elapsedMs: elapsedMs,
          schemaValid: true,
          missingFragments: benchmarkCase.requiredFragments,
          outputChars: output.length,
          error: 'expected-file-missing',
        );
      }
      final content = matching.first['content'] as String;
      final missing = benchmarkCase.requiredFragments
          .where((fragment) => !content.contains(fragment))
          .toList(growable: false);
      return KingAiCodingBenchmarkCaseResult(
        id: benchmarkCase.id,
        language: benchmarkCase.language,
        passed: missing.isEmpty,
        elapsedMs: elapsedMs,
        schemaValid: true,
        missingFragments: missing,
        outputChars: output.length,
      );
    } catch (_) {
      return KingAiCodingBenchmarkCaseResult(
        id: benchmarkCase.id,
        language: benchmarkCase.language,
        passed: false,
        elapsedMs: elapsedMs,
        schemaValid: false,
        missingFragments: benchmarkCase.requiredFragments,
        outputChars: output.length,
        error: 'invalid-json',
      );
    }
  }

  static Map<String, Object?> buildReport({
    required List<KingAiCodingBenchmarkCaseResult> results,
    required int totalElapsedMs,
    required String modelId,
    required int contextTokens,
  }) {
    final passed = results.where((result) => result.passed).length;
    return <String, Object?>{
      'benchmark': version,
      'modelId': modelId,
      'contextTokens': contextTokens,
      'generatedAt': DateTime.now().toUtc().toIso8601String(),
      'totalCases': results.length,
      'passedCases': passed,
      'failedCases': results.length - passed,
      'passRate': results.isEmpty ? 0.0 : passed / results.length,
      'totalElapsedMs': totalElapsedMs,
      'averageCaseElapsedMs':
          results.isEmpty ? 0 : totalElapsedMs ~/ results.length,
      'executionVerified': false,
      'benchmarkScope':
          'JSON schema and required-fragment adherence only; generated code was not compiled or executed.',
      'results': results.map((result) => result.toJson()).toList(),
    };
  }
}
