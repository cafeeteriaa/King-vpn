import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_coding_benchmark.dart';

void main() {
  group('KING AI coding benchmark evaluator', () {
    final dartCase = KingAiCodingBenchmark.cases.first;

    test('accepts a structurally valid Dart result with required fragments', () {
      const output = '{"summary":"implemented","changes":[{"path":'
          '"lib/benchmark_positive_sum.dart","content":'
          '"int sumPositive(Iterable<int> values) { int total = 0; '
          'for (final value in values) { if (value > 0) total += value; } '
          'return total; }"}]}';
      final result = KingAiCodingBenchmark.evaluate(
        benchmarkCase: dartCase,
        output: output,
        elapsedMs: 1200,
      );

      expect(result.passed, isTrue);
      expect(result.schemaValid, isTrue);
      expect(result.missingFragments, isEmpty);
      expect(result.elapsedMs, 1200);
    });

    test('rejects invalid JSON and missing required files', () {
      final invalid = KingAiCodingBenchmark.evaluate(
        benchmarkCase: dartCase,
        output: 'not json',
        elapsedMs: 10,
      );
      final missing = KingAiCodingBenchmark.evaluate(
        benchmarkCase: dartCase,
        output: jsonEncode({
          'summary': 'no file',
          'changes': [
            {'path': 'lib/other.dart', 'content': 'int value = 1;'}
          ],
        }),
        elapsedMs: 20,
      );

      expect(invalid.passed, isFalse);
      expect(invalid.error, 'invalid-json');
      expect(missing.passed, isFalse);
      expect(missing.error, 'expected-file-missing');
    });

    test('reports instruction adherence without claiming code execution', () {
      final result = KingAiCodingBenchmark.evaluate(
        benchmarkCase: dartCase,
        output: '{"summary":"partial","changes":[{"path":'
            '"lib/benchmark_positive_sum.dart","content":"int sumPositive()"}]}',
        elapsedMs: 50,
      );
      final report = KingAiCodingBenchmark.buildReport(
        results: [result],
        totalElapsedMs: 50,
        modelId: 'local-model',
        contextTokens: 4096,
      );

      expect(report['passRate'], 0.0);
      expect(report['contextTokens'], 4096);
      expect(report['executionVerified'], isFalse);
      expect(
        report['benchmarkScope'],
        contains('not compiled or executed'),
      );
    });

    test('covers Dart, Kotlin and Python benchmark tasks', () {
      expect(
        KingAiCodingBenchmark.cases.map((item) => item.language).toSet(),
        {'Dart', 'Kotlin', 'Python'},
      );
      expect(KingAiCodingBenchmark.cases.length, 3);
    });
  });
}
