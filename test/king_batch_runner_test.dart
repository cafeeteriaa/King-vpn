import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_batch_runner.dart';
void main() {
  group('Adaptive batches', () {
    test('processes the complete supplied iterable while changing batch size', () async {
      final seen = <int>[];
      final result = await KingAdaptiveBatchRunner.run<int, int>(
        items: List<int>.generate(75, (i) => i),
        initialBatchSize: 20,
        probe: (item) async { seen.add(item); return item * 2; },
        nextBatchSize: (previous, completed) => completed == 20 ? 30 : 25,
      );
      expect(seen, List<int>.generate(75, (i) => i));
      expect(result.map((item) => item.value).toList(), List<int>.generate(75, (i) => i * 2));
    });

    test('records failures and continues through the entire inventory', () async {
      final result = await KingAdaptiveBatchRunner.run<int, int>(
        items: List<int>.generate(45, (i) => i),
        initialBatchSize: 20,
        probe: (item) async { if (item == 7) throw StateError('probe failed'); return item; },
      );
      expect(result, hasLength(45));
      expect(result[7].succeeded, isFalse);
      expect(result.where((item) => item.succeeded), hasLength(44));
    });

    test('rejects an invalid batch size', () async {
      await expectLater(KingAdaptiveBatchRunner.run<int, int>(
        items: const [1], initialBatchSize: 0, probe: (item) async => item,
      ), throwsArgumentError);
    });
  });


}