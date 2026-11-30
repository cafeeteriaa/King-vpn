class KingBatchResult<T> {
  const KingBatchResult({required this.value, required this.succeeded, this.error});
  final T? value;
  final bool succeeded;
  final Object? error;
}

/// Serial, bounded batch helper. Scheduling authority remains with the caller
/// (the universal engine/capability scheduler), not this pure utility.
class KingAdaptiveBatchRunner {
  static Future<List<KingBatchResult<R>>> run<T, R>({
    required Iterable<T> items,
    required int initialBatchSize,
    required Future<R> Function(T item) probe,
    int Function(int previousBatchSize, int completedInBatch)? nextBatchSize,
  }) async {
    if (initialBatchSize <= 0) throw ArgumentError.value(initialBatchSize, 'initialBatchSize');
    final source = items.iterator;
    final results = <KingBatchResult<R>>[];
    var batchSize = initialBatchSize;
    var exhausted = false;
    while (!exhausted) {
      var completed = 0;
      for (var i = 0; i < batchSize; i++) {
        if (!source.moveNext()) { exhausted = true; break; }
        try {
          results.add(KingBatchResult<R>(value: await probe(source.current), succeeded: true));
        } catch (error) {
          results.add(KingBatchResult<R>(value: null, succeeded: false, error: error));
        }
        completed++;
      }
      if (nextBatchSize != null && completed > 0) {
        final next = nextBatchSize(batchSize, completed);
        if (next <= 0) throw ArgumentError.value(next, 'nextBatchSize');
        batchSize = next;
      }
    }
    return List<KingBatchResult<R>>.unmodifiable(results);
  }
}
