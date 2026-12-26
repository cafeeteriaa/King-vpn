import 'package:flutter_test/flutter_test.dart';
import '../lib/king_transport_capabilities.dart';

void main() {
  group('KING transport capability inventory audit', () {
    test('reports the complete source inventory without inventing entries', () {
      final snapshot = kingTransportCapabilityAuditSnapshot();
      expect(snapshot['schemaVersion'], 1);
      expect(snapshot['entryCount'], kingTransportCapabilities.length);
      expect(snapshot['entryCount'], greaterThan(0));
      expect(snapshot['uniqueIdCount'], greaterThan(0));
      expect(snapshot['duplicateIds'], isA<List<String>>());
      expect(snapshot['aliasCollisions'], isA<List<String>>());
      expect(snapshot['malformedIds'], isA<List<String>>());
      expect(snapshot['malformedAliases'], isA<List<String>>());
      expect(snapshot['duplicateAliases'], isA<List<String>>());
      expect(snapshot['layerCounts'], isA<Map<String, int>>());
      expect(snapshot['stateCounts'], isA<Map<String, int>>());
      expect(snapshot['aliasCount'], isA<int>());
      expect(
        (snapshot['layerCounts'] as Map<String, int>)
            .values.fold<int>(0, (sum, count) => sum + count),
        snapshot['entryCount'],
      );
      expect(
        (snapshot['stateCounts'] as Map<String, int>)
            .values.fold<int>(0, (sum, count) => sum + count),
        snapshot['entryCount'],
      );
      expect(
        snapshot['uniqueIdCount'],
        lessThanOrEqualTo(snapshot['entryCount']),
      );
      expect(
        snapshot['integrityStatus'],
        anyOf('STRUCTURALLY_UNIQUE', 'COLLISIONS_FOUND'),
      );
    });

    test('returns immutable aggregate and nested snapshots', () {
      final snapshot = kingTransportCapabilityAuditSnapshot();
      expect(
        () => (snapshot['layerCounts'] as Map<String, int>)['tamper'] = 1,
        throwsUnsupportedError,
      );
      expect(
        () => (snapshot['stateCounts'] as Map<String, int>)['tamper'] = 1,
        throwsUnsupportedError,
      );
      expect(
        () => (snapshot['duplicateIds'] as List<String>).add('tamper'),
        throwsUnsupportedError,
      );
      expect(
        () => (snapshot['malformedAliases'] as List<String>).add('tamper'),
        throwsUnsupportedError,
      );
      expect(
        () => (snapshot['duplicateAliases'] as List<String>).add('tamper'),
        throwsUnsupportedError,
      );
      expect(
        () => snapshot['entryCount'] = -1,
        throwsUnsupportedError,
      );
    });

    test('catalog lookup and audit use the same canonical source entries', () {
      for (final item in kingTransportCapabilities) {
        expect(kingTransportCapabilityById(item.id), same(item));
      }
    });
  });
}
