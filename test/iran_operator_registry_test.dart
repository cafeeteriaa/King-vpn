import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/iran_operator_registry.dart';
import 'package:king_vpn/iran_resource_catalog.dart';

void main() {
  group('KING Iranian operator and ISP directory', () {
    test('restores the previously inventoried 26 independent organizations', () {
      expect(KingIranOperatorRegistry.records, hasLength(26));
      expect(KingIranOperatorRegistry.records.map((item) => item.id).toSet(), hasLength(26));
      expect(KingIranOperatorRegistry.byId('mci')?.category, 'mobile_operator');
      expect(KingIranOperatorRegistry.byId('tci')?.category, 'fixed_operator');
      expect(KingIranOperatorRegistry.byId('arvancloud')?.category, 'cloud');
    });

    test('resource catalog exposes operator directory separately from feed URLs', () {
      expect(KingIranResourceCatalog.operatorCount, 26);
      expect(KingIranResourceCatalog.sources.length, isNot(26));
      expect(KingIranResourceCatalog.operators.map((item) => item.id),
          containsAll(['mci', 'irancell', 'rightel', 'tci', 'shatel', 'asiatech']));
    });

    test('partial discovery merges without deleting baseline records', () {
      const extra = IranOperatorRecord(
        id: 'future-provider',
        name: 'Future Provider',
        category: 'isp',
        source: 'test',
      );
      final merged = KingIranOperatorRegistry.merge([extra]);
      expect(merged, hasLength(27));
      expect(merged.map((item) => item.id), contains('mci'));
      expect(merged.map((item) => item.id), contains('future-provider'));
    });

    test('does not fabricate ASN or CIDR metadata for unverified entries', () {
      for (final item in KingIranOperatorRegistry.records) {
        expect(item.verification, 'identity_catalogued_network_data_unverified');
      }
    });
  });
}
