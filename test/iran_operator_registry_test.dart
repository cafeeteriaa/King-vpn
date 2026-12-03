import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/iran_operator_registry.dart';
import 'package:king_vpn/iran_resource_catalog.dart';

void main() {
  group('KING Iranian operator and ISP directory', () {
    test('restores the recovered and RIPE-enriched 32-entry provider directory', () {
      expect(KingIranOperatorRegistry.records, hasLength(32));
      expect(KingIranOperatorRegistry.records.map((item) => item.id).toSet(), hasLength(32));
      expect(KingIranOperatorRegistry.byId('mci')?.category, 'mobile_operator');
      expect(KingIranOperatorRegistry.byId('tci')?.category, 'fixed_operator');
      expect(KingIranOperatorRegistry.byId('arvancloud')?.category, 'cloud');
    });

    test('resource catalog exposes operator directory separately from feed URLs', () {
      expect(KingIranResourceCatalog.operatorCount, 32);
      expect(KingIranResourceCatalog.sources.length, isNot(26));
      expect(KingIranResourceCatalog.operators.map((item) => item.id),
          containsAll(['mci', 'irancell', 'rightel', 'tci', 'shatel', 'asiatech']));
    });

    test('parses Iranian RIPE LIR directory records and excludes foreign LIRs', () {
      const html = '''<a href="/membership/member-support/list-of-members/ir/sample-lir/">Sample &amp; Network Ltd</a><a href="/membership/member-support/list-of-members/de/foreign-lir/">Foreign LIR</a>''';
      final parsed = KingIranOperatorRegistry.parseRipeDirectory(html);
      expect(parsed, hasLength(1));
      expect(parsed.single.id, 'ripe_sample-lir');
      expect(parsed.single.name, 'Sample & Network Ltd');
      expect(parsed.single.verification, 'ripe_lir_directory');
    });

    test('RIPE directory refresh merges without deleting earlier records', () {
      final discovered = KingIranOperatorRegistry.parseRipeDirectory(
          '<a href="/membership/member-support/list-of-members/ir/new-lir/">New LIR</a>');
      expect(KingIranOperatorRegistry.mergeDiscovered(discovered), 1);
      expect(KingIranOperatorRegistry.byId('ripe_new-lir')?.name, 'New LIR');
      expect(KingIranOperatorRegistry.ripeMemberCount, 1);
      expect(KingIranOperatorRegistry.byId('mci'), isNotNull);
    });

    test('ASN registrant records merge into the same persistent registry', () {
      const holder = IranOperatorRecord(
        id: 'asn_12880',
        name: 'Iran Information Technology Company PJSC',
        aliases: ['AS12880'],
        category: 'asn_holder',
        verification: 'ripe_rdap_autnum',
        source: 'https://rdap.db.ripe.net/autnum/12880',
      );
      expect(KingIranOperatorRegistry.mergeDiscovered([holder]), 1);
      expect(KingIranOperatorRegistry.byId('asn_12880')?.aliases, contains('AS12880'));
      expect(KingIranOperatorRegistry.asnHolderRecordCount, 1);
    });

    test('partial discovery merges without deleting baseline records', () {
      const extra = IranOperatorRecord(
        id: 'future-provider',
        name: 'Future Provider',
        category: 'isp',
        source: 'test',
      );
      final merged = KingIranOperatorRegistry.merge([extra]);
      expect(merged, hasLength(35));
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
