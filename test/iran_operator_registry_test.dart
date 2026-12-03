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

    test('parses ISP-to-ASN records with source provenance and categories', () {
      const payload = '''{"isps":[
        {"id":"mci","category":"mobile","name_en":"Hamrah-e Aval (MCI)","asns":[197207,43358]},
        {"id":"ipm","category":"research","name_en":"IPM / IRANET","asns":[6736,34837]},
        {"id":"x","category":"fixed","name_en":"Example ISP","asns":["bad",123]}
      ]}''';
      final parsed = KingIranOperatorRegistry.parseIranIspRegistry(payload);
      expect(parsed, hasLength(3));
      expect(parsed.first.id, 'isp_mci');
      expect(parsed.first.category, 'mobile_operator');
      expect(parsed.first.aliases, ['AS197207', 'AS43358']);
      expect(parsed[1].category, 'research_network');
      expect(parsed.last.aliases, ['AS123']);
      final attributed = KingIranOperatorRegistry.parseIranIspRegistry(payload, source: 'https://example.test/isps.json');
      expect(attributed.first.source, 'https://example.test/isps.json');
      expect(KingIranOperatorRegistry.parseIranIspRegistry('{bad json'), isEmpty);
    });

    test('parses data-center facilities separately from ISP identities', () {
      const html = '''<a href="/iran/tehran/sample-dc/"><img alt="Sample DC" src="x"></a><a href="/iran/isfahan/another-site/">Another Site</a><a href="/iran/tehran/">Tehran</a>''';
      final parsed = KingIranOperatorRegistry.parseDataCenterMapDirectory(html);
      expect(parsed, hasLength(2));
      expect(parsed.first.category, 'datacenter_facility');
      expect(parsed.first.id, 'dcmap_tehran_sample-dc');
      expect(parsed.first.name, 'Sample DC');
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
