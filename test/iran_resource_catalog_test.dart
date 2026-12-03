import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/iran_resource_catalog.dart';

void main() {
  group('KING Iranian resource bank', () {
    test('registers independent Iranian domain, DNS, IPv4, IPv6 and RIPE feeds', () {
      expect(KingIranResourceCatalog.sources.keys, containsAll(const [
        'iran-hosted-domains',
        'v2fly-category-ir',
        'iran-domain-ip-domains',
        'iran-ip-ranges',
        'iran-ipv4-ripe-derived',
        'iran-ipv6-ripe-derived',
        'iran-ipv4-xylem',
        'iran-ipv6-xylem',
        'iran-ipv4-daily-ripe',
        'iran-ip-ranges-arastu',
        'ripe-country-resource-list',
        'ripe-iran-lir-directory',
        'ir-resolvers',
        'public-dns-info-iran',
        'showdns-iran-resolvers',
        'aleiwa-iran-resolvers',
        'iran-ipv4-registered-kaajoosh',
        'iran-ipv6-registered-kaajoosh',
        'iran-ipv4-routed-kaajoosh',
        'iran-ipv6-routed-kaajoosh',
        'iran-ipv4-cidr-mk990',
        'iran-ipv4-javid-mask',
        'iran-ipv4-ipverse',
        'iran-ipv6-ipverse',
        'iran-isp-asn-registry',
        'datacentermap-iran-directory',
      ]));
      expect(KingIranResourceCatalog.sources.length, greaterThanOrEqualTo(29));
      expect(KingIranResourceCatalog.officialRegistryPages.keys,
          containsAll([
            'cra-regulator','national-business-licenses','national-license-verification',
            'ssaa-registry-authority','company-registration-office',
            'company-registration-system','legal-entities-national-id',
            'official-gazette','iranian-guilds',
          ]));
      expect(KingIranResourceCatalog.officialRegistryPages['national-business-licenses']!['url'],
          'https://mojavez.ir/search');
      expect(KingIranResourceCatalog.refreshInterval, const Duration(hours: 6));
      expect(KingIranResourceCatalog.discoveryInterval, const Duration(days: 1));
      expect(KingIranResourceCatalog.asns, isA<Set<String>>());
      expect(KingIranResourceCatalog.organizationCount, greaterThanOrEqualTo(32));
    });

    test('parses ASN values from RIPE country-resource-list schema', () {
      const payload = '''{"data":{"resources":{"asn":["1756","AS12880","not-an-asn","219544"]}}}''';
      expect(KingIranResourceCatalog.parseRipeAsnResourceList(payload), {'AS1756', 'AS12880', 'AS219544'});
      expect(KingIranResourceCatalog.parseRipeAsnResourceList('{bad json'), isEmpty);
    });

    test('extracts registrant organization name from RIPE RDAP aut-num records', () {
      const payload = '''{
        "entities": [
          {"roles":["technical"],"vcardArray":["vcard",[["fn",{},"text","Network Engineer"],["kind",{},"text","individual"]]]},
          {"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Iran Information Technology Company PJSC"],["kind",{},"text","org"]]]}
        ]
      }''';
      expect(KingIranResourceCatalog.parseRipeAsnHolder(payload),
          'Iran Information Technology Company PJSC');
      expect(KingIranResourceCatalog.parseRipeAsnHolder('{bad json'), isNull);
    });

    test('classifies only recognizable public resource feed paths', () {
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('data/iran_ipv4.txt'), 'networks');
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('data/iran-ip.txt'), 'networks');
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('data/iran-ip.json'), isNull);
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('lists/ir.ipv6.txt'), 'ipv6Networks');
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('data/iran-domains.txt'), 'domains');
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('dns/ir-resolvers.txt'), 'resolvers');
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('data/isps.json'), 'ispRegistry');
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('README.md'), isNull);
      expect(KingIranResourceCatalog.classifyDiscoveredFeedPath('random.bin'), isNull);
    });

    test('extracts valid public DNS resolver IPs from HTML table rows only', () {
      const html = '''<table><tr><td>2.189.1.1</td><td>AS49666</td><td>valid</td></tr>
      <tr><td>217.218.127.127</td><td>AS12880</td><td>valid</td></tr>
      <tr><td>not-an-ip</td><td>invalid</td></tr></table><footer>1.1.1.1</footer>''';
      expect(KingIranResourceCatalog.parseResolverDirectoryFeed(html),
          {'2.189.1.1', '217.218.127.127'});
    });

    test('parses IPv4 CIDRs from line and comma-separated feeds', () {
      final result = KingIranResourceCatalog.parseCidrFeed('''
# generated list
2.57.3.0/24
2.144.0.0/14, 5.1.43.0/24
2001:db8::/32
not-a-prefix
''');
      expect(result, containsAll(['2.57.3.0/24', '2.144.0.0/14', '5.1.43.0/24']));
      expect(result, hasLength(3));
    });

    test('parses IPv6 CIDRs without mixing them into IPv4 inventory', () {
      final result = KingIranResourceCatalog.parseCidrFeed('''
# IPv6 inventory
2001:678:b0::/46
2001:14e8::/32
192.0.2.0/24
2001:db8::/129
''', ipv6: true);
      expect(result, containsAll(['2001:678:b0::/46', '2001:14e8::/32']));
      expect(result, hasLength(2));
    });

    test('rejects malformed CIDRs and preserves exact deduplication', () {
      final result = KingIranResourceCatalog.parseCidrFeed('''
10.0.0.0/8
10.0.0.0/8
300.1.1.0/24
192.0.2.0/33
192.0.2.1
''');
      expect(result, {'10.0.0.0/8'});
    });
  });
}
