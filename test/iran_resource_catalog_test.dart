import 'package:flutter_test/flutter_test.dart';
import '../lib/iran_resource_catalog.dart';

void main() {
  group('Iran resource catalog parsing', () {
    test('parses literal domains and ignores geosite directives', () {
      final values = KingIranResourceCatalog.parseDomainFeed('''
# comment
nic.ir
domain:example.ir
full:service.example.com
include:category-bank-ir
geoip:ir
regexp:.*\\\\.ir
10.0.0.1
''');
      expect(values, containsAll(['nic.ir', 'example.ir', 'service.example.com']));
      expect(values, hasLength(3));
    });
    test('recognizes safe V2Fly include names including snapp', () {
      expect(KingIranResourceCatalog.parseCategoryIncludes('''
include:category-bank-ir
include:category-gov-ir
include:snapp
include:../escape
include:https://invalid.example
'''), containsAll(['category-bank-ir', 'category-gov-ir', 'snapp']));
      expect(KingIranResourceCatalog.parseCategoryIncludes('include:../escape'), isEmpty);
    });
    test('matches IPv4 addresses against published CIDR blocks', () {
      expect(KingIranResourceCatalog.isIpv4InCidr('2.176.1.1', '2.176.0.0/12'), isTrue);
      expect(KingIranResourceCatalog.isIpv4InCidr('2.192.1.1', '2.176.0.0/12'), isFalse);
      expect(KingIranResourceCatalog.isIpv4InCidr('2001:db8::1', '2.176.0.0/12'), isFalse);
    });
  });
}
