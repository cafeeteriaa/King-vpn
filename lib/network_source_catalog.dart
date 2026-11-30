part of 'main.dart';

// NETWORK SOURCE CATALOG =====================================================
// Passive metadata and measurement-source inventory for KING VPN.
// This catalog deliberately contains no source-count or record-count ceiling.
// Source-specific adapters must follow pagination/continuation tokens until
// the provider reports completion, preserve all distinct records, and retain
// provenance. This catalog does not itself launch network probes.

enum KingSourceScope { iran, global }

enum KingSourceAccess {
  publicApi,
  publicDataset,
  publicCatalog,
  credentialsRequired,
}

class KingNetworkSource {
  final String id;
  final String name;
  final String uriTemplate;
  final KingSourceScope scope;
  final KingSourceAccess access;
  final Set<String> dataKinds;
  final String notes;

  const KingNetworkSource({
    required this.id,
    required this.name,
    required this.uriTemplate,
    required this.scope,
    required this.access,
    required this.dataKinds,
    required this.notes,
  });

  Uri resolve({String countryCode = 'IR', String? asn}) {
    return Uri.parse(uriTemplate
        .replaceAll('{country}', Uri.encodeComponent(countryCode))
        .replaceAll('{asn}', Uri.encodeComponent(asn ?? '')));
  }
}

// Iran: country/network registries and independent routing-data views.
// These are discovery sources, not a hard-coded list of Iranian operators.
const List<KingNetworkSource> kingIranNetworkSources = [
  KingNetworkSource(
    id: 'ir-ripestat-country-resources',
    name: 'RIPEstat Country Resource List — Iran',
    uriTemplate: 'https://stat.ripe.net/data/country-resource-list/data.json?resource={country}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'ipv4-allocation', 'ipv6-allocation'},
    notes: 'Country-level registry resource inventory.',
  ),
  KingNetworkSource(
    id: 'ir-ripestat-country-asns',
    name: 'RIPEstat Country ASNs — Iran',
    uriTemplate: 'https://stat.ripe.net/data/country-asns/data.json?resource={country}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'network-identity'},
    notes: 'ASN discovery; consume the complete returned collection.',
  ),
  KingNetworkSource(
    id: 'ir-bgpview-asns',
    name: 'BGPView Country ASNs — Iran',
    uriTemplate: 'https://api.bgpview.io/country/{country}/asns',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'network-identity'},
    notes: 'Independent country-to-ASN data view.',
  ),
  KingNetworkSource(
    id: 'ir-bgpview-ipv4',
    name: 'BGPView Country IPv4 — Iran',
    uriTemplate: 'https://api.bgpview.io/country/{country}/ipv4',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'ipv4', 'routing-metadata'},
    notes: 'Country IPv4 routing inventory.',
  ),
  KingNetworkSource(
    id: 'ir-bgpview-ipv6',
    name: 'BGPView Country IPv6 — Iran',
    uriTemplate: 'https://api.bgpview.io/country/{country}/ipv6',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'ipv6', 'routing-metadata'},
    notes: 'Country IPv6 routing inventory.',
  ),
  KingNetworkSource(
    id: 'ir-peer-as',
    name: 'PEER.AS Iran Network Directory',
    uriTemplate: 'https://peer.as/networks/{country}?lang=en',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'network-identity', 'routing-metadata'},
    notes: 'Independent directory view; parser must handle all pages.',
  ),
  KingNetworkSource(
    id: 'ir-asnbase',
    name: 'ASNBase Iran Network Inventory',
    uriTemplate: 'https://asnbase.com/countries/{country}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'network-classification', 'routing-metadata'},
    notes: 'Network classification and routing summary.',
  ),
  KingNetworkSource(
    id: 'ir-ipctl',
    name: 'ipctl Iran ASN and Address Inventory',
    uriTemplate: 'https://ipctl.io/country/{country}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'ipv4', 'ipv6', 'routing-metadata'},
    notes: 'Independent registry-derived inventory.',
  ),
  KingNetworkSource(
    id: 'ir-bgp-tools',
    name: 'BGP.tools Iran Network View',
    uriTemplate: 'https://bgp.tools/country/{country}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'routing-metadata'},
    notes: 'Independent BGP observation view.',
  ),
  KingNetworkSource(
    id: 'ir-ripestat-announced-prefixes-by-asn',
    name: 'RIPEstat Announced Prefixes by ASN',
    uriTemplate: 'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'routing-metadata', 'ipv4', 'ipv6'},
    notes: 'Resolve once for every discovered Iranian ASN; retain IPv4 and IPv6.',
  ),
  KingNetworkSource(
    id: 'ir-bgpview-prefixes-by-asn',
    name: 'BGPView Prefixes by ASN',
    uriTemplate: 'https://api.bgpview.io/asn/{asn}/prefixes',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'routing-metadata', 'ipv4', 'ipv6'},
    notes: 'Independent per-ASN prefix view; do not truncate returned records.',
  ),
];

// Global: all five Regional Internet Registries, routing, peering, DNS,
// domain and measurement datasets. Authentication requirements are explicit.
const List<KingNetworkSource> kingGlobalNetworkSources = [
  KingNetworkSource(
    id: 'rir-afrinic-delegated',
    name: 'AFRINIC Delegated Statistics',
    uriTemplate: 'https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'rir-allocation', 'asn', 'ipv4', 'ipv6'},
    notes: 'Full delegated-statistics dataset.',
  ),
  KingNetworkSource(
    id: 'rir-apnic-delegated',
    name: 'APNIC Delegated Statistics',
    uriTemplate: 'https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'rir-allocation', 'asn', 'ipv4', 'ipv6'},
    notes: 'Full delegated-statistics dataset.',
  ),
  KingNetworkSource(
    id: 'rir-arin-delegated',
    name: 'ARIN Delegated Statistics',
    uriTemplate: 'https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'rir-allocation', 'asn', 'ipv4', 'ipv6'},
    notes: 'Full delegated-statistics dataset.',
  ),
  KingNetworkSource(
    id: 'rir-lacnic-delegated',
    name: 'LACNIC Delegated Statistics',
    uriTemplate: 'https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'rir-allocation', 'asn', 'ipv4', 'ipv6'},
    notes: 'Full delegated-statistics dataset.',
  ),
  KingNetworkSource(
    id: 'rir-ripencc-delegated',
    name: 'RIPE NCC Delegated Statistics',
    uriTemplate: 'https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'rir-allocation', 'asn', 'ipv4', 'ipv6'},
    notes: 'Full delegated-statistics dataset.',
  ),
  KingNetworkSource(
    id: 'iana-ipv4-registry',
    name: 'IANA IPv4 Address Space Registry',
    uriTemplate: 'https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'ipv4', 'rir-allocation'},
    notes: 'Global allocation reference.',
  ),
  KingNetworkSource(
    id: 'iana-ipv6-registry',
    name: 'IANA IPv6 Address Space Registry',
    uriTemplate: 'https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.csv',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'ipv6', 'rir-allocation'},
    notes: 'Global allocation reference.',
  ),
  KingNetworkSource(
    id: 'ripestat-global',
    name: 'RIPEstat Data API',
    uriTemplate: 'https://stat.ripe.net/data/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'routing-metadata', 'rir-allocation', 'measurement'},
    notes: 'Multiple independent datasets and query endpoints.',
  ),
  KingNetworkSource(
    id: 'ripe-ris',
    name: 'RIPE Routing Information Service',
    uriTemplate: 'https://data.ris.ripe.net/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'bgp', 'as-path', 'routing-metadata'},
    notes: 'Global route-collector observations.',
  ),
  KingNetworkSource(
    id: 'routeviews',
    name: 'RouteViews',
    uriTemplate: 'https://www.routeviews.org/routeviews/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'bgp', 'as-path', 'routing-metadata'},
    notes: 'Independent global route-collector observations.',
  ),
  KingNetworkSource(
    id: 'bgpview-global',
    name: 'BGPView API',
    uriTemplate: 'https://api.bgpview.io/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'bgp', 'routing-metadata'},
    notes: 'ASN, prefix, peer and routing lookups.',
  ),
  KingNetworkSource(
    id: 'bgp-tools-global',
    name: 'BGP.tools',
    uriTemplate: 'https://bgp.tools/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'bgp', 'routing-metadata'},
    notes: 'Independent BGP observation and network directory.',
  ),
  KingNetworkSource(
    id: 'peeringdb',
    name: 'PeeringDB API',
    uriTemplate: 'https://www.peeringdb.com/api/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'network-identity', 'ixp', 'peering'},
    notes: 'Network, facility, exchange and peering metadata.',
  ),
  KingNetworkSource(
    id: 'caida-asrank',
    name: 'CAIDA AS Rank',
    uriTemplate: 'https://asrank.caida.org/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'network-identity', 'as-relationship'},
    notes: 'AS ranking and interconnection metadata.',
  ),
  KingNetworkSource(
    id: 'rpki-routinator',
    name: 'RPKI Validator Ecosystem',
    uriTemplate: 'https://rpki-client.org/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'rpki', 'route-origin-validation'},
    notes: 'Route-origin authorization and validation metadata.',
  ),
  KingNetworkSource(
    id: 'iana-root-zone',
    name: 'IANA Root Zone Database',
    uriTemplate: 'https://www.iana.org/domains/root/db',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'tld', 'domain'},
    notes: 'Authoritative top-level-domain registry.',
  ),
  KingNetworkSource(
    id: 'iana-tld-list',
    name: 'IANA TLD List',
    uriTemplate: 'https://data.iana.org/TLD/tlds-alpha-by-domain.txt',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'tld', 'domain'},
    notes: 'Machine-readable top-level-domain inventory.',
  ),
  KingNetworkSource(
    id: 'public-suffix-list',
    name: 'Public Suffix List',
    uriTemplate: 'https://publicsuffix.org/list/public_suffix_list.dat',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'domain', 'suffix'},
    notes: 'Domain-boundary metadata; not a host discovery feed.',
  ),
  KingNetworkSource(
    id: 'certificate-transparency-crtsh',
    name: 'Certificate Transparency — crt.sh',
    uriTemplate: 'https://crt.sh/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'domain', 'hostname', 'tls-certificate', 'sni'},
    notes: 'Certificate-derived hostname discovery; use query and pagination adapters.',
  ),
  KingNetworkSource(
    id: 'commoncrawl',
    name: 'Common Crawl Index',
    uriTemplate: 'https://index.commoncrawl.org/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'domain', 'hostname', 'web-metadata'},
    notes: 'Published web crawl indexes.',
  ),
  KingNetworkSource(
    id: 'ripe-atlas',
    name: 'RIPE Atlas Public Measurements',
    uriTemplate: 'https://atlas.ripe.net/api/v2/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'dns-measurement', 'tls-measurement', 'reachability', 'latency'},
    notes: 'Public measurement results; custom measurements use account credits.',
  ),
  KingNetworkSource(
    id: 'measurement-lab',
    name: 'Measurement Lab',
    uriTemplate: 'https://www.measurementlab.net/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'latency', 'throughput', 'network-measurement'},
    notes: 'Published network measurement datasets.',
  ),
  KingNetworkSource(
    id: 'ooni',
    name: 'OONI Explorer and API',
    uriTemplate: 'https://api.ooni.io/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'dns-measurement', 'reachability', 'blocking-measurement'},
    notes: 'Published network measurement observations.',
  ),
  KingNetworkSource(
    id: 'dnsdb',
    name: 'Farsight DNSDB',
    uriTemplate: 'https://www.dnsdb.info/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.credentialsRequired,
    dataKinds: {'dns', 'hostname', 'historical-dns'},
    notes: 'Credentialed service; only use with a configured subscription.',
  ),
  KingNetworkSource(
    id: 'openintel',
    name: 'OpenINTEL',
    uriTemplate: 'https://www.openintel.nl/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.credentialsRequired,
    dataKinds: {'dns', 'domain', 'historical-dns'},
    notes: 'Research dataset; access depends on its data-access terms.',
  ),
];

List<KingNetworkSource> get kingAllNetworkSources => [
  ...kingIranNetworkSources,
  ...kingGlobalNetworkSources,
];

Uri kingIranAsnPrefixesUri(String asn) =>
    Uri.parse('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${Uri.encodeComponent(asn)}');

Uri kingIranBgpViewAsnPrefixesUri(String asn) =>
    Uri.parse('https://api.bgpview.io/asn/${Uri.encodeComponent(asn)}/prefixes');
