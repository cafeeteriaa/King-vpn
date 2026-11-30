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

  /// Registry/BGP/measurement feeds only seed discovery or provide context.
  /// None of them proves that a VPN tunnel can carry user traffic.
  bool get isTunnelTrafficEvidenceSource => false;

  /// Only explicit announced-prefix feeds may seed address-range traversal.
  bool get canSeedAddressRanges =>
      dataKinds.contains('announced-prefixes') ||
      dataKinds.contains('routed-prefixes');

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


/// A named Iranian network operator/provider. ASNs are discovery seeds only;
/// the live country registry and current BGP announcements are authoritative.
class KingIranProvider {
  final String asn;
  final String name;
  final String networkType;
  const KingIranProvider(this.asn, this.name, this.networkType);
}

/// Curated, named provider inventory. This is intentionally separate from
/// measurement feeds and includes mobile, fixed ISP, backbone and hosting
/// networks; it is not a claim that every network carries VPN traffic.
const List<KingIranProvider> kingIranProviderDirectory = [
  KingIranProvider('58224', 'Iran Telecommunication Company (TCI)', 'fixed-access/backbone'),
  KingIranProvider('197207', 'Mobile Communication Company of Iran (MCI)', 'mobile'),
  KingIranProvider('44244', 'Iran Cell Service and Communication Company (Irancell)', 'mobile'),
  KingIranProvider('57218', 'Rightel Communication Service Company', 'mobile'),
  KingIranProvider('50810', 'Mobin Net Communication Company', 'wireless/fixed-access'),
  KingIranProvider('31549', 'Aria Shatel / RASANA', 'fixed-access'),
  KingIranProvider('34369', 'Shatel Mobile', 'mobile'),
  KingIranProvider('43754', 'Asiatech Data Transmission', 'fixed-access'),
  KingIranProvider('42337', 'Respina Networks & Beyond', 'ISP/transit'),
  KingIranProvider('49100', 'Pishgaman Toseeh Ertebatat', 'fixed-access'),
  KingIranProvider('51695', 'Pishgaman', 'ISP'),
  KingIranProvider('39501', 'NedaGostarSaba / Parvaresh Dadeha', 'ISP'),
  KingIranProvider('16322', 'Pars Online', 'ISP'),
  KingIranProvider('25184', 'Afranet', 'ISP/transit'),
  KingIranProvider('24631', 'Fanava Telecom', 'fixed-access'),
  KingIranProvider('41881', 'Fanava', 'ISP'),
  KingIranProvider('49666', 'Telecommunication Infrastructure Company (TIC)', 'backbone'),
  KingIranProvider('12880', 'Iran Information Technology Company (ITC/DCI)', 'backbone'),
  KingIranProvider('6736', 'IRANET / IPM', 'backbone/research'),
  KingIranProvider('25124', 'DATAK', 'ISP'),
  KingIranProvider('51074', 'Gostareh Ertebatat-e Mabna', 'ISP'),
  KingIranProvider('39074', 'Sepanta Communication Development', 'ISP'),
  KingIranProvider('56548', 'Negin Ertebatate Ava', 'ISP'),
  KingIranProvider('206065', 'Fanap Telecom / FDI', 'fixed-access'),
  KingIranProvider('50749', 'Yaghoot Pars Asia', 'ISP'),
  KingIranProvider('59882', 'Persia System Kashan / ByteISP', 'ISP'),
  KingIranProvider('201150', 'Didehban Net', 'ISP'),
  KingIranProvider('39650', 'Atrin ICT', 'ISP'),
  KingIranProvider('47262', 'Hamara System Tabriz', 'ISP'),
  KingIranProvider('59573', 'Sari System Bandar Abbas', 'ISP'),
  KingIranProvider('48944', 'Khalij Fars Ettela Resan', 'ISP'),
  KingIranProvider('48359', 'Hesabgar Pardaz Gharb / Taknet', 'ISP'),
  KingIranProvider('60631', 'Parva System', 'ISP/hosting'),
  KingIranProvider('59441', 'Hostiran DC Network', 'hosting/datacenter'),
  KingIranProvider('48147', 'Amin IDC', 'hosting/datacenter'),
  KingIranProvider('49556', 'Webdade', 'hosting/datacenter'),
  KingIranProvider('202468', 'AbrArvan / ArvanCloud', 'cloud/CDN'),
  KingIranProvider('60423', 'Derak Cloud', 'cloud/CDN'),
  KingIranProvider('61173', 'Green Web Samaneh Novin', 'hosting/ISP'),
  KingIranProvider('48715', 'Sefroyek Pardaz Engineering', 'ISP/hosting'),
  KingIranProvider('202391', 'AfraRasa', 'fixed-access/ISP'),
  KingIranProvider('56503', 'Badr Rayan Jonoob', 'ISP'),
  KingIranProvider('44208', 'Farahoosh', 'ISP'),
  KingIranProvider('39074', 'Sepanta Communication Development', 'ISP'),
];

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
    name: 'RIPEstat Country ASNs — Iran (secondary discovery)',
    uriTemplate: 'https://stat.ripe.net/data/country-asns/data.json?resource={country}',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'network-identity'},
    notes: 'Secondary ASN discovery only; cross-check against the country resource list and routing observations because country-ASN results may be incomplete.',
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
    dataKinds: {'routing-metadata', 'ipv4', 'ipv6', 'announced-prefixes'},
    notes: 'Resolve for every discovered Iranian ASN; retain every announced prefix. This is routing evidence, not proof of endpoint service or tunnel traffic.',
  ),
  KingNetworkSource(
    id: 'ir-routable-asn-research',
    name: 'Routable Iranian ASNs — BGP ground-truth research',
    uriTemplate: 'https://github.com/mmbateni/routable_Iranian_ASNs',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'bgp', 'routing-metadata', 'announced-prefixes'},
    notes: 'Research workflow using RIPEstat and Team Cymru to discover and cross-check Iranian ASNs and announced prefixes. BGP visibility is not proof of endpoint service or VPN tunnel traffic.',
  ),
  KingNetworkSource(
    id: 'ir-inetintel-networks',
    name: 'Georgia Tech Internet Intelligence Lab — Iranian Networks',
    uriTemplate: 'https://inetintel.cc.gatech.edu/networks/iran',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'network-identity', 'isp-classification', 'country-connectivity'},
    notes: 'Research-maintained Iranian ASN inventory. Use as a secondary ASN seed and reconcile every entry against current BGP observations; it is not a list of working VPN endpoints.',
  ),
  KingNetworkSource(
    id: 'ir-internet-monitor',
    name: 'Iran Internet Monitor — ISP and domestic-service measurements',
    uriTemplate: 'https://github.com/Danialsamadi/iran-internet-monitor',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'isp-measurement', 'domestic-service-reachability', 'foreign-service-reachability', 'dns-measurement', 'country-connectivity'},
    notes: 'Published monitoring inventory for Iranian ISP gateways, DNS resolvers and domestic/foreign services. These are reachability test destinations, not proxy servers or proof of VPN tunnel traffic.',
  ),
  KingNetworkSource(
    id: 'ir-isoc-pulse-stable-prefixes',
    name: 'Internet Society Pulse — Iranian BGP route observations',
    uriTemplate: 'https://pulse.internetsociety.org/en/blog/2024/05/understanding-the-sudden-drop-in-ipv6-adoption-in-iran/',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'ipv6', 'announced-prefixes', 'routing-metadata'},
    notes: 'Published examples of Iranian-origin IPv6 routes and ASNs. Historical corroboration only; refresh current route state from RIPE RIS before scanning.',
  ),
  KingNetworkSource(
    id: 'ir-httpsmonitor-asn-inventory',
    name: 'HTTPS Monitor — Iran ASN and routed-prefix inventory',
    uriTemplate: 'https://httpsmonitor.com/asn/country/ir',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'ipv4', 'ipv6', 'announced-prefixes', 'routing-metadata'},
    notes: 'Independent current country ASN/routing index. Cross-check origin country and current RIPE RIS visibility; not endpoint or tunnel proof.',
  ),
  KingNetworkSource(
    id: 'ir-geomyip-provider-directory',
    name: 'GeoMyIP — Iranian Internet Provider Directory',
    uriTemplate: 'https://geomyip.com/providers/country/ir',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'network-identity', 'isp-classification', 'provider-directory'},
    notes: 'Directory lists 24 provider entries across 25 cities. Deduplicate organizations and ASNs; cross-check against RIPE registration and current BGP before using prefixes.',
  ),
  KingNetworkSource(
    id: 'ir-iranblock-measurements',
    name: 'IranBlock — inside-Iran network measurements',
    uriTemplate: 'https://iranblock.com/data',
    scope: KingSourceScope.iran,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'isp-measurement', 'domestic-service-reachability', 'country-connectivity', 'outage-signals'},
    notes: 'Aggregated OONI, RIPE Atlas, IODA and Cloudflare Radar measurements. Use for route confidence and domestic/global diagnosis, never as an endpoint inventory.',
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
    id: 'ipverse-as-ip-blocks',
    name: 'ipverse Active BGP Prefix Dataset',
    uriTemplate: 'https://github.com/ipverse/as-ip-blocks',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicDataset,
    dataKinds: {'asn', 'announced-prefixes', 'ipv4', 'ipv6'},
    notes: 'Daily refreshed ASN prefix inventory containing ASNs with active BGP announcements in the last 90 days; allocation-only records are not treated as active endpoints.',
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
    id: 'team-cymru-ip-to-asn',
    name: 'Team Cymru IP-to-ASN and BGP WHOIS',
    uriTemplate: 'https://www.team-cymru.com/ip-asn-mapping',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicCatalog,
    dataKinds: {'asn', 'network-identity', 'routing-metadata'},
    notes: 'Independent ASN attribution and routing lookup. Treat as corroborating metadata; it does not certify endpoint reachability.',
  ),
  KingNetworkSource(
    id: 'ripe-ris-prefixes',
    name: 'RIPE RIS Prefixes API',
    uriTemplate: 'https://stat.ripe.net/data/ris-prefixes/data.json?resource=AS{asn}',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'bgp', 'routing-metadata', 'announced-prefixes'},
    notes: 'Independent RIS view of originated/transited prefixes; reconcile origin and visibility before active probing.',
  ),
  KingNetworkSource(
    id: 'ripe-routing-status',
    name: 'RIPEstat Routing Status API',
    uriTemplate: 'https://stat.ripe.net/data/routing-status/data.json?resource={asn}',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'bgp', 'routing-metadata', 'route-visibility'},
    notes: 'Current and historical BGP route visibility; routing visibility is not endpoint or tunnel health.',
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
    id: 'ioda-public-api',
    name: 'IODA Public Connectivity Signals API',
    uriTemplate: 'https://api.ioda.inetintel.cc.gatech.edu/v2/',
    scope: KingSourceScope.global,
    access: KingSourceAccess.publicApi,
    dataKinds: {'asn', 'country-connectivity', 'bgp-visibility', 'active-probing', 'outage-signals'},
    notes: 'Independent country/ASN reachability context and outage signals. It does not expose a list of working VPN endpoints and must never be treated as tunnel-traffic proof.',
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

