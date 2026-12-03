/// Persistent directory of Iranian network operators and RIPE LIR members.
///
/// The curated seed is kept separate from URL feeds. Dynamic RIPE entries are
/// additive: a partial directory response never deletes previously known LIRs.
class IranOperatorRecord {
  final String id;
  final String name;
  final List<String> aliases;
  final String category;
  final String verification;
  final String source;
  const IranOperatorRecord({
    required this.id,
    required this.name,
    this.aliases = const [],
    required this.category,
    this.verification = 'identity_catalogued_network_data_unverified',
    required this.source,
  });

  Map<String, Object?> toJson() => {
    'id': id, 'name': name, 'aliases': aliases, 'category': category,
    'verification': verification, 'source': source,
  };

  static IranOperatorRecord? fromJson(Object? value) {
    if (value is! Map) return null;
    final id = value['id']?.toString() ?? '';
    final name = value['name']?.toString() ?? '';
    final category = value['category']?.toString() ?? '';
    final source = value['source']?.toString() ?? '';
    if (id.isEmpty || name.isEmpty || category.isEmpty || source.isEmpty) return null;
    final rawAliases = value['aliases'];
    return IranOperatorRecord(
      id: id, name: name,
      aliases: rawAliases is List ? rawAliases.map((x) => x.toString()).toList() : const [],
      category: category,
      verification: value['verification']?.toString() ?? 'unverified',
      source: source,
    );
  }
}

class KingIranOperatorRegistry {
  KingIranOperatorRegistry._();

  static const String countryCode = 'IR';
  static const String sourceRipe = 'https://www.ripe.net/membership/member-support/list-of-members/ir/';
  static const String sourceIsoc = 'https://pulse.internetsociety.org/en/reports/IR/';
  static const String sourceIspRegistry = 'https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/data/isps.json';
  static final Map<String, IranOperatorRecord> _discovered = {};

  /// Recovered curated seed plus six additional sector members.
  /// This seed is not represented as the exhaustive list of Iranian ISPs.
  static const List<IranOperatorRecord> records = [
    IranOperatorRecord(id:'mci', name:'همراه اول', aliases:['MCI','Mobile Communication Company of Iran'], category:'mobile_operator', source:sourceIsoc),
    IranOperatorRecord(id:'irancell', name:'ایرانسل', aliases:['MTN Irancell','Iran Cell Service and Communication Company'], category:'mobile_operator', source:sourceIsoc),
    IranOperatorRecord(id:'rightel', name:'رایتل', aliases:['Rightel Communication Service Company'], category:'mobile_operator', source:sourceRipe),
    IranOperatorRecord(id:'tci', name:'شرکت مخابرات ایران', aliases:['TCI','Iran Telecommunication Company'], category:'fixed_operator', source:sourceRipe),
    IranOperatorRecord(id:'shatel', name:'شاتل', aliases:['Shatel','Aria Shatel PJSC'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'asiatech', name:'آسیاتک', aliases:['Asiatech','Asiatech Data Transmission Company'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'pishgaman', name:'پیشگامان', aliases:['Pishgaman'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'mobinnet', name:'مبین‌نت', aliases:['Mobinnet','Mobin Net Communication Company'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'parsonline', name:'پارس‌آنلاین', aliases:['ParsOnline'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'respina', name:'رسپینا', aliases:['Respina'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'fanava', name:'فناوا', aliases:['Fanava'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'afranet', name:'افرانت', aliases:['Afranet'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'ngs', name:'NGS', aliases:['NGS'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'datak', name:'دیتاک', aliases:['DATAK','Datak Company LLC'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'tic', name:'شرکت ارتباطات زیرساخت', aliases:['TIC','Telecommunication Infrastructure Company'], category:'infrastructure', source:sourceRipe),
    IranOperatorRecord(id:'itc', name:'شرکت فناوری اطلاعات ایران', aliases:['ITC','Iran Information Technology Company'], category:'infrastructure', source:sourceRipe),
    IranOperatorRecord(id:'mabna', name:'مبنا', aliases:['Mabna','Gostaresh Etrtebatate Mabna'], category:'infrastructure', source:sourceRipe),
    IranOperatorRecord(id:'shatel_mobile', name:'شاتل موبایل', aliases:['Shatel Mobile'], category:'mobile_operator', source:sourceRipe),
    IranOperatorRecord(id:'fanap_telecom', name:'فناپ تلکام', aliases:['Fanap Telecom'], category:'telecom', source:sourceRipe),
    IranOperatorRecord(id:'asiatech_dc', name:'آسیاتک دیتاسنتر', aliases:['Asiatech Datacenter'], category:'datacenter', source:sourceRipe),
    IranOperatorRecord(id:'arvancloud', name:'ابر آروان', aliases:['ArvanCloud','Noyan Abr Arvan'], category:'cloud', source:sourceRipe),
    IranOperatorRecord(id:'parspack', name:'پارس‌پک', aliases:['ParsPack'], category:'hosting', source:sourceRipe),
    IranOperatorRecord(id:'iranserver', name:'ایران‌سرور', aliases:['IranServer'], category:'hosting', source:sourceRipe),
    IranOperatorRecord(id:'mihanwebhost', name:'میهن‌وب‌هاست', aliases:['MihanWebHost','Netmihan Communication Company'], category:'hosting', source:sourceRipe),
    IranOperatorRecord(id:'liomhost', name:'لیوم‌هاست', aliases:['LiomHost'], category:'hosting', source:sourceRipe),
    IranOperatorRecord(id:'hostiran', name:'هاست‌ایران', aliases:['HostIran'], category:'hosting', source:sourceRipe),
    IranOperatorRecord(id:'hiweb', name:'های‌وب', aliases:['HiWeb'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'day_telecom', name:'دی تلکام', aliases:['Day Telecom Company'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'persia_telecom', name:'پرشیا تلکام', aliases:['Persia Telecom Company'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'sindad', name:'سینداد', aliases:['Sindad Network Technology'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'mobin_arvand', name:'مبین اروند', aliases:['Mobin Arvand Infrastructure'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'arvin_data_transfer', name:'آروین دیتا ترنسفر', aliases:['Arvin Data Transfer'], category:'network_registry_member', source:sourceRipe),
  ];

  static String _normalizeName(String value) =>
      value.toLowerCase().replaceAll(RegExp(r'[^a-z0-9\u0600-\u06FF]'), '');

  /// Deduplicated display inventory. Raw RIPE LIR entries remain persisted,
  /// while aliases already represented by curated providers are not double-counted.
  static List<IranOperatorRecord> get all {
    final result = <IranOperatorRecord>[...records];
    final names = <String>{
      for (final item in records) _normalizeName(item.name),
      for (final item in records) ...item.aliases.map(_normalizeName),
    };
    for (final item in _discovered.values) {
      final normalized = _normalizeName(item.name);
      if (normalized.isNotEmpty && names.add(normalized)) result.add(item);
    }
    return List.unmodifiable(result);
  }

  static int get ripeMemberCount => _discovered.values.where((item) => item.id.startsWith('ripe_')).length;
  static int get asnHolderRecordCount => _discovered.values.where((item) => item.id.startsWith('asn_')).length;
  static int get ispRegistryRecordCount => _discovered.values.where((item) => item.id.startsWith('isp_')).length;
  static int get dataCenterFacilityCount => _discovered.values.where((item) => item.id.startsWith('dcmap_')).length;
  static List<IranOperatorRecord> byCategory(String category) =>
      List.unmodifiable(all.where((item) => item.category == category));
  static IranOperatorRecord? byId(String id) {
    for (final item in all) { if (item.id == id) return item; }
    return null;
  }

  /// Parse RIPE's country member directory. Only links explicitly under /ir/
  /// are accepted; these are LIR membership records, not automatically ISPs.
  static List<IranOperatorRecord> parseRipeDirectory(String html) {
    final out = <IranOperatorRecord>[];
    final anchor = RegExp(r'''<a\b[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>''',
        caseSensitive: false, dotAll: true);
    for (final match in anchor.allMatches(html)) {
      final href = match.group(1) ?? '';
      if (!href.contains('/membership/member-support/list-of-members/ir/')) continue;
      final slugMatch = RegExp(r'/ir/([^/?#]+)/?$', caseSensitive: false).firstMatch(href);
      if (slugMatch == null) continue;
      final name = (match.group(2) ?? '')
          .replaceAll(RegExp(r'<[^>]*>'), '')
          .replaceAll('&amp;', '&').replaceAll('&quot;', '"')
          .replaceAll('&#39;', "'").replaceAll('&nbsp;', ' ').trim();
      if (name.isEmpty) continue;
      final slug = slugMatch.group(1)!.toLowerCase();
      final source = href.startsWith('http') ? href : 'https://www.ripe.net$href';
      out.add(IranOperatorRecord(
        id: 'ripe_$slug', name: name, category: 'network_registry_member',
        verification: 'ripe_lir_directory', source: source,
      ));
    }
    final unique = <String, IranOperatorRecord>{};
    for (final item in out) { unique[item.id] = item; }
    return List.unmodifiable(unique.values);
  }

  /// Parses the source-declared ISP-to-ASN registry. The upstream generator
  /// states that holder names are checked against RIPEstat; KING preserves
  /// that provenance rather than claiming its own route verification.
  static List<IranOperatorRecord> parseIranIspRegistry(String body) {
    try {
      final decoded = jsonDecode(body);
      final raw = decoded is Map ? decoded['isps'] : null;
      if (raw is! List) return const [];
      const categories = <String, String>{
        'mobile': 'mobile_operator', 'fixed': 'isp',
        'infrastructure': 'infrastructure', 'research': 'research_network',
        'datacenter': 'datacenter',
      };
      final out = <IranOperatorRecord>[];
      for (final entry in raw) {
        if (entry is! Map) continue;
        final id = entry['id']?.toString().trim() ?? '';
        final name = entry['name_en']?.toString().trim() ?? '';
        if (id.isEmpty || name.isEmpty) continue;
        final category = categories[entry['category']?.toString()] ?? 'network_registry_member';
        final aliases = <String>[];
        final asns = entry['asns'];
        if (asns is List) {
          for (final value in asns) {
            final digits = value.toString().trim();
            if (RegExp(r'^[0-9]{1,10}  /// records omitted by a partial response. Curated records always remain.
  static int mergeDiscovered(Iterable<IranOperatorRecord> discovered) {
    var changed = 0;
    for (final item in discovered) {
      if (!item.id.startsWith('ripe_') && !item.id.startsWith('asn_') && !item.id.startsWith('isp_') && !item.id.startsWith('dcmap_')) continue;
      final previous = _discovered[item.id];
      if (previous == null || previous.name != item.name || previous.source != item.source) {
        _discovered[item.id] = item;
        changed++;
      }
    }
    return changed;
  }

  static List<Map<String, Object?>> exportDiscovered() =>
      List.unmodifiable(_discovered.values.map((item) => item.toJson()));

  static void restoreDiscovered(Object? raw) {
    if (raw is! List) return;
    for (final value in raw) {
      final item = IranOperatorRecord.fromJson(value);
      if (item != null && (item.id.startsWith('ripe_') || item.id.startsWith('asn_') || item.id.startsWith('isp_') || item.id.startsWith('dcmap_'))) _discovered.putIfAbsent(item.id, () => item);
    }
  }

  static List<IranOperatorRecord> merge(
    Iterable<IranOperatorRecord> discovered, {
    Iterable<IranOperatorRecord> existing = const [],
  }) {
    final merged = <String, IranOperatorRecord>{
      for (final item in records) item.id: item,
      for (final item in _discovered.values) item.id: item,
      for (final item in existing) item.id: item,
    };
    for (final item in discovered) { merged.putIfAbsent(item.id, () => item); }
    return List.unmodifiable(merged.values);
  }
}
).hasMatch(digits)) aliases.add('AS$digits');
          }
        }
        out.add(IranOperatorRecord(
          id: 'isp_$id', name: name, aliases: aliases, category: category,
          verification: 'source_registry_claims_ripe_holder_validation',
          source: sourceIspRegistry,
        ));
      }
      return List.unmodifiable(out);
    } catch (_) { return const []; }
  }

  /// Extracts facilities from DataCenterMap's Iran directory. These entries
  /// are facility listings, not proof that each one is an ISP or an ASN holder.
  static List<IranOperatorRecord> parseDataCenterMapDirectory(String html) {
    final out = <IranOperatorRecord>[];
    final anchor = RegExp(r'''<a\b[^>]*href=["']([^"']*/iran/([^/?#]+)/([^/?#]+)/?)["'][^>]*>(.*?)</a>''',
        caseSensitive: false, dotAll: true);
    for (final match in anchor.allMatches(html)) {
      final href = match.group(1) ?? '';
      final city = (match.group(2) ?? '').toLowerCase();
      final slug = (match.group(3) ?? '').toLowerCase();
      final inner = match.group(4) ?? '';
      final alt = RegExp(r'''alt=["']([^"']+)["']''', caseSensitive: false).firstMatch(inner)?.group(1);
      final plain = inner.replaceAll(RegExp(r'<[^>]*>'), ' ')
          .replaceAll('&amp;', '&').replaceAll(RegExp(r'\s+'), ' ').trim();
      final name = (alt ?? plain).trim();
      if (city.isEmpty || slug.isEmpty || name.isEmpty || name.length > 120) continue;
      final source = href.startsWith('http') ? href : 'https://www.datacentermap.com$href';
      out.add(IranOperatorRecord(
        id: 'dcmap_${city}_${slug}', name: name, category: 'datacenter_facility',
        verification: 'third_party_facility_directory', source: source,
      ));
    }
    final unique = <String, IranOperatorRecord>{};
    for (final item in out) { unique[item.id] = item; }
    return List.unmodifiable(unique.values);
  }

  /// Add new LIR entries and refresh matching RIPE records without deleting
  /// records omitted by a partial response. Curated records always remain.
  static int mergeDiscovered(Iterable<IranOperatorRecord> discovered) {
    var changed = 0;
    for (final item in discovered) {
      if (!item.id.startsWith('ripe_') && !item.id.startsWith('asn_')) continue;
      final previous = _discovered[item.id];
      if (previous == null || previous.name != item.name || previous.source != item.source) {
        _discovered[item.id] = item;
        changed++;
      }
    }
    return changed;
  }

  static List<Map<String, Object?>> exportDiscovered() =>
      List.unmodifiable(_discovered.values.map((item) => item.toJson()));

  static void restoreDiscovered(Object? raw) {
    if (raw is! List) return;
    for (final value in raw) {
      final item = IranOperatorRecord.fromJson(value);
      if (item != null && (item.id.startsWith('ripe_') || item.id.startsWith('asn_'))) _discovered.putIfAbsent(item.id, () => item);
    }
  }

  static List<IranOperatorRecord> merge(
    Iterable<IranOperatorRecord> discovered, {
    Iterable<IranOperatorRecord> existing = const [],
  }) {
    final merged = <String, IranOperatorRecord>{
      for (final item in records) item.id: item,
      for (final item in _discovered.values) item.id: item,
      for (final item in existing) item.id: item,
    };
    for (final item in discovered) { merged.putIfAbsent(item.id, () => item); }
    return List.unmodifiable(merged.values);
  }
}
