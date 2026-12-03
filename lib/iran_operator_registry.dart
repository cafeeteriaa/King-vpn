/// Persistent baseline directory of Iranian network operators and providers.
///
/// This directory is deliberately separate from downloadable resource feeds.
/// ASN/CIDR/domain fields are not guessed: populate them only from authoritative
/// registries and keep unverified identities visible for later enrichment.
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
}

class KingIranOperatorRegistry {
  KingIranOperatorRegistry._();

  static const String countryCode = 'IR';
  static const String sourceRipe = 'https://www.ripe.net/membership/member-support/list-of-members/ir/';
  static const String sourceIsoc = 'https://pulse.internetsociety.org/en/reports/IR/';

  /// Seed directory recovered from the project's earlier inventory.
  /// It is not claimed to be an exhaustive list of every licensed ISP.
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
    // Additional Iranian network-sector members discovered in the RIPE directory.
    IranOperatorRecord(id:'hiweb', name:'های‌وب', aliases:['HiWeb'], category:'isp', source:sourceRipe),
    IranOperatorRecord(id:'day_telecom', name:'دی تلکام', aliases:['Day Telecom Company'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'persia_telecom', name:'پرشیا تلکام', aliases:['Persia Telecom Company'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'sindad', name:'سینداد', aliases:['Sindad Network Technology'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'mobin_arvand', name:'مبین اروند', aliases:['Mobin Arvand Infrastructure'], category:'network_registry_member', source:sourceRipe),
    IranOperatorRecord(id:'arvin_data_transfer', name:'آروین دیتا ترنسفر', aliases:['Arvin Data Transfer'], category:'network_registry_member', source:sourceRipe),
  ];

  static List<IranOperatorRecord> get all => List.unmodifiable(records);
  static List<IranOperatorRecord> byCategory(String category) =>
      List.unmodifiable(records.where((item) => item.category == category));
  static IranOperatorRecord? byId(String id) {
    for (final item in records) {
      if (item.id == id) return item;
    }
    return null;
  }

  /// Merge semantics for future discovered records: never replace the seed
  /// directory with a partial refresh. Existing IDs win; new IDs are appended.
  static List<IranOperatorRecord> merge(
    Iterable<IranOperatorRecord> discovered, {
    Iterable<IranOperatorRecord> existing = const [],
  }) {
    final merged = <String, IranOperatorRecord>{
      for (final item in records) item.id: item,
      for (final item in existing) item.id: item,
    };
    for (final item in discovered) {
      merged.putIfAbsent(item.id, () => item);
    }
    return List.unmodifiable(merged.values);
  }
}
