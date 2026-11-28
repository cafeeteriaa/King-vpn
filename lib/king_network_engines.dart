enum KingProtocolRole {
  fullDeviceVpn,
  localTransport,
}

enum KingProtocolStatus {
  integrated,
  integrationPathVerified,
  backendRequired,
  notAVpnEngine,
  sourceAndLicenseReviewRequired,
}

class KingProtocolDescriptor {
  const KingProtocolDescriptor({
    required this.id,
    required this.name,
    required this.role,
    required this.state,
    required this.priority,
    required this.summary,
    this.sourceUrl,
    this.license,
    this.requiresProviderBackend = false,
    this.requiresSeparateVpnOwner = false,
  });

  final String id;
  final String name;
  final KingProtocolRole role;
  final KingProtocolStatus state;
  final int priority;
  final String summary;
  final String? sourceUrl;
  final String? license;
  final bool requiresProviderBackend;
  final bool requiresSeparateVpnOwner;
}

/// The single protocol registry. Entries describe compatible transports; they are not independent runtime engines or proof of a working adapter.
class KingProtocolRegistry {
  KingProtocolRegistry([Iterable<KingProtocolDescriptor> initial = defaultProtocols])
      : _protocols = {for (final protocol in initial) protocol.id: protocol};

  final Map<String, KingProtocolDescriptor> _protocols;

  Iterable<KingProtocolDescriptor> get all =>
      List<KingProtocolDescriptor>.unmodifiable(_protocols.values);

  KingProtocolDescriptor? operator [](String id) => _protocols[id];

  void register(KingProtocolDescriptor protocol) {
    if (_protocols.containsKey(protocol.id)) {
      throw ArgumentError('Protocol already registered: ${protocol.id}');
    }
    _protocols[protocol.id] = protocol;
  }

  int priorityOf(String id) => _protocols[id]?.priority ?? 1 << 30;

  static const List<KingProtocolDescriptor> defaultProtocols = [
    KingProtocolDescriptor(
      id: 'xray', name: 'Xray', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.integrated, priority: 0,
      summary: 'موتور اصلی فعلی؛ مسیر اتصال موجود باید بدون regression حفظ شود.',
      sourceUrl: 'https://github.com/XTLS/Xray-core',
      license: 'MPL-2.0', requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'hysteria2', name: 'Hysteria 2', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.integrationPathVerified, priority: 10,
      summary: 'موتور QUIC مستقل؛ به کانفیگ hysteria2:// یا adapter سازگار و مالکیت انحصاری VPNService نیاز دارد.',
      sourceUrl: 'https://github.com/apernet/hysteria', license: 'MIT',
      requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'sing_box', name: 'sing-box', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.sourceAndLicenseReviewRequired, priority: 20,
      summary: 'موتور چندپروتکلی مستقل؛ نیازمند نسخه پین‌شده، بررسی GPL-3.0 و adapter اندروید است.',
      sourceUrl: 'https://github.com/SagerNet/sing-box', license: 'GPL-3.0',
      requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'nthlink', name: 'nthLink / Leaf', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.backendRequired, priority: 30,
      summary: 'به backend و زیرساخت سازگار خود سرویس نیاز دارد؛ فهرست عمومی سرور مستقل تأیید نشده است.',
      sourceUrl: 'https://github.com/nthlink/nthlink-os-android',
      license: 'BSD-3-Clause (framework)', requiresProviderBackend: true,
      requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'shroudly', name: 'Shroudly', role: KingProtocolRole.localTransport,
      state: KingProtocolStatus.notAVpnEngine, priority: 40,
      summary: 'ابزار محلی ضد DPI است، نه VPN یا شبکه سرور عمومی؛ می‌تواند از پراکسی شخصی بالادستی پشتیبانی کند. ادغام Android باید جداگانه بررسی شود.',
      sourceUrl: 'https://github.com/umutxyp/Shroudly', license: 'MIT',
    ),
    KingProtocolDescriptor(
      id: 'byedpi', name: 'ByeDPI', role: KingProtocolRole.localTransport,
      state: KingProtocolStatus.notAVpnEngine, priority: 50,
      summary: 'ماژول محلی ضد DPI؛ سرور خروجی اختصاصی ندارد و در صورت نیاز از پراکسی بالادستی استفاده می‌کند.',
      sourceUrl: 'https://github.com/dovecoteescapee/ByeDPIAndroid',
    ),
    KingProtocolDescriptor(
      id: 'powertunnel', name: 'PowerTunnel', role: KingProtocolRole.localTransport,
      state: KingProtocolStatus.notAVpnEngine, priority: 60,
      summary: 'پراکسی محلی/ماژول ضد DPI؛ سرور راه‌دور اختصاصی ندارد و باید در مسیر شبکه موجود ایزوله شود.',
      sourceUrl: 'https://github.com/krlvm/PowerTunnel-Android',
      license: 'GPL-3.0-only',
    ),
    KingProtocolDescriptor(
      id: 'amneziawg', name: 'AmneziaWG', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.sourceAndLicenseReviewRequired, priority: 70,
      summary: 'پروتکل مستقل مبتنی بر WireGuard با پارامترهای obfuscation؛ نیازمند سرور AWG و فایل .conf معتبر است.',
      sourceUrl: 'https://github.com/amnezia-vpn/amneziawg-android',
      license: 'MIT (core; verify bundled components)', requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'openvpn', name: 'OpenVPN', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.sourceAndLicenseReviewRequired, priority: 80,
      summary: 'موتور مستقل TLS VPN؛ ورودی .ovpn و credentials معتبر لازم دارد؛ سرورهای عمومی ناپایدار و غیرقابل‌اعتمادند.',
      sourceUrl: 'https://github.com/schwabe/ics-openvpn',
      license: 'GPL-2.0', requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'shadowsocks', name: 'Shadowsocks', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.sourceAndLicenseReviewRequired, priority: 90,
      summary: 'پروکسی رمزنگاری‌شده؛ برای تونل تمام دستگاه به TUN adapter و کانفیگ ss:// یا JSON نیاز دارد.',
      sourceUrl: 'https://github.com/shadowsocks/shadowsocks-android',
      license: 'GPL-3.0', requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'openconnect', name: 'OpenConnect', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.sourceAndLicenseReviewRequired, priority: 100,
      summary: 'کلاینت مستقل SSL VPN سازگار با چند خانواده سرور؛ به آدرس و روش احراز هویت سرور نیاز دارد.',
      sourceUrl: 'https://www.infradead.org/openconnect/',
      license: 'LGPL-2.1-or-later', requiresSeparateVpnOwner: true,
    ),
    KingProtocolDescriptor(
      id: 'wireguard', name: 'WireGuard', role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.integrationPathVerified, priority: 110,
      summary: 'مسیر رسمی embedding اندروید با com.wireguard.android:tunnel نسخه 1.0.20260102 و GoBackend تأیید شده؛ GoBackend سرویس VpnService مستقل خود را راه‌اندازی می‌کند، بنابراین handoff سریالی و تأیید آزادشدن TUN پیش از اتصال Xray/موتور بعدی الزامی است. هنوز adapter اجرایی KING تکمیل نشده است.',
      sourceUrl: 'https://www.wireguard.com/embedding/',
      license: 'Apache-2.0', requiresSeparateVpnOwner: true,
    ),

  ];
}
