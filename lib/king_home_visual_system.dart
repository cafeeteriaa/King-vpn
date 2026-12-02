import 'package:flutter/material.dart';

/// KING VPN home visual contract. Presentation only: runtime state and actions
/// must come from the existing connection/scanner/engine controllers.
abstract final class KingHomePalette {
  static const background = Color(0xFF080D17);
  static const surface = Color(0xFF101827);
  static const surfaceRaised = Color(0xFF151F30);
  static const border = Color(0xFF26364C);
  static const blue = Color(0xFF5796C8); // muted steel blue
  static const blueSoft = Color(0xFF79ADD2);
  static const violet = Color(0xFF8878B8);
  static const green = Color(0xFF48A982);
  static const text = Color(0xFFE5EAF2);
  static const textMuted = Color(0xFF9AA9BC);
}

enum KingHomeDestination { home, statistics, folders, advanced, kingAi }

@immutable
class KingFolderEntry {
  const KingFolderEntry({
    required this.id,
    required this.title,
    required this.subtitle,
    required this.icon,
    this.children = const <KingFolderEntry>[],
  });
  final String id;
  final String title;
  final String subtitle;
  final IconData icon;
  final List<KingFolderEntry> children;
}

/// The centre bottom-navigation item is the Folders hub. Secondary tools live
/// here so the main connection screen stays focused and uncluttered.
abstract final class KingHomeFolders {
  static const List<KingFolderEntry> all = <KingFolderEntry>[
    KingFolderEntry(
      id: 'reports', title: 'گزارش‌ها',
      subtitle: 'گزارش‌های اتصال، موتور، اسکن و امنیت',
      icon: Icons.folder_copy_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'connection-reports', title: 'گزارش‌های اتصال', subtitle: 'رخدادها و نشست‌ها', icon: Icons.vpn_lock_rounded),
        KingFolderEntry(id: 'engine-reports', title: 'گزارش موتورهای ۹گانه', subtitle: 'وضعیت و شواهد هر موتور', icon: Icons.memory_rounded),
        KingFolderEntry(id: 'national-scanner-reports', title: 'گزارش اسکنر نت ملی', subtitle: 'نتایج و مسیرهای داخلی', icon: Icons.radar_rounded),
        KingFolderEntry(id: 'global-scanner-reports', title: 'گزارش اسکنر نت جهانی', subtitle: 'نتایج سرعت و کیفیت مسیر', icon: Icons.public_rounded),
        KingFolderEntry(id: 'recovery-reports', title: 'خطاها و بازیابی', subtitle: 'رخدادها، علت‌یابی و ترمیم', icon: Icons.healing_rounded),
        KingFolderEntry(id: 'resource-reports', title: 'مصرف منابع و سرعت', subtitle: 'CPU، حافظه، باتری و ترافیک', icon: Icons.speed_rounded),
        KingFolderEntry(id: 'verification-reports', title: 'تست‌ها و تأییدیه‌ها', subtitle: 'تفکیک تست، تأیید و تولید', icon: Icons.verified_rounded),
        KingFolderEntry(id: 'security-reports', title: 'امنیت و نشت اطلاعات', subtitle: 'DNS، IPv4، IPv6 و حریم خصوصی', icon: Icons.shield_rounded),
      ],
    ),
    KingFolderEntry(
      id: 'automatic-scanners', title: 'اسکنرهای خودکار',
      subtitle: 'کشف مستقل IP، SNI، DNS، پورت و مسیرها',
      icon: Icons.radar_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'auto-ip-scan', title: 'اسکن خودکار IP', subtitle: 'کشف و اعتبارسنجی IPها', icon: Icons.lan_rounded),
        KingFolderEntry(id: 'auto-sni-port-scan', title: 'اسکن خودکار SNI و پورت', subtitle: 'کشف SNI و پورت‌های قابل استفاده', icon: Icons.settings_ethernet_rounded),
        KingFolderEntry(id: 'dns-scanner', title: 'اسکنر DNS', subtitle: 'کشف، بررسی و پایش DNS', icon: Icons.dns_rounded),
        KingFolderEntry(id: 'isp-ranges', title: 'بازه‌های IP اپراتورها و دیتاسنترها', subtitle: 'مدیریت بازه‌ها و محدوده‌های شبکه', icon: Icons.view_week_rounded),
        KingFolderEntry(id: 'nat-scanner', title: 'اسکنر NAT و مسیر', subtitle: 'بررسی NAT و کیفیت مسیر', icon: Icons.route_rounded),
        KingFolderEntry(id: 'national-scanner', title: 'اسکنر نت ملی', subtitle: 'کشف و ارزیابی مسیرهای داخلی', icon: Icons.account_tree_rounded),
        KingFolderEntry(id: 'global-scanner', title: 'اسکنر نت جهانی', subtitle: 'کشف و ارزیابی مسیرهای جهانی با اولویت سرعت', icon: Icons.public_rounded),
      ],
    ),
    KingFolderEntry(
      id: 'manual-scanners', title: 'اسکنرهای دستی',
      subtitle: 'تمام ابزارهای ورودی دستی و ساخت نتیجه قابل کپی',
      icon: Icons.tune_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'manual-ip-scan', title: 'اسکن دستی IP و Range', subtitle: 'ورودی IP، بازه و محدوده دلخواه', icon: Icons.lan_rounded),
        KingFolderEntry(id: 'manual-sni-scan', title: 'اسکن دستی SNI و دامنه', subtitle: 'بررسی مقادیر واردشده', icon: Icons.language_rounded),
        KingFolderEntry(id: 'manual-dns-scan', title: 'اسکن دستی DNS', subtitle: 'بررسی و مقایسه DNS', icon: Icons.dns_rounded),
        KingFolderEntry(id: 'manual-port-scan', title: 'اسکن دستی پورت', subtitle: 'پورت‌های تعیین‌شده توسط کاربر', icon: Icons.settings_ethernet_rounded),
        KingFolderEntry(id: 'manual-alpn-scan', title: 'بررسی دستی ALPN و TLS', subtitle: 'بررسی مقادیر و اثر انگشت TLS', icon: Icons.security_rounded),
        KingFolderEntry(id: 'manual-cdn-scan', title: 'بررسی دستی CDN و دامنه', subtitle: 'بررسی تنظیمات CDN واردشده', icon: Icons.cloud_queue_rounded),
      ],
    ),
    KingFolderEntry(id: 'manual-server-builder', title: 'ساخت دستی سرور', subtitle: 'ساخت و ویرایش پروفایل با ورودی کاربر', icon: Icons.build_circle_rounded),
    KingFolderEntry(id: 'cloudflare-personal-server', title: 'سرور شخصی Cloudflare', subtitle: 'تنظیمات، ساخت خودکار و اتصال سرور شخصی', icon: Icons.cloud_rounded),
    KingFolderEntry(id: 'config-share-links', title: 'لینک‌های اشتراک کانفیگ', subtitle: 'مدیریت لینک‌های اشتراک', icon: Icons.link_rounded),
    KingFolderEntry(id: 'fresh-resources', title: 'پوشه منابع تازه؛ آنلاین و آفلاین', subtitle: 'منابع ذخیره‌شده و تازه‌سازی‌شده', icon: Icons.folder_special_rounded),
    KingFolderEntry(id: 'server-shop', title: 'خرید سرور شخصی', subtitle: 'دسترسی به فروشگاه سرور', icon: Icons.shopping_cart_outlined),
    KingFolderEntry(id: 'telegram', title: 'کانال‌ها و پروکسی‌های تلگرام', subtitle: 'کانال‌های منتخب و پروکسی‌های تازه‌سازی‌شده', icon: Icons.send_rounded),
    KingFolderEntry(id: 'admin-contact', title: 'ارتباط با ادمین', subtitle: 'ارتباط و پشتیبانی پروژه', icon: Icons.support_agent_rounded),
    KingFolderEntry(id: 'support', title: 'حمایت از پروژه', subtitle: 'حمایت و مشارکت در ادامه پروژه', icon: Icons.volunteer_activism_rounded),
    KingFolderEntry(id: 'help-guide', title: 'راهنمای کامل', subtitle: 'راهنمای استفاده از قابلیت‌ها', icon: Icons.menu_book_rounded),
    KingFolderEntry(id: 'other-tools', title: 'سایر ابزارهای قبلی', subtitle: 'ابزارهای جانبی منتقل‌شده از منوی متفرقه', icon: Icons.widgets_rounded),
  ];
}

abstract final class KingHomeTheme {
  static ThemeData get dark => ThemeData(
    brightness: Brightness.dark,
    scaffoldBackgroundColor: KingHomePalette.background,
    colorScheme: const ColorScheme.dark(
      primary: KingHomePalette.blue,
      secondary: KingHomePalette.violet,
      surface: KingHomePalette.surface,
    ),
    cardColor: KingHomePalette.surface,
    dividerColor: KingHomePalette.border,
    appBarTheme: const AppBarTheme(
      backgroundColor: KingHomePalette.background,
      foregroundColor: KingHomePalette.text,
      elevation: 0,
    ),
  );
}

class KingHomeBottomNavigation extends StatelessWidget {
  const KingHomeBottomNavigation({
    super.key, required this.current, required this.onSelected,
  });
  final KingHomeDestination current;
  final ValueChanged<KingHomeDestination> onSelected;

  static const items = <(KingHomeDestination, IconData, String)>[
    (KingHomeDestination.home, Icons.home_rounded, 'خانه'),
    (KingHomeDestination.statistics, Icons.query_stats_rounded, 'آمار'),
    (KingHomeDestination.folders, Icons.folder_copy_rounded, 'پوشه‌ها'),
    (KingHomeDestination.advanced, Icons.bolt_rounded, 'پیشرفته'),
    (KingHomeDestination.kingAi, Icons.workspace_premium_rounded, 'KING AI'),
  ];

  @override
  Widget build(BuildContext context) => NavigationBar(
    backgroundColor: KingHomePalette.surface,
    indicatorColor: KingHomePalette.blue.withOpacity(.16),
    selectedIndex: items.indexWhere((item) => item.$1 == current),
    onDestinationSelected: (index) => onSelected(items[index].$1),
    destinations: [
      for (final item in items)
        NavigationDestination(
          icon: Icon(item.$2, color: KingHomePalette.textMuted),
          selectedIcon: Icon(item.$2, color: KingHomePalette.blueSoft),
          label: item.$3,
        ),
    ],
  );
}


/// All former overflow-menu actions are consolidated under the top-right gear.
/// Keep action IDs stable so the app shell can bind existing callbacks.
abstract final class KingSettingsMenu {
  static const List<KingFolderEntry> sections = <KingFolderEntry>[
    KingFolderEntry(id: 'settings-apps', title: 'برنامه‌ها و مسیریابی', subtitle: 'برنامه‌های خارج از VPN و تنظیمات اپ‌ها', icon: Icons.apps_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'apps-outside-vpn', title: 'برنامه‌های خارج از VPN', subtitle: 'مدیریت مسیریابی برنامه‌ها', icon: Icons.apps_rounded),
      ]),
    KingFolderEntry(id: 'settings-connection', title: 'تنظیمات اتصال و تست', subtitle: 'تنظیمات تست، V2Ray و حالت آفلاین', icon: Icons.tune_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'connection-test-settings', title: 'تنظیمات تست', subtitle: 'پارامترهای تست و انتخاب سرعت', icon: Icons.speed_rounded),
        KingFolderEntry(id: 'v2ray-advanced-settings', title: 'تنظیمات پیشرفته V2Ray', subtitle: 'تنظیمات پیشرفته هسته', icon: Icons.settings_ethernet_rounded),
        KingFolderEntry(id: 'offline-connect', title: 'اتصال از سرورهای ذخیره‌شده', subtitle: 'انتخاب منابع آفلاین', icon: Icons.offline_bolt_rounded),
      ]),
    KingFolderEntry(id: 'settings-configs', title: 'مدیریت کانفیگ و منابع', subtitle: 'افزودن کانفیگ، لینک اشتراک و وضعیت منابع', icon: Icons.inventory_2_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'add-config', title: 'افزودن کانفیگ', subtitle: 'ورود کانفیگ جدید', icon: Icons.add_link_rounded),
        KingFolderEntry(id: 'add-subscription', title: 'افزودن لینک اشتراک', subtitle: 'مدیریت اشتراک‌ها', icon: Icons.playlist_add_rounded),
        KingFolderEntry(id: 'copy-healthy-servers', title: 'کپی سرورهای سالم', subtitle: 'خروجی گرفتن از سرورهای تأییدشده', icon: Icons.copy_all_rounded),
        KingFolderEntry(id: 'resource-status', title: 'وضعیت منابع', subtitle: 'وضعیت منابع آنلاین و ذخیره‌شده', icon: Icons.storage_rounded),
      ]),
    KingFolderEntry(id: 'settings-network', title: 'ابزارهای شبکه و IP', subtitle: 'IP تمیز، تشخیص شبکه و جدول DNA اپراتور', icon: Icons.network_check_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'clean-ip', title: 'IP تمیز', subtitle: 'بررسی و مدیریت IPها', icon: Icons.public_rounded),
        KingFolderEntry(id: 'network-detection', title: 'تشخیص شبکه', subtitle: 'عیب‌یابی وضعیت شبکه', icon: Icons.network_check_rounded),
        KingFolderEntry(id: 'operator-dna', title: 'جدول DNA اپراتور و برندگان', subtitle: 'مشاهده نتایج تحلیل اپراتور', icon: Icons.table_chart_rounded),
      ]),
    KingFolderEntry(id: 'settings-diagnostics', title: 'گزارش و عیب‌یابی', subtitle: 'گزارش خطا، تشخیص کامل و خروجی عیب‌یابی', icon: Icons.monitor_heart_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'error-log', title: 'گزارش خطاها', subtitle: 'مشاهده خطاهای ثبت‌شده', icon: Icons.receipt_long_rounded),
        KingFolderEntry(id: 'full-diagnostics-export', title: 'گزارش کامل تشخیص؛ کپی', subtitle: 'خروجی کامل برای بررسی', icon: Icons.content_copy_rounded),
      ]),
    KingFolderEntry(id: 'settings-maintenance', title: 'پاک‌سازی و بازیابی', subtitle: 'پاک‌سازی لیست سیاه، بازنشانی منابع و حالت اضطراری', icon: Icons.cleaning_services_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'clear-blacklist', title: 'پاک کردن لیست سیاه', subtitle: 'پاک‌سازی وضعیت شکست‌های ذخیره‌شده', icon: Icons.remove_circle_outline_rounded),
        KingFolderEntry(id: 'panic-mode', title: 'حالت اضطراری', subtitle: 'قطع اتصال و پاک‌سازی ایمن', icon: Icons.warning_amber_rounded),
        KingFolderEntry(id: 'reset-servers', title: 'پاک کردن سرورها و جستجوی دوباره', subtitle: 'بازنشانی فهرست سرورها', icon: Icons.restart_alt_rounded),
      ]),
    KingFolderEntry(id: 'settings-ai', title: 'KING AI', subtitle: 'گفت‌وگوی صوتی/متنی و کنسول هوش مصنوعی', icon: Icons.psychology_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'king-chat', title: 'گفت‌وگوی آزاد صوتی و متنی با کینگ', subtitle: 'ورود به گفت‌وگوی KING', icon: Icons.chat_rounded),
        KingFolderEntry(id: 'king-ai-console', title: 'کنسول هوش مصنوعی مهندس محلی', subtitle: 'ابزارهای هوش مصنوعی', icon: Icons.psychology_alt_rounded),
      ]),
    KingFolderEntry(id: 'settings-plus', title: 'ابزارهای بیشتر', subtitle: 'قابلیت‌های تکمیلی و تنظیمات پیشرفته', icon: Icons.extension_rounded),
  ];
}

/// Use this in the AppBar: the gear replaces the old hamburger/overflow menu.
/// The bell remains a separate notification action.
class KingHomeTopActions extends StatelessWidget {
  const KingHomeTopActions({
    super.key,
    required this.onSettings,
    required this.onNotifications,
  });
  final VoidCallback onSettings;
  final VoidCallback onNotifications;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      IconButton(
        tooltip: 'اعلان‌ها',
        onPressed: onNotifications,
        icon: const Icon(Icons.notifications_none_rounded, color: KingHomePalette.textMuted),
      ),
      IconButton(
        tooltip: 'تنظیمات و منوی اصلی',
        onPressed: onSettings,
        icon: const Icon(Icons.settings_rounded, color: KingHomePalette.blueSoft),
      ),
    ],
  );
}

class KingFolderTile extends StatelessWidget {
  const KingFolderTile({super.key, required this.entry, required this.onTap});
  final KingFolderEntry entry;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Card(
    color: KingHomePalette.surface,
    elevation: 0,
    shape: RoundedRectangleBorder(
      side: const BorderSide(color: KingHomePalette.border),
      borderRadius: BorderRadius.circular(18),
    ),
    child: ListTile(
      onTap: onTap,
      leading: Icon(entry.icon, color: KingHomePalette.blueSoft, size: 28),
      title: Text(entry.title, style: const TextStyle(color: KingHomePalette.text, fontWeight: FontWeight.w600)),
      subtitle: Text(entry.subtitle, style: const TextStyle(color: KingHomePalette.textMuted)),
      trailing: const Icon(Icons.chevron_right_rounded, color: KingHomePalette.textMuted),
    ),
  );
}


/// Data supplied by the completed capability registry.
/// Keep this catalog data-driven: the UI must not invent or silently omit
/// capabilities. Populate [KingAdvancedCapabilityCatalog.items] only from the
/// verified project capability inventory when that inventory is complete.
@immutable
class KingAdvancedFamilyOption {
  const KingAdvancedFamilyOption({
    required this.id,
    required this.title,
    this.subtitle = '',
  });

  final String id;
  final String title;
  final String subtitle;
}

@immutable
class KingAdvancedCapability {
  const KingAdvancedCapability({
    required this.id,
    required this.title,
    this.subtitle = '',
    this.familyTitle,
    this.familyOptions = const <KingAdvancedFamilyOption>[],
  });

  final String id;
  final String title;
  final String subtitle;

  /// Null/empty family means this capability has no Option-8 submenu.
  final String? familyTitle;
  final List<KingAdvancedFamilyOption> familyOptions;

  bool get hasFamily =>
      familyTitle != null && familyTitle!.trim().isNotEmpty &&
      familyOptions.isNotEmpty;
}

abstract final class KingAdvancedCapabilityCatalog {
  /// Intentionally empty until the full, verified capability inventory and
  /// every family mapping have been completed. Do not treat this as the final
  /// feature list; the selector accepts the complete registry at runtime.
  static const List<KingAdvancedCapability> items =
      <KingAdvancedCapability>[];
}

/// Options 7 and 8:
/// - Option 7 selects any advanced capability (or Auto).
/// - Option 8 appears only when the selected capability has a family.
/// - Option 8 contains Auto plus every registered member of that family.
/// - A standalone capability remains only in Option 7.
class KingAdvancedCapabilitySelector extends StatefulWidget {
  const KingAdvancedCapabilitySelector({
    super.key,
    this.capabilities = KingAdvancedCapabilityCatalog.items,
    this.initialCapabilityId = 'auto',
    this.initialFamilyOptionId = 'auto',
    this.onCapabilityChanged,
    this.onFamilyOptionChanged,
  });

  final List<KingAdvancedCapability> capabilities;
  final String initialCapabilityId;
  final String initialFamilyOptionId;
  final ValueChanged<String>? onCapabilityChanged;
  final ValueChanged<String>? onFamilyOptionChanged;

  @override
  State<KingAdvancedCapabilitySelector> createState() =>
      _KingAdvancedCapabilitySelectorState();
}

class _KingAdvancedCapabilitySelectorState
    extends State<KingAdvancedCapabilitySelector> {
  static const String _auto = 'auto';
  late String _selectedCapabilityId;
  late String _selectedFamilyOptionId;

  KingAdvancedCapability? get _selectedCapability {
    for (final item in widget.capabilities) {
      if (item.id == _selectedCapabilityId) return item;
    }
    return null;
  }

  @override
  void initState() {
    super.initState();
    _selectedCapabilityId = _isKnownCapability(widget.initialCapabilityId)
        ? widget.initialCapabilityId
        : _auto;
    final initial = _selectedCapability;
    _selectedFamilyOptionId = initial != null &&
            initial.hasFamily &&
            _isKnownFamilyOption(initial, widget.initialFamilyOptionId)
        ? widget.initialFamilyOptionId
        : _auto;
  }

  bool _isKnownCapability(String id) =>
      widget.capabilities.any((item) => item.id == id);

  bool _isKnownFamilyOption(KingAdvancedCapability capability, String id) =>
      capability.familyOptions.any((item) => item.id == id);

  @override
  void didUpdateWidget(covariant KingAdvancedCapabilitySelector oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!_isKnownCapability(_selectedCapabilityId)) {
      _selectedCapabilityId = _auto;
      _selectedFamilyOptionId = _auto;
    } else {
      final selected = _selectedCapability;
      if (selected == null ||
          !selected.hasFamily ||
          !_isKnownFamilyOption(selected, _selectedFamilyOptionId)) {
        _selectedFamilyOptionId = _auto;
      }
    }
  }

  void _selectCapability(String? id) {
    if (id == null) return;
    setState(() {
      _selectedCapabilityId = id;
      _selectedFamilyOptionId = _auto;
    });
    widget.onCapabilityChanged?.call(id);
    widget.onFamilyOptionChanged?.call(_auto);
  }

  void _selectFamilyOption(String? id) {
    if (id == null) return;
    setState(() => _selectedFamilyOptionId = id);
    widget.onFamilyOptionChanged?.call(id);
  }

  @override
  Widget build(BuildContext context) {
    final selected = _selectedCapability;
    final showFamily = selected?.hasFamily ?? false;
    final selectedFamilyOptions = selected == null
        ? const <KingAdvancedFamilyOption>[]
        : selected.familyOptions
            .where((item) => item.id == _selectedFamilyOptionId)
            .toList(growable: false);
    final selectedFamilyTitle = selectedFamilyOptions.isEmpty
        ? 'خودکار'
        : selectedFamilyOptions.first.title;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _sectionCard(
          number: '۷',
          title: 'پیشرفته',
          subtitle: 'انتخاب قابلیت تخصصی',
          icon: Icons.tune_rounded,
          child: _pickerButton(
            selectedTitle: _selectedCapability?.title ?? 'خودکار',
            hint: 'برای دیدن همه قابلیت‌ها لمس کن',
            onTap: () async {
              final choices = <(String, String)>[
                (_auto, 'خودکار'),
                for (final capability in widget.capabilities)
                  (capability.id, capability.title),
              ];
              final id = await _showGridPicker(
                title: 'انتخاب قابلیت پیشرفته',
                choices: choices,
                selectedId: _selectedCapabilityId,
              );
              if (id != null) _selectCapability(id);
            },
          ),
        ),
        if (showFamily) ...[
          const SizedBox(height: 12),
          _sectionCard(
            number: '۸',
            title: selected!.familyTitle!,
            subtitle: 'خانواده قابلیت انتخاب‌شده',
            icon: Icons.account_tree_rounded,
            child: _pickerButton(
              selectedTitle: selectedFamilyTitle,
              hint: 'برای دیدن اعضای خانواده لمس کن',
              onTap: () async {
                final choices = <(String, String)>[
                  (_auto, 'خودکار'),
                  for (final option in selected.familyOptions)
                    (option.id, option.title),
                ];
                final id = await _showGridPicker(
                  title: 'خانواده ${selected.familyTitle}',
                  choices: choices,
                  selectedId: _selectedFamilyOptionId,
                );
                if (id != null) _selectFamilyOption(id);
              },
            ),
          ),
        ],
      ],
    );
  }

  Future<String?> _showGridPicker({
    required String title,
    required List<(String, String)> choices,
    required String selectedId,
  }) async {
    final searchController = TextEditingController();
    final result = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      backgroundColor: KingHomePalette.surface,
      barrierColor: Colors.black.withOpacity(.68),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(26)),
        side: BorderSide(color: KingHomePalette.border),
      ),
      builder: (sheetContext) {
        var query = '';
        return StatefulBuilder(
          builder: (context, setSheetState) {
            final filtered = choices.where((choice) =>
                choice.$2.toLowerCase().contains(query.trim().toLowerCase()))
                .toList(growable: false);
            final height = MediaQuery.of(context).size.height * .78;
            return SafeArea(
              child: SizedBox(
                height: height,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Center(
                        child: Container(
                          width: 42,
                          height: 4,
                          decoration: BoxDecoration(
                            color: KingHomePalette.border,
                            borderRadius: BorderRadius.circular(4),
                          ),
                        ),
                      ),
                      const SizedBox(height: 16),
                      Text(title,
                        textAlign: TextAlign.right,
                        style: const TextStyle(
                          color: KingHomePalette.text,
                          fontSize: 17,
                          fontWeight: FontWeight.w800,
                        ),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: searchController,
                        textDirection: TextDirection.rtl,
                        style: const TextStyle(color: KingHomePalette.text),
                        decoration: InputDecoration(
                          hintText: 'جست‌وجو بین گزینه‌ها...',
                          hintStyle: const TextStyle(color: KingHomePalette.textMuted),
                          prefixIcon: const Icon(Icons.search_rounded, color: KingHomePalette.textMuted),
                          filled: true,
                          fillColor: KingHomePalette.background,
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                            borderSide: const BorderSide(color: KingHomePalette.border),
                          ),
                          enabledBorder: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                            borderSide: const BorderSide(color: KingHomePalette.border),
                          ),
                        ),
                        onChanged: (value) => setSheetState(() => query = value),
                      ),
                      const SizedBox(height: 14),
                      Expanded(
                        child: filtered.isEmpty
                            ? const Center(
                                child: Text('موردی پیدا نشد',
                                  style: TextStyle(color: KingHomePalette.textMuted)),
                              )
                            : GridView.builder(
                                keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
                                gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
                                  crossAxisCount: 2,
                                  mainAxisSpacing: 10,
                                  crossAxisSpacing: 10,
                                  childAspectRatio: 2.25,
                                ),
                                itemCount: filtered.length,
                                itemBuilder: (context, index) {
                                  final choice = filtered[index];
                                  final isSelected = choice.$1 == selectedId;
                                  return Material(
                                    color: isSelected
                                        ? KingHomePalette.blue.withOpacity(.20)
                                        : KingHomePalette.surfaceRaised,
                                    borderRadius: BorderRadius.circular(15),
                                    child: InkWell(
                                      borderRadius: BorderRadius.circular(15),
                                      onTap: () => Navigator.of(sheetContext).pop(choice.$1),
                                      child: Container(
                                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                                        decoration: BoxDecoration(
                                          borderRadius: BorderRadius.circular(15),
                                          border: Border.all(
                                            color: isSelected ? KingHomePalette.blueSoft : KingHomePalette.border,
                                          ),
                                        ),
                                        child: Row(
                                          children: [
                                            Icon(
                                              isSelected ? Icons.check_circle_rounded : Icons.circle_outlined,
                                              size: 18,
                                              color: isSelected ? KingHomePalette.blueSoft : KingHomePalette.textMuted,
                                            ),
                                            const SizedBox(width: 7),
                                            Expanded(
                                              child: Text(
                                                choice.$2,
                                                textAlign: TextAlign.right,
                                                maxLines: 2,
                                                overflow: TextOverflow.ellipsis,
                                                style: TextStyle(
                                                  color: KingHomePalette.text,
                                                  fontSize: 12,
                                                  fontWeight: isSelected ? FontWeight.w800 : FontWeight.w500,
                                                ),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                    ),
                                  );
                                },
                              ),
                      ),
                      Text(
                        '${filtered.length} گزینه',
                        textAlign: TextAlign.center,
                        style: const TextStyle(color: KingHomePalette.textMuted, fontSize: 11),
                      ),
                    ],
                  ),
                ),
              ),
            );
          },
        );
      },
    );
    searchController.dispose();
    return result;
  }

  Widget _pickerButton({
    required String selectedTitle,
    required String hint,
    required VoidCallback onTap,
  }) {
    return Material(
      color: KingHomePalette.background,
      borderRadius: BorderRadius.circular(14),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(14),
        child: Container(
          constraints: const BoxConstraints(minHeight: 62),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: KingHomePalette.border),
          ),
          child: Row(
            children: [
              const Icon(Icons.grid_view_rounded, color: KingHomePalette.blueSoft),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Text(selectedTitle,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(color: KingHomePalette.text, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 3),
                    Text(hint,
                      style: const TextStyle(color: KingHomePalette.textMuted, fontSize: 11)),
                  ],
                ),
              ),
              const Icon(Icons.expand_less_rounded, color: KingHomePalette.textMuted),
            ],
          ),
        ),
      ),
    );
  }

  Widget _sectionCard({
    required String number,
    required String title,
    required String subtitle,
    required IconData icon,
    required Widget child,
  }) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: KingHomePalette.surface,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: KingHomePalette.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Container(
                width: 34,
                height: 34,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: KingHomePalette.blue.withOpacity(.14),
                  borderRadius: BorderRadius.circular(11),
                ),
                child: Text(
                  number,
                  style: const TextStyle(
                    color: KingHomePalette.blueSoft,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Icon(icon, color: KingHomePalette.blueSoft, size: 21),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: const TextStyle(
                        color: KingHomePalette.text,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      subtitle,
                      style: const TextStyle(
                        color: KingHomePalette.textMuted,
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          child,
        ],
      ),
    );
  }
}

/// ChatGPT is identified by its own name and knot mark; KING remains
/// the product owner/primary brand. The mark is drawn locally, without using
/// an "OpenAI" wordmark or a third-party icon-font dependency.
class KingChatGptMark extends StatelessWidget {
  const KingChatGptMark({super.key, this.size = 25, this.color = KingHomePalette.text});

  final double size;
  final Color color;

  @override
  Widget build(BuildContext context) => CustomPaint(
        size: Size.square(size),
        painter: _KingChatGptMarkPainter(color),
      );
}

class _KingChatGptMarkPainter extends CustomPainter {
  const _KingChatGptMarkPainter(this.color);
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final scale = size.width / 48;
    canvas.save();
    canvas.scale(scale);
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 3.2
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    // Six interlocking rounded loops form a compact assistant-knot emblem.
    final paths = <Path>[
      Path()..moveTo(24, 5)..cubicTo(16, 5, 12, 12, 15, 19)..cubicTo(17, 24, 23, 26, 28, 23)..lineTo(37, 18),
      Path()..moveTo(37, 18)..cubicTo(41, 11, 36, 5, 29, 5)..cubicTo(23, 5, 19, 10, 20, 16)..lineTo(24, 26),
      Path()..moveTo(24, 26)..cubicTo(28, 34, 37, 35, 41, 28)..cubicTo(44, 23, 41, 17, 35, 15)..lineTo(25, 10),
      Path()..moveTo(25, 10)..cubicTo(17, 6, 9, 11, 10, 19)..cubicTo(11, 25, 16, 28, 22, 27)..lineTo(32, 22),
      Path()..moveTo(32, 22)..cubicTo(39, 18, 39, 9, 32, 6)..cubicTo(27, 4, 22, 7, 20, 12)..lineTo(16, 22),
      Path()..moveTo(16, 22)..cubicTo(12, 29, 17, 37, 25, 37)..cubicTo(31, 37, 35, 33, 35, 27)..lineTo(31, 17),
    ];
    for (final path in paths) {
      canvas.drawPath(path, paint);
    }
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _KingChatGptMarkPainter oldDelegate) =>
      oldDelegate.color != color;
}

class KingHomeBrandHeader extends StatelessWidget {
  const KingHomeBrandHeader({super.key});

  @override
  Widget build(BuildContext context) => Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 13,
        runSpacing: 8,
        children: [
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 42,
                height: 42,
                decoration: BoxDecoration(
                  color: KingHomePalette.surfaceRaised,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: KingHomePalette.border),
                ),
                child: const Icon(
                  Icons.workspace_premium_rounded,
                  color: KingHomePalette.blueSoft,
                  size: 24,
                ),
              ),
              const SizedBox(width: 10),
              const Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'KING VPN',
                    style: TextStyle(
                      color: KingHomePalette.text,
                      fontSize: 16,
                      fontWeight: FontWeight.w800,
                      letterSpacing: 1.1,
                    ),
                  ),
                  SizedBox(height: 3),
                  Text(
                    'اولین VPN مبتنی بر هوش مصنوعی',
                    style: TextStyle(
                      color: KingHomePalette.textMuted,
                      fontSize: 10,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
              ),
            ],
          ),
          Container(
            height: 34,
            padding: const EdgeInsets.symmetric(horizontal: 10),
            decoration: BoxDecoration(
              color: KingHomePalette.surfaceRaised,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: KingHomePalette.border),
            ),
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                KingChatGptMark(size: 21, color: KingHomePalette.blueSoft),
                SizedBox(width: 7),
                Text(
                  'ChatGPT',
                  style: TextStyle(
                    color: KingHomePalette.text,
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: .2,
                  ),
                ),
              ],
            ),
          ),
        ],
      );
}
