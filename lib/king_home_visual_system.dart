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

/// The centre bottom-navigation item is the Folders hub. All secondary tools
/// live here so the main connection screen stays focused and uncluttered.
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
      id: 'manual-scanners', title: 'اسکنرهای دستی',
      subtitle: 'ورودی دستی و ساخت نتیجه قابل کپی',
      icon: Icons.tune_rounded,
      children: <KingFolderEntry>[
        KingFolderEntry(id: 'manual-ip-scan', title: 'اسکن دستی IP و Range', subtitle: 'ورودی و محدوده دلخواه', icon: Icons.lan_rounded),
        KingFolderEntry(id: 'manual-sni-scan', title: 'اسکن دستی SNI و دامنه', subtitle: 'بررسی مقادیر واردشده', icon: Icons.language_rounded),
        KingFolderEntry(id: 'manual-dns-scan', title: 'اسکن دستی DNS', subtitle: 'بررسی و مقایسه DNS', icon: Icons.dns_rounded),
        KingFolderEntry(id: 'manual-port-scan', title: 'اسکن دستی پورت', subtitle: 'پورت‌های تعیین‌شده توسط کاربر', icon: Icons.settings_ethernet_rounded),
      ],
    ),
    KingFolderEntry(id: 'manual-server-builder', title: 'ساخت دستی سرور', subtitle: 'ساخت و ویرایش پروفایل با ورودی کاربر', icon: Icons.build_circle_rounded),
    KingFolderEntry(id: 'cloudflare-personal-server', title: 'سرور شخصی Cloudflare', subtitle: 'تنظیمات و اتصال سرور شخصی', icon: Icons.cloud_rounded),
    KingFolderEntry(id: 'telegram', title: 'کانال‌ها و پروکسی‌های تلگرام', subtitle: 'کانال‌های منتخب و پروکسی‌های تازه‌سازی‌شده', icon: Icons.telegram),
    KingFolderEntry(id: 'support', title: 'حمایت و پشتیبانی', subtitle: 'راهنما، تماس و حمایت از پروژه', icon: Icons.volunteer_activism_rounded),
    KingFolderEntry(id: 'other-tools', title: 'ابزارهای دیگر', subtitle: 'امکانات جانبی بدون شلوغ‌کردن صفحه اصلی', icon: Icons.widgets_rounded),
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
    indicatorColor: KingHomePalette.blue.withValues(alpha: .16),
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
