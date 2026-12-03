import 'dart:async';
import 'network_health.dart';
import 'king_local_ai.dart';
import 'king_ai_console.dart';
import 'king_chat_page.dart';
import 'king_ai_background.dart';
import 'king_ai_owner_auth.dart';
import 'king_command_safety.dart';
import 'fresh_resource_store.dart';
import 'fresh_resources_page.dart';
import 'package:local_inference_flutter/local_inference_flutter.dart' as local_inference;
import 'update_integrity.dart';
import 'errjournal.dart';
import 'dart:ui' as ui;
import 'package:flutter/foundation.dart' show compute, ValueListenable;
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_v2ray_client/flutter_v2ray.dart';

import 'package:http/http.dart' as http;
import 'package:path_provider/path_provider.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:installed_apps/app_info.dart';
import 'package:installed_apps/installed_apps.dart';
import 'package:permission_handler/permission_handler.dart';
import 'prefs_store.dart';
import 'online_count.dart'; // ONLINECOUNT: شمارش کاربران آنلاین
import 'nnie_core.dart'; // NNIE: کد خالص و قابل تست
import 'own_vpn.dart'; // KINGVPN: سرویس VPN خودمان (پیش‌فرض خاموش)
import 'king_connection_source_mode.dart'; // چهار مسیر مستقل انتخاب منبع اتصال
import 'king_auto_switch.dart'; // تنها مالک چرخه‌عمر اتصال VPN
import 'king_unified_network_engine.dart'; // تنها زمان‌بند مرکزی اسکن‌ها
import 'king_unified_phase_adapters.dart';
import 'king_network_engines.dart';
import 'king_transport_compatibility_pipeline.dart'; // validated DNS/transport/routing composition; no fingerprint impersonation
import 'king_capability_registry.dart';
import 'package:crypto/crypto.dart'; // فیکس ۱: sha256 برای APK آپدیت
import 'package:flutter_secure_storage/flutter_secure_storage.dart'; // فیکس ۲: کلیدهای AI
import 'package:speech_to_text/speech_to_text.dart' as stt;
import 'king_voice_output.dart';
import 'package:webview_flutter/webview_flutter.dart';
import 'package:url_launcher/url_launcher.dart';
import 'tg_proxy.dart' show tgProxyRow; // فقط پروکسی تلگرام
import 'nat_ip_scan.dart'; // اسکن TCP آدرس IP و دامنه
import 'help_page.dart';
import 'conn_specs.dart';
import 'personal_folder.dart'; // پوشه‌ی «سرورهای شخصی»
import 'king_extras2.dart'; // KINGEXTRAS: share sheet / UUID / check-host.net
part 'iran_ai_extras.dart';
part 'npv_am_extras.dart';
part 'nat_ultra.dart';
part 'net_diag.dart';
part 'extras_plus.dart';
part 'nip_scan.dart';
part 'donate.dart';
part 'ads_remote.dart';
part 'king_heal.dart';
part 'update_check.dart';
part 'server_shop.dart';
part 'telegram_channels.dart';
part 'backup_restore.dart'; // BKPRESTORE
part 'dns_scanner.dart'; // DNSSCAN
part 'ip_auto_scan.dart'; // IPAUTO: اسکن خودکار IP با هسته، جدا از نت ملی
part 'auto_scanners.dart'; // AUTOSCAN: اسکن خودکار SNI و پورت
part 'ip_isp_ranges.dart'; // IPAUTO-ISP: بازه‌های ISP/دیتاسنتر ایرانی (از داده‌ی ASN)
part 'sub_groups.dart'; // SUBGROUP
part 'ultimate_extras.dart';
part 'auto_test.dart';
part 'net_state.dart';
part 'national_engine.dart'; // NNIE: هوشمندسازی حالت موجود نت ملی، بدون دکمه جدید

// One rewarded ad = one 4 hour session. When the 4 hours end the VPN is cut
// and the next connect shows the ad again. Automatic server switches (bad
// ping / low speed / dead server) never show an ad and never end the session.
// Ad gate = the in-app AdPage (no AdMob). Set requireRewardedAd to false to remove it.
bool requireRewardedAd = true; // تبلیغ فعال؛ اعضای کانال تلگرام (adFreeMember) تبلیغ نمی‌بینند
// JOINADS: عضو کانال = بدون تبلیغ. true وقتی کاربر کانال را باز کرد و به اپ برگشت.
bool adFreeMember = false;
bool _joinPending = false; // کانال باز شد؛ با برگشت به اپ عضویت ثبت می‌شود
bool _appFg = true; // اپ در پیش‌زمینه است (برای کم‌کردن CPU در پس‌زمینه)
Completer<void>? _uiJoinDone; // تا دیالوگ کانال بسته نشده تبلیغ نمی‌آید
Future<void> adFreeSave() async {
  try {
    final p = await SharedPreferences.getInstance();
    await p.setBool('ad_free_member', adFreeMember);
  } catch (e, stk) {
    logError(e, stk);
  }
}
Future<void> adFreeLoad() async {
  try {
    final p = await SharedPreferences.getInstance();
    adFreeMember = p.getBool('ad_free_member') ?? false;
  } catch (e, stk) {
    logError(e, stk);
  }
}