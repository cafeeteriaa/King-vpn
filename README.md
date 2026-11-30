# KING VPN — Smart Pilot و Universal Engine

مخزن سورس برنامهٔ اندرویدی KING VPN است. سورس اصلی، فایل‌های Android، اسکریپت آماده‌سازی Flutter و تست‌ها در این مخزن نگهداری می‌شوند. APK از پیش داخل مخزن نیست؛ GitHub Actions آن را از commit مشخص می‌سازد.

> **اصل مهم:** وضعیت «در کاتالوگ»، «قابل parse»، «دارای scaffold»، «متصل به native runtime» و «تأییدشده روی دستگاه واقعی» یکسان نیستند. فقط قابلیتی که runtime واقعی، تست مربوط و شواهد عملی دارد باید عملیاتی اعلام شود.

## قابلیت‌های اصلی

- اتصال هوشمند Smart Pilot با تفکیک شواهد مسیر Domestic و Global و انتخاب سیاست متناسب با وضعیت شبکه.
- پشتیبانی از سناریوی Net Melli؛ قطع مقصدهای جهانی به‌تنهایی نباید مسیر داخلی سالم را مردود کند.
- اسکنرهای DNS، IP، SNI، پورت و منابع سرور با cursor و حافظهٔ پایدار.
- مدیریت کانفیگ‌ها و منابع سرور، Cloudflare/CDN، Reality، WebSocket و مسیرهای پروکسی.
- ابزارهای شبکه و تشخیص سلامت، گزارش خطای پاک‌سازی‌شده، خودترمیمی کنترل‌شده و rollback.
- تفکیک امنیت DNS، مسیر IPv4/IPv6 و شواهد واقعی عبور ترافیک از تونل.

فهرست قابلیت‌ها به معنی تضمین دسترسی در تمام اپراتورها، شهرها یا شبکه‌ها نیست. نتیجهٔ ping، DNS، TCP، TLS یا handshake به‌تنهایی اثبات عبور ترافیک از تونل نیست.

## معماری موتور و وضعیت پروتکل‌ها

### مالکیت واحد تونل

- هدف معماری، یک مالک lifecycle برای اتصال و یک مالک Android `VpnService` برای TUN است.
- پروتکل‌ها و transportهای محلی باید Adapter زیر همین چرخه باشند؛ نباید سرویس VPN مستقل یا TUN دوم ایجاد کنند.
- `KingUniversalEngine` و capability registry مسئول هماهنگی lifecycle، شواهد شبکه، اسکن، سیاست مسیر، امنیت، منابع و recovery هستند.
- NNIE و National Engine اجزای تحلیل شواهد، انتخاب مسیر و مدیریت اسکن هستند؛ وجود آن‌ها به معنی موتور تونل مستقل نیست.

### وضعیت واقعی Adapterها

کاتالوگ فعلی ۱۱ Adapter توصیفی دارد. در نسخهٔ فعلی فقط Xray در وضعیت integrated و selectable است:

| Adapter | نوع | وضعیت |
|---|---|---|
| Xray | full-tunnel core | هستهٔ فعال فعلی؛ از مسیر `flutter_v2ray_client 3.5.0` |
| AmneziaWG | full-tunnel core | نیازمند اتصال واقعی AmneziaWG Go و handoff امن TUN |
| WireGuard | full-tunnel core | نیازمند runtime مشترک AmneziaWG Go در حالت سازگار WireGuard |
| sing-box | full-tunnel core | نیازمند اتصال واقعی Android libbox |
| Hysteria 2 | full-tunnel core | نیازمند Hysteria 2 outbound روی sing-box/libbox |
| Shadowsocks | full-tunnel core | نیازمند اتصال sing-box/libbox |
| OpenConnect | full-tunnel core | نیازمند adapter اندرویدی نگهداری‌شده و بررسی وابستگی |
| nthLink | provider-managed | وابسته به زیرساخت سرویس‌دهنده |
| Shroudly | local transport | transport محلی؛ مالک TUN/VPN نیست |
| ByeDPI | local transport | transport محلی؛ مالک TUN/VPN نیست |
| PowerTunnel | local transport | transport محلی؛ مالک TUN/VPN نیست |

کاتالوگ شش‌پروتکلی شامل Xray، Hysteria 2، sing-box، Shadowsocks، WireGuard و AmneziaWG است. Parser و normalizer فعلی می‌تواند برخی URIها، JSON و پروفایل‌های WireGuard/AmneziaWG را اعتبارسنجی و به قالب داخلی تبدیل کند؛ این موضوع **اتصال native runtime را ثابت نمی‌کند**. پنج پروتکل جدید تا تکمیل bridge واقعی Android و آزمون start/stop، handoff TUN و data-plane غیرقابل انتخاب باقی می‌مانند.

جزئیات طراحی و upstreamهای در حال بررسی: `docs/KING_FIVE_PROTOCOL_NATIVE_RUNTIME.md` و `docs/KING_UNIVERSAL_ENGINE.md`.

## Smart Pilot و Net Melli

- شواهد داخلی و جهانی مستقل جمع‌آوری می‌شوند؛ نمونه‌های ناقص یا اقلیت پاسخ‌گو نباید باعث تغییر حدسی راهبرد شوند.
- ماتریس probe در طراحی فعلی از چند مقصد مستقل داخلی و جهانی استفاده می‌کند و برای طبقه‌بندی قطعی به quorum نیاز دارد.
- TLS reachability فقط شواهد دسترسی به مقصد است؛ اثبات عبور payload از VPN نیست.
- پس از اتصال، اعتبارسنج واقعی باید درخواست و پاسخ داده را از مسیر core/TUN بسنجد.
- سیاست Global Speed بر اندازه‌گیری تازهٔ RTT، throughput، loss و jitter تکیه دارد. سیاست Net Melli reliability-first است و نباید با امتیازدهی Global مخلوط شود.
- با تغییر شبکه، شواهد قدیمی باید منقضی و دوباره جمع‌آوری شوند.

## اسکنرها و منابع پایدار

- اسکن‌ها باید از scheduler مرکزی و اجرای سریالی عبور کنند؛ اسکن تکراری/موازی، مصرف بی‌رویهٔ منابع و رقابت با اتصال فعال مجاز نیست.
- اتصال VPN یا تغییر شبکه باید عملیات اسکن ناسازگار را لغو کند.
- cursor، dedup و retry باید پایدار باشند؛ شکست موقت یک هدف نباید باعث حذف دائمی آن شود.
- نتیجهٔ scanner فقط با معیار متناسب با هدفش ثبت می‌شود. DNS، ping، TCP، TLS و handshake جایگزین data-plane validation نیستند.
- ظرفیت ذخیره‌سازی منابع آفلاین، پوشهٔ سرورهای سالم و inventory مربوط به IP Clean سیاست‌های جدا دارند و نباید با هم ادغام یا بی‌دلیل محدود شوند.

## امنیت و خودترمیمی

1. **خودترمیمی زمان اجرا:** تشخیص خطا، تازه‌سازی شواهد، بازسازی کانفیگ، اصلاح DNS و restart کنترل‌شدهٔ موتور فعال. این مسیر نباید فایل اجرایی Dart/Android اپ نصب‌شده را بازنویسی کند.
2. **خودترمیمی سورس:** Patch Gate و repair orchestrator تغییرات پیشنهادی را در کپی موقت و محیط ساخت اعتبارسنجی می‌کنند. موفقیت تست/بیلد باید واقعی باشد و merge/انتشار نیازمند gate و بررسی انسانی است.
3. گزارش‌های runtime باید پیش از خروج از حافظه از لینک کانفیگ، UUID، token، password و credential پاک‌سازی شوند.
4. تغییرات فایل‌های native، signing، Gradle، dependency و CI نباید از مسیر patch خودکارِ بدون بررسی عبور کنند.
5. سلامت IPv4، IPv6 و DNS باید با سیاست fail-closed بررسی شود؛ تنظیم route به‌تنهایی تضمین نبود leak روی تمام دستگاه‌ها نیست.

فایل‌های اصلی: `lib/network_health.dart`، `lib/self_repair_policy.dart`، `lib/errjournal.dart`، `tools/patch_gate.py` و `tools/repair_orchestrator.py`.

## اجزای کمکی KING AI در این مخزن

این مخزن دارای تعدادی ابزار کمکی/قدیمی مرتبط با گزارش خطا، patch gate و جمع‌آوری دادهٔ آموزشی است. این موارد به معنی ادغام پروژهٔ مستقل KING AI با data-plane VPN یا آماده بودن یک عامل خودمختار production نیستند.

- Collector دادهٔ آموزشی فقط PRهای ادغام‌شده و allowlisted با checkهای موفق، تأیید انسانی مستقل و secret scan را می‌پذیرد.
- مسیر QLoRA فقط روی runner محلی GPU و از طریق workflow جداگانه اجرا می‌شود؛ خروجی آن candidate برای بررسی مستقل است.
- هیچ وزن مدلی از این workflow به‌صورت خودکار در اپ منتشر یا جایگزین نمی‌شود.
- اتصال VPN نباید به مدل AI، API ابری یا runner آموزشی وابسته باشد.

اسناد مرتبط: `docs/KING_AI_SOFTWARE_ENGINEER_FA.md`، `docs/KING_AI_AUTONOMOUS_MAINTENANCE.md` و `docs/KING_AI_GPU_RUNNER_SETUP.md`.

## ساخت APK با GitHub Actions

Workflow اصلی: `.github/workflows/build.yml` با نام **King VPN Android CI**.

- اجرا روی push به شاخه‌های تعریف‌شده، Pull Request و اجرای دستی از Actions.
- ابتدا source guards و تست‌های Flutter اجرا می‌شوند؛ سپس Dart analysis و ساخت APK arm64.
- خروجی موفق شامل APK Release-mode برای `arm64-v8a`، نمادهای obfuscation و ZIP سورس کامل به‌همراه میزبان Flutter/Android تولیدشده است.
- هر اجرای CI شناسهٔ مستقل دارد و اجرای قبلی نباید با push جدید خودکار لغو شود.
- برای PRهای مشخص، soak چهارمیلیونی منابع آفلاین نیز اجرا می‌شود؛ اگر مرحله skip شود، نباید موفق اعلام شود.

### دریافت Artifact

1. از تب **Actions**، run مربوط به commit موردنظر را باز کن.
2. پیش از دریافت، SHA مربوط به run را با commit موردنظر مقایسه کن.
3. Artifact با نام `king-vpn-arm64-release-*` را دانلود و ZIP بیرونی را استخراج کن؛ فایل APK داخل آن قرار دارد.
4. Artifact با نام `king-vpn-full-source-*` نیز ZIP بیرونی GitHub Artifact است؛ پس از استخراج آن، ZIP سورس داخلی را هم استخراج کن.
5. پوشهٔ `build_app/` در ZIP سورس، میزبان تولیدشده برای بازکردن در Android Studio است. سورس اصلی در `lib/`، تست‌ها در `test/` و فایل‌های Android در `android_src/` باقی می‌مانند.
6. Artifactها و ZIPها را فقط به همان commit و run نسبت بده؛ فایل یک run قدیمی، خروجی HEAD جدید نیست.

APK workflow عادی با debug key تولیدشده در CI امضا می‌شود؛ Release-mode بودن به معنی production-signed بودن نیست. نصب روی گوشی واقعی و اتصال VPN روی شبکه واقعی، تست‌های جداگانه‌اند.

## انتشار رسمی

Workflow مستقل: `.github/workflows/signed-release.yml`.

- با push تگ نسخه‌ای به قالب `vMAJOR.MINOR.PATCH` اجرا می‌شود.
- commit تگ باید از قبل در تاریخچهٔ `main` ادغام شده باشد.
- keystore و رمزها فقط از GitHub Secrets خوانده می‌شوند.
- fingerprint گواهی APK با گواهی keystore تطبیق داده می‌شود.
- پس از موفقیت، GitHub Release، فایل SHA-256 و manifest به‌روزرسانی مالک‌مدیریت‌شده منتشر می‌شوند.

Secrets لازم: `ANDROID_KEYSTORE_BASE64`، `ANDROID_KEYSTORE_PASSWORD`، `ANDROID_KEY_ALIAS`، `ANDROID_KEY_PASSWORD` و `KING_UPDATE_GIST_TOKEN`. هیچ کلید یا رمز امضا نباید در Git، ZIP سورس یا APK قرار گیرد.

## ساخت محلی

نیازمندی‌های مسیر مشابه CI:
- Flutter stable؛ نسخهٔ دقیق را از لاگ همان GitHub Actions run بررسی کن.
- Java 21 و Android SDK/Build Tools سازگار با workflow.
- Python 3 و ابزارهای معمول shell/zip.

مخزن میزبان Flutter آماده ندارد. مسیر CI ابتدا پروژهٔ Android/Flutter را در `build_app/` می‌سازد، سورس `lib/` و `test/` را کپی می‌کند، dependencyها را resolve می‌کند، سپس `prepare_android.py` و `patch_plugin.py` را اجرا می‌کند. برای تکرار build محلی، همین ترتیب را دنبال کن.

## ساختار مهم

- `lib/` — سورس Dart برنامه، موتور هماهنگ‌کننده، سیاست شبکه و ابزارها
- `android_src/` — فایل‌های اختصاصی Android/Java/Kotlin که در مرحله آماده‌سازی کپی می‌شوند
- `plugin_source_reference/` — سورس مرجع پلاگین برای ممیزی؛ جایگزین خودکار dependency در build نیست
- `test/` — تست‌های واحد، source guards و تست‌های سیاست/معماری
- `tools/` — اسکریپت‌های آماده‌سازی Android، patch gate، repair orchestrator، تشخیص build و ابزارهای آموزشی
- `.github/workflows/build.yml` — CI تست و APK آزمایشی
- `.github/workflows/signed-release.yml` — انتشار APK امضاشده
- `prepare_android.py` — آماده‌سازی Manifest، Gradle و فایل‌های Native
- `patch_plugin.py` — اصلاح سازگاری پلاگین V2Ray در محیط build

## وضعیت اعتبارسنجی

- **IMPLEMENTED** فقط برای کدی که در سورس وجود دارد؛ readiness کاتالوگ به معنی اتصال native نیست.
- **TESTED** فقط برای تستی که واقعاً در run مشخص اجرا و موفق شده است.
- **VERIFIED** فقط برای artifactی که از همان run دانلود و بررسی شده است.
- **DEPLOYED** فقط پس از انتشار واقعی.
- **PRODUCTION VERIFIED** فقط پس از تست واقعی دستگاه/شبکه و شواهد ثبت‌شدهٔ تونل.

وضعیت فعلی CI و محدودیت‌های شناخته‌شده در `CONTINUATION.md` و `FINAL_HANDOFF_FA.md` ثبت می‌شود. آخرین وضعیت run را همیشه در GitHub Actions بررسی کن؛ نتیجهٔ قدیمی را به HEAD جدید تعمیم نده.

## زبان و رابط

رابط برنامه فارسی و راست‌به‌چپ است. جهت بصری محصول بر پایهٔ گرافیت، آبی خاکستری، طلایی مات و متن روشن است.
