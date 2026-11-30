# تحویل و وضعیت اعتبارسنجی — KING VPN

آخرین به‌روزرسانی: ۲۹ نوامبر ۲۰۲۶

## وضعیت فعلی مخزن و انتشار

- مخزن: `cafeeteriaa/King-vpn`
- شاخه توسعه فعال: `feat/king-universal-engine-runtime-v3-20261128`
- آخرین SHA مبنای snapshot پیش از همین بازنویسی سند: `821073005b9eed9cc62c2cbcd4fa3f79a9ddab8a`؛ commit همین بازنویسی سند، HEAD بعدی خواهد شد.
- PR فعال: [#94](https://github.com/cafeeteriaa/King-vpn/pull/94)، باز، Draft و ادغام‌نشده
- شاخه پایه PR: `feat/king-15-engines-hyperconnect-20261128`
- شاخه `main`: `9b36ae7dd9ac0379a3b3b84091752f9322bb649d`؛ در این مرحله تغییر نکرده است.
- هیچ نسخه‌ای منتشر نشده و هیچ APK مربوط به HEAD فعلی برای تحویل تأیید نشده است.
- هیچ تست روی گوشی واقعی یا اپراتورهای ایران در این مرحله انجام نشده است.
- فایل/پروژه `king_vpn-pro` دستکاری نشده است.

## معماری واقعی فعلی

### مالکیت چرخه اتصال

- معماری هدف یک مالک چرخه عمر VPN و TUN است: `KingUniversalEngine`.
- پروتکل‌ها و حمل‌ونقل‌های محلی باید Adapter زیر همین چرخه باشند؛ نباید هرکدام سرویس VPN مستقل یا مالک TUN جدا بسازند.
- NNIE و National Engine نقش تحلیل، تشخیص مسیر، انتخاب منبع و سیاست اتصال را دارند؛ وجود coordinator یا registry به‌تنهایی به معنی وجود موتور تونل عملیاتی نیست.
- سلامت مسیر داخلی و جهانی باید مستقل ارزیابی شود. شکست مقصد جهانی نباید به‌تنهایی اتصال داخلی سالم را در حالت Net Melli رد کند.
- پذیرش اتصال باید بر شواهد data-plane واقعی و عبور ترافیک از تونل متکی باشد، نه صرفاً وضعیت CONNECTED، handshake یا ping.

### وضعیت Adapterها و پروتکل‌ها

رجیستری فعلی `KingProtocolAdapterCatalog` شامل ۱۱ Adapter توصیفی است؛ فقط Xray در وضعیت integrated و selectable است. بقیه هنوز Adapter کامل عملیاتی محسوب نمی‌شوند:

| Adapter | وضعیت فعلی |
|---|---|
| Xray | integrated؛ هسته فعلی از مسیر `flutter_v2ray_client 3.5.0` |
| AmneziaWG | adapter required؛ runtime مشترک AmneziaWG Go هنوز باید واقعاً متصل و آزموده شود |
| WireGuard | adapter required؛ حالت سازگار WireGuard روی runtime مشترک AmneziaWG Go |
| sing-box | adapter required؛ اتصال واقعی Android libbox لازم است |
| Hysteria 2 | adapter required؛ outbound روی runtime مشترک sing-box/libbox |
| Shadowsocks | adapter required؛ runtime واقعی sing-box/libbox لازم است |
| OpenConnect | adapter required؛ نیازمند بررسی و اتصال هسته نگهداری‌شده |
| nthLink | provider-managed؛ به زیرساخت سرویس‌دهنده وابسته |
| Shroudly | local transport؛ مالک VPN/TUN نیست |
| ByeDPI | local transport؛ مالک VPN/TUN نیست |
| PowerTunnel | local transport؛ مالک VPN/TUN نیست |

کاتالوگ شش‌پروتکلی فعلی نیز Xray را integrated و پنج مورد Hysteria 2، sing-box، Shadowsocks، WireGuard و AmneziaWG را scaffold-only علامت می‌زند. Parser و normalizer کانفیگ برای URIها/JSON و پروفایل WireGuard/AmneziaWG، معادل native runtime کامل نیستند. قرارداد `KingProtocolNativeDriver` هنوز باید به bridge واقعی و امن Android متصل شود؛ تا آن زمان این پروتکل‌ها selectable یا production-ready اعلام نمی‌شوند.

### دو لایه خودترمیمی

1. **خودترمیمی زمان اجرا:** تشخیص خطا، تازه‌سازی شواهد شبکه، بازسازی کانفیگ، تعویض DNS و راه‌اندازی مجدد کنترل‌شده موتور فعال. این لایه مجاز به بازنویسی فایل اجرایی Dart/Android در اپ نصب‌شده نیست.
2. **خودترمیمی سورس و پلاگین:** Patch Gate و repair orchestrator تغییرات پیشنهادی را در محیط ساخت ایزوله اعتبارسنجی می‌کنند. این چارچوب به‌تنهایی تضمین نمی‌کند که مدل AI patch معتبر تولید کند یا بدون بررسی انسانی نسخه رسمی منتشر شود.

### وضعیت قابلیت‌ها

- registry و capabilityها readiness را تفکیک می‌کنند؛ مقدار `foundation` یا وجود شناسه در رجیستری به‌تنهایی تضمین‌کننده adapter یا عملکرد انتها‌به‌انتها نیست.
- قابلیت‌های دارای وضعیت `adapter_required` تا زمان اتصال runtime واقعی و تست مربوطه، پیاده‌سازی کامل محسوب نمی‌شوند.
- اسکنرها باید scheduler مرکزی، اجرای سریالی، لغو هنگام اتصال/تغییر شبکه، cursor پایدار و dedup داشته باشند.
- نتیجه DNS، ping، TCP، TLS یا handshake به‌تنهایی اثبات عبور ترافیک تونل نیست.
- مسیر IPv4/IPv6 و DNS leak guard باید مستقل و fail-closed ارزیابی شوند.

## تغییرات اخیر فایل‌های Workflow

### `.github/workflows/build.yml`

Commit: `eb12faab315ac4d491920272bc293fa2415cc011`

- هر اجرای CI گروه concurrency مستقل بر اساس `github.run_id` دارد و اجرای قبلی خودکار لغو نمی‌شود.
- Dart analysis اکنون کل `lib` و `test` را پوشش می‌دهد.
- مسیرهای جمع‌آوری گزارش خطا اصلاح شده‌اند.
- این تغییرات به‌تنهایی نتیجه موفق build را ثابت نمی‌کنند.

### `.github/workflows/king-ai-local-training.yml`

Commit: `2635a1f50602d8d9fcd56bc6a085413062db24d3`

- اجرای GPU training به `main` محدود شده است.
- مسیر JSONL با `realpath` بررسی می‌شود تا فایل نهایی داخل `data/*.jsonl` مخزن باشد؛ traversal و symlink escape رد می‌شوند.
- خروجی فقط candidate برای بررسی مستقل است؛ هیچ مدل یا وزن جدیدی deploy نمی‌شود.

### فایل‌های بررسی‌شده و حفظ‌شده بدون تغییر

- `.github/workflows/king-ai-repair-dataset.yml`: شروط ادغام در main، شاخه `king-ai/`، allowlist، checkهای موفق روی SHA دقیق، تأیید انسانی مستقل و secret scan حفظ شده‌اند. خروجی collector یک PR داده‌ای است.
- `.github/workflows/signed-release.yml`: انتشار فقط از tagهایی که commit آن‌ها در تاریخچه main ادغام شده، با امضای keystore محافظت‌شده و تطبیق fingerprint گواهی APK انجام می‌شود.
- `CHANGELOG_SMART_PILOT_FA.md`: تاریخچه قبلی حفظ شده و گزارش وضعیت فعلی محسوب نمی‌شود.

## شواهد CI فعلی

تمام موارد زیر فقط شواهد GitHub runner هستند. وضعیت نهایی build، artifact و تست دستگاه باید جداگانه بررسی شود.

| Run | Commit | رویداد | نتیجه آخرین مشاهده |
|---|---|---|---|
| [#5656](https://github.com/cafeeteriaa/King-vpn/actions/runs/46294812507) | `eb12faab315ac4d491920272bc293fa2415cc011` | push | **FAILED** در arm64 APK build |
| [#5657](https://github.com/cafeeteriaa/King-vpn/actions/runs/46294819314) | `eb12faab315ac4d491920272bc293fa2415cc011` | PR #94 | در حال اجرا؛ تست‌های متمرکز و unit tests موفق؛ soak چهارمیلیونی در حال اجرا |
| [#5658](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295110401) | `2635a1f50602d8d9fcd56bc6a085413062db24d3` | push | **SUCCESS**؛ تست‌ها، analyze، arm64 APK و بارگذاری هر سه artifact موفق |
| [#5659](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295116641) | `2635a1f50602d8d9fcd56bc6a085413062db24d3` | PR #94 | در حال اجرا؛ source guard و unit tests موفق؛ soak چهارمیلیونی در حال اجرا |
| [#5660](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295589730) | `dc523196439e7b858dcf5940ba8ef95234720432` | push | در حال اجرا در آخرین بررسی |
| [#5661](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295595565) | `dc523196439e7b858dcf5940ba8ef95234720432` | PR #94 | در حال اجرا در آخرین بررسی |
| [#5662](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295743490) | `821073005b9eed9cc62c2cbcd4fa3f79a9ddab8a` | push | در حال اجرا در آخرین بررسی |
| [#5663](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295748765) | `821073005b9eed9cc62c2cbcd4fa3f79a9ddab8a` | PR #94 | در حال اجرا در آخرین بررسی |

> شناسه‌های #5660 و #5661 فقط شماره run هستند؛ لینک‌های دقیق آن‌ها باید از فهرست Actions تأیید شوند و در این سند نباید URL حدسی تلقی شوند.

### موفقیت build و بررسی Artifact در run #5658

- Run [#5658](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295110401) روی commit دقیق `2635a1f50602d8d9fcd56bc6a085413062db24d3` با نتیجهٔ **SUCCESS** پایان یافت.
- Source guard، تست اسکنر ملی، تست journal اسکنر، تست endpointهای IPv4/IPv6، full Flutter unit tests، analyze کل `lib` و `test`، ساخت APK arm64 و بارگذاری artifactها موفق شدند.
- Soak چهارمیلیونی در این run از نوع push اجرا نشد؛ نتیجهٔ آن فقط از run PR جداگانه قابل اعلام است.
- APK: **123,361,542 بایت (117.65 MiB)**؛ SHA-256 محاسبه‌شده از فایل دانلودشده: `ba90579c0c7c5666fcae12659c04ca687e27cde51be8a49c7809ace4b97beec0`.
- Artifactها از GitHub دانلود شدند: APK artifact ID `15323463877`، source artifact ID `15324400756`، symbols artifact ID `15324430533`. هر سه ZIP از نظر ساختار فشرده سالم بودند.
- APK از ZIP خارج شد و نوع فایل Android APK تأیید شد. ZIP سورس شامل یک ZIP داخلی بود؛ ZIP داخلی نیز بدون خطا استخراج/بررسی شد و hash چند فایل کلیدی آن با Git blobهای همان commit تطبیق داشت.
- این Artifactها دقیقاً متعلق به commit `2635a1f...` هستند؛ نه به HEAD جدیدتر `8210730...`. سورس و APK آن run را نباید به‌عنوان خروجی commitهای بعدی معرفی کرد.
- امضای workflow عادی CI، امضای debug key است؛ این خروجی production-signed نیست.

### تحلیل شکست run #5656

- Source-repair guard، تست اسکنر ملی، تست journal اسکنر، تست endpointهای IPv4/IPv6 نت ملی، full Flutter unit tests و Dart analysis کل `lib` و `test` موفق شدند.
- Soak چهارمیلیونی در رویداد push اجرا نشد؛ این مرحله برای رویداد PR در نظر گرفته شده است.
- ساخت APK پس از سه تلاش به علت پاسخ HTTP **429 Too Many Requests** از Maven Central برای artifactهای Kotlin Gradle plugin و وابستگی‌های مرتبط شکست خورد.
- این خطا یک شکست واقعی CI است؛ شواهد نشان می‌دهد علت مستقیم، rate limiting مخزن وابستگی‌ها بوده است، نه شکست تست‌های Dart.
- Artifact گزارش خطا با شناسه `15323746229` بارگذاری شد. APK و ZIP کامل سورس برای این run تولید/بارگذاری نشدند.
- تا وقتی یکی از runهای جدید build arm64 را با موفقیت تمام نکرده و artifact همان SHA بررسی نشده، APK این شاخه قابل تحویل اعلام نمی‌شود.

## برچسب‌های وضعیت

- **IMPLEMENTED:** تغییرات workflow مربوط به حفظ اجرای CI، تحلیل کامل Dart، محدودسازی مسیر dataset و gate اجرای training روی main.
- **TESTED:** مراحل source guard، تست‌های متمرکز اسکنر، IPv4/IPv6 و unit tests فقط برای runهایی که در جدول موفق ثبت شده‌اند.
- **VERIFIED:** محتوای فایل‌های workflow و checkpoint پس از نوشتن مجدداً از GitHub خوانده شده و SHAهای blob/commit تأیید شده‌اند.
- **NOT VERIFIED:** build موفق arm64 برای HEAD فعلی، صحت و امضای APK نهایی، نصب روی گوشی، تونل واقعی، DNS leak، رفتار IPv4/IPv6 در شبکه واقعی و اپراتورهای ایران.
- **NOT DEPLOYED:** هیچ release یا مدل جدیدی منتشر/استقرار نشده است.
- **PRODUCTION VERIFIED:** هنوز هیچ‌یک از قابلیت‌های اتصال VPN با تست واقعی دستگاه/شبکه در این مرحله به این وضعیت نرسیده‌اند.

## محدودیت‌ها و کارهای باقی‌مانده

1. تکمیل و اتصال native runtimeهای sing-box/libbox و AmneziaWG Go، handoff امن TUN و bridge واقعی Android.
2. اتصال OpenConnect یا تصمیم مستند درباره adapter آن؛ حفظ تفکیک provider-managed و local transport از full-tunnel core.
3. تکمیل adapterهای واقعی برای قابلیت‌های transport، DNS، MTU، ECH، MASQUE و DPI؛ وجود شناسه در capability registry کافی نیست.
4. تست واقعی روی اپراتورهای موبایل و ثابت، Wi-Fi، جابه‌جایی شبکه، ترافیک واقعی، DNS leak، IPv4/IPv6، مصرف CPU/RAM و باتری.
5. تکمیل مسیر اسکنر مرکزی با اجرای سریالی، cursor پایدار، dedup، cancellation و اثبات data-plane.
6. بررسی علت rate limiting مخزن وابستگی‌ها و حصول یک build موفق arm64؛ در صورت تکرار، repository/mirror configuration باید در نوبت فایل مربوط به خودش اصلاح شود.
7. چهارمیلیون soak باید در رویداد PR واقعاً اجرا و نتیجه آن ثبت شود؛ skip شدن در push معادل موفقیت soak نیست.

## سیاست انتشار

- PR #94 باید باز و Draft بماند؛ merge به `main` انجام نشود.
- هیچ build یا artifact ناموفق/ناقص به‌عنوان تحویل نهایی معرفی نشود.
- APK عادی CI با debug key ساخته می‌شود و production-signed نیست.
- انتشار رسمی فقط از workflow امضای جداگانه و keystore مالک پروژه انجام شود. کلید یا رمز امضا نباید وارد مخزن، ZIP سورس یا APK شود.
- نصب واقعی و تست شبکه باید جدا از CI و با شواهد ثبت‌شده گزارش شوند.

---

## سابقه تاریخی — ۲۰ نوامبر ۲۰۲۶

آخرین اجرای موفق ثبت‌شده در handoff قبلی، GitHub Actions run **#1259** روی commit `5989d42f9954f6ee324f3b617423e3ba3dc4d98a` بود:
- 137 تست Python/source guard، Flutter tests، Dart analysis و ساخت APK Release-mode arm64-v8a موفق بودند.
- APK برابر 122,754,686 بایت (117.07 MiB) و SHA-256 آن `b3599c2cc1f875bc99798efdf2684ccff6a2787dea0e45245631daf0dfe247f9` بود.
- آن APK با debug key ساخته‌شده در CI امضا شده بود؛ production-signed نبود.
- نصب روی گوشی واقعی، اتصال عملی VPN و آزمون اپراتورهای ایران در آن اجرا انجام نشده بود.

این سابقه فقط وضعیت commit و run مورخ ۲۰ نوامبر است و نباید به‌عنوان وضعیت فعلی شاخه یا مدرک build موفق HEAD جدید استفاده شود.
