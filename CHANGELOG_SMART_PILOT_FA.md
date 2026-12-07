# تغییرات اعمال‌شده روی King VPN v8.5

## تغییرات این بسته

1. فقط سه کاشی از شبکه ابزارهای صفحه اصلی حذف شدند:
   - «پروفایل‌ها» (کاشی ابزار؛ تب ناوبری پایین صفحه دست‌نخورده است)
   - «حالت شبکه» (کاشی ابزار)
   - «تست کامل خودکار (همه‌ی مسیرها)» (کاشی ابزار)
2. سایر کاشی‌ها و مسیرهای ابزار موجود در `UiTools` حفظ شدند؛ از جمله:
   - سرور واسط و بازه‌های IP نت ملی
   - اسکنر DNS، اسکن خودکار IP، اسکن SNI و پورت
   - تنظیمات جعل SNI
   - ارتباط با ادمین و لینک‌های اشتراک کانفیگ
   - ساخت سرور شخصی و ساخت خودکار سرور Cloudflare
   - خرید سرور شخصی و کانال‌های تلگرامی
   - IP تمیز، پروکسی تلگرام، کانفیگ‌های من، سرورهای AI
   - اتصال با IP، CDN/Cloudflare، Reality، WebSocket و حمایت از ما
   - راهنما
3. عنوان وضعیت موتور محلی به «خلبان هوشمند ∞» تغییر داده شد؛ منطق موتور موجود King Pro حفظ شده است.
4. تب پایین «پروفایل» حذف نشده است؛ این تب قبلاً مسیر واردکردن/مدیریت داده را باز می‌کرد و با کاشی «پروفایل‌ها» یکی نیست.
5. فیلتر کشور و انتخاب کشورها در نوار فیلتر و صفحه سرورها دست‌نخورده باقی مانده‌اند.

## محدودیت اعتبارسنجی

- این بسته از سورس v8.5 موجود ساخته شده است.
- در محیط آماده‌سازی، ابزارهای `flutter` و `dart` در دسترس نبودند؛ بنابراین `flutter analyze`، build اندروید و تست روی دستگاه اجرا نشده‌اند.
- فایل‌های `plugin_source_reference/` نسخه‌های سورس پلاگین ارسالی کاربر هستند و برای مرجع/ممیزی نگه داشته شده‌اند. گردش Build فعلی مخزن همچنان وابستگی `flutter_v2ray_client:3.5.0` را طبق workflow نصب و patch می‌کند.
- در تغییرات 2026-11-18 مسیر تشخیص شبکه، اصلاحات ایمنی اسکن و چارچوب امن تعمیر/اعتبارسنجی Patch تقویت شده‌اند. هیچ موتور اضافی در این نسخه اضافه یا نگهداری نمی‌شود.

## آماده‌سازی برای GitHub و یکپارچه‌سازی رنگ‌ها

- workflow ساخت اندروید به CI بدون نیاز اجباری به کلید امضای خصوصی تبدیل شد؛ خروجی آن APK آزمایشی Debug به‌صورت Artifact است.
- اجرای خودکار workflow روی push به `main`/`master` و Pull Request فعال شد؛ اجرای دستی نیز از Actions ممکن است.
- `README.md` راهنمای بارگذاری در GitHub، اجرای workflow، ساخت محلی و محدودیت‌های انتشار را اضافه می‌کند.
- رنگ‌های برجسته ناهمگون در صفحات کمکی به پالت ثابت ذغالی/سرمه‌ای/طلایی مات/سفید و خاکستری تبدیل شدند تا ظاهر رنگارنگ نباشد.
- `.gitattributes` برای پایان‌خط یکنواخت و `.gitignore` برای خروجی‌های Flutter/Android تکمیل شدند.


## 2026-11-18 — Infinity architecture foundation

- مسیر اجرایی موجود Xray/V2Ray حفظ شد؛ رجیستری و placeholderهای مربوط به موتورهای اضافی حذف شدند.
- اضافه‌شدن مدل سلامت مستقل Domestic/Global و شرط پذیرش تونل مبتنی بر data-plane.
- اضافه‌شدن سیاست خودترمیمی با جلوگیری از تعمیر بی‌دلیل، rollback پس از شکست و مسیر Patch سورس ایزوله.
- اضافه‌شدن Patch Gate برای جلوگیری از path traversal، secret leakage و تغییر خودکار فایل‌های محافظت‌شده.
- گسترش CI برای اجرای تمام تست‌های Flutter و تست محافظ Patch.
- این تغییرات هنوز Build یا تست دستگاه محسوب نمی‌شوند؛ CI باید نتیجه را تأیید کند.

- خلبان محلی اکنون مسیر تشخیص قبل از اتصال دارد و gate تلگرام با data-plane متناسب با شبکه جایگزین شد؛ در حالت ملی، قطع تلگرام/جهانی نباید تونل داخلی سالم را رد کند.

- watchdog حالت ملی به probe داخلی متصل شد؛ سنجش سرعت Cloudflare، Telegram health gate و رتبه‌بندی پینگ جهانی دیگر نباید اتصال داخلی را failover کنند.
- خودترمیم فقط پس از اثبات data-plane سالم، اصلاح را موفق اعلام می‌کند؛ زمان پایداری با قطع اتصال reset می‌شود.
- ابزار repair orchestrator برای تست Patch در کپی موقت و بدون دستکاری سورس اصلی اضافه شد.

- گزارش خطاهای runtime با محدودیت تعداد و حذف خودکار لینک کانفیگ، UUID و مقادیر credential اضافه شد تا خوراک ایمن‌تری برای تحلیل/تعمیر سورس فراهم شود.


## اصلاحات تکمیلی 2026-11-18

- گیت اتصال اولیه، نردبان پروتکل و بررسی پوشه سرورهای شخصی در حالت ملی از probe داخلی استفاده می‌کنند.
- اسکن IP فقط endpointهای کانفیگ و IPهای دقیق را بررسی می‌کند؛ اسکن همسایگی /24، دامنه‌های عمومی نامرتبط و پیمایش همه پورت‌ها حذف شدند.
- cursor بلوک‌های CIDR چرخشی شد تا بلوک‌های انتهایی در اجرای تکراری گرسنه نمانند.
- اسکن DNS و IP پس‌زمینه ترتیبی شدند و کلید اصلی خاموش/روشن بودن اسکن IP در تمام مسیرهای خودکار اعمال می‌شود.
- پورت IP کشف‌شده در URI واقعی کانفیگ نوشته می‌شود؛ نتیجه Core-only به‌عنوان Clean IP ارتقا داده نمی‌شود.
- DoH با پاسخ DNS JSON واقعی اعتبارسنجی می‌شود؛ تغییر SNI نیز TLS certificate validation را خاموش نمی‌کند.
- CI با pipefail تنظیم شد تا شکست تست، analyze یا build پشت tee پنهان نماند.

- تنظیمات DNS امن و مسیر‌یابی ایران به مسیر نهایی ساخت کانفیگ متصل شدند؛ RouteOnly حتی در inbound بدون sniffing قبلی نیز اعمال می‌شود.
- parserهای V2Ray در مرحله CI برای WS/VMess/VLESS/Trojan/Shadowsocks سخت‌سازی شدند؛ DoH و DNS answer validation دقیق‌تر شد.
- اسکن خودکار به endpointهای دقیق محدود شد و scheduler DNS/IP از رقابت هم‌زمان جلوگیری می‌کند.


## 2026-11-18 — Unified Smart Pilot revision

- دکمه‌ی اصلی صفحه اکنون تنها کنترل اتصال خلبان هوشمند است؛ شروع، توقف و لغو عملیات از همان کنترل انجام می‌شود.
- دکمه‌ی مستقل «جستجوی سرور با نت ملی» و کنترل‌های جداگانه‌ی خلبان AI/محلی از صفحه‌ی اصلی حذف شدند؛ ماژول‌های موتور ملی و ابزارهای پروتکل حذف نشده‌اند.
- انتخاب راهبرد داخلی/جهانی به تابع سیاست مستقل با حداقل دو نمونه‌ی معتبر سپرده شد؛ شواهد ناقص باعث تغییر حدسی حالت نمی‌شوند.
- سلامت data-plane داخلی دیگر به‌عنوان سلامت جهانی پذیرفته نمی‌شود.
- رنگ‌های پایه به گرافیت و آبی خاکستری متوسط با طلایی مات تغییر کردند.
- مسیر Artifact در CI با خروجی واقعی دستور build بدون split هماهنگ شد (`app-debug.apk`).
- تست‌های محافظ معماری و مسیر Artifact اضافه شدند. تست‌های Python در این محیط اجرا شده‌اند؛ Flutter/Dart در محیط آماده‌سازی نصب نبودند و اجرای `flutter test`، `flutter analyze` و APK build در اینجا ممکن نشد.


## 2026-11-20 — تأیید CI و اصلاح وضعیت مستندات

- اجرای GitHub Actions شمارهٔ 1210 روی commit `9f27afca4399464b624df7034307ec04b9730462` موفق شد.
- 122 تست Python/source guard، تست‌های Flutter، تحلیل Dart و ساخت APK اندروید Release-mode برای arm64-v8a با موفقیت پایان یافتند.
- خروجی APK برابر 122,754,686 بایت (117.07 MiB) است؛ SHA-256: `c729f0d8faf6da3deed2786ee4755f4614357bab1fa7919b147d519e10d1081b`.
- APK این workflow با debug key تولیدشده در CI امضا می‌شود و نسخهٔ production-signed نیست؛ انتشار رسمی باید از workflow امضای جداگانه با keystore مالک پروژه انجام شود.
- نصب روی دستگاه واقعی، اتصال عملی VPN و آزمون اپراتورهای ایران در این اجرا انجام نشده‌اند.
- یادداشت‌های قدیمی همین فایل دربارهٔ نبود Flutter/Dart یا اجرا نشدن build، تاریخچهٔ وضعیت 2026-11-18 هستند و نباید به‌عنوان وضعیت فعلی خوانده شوند.


## 2026-11-20 — تکمیل محافظت چرخهٔ عمر چت و تأیید CI

- اجرای GitHub Actions شمارهٔ 1249 روی commit `595ad6d00cea283b7428ba20d50fb7ed51f5fabb` موفق شد.
- 128 تست Python/source guard، تست‌های Flutter، تحلیل Dart و ساخت APK اندروید Release-mode برای arm64-v8a موفق شدند.
- APK برابر 122,754,686 بایت (117.07 MiB) است؛ SHA-256: `a0a53e53543065f79e0b105439641212fdd320234e586fb64313e3219282bf66`.
- callback ارسال گفتار پس از بسته‌شدن صفحهٔ چت دیگر به کنترلر آزادشده دسترسی پیدا نمی‌کند؛ پس از پایان استنتاج نیز صدای دیرهنگام شروع نمی‌شود.
- APK با debug key ساخته‌شده در CI امضا شده است؛ نصب روی دستگاه واقعی و اتصال VPN روی شبکهٔ واقعی هنوز انجام نشده‌اند.

## 2026-11-20 — اصلاح چرخهٔ عمر Cloudflare و تأیید CI شمارهٔ 1259

- در `lib/king_extras2.dart`، مسیرهای `_deploy()` و `_deployBatch()` پس از ذخیرهٔ ناهمگام API Token اکنون پیش از `setState` وضعیت `mounted` را بررسی می‌کنند.
- مسیر استقرار تکی پس از نوشتن اطلاعات امن و افزودن لینک به پوشهٔ سرورهای شخصی نیز پیش از به‌روزرسانی نهایی رابط، محافظ `mounted` دارد.
- آزمون source guard جدید، ترتیب ذخیرهٔ توکن ← محافظ `mounted` ← تغییر وضعیت را در هر دو مسیر و نیز ترتیب ذخیره در پوشه ← محافظ ← به‌روزرسانی لینک را کنترل می‌کند.
- GitHub Actions run **#1259** روی commit `5989d42f9954f6ee324f3b617423e3ba3dc4d98a` موفق شد: **137 تست Python/source guard**، تست‌های Flutter، تحلیل Dart و ساخت APK Release برای arm64-v8a.
- APK: **122,754,686 بایت (117.07 MiB)**؛ SHA-256: `b3599c2cc1f875bc99798efdf2684ccff6a2787dea0e45245631daf0dfe247f9`.
- APK با debug key تولیدشده در CI امضا شده است؛ تست نصب، تونل VPN و شبکهٔ واقعی روی دستگاه انجام نشده‌اند. امضای production همچنان نیازمند keystore مالک پروژه است.

## 2026-12-06 — Session 35: transport cancellation and run lifecycle hardening

- Replaced the measurement-only `HttpURLConnection` path with owned HTTP/HTTPS sockets so cancellation and total deadlines can close blocked reads on direct and proxy routes.
- HTTPS now uses the platform trust store and explicit hostname verification. HTTPS over an HTTP proxy uses CONNECT then a verified TLS socket; no certificate-validation bypass was added.
- Bounded HTTP status/header parsing; Content-Length and chunked payload accounting; redirects remain refused; user-info URLs and non-HTTP(S) schemes are rejected before EVIDENCE budget charge.
- Cancellation now marks the associated run ledger entry CANCELLED. End timestamps round up to milliseconds to avoid accepting late results due to truncation.
- New loopback/JVM checks cover proxy cancellation, deadline interruption, payload byte accounting, URL user-info refusal, TLS verification configuration, and run cancellation state.
- Android build/device verification and production service wiring remain open; see `KING_PROJECT_PROGRESS.md` Session 35.


## 2026-12-06 — Session 39: Xray adapter lifecycle hardening

- شکست موقت راه‌اندازی کنترلر بومی دیگر به‌صورت دائمی latch نمی‌شود؛ تلاش بعدی می‌تواند راه‌اندازی را تکرار کند.
- هنگام بازسازی سرویس اندروید، context و listener جاری دوباره متصل می‌شوند؛ اگر کنترلر اولیه آماده نشده باشد، refresh مسیر کامل initialization را دوباره اجرا می‌کند.
- شروع Xray با session خالی یا TUN FD نامعتبر رد می‌شود؛ خطاهای JNI/LinkageError به diagnostic محدود و قابل‌ردیابی تبدیل می‌شوند.
- `KingVpnService` در صورت شکست refresh، پیش از ایجاد TUN یا شروع هسته fail-closed می‌کند. مالکیت TUN همچنان در سرویس باقی می‌ماند.
- تست JVM با stub و تست‌های قرارداد اتصال/رگرسیون اضافه شدند. این تغییرات به‌تنهایی به معنی تکمیل هسته، build اندروید یا تأیید اتصال واقعی نیستند.
