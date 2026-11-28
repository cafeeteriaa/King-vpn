# وضعیت پیاده‌سازی King VPN — به‌روزرسانی 2026-11-20

## معماری فعلی
- مسیر تونل فعال پروژه از طریق `flutter_v2ray_client 3.5.0` و هستهٔ Xray/V2Ray اجرا می‌شود. NNIE و National Engine اجزای خلبان، تحلیل شواهد و انتخاب مسیرند، نه موتورهای تونل مستقل.
- رابط اصلی از یک کنترل اتصال خلبان برای شروع/توقف استفاده می‌کند؛ ابزارهای پروتکل و صفحات کمکی حذف نشده‌اند.
- سلامت مسیر داخلی و جهانی جداگانه ارزیابی می‌شود. شکست probe جهانی به‌تنهایی نباید مسیر داخلی سالم را رد کند.
- خودترمیم زمان اجرا باید بر شواهد data-plane تکیه کند و اجازهٔ بازنویسی فایل اجرایی Dart/Android در اپ نصب‌شده را ندارد.
- اسکن خودکار IP به endpointهای دقیق کانفیگ/حافظه محدود شده؛ اسکن گستردهٔ CIDR عمومی، همسایگی /24 و پورت‌گردی خودکار حذف شده است.
- تغییر SNI نباید اعتبارسنجی گواهی TLS را خاموش کند؛ پاسخ‌های DoH و DNS با اعتبارسنجی ساختاری بررسی می‌شوند.
- parserهای پلاگین در مرحلهٔ ساخت برای WS، VMess، VLESS، Trojan و Shadowsocks سخت‌سازی می‌شوند.
- ابزارهای Patch Gate و repair orchestrator برای آزمایش تغییرات در کپی ایزوله وجود دارند؛ این چارچوب به‌تنهایی به معنی تولید خودکار patch معتبر توسط مدل AI یا انتشار خودکار production نیست.

## آخرین اعتبارسنجی CI
- GitHub Actions run **#1259** با commit `5989d42f9954f6ee324f3b617423e3ba3dc4d98a` با نتیجهٔ موفق پایان یافت.
- تست‌های Python/source guard: **137 تست موفق**؛ `flutter test` و `flutter analyze --no-fatal-warnings --no-fatal-infos` نیز موفق شدند.
- ساخت APK اندروید Release-mode برای `arm64-v8a` موفق شد.
- APK: **122,754,686 bytes (117.07 MiB)**.
- SHA-256 APK که از Artifact دانلود و مستقلاً محاسبه شد: `b3599c2cc1f875bc99798efdf2684ccff6a2787dea0e45245631daf0dfe247f9`.
- APK با کلید debug تولیدشده در CI امضا شده و production-signed نیست؛ امضای رسمی نیازمند workflow مستقل و keystore/Secrets مالک پروژه است.
- Artifactهای APK، سورس کامل و نمادهای obfuscation در CI بارگذاری شدند.

- چرخهٔ عمر چت صوتی پس از بسته‌شدن صفحه محافظت شد: callback تأخیری ارسال، دسترسی به کنترلر آزادشده و شروع صدای دیرهنگام پس از استنتاج متوقف می‌شوند.

## مواردی که هنوز نیازمند تکمیل/تأییدند
- نصب روی گوشی واقعی، اتصال عملی به سرور VPN و آزمون اپراتورها/شبکه‌های ایران در run #1259 انجام نشده‌اند؛ موفقیت CI تضمین اتصال واقعی نیست.
- تشخیص ملی بر پایهٔ probeها تخمینی است؛ probe اختصاصی DNS داخلی و endpoint داخلی معتبر برای سنجش throughput هنوز باید تکمیل و در شبکه‌های واقعی آزموده شوند.
- یادگیری تطبیقی بلندمدت از دادهٔ چند اپراتور هنوز کامل نیست و باید در برابر داده‌های آلوده/نامعتبر محافظت شود.
- چرخهٔ کامل lifecycle اندروید و رفتار همهٔ مسیرهای STOP/revoke/rotation باید روی دستگاه‌های واقعی و نسخه‌های مختلف Android آزموده شود.
- حجم APK همچنان عمدتاً تحت تأثیر کتابخانه‌های native هستهٔ V2Ray، backendهای محلی inference و داده‌های GeoIP/GeoSite است؛ حذف آن‌ها بدون سنجش سازگاری و قابلیت‌ها توصیه نمی‌شود.

## انتشار رسمی
Workflow عادی، APK آزمایشی Release-mode با debug key تولید می‌کند. برای نسخهٔ production باید workflow امضای رسمی با `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` و در صورت نیاز `KING_UPDATE_GIST_TOKEN` اجرا شود. هیچ کلید یا رمز امضایی نباید در مخزن عمومی یا سورس ZIP قرار گیرد.

> یادداشت تاریخی: گزارش‌های مورخ 2026-11-18 مربوط به محیط آماده‌سازی آن روز هستند که Flutter/Dart SDK در آن موجود نبودند. نتیجهٔ CI شمارهٔ 1259 در 2026-11-20 آخرین وضعیت تأییدشدهٔ تست و بیلد است.


## Net Melli route matrix update — 2026-11-28
- Smart Pilot domestic/global TLS probe coverage expanded from 3+3 to 5+5 independently administered targets.
- Route health uses strict majority (3/5); a minority response cannot trigger route switching. Confidence is normalized to the actual probe count.
- Duplicate config-variant evidence accounting was removed.
- Python source guards: 244 tests pass in the local validation run. Flutter/Dart analysis and device/carrier validation are pending for this commit until CI completes.


## NNIE evidence quorum hardening — 2026-11-28
- Both Smart Pilot and the lower-level NNIE diagnosis now use strict-majority TLS evidence across the five-target domestic/global matrices.
- Raw success/sample counts preserve minority successes as partial evidence; they cannot be collapsed into an outage or used to infer domestic-only reachability.
- DNS-poison suspicion now requires zero successful global TLS handshakes, avoiding false poison diagnoses when a minority of global targets still responds.
- Python source guards: 243 tests pass locally. Flutter tests and Dart analysis remain CI gates for this change.


## SNI fairness and engine evidence accounting — 2026-11-28
- SNI DNS failures now enter an opaque durable retry set; they no longer block later targets. The phase stays deferred until pending targets are retried.
- The scanner journal validates/deduplicates SHA-256 retry identities and does not persist raw hostnames in the cursor.
- Capability catalog resolution occurs once per run. Restored UDP/CDN cumulative counters replace the current snapshot instead of multiplying across slices.
- Local Python source guards: 244 tests pass. Flutter, Dart analysis, four-million disk soak, and APK build are required CI gates for this commit.


## Network Intelligence classification evidence — 2026-11-28
- A decisive route classification is now tracked separately from the successful-TLS ratio.
- Fully sampled domestic-only, global-only, dual-stack, and offline classes can complete Network Intelligence classification; degraded or incomplete evidence remains partial.
- This state does not imply VPN tunnel traffic validation; only stable multi-destination requests through the active core/TUN can complete the real-traffic validator.
- Local Python source guards: 244 tests pass. CI must validate this commit before release packaging.
