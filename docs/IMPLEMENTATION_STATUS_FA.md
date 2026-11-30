# وضعیت پیاده‌سازی KING VPN — وضعیت جاری و سابقهٔ ممیزی


## وضعیت جاری — 2026-11-29

### مخزن و شاخه
- مخزن: `cafeeteriaa/King-vpn`
- شاخهٔ توسعه: `feat/king-universal-engine-runtime-v3-20261128`
- SHA مبنای این snapshot: `334463d14af24b45e64f2498756d9ad2f0c45ae9`
- PR #94 باز و Draft است؛ ادغام نشده است.
- `main` روی `9b36ae7dd9ac0379a3b3b84091752f9322bb649d` باقی مانده است.
- `kOwnVpnService = false` حفظ شده؛ سرویس سفارشی `KingVpnService` تا پایان تست واقعی دستگاه فعال نمی‌شود.

### وضعیت معماری و پروتکل‌ها
- هدف فعلی یک مالک lifecycle و TUN برای اتصال VPN است؛ Adapterها نباید سرویس/TUN مستقل ایجاد کنند.
- رجیستری `KingProtocolAdapterCatalog` شامل ۱۱ Adapter توصیفی است؛ فقط Xray در وضعیت integrated/selectable قرار دارد.
- Hysteria 2، sing-box، Shadowsocks، WireGuard و AmneziaWG در کاتالوگ شش‌پروتکلی scaffold-only هستند. Parser/normalizer کانفیگ به‌معنی اتصال native runtime نیست.
- OpenConnect هنوز adapter-required است؛ nthLink provider-managed و Shroudly/ByeDPI/PowerTunnel local transport هستند و مالک TUN نیستند.
- معیار سلامت تونل باید عبور واقعی ترافیک از مسیر core/TUN باشد؛ DNS، ping، TLS handshake یا وضعیت CONNECTED به‌تنهایی کافی نیست.

### وضعیت فایل‌های Android که در این مرحله بازبینی شدند
- `KingDiag.java`: ذخیرهٔ crash و cursor با AtomicFile، بررسی کل تاریخچهٔ در دسترس `ApplicationExitInfo` و redaction قبل از خروج/ذخیرهٔ متن تشخیصی انجام شده است. Build commit دقیق فعلی هنوز در run #5674 در مرحله APK است؛ بنابراین compile نهایی همین SHA تا پایان آن run تأیید نشده است.
- `KingVpnService.java`: بدون تغییر نگه داشته شد؛ این مسیر اختیاری و فعلاً غیرفعال است و فعال‌سازی آن بدون تست واقعی گوشی مجاز نیست.
- `MainActivity.kt`: کانال‌های Flutter، سنجش منابع، نصب APK از مسیر cache محدودشده و گزارش diagnostics بازبینی شدند؛ در این نوبت تغییری لازم تشخیص داده نشد.
- فایل‌های backup و FileProvider: backup ابری/device-transfer مستثنا شده و FileProvider فقط `cache/king_updates/` را افشا می‌کند.

### CI جدیدتر
| Run | Commit | رویداد | نتیجهٔ آخرین مشاهده |
|---|---|---|---|
| [#5672](https://github.com/cafeeteriaa/King-vpn/actions/runs/46296479415) | `655eda7961ef42029e90f85958889d288415d9df` | push | **SUCCESS**؛ source guard، تست‌های متمرکز، unit tests، analyze کل `lib/test` و APK arm64 موفق؛ soak چهارمیلیونی در push skip شد |
| [#5674](https://github.com/cafeeteriaa/King-vpn/actions/runs/46296535861) | `334463d14af24b45e64f2498756d9ad2f0c45ae9` | push | source guard، تست‌های متمرکز، unit tests و Dart analysis موفق؛ APK build در آخرین مشاهده در حال اجرا |
| [#5675](https://github.com/cafeeteriaa/King-vpn/actions/runs/46296540924) | `334463d14af24b45e64f2498756d9ad2f0c45ae9` | PR #94 | source guard، تست‌های متمرکز و unit tests موفق؛ soak چهارمیلیونی در آخرین مشاهده در حال اجرا |

- Run #5672 مربوط به commit قبلی است و موفقیت آن را نباید به SHA فعلی تعمیم داد.
- Run #5674 باید ساخت APK را با موفقیت تمام کند تا تغییر نهایی `KingDiag.java` نیز از مسیر build Android تأیید شود.
- هیچ‌یک از این موارد تست واقعی دستگاه، تونل واقعی، اپراتورهای ایران یا production verification نیستند.

### وضعیت Artifact
- Run [#5658](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295110401) روی commit `2635a1f50602d8d9fcd56bc6a085413062db24d3` موفق شد و APK، سورس و symbols تولید کرد.
- APK دانلودشدهٔ آن run: 123,361,542 بایت (117.65 MiB)، SHA-256 برابر `ba90579c0c7c5666fcae12659c04ca687e27cde51be8a49c7809ace4b97beec0`.
- ZIP بیرونی Artifactها و ZIP داخلی سورس بررسی شدند؛ hash چند فایل workflow کلیدی با Git blobهای همان commit تطبیق داشت.
- این Artifactها متعلق به commit `2635a1f...` هستند و خروجی HEAD فعلی نیستند. امضای APK معمولی CI با debug key است، نه production key.

### برچسب‌های وضعیت
- **IMPLEMENTED:** تغییرات workflow و hardening فایل‌های Android که در سورس فعلی ثبت شده‌اند.
- **TESTED:** فقط مراحل مشخص‌شدهٔ موفق در runهای بالا و آزمون مستقل الگوهای regex مربوط به redaction روی نمونه‌های config/token.
- **VERIFIED:** Artifactهای run #5658 از نظر ZIP integrity و hash APK بررسی شده‌اند.
- **NOT VERIFIED:** build APK برای SHA فعلی، تونل واقعی، نصب روی گوشی، DNS leak، IPv4/IPv6 در شبکه‌های واقعی و تست اپراتورهای ایران.
- **NOT DEPLOYED:** هیچ release یا مدل جدیدی منتشر نشده است.

> ادامهٔ وضعیت CI، خطاهای dependency، و تصمیم‌های باز در `CONTINUATION.md` و `FINAL_HANDOFF_FA.md` ثبت می‌شود. بخش‌های بعدی این سند snapshotهای تاریخی‌اند و باید با سورس فعلی تطبیق داده شوند.

---


## snapshot تاریخی 2026-11-20 — معماری آن زمان
- مسیر تونل فعال پروژه از طریق `flutter_v2ray_client 3.5.0` و هستهٔ Xray/V2Ray اجرا می‌شود. NNIE و National Engine اجزای خلبان، تحلیل شواهد و انتخاب مسیرند، نه موتورهای تونل مستقل.
- رابط اصلی از یک کنترل اتصال خلبان برای شروع/توقف استفاده می‌کند؛ ابزارهای پروتکل و صفحات کمکی حذف نشده‌اند.
- سلامت مسیر داخلی و جهانی جداگانه ارزیابی می‌شود. شکست probe جهانی به‌تنهایی نباید مسیر داخلی سالم را رد کند.
- خودترمیم زمان اجرا باید بر شواهد data-plane تکیه کند و اجازهٔ بازنویسی فایل اجرایی Dart/Android در اپ نصب‌شده را ندارد.
- اسکن خودکار IP به endpointهای دقیق کانفیگ/حافظه محدود شده؛ اسکن گستردهٔ CIDR عمومی، همسایگی /24 و پورت‌گردی خودکار حذف شده است.
- تغییر SNI نباید اعتبارسنجی گواهی TLS را خاموش کند؛ پاسخ‌های DoH و DNS با اعتبارسنجی ساختاری بررسی می‌شوند.
- parserهای پلاگین در مرحلهٔ ساخت برای WS، VMess، VLESS، Trojan و Shadowsocks سخت‌سازی می‌شوند.
- ابزارهای Patch Gate و repair orchestrator برای آزمایش تغییرات در کپی ایزوله وجود دارند؛ این چارچوب به‌تنهایی به معنی تولید خودکار patch معتبر توسط مدل AI یا انتشار خودکار production نیست.

## آخرین اعتبارسنجی CI در snapshot 2026-11-20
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
