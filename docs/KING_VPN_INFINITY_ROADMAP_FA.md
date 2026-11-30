# نقشه اجرایی KING VPN — Smart Pilot و Universal Engine

آخرین بازنگری: 2026-11-29

این سند نقشهٔ جاری معماری و پذیرش KING VPN است. هدف توسعهٔ کامل قابلیت‌های مفید، بدون سقف مصنوعی یا حذف عملکرد موجود است؛ اما هر قابلیت باید با امنیت، سازگاری، پایداری، مصرف منابع و شواهد واقعی اعتبارسنجی شود. «بی‌نهایت» به معنی توسعه‌پذیری است، نه ادعای سرعت یا موفقیت نامحدود.

## اصول غیرقابل‌تغییر

1. **KING VPN اولویت اصلی است.** پروژهٔ مستقل KING AI جدا نگهداری می‌شود؛ ادغام پروژه‌ها در هستهٔ VPN انجام نمی‌شود. توسعهٔ KING AI در حال حاضر متوقف است.
2. رابط اصلی یک مسیر **Smart Connect / اتصال هوشمند** دارد. Net Melli یکی از سیاست‌ها و وضعیت‌های Smart Pilot است، نه یک دکمهٔ اتصال اصلی جداگانه.
3. هیچ قابلیت مفید فعلی بدون بررسی وابستگی‌ها و مسیرهای مصرف‌کننده حذف نمی‌شود. بازطراحی باید قابلیت‌ها را در معماری واحد ادغام کند، نه اینکه آن‌ها را پنهان یا از دسترس خارج کند.
4. یک مالک lifecycle اتصال و یک مالک Android TUN وجود دارد. پروتکل‌ها و transportها Adapter زیر همین معماری‌اند؛ موتور مستقل، TUN دوم، watchdog رقیب یا worker pool موازی ایجاد نمی‌کنند.
5. Xray حفظ می‌شود. انتخاب فناوری بر اساس مزیت واقعی در پایداری، امنیت، سرعت، مصرف منابع، سازگاری و مجوز انجام می‌شود؛ نه تعصب به نام یک موتور.
6. وضعیت‌ها دقیق و قابل ممیزی‌اند: **IMPLEMENTED / TESTED / VERIFIED / DEPLOYED / PRODUCTION VERIFIED**. وجود کد، شناسهٔ registry، parser یا CI سبز به‌تنهایی production verification نیست.
7. هیچ عدد ساختگی برای سرعت، ping، کاربران آنلاین، کیفیت یا درصد موفقیت نمایش داده نمی‌شود.
8. توسعهٔ بزرگ باید یکپارچه، برگشت‌پذیر و با سه دور بازبینی مستقل باشد؛ تست واقعی دستگاه/شبکه هرگز با CI جایگزین نمی‌شود.

## معماری Universal Engine و وضعیت پروتکل‌ها

- `KingUniversalEngine` مالک واحد lifecycle، نسل‌های اتصال، cancellation، scheduler مشترک، recovery و هماهنگی capabilityهاست.
- Android `VpnService` و TUN باید یک مالک واقعی داشته باشند. Native runtime فقط TUN موجود را مصرف می‌کند.
- رجیستری فعلی ۱۱ Adapter توصیفی دارد؛ فقط Xray در وضعیت integrated/selectable است.
- کاتالوگ شش‌پروتکلی شامل Xray، Hysteria 2، sing-box، Shadowsocks، WireGuard و AmneziaWG است. پنج مورد جدید scaffold-only هستند؛ parser و normalizer به معنی native integration نیست.
- OpenConnect adapter-required است؛ nthLink provider-managed و Shroudly/ByeDPI/PowerTunnel local transport هستند، نه full-tunnel TUN owners.
- sing-box/libbox و AmneziaWG Go فقط پس از بررسی دقیق upstream، مجوز، ABI، handoff امن TUN، محافظت socketها، start/stop و data-plane validation وارد build می‌شوند.
- هیچ Adapter جدیدی تا زمانی که native runtime واقعی و تست‌های آن کامل نشده selectable یا production-ready اعلام نمی‌شود.

## Smart Pilot و Net Melli

- وضعیت Domestic و Global با مقصدهای مستقل و evidence جداگانه ارزیابی می‌شود.
- ماتریس فعلی TLS probe پنج مقصد داخلی و پنج مقصد جهانی دارد؛ طبقه‌بندی route بر اساس strict majority (حداقل ۳ از ۵) انجام می‌شود.
- اقلیت پاسخ‌گو نباید به‌تنهایی route را healthy یا unreachable اعلام کند.
- شکست probe جهانی به‌تنهایی نباید مسیر داخلی سالم را رد کند.
- TLS فقط شواهد دسترسی به endpoint است؛ نه اثبات اتصال VPN و نه اثبات عبور payload از TUN.
- اتصال واقعی فقط پس از درخواست/پاسخ قابل اعتبارسنجی از مسیر core/TUN و تأیید سیاست zero-leak قابل تأیید است.
- Global Speed از RTT، throughput اندازه‌گیری‌شده از تونل فعال، loss و jitter تازه استفاده می‌کند.
- Net Melli سیاست reliability-first مستقل دارد؛ وزن‌های ranking جهانی به آن وارد نمی‌شوند.
- شواهد با تغییر شبکه یا generation token قدیمی می‌شوند و باید دوباره جمع‌آوری شوند.

## اسکنرها و کشف منابع

- همهٔ اسکنرهای DNS، IP، NAT، SNI، Port، ALPN، CDN و DPI زیر scheduler مرکزی و بودجهٔ منابع مشترک اجرا می‌شوند.
- اسکن‌های تکراری/موازی و رقابت با اتصال فعال ممنوع است؛ هنگام اتصال یا تغییر شبکه، کار ناسازگار لغو می‌شود.
- cursor، dedup و retry پایدارند؛ شکست موقت یک هدف باعث حذف دائمی آن نمی‌شود.
- اسکن دستی باید ورودی صریح کاربر را به نتیجهٔ قابل کپی/ساخت کانفیگ تبدیل کند. اسکن خودکار باید هر پارامتر را مستقل کشف کند، نه اینکه مقادیر کانفیگ فعال را کپی کند.
- اسکن CIDR، TCP/UDP port، SNI و محدوده‌های IP در محدودهٔ مجاز و با نرخ، زمان، حافظه و concurrency کنترل‌شده قابل پشتیبانی است. محدودیت‌های عددی باید بر اساس بودجهٔ دستگاه و شواهد تنظیم شوند؛ نه سقف‌های پنهان و مصنوعی.
- اسکن بی‌هدف و بدون مجوز روی کل اینترنت انجام نمی‌شود. محدوده‌های مجاز، مقصدهای صریح، rate limit و جلوگیری از آسیب به شبکه باید رعایت شوند.
- ظرفیت منابع آفلاین، inventory سرورهای سالم، IP Clean و cacheهای scanner سیاست‌های جدا دارند؛ هیچ‌کدام نباید بی‌دلیل به سقف یکدیگر محدود شوند.
- نتیجهٔ DNS، ping، TCP، TLS یا handshake به‌تنهایی برای ثبت سرور سالم یا tunnel-ready کافی نیست.

## HyperConnect، انتخاب سرور و failover

- ابتدا اتصال به اولین سرور قابل استفاده بدون انتظار برای رتبه‌بندی طولانی آغاز می‌شود.
- حداکثر دو کانفیگ standby با شواهد تازهٔ ping و preflight در اولویت قرار می‌گیرند؛ این‌ها کانفیگ ذخیره‌شده‌اند، نه دو تونل هم‌زمان.
- throughput فقط از مسیر core/TUN فعال اندازه‌گیری می‌شود؛ سرعت تخمینی یا ping جایگزین throughput نیست.
- Global و Net Melli از comparator مستقل استفاده می‌کنند.
- تعویض سرور باید با teardown دقیق core/TUN قبلی، barrier مشترک و سپس start کانفیگ جدید انجام شود.
- معماری فعلی single-active-tunnel و break-before-make است؛ تا زمانی که native multi-session/TUN routing و تست دستگاه وجود ندارد، handover بی‌وقفه ادعا نمی‌شود.
- hysteresis، cooldown، generation token، circuit breaker و rollback از تعویض پیاپی یا race جلوگیری می‌کنند.

## DNS، IPv4/IPv6 و امنیت مسیر

- مسیر full-tunnel باید IPv4 و IPv6 را پوشش دهد؛ شکست هرکدام باید fail-closed مدیریت شود.
- DNS leak guard، DoH/DoT/DoQ، DNS داخلی، تغییر شبکه و route revalidation به‌عنوان قابلیت‌های مستقل registry می‌شوند.
- Always-on VPN و lockdown تحت کنترل Android و انتخاب کاربر است؛ برنامه نمی‌تواند بی‌اجازه آن را فعال کند.
- socketهای خروجی native core باید پیش از اعمال routeهای TUN به شبکهٔ فیزیکی bind/protect شوند تا loop ایجاد نشود.
- هیچ گزارش تشخیصی نباید UUID، لینک کانفیگ، token، password یا private key را افشا کند.
- هیچ قابلیت MITM برای استفادهٔ عادی کاربر اضافه نمی‌شود.

## خودترمیمی اتصال و سورس

### خودترمیمی زمان اجرا
- تشخیص crash/hang core، قطع TUN، DNS خراب، route نامعتبر، OOM، مصرف غیرعادی و config invalid.
- اقدامات مجاز شامل refresh evidence، rebuild config، جایگزینی DNS، restart کنترل‌شده، failover به Adapter واقعاً verified و rollback است.
- موفقیت فقط پس از data-plane validation ثبت می‌شود؛ اجرای دستور یا CONNECTED کافی نیست.
- اپ نصب‌شده فایل اجرایی Dart/Android خود را بی‌محابا و درجا بازنویسی نمی‌کند.

### خودترمیمی سورس
- Patch در محیط ایزوله/CI و روی شاخهٔ توسعه ساخته می‌شود.
- مسیر، اندازه، secret، license، dependency و فایل‌های محافظت‌شده بررسی می‌شوند.
- تست، analyzer، build، diff review و rollback لازم‌اند.
- merge یا انتشار خودکار بدون بررسی انسانی انجام نمی‌شود.
- پروژهٔ KING AI مستقل است و در حال حاضر مجوزی برای فعال‌سازی خودکار تعمیر سورس در اپ VPN وجود ندارد.

## رابط کاربری و قابلیت‌های محصول

- مسیر اصلی اتصال همان Smart Connect است؛ پروتکل، کشور، provider و سرور شخصی در صفحات/پوشه‌های ثانویه قابل دسترس می‌مانند.
- پوشه‌های provider و protocol، کشورها، کانفیگ‌های شخصی، ساخت کانفیگ خودکار و دستی، Cloudflare personal server و ابزارهای موجود باید حفظ شوند.
- Telegram proxy بخشی از معماری Proxy است، نه حالت اتصال سوم مستقل؛ منابع تازه، Copy و Open in Telegram باید با دادهٔ واقعی کار کنند.
- تنظیمات شبکه مانند Anti-sanction DNS، IPv6 preference، LAN proxy، HTTP proxy، per-app proxy، MTU، TLS ECH، TCP Fast Open/fragment و MASQUE فقط با بررسی سازگاری Android/core و تست واقعی فعال می‌شوند.
- رابط بصری بر پایهٔ گرافیت/ذغالی، آبی خاکستری، طلایی مات و متن روشن است؛ طراحی صرفاً تغییر تم رنگی نیست.
- شمار کاربران آنلاین، کیفیت یا سرعت فقط از منبع معتبر و تازه نمایش داده می‌شود؛ در نبود منبع، مقدار unknown است.

## معیار پذیرش و انتشار

1. حفظ قابلیت‌های قبلی و بررسی تمام مسیرهای مصرف‌کننده.
2. سه دور بازبینی مستقل: معماری/امنیت، پایداری/منابع، سازگاری/رگرسیون.
3. تست واحد و source guard برای رفتارهای جدید.
4. Flutter analyze روی کل `lib` و `test`.
5. Android arm64 build موفق از commit دقیق.
6. Artifactهای APK، symbols و source ZIP از همان commit؛ بررسی ZIP integrity و SHA-256.
7. تست Android واقعی برای lifecycle، permission، stop/revoke، restart، DNS، IPv4/IPv6، leak، تغییر شبکه و مصرف منابع.
8. تست واقعی چند شبکه/اپراتور برای Net Melli و Global.
9. فقط پس از همهٔ دروازه‌ها، برچسب DEPLOYED یا PRODUCTION VERIFIED مجاز است.

## وضعیت فعلی

- **IMPLEMENTED:** معماری واحد، registry، Xray فعال، evidence fusion، route strategy، scanner coordination و scaffolds کانفیگ پروتکل‌ها در سطحی که در سورس/تست‌های هر commit مشخص شده است.
- **TESTED:** فقط مواردی که در run مشخص CI واقعاً موفق شده‌اند.
- **NOT SELECTABLE:** پنج پروتکل scaffold-only تا native bridge واقعی.
- **NOT VERIFIED:** تونل واقعی، عدم نشت همه‌جانبه، رفتار اپراتورهای ایران و handover بی‌وقفه تا پایان تست فیزیکی.
- **NOT DEPLOYED:** هیچ release یا capability جدیدی صرفاً با ثبت در roadmap منتشر نشده است.

وضعیت دقیق branch، PR، CI و Artifactها در `CONTINUATION.md` و `FINAL_HANDOFF_FA.md` نگهداری می‌شود.

---

## سابقه تاریخی

بخش‌های قبلی این نقشه که «موتورهای اضافی خارج از محدوده‌اند»، اسکن گستردهٔ subnet/port را به‌طور مطلق ممنوع می‌کردند یا حذف کاشی‌های مشخص را لازم می‌دانستند، با معماری و اولویت‌های فعلی جایگزین شده‌اند. آن محدودیت‌های قدیمی نباید به‌عنوان سقف فعلی قابلیت‌ها اجرا شوند. اصل جاری، معماری واحد با Adapterهای واقعی، حفظ قابلیت‌های مفید و اعمال محدودیت فقط بر اساس امنیت، مجوز، منابع و شواهد فنی است.
