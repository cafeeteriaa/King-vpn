# KING VPN — Unified Engine Integration Record

Date: 2026-12-02
Baseline: owner-supplied king-vpn-source-6954.zip
Git baseline: 9fcbc235c3848f6e0610b547fcab8ae5f9027367 on feat/king-unbounded-discovery-20261201.

## Architecture decision
The fifteen former engine responsibilities are capability families coordinated by one `KingUnifiedEngine`, not fifteen independent VPN runtimes. The legacy `KingAutoSwitchCoordinator` name remains a source-compatible type alias. **The current PR head wires the controller into the public `connect`/`connectRow` and manual-disconnect paths in `lib/main.dart`**: its Xray callback adapter delegates to the existing `_doConnectLegacy` / `_start` lifecycle and `_stopCore`; no second VPN core or TUN owner is introduced. The controller serializes adapter startup, teardown, generation cancellation, recovery and a second data-plane verification gate. Xray is the only adapter marked `integrated` and eligible for selection. This is source-level integration (`IMPLEMENTED`); CI, Android device, carrier, DNS/IP leak and production verification remain separate gates. Protocol/core implementations remain subordinate adapters, not independent orchestration loops.

## Implemented in this ZIP-derived change
- Renamed the single lifecycle controller to KingUnifiedEngine; retained the old coordinator name as an alias.
- Only adapters whose registry descriptor is explicitly integrated are eligible for runtime selection. This prevents parser-only and research-only entries from being treated as executable cores.
- Added KingCapabilityRegistry with stable IDs, aliases, metadata, explicit security classifications and evidence-gated status transitions.
- Enforced that VERIFIED cannot be registered unless config application, runtime observation, real tunnel traffic, DNS/IP leak checks, a test reference and observation time are present.
- Added four distinct source choices in the connection dialog: Online, Offline, single Personal Server, Personal Folder Discovery. The previous choice is persisted and can be resumed.
- Single personal server no longer silently routes into folder discovery; folder discovery is a separate choice. Empty selections return a mode-specific message rather than silently switching source type.
- Completed the ISO 3166-1 alpha-2 catalogue to 249 official codes while preserving existing aliases and North Korea (KP).
- Added tests for single-controller ownership, capability alias/evidence rules, source-mode isolation/order, country catalogue coverage and no new core dependencies.
- Added the owner-supplied master capability inventory as KING_VPN_MASTER_DPI_TRANSPORT_SPEC.md.

## Evidence and honest limitations
- The supplied ZIP's executable Android VPN path is Xray/V2Ray through flutter_v2ray_client 3.5.0. Hysteria 2, sing-box, Shadowsocks, WireGuard, AmneziaWG and nthLink/Leaf do not have a verified executable Android runtime in this ZIP. No new VPN core is added and these runtimes are not marked operational.
- Existing protocol-aware online source registry has 13 records: sing-box 10, Hysteria 2 4, Shadowsocks 4, Xray 2, OpenVPN 1, WireGuard 1, AmneziaWG 0 and nthLink/Leaf 0 (mixed records overlap). The legacy Xray list has 50 configured URLs. The 50+ independently validated live-source target is not met for each core; no duplicate or unverified feeds are invented.
- Packet desynchronization, SYN data injection, sequence overlap and similar destructive/ambiguous techniques are inventory-only isolated-lab/defensive research. They are not enabled as operational third-party packet manipulation.
- Python source tests pass locally. Flutter/Dart SDKs are unavailable in the editing container; Dart tests, analyzer and APK build are pending GitHub CI. Device, carrier, live tunnel, leak and production tests have not run here.

## Three review passes
1. Architecture: one lifecycle owner; adapters remain subordinate; no VPN core or dependency added; four source modes have isolated semantics.
2. Security/stability: no destructive packet feature enabled; no personal-folder upload; no source fallback on invalid mode; VERIFIED requires traffic and leak evidence; unsupported runtimes remain explicitly unsupported.
3. Final diff/test review: checked compatibility alias, registry collision guards, mode ordering, UI routing, country completeness, and regression/source-guard tests. CI remains authoritative for compile/test results.

## Status summary
- Unified lifecycle coordinator and public connect/disconnect integration: IMPLEMENTED at source level on this PR head; Xray is the only selectable integrated adapter. Exact-head CI is pending after source-guard repairs; real-device, carrier, tunnel/leak and production verification remain NOT RUN.
- Capability registry and evidence contract: IMPLEMENTED (unit tests added; execution pending CI).
- Four source-mode UI choices and routing: IMPLEMENTED (compile/test pending CI and device UX validation).
- Country catalogue: IMPLEMENTED (249 official ISO alpha-2 entries plus preserved aliases; geolocation accuracy still needs device/network validation).
- Xray/V2Ray path: EXISTING; no new claim of tunnel verification from this change.
- Other six requested runtime cores: UNSUPPORTED in supplied ZIP until an existing runtime bridge is present.
- 50+ distinct live sources per each core: PLANNED / NOT MET; current source catalog must be expanded with provenance, not fabricated.
- Real carrier/device/tunnel/leak tests: NOT RUN.


## الحاقیهٔ تکمیل رجیستری قابلیت‌ها — 2026-12-02
- کاتالوگ رجیستری از چند قابلیت پایه به 60 شناسهٔ پایدار و یکتا گسترش یافت؛ خانواده‌های Config، TLS، DPI diagnostics، Traffic analysis، DNS، Routing، Recovery، Resource، Security، چهار منبع اتصال و Transport Adapterها پوشش داده شدند.
- برای هر descriptor فیلدهای adapter، default configuration، compatibility rules، test status و deprecation info به قرارداد داده اضافه شد؛ این metadata به‌تنهایی وضعیت اجرا یا VERIFIED ایجاد نمی‌کند.
- شناسه‌ها اکنون قالب lowercase ثابت دارند؛ برخورد ID با Alias و برخورد Aliasها، حتی با تفاوت حروف بزرگ/کوچک، رد می‌شود. به‌روزرسانی descriptor ابتدا کامل اعتبارسنجی می‌شود و سپس به‌صورت اتمیک اعمال می‌شود.
- سازگاری MASQUE و Tor Snowflake/WebTunnel در این ZIP UNSUPPORTED باقی می‌ماند؛ packet confusion و seqovl فقط isolated-lab/defensive هستند. قابلیت‌های pending نیز به‌عنوان runtime فعال معرفی نشده‌اند.
- این توسعه صرفاً رجیستری و قرارداد metadata را غنی می‌کند؛ ادعای اضافه‌شدن runtime جدید، 50+ feed برای هر core یا عبور ترافیک واقعی ندارد.


## الحاقیهٔ پوشش کامل پوشهٔ سرورهای شخصی — 2026-12-02
- مسیر اتصال خودکار پوشهٔ شخصی دیگر فقط 100 ورودی اول را برای رتبه‌بندی در نظر نمی‌گیرد؛ تمام ورودی‌های ذخیره‌شده تا سقف فعلی پوشه (1000 مورد) وارد ارزیابی می‌شوند.
- ارزیابی همچنان با workerهای محدود و دروازهٔ کنترل منابع موجود انجام می‌شود و برای هر سرور، معیار پینگ به‌تنهایی اثبات اتصال نیست؛ تأیید نهایی همچنان به شروع تونل و ترافیک واقعی وابسته است.
- سقف ذخیره‌سازی پوشه (1000) تغییر نکرده است؛ این تغییر صرفاً پوشش اسکن اتصال را از 100 به تمام ورودی‌های ذخیره‌شده افزایش می‌دهد.
- آزمون source-guard برای جلوگیری از بازگشت محدودیت 100تایی افزوده شد؛ نتیجهٔ CI پس از اجرای commit جدید گزارش می‌شود.


## الحاقیهٔ اتصال کنترلر یکپارچه به مسیر اجرایی — 2026-12-02
- مسیر عمومی connect/connectRow اکنون از KingUnifiedEngine عبور می‌کند؛ تنها adapter فعال Xray است و به‌جای افزودن core جدید، همان _doConnectLegacy، _start/_startLocked/_startImpl و _stopCore موجود را فراخوانی می‌کند.
- مالکیت شروع/تحویل/بازیابی در سطح درخواست اتصال در کنترلر واحد قرار گرفته؛ قفل per-server و منطق Smart Pilot، Net Melli و data-plane فعلی در مسیر اجرایی موجود حفظ شده‌اند.
- قطع دستی به controller اعلام می‌شود و generation guard از ادامهٔ درخواست اتصال منسوخ پیش از مراحل حساس شروع جلوگیری می‌کند.
- Adapter پس از پایان مسیر legacy، موفقیت را فقط در صورت connected/wantVpn و تأیید مجدد ترافیک از مسیر واقعی می‌پذیرد؛ در Proxy mode از آزمون واقعی local proxy استفاده می‌شود.
- این تغییر در سطح سورس IMPLEMENTED است؛ تست جدید adapter و cancellation افزوده شده، اما نتیجهٔ CI روی head نهایی هنوز در انتظار است. تست دستگاه، اپراتورهای ایران، DNS/IP leak و production verification انجام نشده‌اند.
- Hysteria 2، sing-box، Shadowsocks، WireGuard، AmneziaWG و nthLink/Leaf همچنان تا زمان وجود adapter اجرایی واقعی UNSUPPORTED هستند؛ هیچ VPN Core جدیدی اضافه نشده است.


## الحاقیهٔ ممیزی چرخهٔ هستهٔ Xray — 2026-12-02
- مسیر اجرایی فعال در Dart از `flutter_v2ray_client 3.5.0` استفاده می‌کند؛ `kOwnVpnService` در حال حاضر `false` است، بنابراین `KingVpnService.java` مسیر جایگزین Native است و نباید با مسیر فعال اشتباه گرفته شود.
- شروع و توقف هستهٔ فعال اکنون از یک صف/Mutex چرخهٔ عمر مشترک عبور می‌کنند. توقف‌های بیرونی پشت شروع جاری صف می‌شوند؛ rollbackهای داخلیِ `_startImpl` از مسیر unlocked استفاده می‌کنند چون همان قفل را در اختیار دارند. این مانع اجرای `stopV2Ray` هم‌زمان با `startV2Ray` می‌شود.
- تست source-guard برای حفظ این invariant افزوده شد. نتیجهٔ تست/تحلیل/build باید از CI روی commit جدید تأیید شود؛ تست گوشی و ترافیک واقعی هنوز انجام نشده است.


## ممیزی جامع موجودی هسته‌های VPN — 2026-12-02
- بازبینی درخت کامل مخزن و workflow ساخت نشان داد تنها dependency اجرایی VPN که در build اضافه و به مسیر تمام‌دستگاهی متصل است `flutter_v2ray_client:3.5.0` برای Xray/V2Ray است. پروژه در CI میزبان Flutter را از صفر تولید می‌کند؛ `pubspec.yaml` و Android Gradle میزبان در ریشهٔ مخزن وجود ندارند و باید در `build_app/` تولید شوند.
- وضعیت `Hysteria 2` از `integrationPathVerified` به `runtimeAdapterMissing` اصلاح شد؛ وجود parser/source و URI به‌هیچ‌وجه اثبات وجود موتور اجرایی نیست.
- `sing-box`، `AmneziaWG`، `OpenVPN`، `Shadowsocks`، `OpenConnect` و `WireGuard` در این سورس dependency/adapter اجرایی تأییدشده ندارند؛ `nthLink/Leaf` علاوه بر adapter به backend سرویس نیاز دارد.
- `Shroudly`، `ByeDPI` و `PowerTunnel` ابزارهای transport/local DPI هستند و نباید به‌عنوان VPN Core تمام‌دستگاهی طبقه‌بندی شوند.
- هیچ core جدید یا dependency جدیدی اضافه نشد. تست‌های Dart و source-guard برای تضمین اینکه تنها Xray integrated بماند و طبقه‌بندی‌ها regress نکنند اضافه شدند.
- این ممیزی وضعیت سورس/ساخت است؛ CI روی commit جدید، نصب دستگاه، عبور ترافیک واقعی و آزمون شبکه اپراتورها هنوز باید جداگانه تأیید شوند.


## الحاقیهٔ مشاهده‌پذیری Runtime Native اندروید — 2026-12-11
- متد فقط‌خواندنی `KingVpnService.getRuntimeSnapshot()` اضافه شد و از کانال `king/vpn` با نام `runtimeSnapshot` قابل دریافت است؛ سمت Dart نیز `ownVpnRuntimeSnapshot()` آن را به‌صورت Map immutable ارائه می‌کند.
- snapshot وضعیت سرویس، هستهٔ فعال، وضعیت اجرای native، شمار تماس‌های native در حال پرواز، نسل تلاش اتصال، retry/recovery، تعداد و index سرورها، failure streak، حضور descriptor تونل و آخرین خطا را گزارش می‌کند.
- ترتیب قفل snapshot مطابق invariant موجود `lock -> tunLock` است. این مسیر هیچ probe شبکه، start/stop هسته، تغییر ترتیب Failover یا عملیات acquire/release روی TUN انجام نمی‌دهد.
- این API صرفاً مشاهده‌پذیری است؛ به‌خودی‌خود اتصال را فعال نمی‌کند و وضعیت `kOwnVpnService` را تغییر نمی‌دهد. آزمون source-guard برای قرارداد API و عدم وجود عملیات تغییردهنده در snapshot افزوده شد.
- اجرای دقیق CI روی commit نهایی و تست دستگاه همچنان در انتظار است؛ وجود snapshot به معنی اثبات عبور ترافیک یا سلامت DNS/IP نیست.
