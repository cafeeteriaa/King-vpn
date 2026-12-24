# KING VPN — گزارش پیشرفت تجمعی (تا نشست ۲۲)

تاریخ: 2026-12-05
مبنا: نشست ۲۰ (ZIP ورودی؛ Commit والد `759a1752`، Commit نهایی `5bf10ca`)
شاخهٔ نشست ۲۱: `feat/king-session21-operational-integration` (Commit محلی `f43d5ac`)
توجه: ZIP تاریخچهٔ Git ندارد؛ hash های محلی فقط برای diff هستند.

## ۱. ساختار سورس (تأییدشده)
- ZIP سالم است (`unzip -t`). SHA-256 ورودی: `4c60285d79847e9e4161a4c13e210c486f0903e210c5d9d6bf2d1747aaec61d1`.
- سورس overlay است: `pubspec.yaml` و `android/` وجود ندارند. CI در `.github/workflows/build.yml` پروژه Flutter را با `flutter create` می‌سازد، `prepare_android.py` را اجرا می‌کند و `patch_plugin.py` را پیش از build اعمال می‌کند.
- Workflow واقعی CI: تست Python، سپس build بومی AmneziaWG (AAR)، Leaf، sing-box و Xray با Go 1.27 و NDK ها، سپس Flutter analyze/test و APK با `--obfuscate`.
- Workflow ها فقط روی `main`، `master` و `feat/king-unified-network-engine-20261202` push اجرا می‌شوند.
- ZIP فایل `.md` ندارد؛ مستندات در مخزن هستند. این باعث ۴ شکست Python در ZIP می‌شود (بخش ۴).

## ۲. اصلاحات تجمعی (نشست ۱۵ تا ۲۱)
- **نشست ۱۵–۱۹**: زیرساخت Recovery (`KingRecoveryQueue`، `KingResourceRegistry`)، رجیستری امن، کش cursor، کاندیدها و Gate و Pipeline.
- **نشست ۲۰**: مالکیت واحد Recovery (`startDueRecoveries` بعد از اتصال صف refuse می‌شود)، checkpoint با HMAC و fail closed، `KingStageBudget` در Pipeline و Gate، و سه توکن قرارداد `CHECKPOINT_REFUSED` و `BUDGET_EXHAUSTED`.
- **نشست ۲۱**:
  - `KingCheckpointMac` به‌عنوان مرز کلید؛ ctor با `byte[]` بدون تغییر رفتار.
  - **fail closed هنگام باز شدن**: کلید خراب → refuse، هیچ آیتمی بارگذاری نمی‌شود، فایل بازنویسی نمی‌شود.
  - Keystore HMAC (`android_src_unverified`، کامپایل و تست دستگاه نشده).
  - بررسی `KingCheckpointMacCheck` با ۴۰ مورد و wrapper در CI.

## ۳. وضعیت بخش‌ها
| بخش | وضعیت | شواهد |
|---|---|---|
| Recovery (مالکیت واحد) | PARTIAL | تست `KingRecoveryCentralCheck` (۶۴) و `KingRecoveryQueueCheck` (۱۰۶) موفق. API عمومی قدیمی هنوز باز است |
| Keystore / checkpoint key | PARTIAL | fail-closed و تست‌های JVM کامل. Keystore HMAC فقط stub-compile شد؛ تست دستگاه BLOCKED |
| Selection Pipeline / Gate | PARTIAL | `KingSelectionPipelineCheck` (۵۵۵) و `KingSelectionGateCheck` (۲۰) موفق. بودجه SCAN و CANDIDATE مصرف می‌شود؛ EVIDENCE هنوز نه |
| اتصال به KingVpnService | NOT IMPLEMENTED / BLOCKED | `KingVpnService.java` و `MainActivity.kt` دست‌نخورده‌اند. تست Android build و دستگاه ندارد |
| Central Resource Manager | PARTIAL | `KingResourceRegistryCheck` (۷۴)، `KingCursorIntegrityCheck` (۱۵۱)، `KingCapabilityStateCheck` (۸۹) |
| Smart Connect / Pilot | NOT TOUCHED در نشست ۲۱ | تشخیص شبکه، IP/DNS/NAT و معیارهای کیفیت هنوز پیاده‌سازی کامل نشده‌اند |
| DPI / Transport compatibility | PARTIAL | `KingTransportEvidenceCheck` و `KingTransportProbeCheck` موفق؛ `KingTransportAnalyzers`، `KingTransportMeasurement`، `KingTransportProbe` در سورس؛ زیرساخت DPI کامل نیست |

## ۴. هفت Core (inventory واقعی، نه تست عملکرد)
| Core | وضعیت در سورس | شواهد |
|---|---|---|
| Xray | adapter (۷۱ خط) و build script | `KingXrayCoreAdapter.java`، `tools/build_xray_android.sh`؛ اجرای runtime تأیید نشده |
| sing-box | adapter نازک (۲۵ خط) + runtime Kotlin + build script | `KingSingBoxCoreAdapter.java`، `KingSingBoxCoreRuntime.kt`؛ قابل‌تست JVM نیست |
| AmneziaWG | adapter (۱۱۷ خط) و build از source pinned (`ff15093`) در CI | `KingAmneziaWgCoreAdapter.java` |
| Leaf (nthLink) | adapter (۱۵۹ خط)، JNI، CMake و build script | `KingLeafCoreAdapter.java`، `KingLeafJni.cpp` |
| Hysteria 2 | **MISSING**: adapter و build script وجود ندارد؛ فقط در کاتالوگ و کانفیگ نام آمده است | — |
| WireGuard (مستقل) | **MISSING**: فقط از طریق AmneziaWG در سورس است | — |
| Shadowsocks | **MISSING**: adapter یا build وجود ندارد | — |

مصرف RAM/CPU، cancellation در runtime و تست اتصال واقعی برای هیچ Core انجام نشده است.

## ۵. نتایج تست (اندازه‌گیری‌شده در نشست ۲۱)
| سطح | نتیجه |
|---|---|
| Java checks (۲۷ فایل، JDK 21 از طریق `java -m jdk.compiler`) | ۲۷ از ۲۷ موفق |
| Java 17 (زبان، `-source 17`) | موفق |
| Java 17 (`--release 17`) | BLOCKED: ct.sym در JDK این محیط وجود ندارد |
| Python کامل (۴۰۶ تست، با javac فعال) | ۴ مورد ناموفق؛ همه از قبل بودند (زیر) |
| Mutation test: حذف fail-closed | بررسی جدید شکست خورد (حساس است) |
| Gradle / Flutter analyze / Flutter test / APK | BLOCKED: Flutter SDK، Gradle و شبکه در دسترس نیستند |
| Device / Network / Runtime | BLOCKED: دستگاه در دسترس نیست |

موارد ناموفق Python:
- `test_master_dpi_integration` و `test_source_guards`: فایل‌های `docs/*.md` در ZIP نیستند (خطا).
- `test_session17_contract`: `README.md` در ZIP نیست (شکست).
- `test_session19_contract` (Java 17): `--release 17` در JDK این محیط پشتیبانی نمی‌شود. روی snapshot قبل از تغییر هم همین شکست را دارد؛ در CI با Temurin 17 اجرا می‌شود.

گزارش نشست ۲۰ گفته بود «۴۰۵ تست OK، ۹ skip». این عدد از ZIP تولید‌شده نیست و با آن قابل بازتولید نیست.

## ۶. ریسک‌های باقی‌مانده
- **مهاجرت checkpoint v1**: بعد از اتصال به کلید، checkpoint بدون MAC refuse می‌شود. برای جلوگیری از دور زدن budget، مهاجرت خودکار ممنوع است. نیاز به تصمیم مالک و روش یک‌بار مصرف است.
- **Keystore**: پیش از اتصال به build باید روی دستگاه تست شود. کلید حذف‌شده دوباره ساخته می‌شود و checkpoint قبلی refuse می‌شود؛ رفتار fail-closed است اما UX ندارد (حذف دستی فایل).
- `startRecovery`، `recovered`، `recoveryFailed` عمومی‌اند.
- EVIDENCE budget و سرویس واقعی متصل نیستند.
- CI برای branch نشست ۲۱ اجرا نمی‌شود.

## ۷. تصمیمات فنی
- HMAC جدا از کلید AES: Keystore کلید AES را برای checkpoint قابل‌استفاده نمی‌کند (getEncoded null).
- Fail closed به‌جای fallback به v1 هنگام خطای کلید.
- ctor های قدیمی `byte[]` حفظ شدند؛ `KingRecoveryQueue` API عمومی را کم نکرده است.

## ۸. اولویت‌های نشست بعد
1. تأیید مهاجرت checkpoint v1 با مالک (طراحی یک‌بار مصرف و امن).
2. Build Android و تست دستگاه برای Keystore HMAC و اتصال به `KingVpnService` با lifecycle تأییدشده.
3. اجرای EVIDENCE budget و تست آن.
4. تصمیم دربارهٔ Hysteria 2، WireGuard و Shadowsocks (نیاز به adapter و build جدید؛ فعلاً MISSING).
5. افزودن branch نشست ۲۱ به trigger های CI.
6. بازبینی API عمومی Recovery با تحلیل وابستگی.

---

## ۹. نشست ۲۲ (تاریخ 2026-12-05)

ورودی: `KING_VPN_COMPLETE_PROJECT_SESSION21.zip` (SHA-256: `9df38ba8cf7f6e3e8b11141c31073538a53aedb6d73d66a6c2be1d1d5de14de9`)
خروجی: `KING_VPN_SESSION22_PARTIAL.zip` (SHA-256: `10b6775af3cdcfc77eee49bbcd4257b5e73b3f0117895224834492ffcb7ac599`، ۲۶۶ فایل، `unzip -t` بدون خطا)
Branch / Commit / PR: BLOCKED (ZIP تاریخچهٔ Git ندارد و دسترسی GitHub در این محیط نیست)

### ۹.۱ تغییرات کد
- **EVIDENCE budget** در `KingSelectionPipeline.run`: به‌ازای هر کاندیدای planned، قبل از خواندن شواهد یک واحد مصرف می‌شود. در صورت تمام‌شدن بودجه، نتیجهٔ `BUDGET_EXHAUSTED` برمی‌گردد و کاندیدای بدون شاهد رتبه‌بندی نمی‌شود. این نتیجه کش نمی‌شود. نتیجهٔ کش‌شده بودجه مصرف نمی‌کند. با `budget == null` رفتار قبلی حفظ شده است.
- `KingStageBudget`: کامنت قدیمی دربارهٔ EVIDENCE بدون caller اصلاح شد.
- فایل جدید `tools/java_test/KingEvidenceBudgetCheck.java` (۱۷ بررسی).
- فایل جدید `test/test_evidence_budget_java.py` (اجرای بررسی Java در CI در صورت وجود JDK).

### ۹.۲ تست‌ها
| تست | نتیجه |
|---|---|
| KingEvidenceBudgetCheck | OK، ۱۷ بررسی |
| KingSelectionPipelineCheck | OK، ۵۵۵ بررسی |
| KingSelectionGateCheck | OK، ۲۰ |
| KingRecoveryCentralCheck | OK، ۶۴ |
| KingRecoveryQueueCheck | OK، ۱۰۶ |
| KingFailoverSelectionCheck | OK، ۲۸ |
| KingFailoverPlannerCheck | OK، ۳۰ |
| KingResourceRegistryCheck | OK، ۷۴ |
| KingCapabilityStateCheck | OK، ۸۹ |
| test_evidence_budget_java (unittest discover) | OK |
| Python کامل (۴۰۶ تست) | ۳۹۳ موفق، ۱۰ skip، ۳ ناموفق |

سه شکست Python در ZIP ورودی: `test_unified_coordinator_runtime_integration_status_is_explicit`، `test_owner_only_background_maintenance_and_research_allowlist` و `test_repository_documents_are_present`. علت هر سه نبود فایل‌های `docs/KING_VPN_UNIFIED_ENGINE_IMPLEMENTATION_FA.md`، `docs/KING_AI_AUTONOMOUS_MAINTENANCE.md` و `README.md` است. assertionهای کد این تست‌ها در `lib/main.dart`، `lib/king_ai_background.dart` و `lib/king_ai_research_policy.dart` پاس می‌شوند. وضعیت: BLOCKED تا بازگرداندن مستندات از مخزن. تست‌ها تضعیف نشده‌اند.

مورد چهارم گزارش نشست ۲۱ (`test_session19_contract` با `--release 17`): در این محیط `javac` در PATH نیست و JDK ۲۱ نصب‌شده فایل `ct.sym` ندارد. مشکل محیطی است. BLOCKED؛ در CI با Temurin 17 باید تأیید شود.

### ۹.۳ وضعیت قابلیت‌ها (نشست ۲۲)
| قابلیت | وضعیت | شواهد |
|---|---|---|
| EVIDENCE budget | IMPLEMENTED + TESTED | KingEvidenceBudgetCheck و KingSelectionPipelineCheck |
| اتصال EVIDENCE به `KingVpnService` | NOT IMPLEMENTED | مسیر زنده تغییر نکرده |
| رفع سه شکست Python | BLOCKED | نیاز به docs/ و README.md از مخزن |
| Keystore HMAC و مهاجرت checkpoint v1 | NOT IMPLEMENTED | تأیید Android BLOCKED |
| Hysteria 2 / WireGuard مستقل / Shadowsocks | NOT IMPLEMENTED | سورس در ZIP نیست |
| Smart Pilot / Net Melli / ۱۷ موتور / Scannerها | NOT IMPLEMENTED | — |
| Android build، Flutter، Gradle، تست دستگاه و شبکه | BLOCKED | ابزار و دستگاه در دسترس نیستند |
| Branch / Commit / PR | BLOCKED | ZIP بدون Git و دسترسی GitHub نیست |
| سه بازبینی نهایی | NOT IMPLEMENTED | — |

### ۹.۴ ریسک‌ها و اولویت‌های بعد
1. بازگرداندن `docs/` و `README.md` از مخزن `cafeeteriaa/King-vpn` (یا دسترسی به مخزن برای clone و commit).
2. اتصال بودجه EVIDENCE به مسیر زندهٔ `KingVpnService` با تست lifecycle.
3. مهاجرت checkpoint v1 با طراحی یک‌بار مصرف و تأیید مالک.
4. Keystore HMAC: build واقعی و تست دستگاه.
5. تصمیم دربارهٔ Hysteria 2، WireGuard مستقل و Shadowsocks پس از بررسی سورس رسمی و مجوز.


---

## ۱۰. نشست ۲۳ (تاریخ 2026-12-05)
- مسیر تأیید واقعی Evidence: KingResourceVerifier (تنها مسیر تولیدی به markVerified)؛ منابع جدید DISCOVERED.
- Owner با verifier و budget؛ Gate خاموش؛ Legacy بدون تغییر.
- JVM: ۲۸ بررسی Java پاس؛ KingVerificationPathCheck ۴۱ بررسی؛ ۵ جهش گرفته شد.
- Python: ۴۱۹ تست در چهار گروه؛ ۴ شکست شناخته‌شده (docs/، README.md، --release 17).
- BLOCKED: اتصال به KingVpnService، تولید اندازه‌گیری زنده، Keystore در production، Gate، Android و دستگاه، Git و PR.
- تصمیم باز مالک: کاندیدای verified بدون اندازه‌گیری فعلی در Gate.
- جزئیات: KING_SESSION23_INTEGRATION.md و KING_SESSION23_FINAL_AUDIT.md.

---

## ۱۱. نشست ۲۴ (تاریخ 2026-12-05)

- قانون انقضای Evidence اجرا شد: Evidence منقضی معتبر نیست، منبع حذف نمی‌شود و به DEGRADED می‌رود، Verification مجدد ممکن است، Cache نمی‌تواند اعتبار بسازد، Eviction منابع منقضی را حذف نمی‌کند.
- اختلاف ۲۷۲/۲۵۶: ZIP نشست ۲۳ دارای ۲۵۶ فایل و ۱۶ پوشه است (۲۷۲ entry).
- بازیابی از شاخه‌ی `feat/king-unified-network-engine-20261202`: `README.md`، `NOTICE.md`، `CHANGELOG_SMART_PILOT_FA.md` و دو فایل `docs/`.
- `KING_PROJECT_PROGRESS.md` و Patch نشست ۲۳ در شاخه‌های دردسترس نیستند (BLOCKED).
- **اصلاح:** SHA-256 پاچ نشست ۲۴ معتبر `f1800cce…cdca` است. مقدار `79dc72…` منسوخ است.
- جزئیات: `KING_SESSION24_INTEGRATION.md`.

## ۱۲. نشست ۲۵ (تاریخ 2026-12-05)

- Measurement زنده (`KingLiveMeasurement`): انتقال واقعی بایت از طریق TUN، Timeout، Deadline، Cancellation، تفکیک خطای موقت و دائمی، بودجه EVIDENCE، اتصال اجباری به منبع و اجرا، بدون اجرای بدون Core، بدون ریدایرکت.
- Gate: VERIFIED بدون Measurement تازه در این اجرا پذیرفته نمی‌شود.
- مسیر واقعی Core: Core ها پورت محلی ندارند و از TUN سرویس استفاده می‌کنند. `KingTunCoordinator` برنامه را از TUN مستثنی نمی‌کند.
- هفت Core: Xray، sing-box، AmneziaWG، Leaf به‌صورت Adapter موجود؛ Hysteria 2، WireGuard و Shadowsocks در کد به‌عنوان Adapter روی runtime sing-box ثبت شده‌اند (در نشست ۲۴ MISSING گزارش شده بود، این اصلاح شد).
- تست‌های JVM: ۸ مجموعه‌ی بررسی پاس شدند؛ ۱۴ Mutation شناسایی شد. Python: ۴۲۱ تست، ۴۲۰ موفق، ۱ شکست (`KING_PROJECT_PROGRESS.md`، BLOCKED).
- **BLOCKED:** اتصال `KingSelectionOwner` به `KingVpnService` (Android SDK)، Keystore، دستگاه، بررسی نشت DNS و IP، Git push و PR.
- **NOT IMPLEMENTED:** قانون «Evidence اجرای قبلی به اجرای جدید نسبت داده نشود»، Shadow Mode، Deadline دقیق در حین read مسدودشده.
- ممیزی: `KING_SESSION25_FINAL_AUDIT.md` (خودبازبینی، نه مستقل).
- جزئیات: `KING_SESSION25_INTEGRATION.md`.

---

## ۱۳. نشست ۲۶ (تاریخ 2026-12-05)

ورودی: `KING_VPN_SESSION25.zip` (SHA-256 مطابق با مقدار دستور: `b8f23f15…1296a55f`، `unzip -t` بدون خطا، ۲۸۲ entry، Git ندارد).

### ۱۳.۱ اصلاح‌های انجام‌شده
- **B (Run-bound Evidence) — بخشی:** `KingEvidenceEvaluator.evaluateBound(config, core, runId, window)` اضافه شد. فقط Evidence با `runId` و جفت (config, core) مطابق تصمیم می‌گیرد؛ Evidence قبلی، Core یا Config خارجی نادیده گرفته می‌شود و گزارش `ignored N unbound` می‌دهد. `runId` خالی یا null رد می‌شود.
- تست `test/test_run_binding_java.py` اضافه شد تا `KingRunBindingCheck` در مجموعه تست و CI اجرا شود.

### ۱۳.۲ شواهد
| بررسی | نتیجه |
|---|---|
| KingRunBindingCheck | OK، ۱۳ بررسی (قبل از تغییر: کامپایل نمی‌شد، `evaluateBound` وجود نداشت) |
| Mutation: حذف فیلتر runId | شکست تست در «previous-run evidence cannot verify R1» (کشته شد) |
| Python کامل | قبل: ۴۲۱ تست، ۱ شکست، ۱۵ skip. بعد: ۴۲۲ تست، ۱ شکست (همان قبلی)، ۱۵ skip. بدون رگرسیون |
| Patch | روی مبنای نشست ۲۵ dry-run و اعمال شد؛ نتیجه با worktree یکسان است |

### ۱۳.۳ یافته‌های مهم این نشست (اصلاح ادعاهای قبلی)
- **`KingRunBindingCheck.java` در ZIP نشست ۲۵ نیست.** در پوشه کاری از قبل وجود داشت. گزارش‌های قبلی که این بررسی را «Run-bound» معرفی می‌کردند، به فایلی تکیه داشتند که در آرشیو تحویلی نیست و متد پشتیبانی‌کننده‌اش (`evaluateBound`) در کد تولیدی وجود نداشت. منشأ این فایل باید توسط مالک تأیید شود.
- **میان‌بر VERIFIED در Verifier هنوز باقی است.** `KingResourceVerifier.verify` اگر منبع از قبل VERIFIED و تازه باشد، بدون Evidence اجرای جدید VERIFIED برمی‌گرداند. این یعنی Evidence اجرای قبلی هنوز برای اجرای جدید استفاده می‌شود. اصلاح کامل نیازمند طراحی انتقال state (VERIFIED → re-measure) و تست state machine است؛ عمداً در این نشست تغییر نشد.
- **Owner هنوز runId ندارد.** `KingSelectionOwner.verify` به `runId` دسترسی ندارد و `evaluateBound` هنوز از مسیر تولید صدا زده نمی‌شود. Verifier در این نشست overload مبتنی بر runId نگرفت.
- **Deadline (C) کامل نیست.** `KingLiveMeasurement` deadline کل را فقط بین chunkها بررسی می‌کند. `connectTimeout` و `readTimeout` با زمان باقی‌مانده هماهنگ نشده‌اند و Cancellation داخل read مسدودشده اعمال نمی‌شود.
- **KingSelectionOwner به KingVpnService وصل نیست (A).** `KingVpnService.java` هیچ ارجاعی به Owner ندارد. نیاز به Android SDK و تست دستگاه دارد.
- **IP/DNS leak (E) پیاده‌سازی نشده است.** فقط فیلد `dnsLeakPassed` و `ipLeakPassed` در مدل وجود دارد و `KingLiveMeasurement` صریحاً می‌گوید این بررسی‌ها اندازه‌گیری نمی‌شوند.

### ۱۳.۴ BLOCKED
- اتصال Owner به `KingVpnService` و تست lifecycle: Android SDK و دستگاه در دسترس نیستند.
- Keystore HMAC و تست دستگاه: BLOCKED (همان دلیل).
- Git branch، commit و PR: ZIP تاریخچه Git ندارد و دسترسی GitHub در این محیط وجود ندارد.
- Flutter/Gradle/APK: ابزار در دسترس نیست.
- Hysteria 2، WireGuard مستقل و Shadowsocks: بررسی سورس runtime در این نشست انجام نشد.
- سه شکست Python (`docs/` و `README.md` در ZIP نیستند) تغییری نکرد.

### ۱۳.۵ اولویت‌های نشست ۲۷
1. طراحی انتقال VERIFIED → re-measure برای حذف استفاده مجدد از Evidence قبلی، همراه با تست state machine.
2. افزودن runId به `KingSelectionOwner.verify` و اتصال `evaluateBound` به مسیر Verifier.
3. هماهنگ‌کردن Connect/Read timeout با remaining-time و Cancellation داخل read.
4. تأیید منشأ `KingRunBindingCheck.java` و بازگرداندن `docs/` و `README.md` از مخزن.
5. اتصال Owner به `KingVpnService` (نیازمند Android SDK).

---

## ۱۴. نشست ۲۷ (تاریخ 2026-12-05)

مبنا: `KING_VPN_SESSION26.zip` (SHA-256 `dc6b6e10…8692`) — کپی تمیز؛ پوشه کاری قبلی که تغییرات ناشناخته داشت کنار گذاشته شد.

### ۱۴.۱ تغییرات
- `KingResourceVerifier.verify(resourceId, core, runId, …)`: مسیر run-bound. Evidence فقط با runId همان اجرا تصمیم می‌گیرد (`evaluateBound`). منبعی که از قبل VERIFIED/RECOVERED است، برای اجرای جدید با `STATE_REFUSED` رد می‌شود و وضعیت ذخیره‌شده دست‌نخورده می‌ماند. مسیر legacy بدون تغییر است.
- `KingSelectionOwner.verify(resourceId, core, runId, …)`: overload هم‌ارز برای Owner.
- `tools/java_test/KingRunBoundVerifyCheck.java` (۹ بررسی) و `test/test_run_bound_verify_java.py`.

### ۱۴.۲ شواهد
| بررسی | نتیجه |
|---|---|
| KingRunBoundVerifyCheck | OK، ۹ بررسی |
| KingRunBindingCheck | OK، ۱۳ |
| KingEvidenceExpiryCheck | OK، ۳۲ |
| KingVerificationPathCheck | OK، ۴۱ |
| KingSelectionOwnerCheck | OK، ۳۳ |
| Mutation: verifier بدون runId | KILLED (شکست در «previous-run evidence cannot verify R1») |
| Python کامل | ۴۲۳ تست، ۱ شکست (همان قبلی: نبود `docs/` و `README.md`)، ۱۵ skip. بدون رگرسیون. |

### ۱۴.۳ یافته: تغییرات ناشناخته در پوشه کاری
پوشه کاری `/home/claude/work` پس از پایان نشست ۲۶ تغییر کرده بود (فایل‌های `KingResourceVerifier`، `KingSelectionOwner`، `KingLiveMeasurement`، و تست‌های `KingDeadlineClampCheck` و `KingRunBoundVerifyCheck`). این تغییرات توسط این نشست نوشته نشده‌اند و در Patch یا ZIP نشست ۲۶ نیستند. منشأ آن‌ها نامشخص است و در این نشست استفاده نشدند. **نیاز به تأیید مالک.**

### ۱۴.۴ انجام‌نشده یا BLOCKED
- **A:** اتصال `KingSelectionOwner` به `KingVpnService`: BLOCKED (Android SDK و دستگاه).
- **C:** Deadline کل با remaining-time و Cancellation داخل read: NOT IMPLEMENTED در این کپی. (Deadline با remaining-time فقط در تغییرات ناشناخته وجود دارد و تأیید نشده.)
- **B (کامل):** میان‌بر VERIFIED در مسیر legacy هنوز باقی است؛ مسیر production فقط از overload جدید استفاده کند تا کامل شود: NOT WIRED.
- **D، E، F، Keystore، lifecycle:** NOT IMPLEMENTED یا BLOCKED، همان‌طور که در بخش ۱۳ آمده.
- **Git، Branch، PR:** BLOCKED.

### ۱۴.۵ اولویت نشست ۲۸
1. تأیید منشأ تغییرات ناشناخته در پوشه کاری.
2. اتصال مسیر production به `verify(…, runId, …)` و حذف استفاده از مسیر legacy برای Evidence.
3. Deadline کل با remaining-time و Cancellation داخل read (در کپی تمیز).
4. Android build و تست دستگاه برای اتصال Owner به `KingVpnService`.

---

## ۱۵. نشست ۲۸ (تاریخ 2026-12-05)

مبنا: KING_VPN_SESSION27.zip (SHA-256 `8accb5edb46a4faeaff92e02c8dd1ca5ae3ad9699c79b75fe90789577f22ba70`).

### ۱۵.۱ تغییرات
- KingLiveMeasurement: timeoutها به زمان باقی‌مانده deadline clamp شدند؛ محاسبه deadline با milliseconds روی ساعت monotonic (رفع overflow)؛ اجرای با deadline تمام‌شده سوکت باز نمی‌کند.
- باگ production رفع شد: اجرای timeout/خطا با بایت جزئی قبلاً IllegalArgumentException پرتاب می‌کرد؛ اکنون زمان انتقال ثبت می‌شود.
- تست جدید KingDeadlineBoundCheck (۱۰ بررسی، سوکت loopback) و wrapper Python.

### ۱۵.۲ شواهد
- JVM: KingDeadlineBoundCheck OK (۱۰)، KingLiveMeasurementCheck OK (۳۴)، KingRunBoundVerifyCheck OK (۹)، KingRunBindingCheck OK (۱۳).
- Python کامل: ۴۲۴ تست، ۱۵ skip، ۱ شکست قبلی (docs/ و README.md)، بدون رگرسیون.
- Mutation: overflow KILLED، باگ زمان انتقال KILLED، حذف clamp read SURVIVED.

### ۱۵.۳ محدودیت‌ها و BLOCKED
- قطع read مسدودشده از بیرون ممکن نیست با HttpURLConnection (known limitation)؛ نیاز به Socket خام.
- مسیر run-bound در production هنوز متصل نیست: KingVpnService به KingSelectionOwner ارجاع ندارد؛ BLOCKED (Android SDK، دستگاه).
- IP/DNS leak، بررسی هفت Core، lifecycle، Keystore، Git/PR: انجام نشد یا BLOCKED.
- پوشه کاری قبلی با تغییرات ناشناخته بررسی و recover نشد؛ منشأ تأیید نشده است.

### ۱۵.۴ اولویت نشست ۲۹
1. transport با Socket خام برای قطع واقعی read و cancellation.
2. اتصال Owner و verify با runId به مسیر production در KingVpnService (نیازمند Android SDK).
3. IP/DNS leak logic قابل تست در JVM.
4. بررسی runtime هفت Core از سورس.

---

## ۱۶. نشست ۲۹ (تاریخ 2026-12-05)

مبنا: KING_VPN_SESSION28.zip (SHA-256 `a8917c8fdaeafb942f060a1a57a77b57cfd3525de4ccc9ade05118b3efa8abfd`). کار روی سورس واقعی محیط انجام شد؛ Git وجود ندارد (ZIP بدون `.git`).

### ۱۶.۱ تغییرات
- **KingLiveMeasurement — مسیر raw-socket برای HTTP مستقیم:** Socket خام با watcher یک‌بار مصرف در هر اجرا. watcher در cancellation سوکت را می‌بندد و read مسدودشده را آزاد می‌کند (قبلاً با HttpURLConnection ممکن نبود). مسیر proxy و HTTPS بدون تغییر ماند.
- **باگ کشف‌شده در مسیر raw:** framing مربوط به chunked به‌عنوان payload شمرده می‌شد (مثلاً ۵ بایت به‌جای ۰). decoding اضافه شد و فقط بایت‌های payload شمرده می‌شوند.
- **محدودیت قبلی برطرف شد:** read دیرهنگام اکنون در deadline خاتمه می‌یابد (قبلاً ≈۲.۹ ثانیه برای deadline ۱.۵ ثانیه).
- تست‌ها: KingDeadlineBoundCheck به ۱۵ بررسی رسید (شامل cancellation روی read مسدودشده و chunked).

### ۱۶.۲ شواهد
- JVM: KingDeadlineBoundCheck OK (۱۵)، KingLiveMeasurementCheck OK (۳۴).
- Python کامل: ۴۲۴ تست، ۱۵ skip، ۱ شکست قبلی (docs/ و README.md)، بدون رگرسیون.
- Mutation: حذف بستن سوکت در cancellation KILLED؛ غیرفعال‌کردن chunked KILLED؛ حذف بستن سوکت در deadline SURVIVED و حذف clamp هر read SURVIVED (هر کدام به‌تنهایی کافی است؛ دفاع چندلایه).

### ۱۶.۳ NOT WIRED / BLOCKED / NOT VERIFIED
- **اتصال runId از KingVpnService به Owner و Verifier:** NOT WIRED. KingVpnService از probeهای خودش استفاده می‌کند و به KingSelectionOwner و KingLiveMeasurement ارجاع ندارد. اتصال نیازمند تغییر Android است که بدون SDK کامپایل و تست نمی‌شود: BLOCKED.
- **IP/DNS leak:** NOT IMPLEMENTED. اتصال آن به production بدون مسیر اجرای واقعی شبکه قابل تأیید نیست.
- **بررسی runtime هفت Core:** NOT VERIFIED در این نشست.
- **Keystore، Lifecycle، Android، دستگاه، Git/PR:** BLOCKED یا NOT IMPLEMENTED.
- **پوشه کاری قبلی با تغییرات ناشناخته:** دست‌نخورده؛ منشأ آن هنوز تأیید نشده است.

### ۱۶.۴ اولویت نشست ۳۰
1. اتصال runId و KingLiveMeasurement از مسیر bringUp در KingVpnService (نیازمند Android SDK برای کامپایل).
2. IP/DNS leak پس از وجود مسیر اجرای production.
3. بررسی runtime هفت Core از سورس.


---

## Session 30 (appended; sessions 1–29 above are unchanged)

- Baseline inspection of KING_VPN_SESSION29.zip: SHA-256 matches the Session 29 report (51a17ea0…). ZIP integrity clean. No .git in the archive.
- Production run-bound integration: NOT WIRED. KingVpnService does not reference KingSelectionOwner, KingResourceVerifier, KingEvidenceEvaluator, KingLiveMeasurement or runId. Owner and verifier are constructed only in JVM checks. KingLiveMeasurement.run has no production caller. Wiring needs a runId producer and a live evidence producer first.
- Legacy verification: production verification is KingVpnService.verifyStartupTraffic (unbound HttpURLConnection probe). It is the one call that must migrate.
- Tests: 33/33 JVM check programs exit 0 (javac via a wrapper outside the project). New KingClampBoundCheck: 38 checks pass. Python 424 tests: 2 known failures (missing KING_PROJECT_PROGRESS.md; --release 17 unsupported by this JRE).
- Mutation: 6 killed, 1 equivalent (M3), 1 inconsistent (M6, not reproduced in 3 reruns), 1 not tested (M9), 1 not applicable (M10). M4 (clamp removal) was surviving and is now killed.
- Seven cores: 4 dedicated adapters; hysteria2, wireguard and shadowsocks are sing-box profiles; sing-box is registered twice. No core is runtime-verified.
- Blockers: no Android SDK, Gradle, Flutter, Dart, kotlinc, device or network. Android build only possible via GitHub Actions.
- Not done in Session 30: production wiring, proxy/HTTPS cancellation, leak verification, runtime core verification, GitHub push/PR.
- Details: KING_VPN_SESSION30_REPORT.md and KING_VPN_SESSION30_FINAL_AUDIT.md.


---

## Session 31 (appended; sessions 1–30 above are unchanged)

- Inputs re-verified: Session 30 ZIP, patch, report, progress match their recorded hashes. The Session 30 final-audit hash in the Session 31 brief does not match the file (non-hex character); recorded, not corrected.
- Track A (pure Java, JVM): run identity (KingRunIds), run ledger with supersession, cancellation, expiry and late-result refusal (KingRunLedger), run-bound evidence rules (KingRunEvidence), integration API (KingRunMeasurement), shadow selection comparator (KingShadowSelectionComparator), core catalog (KingCoreCatalog). Six JVM checks added; 40 of 40 check programs exit 0.
- Track B (Android): bounded shadow-run hook in KingVpnService (begin before startCore, record after the unchanged startup gate, cancel on stop). Zero deleted lines. Parse-level check passes. ANDROID_BUILD_UNVERIFIED.
- Track C (sing-box): alias registration kept; classified as COMPAT_ALIAS; regression tests added. No registration removed or changed.
- Wiring: KingRunIds and KingRunLedger WIRED through the hook. KingRunEvidence, KingRunMeasurement, KingShadowSelectionComparator and KingCoreCatalog NOT WIRED.
- Tests: Python 432 (two known failures: missing KING_PROJECT_PROGRESS.md; --release 17 unsupported by this JRE). Java 17 source compile clean.
- Mutation: new code 7 KILLED, 2 EQUIVALENT (runId components each sufficient), hook decision mutant KILLED. Session 30 M1–M8 re-run: M4 now KILLED; M6 SURVIVED (open).
- Not done: live evidence measurement (needs owner approval for traffic), proxy/HTTPS cancellation, M6, leak verification, runtime core verification, Android build, GitHub push/PR.
- Details: KING_VPN_SESSION31_REPORT.md and KING_VPN_SESSION31_FINAL_AUDIT.md.

## Session 32 and 33 (appended)

- Session 32: prepare_android.py copy list was missing 9 Java classes that KingVpnService depends on (7 earlier, 2 from Session 31). Fixed; contract test test_build_copy_closure_contract.py added.
- Session 33: KING_PROJECT_PROGRESS.md restored at the repository root because test_session17 requires it. Its content is the cumulative progress file delivered with each session.
- Session 33: M6 root-caused. The write path of the direct socket can block only for oversized request paths; KingDeadlineWriteCheck covers that and kills M6 deterministically (3/3 intact pass, 3/3 mutant fail). The historical single M6 failure in Session 30 did not reproduce in 13+ runs, including under CPU load.
- Session 33: --release 17 test made environment-aware: strict when the JDK supports --release; otherwise --source/--target 17 with one known bootstrap notice allowed.
- Not done in Session 33: measurement and evidence live wiring, HTTP proxy and HTTPS cancellation, leak verification, runtime verification of any core, UI and KING AI review.

---

## Session 35 — HTTP/HTTPS transport cancellation and deadline hardening (2026-12-06)

**Input lineage**
- Original user upload: `KING_VPN_SESSION33.zip`, SHA-256 `11f1a47f0d476558398e624d78b754a43dfbc63a17194b4ce039f7889556e7da`.
- Applied on top of the already-produced Session 34 source snapshot: `KING_VPN_SESSION34.zip`, SHA-256 `a895072ec089eb03b285f600fb2fa7cfde251558340d36d9b53167b79a12b900`.
- Session 34 had no Git metadata; this delivery remains a source snapshot + patch, not a Git commit.

### 35.1 Changes
- Replaced the `HttpURLConnection` measurement branch with an explicitly owned socket transport for HTTP and HTTPS.
- Direct HTTP(S) requests continue to use the device's VPN TUN route; HTTP proxy routes use absolute-form requests; HTTPS over HTTP proxy uses CONNECT followed by a TLS socket.
- HTTPS uses the platform default trust store and hostname verification (`SSLParameters` endpoint identification `HTTPS`); no permissive trust manager or certificate-validation bypass was introduced.
- One bounded daemon watcher closes the owned socket on cancellation or total-deadline expiry, including blocked proxy-body reads and TLS handshakes. The watcher is interrupted on every exit path.
- HTTP parsing now bounds status/header lines, honours Content-Length, decodes chunked framing for payload byte counts, refuses redirects, and does not count HTTP framing as payload. IPv6 literals are bracketed correctly in Host and CONNECT authority fields.
- URL schemes outside HTTP/HTTPS and URLs containing user-info are refused before charging the EVIDENCE budget.
- TLS failures are classified separately. Cancellation now transitions the corresponding run ledger entry to CANCELLED rather than recording it as a completed measurement.
- Measurement end timestamps round elapsed milliseconds upward so sub-millisecond over-budget completion cannot be rounded back inside the allowed window.
- No existing scanner, UI route, core registration, profile format, or startup decision was removed or intentionally restricted.

### 35.2 New/updated checks
- Added `KingHttpCancellationCheck.java` and `test_http_cancellation_java.py`.
- Proxy loopback checks cover cancellation during a stalled body, deadline interruption, successful proxy payload counting, URL user-info rejection, zero EVIDENCE charge for invalid URL input, and IPv6 Host/CONNECT authority formatting (11 JVM checks).
- Static HTTPS contract checks require platform trust + hostname verification and reject a return to `HttpURLConnection`.
- `KingRunMeasurementCheck` now asserts cancelled runs finish in CANCELLED state.

### 35.3 Validation evidence
- `test_http_cancellation_java`, `test_run_ledger_java`, `test_deadline_bound_java`: 6 tests passed together after final changes.
- DPI matrix + evidence budget + failover + gomobile + KING AI candidate/repair/training batch: 93 tests passed.
- Lock order + master DPI integration + patch gate + recovery + release signing + run binding/verification/ledger + owner + server ranker + service syntax batch: 62 tests passed.
- sing-box platform + transport evidence + verification path batch: 18 tests passed.
- Additional core identity and lifecycle checks: 6 tests passed individually.
- Earlier full discovery and a broad combined batch exceeded the execution window; full repository suite is therefore NOT claimed as passed. One earlier transient test failure exposed millisecond truncation at the run deadline; upward rounding was added and the focused run-ledger/deadline tests passed afterward.

### 35.4 Still NOT WIRED / NOT VERIFIED
- `KingRunMeasurement` and `KingRunEvidence` remain disconnected from the production `KingVpnService` startup decision path; shadow run tracking still records lifecycle/startup-probe outcome only.
- Device-backed IP/DNS leak verification is not implemented; leak fields remain unknown/null and cannot independently yield VERIFIED.
- Runtime verification of all seven core identities is not established by adapter/catalog inventory tests.
- Android/Gradle/Flutter build, APK, install, and real operator/network tests were not run in this environment.
- Git branch/commit/push/PR were not created from this ZIP because it has no `.git` metadata; repository-side publication needs a valid Git source/branch workflow.
- Full triple review and final audit remain open.

### 35.5 Next integrated priorities
1. Design and wire run-bound measurement into `KingVpnService` in a non-decision-changing shadow phase first, with a bounded policy for approved measurement endpoints and lifecycle cancellation.
2. Implement device-backed DNS/IP leak evidence without allowing unknown values to be treated as pass.
3. Validate HTTPS, SOCKS proxy, TLS, and cancellation on Android API levels supported by the app.
4. Run Android CI/build and device tests; verify the seven cores at runtime rather than by catalogue identity alone.
5. Complete technical, stability/security, and regression reviews, then final audit and delivery.


## Session 39 — Xray adapter lifecycle hardening (2026-12-06)

- Hardened `KingXrayCoreAdapter`: native controller initialization is marked complete only after successful `setUpListener`; transient initialization failures remain retryable.
- Rebinding a recreated `VpnService` refreshes the gomobile context and listener; if initial controller setup failed, `refreshListener()` retries full initialization rather than binding a listener to an uninitialized controller.
- Xray startup now refuses empty sessions and invalid borrowed TUN descriptors, preserves the exact serialized config and descriptor passed to `startCore`, and captures JNI/`LinkageError` failures as bounded diagnostics.
- `KingVpnService` now refuses Xray startup before TUN establishment when listener/controller refresh fails and propagates the adapter diagnostic. Existing plugin route, other core registrations, TUN ownership, failover order and traffic-statistics setting remain intact.
- Added a JVM stub harness for adapter setup retry, service rebinding, exact config/TUN forwarding, false native start, JNI linkage failures, running-state failures and stop failures; added source contracts for service fail-closed wiring and borrowed TUN ownership.
- Focused validation: adapter JVM harness, Xray service wiring contracts, service Java syntax parser, Android source-copy closure, seven-core identity regression and gomobile package relocation tests passed (16 Python test cases across the named suites). `py_compile` passed for `patch_plugin.py`, `prepare_android.py` and the Xray package patcher.
- This is a verified adapter/lifecycle slice, **not completion of Xray line 1 or the Xray core**. The production plugin/native AAR, Android build, Flutter build, device lifecycle, real tunnel traffic and network tests remain unverified.

## Session 40 — Xray transport pipeline production wiring (2026-12-06)

- Wired `KingTransportCompatibilityPipeline` into the live Xray NAT/DPI config-generation path after the existing Config Forgery/profile transformations.
- The bridge targets the selected proxy outbound by tag; it validates the active supported transport and revalidates TLS only for TLS outbounds. REALITY is kept separate. String-based DNS resolver lists and compatible routing sections are handed through the pipeline. Richer native DNS objects and legacy transports outside the pipeline's explicit support remain with the primary Xray compatibility engine.
- Pipeline failure preserves the last known-good profile. No unsupported transport was silently dropped and no runtime-verified/DPI-bypass claim was introduced.
- Added six production-wiring source-contract tests, including the `_natCfgRaw` → profile transform → pipeline path and the adapter's unchanged JSON forwarding contract.
- Validation completed individually: 285 tests passed across the Xray adapter, service wiring, gomobile package, source guards (176), DPI matrix (55), master DPI integration (31), transport evidence (4), source-copy closure (2), capability ranking (2), capability state (2), and new production-wiring (6) suites. Python helper syntax compilation passed.
- Full discovery timed out; config-resource contract suite timed out individually and is not counted. Dart/Flutter, Android SDK/NDK/Gradle, native AAR, APK, device and live-network tests were unavailable/not run.
- Xray line 1 and full Xray core remain IN PROGRESS. This session does not close an Xray package, does not complete the 49 packages, and does not authorize enabling a production custom-service route.


---

## Session 41 — Xray resource telemetry and lifecycle hardening (2026-12-18)

- Source branch: `dev/xray-completion-20261218`; PR #155 remains OPEN / DRAFT; `main` is unchanged.
- Parent head: `7cc2bcea9e61dc509e9b5458886b439d3e5bcfa5`.
- New commit: `ea63382b13bc46b218ad54aaf4822950900167f9` — `fix(xray): preserve CPU telemetry baseline across clock regressions`.
- Files changed: `android_src/KingProcStats.java`, `android_src/KingProcessTelemetry.java`, `tools/java_test/KingProcStatsCheck.java`.
- Fixes: reject overflowing utime+stime; reject duplicate/non-monotonic sample timestamps without overwriting the last valid CPU baseline; preserve recovery of the next valid sample.
- Added JVM assertions for arithmetic overflow, duplicate timestamps, backward timestamps, and recovery using the retained baseline.
- CI evidence for code commit `ea63382b13bc46b218ad54aaf4822950900167f9`: Xray Plugin Import Regression push run #75 and PR run #76 both COMPLETED SUCCESS. Both ran the import relocation tests, existing Xray source contracts, 193 source guards, 2 proc-stats JVM tests, 2 native-resource telemetry wiring tests, 4 transport evidence tests and 4 config-engine structure tests. The exact source ZIP SHA-256 printed by both runs is `93b0d5d8bbafaa64140394409853e4c72a801964c98c94af568995a0d44f6088`; artifact archive digests differ and are not the source ZIP hash. Xray Native Android Build PR run #48 is still IN_PROGRESS at the pinned-source Xray AAR build step. King VPN Android CI PR run #10006 is PENDING. No success is claimed for either pending build.
- Previous exact parent-head evidence remains separate: Plugin Import Regression run #74 succeeded; Native Android Build run #47 succeeded. Neither result verifies the new commit.
- Runtime telemetry is wired into the existing Android service watchdog and diagnostics channel, but `kOwnVpnService` remains false. No device-level CPU/RAM, TUN, DNS/IP leak, or live-network result is claimed.
- The progress-document update was committed as `c8a0566460edf8c02dc2fccdbcf12551fc51316f`; therefore the current PR branch head is that documentation commit, while the tested code commit remains `ea63382b13bc46b218ad54aaf4822950900167f9`. The documentation-only commit has no separate CI run yet.
- Xray remains INCOMPLETE. This change advances Package 4 resource telemetry correctness; it does not close Package 4, the three reviews, final audit, or the seven-core project.


---

## Session 41 — Current Xray continuation state (2026-12-18)

- Repository: `cafeeteriaa/King-vpn`.
- Active branch: `dev/xray-completion-20261218`.
- Current branch head: `7bd4b4a566b1791ab44b22683a5b612f0653ee50` (documentation-only commit); code under current CI validation: `cf526402e5aec2ddefd072612535337cce53e56e`.
- PR #155 remains Draft / unmerged. `main` has not been modified.

### Implemented changes

1. Process CPU parser now rejects utime+stime overflow. Process telemetry rejects duplicate/backward sample timestamps without replacing the last good baseline.
2. A single-owner shadow-run lifecycle cancels the previous active token on replacement, records native core-start failure, closes probe-exception paths, and clears tokens on completion/cancellation.
3. Native resource diagnostics expose CPU, RSS, thread count, live file-descriptor count, socket descriptor count, and app-private storage total/free bytes. The Android reader skips descriptors that disappear between directory enumeration and readlink.
4. Xray service retry/startup/bring-up deadlines and the Xray adapter's stop/backoff clock now use monotonic elapsed time, not wall-clock time.
5. Android-only procfs access is isolated in `KingAndroidProcReader` and copied by `prepare_android.py`. Pure JVM tests inject a Reader and exclude the Android-bound adapter from JVM-only compilation.
6. The Xray regression workflow now runs targeted tests plus the complete Python test suite, with path filters for the added lifecycle, telemetry, and deadline contracts.

### Verified evidence

- Exact earlier code commits passed Xray Plugin Import Regression runs #75/#76, #89/#90, and #91/#92. These included source guards, JVM telemetry, shadow-run lifecycle, service wiring, transport/config contracts, and Android copy-closure checks.
- Xray Native Android Build run #63 succeeded on commit `e6d720c7d7723af3cbc73532ed06bd21c00438e8`; pinned native source/AAR build passed. Run #64 for the current branch head is still in progress.
- Full Python regression run #100 on code commit `fa5c9b79b0c297f6154c306b3ac93cd10f537ec9` completed SUCCESS: 513 tests in 165.765s, 0 failures, 3 skipped. The uploaded source ZIP SHA-256 is `b6c27b0d2e76c191ecf5063b0e1171241f460ad6dbc0d832bd5f4d05add3a8c3` (artifact ID `17200846548`). This code tree is unchanged in the later workflow-only commit `cf526402e5aec2ddefd072612535337cce53e56e`.
- Xray Native Android Build #64 completed SUCCESS on `cf526402e5aec2ddefd072612535337cce53e56e`, including AAR structure, gomobile isolation, ARM64 ABI and SHA-256 verification.
- Corrected-head Plugin Import Regression #102/#103 are still running as validation of the corrected workflow path filters; King VPN Android CI #10022 is still running.
- Historical failures were not hidden: runs #95/#96 exposed eight pure-JVM test-harness failures because the Android-only proc reader entered a source glob; `test_session19_contract.py` now excludes it. Run #101 exposed a duplicated `pull_request` YAML key; the workflow was corrected in commit `cf526402e5aec2ddefd072612535337cce53e56e`.

### Honest status

- Xray is NOT CORE COMPLETE.
- Package 4 is IN PROGRESS; Packages 1–3 still require their full package audits, and Packages 5–7 are not complete.
- No Android-device runtime, TUN leak, DNS/IP leak, or live-network result is claimed. Record `NEEDS_DEVICE_TEST` and `NEEDS_NETWORK_TEST` for those checks.
- The native service activation setting remains unchanged. The new native metrics are not represented as device-verified while that path is inactive.
- Production live-throughput measurement / selection-owner integration remains pending; no additional external measurement traffic was introduced.
- No next core has been started.


---

## Session 42 — Xray evidence persistence hardening (2026-12-19)

- Current PR #155 branch head: `d5be45f4f491718dd3c342ee6fb482e6fe674136`; Draft, unmerged; `main` unchanged.
- Implemented `KingEvidenceRepository.save()` through shared `KingAtomicFile.replace(tmp, file)`; the previous snapshot is no longer explicitly deleted before attempting replacement.
- Added `test_evidence_snapshot_uses_shared_atomic_replacement` in `test/test_data_integrity_storage_contract.py`.
- Code commit: `1b353deb9c32ea6718039f41840b9a6de35ee853`; guard commit: `d5be45f4f491718dd3c342ee6fb482e6fe674136`.
- Exact-head CI at last inspection: Plugin Import Regression #197 IN_PROGRESS; Xray Native Android Build #129 IN_PROGRESS; Android CI #10087 PENDING. No success is claimed for these runs.
- Prior exact parent code commit `21fb44b2b67d68797bd62c8a4172babc4f4f9fc9`: Plugin Import Regression #196 SUCCESS and Native Android Build #128 SUCCESS. These results do not verify the new persistence change.
- Xray Package 4 remains IN_PROGRESS; Packages 5–7 and CORE AUDIT remain pending. Device/network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.



## Session 066 — Exact-head Xray and Android CI green (2026-12-19)

- Branch: `dev/xray-completion-20261218`; tested code HEAD: `0419f89da993cc5d72bacd4f336861ade3c8e596`; PR #155 remains Draft/unmerged and `main` is unchanged.
- Exact-head workflows:
  - King VPN Android CI [50525722867](https://github.com/cafeeteriaa/King-vpn/actions/runs/50525722867): SUCCESS. Flutter test suite: **574 passed, 0 failed, 3 skipped**. `flutter analyze lib/` succeeded. ARM64 release-mode APK built successfully (reported 211.9 MB); source ZIP, native runtime AARs, symbols and APK artifacts uploaded.
  - Xray Native Android Build [50525722928](https://github.com/cafeeteriaa/King-vpn/actions/runs/50525722928): SUCCESS. AAR structural/package/ABI verification passed; relocated JNI exports: 4/4; legacy class collisions: 0; AAR SHA-256 `fd6c58b90a2a237bb5f96a2c552f95d5bdf3196b1f16588b29339b96b085b75d`. The workflow explicitly scopes this as structural/package/ABI verification, **not Android runtime verification**.
  - Xray Plugin Import Regression [50525723056](https://github.com/cafeeteriaa/King-vpn/actions/runs/50525723056): SUCCESS. Full Python regression: **532 tests, 0 failures, 3 skipped**; Xray Java import relocation checks passed.
- Android CI artifacts:
  - ARM64 APK artifact ID `17325451984`, artifact ZIP SHA-256 `f8ecd40eb96d475801b6bc6ebd56b6f5a6c2e572b9eb3382228472b93b542589`.
  - Full-source artifact ID `17324823693`, artifact ZIP SHA-256 `1653746538973e29659f5a392a68697570df6b85835d5fe8d954f2426ce1fde5`.
  - Native runtime AAR artifact ID `17324758067`, artifact ZIP SHA-256 `fa54f0b45e4df7b9e4dc3462592f7b08c271f99b6aa7e0029c98171026cabbb8`.
  - Symbols artifact ID `17324669150`, artifact ZIP SHA-256 `804fce50be2b35e4474df3730656af4b4ba56ff2abc474b065f3fb6031810b0a`.
- APK caveat: CI reports the APK was signed with a generated Flutter debug key; it is **not production-signed**. CI build success is not a real-device installation or live VPN test.
- The previous Session 065 HTTPUpgrade fixture correction is now validated by all three exact-head green workflows.
- No current branch workflow was cancelled. No main merge was performed.
- Xray remains **NOT CORE COMPLETE**. Package 4 remains IN_PROGRESS; Packages 1–3 are PARTIAL pending complete package-level evidence/review; Package 5 has green automated CI evidence but still needs device/network tests where applicable; Packages 6–7 and CORE AUDIT remain PENDING.
- Real Android runtime, TUN release under device lifecycle stress, DNS/IP leak and live Wi-Fi/cellular failover remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- No subsequent core has started.

### Next execution target
Continue Xray Package 4 production-path audit and implementation, especially resource/selection-owner wiring and failure/recovery behavior. Keep the existing single TUN owner and shared scheduler/resource ownership. Add deterministic positive/negative/concurrency tests for every production change and rerun exact-head Xray regression plus Android CI. Do not advance to sing-box until Xray CORE AUDIT is complete; after that, finish the shared engines/adapters/capabilities and end-to-end VPN integration gate before sing-box.

## Session 067 — Xray resource provenance and recovery regression continuation (2026-12-19)

- Worktree/branch: `cafeeteriaa/King-vpn`, `fluffy-sniffle`; no branch switch or `main` change.
- Reviewed all source/test changes in 18 files; the initial review diff was `+320/-115`, followed by an additional malformed-cache regression test. No file, function, class, public API, capability, scanner, protocol, engine, or execution path was removed or disabled. Removed lines are refactoring/fixture updates: staged cache restoration replaces one-pass mutation; source metadata is retained through cache migration; recovery tests now use the failure-recorder seam; existing test-harness compile inputs and mutation anchors were corrected.
- Added source-kind provenance (`online`, `offline`, `personal`, `unknown`) to profiles and resource records, retained multiple discovery origins, kept legacy cache compatibility, and classified unknown persisted resource kinds as `unknown`.
- Resource-cache parsing errors now surface rather than being silently swallowed; cache records are staged before applying them so malformed data does not partially mutate the resource pool.
- Recovery reconciles persisted exhausted entries only against terminal/selectable/unknown registry outcomes and never retries or probes an exhausted entry. Explicit invalidity may reject a temporarily failed capability; transient failures still do not reject it.
- The transport probe divides its existing total connect-time budget among resolved addresses so an unresponsive earlier address does not consume all fallback time.
- Targeted regressions for Xray, TUN wiring, Session 19 contracts/build/mutations, recovery central/queue, capability-state, transport evidence, config/resource and storage contracts passed. Full Python regression suite on this worktree: **552 passed, 0 failed, 3 skipped**.
- Flutter/Dart, Gradle/Android SDK, ADB, and live device/network validation are unavailable in this worktree. Keep device-dependent outcomes `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`; Xray package closure is not claimed.
- Security review of this exact diff found no concrete vulnerabilities or security-relevant correctness issues. Review was static; no environment variables, credentials, or tokens were accessed.
- An automatic workflow-trigger adjustment was denied by the permission gate and was not applied; existing workflow configuration remains unchanged.
- Source changes committed as `0df719b` on `fluffy-sniffle`, pushed, and opened as Draft PR #169 targeting `dev/xray-completion-20261218`. Patch and checksum artifacts are generated for the final handoff.

## Session 068 — Live Xray selection and concurrency continuation (2026-12-24)

- Wired `KingSelectionOwner` into `KingVpnService` as the single live owner for the resource registry, evidence repository, selection pipeline, gate and verifier.
- The service now ingests start-payload backups and saved backup state, with malformed payloads logged and refused without changing the legacy list.
- Kept the selection gate off by default and opt-in through `king_selection_gate_enabled`; when off, the existing legacy order remains unchanged.
- Added the complete transitive Java source-copy closure to `prepare_android.py`, covering the selection owner and every Java class reachable from `KingVpnService`.
- Fixed Xray start/stop cancellation serialization: `KingXrayCoreAdapter` now tracks the complete public start call, not only the native task, so stop cannot return while start call post-processing is still active.
- Restored and verified the exact legacy `parseBackups(...)` service call so existing runtime-ID guards remain compatible.
- Added selection-owner live-wiring and malformed-ingestion regressions.
- Definitive full suite: **554 tests passed, 0 failed, 3 skipped**, completed in 317.533 seconds.
- All 28 Xray-focused tests passed. Focused selection-owner, Android copy-closure, core runtime identity, monotonic deadline and Xray adapter/concurrency contracts passed.
- Remaining validation is device/network/build-specific: Flutter/Dart/Gradle/ADB/NDK are unavailable locally, and live TUN, crash, leak and failover behavior remains `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
