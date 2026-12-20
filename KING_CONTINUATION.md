# KING VPN — Continuation Point

- Repository: `cafeeteriaa/King-vpn`
- Branch: `dev/xray-completion-20261218`
- Recorded branch head: `7bd4b4a566b1791ab44b22683a5b612f0653ee50`
Code under CI validation: `cf526402e5aec2ddefd072612535337cce53e`
- PR: #155, Draft, unmerged
- Main branch: unchanged
- Current core: Xray only
- Current focus: Xray Packages 1–4 completion; resource/lifecycle hardening has advanced Package 4 but does not complete it.

## Immediate next actions

1. Read current statuses for Xray Plugin Import Regression #102/#103 and King VPN Android CI #10022. Xray Native Android Build #64 has passed.
2. Fix any failing test/build without deleting or weakening existing capabilities; rerun the full Python suite and Android build.
3. Continue the Xray Package 4 audit for lifecycle/recovery, resource cleanup, network transitions, and device-test prerequisites.
4. Complete remaining Package 1–3 audits before declaring Xray Package 4 closed.
5. Do not start Package 5 as a completion phase until Package 4 is complete; current tests are regression checks for the changes already made.
6. Do not start sing-box or any later core before Xray's seven packages and CORE AUDIT are complete.

## Latest evidence\n\n- Full Python regression: 513 tests, 0 failures, 3 skipped on code commit `fa5c9b79b0c297f6154c306b3ac93cd10f537ec9` (165.765s).\n- Source ZIP SHA-256: `b6c27b0d2e76c191ecf5063b0e1171241f460ad6dbc0d832bd5f4d05add3a8c3`; artifact ID `17200846548`.\n- Xray Native Android Build #64: SUCCESS on `cf526402e5aec2ddefd072612535337cce53e56e`.\n\n## Outstanding validation

- `NEEDS_DEVICE_TEST`: Android runtime, TUN lifecycle/release, process crash/restart.
- `NEEDS_NETWORK_TEST`: DNS/IP leak, real-network failover, Wi-Fi/cellular transitions.
- `PENDING`: production live-throughput measurement and evidence-backed selection integration.


## Session 42 — Xray evidence-store durability follow-up (2026-12-19)

- Current branch head: `d5be45f4f491718dd3c342ee6fb482e6fe674136`.
- PR #155 remains Draft / unmerged; `main` unchanged.
- Implemented: `KingEvidenceRepository.save()` now delegates replacement to the shared `KingAtomicFile.replace(tmp, file)` path instead of deleting the previous evidence file before attempting the rename.
- Added a storage contract guard that rejects regression to delete-then-rename replacement.
- Code commit: `1b353deb9c32ea6718039f41840b9a6de35ee853`.
- Test commit / current head: `d5be45f4f491718dd3c342ee6fb482e6fe674136`.
- Exact-head CI: Xray Plugin Import Regression #197 IN_PROGRESS; Xray Native Android Build #129 IN_PROGRESS; King VPN Android CI #10087 PENDING at last inspection. Do not claim these runs passed.
- Prior exact commit `21fb44b2b67d68797bd62c8a4172babc4f4f9fc9`: Plugin Import Regression #196 SUCCESS and Native Android Build #128 SUCCESS. Android CI #10086 was still in progress at last inspection; its in-progress Leaf/sing-box build stages are not evidence for the newer code.
- Package 4 remains IN_PROGRESS. Package 5–7 and Xray CORE AUDIT remain open. Device and live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Next: inspect exact-head CI #197/#129/#10087; fix any reproducible failure; continue Package 4 persistence/recovery and lifecycle audit. Do not start sing-box.


## Session 43 — Xray query/stop serialization and executable race regression (2026-12-19)

- Live branch head: `487dc03cb38e2e60916eb9ab1d358653ec744198`.
- PR #155 remains Draft and unmerged; `main` unchanged.
- Core order unchanged: Xray only; do not start sing-box before Xray CORE COMPLETE.

### Implementation and regression coverage
- `3f156ef641c27df87bcaa4617f9ce46f61192ce4`: `KingXrayCoreAdapter.isRunning()` now admits the native query under `publishLock`, checks for an in-flight start/stop, and publishes/coalesces the query before releasing the lock. Stop admission uses the same publication lock and waits for pending native calls; a query admitted first must finish before native stop is launched.
- `57e848000ebd53a60cb215d151ca9b474f658c11`: source guard for query/stop publication ordering.
- `02f9086daf48f318344d24aaff3ecf9647f7d9a5`: executable S7 concurrency scenario in `KingXrayConcurrencyCheck`: a delayed state query races with stop; assert stop is not called until the query completes and native in-flight count never exceeds one.
- `3937b7dd311efcddb1afb795ae36e4f54ff1d08e`: deterministic native test stub now counts state queries in its in-flight tracker.
- `3ef5f48e57ebfda6a429724fad3aac3e36650c57`: regression workflow path filters include the concurrency harness and its Python runner.
- `487dc03cb38e2e60916eb9ab1d358653ec744198`: source guard ensures the executable S7 race test and workflow triggers remain present.
- The concurrency scenario is added but remains PENDING execution until the exact-head regression workflow completes.

### Exact CI evidence
- On `57e848000ebd53a60cb215d151ca9b474f658c11`, Xray Native Android Build run `50389110731` completed SUCCESS, including pinned NDK install, Go setup, AAR build, AAR structure/gomobile/ARM64 verification, SHA-256, and artifact upload.
- On the same commit, Import Regression run `50389110624` passed import relocation; its aggregate source-contract/full Python regression step was still IN_PROGRESS at last poll. Android CI run `50389110654` was cancelled after a newer push; no full Flutter/Android build conclusion.
- On `3ef5f48e57ebfda6a429724fad3aac3e36650c57`, Import Regression runs `50389595480` / `50389588476` and Native build run `50389595490` were IN_PROGRESS at last poll; Android CI run `50389595555` was cancelled by a newer push.
- On current head `487dc03cb38e2e60916eb9ab1d358653ec744198`, Import Regression run `50389604351` passed import relocation and was still running source-contract/full-suite tests. Do not mark the new concurrency test VERIFIED until this exact-head run completes.
- Native build on the latest test-only changes is not yet complete; prior exact-source native build SUCCESS above applies to the unchanged adapter source, not to the full latest tree.

### Package status
- Xray Package 4 remains IN_PROGRESS; Packages 1–3 remain PARTIAL pending complete production wiring/configuration audits.
- Package 5 remains PENDING as the formal completion phase, although CI regression tests are continuously run for each patch.
- Package 6 Technical/Security/Regression reviews and Package 7 Final Audit/Delivery remain PENDING.
- `NEEDS_DEVICE_TEST`: Android runtime lifecycle, TUN ownership/release, process crash/restart.
- `NEEDS_NETWORK_TEST`: DNS/IP leak, real Wi-Fi/cellular transitions, real failover.
- Next: complete exact-head CI for `487dc03`; fix any regression; then continue Xray production wiring and TUN/recovery work. No later core until Xray CORE COMPLETE.


### Session 43 addendum — CI guard correction and race-test visibility (2026-12-19)

- Current branch head: 20aee3a8adfc82fad7e8aaeb5799fe7321918139.
- Exact-head test run for 487dc03 failed in test_xray_query_stop_race_has_executable_concurrency_regression: the workflow path-count assertion expected both Push and Pull Request filters, while the new paths had only been inserted in Push. The source-lock guard and import-relocation tests passed; the failure was the missing PR workflow path entries.
- Commit 2c58c5d8d8f505d2241033203feb940b01a49f58 added the concurrency harness and runner paths to the Pull Request filter. Verified from the workflow source: both new paths now occur twice (Push + Pull Request).
- Commit 71605ad20e647f9ad197cf68d44ef653a50dc94f made inFlight, maxInFlight, and stopCalls volatile in the JVM stub so the concurrent test observes cross-thread state with defined visibility.
- Commit 20aee3a8adfc82fad7e8aaeb5799fe7321918139 added source guards for those visibility requirements.
- Exact-head regression run 50389843593 and duplicate run 50389834208 were IN_PROGRESS at last poll; import-relocation stage passed, aggregate source-contract/full-suite stage still running. Native build run 50389843766 was IN_PROGRESS; Android CI 50389843758 was PENDING. Do not mark the S7 race test VERIFIED until the exact-head regression finishes.
- The previous 487dc03 failure is fixed in source; it is not evidence of a product-code regression. Continue by collecting exact-head CI results and correcting any remaining reproducible failure.


## Session 44 — Overflow-safe Xray retry/backoff deadlines (2026-12-19)

- Branch at implementation: `fc2526f6775ef4d1f0965813f7d081ac15088049`; PR #155 remains Draft and unmerged.
- Added `android_src/KingDeadlineMath.java` with overflow-safe monotonic deadline addition and remaining-time calculation. It avoids newer `Math.addExact` APIs to retain compatibility with older Android runtimes.
- Wired it into `KingTunReleaseRetry` and `KingStartBackoff`, preventing signed-long wraparound near clock boundaries and correctly handling a negative `System.nanoTime()` origin.
- Added `KingDeadlineMathCheck` and `test_deadline_math_java.py` with boundary cases for Long.MIN_VALUE/Long.MAX_VALUE, saturated deadlines, expired deadlines, retry-window blocking and start backoff.
- Added helper copy to `prepare_android.py` and updated existing JVM compile source lists in:
  - `test_xray_core_adapter_java.py`
  - `test_xray_policy_java.py`
  - `test_tun_retry_java.py`
  - `test_tun_generation_java.py`
- Added a source guard for Android source packaging and workflow path filters for Push and Pull Request.
- CI diagnosis: run `50390340089` on `9644097` exposed missing helper entries in two existing Java harness compile lists (`test_xray_core_adapter_java.py`, `test_xray_policy_java.py`). Those harnesses and the TUN retry/generation harnesses were updated; the helper is now copied into the generated Android source tree.
- On `fc2526f`, exact-head Push Regression `50390496016` and Pull Request Regression `50390504454` both passed import-relocation tests; aggregate source-contract/full-suite step was still running at last poll. Native AAR run `50390504452` passed pinned NDK installation and was setting up pinned Go 1.27.0; AAR build/verification/upload pending. Android CI `50390504441` was pending.
- Do not mark the new boundary harness VERIFIED until the exact-head regression finishes. Do not mark Android source packaging verified until the exact-head Android CI reaches the compile/build stage.
- Xray Package 4 remains IN_PROGRESS; Packages 5–7 and final audit remain pending. Device runtime and DNS/IP leak still require real-device/network evidence. Do not begin sing-box before Xray CORE COMPLETE.


## Session 45 — Exact-head CI refresh and Android unit-test blocker (2026-12-19)

- Branch: `dev/xray-completion-20261218`.
- Code HEAD audited: `2a0e0b079342f37cfa5300b3c6e4550fb6cfa0ca` (parent `fc2526f6775ef4d1f0965813f7d081ac15088049`). No production code changed in this audit.
- `main` remains `7d0f663edfe1e1fcfd4bbe8c4302cc6067ecb0fa`; no merge performed.
- Repository-wide Actions: zero runs in progress; one queued run `47900968927` is on unrelated branch `feat/king-traffic-transform-atomic-engine-20261207`. No run was cancelled.

### Exact-head CI
- Xray Native Android Build PR run [50390641118](https://github.com/cafeeteriaa/King-vpn/actions/runs/50390641118): SUCCESS. Pinned Java/NDK/Go setup, Xray AAR build, AAR structure/gomobile isolation/ARM64 ABI/SHA-256 verification, and AAR artifact upload all passed.
- Xray Plugin Import Regression PR run [50390641115](https://github.com/cafeeteriaa/King-vpn/actions/runs/50390641115): SUCCESS. Import relocation, existing Xray source-contract tests, source snapshot packaging, and checksum upload passed.
- King VPN Android CI PR run [50390641116](https://github.com/cafeeteriaa/King-vpn/actions/runs/50390641116): FAILED overall. The source-repair guard, native builds, dependency resolution, plugin patch, Dart analysis, release APK build, and artifact upload steps passed. The sole failed step was `Run unit tests` (job `155468446308`, 2026-12-18 21:32:23Z–21:32:57Z). The connector did not expose the step's stdout/stderr; exact failing test and assertion remain unknown. Do not treat the workflow as successful.
- The Android workflow uploaded an ARM64 release artifact despite the unit-test failure: artifact `17270415336`, name `king-vpn-arm64-release-10115`, declared digest `sha256:f74584e5f4c91046a4a0655fb413c679d71221adc57d72cfb0cd637a90a4fda4`. Artifact existence is confirmed by metadata only; bytes/content were not downloaded or inspected. It is NOT a verified release APK and must not be presented as one.
- No separate local `flutter analyze` or test command was run; CI's Dart analysis step passed. No device/live-network, DNS leak, real failover, IPv4/IPv6 transition, CPU/battery or IP Clean/NAT runtime evidence is claimed.

### Open blockers and scope
- First blocker: retrieve Android CI unit-test stdout/stderr for run `50390641116`, reproduce the exact failing test and fix the root cause without weakening tests or capabilities.
- Xray Packages 1–3 remain PARTIAL; Package 4 remains IN_PROGRESS; Packages 5–7 and CORE AUDIT remain PENDING. Device/TUN lifecycle and real-network validation remain outstanding.
- IP Clean/NAT scanner ranges, ports and capabilities were not modified.
- No later core started; no secrets or personal data were added.

### First next action
Retrieve the failing unit-test log for job `155468446308` in run `50390641116`; identify the exact test and assertion, reproduce it, and only then make the smallest corrective code/test change. Re-run the exact-head regression and Android CI. Do not publish the uploaded APK artifact as verified unless the full workflow passes and the artifact is downloaded and inspected.


## Session 064 — Exact-head Flutter test triage and atomic-input regression correction (2026-12-19)

- Branch: `dev/xray-completion-20261218`.
- Parent/code HEAD before this change: `83d3770dceaf914b866a9d0e7f2c4c5f1fe9f507`.
- Repository-wide Actions inspection: zero queued/in-progress/waiting runs; no workflow was cancelled.
- Exact-head Android CI [50458890715](https://github.com/cafeeteriaa/King-vpn/actions/runs/50458890715) failed only in `Run unit tests`: 572 passed, 2 failed. Dart analysis, native AAR builds, and release APK build steps completed successfully, but the workflow conclusion remains FAILURE.
- Retrieved the complete failing job log and inspected the exact source/test files from the uploaded full-source artifact.
- Failure 1 was a faulty test snapshot: the test copied its expected baseline before adding an invalid transport component to the caller input, then incorrectly expected the engine to remove caller-supplied data. The test now snapshots the complete input after the invalid component is added and verifies atomic composition leaves that input unchanged.
- Failure 2 was a stale diagnostic assertion. The validator intentionally reports generic malformed header entries as `headers.entry`; the test expected the obsolete `headers.Host` diagnostic. Updated the assertion to the current stable diagnostic without changing validation behavior.
- No production code, protocol support, scanner ranges, ports, IP Clean/NAT behavior, or runtime capability was changed.
- No local Flutter/Dart test execution is claimed; this environment has no Dart/Flutter executable. Exact-head CI is required to validate these test corrections.
- Existing artifact metadata for run 50458890715 confirms an ARM64 APK artifact was uploaded, but the workflow failed. The APK is not approved/verified for release.

### First next action
Run exact-head Xray Plugin Import Regression and King VPN Android CI after this test-only correction; inspect the full logs and continue from any remaining reproducible failure. Keep Xray as the only active core until all seven packages and CORE AUDIT are complete.

## Session 065 — Correct HTTPUpgrade positive fixture after exact-head Android CI (2026-12-19)

- Branch: `dev/xray-completion-20261218`.
- Parent/code HEAD: `fe343fd7a4860a0250bd98b627980e7739e8d0e8`.
- Exact-head Android CI [50522846436](https://github.com/cafeeteriaa/King-vpn/actions/runs/50522846436): FAILED only at `Run unit tests`; 573 passed and 1 failed. `flutter analyze`, native AAR builds (AmneziaWG, Leaf, sing-box, Xray), optimized arm64 APK build, size report, source ZIP and artifact upload all completed successfully.
- The single failure was `config_forgery_engine_test.dart`, positive HTTPUpgrade transport fixture. It supplied `host: edge.example.com` and also supplied `headers: {Host: edge.example.com}`. The validator intentionally rejects Host in the HTTPUpgrade/XHTTP headers map because those transports own Host through the dedicated `host` field; the negative tests already enforce this rule.
- Corrected only the positive test fixture by removing the redundant Host header. Kept the dedicated `host` field and the extension-preservation assertions. No production validator, supported transport, protocol, runtime, scanner, range, port, or capability was weakened or removed.
- The failed run uploaded artifact metadata for `king-vpn-arm64-release-10117` (artifact ID `17323594679`, declared SHA-256 `8540bba74511aa332edbca9b93a773c55d56ffcfe9e2a429df82537a5acf5ad4`). Build success is confirmed by the workflow log; artifact bytes have not yet been downloaded and inspected, so this is not a verified release.
- The same exact-head Xray Native Android Build [50522846376](https://github.com/cafeeteriaa/King-vpn/actions/runs/50522846376) and Xray Plugin Import Regression [50522846409](https://github.com/cafeeteriaa/King-vpn/actions/runs/50522846409) both passed.
- Repository branch Actions were checked before the corrective commit; no queued, in-progress, waiting, requested or pending run existed. No workflow was cancelled.
- Local Flutter/Dart execution is unavailable in this environment. The fixture correction requires exact-head CI rerun; do not mark the test suite green until that run passes.
- Xray Packages 1–3 remain PARTIAL, Package 4 IN_PROGRESS, Packages 5–7 and CORE AUDIT PENDING. No device or live-network evidence is claimed.

### Execution order constraint
- Finish and audit all seven Xray packages first.
- After Xray CORE COMPLETE, complete and audit the shared KING VPN capabilities, all existing engines and adapters, the unified runtime/central resource manager, scanner/DNS/routing/recovery and end-to-end VPN path before starting sing-box.
- Do not begin sing-box immediately after Xray. Preserve the seven-core order after the shared-capability integration gate: sing-box → AmneziaWG → nthLink/Leaf → Hysteria 2 → WireGuard → Shadowsocks.
- Preserve all existing functionality; no mock/placeholder inventory is accepted as operational implementation.

### First next action
- Confirm this commit is on the expected branch and run exact-head Android CI plus the Xray native/import regression workflows. Retrieve the full logs, confirm the corrected HTTPUpgrade test and full suite pass, and continue Xray implementation from Package 4. Do not mark Xray complete or begin shared-capability completion until the seven Xray packages and CORE AUDIT have passed.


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


## Session 067 — Android CI V3 #86 STOP patch compatibility correction (2026-12-20)

- Branch: `dev/xray-completion-20261218`.
- Parent HEAD: `3c17143eb0e732ff9898f75a7c2c5d24fbed167e`.
- Exact-head Android CI [50531506585](https://github.com/cafeeteriaa/King-vpn/actions/runs/50531506585) failed in `Patch V2Ray plugin`; Xray native build [50531505971](https://github.com/cafeeteriaa/King-vpn/actions/runs/50531505971) and Xray import regression [50531507808](https://github.com/cafeeteriaa/King-vpn/actions/runs/50531507808) succeeded.
- Retrieved the failing job log. Failure was `V3 #86 VPN STOP promotes: anchor found 0 times (expected 1)`. The plugin source already differed in whitespace/comment shape from the exact string anchor. This is a patch-script compatibility failure, not evidence that the underlying STOP path passed or failed at runtime.
- Replaced only the V3 #86 service STOP exact-text patch with a semantic branch matcher. It requires exactly one STOP branch and a `stopCore()` call, inserts `promoteForStop(this)` before that call only when absent, and remains idempotent when already applied. Existing service logic is preserved.
- Added deterministic tests for insertion, idempotency, comment/indentation variation, missing stop call and ambiguous duplicate branches.
- Tests and CI for this change are PENDING until exact-head workflow execution. No Xray package status is advanced by this patch.
- Xray Packages 1–3 remain PARTIAL; Package 4 IN_PROGRESS; Packages 5–7 and CORE AUDIT PENDING. No later core started. Shared engines/adapters integration gate remains mandatory after Xray CORE COMPLETE and before sing-box.
- Next: run Python unit discovery, exact-head Android CI, Xray native build and Xray plugin import regression; inspect full logs, fix reproducible failures, then resume Xray Package 4 production-path resource/recovery integration.


## Session 46 — STOP promotion patch regression correction (2026-12-20)

- Branch: `dev/xray-completion-20261218`; starting HEAD: `d00b7f479e605bd3527360bdc7dbb68817f72283`; PR #155 remains Draft/unmerged; main unchanged.
- Exact-head Actions on `d00b7f479e605bd3527360bdc7dbb68817f72283` completed: Xray Native Android Build SUCCESS; Xray Plugin Import Regression FAILED; King VPN Android CI FAILED.
- Failure evidence: 537 Python tests ran, 3 skipped; 1 failure and 3 errors in the new STOP-promotion test cases. The fixture source strings encoded literal backslash-n sequences instead of line breaks, so the semantic branch matcher correctly found zero Java STOP branches. This is a test-fixture defect, not evidence that the upstream Java matcher fails on real source.
- Corrective change: convert fixture separators to actual newline escapes so the tests exercise realistic Java source formatting. Keep the semantic branch matcher strict: exactly one STOP branch and a real stopCore call are required; existing promotion remains idempotent; ambiguous branches are rejected.
- Current package status: Xray Packages 1–3 PARTIAL; Package 4 IN_PROGRESS; Packages 5–7 and CORE AUDIT PENDING. Do not start sing-box. Device/network checks remain NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST.
- Next: collect exact-head CI for the correction; then continue production-path Package 4 resource telemetry, single-owner lifecycle, and recovery integration.


## Session 47 — P1-36 plugin patch idempotency repair (2026-12-20)

- Starting branch HEAD: `779036a89cfb145da600cfbd3bfc6ae7e18f04ce`; PR #155 remains Draft/unmerged; main unchanged.
- Exact-head run `50540353338` Xray Plugin Import Regression: SUCCESS. Exact-head run `50540353446` Xray Native Android Build: SUCCESS.
- Android CI `50540353344` failed at `Patch V2Ray plugin`, specifically P1-36. The plugin source already contained the newer serialized cancellation implementation under `durationTimerLock`; the patcher still expected the older exact block and failed with anchor count 0. This was patch idempotency/compatibility, not a failing runtime test.
- Replaced the brittle P1-36 exact-text pair with a semantic method-level guard: verify timer cancellation and nulling precede DISCONNECTED publication; insert only when the legacy anchor is uniquely present; remove obsolete late cancellation only when present; reject unsafe/unrecognized layouts.
- Next: verify branch head and exact-head CI after this change; then continue Xray Package 4 production resource-manager wiring. Xray Packages 1–3 PARTIAL, Package 4 IN_PROGRESS, Packages 5–7 and CORE AUDIT PENDING. No sing-box before Xray CORE COMPLETE.

## Session 48 — P1-36 regex and source-guard correction (2026-12-20)

- Branch: `dev/xray-completion-20261218`; starting HEAD: `559dcacee3b209ea9f351378edf19117680dc9d0`; corrective commit: `41ecaa9d155d6e62bcc715de5b848f8555175c97`; PR #155 remains Draft/unmerged; main unchanged.
- Exact-head CI on 559dcace: Xray Plugin Import Regression FAILED because the source guard still asserted obsolete P1-36 exact-replacement labels after the patch had moved to a semantic guard. Inspection also found over-escaped whitespace/newline patterns in the semantic patcher, which would prevent matching the actual Java method/anchor.
- Corrective code: repaired the Python regex to match Java whitespace and the actual newline anchor; updated the source guard to assert the semantic cancellation-before-publication contract and safe-anchor behavior rather than obsolete labels.
- Xray Native Android Build on 559dcace: SUCCESS. Android CI on 559dcace: FAILURE; regression evidence includes the stale source-guard assertion above. New exact-head CI evidence for 41ecaa9 is not yet available; do not mark the correction TESTED or VERIFIED until workflows run.
- Package status remains Xray Packages 1–3 PARTIAL; Package 4 IN_PROGRESS; Packages 5–7 and CORE AUDIT PENDING. Shared engines/adapters integration gate remains mandatory after Xray CORE COMPLETE and before sing-box. Device/network checks remain NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST.
- Next: verify pull-request CI for 41ecaa9 (Regression, Android CI, Native Build); inspect exact job logs and repair any remaining failures. Then continue Package 4 production-path resource snapshot and recovery wiring, retaining one scheduler and one TUN owner.


## Session 068 — Repair source-guard delimiter after P1-36 semantic matcher (2026-12-20)

- Branch: `dev/xray-completion-20261218`; starting HEAD: `a6227fb1f39955272a087afd15cd55b10134b71e`; parent SHA: `a6227fb1f39955272a087afd15cd55b10134b71e`.
- Exact-head Android CI [50565150391](https://github.com/cafeeteriaa/King-vpn/actions/runs/50565150391) and Xray Plugin Import Regression [50565150363](https://github.com/cafeeteriaa/King-vpn/actions/runs/50565150363) both failed in the same source-guard test: `test_v2ray_duration_ticker_starts_only_after_core_connects_and_stops_before_disconnect_broadcast`, raising `ValueError: substring not found` while locating the end of the P1-36 helper.
- Root cause: the test searched for an over-escaped newline delimiter. It now locates the stable helper invocation `ensure_disconnect_timer_cancellation(core);` directly. Behavioral assertions for cancellation-before-disconnect, timer nulling, fail-closed anchors, and connected-state timer creation remain intact.
- This is a test-only source-boundary correction. No production code, protocol, engine, scanner, IP range, port, or capability changed. No workflow was cancelled.
- All observed branch runs were completed before this change; no active CI remained. Exact-head tests are PENDING; no local Python/Flutter toolchain was available here. Do not mark the correction passed until exact-head CI completes.
- Xray Packages 1–3 remain PARTIAL; Package 4 IN_PROGRESS; Packages 5–7 and CORE AUDIT PENDING. Device/network evidence remains NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST. No later core started; shared engines/adapters/end-to-end gate remains mandatory before sing-box.

### First next action
Run exact-head Xray Plugin Import Regression, Xray Native Android Build and King VPN Android CI; inspect full logs and fix any remaining deterministic failure. Then resume Xray Package 4 production-path resource ownership/recovery work.


### Session 069 — STOP patcher idempotency correction and CI revalidation (2026-12-20)

**Target development branch:** \`dev/xray-completion-20261218\`  
**Code HEAD before this continuation-only commit:** \`8c08720f9bf629f785ab15102f6cfc05bfab2d0a\`  
**Previous parent:** \`02d9129c0e56963562bda68b14f1c6d335f66692\`  
**No main merge. No workflow was cancelled.**

#### Changes

- Corrected \`patch_plugin.py\` so V3 #86 recognizes either the original \`void promoteForStop(Service)\` helper or the lifecycle-upgraded \`boolean promoteForStop(Service)\` helper.
- The patcher now inserts the helper only when both the field and method are absent; partial or duplicate declarations fail closed instead of silently injecting duplicates.
- Added regression fixtures for absent, existing-void, existing-boolean, and duplicate helper declarations.
- Development branch was fast-forwarded from \`02d9129\` to \`8c08720\` after checking the expected parent SHA. The corrective code commit is present on the development branch.
- Corrective work is isolated in \`fix/xray-stop-helper-idempotency-20261220\`; the continuation update is isolated in \`fix/xray-continuation-20261220\` pending safe fast-forward after active branch workflows finish.

#### CI evidence

- Commit \`02d9129\` was **REGRESSION**: Xray Plugin Import Regression run \`50607216095\` and Android CI run \`50607216087\` failed in the source-repair guard. The full suite reported 541 tests, 2 failures, 2 errors, 3 skipped. The failure was caused by over-escaped helper-detection patterns and an over-escaped test fixture. Push regression run \`50607211418\` also failed the source-contract test step.
- Xray Native Android Build run \`50607216100\` on the prior commit completed **SUCCESS**. This does not validate the application APK.
- Corrective commit \`8c08720\`:
  - Xray Native Android Build run \`50607796841\`: **SUCCESS**. AAR structural/package/ABI verification passed; SHA-256 \`fd6c58b90a2a237bb5f96a2c552f95d5bdf3196b1f16588b29339b96b085b75d\`. Artifact: https://github.com/cafeeteriaa/King-vpn/actions/runs/50607796841/artifacts/17359011016
  - Xray Plugin Import Regression push run \`50607790445\`: **IN_PROGRESS** at the full Xray source-contract test step at last inspection.
  - Xray Plugin Import Regression PR run \`50607796849\`: **IN_PROGRESS** at the full Xray source-contract test step at last inspection.
  - Android CI run \`50607796856\`: **IN_PROGRESS** at \`Validate source-repair guard\` at last inspection.
  - Android CI run \`50607495615\` on the corrective PR branch: source-repair guard and AmneziaWG AAR steps passed; Leaf userspace library build was **IN_PROGRESS** at last inspection.
- Local isolated helper behavior checks: 4/4 fixtures passed. This is not a substitute for the repository-wide CI suite; no full local Flutter/Dart analysis or APK build is claimed.
- No APK is declared available or verified.

#### Xray package status

- Package 1 — CORE & RUNTIME: **PARTIAL**
- Package 2 — ENGINES & ADAPTERS: **PARTIAL**
- Package 3 — PROTOCOLS & CAPABILITIES: **PARTIAL**
- Package 4 — MANAGEMENT, RESOURCES & RECOVERY: **IN_PROGRESS**
- Package 5 — TESTING & BUG FIXING: **IN_PROGRESS**
- Package 6 — TRIPLE REVIEW: **PENDING**
- Package 7 — FINAL AUDIT & DELIVERY: **PENDING**
- Xray CORE AUDIT: **PENDING**. No later core has started.

#### Open engineering gaps

- \`KingSelectionGate\` explicitly remains unwired from \`KingVpnService\`; \`KingSelectionPipeline\` is not yet the live selection path.
- \`KingSelectionOwner\` is not called by \`KingVpnService\`. The live path still sorts backups with \`sortByScoreDesc\`; \`shadowFailoverCompare\` is observational and does not change the live order.
- \`KingSelectionOwner\` currently ingests start-payload resources as \`ONLINE\`; source provenance for \`OFFLINE\` and \`PERSONAL\` resources must be preserved through the service payload and registry.
- Startup traffic verification exists, but live per-endpoint throughput evidence, run-bound transport measurements, and complete DNS/IP leak evidence are not yet wired into live endpoint selection.
- Device/TUN, DNS/IP leak, battery/CPU under real Android use, and live Iran/global network tests remain \`NEEDS_DEVICE_TEST\` / \`NEEDS_NETWORK_TEST\`.

#### Exact first next action

1. Allow all already-running workflows on commit \`8c08720\` and corrective PR #156 to finish; do not cancel them or commit to a branch with an active run.
2. Read every result and failure log. Confirm the full 541-test suite, Flutter analyze, Android release build, and exact-commit Xray regression. Do not label the APK successful unless the exact commit's Android CI succeeds and the artifact is inspected.
3. Continue Xray Package 4 by wiring live, run-bound traffic/evidence into the central selection path without changing legacy ordering unless evidence is complete and verified. Preserve ONLINE/OFFLINE/PERSONAL provenance and all existing resources.
4. Continue Xray Packages 5–7 and CORE AUDIT. Do not start sing-box before Xray is CORE COMPLETE.


### Session 069 addendum — exact-head regression evidence (2026-12-20)

- Exact code commit \`8c08720f9bf629f785ab15102f6cfc05bfab2d0a\` is now the development branch code head.
- Xray Plugin Import Regression push run #259 (\`50607790445\`) and PR run #260 (\`50607796849\`) both completed **SUCCESS**. Each ran 541 tests with 0 failures/errors and 3 skipped.
- Source snapshot for commit \`8c08720\`: SHA-256 \`07e9525c0cf1a757c7ef4e6ba48a50bec71ca199548b2ee653cd2a5bbde1388d\`. Uploaded artifact ZIP digest: \`39c2ab25b41f3aa02705eaa4d6661bdb8b4412f783b8eefec710e42dd1cb6cf2\`. Artifact: https://github.com/cafeeteriaa/King-vpn/actions/runs/50607790445/artifacts/17358229836
- Xray Native Android Build run #171 (\`50607796841\`) completed **SUCCESS**. AAR SHA-256: \`fd6c58b90a2a237bb5f96a2c552f95d5bdf3196b1f16588b29339b96b085b75d\`. Artifact: https://github.com/cafeeteriaa/King-vpn/actions/runs/50607796841/artifacts/17359011016
- Android CI #10129 (\`50607796856\`) remained **IN_PROGRESS** at the AmneziaWG AAR build step; Android CI #10128 (\`50607495615\`) remained **IN_PROGRESS** at the sing-box libbox build step. Both had passed the source-repair guard. No APK success is claimed.
- The successful Python suite emitted \`ResourceWarning\` messages for unclosed file handles in \`patch_plugin.py\` (new helper around line 526 and existing STOP-promotion helper around lines 615/644). Next code cleanup should convert these reads/writes to \`Path.read_text\` / \`Path.write_text\` or context-managed files, then rerun the full suite.
- These results do not complete Xray Package 4 or the core. Live selection wiring, source provenance preservation, full leak evidence, device tests and triple review remain open.
