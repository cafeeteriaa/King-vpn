## Session 103 — Repair Xray policy fixture escaping and stop failure assertion

- Branch: \`fix/xray-stop-linkage-contract-20270101\`; parent HEAD: \`8da09e844d9c38e76630d58053f6e82d8ad2ff72\`.
- Correct the later-declared-balancer JSON fixture to use valid Java string escaping, restoring compilation of the policy harness.
- Assert the adapter's actual asynchronous stop failure contract: the surfaced IllegalStateException wrapper includes the native stop diagnostic; the underlying UNCERTAIN/fail-closed lifecycle behavior remains intact.
- Existing protocol, routing, native execution, retry, recovery and TUN ownership paths are preserved.
- Exact-head CI is pending; no passing test or device/network result is claimed.

### First next action
Continue Xray runtime and recovery implementation from this exact branch head after the repaired JVM/source contracts run.

## Session 102 — Align stop-linkage JVM assertion with adapter exception contract

- Branch: `fix/xray-stop-linkage-contract-20270101`; parent HEAD: `292a22b8fafde4c81335eb584fa9e156f41d7adc`.
- Assert the adapter's documented surfaced `IllegalStateException` wrapper and diagnostic when the asynchronous native stop bridge raises a linkage error.
- Preserve production fail-closed behavior: failed native stop remains unverified and is not reported as STOPPED.
- Add this branch to the Android, Xray native and Xray plugin regression workflow filters.
- Exact-commit CI verification is pending; no test success is claimed.

### First next action
Run Xray JVM lifecycle and policy tests; continue correcting evidence-backed Xray defects without weakening runtime safety.



## Session 101 — Repair Java JSON fixture escaping and retain balancer-order regression

- Branch: `fix/xray-policy-fixture-escaping-20270101`; parent HEAD: `f86c7c7eae86ce447571a8c916b015f6ac96f53b`.
- Correct the Java string escaping in the new routing-rule fixture so the Xray policy harness compiles.
- Keep the regression asserting that a routing rule may target a later-declared balancer; no production behavior is altered.
- Add this branch to the existing Android, Xray native and Xray plugin regression workflow branch filters.
- CI/device/network verification remains pending; no test success is claimed.

### First next action
Run the exact-commit Xray JVM policy and lifecycle suites, then continue Xray runtime hardening without removing existing paths.



## Session 100 — Cover routing rules targeting later-declared Xray balancers

- Branch: `feat/xray-routing-rule-balancer-contract-20270101`; parent HEAD: `b69f81518dc7bb134ba9b3f49372b6a120691975`.
- Add a JVM policy regression proving a routing rule can target a valid balancer declared after another balancer, without depending on declaration order.
- Wire this branch into the existing Android, Xray native and Xray plugin regression workflows; existing runs on the parent branch remain untouched.
- Production validation and all existing routing, protocol, scanner, runtime, recovery and TUN ownership paths are preserved.
- Tests are pending exact-head GitHub Actions; no local or device/network success is claimed.

### First next action
Run the exact-head Xray policy/JVM, native AAR and Android regression workflows, then continue the next Xray runtime defect with all existing capability paths preserved.



## Session 099 — Prioritize blank Xray balancer selector diagnostics

- Branch: `feat/xray-preflight-balancer-validation-20270101`; parent HEAD: `410202605e0562b4296bf3a68966922682b58d96`.
- Validate whitespace-only selector entries before duplicate detection, ensuring malformed blank prefixes receive the precise empty-selector diagnostic even when repeated.
- Repair the malformed second-selector Java fixture string and add a repeated-whitespace regression.
- Existing selector matching and fallback behavior remain unchanged; no protocol, scanner, native lifecycle, recovery or TUN ownership path is removed.

### First next action
Continue Xray runtime integration and package completion from this exact branch head; retain actual CI/device/network evidence for any validation claim.

## Session 098 — Cover malformed Xray balancer selector and fallback fields

- Branch: `feat/xray-preflight-balancer-validation-20270101`; parent HEAD: `78c4dee0ad1f81c36c70dc43eaefa87b05bf5954`.
- Add JVM regression coverage for whitespace-only selector prefixes, blank fallback tags, and non-string fallback tags.
- Keep partial-configuration support and all existing selector/fallback semantics intact; this is additive boundary coverage.
- Continue from the same Xray branch and retain exact-head CI evidence as the gate for any operational claim.

### First next action
Continue Xray preflight and runtime integration work from this commit; preserve all existing protocol, scanner, recovery and TUN ownership paths.

## Session 097 — Cover every Xray balancer selector prefix in partial configurations

- Branch: `feat/xray-preflight-balancer-validation-20270101`; parent HEAD: `6d365dd449503994698f6e8c673930195584ff74`.
- Extend the Xray policy JVM contract so a fallback tag matching the second selector prefix is rejected even when the outbound table is absent.
- Keep selector prefix validation independent of optional outbound declarations; keep fallback existence checks conditional on the outbound table.
- Add this branch to the existing Android, native Xray and plugin-import workflow triggers without cancelling in-flight runs.

### First next action
Continue Xray preflight and runtime integration work from this exact branch head; verify all workflow results before any operational claim.

## Session 096 — Validate Xray balancer fallback prefixes independently of outbound availability

- Branch: `feat/xray-preflight-routing-hardening-20270101`; parent HEAD: `aa5a7d69149480709cc3031578002f94e7b59b72`.
- Move the fallback-versus-selector-prefix invariant into the already validated selector loop. It now applies to partial configs even when the outbound table is not yet present.
- Keep declared-fallback existence checks conditional on an available outbound table, preserving forward-built configuration support.
- Add a policy regression for a fallback tag that matches its selector prefix without an outbound table.
- No existing protocol, runtime, scanner, routing capability or TUN ownership path is removed or disabled.

### First next action
Run exact-head Xray JVM, plugin-import, native-build and Android CI; retain device/network validation as pending until actually exercised.

## Session 093 — Expand Xray WireGuard CIDR boundary coverage

- Branch: `feat/xray-routing-source-cidr-tests-20261231`; parent HEAD: `4cdf2416d6e13092b4a0c13dd9fee0bb2e88e33b`.
- Add JVM regression cases for IPv4 /0 and /32, IPv6 /0 and /128, IPv4-mapped IPv6, uncompressed IPv6, and an invalid IPv6 /129 prefix.
- Preserve the existing endpoint and allowed-IP validation behavior; this change adds executable boundary coverage only.
- No existing protocol, routing, native lifecycle, TUN ownership, or scanner capability is removed or disabled.

## Session 092 — Repair Xray preflight JVM regression assertions

- Branch: `feat/xray-routing-source-cidr-tests-20261231`; parent HEAD: `22fff2794c8a47867737f689fb01f2c83565f9ed`.
- Correct the structured TCP HTTP request/response acceptance assertion to require an empty preflight error, matching the test's stated positive case.
- Align the freedom outbound blank-domainStrategy assertion with the preflight's existing non-empty-string diagnostic; production validation remains strict.
- No production code, protocol behavior, routing selectors, scanner ranges, native lifecycle, or TUN ownership is changed.
- Exact-head CI is required to validate these regression-harness corrections; no passing result is assumed.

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


## Session 49 — exact-head workflow and continuation reconciliation (2026-12-21)

- Active development branch: `dev/xray-completion-20261218`.
- Code HEAD inspected before this documentation update: `8c08720f9bf629f785ab15102f6cfc05bfab2d0a`; parent commit: `02d9129c0e56963562bda68b14f1c6d335f66692`.
- Latest code change at this head: `patch_plugin.py` recognizes either valid `void` or `boolean` STOP-promotion helper signatures and rejects ambiguous duplicate declarations; the regression fixture now uses real newline separators and checks helper insertion without regex-only assumptions.
- No active or queued GitHub Actions runs were present in the latest repository-wide Actions page at inspection time; no workflow was cancelled.
- Exact-head push workflow: Xray Plugin Import Regression run `50607790445` — SUCCESS. Its only job, `xray-import-relocation`, completed successfully. This is not a full Flutter/Android CI or device test.
- No exact-head full King VPN Android CI or Xray Native Android Build result was found for this SHA. Do not claim Flutter analyze, Android APK build, or native AAR build passed for this head.
- `CONTINUATION.md` does not exist on this branch; this canonical file is `KING_CONTINUATION.md`.
- Branch remains Xray-only; PR #155 remains Draft/unmerged. `main` was not changed.
- Package status remains: Packages 1–3 PARTIAL; Package 4 IN_PROGRESS; Packages 5–7 and CORE AUDIT PENDING. Device/runtime TUN lifecycle and live DNS/IP-leak/failover checks remain NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST.

### First next action
Inspect the exact-head plugin regression run logs and workflow definitions; obtain or trigger (without cancelling any active run) the full Android CI and Xray Native Android Build for the current branch head. Fix any reproducible failure. Then continue Xray Package 4 production-path resource ownership, recovery and network-transition integration. Do not start sing-box.


## Session 50 — Exact-head Android Java compile failure and structural guard (2026-12-21)

- Branch: `dev/xray-completion-20261218`.
- Starting HEAD / intended parent: `94702be72019ab7bdb070a52a30270cae3acedab`.
- Exact-head Xray Plugin Import Regression [50750749533](https://github.com/cafeeteriaa/King-vpn/actions/runs/50750749533): SUCCESS.
- Exact-head Xray Native Android Build [50750749517](https://github.com/cafeeteriaa/King-vpn/actions/runs/50750749517): SUCCESS.
- Exact-head King VPN Android CI [50750749498](https://github.com/cafeeteriaa/King-vpn/actions/runs/50750749498): FAILURE at optimized APK compilation. Flutter unit tests completed successfully; Dart analysis step completed with 527 reported issues under the workflow's non-fatal warning/info flags. Java compilation failed in the patched `flutter_v2ray_client-3.5.0` `V2rayCoreManager.java`: `illegal start of expression` at `createNotificationChannelID` (line 394). No APK artifact was uploaded.
- The failed job log shows the P1-36/P1-37 disconnect timer patch sequence ran on a fresh upstream plugin source, while an earlier run on the same code commit `8c08720f9bf629f785ab15102f6cfc05bfab2d0a` built successfully using already-patched plugin content. This is evidence of a patcher/source-state inconsistency; do not assume the successful cached-source build proves fresh-source patch correctness.
- Corrective source change in this session: replace the text-only P1-38 brace anchor with a Java-aware structural check that ignores comments and literals, verifies the disconnect method and synchronized block have distinct matching braces, inserts only a missing method close, and verifies timer cancellation/nulling precede DISCONNECTED publication. Add deterministic fixtures for missing closure, already-correct source, braces in comments/strings, missing lock and wrong operation order.
- Validation of this corrective change is PENDING exact-head CI; no test or build success is claimed for the correction until workflows complete.
- No existing feature, protocol, adapter, scanner range, port, IP Clean/NAT source or capability was removed or reduced. No workflow was cancelled. The queued run on `feat/king-traffic-transform-atomic-engine-20261207` is unrelated and remains untouched.
- Xray remains NOT CORE COMPLETE: Packages 1–3 PARTIAL, Package 4 IN_PROGRESS, Packages 5–7 and CORE AUDIT PENDING. Device and live-network validation remain NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST. No later core started.

### First next action
Run the new Java-structure regression test, full Xray Plugin Import Regression, Xray Native Android Build and PR Android CI on the corrective commit. Inspect the generated plugin compile result and exact job logs. If the fresh-source APK build passes, continue Xray Package 4 resource ownership, recovery and network-transition work; otherwise preserve the failing source evidence and correct the actual generated Java before advancing.


## Session 051 — Make disconnect repair regression assert Java structure, not whitespace (2026-12-21)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `aff193727ab0001b211e07bad50e4ce6203a17e6`; PR #155 remains Draft/unmerged; main unchanged.
- Exact-head Android CI [50819798992](https://github.com/cafeeteriaa/King-vpn/actions/runs/50819798992) and Xray Plugin Import Regression [50819798989](https://github.com/cafeeteriaa/King-vpn/actions/runs/50819798989) both failed in the same regression assertion. The patcher logged that it repaired the missing synchronized/method closure, but the test required one exact indentation/newline string and rejected the repaired output.
- Updated the positive repair test to assert the three required closing scopes with whitespace-tolerant matching, retain the following method boundary check, and verify repair idempotency. No production behavior or supported feature is changed.
- Validation status for this correction: PENDING exact-head Python regression, Android CI and native Xray build. No APK success is claimed.
- Package status unchanged: Xray Packages 1–3 PARTIAL, Package 4 IN_PROGRESS, Packages 5–7 and CORE AUDIT PENDING. Device/live-network checks remain NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST. No later core started.

### First next action
Run exact-head Xray Plugin Import Regression, Xray Native Android Build and King VPN Android CI. Inspect the Java repair output and full job logs; after they pass, continue Package 4 resource ownership/recovery work in a complete package-level cycle.


## Session 052 — Exact-head CI reconciliation and Package 4 continuation (2026-12-22)

- Branch: `dev/xray-completion-20261218`; verified starting HEAD / parent SHA: `d4498a4a131c84c579f8b83e09b0a50c417c3b50`. No queued or in-progress Actions runs were present on this branch at the time of this update. No workflow was cancelled.
- Exact-head Xray Plugin Import Regression [50821270607](https://github.com/cafeeteriaa/King-vpn/actions/runs/50821270607): SUCCESS. The import relocation tests, existing Xray source contract tests, source snapshot packaging and checksum upload all completed successfully.
- Exact-head Xray Native Android Build [50821270622](https://github.com/cafeeteriaa/King-vpn/actions/runs/50821270622): SUCCESS. Pinned-source Xray libv2ray AAR build, structure/gomobile isolation/ARM64 ABI/SHA-256 verification and artifact upload all completed successfully.
- Exact-head King VPN Android CI [50821270682](https://github.com/cafeeteriaa/King-vpn/actions/runs/50821270682): SUCCESS. The run completed native AAR builds for AmneziaWG, Leaf, sing-box and Xray; Flutter dependency resolution; V2Ray plugin patch; unit tests; Dart analysis step; optimized arm64 release APK build; and upload of APK, full-source ZIP, native runtime AARs and symbols. The workflow step is green; this record does not claim a separately executed local `flutter analyze` or physical-device validation.
- Non-expired artifacts observed on run 50821270682: `king-vpn-arm64-release-10160`, `king-vpn-full-source-10160`, `king-native-runtime-aars-10160`, and `king-vpn-symbols-10160`. Artifact metadata was inspected; binary contents were not downloaded or independently inspected in this run.
- Current code HEAD remains `d4498a4a131c84c579f8b83e09b0a50c417c3b50`; no source-code changes were made in this reconciliation. The successful Android CI is evidence for this exact commit only.
- Xray remains NOT CORE COMPLETE: Packages 1–3 PARTIAL; Package 4 IN_PROGRESS; Packages 5–7 and CORE AUDIT PENDING. Device/runtime TUN lifecycle, live DNS/IP-leak and real-network failover remain NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST. No later core started.
- Open Package 4 work: complete production-path ownership and resource/recovery review, including telemetry validity and CPU/RSS/FD/socket consumers; verify native-stop/TUN-release race paths, service-destroy cleanup, watchdog/backoff and network handover behavior. Preserve the existing opt-in `kOwnVpnService=false` gate until device evidence authorizes otherwise; do not infer service readiness from CI compilation alone.

### First next action
Continue Xray Package 4 with a targeted source/test audit of native-stop timeout, orphan-TUN release and process resource telemetry; add only a production-path fix with deterministic positive/negative tests where a concrete defect is demonstrated. Then run the focused Java/Python regression suite and exact-head Android CI. Do not start sing-box before Xray Packages 1–7 and CORE AUDIT are complete.


## Session 053 — TUN retry schedule-generation regression alignment (2026-12-23)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `66deecb51b4e3b03bf2f7c1152bec9352ffa5d41`.
- Updated both TUN service wiring suites to the production signature `runTunRetry(long cycle, long scheduleId)`.
- Generation guards now require both retry-cycle and schedule-sequence fencing; the negative control removes the combined fence and must fail.
- Retry wiring also asserts that stale scheduled tasks are rejected before retry work.
- Production Java code, protocol behavior, resource ranges, ports, IP Clean/NAT scope, and runtime feature flags are unchanged.
- Exact-parent PR CI evidence: Xray Plugin Import Regression [51255236327](https://github.com/cafeeteriaa/King-vpn/actions/runs/51255236327) FAILURE; King VPN Android CI [51255236328](https://github.com/cafeeteriaa/King-vpn/actions/runs/51255236328) FAILURE; Xray Native Android Build [51255236340](https://github.com/cafeeteriaa/King-vpn/actions/runs/51255236340) SUCCESS. Regression log confirms stale method-signature expectations in TUN wiring tests (548 tests: 5 failures, 1 error, 3 skipped). Android CI failed in the same TUN regression suite; native build passed.
- Validation for this correction: PENDING exact-head regression, native build and Android CI. No local Python/Flutter execution is claimed.
- Device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- First next action: inspect all exact-commit Actions results and fix any remaining deterministic regression, then resume Xray Package 4 production-path work.


## Session 054 — Scope TUN retry negative control to the target method (2026-12-23)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `f91d4a9e051229978ea5fd7c96cb00af6615eaf6`.
- Corrected the stale-cycle negative control to mutate the guard inside `runTunRetry`, not the first matching guard elsewhere in the service. It asserts the target method contains both guards before mutation and that the mutation actually changed the method.
- Production Java code and runtime behavior are unchanged. The prior exact-head CI failure was caused by the negative control removing the earlier scheduling guard while leaving the retry guard intact.
- Validation: exact-head CI queued by this commit; device/live-network validation remains `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Next: resume Xray Package 4 production-path work after the exact-head regression result; no later core before Xray completion.


## Session 055 — Retire idle scheduler after terminal queued TUN retry (2026-12-23)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `41e0639f9eb1cd00c20ecdeace33a7a3c0c3b313`.
- Production fix: when a queued TUN retry starts after its retry cycle has already become terminal, the early-return path now invokes the centralized destroyed-service idle-scheduler shutdown check. This closes the executor leak without changing retry deadlines, native-stop decisions, TUN ownership, or live-service scheduling.
- Added a structural guard and a negative control proving removal of the terminal-path cleanup is detected.
- Validation: pending exact-commit CI; Android device/TUN and live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Xray Package 4 remains active; do not start a later core.


## Session 056 — Serialize watchdog replacement and cancellation (2026-12-23)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `90e810be2c2db43d869bdbdd7416cd0c1bf567fe`.
- Production fix: moved watchdog future cancellation/replacement into one `schedulerLock` critical section; synchronized `stopWatchdog()` with the same lock. Concurrent scheduling can no longer race between cancellation and replacement and leave duplicate watchdog futures queued.
- Regression guards cover serialized replacement and cancellation; stale-cycle negative control now tolerates the additional legitimate guard in the retry method.
- Validation: queued on exact commit; device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Xray Package 4 remains active; later cores stay blocked until Xray completion.


## Session 057 — Preserve RAM RSS compatibility in native resource snapshots (2026-12-23)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `2cacb89181fbac60e8ad56720c8918158a146d76`.
- Added additive `ramRssKb` and `ramRssValid` aliases to the native resource snapshot. Both reuse the exact same procfs VmRSS measurement as `rssKb`; no extra sampling, unit conversion, scheduler, feature gate, or CPU-governor behavior was introduced.
- Extended native telemetry source-contract and Dart MethodChannel tests to cover the aliases and unavailable-value behavior. Existing `rssKb` fields and all prior keys remain unchanged.
- Validation: queued on exact commit; no test/build success claimed until Actions completes. Device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Xray Package 4 remains active; later cores stay blocked until Xray completion.


## Session 058 — Repair Xray recovery test seam and Watchdog negative controls (2026-12-25)

- Branch: `dev/xray-completion-20261218`; verified parent HEAD: `0e4be982a86f06981d51da3595cae8302bbe09a2`.
- Production change: introduced a package-private `FailureRecorder` seam in `KingRecoveryQueue`; default behavior remains delegated to `KingResourceRegistry.recoveryFailed`. This allows deterministic storage-failure testing without subclassing the final registry class or weakening its finality.
- Test harness: replaced the illegal final-class subclass with the injected recorder failure. Watchdog wiring checks now verify the cancellation/replacement operations are protected by `schedulerLock`, so both negative controls must detect removal of the lock.
- Evidence from prior exact-head CI: Xray Plugin Import Regression run [51527095114](https://github.com/cafeeteriaa/King-vpn/actions/runs/51527095114) failed (552 tests, 12 failures, 3 skipped); the recovery mutation harness failed to compile because it subclassed final `KingResourceRegistry`, and both Watchdog negative controls failed to detect their mutations. Android CI [51527095012](https://github.com/cafeeteriaa/King-vpn/actions/runs/51527095012) failed at the source-repair guard. Xray Native Android Build [51527095084](https://github.com/cafeeteriaa/King-vpn/actions/runs/51527095084) succeeded.
- Latest PR #169 Android CI [51608532334](https://github.com/cafeeteriaa/King-vpn/actions/runs/51608532334) still fails at the source-repair guard; its Python suite output includes one additional failing regression. That work remains separate and is not claimed validated here.
- This commit is a focused repair of the demonstrated recovery-test compile defect and Watchdog guard blind spot. No protocol, engine, scanner, resource range, port, or IP Clean/NAT capability was removed or capped.
- Validation for this commit: PENDING exact-head Actions. Device and live-network evidence remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Xray Package 4 remains IN_PROGRESS; no later core started.

### First next action
Run exact-head Xray Plugin Import Regression and Android CI; inspect every remaining failure, fix only concrete production/test defects, and continue Package 4 recovery/resource integration. Do not start sing-box before all Xray packages and CORE AUDIT are complete.


## Session 059 — Restore Xray policy JVM compile inputs (2026-12-26)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `c4a574d025563719e84a9a356e3404ed928aa409`; PR #155 remains Draft/unmerged.
- Exact-head CI failures: Plugin Regression [51904173158](https://github.com/cafeeteriaa/King-vpn/actions/runs/51904173158), Native Build JVM contract [51904169486](https://github.com/cafeeteriaa/King-vpn/actions/runs/51904169486), Android CI [51904173205](https://github.com/cafeeteriaa/King-vpn/actions/runs/51904173205).
- Fixed the policy JVM harness source set to compile the existing JSON parser and Xray config preflight dependencies. Fixed `awaitUntil` to call the supported timed FutureTask.get overload using the same monotonic remaining-nanos deadline.
- Remaining confirmed failure: `tools/java_test/KingXrayCoreAdapterCheck.java` contains over-escaped JSON fixture literals and must be corrected before regression can pass. Android source-repair guard failure also remains to be isolated from the Android CI job log.
- No CI was cancelled; latest repository-wide queued/in-progress scan returned none. No device/network validation claimed.
- First next action: fix the two malformed Java JSON fixture lines and isolate the source-repair guard failure; rerun exact-head workflows.


## Session 060 — Repair over-escaped Xray JVM JSON fixtures (2026-12-27)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `3a185bcb96928acba7ca4dd9f34e5dc77985793c`.
- Exact-head CI evidence: Plugin Import Regression [52048033965](https://github.com/cafeeteriaa/King-vpn/actions/runs/52048033965) failed during Java compilation (567 tests, 37 failures, 1 error, 3 skipped); Native Android Build [52048029178](https://github.com/cafeeteriaa/King-vpn/actions/runs/52048029178) failed in JVM contract compilation while native AAR job succeeded; Android CI [52048033964](https://github.com/cafeeteriaa/King-vpn/actions/runs/52048033964) failed Source-repair guard with the same malformed Java fixture compile errors.
- Corrective change: normalize over-escaped quote sequences in the two JVM test harnesses `KingXrayCoreAdapterCheck.java` and `KingXrayPolicyCheck.java` so JSON strings compile as Java literals. No production networking behavior, scanner ranges, resource pools, ports, or IP Clean/NAT behavior changed.
- Current branch head was re-read as `3a185bcb96928acba7ca4dd9f34e5dc77985793c` immediately before this commit; no in-progress run was found for this branch. A separate queued PR run on `feat/king-traffic-transform-atomic-engine-20261207` was left untouched.
- Validation: fix is queued for exact-head Actions; no local Java/Flutter run is claimed. Device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Open: rerun and inspect all three exact-head workflows; if compile errors remain, inspect the next malformed literal group. Android source-repair guard must pass before Flutter analyze/build can be trusted.

### First next action
Run exact-head Plugin Import Regression, Native Android Build, and Android CI; inspect results and continue Xray Package 4 only after the JVM harness compiles cleanly.


## Session 061 — Repair Xray Java harness fixture syntax (2026-12-28)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `2eed6c99a67e2b88b1fa72b8dcec98956a1b1049`; all repository-wide Actions in progress/queued query returned zero before this commit.
- Corrected three malformed test assertion boundaries in `KingXrayCoreAdapterCheck.java`: fractional REALITY xver, non-string inbound identity, and populated sniffing override. The assertions now each have their own message and closing syntax.
- Normalized the remaining doubled escape before quotes in `KingXrayPolicyCheck.java` JSON fixtures to valid Java string escaping. No production config validation, protocol behavior, endpoint range, scanner, port, or IP Clean/NAT behavior changed.
- Exact-parent failures: Plugin Regression [52146285198](https://github.com/cafeeteriaa/King-vpn/actions/runs/52146285198) failed Java compilation (456 compiler errors from over-escaped policy fixtures; CoreAdapter had 7 syntax errors); Android CI [52146285187](https://github.com/cafeeteriaa/King-vpn/actions/runs/52146285187) failed Source-repair guard on the same compilation errors; Native Build [52146285243](https://github.com/cafeeteriaa/King-vpn/actions/runs/52146285243) had JVM contract failure while native AAR job succeeded.
- No local javac/Flutter run is claimed. Exact-head Actions must validate this correction; device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- First next action: run and inspect exact-head Plugin Regression, Native Android Build, and Android CI; then address any remaining compile/test failure before continuing Xray Package 4.


## Session 062 — Correct remaining Java JSON fixture escaping (2026-12-29)

- Branch: `dev/xray-completion-20261218`; verified parent HEAD: `10f0337e91250bc1a4b78eb6958a1890524b3d19`; no repository-wide in-progress Actions runs at the time of this commit preparation.
- Exact-head runs on parent: Xray Plugin Import Regression [52430176153](https://github.com/cafeeteriaa/King-vpn/actions/runs/52430176153) FAILURE in existing Xray source contracts (36 tests, 3 failures; Java compile reported 435 errors). Xray Native Android Build [52430176106](https://github.com/cafeeteriaa/King-vpn/actions/runs/52430176106): native AAR job SUCCESS, JVM contract FAILURE (1 test; Java compile reported 523 errors).
- Root cause from logs: the previous fixture correction left triple backslashes before JSON quotes in large REALITY test blocks in `KingXrayCoreAdapterCheck.java` and `KingXrayPolicyCheck.java`, producing illegal Java escapes. This patch reduces only those malformed triple-backslash quote sequences to valid Java escaped quotes; validation cases and production code remain unchanged.
- Validation: pending exact-head CI for this patch; no local Java/Flutter test or APK result is claimed. Device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Open: re-run JVM contract and plugin regression; then inspect Android CI source-repair guard. Xray Package 4 remains IN_PROGRESS; no later core started.

### First next action
Run exact-head Plugin Import Regression, Native Android Build and Android CI; inspect the Java compiler output for the two harnesses. If compilation clears, continue the next reproducible Package 4 production-path defect.


## Session 063 — Repair remaining Java JSON fixture escapes (2026-12-30)

- Branch: `dev/xray-completion-20261218`; parent HEAD verified from GitHub immediately before commit: `a3c03b081acfef620ebf7838f4ff0f26754a1b3f`.
- Exact-head CI on parent: Plugin Import Regression [52476074139](https://github.com/cafeeteriaa/King-vpn/actions/runs/52476074139) FAILED in 36 Xray source-contract tests; compiler reported 435 errors. Native Android Build [52476074187](https://github.com/cafeeteriaa/King-vpn/actions/runs/52476074187): native AAR job SUCCESS, JVM contract FAILURE. Android CI [52476074107](https://github.com/cafeeteriaa/King-vpn/actions/runs/52476074107) FAILED at source-repair guard; later Flutter/build steps were skipped.
- Log root cause: both `tools/java_test/KingXrayCoreAdapterCheck.java` and `tools/java_test/KingXrayPolicyCheck.java` still contained doubled backslashes immediately before JSON quote delimiters, causing illegal Java escape/parse errors. Corrected only those doubled quote escapes to the single Java escape required to embed JSON quotes; validation cases and production code are unchanged.
- No workflow was cancelled. Repository-wide Actions query returned zero queued/in-progress/waiting/requested/pending runs before this commit.
- Validation: exact-head CI pending for this correction; no local Java/Flutter test, analyze, APK, device, or live-network result is claimed. Device/network remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Xray Package 4 remains IN_PROGRESS; Packages 5–7 and CORE AUDIT remain open. No later core started.

### First next action
Run and inspect exact-head Plugin Import Regression, Native Android Build, and Android CI. If Java compilation clears, continue the next reproducible Xray Package 4 production-path defect.


## Session 064 — Repair exact-head Xray JVM and selection contract compile blockers (2026-12-31)

- Branch: `dev/xray-completion-20261218`; parent HEAD: `53926a8d1795e0b4d39bf0d6186b701b9d4c4f20` (re-read immediately before commit).
- Exact-head CI for parent: Xray Native Android Build [52700528934](https://github.com/cafeeteriaa/King-vpn/actions/runs/52700528934) failed JVM contract but native AAR build and verification succeeded. Xray Plugin Import Regression [52700533717](https://github.com/cafeeteriaa/King-vpn/actions/runs/52700533717) failed source contracts after import relocation passed. King VPN Android CI [52700533706](https://github.com/cafeeteriaa/King-vpn/actions/runs/52700533706) failed source-repair guard; Flutter/build steps were skipped.
- Log-confirmed compile fixes: add missing `java.util.Locale` import used by Xray REALITY duplicate checks; rename the second duplicate local `runtimeSnapshotImmutable` variable in the Java harness; repair the literal escaped newline in `KingSelectionOwner.java`; split the concatenated assertions causing Python SyntaxError in `test_selection_owner_contract.py`.
- Additional open failure from exact-head Android CI: build-copy closure does not include `KingXrayConfigPreflight` in the generated Android source copy set. Locate the authoritative copy manifest/script and add the missing production source without changing the feature gate. Other source-contract failures remain to be triaged after these compile blockers are cleared.
- Native AAR build evidence applies only to the native job on this parent SHA; no JVM, Flutter analyze, APK, device, or live-network success is claimed.
- Repository-wide public Actions status: no in-progress runs; one old queued PR run exists on `feat/king-traffic-transform-atomic-engine-20261207` and is untouched. No run was cancelled.
- Device/live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`. Xray Package 4 remains IN_PROGRESS; Packages 5–7 and CORE AUDIT remain open.

### First next action
Run exact-head Plugin Regression, Native Android Build, and Android CI. If JVM compilation clears, fix the generated Android copy-closure omission for `KingXrayConfigPreflight`, then address remaining source-guard failures from their logs. Do not start sing-box before Xray completion.

## Session 065 — Repair malformed Java method boundaries in selection owner (2026-12-31)

- Repository: `cafeeteriaa/King-vpn`.
- Branch: `fix/xray-selection-owner-java-20261231`.
- Parent HEAD: `59f7789948cb44348fbc264aed43936c4a32e06a` (latest development HEAD at branch creation).
- Change: restore actual Java line breaks in `KingSelectionOwner.incrementSaturated`; the source had literal backslash-n text between method statements, which is invalid Java. Add a focused source guard and include this branch/source/test in the Xray and Android CI workflow triggers. No feature, endpoint, port, scanner range, or IP Clean/NAT capability is removed or narrowed.
- Tests: not executed locally; exact-head GitHub Actions are required for Java compilation and runtime validation.
- CI: existing development-branch runs were left untouched; no run was cancelled. Exact-head runs on this fix branch pending.
- Open: verify selection-owner Java compilation and runtime contract; continue Xray Package 4 production wiring/recovery only after exact-head evidence. Device/network validation remains `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.

### First next action
Run and inspect exact-head Xray Plugin Import Regression, Xray Native Android Build, and King VPN Android CI for this branch; inspect the selection-owner Java compile result first.


## Session 066 — Restore exact JSON numeric semantics and Xray preflight packaging (2026-12-31)

- Branch: `fix/xray-selection-owner-java-20261231`; parent HEAD: `a37af9eefa90bb4033e71cea5e8993eaac81ac96`.
- Production: make `KingJsonNumber` a real `Number` while retaining its original lexeme and exact decimal conversion. This lets unsigned 32-bit Xray sockopt marks and other numeric policy fields pass through the existing exact-range validator instead of being rejected as non-numbers.
- Production: keep TLS `serverName` optional in preflight; Xray TLS settings may derive it from the destination, and structured certificate/key entries remain validated. Add `KingXrayConfigPreflight.java` to the Android source-copy closure so the adapter's preflight dependency is present in generated builds.
- Regression: correct the selection-owner source guard to assert actual Java line boundaries rather than an escaped backslash-n sequence. Existing production code and selection behavior are unchanged.
- Exact-head CI on parent: Plugin Import Regression `52935442670` failed with 3 test failures; Native Android Build `52935442680` failed the JVM adapter contract while its native AAR job succeeded; Android CI `52935442679` failed source-repair guard. Logs identified the TLS preflight and unsigned mark failures, missing Android copy dependency, and the incorrect selection-owner newline assertion.
- Validation for this commit: pending exact-head CI. No device or live-network result is claimed.
- Preserve existing scanners, ranges, ports, and all current runtime capabilities; no later core before Xray Packages 1–7 and core audit are complete.

### First next action
Run exact-head Xray Plugin Import Regression, Native Android Build, and Android CI. Continue with the next reproducible Xray runtime/recovery defect after the numeric, TLS and packaging regressions clear.


## Session 067 — Add exact JSON numeric regression coverage (2026-12-31)

- Branch: `fix/xray-json-number-contract-20261231`; parent HEAD: `f711f3dfd4bb4c48da151c1ef9a687b97fd0f4f9`.
- Add JVM assertions for the Xray JSON number contract: Number compatibility, exact unsigned-32-bit conversion, preservation of decimal lexemes and fractional conversion.
- Keep all existing Xray routing, TLS, Reality, transport, scanner, NAT and resource behavior intact.
- Exact-head validation is pending; this branch is separate from the branch whose CI is currently running.
- No native, device or live-network behavior is claimed by these source-level assertions.

### First next action
Run the three existing Xray/Android workflows for this branch and continue fixing reproducible Xray package defects without changing existing feature coverage.


## Session 068 — Expose lifecycle revision and strengthen Xray lifecycle diagnostics contracts (2026-12-31)

- Branch: `fix/xray-json-number-contract-20261231`; parent HEAD: `b85fa93349e8b46aa5cf4fd4ecfbfee068a56256`.
- Additive production API: expose the monotonic lifecycle state revision through a synchronized accessor; existing state transitions and ownership behavior are unchanged.
- Add JVM assertions for IDLE/STARTING/RUNNING/STOPPED diagnostic semantics, revision progression, and immutable stable snapshots.
- Wire the branch and lifecycle contract sources into the existing Android, Xray native, and Xray plugin regression workflows; no workflow is cancelled.
- Device and live-network behavior remain outside source-level verification.


## Session 069 — Align Xray protocol regression fixtures with required credentials and pin encoding (2026-12-31)

- Branch: `fix/xray-json-number-contract-20261231`; parent HEAD: `bd195d8ee8fdb2756b35a87fb02c017248d98a93`.
- Correct the TLS peer-pin fixture to use a valid SHA-256 hexadecimal pin; the production validator continues to reject malformed pins.
- Correct the VMess vnext acceptance fixture to include the required non-empty users array and a valid user ID; production endpoint/user validation remains strict.
- Preserve all runtime, protocol, routing, and transport capabilities; no production validation was relaxed.
- Re-run existing source, JVM, native and plugin regression workflows on the new exact head.


## Session 070 — Make Xray endpoint-port boundary fixtures independently valid (2026-12-31)

- Branch: `fix/xray-preflight-numeric-boundaries-20261231`; parent HEAD: `03c40708cf8daee16b609a96cfd1f75e1e4c65c7`.
- Fix positive and negative VLESS vnext port-boundary fixtures by supplying the required valid user object, so each assertion reaches port validation rather than failing earlier on the mandatory users list.
- Production preflight behavior is unchanged; mathematically integral decimal ports remain accepted, fractional/out-of-range values remain rejected.
- Trigger existing Android, Xray native and plugin regression workflows for this branch and relevant Java contract changes.


## Session 071 — Add monotonic Xray runtime diagnostic snapshot sequencing (2026-12-31)

- Branch: `fix/xray-lifecycle-diagnostic-snapshot-20261231`; parent HEAD: `8ae6e3bf7bd825f64c3e2e55ca26926c6dc829e1`.
- Add an adapter-local saturating monotonic sequence to each runtime diagnostic snapshot. This lets telemetry consumers distinguish successive snapshots even when the injected monotonic clock has coarse resolution.
- Add JVM regression assertions for positive initial sequence and monotonic progression across snapshots.
- Existing runtime state, native admission, deadlines, lifecycle ownership, protocol and routing behavior remain unchanged.


## Session 072 — Enforce JSON Unicode surrogate correctness (2026-12-31)

- Branch: `fix/xray-worker-launch-accounting-20261231`; parent HEAD: `1935a393397bf09b17dec042e1884522d427668a`.
- Harden `KingJsonParser` string decoding: accept valid supplementary Unicode characters and escaped surrogate pairs, reject isolated high/low surrogates and malformed escaped pairs.
- Add JVM regression coverage for valid escaped/raw supplementary characters and malformed escaped/raw surrogate sequences.
- Keep JSON depth, duplicate-key, numeric lexeme, config parsing and protocol behavior intact; no existing capability is removed.


## Session 073 — Align Xray regression fixtures with current validation and deadline contracts (2026-12-31)

- Branch: `fix/xray-json-unicode-edgecases-20261231`; parent HEAD: `68fc27e5b0fde274f26464c9ab873e12d0c11500`.
- Keep routing domain strategy values forward-compatible while retaining structural type validation; update the stale regression expectation accordingly.
- Supply a correctly encoded 32-byte WireGuard peer public key in the policy fixture so the endpoint assertion reaches the intended validation path.
- Update the deadline contract test to assert wrap-safe monotonic deadline creation and nanosecond-precision waiting used by the current adapter.
- Extend branch/path triggers for the affected Xray JVM regressions. Production protocol behavior is not weakened.


## Session 074 — Correct IPv4 literal parsing in Xray endpoint and CIDR validation (2026-12-31)

- Branch: `fix/xray-wireguard-peer-validation-20261231`; parent HEAD: `ce216f51681edea4a9dcf9f3153284202ab5938b`.
- Fix the IPv4 literal splitter to use a literal-dot regular expression. The previous over-escaped expression treated the dotted quad as one token, rejecting valid IPv4 WireGuard endpoints and CIDR ranges and failing to reliably reach octet-range validation.
- Add JVM regression coverage for valid IPv4 WireGuard endpoint/CIDR input and out-of-range IPv4 octets.
- Preserve IPv6, DNS-hostname, port-boundary, protocol and runtime behavior; no existing execution path is removed.
- Existing Android, Xray native and plugin regression workflows are wired to this branch. Device and live-network behavior remain unverified.


## Session 075 — Repair Xray JVM regression fixtures (2026-12-31)

- Branch: `fix/xray-wireguard-peer-validation-20261231`; parent HEAD: `74401394dcb897b7e1a0de1620cc24dfe598720c`.
- Correct Java string escaping in the IPv4 WireGuard endpoint/CIDR regression cases so the JVM harness compiles.
- Supply the required WireGuard interface secret key in the policy acceptance fixture, keeping the assertion focused on peer public-key and endpoint acceptance.
- Preserve all protocol and runtime paths; no feature is disabled or removed.


## Session 075 — Repair Xray JVM regression fixtures (2026-12-31)

- Branch: `fix/xray-wireguard-jvm-fixtures-20261231`; parent HEAD: `ba17d3d4e1e1c421decf6e23471fba2c4acd966d`.
- Correct Java string escaping in the IPv4 WireGuard endpoint/CIDR regression cases so the JVM harness compiles.
- Supply the required WireGuard interface secret key in the policy acceptance fixture, keeping the assertion focused on peer public-key and endpoint acceptance.
- Preserve all protocol and runtime paths; no feature is disabled or removed.


## Session 076 — Add average native-call duration telemetry (2026-12-31)

- Branch: `fix/xray-jvm-preflight-fixtures-20261231`; parent HEAD: `85e7c9dfe95d953e69543387bb322b8a694e6097`.
- Extend the Xray runtime diagnostic snapshot with a derived average native-call duration in milliseconds, using the existing saturating total-duration and call-count counters.
- Return zero before the first completed native call; no extra mutable counter or runtime scheduling path is introduced.
- Add a JVM regression assertion for the non-negative average metric and wire this branch into the existing Android, native and plugin regression workflows.
- This is additive telemetry only; it does not change native call deadlines, protocol admission, TUN ownership or lifecycle decisions.


## Session 077 — Keep Xray duration aggregates internally aligned (2026-12-31)

- Branch: `fix/xray-native-diagnostics-snapshot-20261231`; parent HEAD: `a5e8b78a3a2d00ddbe3ba8d419ba1d9933e05489`.
- Capture native-call count and accumulated duration once per immutable runtime snapshot, then publish those same captured values and derive the average from them.
- Strengthen JVM regression coverage to verify the average exactly matches the aggregate values exposed by that snapshot, including the zero-call case.
- Additive diagnostics consistency improvement; native execution, protocol support, deadlines and recovery behavior remain unchanged.


## Session 078 — Align Xray preflight JVM fixtures with current protocol contracts (2026-12-31)

- Branch: `fix/xray-preflight-contracts-20261231`; parent HEAD: `00285e5bb088a76a45ab1fe6e9f12c8cfb49c5a3`.
- Keep forward-compatible routing rule types accepted by preflight and align the regression assertion with that compatibility contract.
- Supply the required WireGuard interface secret key in endpoint-focused fixtures so tests reach the intended endpoint/port validation rather than failing at the earlier interface-key requirement.
- Retain the explicit missing-private-key rejection fixture unchanged.
- No production capability is removed, weakened or restricted.


## Session 079 — Expose lifecycle recovery diagnostics (2026-12-31)

- Add derived snapshot fields for start admission, native-verification requirement and attempt-ID exhaustion.
- Extend lifecycle JVM regression coverage for idle and uncertain states.
- Diagnostic fields do not change lifecycle transitions, TUN release ownership or native execution behavior.


## Session 080 — Surface lifecycle admission evidence in Xray adapter telemetry (2026-12-31)

- Flatten lifecycle start-admission, native-verification and attempt-ID exhaustion fields into the immutable adapter runtime snapshot.
- Add JVM regression assertions that compare flattened values against the authoritative nested lifecycle snapshot.
- Values are sourced from the single captured lifecycle snapshot; no duplicate state reads or lifecycle behavior changes.


## Session 081 — Add coherent native-work activity indicators (2026-12-31)

- Capture pending native-operation count once in each Xray runtime diagnostic snapshot.
- Publish derived `nativeWorkPending` and `nativeOperationsInFlight` fields alongside the exact captured pending count.
- Extend the initial-state JVM contract to verify zero pending work and zero in-flight operations.
- Diagnostic-only addition; worker admission, cancellation, deadlines and TUN ownership are unchanged.


## Session 082 — Publish a compact Xray native activity label (2026-12-31)

- Derive the immutable snapshot field `nativeActivity` from the already captured in-flight start, stop and query flags.
- Report only IDLE, START, STOP, QUERY or MULTIPLE; the label is diagnostic and does not participate in operation admission or scheduling.
- Extend the initial snapshot regression contract to require IDLE when no native operation is in flight.


## Session 083 — Verify every Xray native activity label

- Extract the native activity classification into a pure helper over the snapshot's captured in-flight flags.
- Add JVM assertions for IDLE, START, STOP, QUERY and MULTIPLE combinations.
- The adapter snapshot continues to use the same flags captured under the existing publication locks; no scheduling or admission behavior changes.


## Session 084 — Harden Xray native duration aggregation

- Extract the native-call duration accumulator arithmetic into a pure non-negative saturating-add helper.
- Keep the existing aggregate behavior while making overflow and invalid negative inputs explicit and regression-testable.
- Add JVM assertions for zero, ordinary addition, overflow saturation and negative-value rejection.


## Session 085 — Expose Xray duration aggregate saturation state

- Add the diagnostic-only `nativeCallDurationTotalAtLimit` snapshot field, derived from the already captured total duration value.
- Add a JVM assertion that the saturation signal exactly matches whether the published aggregate equals `Long.MAX_VALUE`.
- No counter, lifecycle, native-call, scheduling, retry, or TUN ownership behavior is changed.


## Session 086 — Publish coherent Xray native-call telemetry snapshots

- Serialize native-call outcome, duration and aggregate counter updates under one dedicated telemetry lock.
- Capture all native-call telemetry fields under that same lock before constructing the immutable runtime snapshot.
- Extend JVM contract checks for outcome-counter conservation and max-versus-total consistency.
- The lock is confined to telemetry bookkeeping; native calls, worker waits, operation admission, retry policy and TUN ownership remain outside it.


## Session 087 — Synchronize Xray fatal native-call outcome telemetry (2026-12-31)

- Branch: `fix/xray-error-telemetry-lock-20261231`; parent HEAD: `fe853862c1b5968f78bfaeb31c254b1994511d0b`.
- Bring the native `Error` outcome path under the same telemetry lock used by ordinary results, exceptions, duration aggregation and snapshot capture.
- Extend the JVM adapter contract to verify fatal native-call outcomes are included in the published outcome-counter conservation equation.
- Telemetry-only synchronization; native execution, deadlines, cancellation, lifecycle transitions, retry behavior and TUN ownership are unchanged.


## Session 088 — Derive Xray native outcome totals from coherent counters (2026-12-31)

- Branch: `feat/xray-native-outcome-breakdown-20261231`; parent HEAD: `4d1d31515c6950f6784bcd5e0f6d01522a1d188b`.
- Expose derived failed-result and total-outcome counters from the same locked native telemetry snapshot.
- Use saturating arithmetic and publish an explicit total-at-limit signal to avoid overflow ambiguity.
- Extend the JVM contract to verify failed/total derivations and saturation signaling.
- No native execution, protocol admission, timeout, cancellation, recovery, lifecycle or TUN ownership path is altered.


## Session 089 — Track Xray native pending-operation high-water mark (2026-12-31)

- Branch: `feat/xray-pending-native-peak-telemetry-20261231`; parent HEAD: `6a4665ba0d670784021ff25bf049b157a3ee1006`.
- Record the exact admitted pending-operation count at the successful CAS point, preserving the historical peak even when workers finish concurrently.
- Publish `pendingNativePeak` in runtime diagnostics without changing admission limits or native execution.
- Extend JVM contract checks for first admission, peak growth, release stability and later admissions below the peak.
- Existing pending-slot admission/release behavior and single-owner lifecycle/TUN paths remain intact.


## Session 090 — Correct Xray source CIDR admission and align regression contracts (2026-12-31)

- Branch: `feat/xray-pending-peak-concurrency-contract-20261231`; parent HEAD: `089feb6c8b82b05fb260e6570bba3af4f41ba384`.
- Accept valid IPv4/IPv6 address and CIDR entries in Xray routing `source` selectors while retaining strict validation for `user` selectors.
- Correct the WireGuard missing-port fixture so the endpoint check is reached after the required private-key check.
- Update runtime-diagnostics source contracts for coherent captured outcome/duration values and the pending-native high-water field.
- Preserve unknown configuration fields and all existing protocol/lifecycle/TUN execution paths.


## Session 091 — Cover Xray routing source CIDR semantics

- Branch: `feat/xray-routing-source-cidr-tests-20261231`; parent HEAD: `f90477b047f64aa19eb02531905648fc397dcc6a`.
- Align the dedicated policy harness with Xray source selectors: valid IPv4/IPv6 CIDRs are accepted; malformed CIDRs are rejected.
- Add adapter preflight regressions for IPv6 source CIDRs and malformed IPv4 source CIDRs.
- Assert that the runtime snapshot exposes the pending-native peak metric.


## Session 094 — Expand Xray routing address-family boundary contracts (2026-12-31)

- Branch: `feat/xray-routing-source-cidr-tests-20261231`; parent HEAD: `cfb0c2cad346d0cfefb9ac47b7ed5cd07c3d6dda`.
- Add routing-source regression coverage for IPv4 and IPv6 prefix boundaries, IPv4-mapped IPv6, malformed IPv6, and out-of-range prefix lengths.
- Add matching routing `ip` selector coverage and preserve the distinction that routing `user` selectors do not accept CIDR notation.
- Tests only; production validation and all existing runtime/protocol/TUN paths remain unchanged.

## Session 095 — Repair Xray balancer fallback policy fixture

- Branch: `feat/xray-routing-source-cidr-tests-20261231`; parent HEAD: `5f72fb87800cd66aac206971c8c7d6bb28316ece`.
- Correct the declared-fallback regression fixture to include an outbound matching its balancer selector prefix; retain the separate direct outbound as the declared fallback target.
- The previous fixture contained only the fallback outbound, so it failed the independent selector-to-outbound consistency rule before reaching the fallback acceptance assertion.
- No production validation, runtime, protocol, recovery or TUN ownership behavior is changed.
