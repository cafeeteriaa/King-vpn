# King VPN — Engineering Project State

Updated: 2026-11-22
Repository: `cafeeteriaa/King-vpn`
Active branch: `codex/continuation-mainline-20261122`
Base branch: `main`

## Source of truth

- Latest code HEAD validated by CI 2130: `0ad29bfe7eb30b13eff2f3949b0b6086bedc6545`.
- Checkpoint documentation commit: `25483910a388eecfca7db07aa7bf017e4bf1c913` (documentation-only; does not change the tested code).
- Resolve the live branch/PR HEAD from GitHub PR #42 metadata on every resume; documentation-only checkpoint commits may advance it.
- Base `main` SHA: `c43d325f9803d4f6306415e511f6790deff9d87e`.
- PR #42 is OPEN, DRAFT, mergeable, and NOT merged. Keep it Draft and do not merge without explicit owner authorization.
- PR #41 / domestic-ranking work remains separate; do not retarget or merge it without a full diff audit.
- Repository write permission was confirmed. No changes were made to `main`.

## Latest implementation under review

### Native lifecycle stop-marker race

Implementation commit: `896dda05d16b2ec8f4aea1d5490ed61ff35a34f4`.

- Added `requestStopAndPersist(context)`, holding `lifecycleLock` across stop-generation invalidation and the synchronous durable `user_stopped=true` write.
- Routed app Stop, notification Stop, unknown service action, and VPN revocation through the atomic helper.
- Added `persistStopStateIfCurrent(context)` so delayed failure cleanup writes only while its exact stop generation still owns the service.
- `invalidateRecoveryAfterStartFailure` now checks `stopping`, `userStopped`, and `attemptSeq == requestedStopGeneration` while holding `lifecycleLock`; stale failures cannot erase a newer Start's saved recovery state.
- All-server failure and foreground-notification failure use generation-scoped stop persistence.
- The implementation relies on Java monitor reentrancy when `requestStopAndPersist` calls `requestStop()`; this is valid for the same monitor.
- Lock-order inspection: nested service state paths use `lock -> lifecycleLock`; the new stop helper uses `lifecycleLock` without acquiring `lock`. No reverse nested acquisition was found in the inspected paths.
- Residual limitation: SharedPreferences `commit()` remains synchronous on the service command path. It was already synchronous before this change; holding the lifecycle monitor through the commit lengthens the critical section. Measure main-thread latency on device before changing durability semantics.

Latest test-only code commit: `0ad29bfe7eb30b13eff2f3949b0b6086bedc6545`.

- Updated source guards to assert the new helper call sites and lifecycle-lock ordering.
- No production behavior changed in this final code commit.

## Three independent reviews

### REVIEW-1 — Technical correctness: PASS WITH LIMITATIONS

- Stop invalidation and durable stop-marker persistence are now serialized against Start's recovery-latch release under the same lifecycle monitor.
- Delayed Start failures and stale all-server/foreground failure paths are fenced by stop-generation ownership.
- The Start path persists the new server list before releasing the recovery latch; the latch release is generation-checked under `lifecycleLock`.
- The stop cleanup checks its captured stop generation before clearing saved state or stopping the service.
- Java synchronized monitor reentrancy makes the nested `requestStop()` call safe.
- Limitation: source inspection and source guards do not prove every possible Android scheduling interleaving; deterministic concurrency tests and device lifecycle tests remain desirable.

### REVIEW-2 — Security, stability, and side effects: PASS WITH LIMITATIONS

- Stop/revocation remains fail-closed: the durable stop marker is committed before asynchronous core/TUN cleanup; clearing saved recovery state remains the fallback if the marker write fails.
- No credentials, keys, user configuration schema, IP Clean ranges, or VPN protocol behavior were changed by this lifecycle patch.
- Stale cleanup is prevented from erasing a newer Start's persisted server list.
- Inspected lock nesting did not reveal a reverse lock-order cycle in the touched paths.
- Residual risks: synchronous SharedPreferences commits can add main-thread latency; Android process death, permission revocation, OEM foreground-service behavior, and real native-core stop/start races still require device validation. If both durable marker and state-clear operations fail, the code logs the failure but cannot guarantee persisted stop intent.

### REVIEW-3 — Independent diff and validation: PASS WITH LIMITATIONS

- Re-read the implementation diff and final source-guard diff at exact tested code HEAD.
- Exact-head GitHub Actions run 2130 (`45047539595`) for `0ad29bfe7eb30b13eff2f3949b0b6086bedc6545` completed SUCCESS.
- Successful CI steps: source-repair guard, Java/Gradle/Flutter setup, generated Flutter host preparation, dependency resolution, V2Ray plugin patch, unit tests, Dart analysis, optimized arm64 release APK build, 16 KiB ELF load-segment alignment, 16 KiB APK ZIP alignment, and APK/source/symbol artifact uploads.
- Exact-head APK artifact: `king-vpn-arm64-release-2130`, artifact ID `14763823062`, archive size `49,011,435` bytes, GitHub archive digest `sha256:664050952e07aa316530bca4e7c8cc99698b2ba4e7f5b723db42b24de534a816`.
- Downloaded archive SHA-256 independently matched GitHub's digest.
- Extracted APK size: `122,885,758` bytes; inner APK SHA-256: `67828ad04e885675161fcadd66aec5c27106ece2e24abd269abdf45f9c9e4618`.
- APK archive contains one arm64 release APK. Inspected entries include arm64 native libraries for Flutter, V2Ray, tun2socks, and local inference libraries.
- Limitation: this environment did not have `apksigner`, `aapt`, or `apkanalyzer`; APK package metadata and signing certificate were not independently verified. CI did not report a production-signing or device-install validation step.

## Acceptance status

- IMPLEMENTED: native lifecycle stop-marker serialization and stale failure fencing.
- REVIEWED-1: PASS WITH LIMITATIONS.
- REVIEWED-2: PASS WITH LIMITATIONS.
- REVIEWED-3: PASS WITH LIMITATIONS.
- TESTED: exact-head CI unit-test and source-guard steps passed.
- BUILT: exact-head arm64 release APK built by CI.
- ALIGNMENT: 16 KiB ELF and APK ZIP alignment steps passed.
- ARTIFACT: archive digest independently matched GitHub's reported digest; inner APK SHA-256 recorded above.
- SIGNING: NOT VERIFIED in this environment.
- DEVICE / VPN RUNTIME: NOT TESTED.
- DNS leak / IPv4 / IPv6 traffic-path acceptance: NOT TESTED.
- Iranian operator-network / national-internet acceptance: NOT TESTED.
- Production release / install-ready: NOT VERIFIED.

Final status: VERIFIED WITH LIMITATIONS. This CI artifact is not declared production-ready or device-accepted.

## Next engineering priorities

1. Audit plugin-managed and custom-native start/stop ownership boundaries; `kOwnVpnService=false` remains the active default until custom native service device acceptance.
2. Add deterministic tests for Stop-vs-Start, delayed failure-vs-new Start, process-death recovery, and stale cleanup interleavings where practical.
3. Validate DNS resolver routing through the selected core and confirm there is no IPv4/IPv6 bypass with packet-level/device tests.
4. Run Android device tests for notification Stop, VPN revocation, process death, foreground-service restrictions, native core hang/recovery, and repeated network handovers.
5. Validate real tunnel traffic, not just CONNECTED state, DNS replies, endpoint ping, TCP opens, or TLS handshakes.
6. Validate national/global routing on real operator networks separately.
7. Inspect APK package/version/signing metadata with Android SDK tools when available; do not reuse older artifacts as evidence for newer source.
8. Keep PR #42 Draft and unmerged until exact-head CI and required device acceptance are complete.

## Guardrails

- VPN-first: connection correctness, data-plane traffic, tunnel lifecycle, DNS/routing, IPv4/IPv6, and stability outrank AI features.
- Preserve owner changes and existing IP Clean sources/ranges/ports/scan behavior.
- Never infer domestic hosting or successful national reachability from country labels alone.
- Keep CI evidence separate from device/operator-network evidence.
- Do not claim install-ready, production-signed, leak-free, or carrier-validated without corresponding evidence.

## KING AI Android VPN-priority gate — 2026-11-29

Implementation commits:
- `d3fb1377fe3cd10f7afaf2d562a03e4d7e54c34b` — durable VPN-priority latch and WorkManager gates.
- `4b79b0d9a12a8211b8b749e94f357ee5095d1d3e` — avoid repeated synchronous preference flushes on live-stat callbacks.

Implemented:
- The Android WorkManager isolate checks a durable app-private VPN-priority latch before research, model loading, CI repair and proposal creation.
- Missing/unreadable latch defaults to paused (fail-closed).
- A real VPN start sets and flushes the latch before native core start; adopted/connected sessions also set it.
- Reconnect/failover keeps AI background work paused. Explicit disconnect clears the latch only when the native state is no longer CONNECTED; uncertain/stale CONNECTED keeps it paused.
- Gate persistence failure attempts to cancel all three AI work tags.
- Status changes update the latch only when the VPN state actually changes, avoiding repeated synchronous disk writes from frequent live-stat callbacks.
- Added four Python source-guard tests in `test/test_king_ai_vpn_priority.py`.

Three static review passes (not three independent reviewers):
1. Architecture/lifecycle — PASS WITH LIMITATIONS: shared app-private state connects foreground VPN lifecycle to the WorkManager isolate; missing state fails closed.
2. Security/failure handling — PASS WITH LIMITATIONS: no secrets or paid-provider routes added; storage read failures pause work; write failures attempt to cancel AI work. Cancellation behavior still needs Android WorkManager runtime validation.
3. Regression/diff — PASS WITH LIMITATIONS: changes are limited to AI background scheduling, VPN state hooks, tests and engineering documentation; no VPN transport, protocol, routing or connection-selection logic was changed.

Evidence status at this checkpoint:
- IMPLEMENTED: source changes committed to the development branch.
- STATIC SOURCE CHECK: relevant anchors and gate ordering inspected at exact branch head.
- TESTED: NOT RUN in this environment; the four new source-guard tests are committed but have not been executed.
- CI: no workflow run or commit status was returned for exact head `4b79b0d9a12a8211b8b749e94f357ee5095d1d3e`.
- APK / ZIP: NOT BUILT; no artifact produced.
- DEVICE: NOT TESTED; no claim of Android WorkManager cancellation, VPN lifecycle or performance acceptance.

The branch remains PR #42 Draft and unmerged. Do not treat this stage as APK-ready or production-verified.

## KING AI strict persistence test correction — 2026-11-29

Follow-up commit: `2c2df92bc33e18956d333fe674340caf86158281`.

- The new strict-flush implementation was correct in production source, but one source-guard assertion still expected the old best-effort `prefs.flush()` call.
- Updated that assertion to require `prefs.flushStrict()`.
- Existing general-purpose `SharedPreferences.flush()` remains unchanged; only the critical VPN latch uses the strict method.
- No new CI run or APK is claimed at this checkpoint.

## KING AI VPN-priority write coalescing — 2026-11-29

Implementation commit: `ca1fae9cf3af84b71588dd58ba1faa891823befb`.

- The foreground supervisor now remembers only the last VPN-priority value whose strict disk flush succeeded.
- Repeated calls with the same persisted state return without another synchronous disk write; this matters because a single user connection attempt may start several candidate cores.
- Process restart resets the in-memory confirmation, so the first state report revalidates and flushes the durable latch.
- A failed strict flush does not update the in-memory confirmation and still triggers AI work cancellation.
- Added a source-guard test for idempotent writes.

## Development-branch CI trigger — 2026-11-29

Implementation commit: `971d8ec8d96029bf228128356a5df500709dd327`.

- The Android CI workflow now runs on pushes to `codex/continuation-mainline-20261122` in addition to `main` and `master`, while retaining pull-request and manual dispatch triggers.
- This makes the active development branch an explicit push trigger; actual execution still depends on GitHub accepting the event generated by the connected repository writer.
- No CI run or APK is claimed until an exact-head run is observed.

## Independent cancellation attempts on critical persistence failure — 2026-11-29

Implementation commit: `7e9320dd880a88eed9bf5908961f5072f902f791`.

- If strict persistence of the VPN-priority latch fails, cancellation is now attempted independently for each WorkManager tag.
- A failure cancelling one tag no longer prevents attempts to cancel the other two.
- The original persistence error is rethrown after cancellation attempts; the worker-side durable latch remains fail-closed whenever the write had succeeded previously.
- Added a source-guard test for independent cancellation attempts.

## Flutter test corrections from exact-head CI — 2026-11-29

Implementation commit: `6de5030f1bc58f627d0130c40b97ea56456d8b9a`.

Exact-head CI run `46243040313` for `971d8ec8d96029bf228128356a5df500709dd327` completed with:
- Source Guard: PASS.
- Flutter tests: FAIL, 188 passed / 2 failed.
- Failure 1: the MTU capability registry test attempted to jump from `integrated` directly to `tested`; the production maturity gate correctly requires `runtimeReady` first. The test now promotes through the required state after recording source-audit and integration evidence. Production policy is unchanged.
- Failure 2: the reordered IPv6 WireGuard fixture encoded literal backslash-r/backslash-n characters instead of CRLF line endings. The test fixture now uses actual Dart `\r\n` escapes. Production parser is unchanged.
- Because unit tests failed, Dart analysis and APK build were skipped. No APK/ZIP was produced.

## Source-guard adjustment for independent cancellation loop — 2026-11-29

Implementation commit: pending below.

- Exact-head push run `46243106324` for `7e9320dd880a88eed9bf5908961f5072f902f791` failed in Python source guard because an older test still expected three direct `cancelByTag(constant)` calls.
- The implementation intentionally changed to a loop so each tag cancellation is attempted independently. Updated the test to assert all three tag constants are in the loop and that `cancelByTag(tag)` is called.
- The later Flutter failures from run `46243040313` were also corrected in commit `6de5030f1bc58f627d0130c40b97ea56456d8b9a`: maturity progression and CRLF fixture.

## Active WorkManager cancellation and owner-state resumption — 2026-11-29

Implementation commit: pending below.

- VPN-active transition now cancels the three AI WorkManager tags (research, owner audit, CI repair) after persisting the fail-closed latch. Each tag cancellation is attempted independently.
- Confirmed disconnect restores passive research and only the owner-enabled maintenance job(s): saved PR repair when a PR number is configured, or the daily audit/repair loop when autonomous maintenance opt-in is enabled and a GitHub token exists.
- Startup re-evaluates the durable latch: active/unknown state cancels AI work; confirmed idle state restores only persisted owner-enabled jobs.
- Every scheduling entry point independently checks the VPN latch, preventing an owner action from scheduling AI jobs while VPN is active.
- If Android rejects cancellation, the worker still checks the durable latch before starting work; in-flight cancellation remains best-effort and requires Android runtime validation.
- Added source-guard coverage for pause/resume and owner opt-in restoration.

## Serialized VPN gate transitions — 2026-11-29

Implementation commit: pending below.

- VPN gate updates are serialized across V2Ray status callbacks, connect-start calls and explicit disconnect.
- This prevents a delayed idle-resume scheduling operation from registering WorkManager jobs after a newer VPN-start transition has cancelled them.
- Failed prior transitions do not permanently block later transitions; the queue always releases its next waiter.
- Added a source-guard test for transition serialization.

## Superseded Android CI run handling — 2026-11-29

Implementation commit: pending below.

- Android CI now cancels an older run for the same branch when a newer commit is pushed.
- This prevents stale APK builds from occupying the single branch concurrency slot while newer code waits; the newest branch head remains the build target.
- Separate branches retain separate concurrency groups.

## Source-guard correction for extracted cancellation helper — 2026-11-29

Implementation commit: pending below.

- Run `46243665711` for `ee55e93c4df085568acf12cd01888b8860862091` failed in Python source guard only (295 passed, 1 failed).
- The implementation had moved independent tag cancellation into `_cancelScheduledAiWork()`, but the test still searched for the old inline catch/comment inside `setVpnCriticalActivity`.
- Updated the test to assert that the gate calls the helper and that the helper independently attempts all tags and records per-tag failures.
- No Dart analysis or APK build ran in that failed job.


## KING AI adaptive device-resource stage — 2026-11-29

- New development branch: feat/king-ai-adaptive-device-runtime-20261129, based on PR #42 head 886eb2c59f77bd5c4545c8df72efccf85965e084.
- Added a platform-neutral device-resource policy with no RAM tiers and no maximum-RAM constant.
- Android adapter reads physical/available RAM, internal storage total/free, OS low-memory state, thermal status, processor count and supported ABIs.
- Model download is rejected unless the model fits after a dynamic storage reserve; model load is rechecked against current available memory and thermal state.
- Existing model-manifest minimums remain intact; no unsupported 4 GB device is falsely declared able to load the existing 1.5B model.
- Added Dart unit tests for dynamic resource decisions, including RAM values above 128 GiB. Tests have not yet been run.
- iOS/Windows/macOS/Linux adapters, alternative model manifests and device-lab measurements remain pending.
- No production APK, real-device validation, PR merge or release is claimed.

## KING AI hosted-inference cost guard — 2026-11-29

- Follow-up branch: `feat/king-ai-zero-cost-provider-guard-20261129`, based on adaptive-device runtime head `427ca8ce4135825a3a94117906abdfbb6f2e3f0c`.
- Restored the strict zero-cost policy in the repository-side coordinator: provider allowlist, explicit free-tier marker, exact model ID, and declared price exactly zero are all required.
- Added a central Android/Dart fail-closed exact-model registry. OpenRouter's official `openrouter/free` router is the only hosted model route currently certified; all other providers/models remain disabled pending current official zero-cost evidence.
- Hosted text, image, video and music generation now check the central policy before sending generation requests. DeepSeek/Gemini file upload checks the policy before transmitting file bytes.
- Provider UI disables hosted generation and cloud-file actions when no verified-free model exists. Model-list authentication probes remain distinct from inference and do not certify a model as free.
- No provider key, free account label, trial credit, paid entitlement or model-list response authorizes paid inference. No purchase, top-up, subscription or paid fallback is permitted.
- Added Dart tests for exact-model denial and pre-upload/pre-inference blocking; restored Python coordinator tests for strict free-only provider and model authorization.
- Review pass 1 — functional: checked all hosted generation and file-upload entry points for policy calls before network transmission; local inference path is unchanged.
- Review pass 2 — security/cost: exact-model registry allows only OpenRouter `openrouter/free`; unknown/paid/ambiguous routes fail closed; keys remain in secure storage; no file bytes are sent by blocked routes.
- Review pass 3 — integration/regression: Python policy/catalog/tests and engineering documentation aligned; VPN/native service, model manifest and local inference are untouched.
- VALIDATION: source committed; exact-head CI is pending. No new test, analyzer, APK or device result is claimed for this branch yet.
- LIMITATION: only OpenRouter `openrouter/free` text generation is certified. Other hosted models and all cloud file analysis remain disabled until independently verified. Official web links remain available.

- OpenRouter verification source: official free-model collection states `openrouter/free` routes to a free model, free variants are $0 input/output, and the no-credit baseline is 20 RPM / 50 RPD; the 1,000 RPD tier requires purchased credits and is excluded.
- Added an encrypted, serialized, persistent Android request reservation before each OpenRouter free generation call. It enforces 20 requests in any rolling 60-second window and 50/day locally, counts failed attempts, migrates the previous budget schema conservatively, and fails closed if budget storage is corrupt or the device clock moves backwards.


## KING AI archive engine — 2026-11-29

- Added the exact dependency `koni_archive:0.9.0` to the generated Android Flutter dependency set. The upstream package is pure Dart, MIT-licensed, supports ZIP/7z/TAR/GZIP/RAR at the package level, and documents streaming reads plus read-side entry/count/container limits. KING AI only extracts ZIP/7z/TAR/GZIP; RAR is inspect-only.
- Replaced the ZIP-only archive path with a format-agnostic streaming engine. ZIP, 7z, TAR and GZIP can be inspected and extracted locally.
- Extraction now stages output and commits by directory rename only after success. It rejects archive-root escapes and duplicate paths, skips symlink/hardlink/device/FIFO entries, enforces per-entry, total-output, entry-count and container-decode limits, and verifies actual bytes against declared sizes.
- Original archive bytes remain untouched. Failed extraction removes staging output. No cloud upload is part of archive inspection or extraction.
- RAR remains inspect-only: upstream RAR solid-folder decode currently lacks the caller-controlled aggregate decode cap used for 7z. RAR extraction is intentionally not exposed until this is addressed; this is a security hold, not a claim that RAR is unsupported in principle.
- Added archive-engine tests for successful extraction, per-entry limits, total-output limits, Zip Slip rejection and rollback.
- Review pass 1 — functional: reviewed reader/open/close lifecycle, streaming write path, UI entry point and backwards-compatible ZIP wrapper.
- Review pass 2 — security/resource: path escape and duplicate rejection, special-file non-materialization, per-entry/total/container/entry-count ceilings, staging rollback, original-file preservation, and RAR solid decode hold.
- Review pass 3 — integration/regression: exact dependency added to generated Flutter build, file-center UI and docs aligned, new tests added, existing ZIP entry point retained.
- VALIDATION: source committed. The updated Android CI for this exact head is pending; no successful analyzer, unit-test, APK, device or production result is claimed yet.

- Follow-up cost-policy hardening: replaced the fixed calendar-minute counter with a persisted rolling 60-second timestamp window; preserves the 50/day ceiling, migrates the prior stored schema conservatively, and fails closed on device-clock rollback. Added boundary tests for 60-second expiry and future timestamps.
- Archive dependency provenance review: the exact published `koni_archive:0.9.0` is MIT and pure Dart, but pub.dev lists an unverified publisher and its upstream v0.9.0 Git tag is unsigned. Source and read-side limits were inspected; exact version is pinned and upgrades require a new audit. Upstream CI covers VM and browser, not Android.
- Exact v0.9.0 RAR reader materializes each decoded file before yielding chunks and has a fixed 1 GiB cap; the caller-controlled aggregate limit is not wired into that solid decode. This confirms the decision to keep RAR inspect-only.
- The previous exact-head CI run for archive engine commit `ae870e5e8b7d2b8101007e6e22b25c0a61c89f77` passed unit tests and Dart analysis; APK build was still running when the rolling-rate hardening was added. The new exact head requires a fresh CI run.

- Added an in-memory password prompt for encrypted archive headers/entries. Passphrases are supplied only to the local reader for the current operation and are not persisted or sent to hosted providers; added encrypted ZIP regression coverage.
- Encrypted archive support: password-protected ZIP/7z inspection and extraction uses an in-memory prompt; passphrases are not persisted or sent to hosted services. The new encrypted ZIP test is awaiting latest-head CI.
