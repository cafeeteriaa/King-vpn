# KING VPN — Remaining Tasks

## Xray — current priority

### Package 1 — Core & Runtime
- Finish runtime/lifecycle audit against the actual Android app build.
- Verify all start/stop/restart/shutdown and native exit/error paths.
- Run device lifecycle and process-crash recovery tests.

### Package 2 — Engines & Adapters
- Complete production wiring audit for the Xray adapter, unified engine, capability registry, and central execution/resource manager.
- `KingSelectionOwner` and run-bound live measurement are not yet production decision paths; keep the selection gate non-decision-changing until evidence and compatibility are proven.
- Preserve source-kind metadata (online/offline/personal) before ingesting resources into a registry; do not misclassify imported resources.

### Package 3 — Protocols & Capabilities
- Complete protocol/transport/TLS/DNS/routing capability inventory against the actual Xray version.
- Verify lossless import/export/parse/normalize/round-trip behavior for all supported and unknown fields.
- Reconcile capability registry states with executable paths and negative tests.

### Package 4 — Management, Resources & Recovery
- Implemented in this continuation: monotonic CPU sampling; RSS/thread/FD/socket/app-storage diagnostics; shadow-run owner lifecycle; monotonic retry/startup deadlines.
- Still required: device-level resource pressure observation, repeated failover/stop stress, TUN orphan/release verification, crash recovery, Wi-Fi/cellular transitions, and resource cleanup under real Android lifecycle.
- Add production live measurement only with an explicitly approved endpoint/traffic budget; do not silently add external test traffic.

### Package 5 — Testing & Bug Fixing
- Full Python regression and current Android CI are running against the corrected head.
- After completion, fix every reproducible failure and rerun affected tests plus the full suite.
- Add device/network evidence for all tests that cannot be represented by JVM/source contracts.

### Package 6 — Triple Review
- Technical review: PENDING.
- Security review: PENDING.
- Regression/compatibility review: PENDING.

### Package 7 — Final Audit & Delivery
- Final audit, source ZIP, patch, checksums, and signed-off delivery remain PENDING until Packages 1–6 are complete.

## Core order

Do not start sing-box until Xray has completed all seven packages and its CORE AUDIT. Subsequent cores remain in the mandated order.


## Latest exact-head status (2026-12-19, commit `0419f89da993cc5d72bacd4f336861ade3c8e596`)

- Automated CI evidence is green: Android CI 574 passed / 0 failed / 3 skipped; Xray Python regression 532 passed / 0 failed / 3 skipped; native Xray AAR structural/ABI verification passed.
- The previous HTTPUpgrade fixture failure is resolved and verified on this exact commit.
- Package 4 remains IN_PROGRESS. Continue real production wiring and recovery work; do not treat diagnostic telemetry or catalog-only capabilities as operational integration without evidence.
- Device and network validation remains NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST.
- Packages 1–3 still need complete package audits; Package 5 automated checks passed but full package closure is pending; Packages 6–7 and CORE AUDIT are PENDING.
- Do not start sing-box after Xray alone: complete all shared engines, adapters and capabilities and the end-to-end VPN path first.

## Latest isolated continuation — `fluffy-sniffle` (2026-12-19)

- Implemented source-kind provenance and persistence compatibility, explicit corrupt-cache errors with staged restore, terminal-only recovery reconciliation for exhausted entries, explicit-invalidity state transition coverage, and fair resolved-address connection fallback.
- Exact diff review covered all source/test changes in 18 files (initial review `+320/-115`, plus a later malformed-cache regression); no existing function, class, API, capability, file, protocol, engine, scanner, or execution path was removed or disabled. Line removals are localized refactoring and test-fixture/harness corrections.
- Targeted test groups passed; the complete Python suite passed **552 tests, 0 failures, 3 skipped** on this worktree. Package 5 still needs the unavailable Flutter/Android/device/network coverage listed below.
- Exact-diff static security review found no concrete vulnerabilities or security-relevant correctness issues. Build/device/network coverage was not part of that review.
- This work does not close Packages 1–3, complete production resource/selection-owner wiring in Package 4, or complete Packages 5–7/core audit. Keep Xray marked NOT CORE COMPLETE and do not start sing-box.
- Flutter/Dart, Gradle/Android SDK and ADB are unavailable locally. Live VPN/TUN, lifecycle, leak, Wi-Fi/cellular, and network failover tests remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- The request to add the target branch to the automatic Xray workflow trigger was denied by the permission gate; no workflow file was changed.
- Source changes are committed and pushed on `fluffy-sniffle`; Draft PR #169 targets `dev/xray-completion-20261218`. Patch/checksum files are handoff artifacts. Remaining package, build, and device/network gaps above are still open.

## 2026-12-24 — Resumed implementation status

- Implemented live `KingSelectionOwner` wiring in `KingVpnService` and the full Android source-copy closure. Backup start and restored state now feed the resource registry additively, while malformed payloads leave the legacy path untouched.
- Fixed Xray start/stop concurrency ownership so stop waits for the complete start call and cannot interleave native teardown.
- Full suite is green at 554 tests, 0 failures, 3 skipped; all 28 Xray-focused tests pass.
- Package 5 source/JVM regression closure is substantially complete, but Flutter/Android build and live device/network checks remain unavailable.
- Packages 1–4 still require exact-device/runtime evidence and live evidence wiring where applicable; Packages 6–7 remain final audit delivery items.
- The documented outstanding checks remain `NEEDS_DEVICE_TEST`, `NEEDS_NETWORK_TEST`, and unavailable-SDK build checks.
