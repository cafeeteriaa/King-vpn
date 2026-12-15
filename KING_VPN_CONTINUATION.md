# KING VPN — Continuation
Updated: 2026-12-06, Session 40

## Canonical source
- Continue from Session 40 source ZIP and its patch, derived from Session 39.
- Session 39 baseline SHA-256: `5ae15ea7b2733034a8c0cfad37d34e974c4aa6c4d204523df7ee5190776091c9`.
- See `KING_VPN_SESSION40_REPORT.md` for the precise delta and test evidence.
- Source lineage has no `.git`; do not claim Git operations or Library updates unless actually performed.

## Fixed core order and acceptance rule
Xray → sing-box → AmneziaWG → nthLink/Leaf → Hysteria 2 → WireGuard → Shadowsocks.
Each core must complete all seven packages before the next core begins. Device acceptance testing is after the 49 packages, not a prerequisite to source development.

## Current state
- Xray NAT/DPI config generation now reaches the shared transport compatibility pipeline for supported transports and the selected outbound.
- The bridge preserves legacy transports, richer native DNS forms, REALITY separation and last-known-good fallback.
- Focused validation: 285 tests passed across named suites. Full discovery and config-resource suite timed out; Dart/Flutter and Android SDK/NDK/Gradle were unavailable.
- Xray line 1 and full Xray core remain IN PROGRESS; no later core may start until all seven Xray packages are complete.

## Next implementation priorities
1. Prove the selected profile JSON from the Dart config-generation path in an executable Dart integration test, then carry it through the Android method/service path to the exact native adapter input. Current source-contract/JVM evidence is not a full end-to-end runtime test.
2. Complete Xray runtime/native AAR build integration and lifecycle/recovery/resource handling without enabling a custom production route prematurely.
3. Complete Xray protocol/adapter feature evidence, test/bug-fix package, technical/security/regression review passes, and final audit/delivery.
4. Only after Xray's seven packages are closed, begin sing-box and continue in the owner's fixed order.
5. Keep all existing features, reports, tests, blockers, ZIP, patch and SHA-256 synchronized. Do not mark unrun tests or catalog entries VERIFIED.


## Session 014 — Xray adapter launch-failure test-seam hardening
Updated: 2026-12-07

- Input source: `KING_VPN_SESSION_013.zip`, SHA-256 `8d1c9483c4cf0c00c5d2ebe53a081f5c157584e1cd1fa6811c575973b374d447` (verified; ZIP integrity PASS).
- Preserved the Session 013 implementation and changed only the Xray adapter worker-start test seam plus its regression harness.
- Removed mutable production static field `failWorkerStartForTest`.
- Added package-private `WorkerStarter` injection, with the production constructors retaining the real `Thread.start()` behavior.
- Updated `KingXrayLaunchFailureCheck` to inject a deterministic worker starter that simulates thread-creation failure for the named start/stop workers.
- Confirmed `KingVpnService.startFlow()` handles `core.start(...) == false`: it enters the existing stop verification path and closes the TUN only when stop is verified; otherwise it retains/retries TUN release.
- Focused validation this session: Xray adapter JVM harness test PASS (the test compiles and executes five JVM harnesses); Xray service wiring contracts PASS (3 tests); Xray deadline contracts PASS (7 tests).
- Full Python discovery was attempted but the execution environment automatically interrupted it at 60 seconds. No full-suite result is claimed for Session 014.
- Android/Flutter/Dart/native AAR/device/network verification remains unverified. Session 013 reported the relevant toolchains unavailable; availability was not independently rechecked in Session 014.
- Session 012 ZIP was not mounted in this session, so no direct Session 012 → Session 014 binary/source comparison is claimed. This patch is relative to the verified Session 013 source ZIP.
- Xray remains IN PROGRESS; no Xray package is declared COMPLETE and no later core has started.

### Next actions
1. Move from adapter-only harness evidence to the real Android/Native integration path when the required toolchain is available.
2. Execute Dart configuration-path integration tests and validate exact JSON forwarding into the Android adapter.
3. Continue the remaining Xray packages, test/bug-fix, three full-scope review passes, and final audit.
4. Start sing-box only after all seven Xray packages are genuinely complete.


## Session 041 — Xray transport-alias preservation regression correction
Updated: 2026-12-15

- Branch: `work/traffic-forgery-session020`
- Parent/starting HEAD: `73030099fa778e4f74f27b2716ec99c411942d35`
- Change: corrected the regression expectation for raw/tcp alias migration. The implementation explicitly preserves the inactive source transport subtree to avoid losing owner settings when switching back; the test incorrectly expected that subtree to be deleted. Added assertions that the retained rawSettings values survive while the active tcpSettings receives the merged values.
- CI before change: [Run 49420297712](https://github.com/cafeeteriaa/King-vpn/actions/runs/49420297712), commit `73030099fa778e4f74f27b2716ec99c411942d35`: 626 tests passed, 1 failed at `test/config_forgery_engine_test.dart:4368`; `flutter analyze lib/` completed successfully; native builds, plugin patch, ARM64 APK build and artifact upload steps completed, but overall workflow failed because of that test.
- CI active-run check before commit: no queued or in-progress runs in the latest 100 repository runs.
- Local tests: not run in this environment (Flutter SDK/project checkout unavailable).
- Open issues: the latest branch CI must prove the corrected regression test; Android device/TUN end-to-end, DNS leak, real IPv4/IPv6 traffic, and battery/CPU measurements remain unverified. Xray remains IN PROGRESS; no later core started.
- First next action: inspect CI for the new HEAD and verify the focused test plus full Flutter suite, analyze, and ARM64 build. Do not treat APK as release-approved until artifact digest/signature are independently checked.
