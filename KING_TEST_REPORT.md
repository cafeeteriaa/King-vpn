# KING VPN — Test Report

Date: 2026-12-18
Repository: `cafeeteriaa/King-vpn`
Branch: `dev/xray-completion-20261218`
Recorded branch head: `7bd4b4a566b1791ab44b22683a5b612f0653ee50`
Code under CI validation: `cf526402e5aec2ddefd072612535337cce53e`

## Passed on exact earlier commits

- Xray Plugin Import Regression #75/#76, #89/#90, #91/#92: passed on their respective exact commits.
- Coverage included 193 source guards, JVM process telemetry, shadow-run lifecycle, service wiring, Android source-copy closure, transport evidence, configuration structure, Xray source contracts, gomobile package checks, and import relocation.
- Xray Native Android Build #63 passed on `e6d720c7d7723af3cbc73532ed06bd21c00438e8`.

## Current-head checks

- Plugin Import Regression #102/#103: IN_PROGRESS; full Python suite included.
- Xray Native Android Build #64: IN_PROGRESS.
- King VPN Android CI #10022: IN_PROGRESS.

## Corrected historical failures

- Runs #95/#96: eight failures caused by compiling Android-only `KingAndroidProcReader` in a pure-JVM source glob. Fixed by excluding that Android-bound class from the JVM-only contract suite; Android build still includes it through `prepare_android.py`.
- Run #101: workflow YAML contained a duplicated `pull_request` key. Corrected in the recorded head.

## Not run / not verified

- Android device runtime: NEEDS_DEVICE_TEST.
- Real VPN/TUN ownership and release under device lifecycle stress: NEEDS_DEVICE_TEST.
- DNS/IP leak and real-network failover: NEEDS_NETWORK_TEST.
- Live throughput measurement through the production Xray tunnel: PENDING; no extra external test traffic was initiated.

A successful source/JVM test or AAR build is not evidence of live Android-device behavior.


## 2026-12-19 — Evidence persistence change validation

- New source behavior: `KingEvidenceRepository.save()` uses the shared `KingAtomicFile.replace(tmp, file)` helper.
- New static regression guard: `test_evidence_snapshot_uses_shared_atomic_replacement`.
- Exact-head PR checks for `d5be45f4f491718dd3c342ee6fb482e6fe674136`: Plugin Import Regression #197 IN_PROGRESS; Xray Native Android Build #129 IN_PROGRESS; Android CI #10087 PENDING at last inspection.
- Previous parent commit `21fb44b2b67d68797bd62c8a4172babc4f4f9fc9`: Plugin Import Regression #196 SUCCESS; Native Android Build #128 SUCCESS. These do not validate the new code.
- The evidence persistence change is IMPLEMENTED / PENDING VERIFICATION until exact-head CI completes.


## 2026-12-19 — Exact-head CI validation of HTTPUpgrade fixture correction

- Tested commit: `0419f89da993cc5d72bacd4f336861ade3c8e596`.
- Android CI [50525722867](https://github.com/cafeeteriaa/King-vpn/actions/runs/50525722867): SUCCESS; 574 Flutter tests passed, 0 failed, 3 skipped; `flutter analyze lib/` passed; ARM64 release-mode APK build and artifact upload succeeded.
- Xray Native Android Build [50525722928](https://github.com/cafeeteriaa/King-vpn/actions/runs/50525722928): SUCCESS; AAR package/ABI/JNI verification passed; 4 required relocated JNI exports present, 0 legacy class collisions. AAR SHA-256: `fd6c58b90a2a237bb5f96a2c552f95d5bdf3196b1f16588b29339b96b085b75d`.
- Xray Plugin Import Regression [50525723056](https://github.com/cafeeteriaa/King-vpn/actions/runs/50525723056): SUCCESS; 532 Python regression tests passed, 0 failed, 3 skipped.
- The Android CI APK is a debug-key-signed CI artifact, not a production-signed release and not device-verified. Device/network tests remain outstanding.


## 2026-12-19 — `fluffy-sniffle` resource provenance/recovery continuation

- Repository: `cafeeteriaa/King-vpn`; branch: `fluffy-sniffle`.
- Base commit and target branch `dev/xray-completion-20261218` both resolved to `0e4be982a86f06981d51da3595cae8302bbe09a2` before this continuation. No checkout or `main` modification occurred.
- Full local Python regression command: `python3 -m unittest discover -s test -p 'test_*.py' -v`.
- Result: **552 tests, 0 failures, 3 skipped**, completed in 347.255 seconds.
- Previously run targeted groups passed: Xray (28), TUN generation wiring (18), Session 19 contracts/build/mutations (16), capability-state (2), transport evidence (4), config/resource (5), data-integrity/storage (7), plus recovery queue and recovery central checks.
- `git diff --check` passed. A local scan of the current diff found no common hard-coded token/private-key patterns. Repository-relative automated secret-scanning and coordinated validation tools were unavailable.
- Exact-diff static security review found no concrete vulnerabilities or security-relevant correctness issues. It did not include builds or runtime checks.
- Flutter/Dart, Gradle/Android SDK, ADB, and NDK build tooling are unavailable in this worktree; the new Dart regression tests therefore remain unexecuted locally. No Android app/AAR build was performed here.
- Device/network results remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`: real VPN/TUN lifecycle, crash recovery, DNS/IP leak, Wi-Fi/cellular transitions, failover and live traffic.
- This continuation does not close the seven-package mission or claim Xray CORE COMPLETE. Exact package status and preservation audit are in `KING_FINAL_AUDIT.md`.
- Source commit `0df719b` was pushed to `fluffy-sniffle`; Draft PR #169 targets `dev/xray-completion-20261218`.

## 2026-12-24 — Live selection owner and Xray concurrency fixes

- Definitive full Python suite: **554 tests, 0 failures, 3 skipped**, completed in 317.533 seconds.
- Xray-focused suite: **28 tests, 0 failures**.
- Passed: `test_selection_owner_contract.py` (8 tests), `test_build_copy_closure_contract.py` (3 tests), `test_core_runtime_identity_guard.py` (6 tests), `test_session31_run_wiring_contract.py` (10 tests), Xray core adapter lifecycle/concurrency (1 test).
- Fixed and rerun Xray concurrency: stop now waits for the complete public start call rather than only the native task.
- Wired `KingSelectionOwner` into `KingVpnService` additively; the selection gate stays off by default. Android build source closure now includes the owner chain.
- `git diff --check` passes for the implementation diff.
- Flutter/Dart/Gradle/ADB/NDK remain unavailable. APK/AAR/device/network outcomes remain NEEDS_BUILD_TEST / NEEDS_DEVICE_TEST / NEEDS_NETWORK_TEST as applicable.
