# KING VPN — Session 014 Report

## Identity and input
- Input: `KING_VPN_SESSION_013.zip`
- Input SHA-256: `8d1c9483c4cf0c00c5d2ebe53a081f5c157584e1cd1fa6811c575973b374d447`
- ZIP integrity: PASS
- Extracted source files: 321
- Session 012 was not present in this execution environment; no direct 012-to-014 comparison is claimed.

## Actual source changes
1. `android_src/KingXrayCoreAdapter.java`
   - Removed mutable static test-only control `failWorkerStartForTest`.
   - Added package-private `WorkerStarter` interface and final injected field.
   - Existing production constructors retain the production behavior: create daemon worker and call `Thread.start()`.
   - Added a package-private constructor overload for deterministic test injection.
   - Existing launch failure handling and lifecycle semantics remain unchanged.
2. `tools/java_test/KingXrayLaunchFailureCheck.java`
   - Uses injected `WorkerStarter` to simulate failure for `king-xray-start` and `king-xray-stop`.
   - Continues to test start refusal, lifecycle recovery, stop uncertainty, TUN retention, and later stop recovery.

## Integration inspection
`android_src/KingVpnService.java` was inspected without modification. When `core.start(...)` returns false, the service enters `stopCoreNow()`. It checks native state and lifecycle uncertainty; it closes the TUN only after a verified stopped state, otherwise it retains the TUN and requests release retry. This is source inspection plus the passing service-wiring contract tests, not Android runtime evidence.

## Status
- Real source changes: YES
- Xray core complete: NO
- Xray package complete: NONE claimed
- sing-box started: NO
- Android/device/network verification: NOT RUN
