# KING VPN — Session 39 Engineering Report
Date: 2026-12-06

## Baseline and integrity
- Canonical Library input: `KING_VPN_LATEST.zip`
- Input SHA-256: `954e805514b5b921029664c43cc9da3b7d480360d84f8dc6ed7ffa0f5162e014`
- Input size: 1,278,848 bytes
- `unzip -tq`: passed
- The archive has no `.git`; this work is a source snapshot and patch, not a Git commit/push/PR.

## Scope implemented
1. `android_src/KingXrayCoreAdapter.java`
   - Process-wide native controller initialization is marked complete only after `setUpListener` returns successfully.
   - Failed initialization is retryable; `refreshListener()` invokes full initialization when the controller has not been initialized.
   - Service recreation refreshes gomobile context and the current service listener without rebuilding an initialized process-wide controller.
   - Start rejects null/empty session config and negative TUN descriptor values.
   - Exact serialized config and borrowed TUN FD are passed unchanged to `V2rayCoreManager.startCore`.
   - `LinkageError` and other `Throwable` failures from start/running/stop paths are retained as bounded diagnostics; false native start is not treated as success.
   - Adapter never closes or assumes ownership of the service-owned TUN FD.
2. `android_src/KingVpnService.java`
   - Xray startup is refused before TUN setup if listener/controller refresh fails.
   - Adapter diagnostics are copied into service diagnostics.
3. Tests
   - `tools/java_test/KingXrayCoreAdapterCheck.java`
   - `test/test_xray_core_adapter_java.py`
   - `test/test_xray_service_wiring_contract.py`

## Validation performed
- Xray adapter JVM harness: passed.
- Xray service wiring contracts: 3 passed.
- Service Java syntax parser: passed (syntax-level only; not Android compilation).
- Android source-copy closure: 2 passed.
- Seven-core identity regression: 6 passed.
- Gomobile Xray package relocation: 3 passed.
- DPI/configuration/transport regression matrix: 55 passed.
- Total across all named Python test suites: 71 passed.
- Python `py_compile` for `patch_plugin.py`, `prepare_android.py`, and `tools/patch_gomobile_xray_package.py`: passed.

## Not established / blockers
- This slice does NOT complete Xray line 1 or the full Xray core stage.
- Native Xray AAR was not built in this environment.
- Android Gradle build, Flutter analyze/test, APK packaging, install, Android lifecycle, real TUN traffic, DNS/IP leak, throughput, failover on device and live operator tests were not run.
- `kOwnVpnService` remains false; no production route was enabled based only on JVM tests.
- Triple review and final audit of the full Xray core remain open.
- No Git branch, commit, push or PR was created because the input ZIP contains no `.git` metadata.
- Library rolling-file update has not been performed or claimed; this artifact is delivered as a verified local output only.

## Status
`PARTIAL_IMPLEMENTATION / FOCUSED_TESTS_PASSED / ANDROID_RUNTIME_NOT_VERIFIED`
