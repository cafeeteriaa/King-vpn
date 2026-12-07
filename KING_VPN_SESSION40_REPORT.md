# KING VPN — Session 40 Engineering Report
Date: 2026-12-06

## Baseline and integrity
- Baseline: Session 39 source snapshot `KING_VPN_SESSION39_XRAY_ADAPTER_SLICE.zip`.
- Session 39 ZIP SHA-256: `5ae15ea7b2733034a8c0cfad37d34e974c4aa6c4d204523df7ee5190776091c9`.
- Session 39 ZIP integrity was verified before this continuation.
- The source snapshot has no `.git`; this is a source ZIP + patch, not a Git commit/push/PR.

## Session 40 implementation
1. `lib/nat_ultra.dart`
   - Wired the shared `KingTransportCompatibilityPipeline` into the actual Xray NAT/DPI profile transformation path.
   - `_natCfgRaw()` builds the Xray config, applies the existing Config Forgery profile, then reaches `_natApplyRuntimeTransformationProfile()` where the shared pipeline now validates and commits the selected proxy outbound.
   - The selected outbound is located using the existing proxy-selection helper and its exact tag is passed to the pipeline; this avoids mutating an unrelated auxiliary/multi-hop outbound.
   - The bridge validates the active transport and preserves inactive transport sections.
   - TLS settings are passed only for TLS-secured outbounds; REALITY remains in its protocol-native section.
   - String-based DNS resolver lists and structurally supported routing sections are included in the pipeline validation. Richer Xray DNS server objects remain under the primary Xray compatibility engine rather than being rejected by the narrower adapter.
   - Legacy transports outside the pipeline's supported set (including KCP, QUIC, raw, HTTP and domain-socket variants) continue through the existing profile engine unchanged; the secondary gate cannot discard the last known-good profile if it fails.
   - The pipeline's `runtimeVerified` remains false; this is configuration composition/validation, not proof of native runtime or DPI bypass.
2. Added `test/test_xray_transport_pipeline_production_wiring.py` with six source-contract checks covering the production call chain, selected outbound tag, transport preservation, TLS/REALITY separation, DNS/routing handoff, fail-preserving behavior, and unchanged serialized JSON forwarding to the native adapter.
3. No core registration, existing protocol, scanner, UI, profile key, or VPN startup route was removed or disabled.

## Validation performed
- New Xray transport production-wiring contracts: 6 passed.
- Xray adapter JVM harness: 1 passed; the harness verifies exact session JSON and borrowed TUN FD forwarding to the native manager stub.
- Xray service wiring contracts: 3 passed.
- Gomobile Xray package relocation tests: 3 passed.
- Source guard suite: 176 passed.
- DPI matrix source suite: 55 passed.
- Master DPI integration suite: 31 passed.
- Transport evidence contract suite: 4 passed.
- Android source-copy closure suite: 2 passed.
- Capability ranking contract suite: 2 passed.
- Capability state contract suite: 2 passed.
- Total across the individually completed named suites: **285 passed**.
- Python syntax compilation for the changed Python test and the project build/patch helper scripts: passed.

## Incomplete / not verified
- Flutter and Dart executables are not installed in this environment; Dart unit tests and analyzer were not run.
- Android SDK/NDK and Gradle wrapper/tooling are not available here; native Xray AAR, Android Gradle build, APK packaging and device install were not run.
- No Android device runtime, TUN traffic, DNS/IP leak, throughput, failover or live operator/network verification was performed.
- The full Python discovery run exceeded the execution window. `test_config_resource_contract.py` also exceeded its individual execution window; neither is counted as passed.
- Xray line 1 and the full Xray core are still IN PROGRESS. The remaining six Xray packages, three full-scope review passes and final audit are not complete.
- `kOwnVpnService` remains unchanged; no production route was enabled based on source-contract/JVM tests.
- No Git branch, commit, push or PR was created because the baseline ZIP contains no `.git` metadata.
- Library rolling-file update was not performed or claimed.

## Status
`PARTIAL_IMPLEMENTATION / 285_FOCUSED_TESTS_PASSED / DART_ANDROID_RUNTIME_NOT_VERIFIED / XRAY_CORE_INCOMPLETE`
