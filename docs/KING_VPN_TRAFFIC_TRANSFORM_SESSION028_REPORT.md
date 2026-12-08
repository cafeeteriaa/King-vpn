# KING VPN Traffic Transformation — Session 028

Date: 2026-12-08
Branch: main

## Finding
Review against Xray-core's current `infra/conf/transport_method.go` showed that both `HttpUpgradeConfig.Build` and `SplitHTTPConfig.Build` reject a custom `headers` entry named `Host` (case-insensitive). The dedicated `host` property owns this value. The KING validator previously accepted such entries, so a configuration could pass local composition and then be rejected by Xray at core startup.

## Changes
1. `lib/config_forgery_engine.dart`
   - Active full-config validator now rejects `Host` in custom header maps for `httpupgradeSettings`, `xhttpSettings`, and `splithttpSettings`, case-insensitively.
   - The dedicated `host` property remains supported.
   - Other valid custom headers and unknown extension fields remain preserved.
2. `test/config_forgery_engine_test.dart`
   - Valid HTTPUpgrade fixture now uses a non-reserved custom header.
   - Added negative cases for Host/host casing in HTTPUpgrade, XHTTP, and SplitHTTP.
   - Existing malformed header, host, path, atomic rejection and extension-preservation cases remain.

## Commits
- Engine: `8b1df9c9804d378365931565c677a8d17caf1fbd`
- Tests: `442a0f46db18f348b0ccd0563c7010a23a7a1f90`

## Verification
- Engine/test source read-back: pending.
- Dart/Flutter test execution: NOT RUN.
- Android/native runtime and device/TUN: NOT RUN.
- Packet capture, live-network and DPI comparison: NOT RUN.
- Filtering-bypass equivalence: NOT VERIFIED.

## Status
Xray schema-alignment correction and regression cases committed. Runtime acceptance still requires the selected pinned Xray binary and Android test environment.
