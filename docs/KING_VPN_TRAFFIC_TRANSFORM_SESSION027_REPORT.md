# KING VPN Traffic Transformation — Session 027

Date: 2026-12-08
Branch: main

## Scope
Regression coverage for the active full-Xray-config transport validator corrected in Session026.

## Added tests
The existing `test/config_forgery_engine_test.dart` now additionally exercises the public `KingConfigProfileTransformationEngine.apply` path and checks:
- domain-socket path control-character rejection;
- HTTPUpgrade host CR/LF rejection;
- XHTTP relative-path rejection;
- SplitHTTP invalid-host rejection;
- HTTPUpgrade header-injection rejection;
- atomic preservation of the original outbound tree on invalid input;
- acceptance and preservation of valid DS/HTTPUpgrade extension fields.

## Commit
- Test change: `a52a971544783d582e3c544af614e623acf41bd6`; CRLF vector correction: `51438f74ecf04614701dc2074e7d668ae40aa65c`

## Test-vector correction
A source review found that the newly added CR/LF cases (and matching earlier TCP/KCP regression vectors in this test file) encoded backslash characters rather than actual carriage-return/line-feed bytes. The vectors were corrected to construct real bytes with `String.fromCharCodes([13, 10])` and the test file was fetched again to confirm five real CRLF vectors and no remaining double-escaped CRLF patterns.

## Verification
- Test file was fetched again after commit and the added test was confirmed present.
- Dart/Flutter test command: NOT RUN in this environment.
- GitHub Actions run: not yet returned at report creation.
- Android build, native runtime, device/TUN, packet capture, live-network and DPI checks: NOT RUN.
- Comparative filtering-bypass performance: NOT VERIFIED.

## Status
REGRESSION TESTS ADDED — EXECUTION PENDING.
The 190-component inventory and the 79 repair candidates / 5 inaccessible items have not been reconciled against an authoritative item-by-item source list. This report does not mark the engine complete or claim parity with the previous implementation.
