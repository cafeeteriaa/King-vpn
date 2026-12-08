# KING VPN — Xray Config Forgery / Traffic Transformation (Session 037)

Date: 2026-12-09
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Scope: Xray Config Forgery configuration components and their real runtime-profile path only.

## Owner-scope clarification

The owner's 79 incomplete items and 5 inaccessible items are components of the 190-part Config Forgery configuration engine. They are not separate VPN engines, standalone native engines, or the 358-row transport inventory. The 79+5 target remains inside this engine and must be reconciled component-by-component. This report does not claim that 84 items or all 190 components are complete.

## Integrated source changes in this branch

1. `lib/nat_ultra.dart`
   - Added direct, immediately discoverable strategy entries for all 44 canonical named Config Forgery traffic profiles.
   - Preserved the existing generated mixed-radix strategy space and resumable cursor; this adds discoverability without replacing or reducing generated strategies.
2. `lib/config_forgery_engine.dart`
   - DNS resolver validation now checks raw input for control characters and backslashes before trimming, preventing trailing tabs/newlines from being erased before validation.
   - Full Xray outbound validation now validates WebSocket Host values as host identities, validates gRPC authority, and rejects blank gRPC service names.
3. `lib/king_transport_compatibility_pipeline.dart`
   - DNS resolver validation now rejects raw control characters and backslashes before normalization.
   - ECH validation permits a TLS 1.2 minimum when TLS 1.3 remains the configured maximum; an explicit maximum below TLS 1.3 remains invalid.
4. Regression fixtures
   - Corrected a CRLF-injection test fixture that failed Dart compilation.
   - Added a TCP/TLS fixture for the HTTP/2 ALPN named presets; the HTTP/2 ALPN profile is not tested against a WebSocket transport.
   - Updated assertions to require rejection of whitespace-only WebSocket Host, preservation of existing sockopt extension keys, and partial status when a profile is prepared but not bound to a live core.

## Prior CI evidence and remaining verification

The previous CI run 9249 (run ID `48155878102`, head `4420b36f477452f2d21869534ef26b005ccc3772`) showed:
- Python source guards: 487 tests passed, 3 skipped.
- Dart tests: 433 passed, 12 failed.
- Dart analyzer step: completed successfully.
- Optimized Android arm64 release APK build: completed successfully and artifact uploaded.
- Because Dart tests failed, the workflow conclusion was failure. The APK build is not evidence of runtime correctness or filtering-circumvention success.

The failures were traced to test fixture compilation, named profile discoverability, HTTP/2 ALPN being tested against WebSocket, invalid WebSocket Host acceptance in full-config validation, stale assertions for whitespace Host and preserved sockopt extensions, ECH TLS-version validation, DNS trailing-control validation, and an expectation that a prepared-but-unbound phase should be completed.

The source/test corrections above were committed after that run. They still require a fresh CI run on the latest branch head. No passing result is claimed for those later commits until CI reports it.

## Runtime verification boundaries

Not verified in this session:
- Android device/TUN operation;
- packet captures and actual ClientHello/transport behavior;
- DNS/IP leak testing;
- controlled live-network censorship/DPI tests;
- measured bypass rate or parity with an unavailable prior build.

Serialized config status remains distinct from runtime verification. No 100% bypass guarantee is claimed.

## Required continuation

- Continue mapping and implementing the owner's exact 79+5 configuration components within the 190-part Config Forgery engine.
- Keep the original capability set intact; no silent retirement, replacement, or weakening.
- Keep unsupported native packet-level features explicitly distinguished from JSON-configurable Xray options.
- Run fresh Python, Dart, analyzer, Android build, and device/network checks before changing verification labels.

## Status

`X-RAY_CONFIG_FORGERY_SCOPE_CORRECTED / 44_NAMED_PRESETS_DIRECTLY_DISCOVERABLE / DNS_AND_TRANSPORT_VALIDATION_HARDENED / REGRESSION_FIXES_COMMITTED / FRESH_CI_PENDING / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / 79_PLUS_5_COMPONENT_RECONCILIATION_OPEN / 190_COMPONENT_ENGINE_NOT_COMPLETE`
