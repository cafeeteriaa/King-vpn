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

## Session 038 — ECH fallback preservation correction

A second-pass audit found that the primary Config Forgery engine still rejected a valid TLS version range even though the compatibility pipeline had already been corrected. The main engine required both ECH minVersion and maxVersion to equal TLS 1.3, which discarded a valid TLS 1.2 minimum / TLS 1.3 maximum fallback range.

Changes committed after Session 037:
- Full outbound TLS validation now permits minVersion 1.2 when ECH's maximum remains TLS 1.3.
- TLS override validation no longer rejects a 1.2 minimum when TLS 1.3 remains available.
- ECH profile application preserves an explicit 1.2 minimum; it supplies 1.3 only when no minimum was configured.
- An explicit maximum below TLS 1.3 remains rejected.
- Regression tests now cover both the accepted 1.2–1.3 range and rejection of a 1.2 maximum, including TLS override behavior.

Commits:
- `c03a0a9b5040375495e1905536e3f6322ebf0610` — primary ECH/TLS validation and serialization correction.
- `523085907ab3c52c85cc936ed8e56b8adf0108f2` — full-outbound ECH fallback regression test.
- `49a87b22d976ef52f58836cde078638789378d68` — TLS override regression coverage.
- `d55e68487be517ce86e3035c18f3ce0db5c77d37` — removed an obsolete local after the validation rule changed; no behavior change.

CI run 9263 (`48165826547`) targets the current source commit and is pending; earlier runs 9260–9262 were cancelled by newer pushes. No pass/fail conclusion is available yet.

These are source changes and test additions, not a passing-test claim. CI run 9260 was queued against the earlier test commit and a matching run for the current branch head has not yet been confirmed.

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


## Session 039 — lossless profile numeric decoding

- Replaced implicit `num.toInt()` truncation for the five Xray TCP socket profile fields (`tcpMaxSeg`, keepalive interval/idle, user timeout, and window clamp) with a shared whole-number decoder.
- Integral JSON numbers remain unchanged. Fractional, non-finite, and out-of-range values now raise a `FormatException` rather than silently changing the requested socket setting.
- Added regression coverage for all five fractional fields and for a complete set of integral values.
- Source commit: `4166a0bae0901706a9630ad4f6f07177ee6a67c9`; test commit: `d2c20608159eb6ee69b436d7d4952a6d05136694`.
- CI run #9265 (`48213879087`) was observed in progress after checkout; no test result is claimed yet.
- This is a concrete correctness repair, not evidence that the 190-part Config Forgery inventory or the owner's 79+5 components are complete. No Android device, TUN, or live filtering/DPI test was performed.


## Session 040 — strict boolean profile decoding

- Profile booleans `replaceDnsServers`, `packetSegmentation`, `tcpFastOpen`, and `tcpMptcp` no longer silently convert malformed values (for example the string `"true"`) into `false`/null and drop the requested operation.
- Valid JSON booleans remain preserved; malformed non-null values now raise a field-specific `FormatException`.
- Added regression coverage for all four fields and a valid boolean serialization case.
- Implementation commit: `88cb719d89933e126b6d8c7ece7447ffa86f62ed`; regression-test commit: `cc8b6501d09f192cb593b4277ec5dc18b92231aa`.
- The most recent observed CI run #9268 (`48214291420`) is pending and targets the implementation commit; the test commit was pushed after that run was queued, so the new regression test is not yet confirmed by CI.
- This is a focused input-integrity repair only. It does not complete or certify the 190-part engine or the 79+5 owner-defined config components. No live network/DPI or Android-device test has been performed.


## Session 041 — strict collection decoding

- Profile list fields `ipPool`, `ipRanges`, `domainPool`, `alpn`, and `dnsServers` now require actual JSON string arrays. Entries are no longer coerced with `toString()`, which could turn malformed values into unintended network inputs.
- Structured fields `tlsParameters`, `realityParameters`, `transportSettings`, `rootSections`, and `outboundComponents` now require JSON objects with string keys rather than silently becoming empty maps.
- WebSocket/header profile values must be strings; malformed values are rejected rather than stringified.
- Added regression tests for invalid list entries, object shapes, header values, and valid collection preservation.
- Implementation commit: `fa17d42f29496f9ef060393a7c87e2e9dee3d013`; tests commit: `25393e45e93236255bd0b9dadd4c8810671cbece`.
- CI was queued for earlier commits and repeatedly cancelled by subsequent pushes. No CI pass is claimed for this session; the latest test commit needs its own completed run.
- These changes improve input integrity and prevent silent loss/coercion. They do not establish completion of all 190 parts or the owner's 79+5 components, and they do not prove live filtering-bypass parity. No Android device/TUN/live network validation was run.
