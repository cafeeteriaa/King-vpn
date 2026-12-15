# KING VPN — Session 060: Fresh Tunnel Evidence and Recovery Verification

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Code HEAD: `39519fd896e95c9c0d725c978bf2f2e53875d06c`
Baseline: `c20559cf92f75931759622b1e0c18eed018e8ab2`
Scope: shared data-plane verification and recovery evidence supporting the active Xray workstream.

## KING-OODA / RCA

Review of the unified phase adapters found that tunnel verification accepted stale or future-dated byte counters, accepted successful-sample counts larger than total samples, and could publish a positive bidirectional flag from counters even when the overall proof was invalid. Recovery verification checked byte counts but did not enforce observation freshness, non-empty probe identity, or valid latency.

## Implementation

- Added one shared validator for fresh bidirectional tunnel evidence.
- Evidence must be observed no earlier than 2 minutes before validation and no more than 30 seconds in the future.
- Requires passed probe, totalSamples > 0, 0 < successfulSamples <= totalSamples, positive upload/download byte counts, non-empty test reference, and finite non-negative latency when present.
- Applied the validator to normal tunnel verification and post-recovery verification.
- Added injectable clocks to both adapters for deterministic boundary tests; existing constructors remain compatible because the new clock parameter is optional.
- Invalid proof now yields failed status, zero confidence, and a false bidirectional metadata flag; it cannot be promoted by positive byte counters alone.
- Added three regression tests for stale/future timestamps, invalid counters/probe identity/latency, and stale recovery bytes.
- No connection behavior, protocol, transport, core, retry, or recovery capability was removed or disabled.

## Triple review

1. Technical: centralized proof contract shared by normal verification and recovery; injectable clock removes timing flakiness.
2. Security: rejects replayed/stale/future evidence and impossible counters; missing probe identity and invalid latency cannot authenticate a successful result.
3. Regression: optional constructor parameter preserves call sites; valid recent evidence continues through the same success path; invalid evidence remains visible as failure rather than being silently downgraded.

## Verification

- Added 3 Dart regression tests; `test/king_unified_phase_adapters_test.dart` now contains 26 tests.
- Dart/Flutter tests and analyzer have NOT been executed locally in this environment.
- Exact-HEAD CI run #9849 (push, ID `49596120284`) was pending when this report was generated. No CI pass is claimed.
- Device/TUN, live bidirectional traffic, DNS/IP leak, native Xray parse, and CPU/RAM measurements remain UNVERIFIED.

## Delivery SHA-256

- `lib/king_unified_phase_adapters.dart`: `de5095ec50eaa318f3749dc97365434fa02d7286e8fbe6ea49c4854f47b7987f`
- `test/king_unified_phase_adapters_test.dart`: `1ae30b5b479024c8064c788f1a3d7f1a14e1cedc135bcda912b09709d64cb97a`
- `KING_VPN_SESSION060.patch`: `60f7dcd40508644cefdee6d07370035578f97230edaaa805b571ba50a1b58ec5`

## Status

`SOURCE_COMMITTED / CI_PENDING_EXACT_HEAD / DART_TESTS_NOT_RUN / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / XRAY_WORKSTREAM_ONLY / MAIN_UNTOUCHED`
