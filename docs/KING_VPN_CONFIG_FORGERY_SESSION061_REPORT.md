# KING VPN — Session 061: Xray Runtime Binding and DPI Evidence Consistency

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Code HEAD: `a7a796d23f285f60184406a1342c4ebb67993f87`
Baseline: `5b5b57cdd4d0338d222bbb2e8ff1e7635456ab8f`
Scope: active Xray configuration-generation, runtime fingerprint binding, DPI tunnel verification and regression repair.

## KING-OODA / RCA

The previous CI run at baseline commit `5b5b57c` reported 649 passing tests and one failing IPv6 STUN fixture. The fixture allocated 40 bytes although an IPv6 XOR-MAPPED-ADDRESS response needs a 20-byte STUN header plus a 4-byte attribute header and 20-byte address value (44 bytes).

A second integration review found that the DPI recovery-chain tunnel callback only checked `passed` and positive byte counters. It bypassed the full shared freshness/integrity validator introduced in Session 060.

A third issue was in active-profile fingerprinting: the configuration builder compared a generated profile against the active core using only one normalized candidate, while the actual Xray connection path can win with either the reliability-normalized config or its pre-reliability fallback. The generated fingerprint also omitted the `_reliableVpnCfg` normalization stage, which can add DNS policy and local proxy inbounds. This could create false-negative transformation evidence even when the expected generated profile was the active candidate.

## Code changes

1. Corrected the IPv6 STUN regression fixture allocation from 40 to 44 bytes. No production parser behavior was changed by this test correction.
2. Promoted the existing strict bidirectional tunnel evidence validator to a shared public helper and reused it in the live DPI/recovery tunnel-probe callback. This now checks freshness, passed state, sample counters, bidirectional bytes, non-empty test reference and finite non-negative latency before constructing DPI evidence.
3. Reworked Xray runtime fingerprint matching to model both actual generated candidate paths:
   - reliability-normalized candidate (`_reliableVpnCfg`, then final routing/NPV/error-log normalization);
   - pre-reliability fallback candidate (final routing/NPV/error-log normalization only).
   The active profile is marked transformed only when its exact recorded fingerprint matches one of these generated candidates and that candidate differs from the corresponding baseline.
4. Added a Dart regression test for deterministic/idempotent reliability normalization and preservation of the app-owned SOCKS/HTTP proxy inbounds.

## Triple review

- Technical: compared the builder's fingerprint pipeline against the actual `cfgTries` construction; both reliability and fallback candidates are represented.
- Security: DPI evidence cannot be promoted from positive byte counts alone; strict timestamp and counter validation is shared with the phase adapter and recovery adapter.
- Regression: STUN production parser untouched; only its incorrect test buffer was corrected. Existing connection fallbacks and app-owned proxy inbounds remain available; no VPN core, transport or protocol was removed.

## Verification

- New Dart regression coverage: one runtime-normalization test; existing Session 060 evidence tests remain in place.
- Exact-HEAD CI for this final code commit: pending at report creation. The earlier baseline CI #9851 failed only the IPv6 fixture (649 passed, 1 failed); analyzer and arm64 APK build completed successfully on that older commit.
- Dart/Flutter tests have not been run locally because the local execution environment has no Dart/Flutter SDK.
- No Android device/TUN session, live Xray traffic, DNS/IP leak test or CPU/RAM measurement is claimed.
- Python unittest discovery was attempted locally but exceeded the available execution window; no local Python-suite pass is claimed.

## SHA-256

- `lib/main.dart`: `e37238a82704e4f3565907264ed41503c4fddc8850aee3ccee5e12232101bec8`
- `lib/king_unified_phase_adapters.dart`: `3149af74367d4db914b78ce18dfa6eb12ada9fd07de9663e1d98eb7782df695f`
- `test/king_unified_phase_adapters_test.dart`: `648ce07617ad1d4c4e0274c3eaeb8796d71b8637511938d975d945115992b262`
- `test/dpi_engines_test.dart`: `7d454f869231fd72f16806d7b768c5eac81484da3ee6a900582194ef8877fe2d`
- `KING_VPN_SESSION061.patch`: `28a9b176d1cefb9b7cde6ecfe025a0b3b9d09e2f4e3f9d0624b3663b49d674fc`

## Status

`SOURCE_COMMITTED / CI_PENDING_EXACT_HEAD / LOCAL_DART_UNAVAILABLE / PYTHON_SUITE_TIMEOUT / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / XRAY_IN_PROGRESS / MAIN_UNTOUCHED`
