# KING VPN — Xray Config Forgery Session 056

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Starting HEAD: `5cb0bd6bcf2b51fe0d939d5b4614b841faeebac8`
Scope: fix the exact-head CI regression in explicit rollback fingerprint test. Xray only.

## Root cause
The rollback API parses and normalizes both JSON snapshots with `roundTrip` before calculating the current-config fingerprint. The test supplied compact JSON but computed its expected fingerprint from the unnormalized compact string. That is a test-contract mismatch: whitespace/indentation is normalized by rollback before the stale-source comparison.

## Change
- Keep the production rollback semantics unchanged.
- Update the test to calculate the expected fingerprint from the same normalized snapshot used by rollback.
- Keep the compact JSON input in the test, so the case explicitly verifies formatting-independent rollback fingerprint usage.
- No production capability was removed, disabled, or weakened.

## Test evidence
- Latest exact-head CI before this fix: run #9816, commit `5cb0bd6bcf2b51fe0d939d5b4614b841faeebac8`.
- 633 tests passed; one failed: `KingConfigRuntimeTransaction sanitizes secrets from explicit rollback callback errors`, expected `ROLLBACK_FAILED`, actual `STALE_SOURCE`.
- Flutter analyze completed earlier in that workflow; the unit-test job failed on the fingerprint expectation.
- Local Dart/Flutter test execution unavailable in this environment.
- A fresh CI run on the new commit is required to verify the correction.

## Three reviews
1. Technical: expected fingerprint now follows the rollback API's normalize-then-fingerprint sequence.
2. Security: no rollback guard, fingerprint comparison, callback ordering, or redaction behavior was weakened.
3. Regression: compact JSON remains the input; the test now reaches the intended throwing callback and checks `ROLLBACK_FAILED` plus redaction.

## Blockers / audit
- Device/TUN, native Xray parse, live DNS/IP-leak and real traffic remain UNVERIFIED.
- No APK release verification claimed.
- Xray remains IN PROGRESS; no later core started; main untouched.
