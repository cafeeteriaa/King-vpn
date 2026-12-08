# KING VPN — Traffic Transformation / Config Forgery (Session 035)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Scope
Make the shared Xray compatibility pipeline report unhandled profile capabilities honestly rather than silently returning APPLIED when a caller supplies unknown top-level profile keys.

## Changes
1. `lib/king_transport_compatibility_pipeline.dart`
   - Added an explicit root-key allowlist for this bridge: `transport`, `tls`, `dns`, and `routing`.
   - Any unknown/non-string top-level key now returns `UNSUPPORTED` at the schema stage before JSON normalization, merging, or candidate mutation.
   - The result preserves the original config and equal baseline/result hashes; `runtimeVerified` remains false.
   - Existing nested extension fields inside the supported sections are not removed by this check and continue through the existing JSON-safe merge path.
   - Commit: `a2548e398030ec3a3affa320b2402353656b76bb`
   - Blob after read-back: `7644b0576d4d8a46af5e20cd83d95e904563ae38`
2. `test/king_transport_compatibility_pipeline_test.dart`
   - Added a regression case combining a supported transport patch with an unknown `clientHelloRewrite` key.
   - Asserts `UNSUPPORTED`, unchanged source config, schema-stage status, equal hashes, no runtime verification, and the unknown key in the reason.
   - Commit: `8fbeecbc0aaef1c5ef52bca5e91ed0ff2e2ed4a7`
   - Blob after read-back: `b0ab3f2e7d0841100417c6b352bb806c44aec686`

## Verification
- Both changed files were fetched again from `main`; the new guard and regression test are present.
- GitHub Actions run `48013172312` was pending when checked; the job list had not yet been published.
- Dart/Flutter tests, static analysis, Android build, native-core runtime, device/TUN, packet capture, DNS/IP leak and live-network tests are not claimed as passed.

## Scope and limits
This prevents silent capability omission; it does not itself implement ClientHello rewriting, packet-level fragmentation, native TCP/IP controls or a filtering-bypass guarantee. No 100% success or historical-version parity claim is made. The 190/79/5 inventory remains a separate exact-list reconciliation and implementation task; this session does not mark those items complete.

## Status
`UNKNOWN_PROFILE_KEYS_EXPLICITLY_UNSUPPORTED / NESTED_EXTENSION_PRESERVATION_UNCHANGED / REGRESSION_ADDED / SOURCE_READBACK_VERIFIED / CI_PENDING / ENGINE_NOT_COMPLETE`
