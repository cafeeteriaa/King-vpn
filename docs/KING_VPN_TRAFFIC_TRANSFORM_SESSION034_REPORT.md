# KING VPN — Traffic Transformation / Config Forgery (Session 034)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Scope
Harden the active Xray configuration-composition pipeline against malformed transformation profiles without deleting valid profile fields or modifying the source configuration on rejection.

## Changes
1. `lib/king_transport_compatibility_pipeline.dart`
   - The complete transformation profile is JSON-encoded and decoded before any merge begins.
   - Cyclic values, non-JSON objects, unsupported nested values and non-string nested map keys are rejected at the schema stage.
   - The normalized JSON profile is the only object used by transport, TLS, DNS and routing merge stages.
   - Failure returns the original configuration, equal baseline/result hashes, `INVALID`, and `runtimeVerified: false`.
   - Existing transport selection, TLS validation, DNS validation, routing merge, inactive transport preservation, and serialization behavior remain in place.
   - Commit: `652cf26734723027f5f8eb12f4578936f7ebd3ae`
   - Blob after read-back: `e2cdfc92131597761430c0571ce22e930aef6d8e`
2. `test/king_transport_compatibility_pipeline_test.dart`
   - Added a cyclic nested profile regression test.
   - Added a non-JSON object regression test.
   - Both assert atomic rejection, original-config preservation, schema-stage failure, equal hashes, and no runtime verification.
   - Commit: `af7a633258443900f302ea755a67d6ef1aa1f526`
   - Blob after read-back: `d57db0a9030d7fe806e8fd49400140a880035d9c`

## Source read-back
- Pipeline restored to 373 lines with the full composition body present.
- Exactly four normalized profile field reads are used for transport/TLS/DNS/routing.
- No raw `profile[...]` reads remain in the composition path.
- Both new tests are present in the committed test file.
- An intermediate edit attempt briefly removed the run body; the immediately following restoration commit reconstructed the complete body from its parent revision before adding the profile normalization. The final main-branch read-back confirms the body is present. The intermediate commit is part of history and is not represented as a valid state.

## Verification
- GitHub Actions run `48012809411` was pending at report time; jobs had not yet been published.
- A separate earlier CI run `48011490470` was still progressing through Flutter setup; it is not evidence that these new tests passed.
- No local Dart/Flutter test, analyzer, Android build, native-core runtime, device/TUN, packet-capture, DNS/IP-leak or live-network test is claimed as passed.

## Scope and completion
This is a robustness fix in configuration composition. It does not implement application identity impersonation, covert packet manipulation, or universal censorship bypass. No 100% bypass or historical parity claim is made. The 190/79/5 inventory remains a separate reconciliation task; this session does not count inventory rows as completed engines.

## Status
`PROFILE_JSON_PREFLIGHT_ADDED / CYCLIC_AND_NON_JSON_REGRESSION_TESTS_ADDED / SOURCE_READBACK_VERIFIED / CI_PENDING / DART_RUNTIME_UNVERIFIED / ENGINE_NOT_COMPLETE`
