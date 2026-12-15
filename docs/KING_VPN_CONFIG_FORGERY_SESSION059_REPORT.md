# KING VPN — Session 059: Strict STUN/NAT Evidence Parsing

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Code HEAD: `f0ef0ebcaaeb3b166b9789235b8148dcf9174c44`
Baseline: `baf5822cf6fc37bb9f2e936ef97bcacff9fbf0ec`
Scope: shared network diagnostics supporting the current Xray workstream; no later VPN core work started.

## KING-OODA / RCA

The RFC 5389 Binding Response parser previously clamped the declared message end to the received datagram length. A truncated datagram could therefore be treated as a complete response. Address extraction only handled IPv4, and MAPPED-ADDRESS and XOR-MAPPED-ADDRESS were not retained independently. A syntactically successful response with no mapping attribute could also produce an empty result object.

## Implementation

- Requires a complete UDP STUN message: declared message length must be 4-byte aligned and exactly match the datagram payload length.
- Validates every attribute header, padded attribute boundary, reserved address byte, address family, and exact address attribute length.
- Supports IPv4 and IPv6 MAPPED-ADDRESS / XOR-MAPPED-ADDRESS.
- Uses the RFC 5389 magic-cookie and transaction-ID mask for IPv6 XOR address decoding.
- Prefers XOR-MAPPED-ADDRESS when present; retains MAPPED-ADDRESS as compatibility fallback.
- Rejects successful responses that contain no usable mapped-address evidence.
- Preserves the existing transaction-ID and success-response checks, probe timeout and socket cleanup behavior.
- Adds five regression tests: IPv6 XOR mapping, MAPPED-ADDRESS fallback, truncated/overlong/misaligned message lengths, invalid address-family/truncated attribute padding, and success response without mapping evidence.
- No protocol/core capability was removed, disabled, or downgraded. No traffic impersonation, certificate forgery, or remote-identity spoofing is implemented by this change.

## Triple review

1. Technical: strict datagram length, aligned attribute parsing, padded-boundary checks, IPv4/IPv6 address decoding, and XOR-vs-plain mapping precedence.
2. Security: malformed/truncated responses fail closed; transaction-ID and magic-cookie validation retained; unknown optional attributes are skipped only when structurally complete; no mapping proof means no accepted result.
3. Regression: existing IPv4 XOR response behavior and all other phase adapters remain unchanged; MAPPED fallback and IPv6 are additive.

## Verification

- Added 5 Dart regression tests; the file contains 23 tests after the change.
- Dart/Flutter tests and analyzer have NOT been executed locally in this environment.
- Exact-HEAD CI run IDs are being refreshed after the final code commit; no CI pass is claimed until the final code HEAD has a completed green run.
- No live STUN network probe, Android device/TUN, DNS/IP leak, native Xray parse, real traffic, or CPU/RAM measurement is claimed.

## Delivery SHA-256

- `lib/king_unified_phase_adapters.dart`: `61cdfc4f612fb327ecddce81f3bc30bcd04f22f07d09c2c441d2279f3de8dbfe`
- `test/king_unified_phase_adapters_test.dart`: `ba264d905d70745a513ca3e1a9b738ab24984b535560a371812a5ae17b23743d`
- `KING_VPN_SESSION059.patch`: `3a251e10a0564773de3da6621cbf8ee90fd2a437c85f9fa596fa8c6d5b1d2438`

## Status

`SOURCE_COMMITTED / CI_PENDING_EXACT_HEAD / DART_TESTS_NOT_RUN / LIVE_NETWORK_AND_DEVICE_UNVERIFIED / XRAY_WORKSTREAM_ONLY / MAIN_UNTOUCHED`
