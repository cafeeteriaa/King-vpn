# KING VPN — Session 059: Strict STUN/NAT Evidence Parsing

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Code commit: `8256143c788fe85314992dbb74fb64d2eae8e895`
Baseline: `baf5822cf6fc37bb9f2e936ef97bcacff9fbf0ec`
Scope: shared network diagnostics used by the current Xray workstream; no later VPN core work started.

## KING-OODA / RCA

The RFC 5389 Binding Response parser previously bounded the declared message end with the smaller of the received datagram length and the declared message length. A truncated datagram could therefore be parsed as if it were complete. Address extraction only handled IPv4, and MAPPED-ADDRESS and XOR-MAPPED-ADDRESS were not retained independently.

## Implementation

- Requires a complete UDP STUN message: declared message length must be 4-byte aligned and exactly match the datagram payload length.
- Validates every attribute header, padded attribute boundary, reserved address byte, address family, and exact address attribute length.
- Supports IPv4 and IPv6 MAPPED-ADDRESS / XOR-MAPPED-ADDRESS.
- Uses the RFC 5389 magic-cookie and transaction-ID mask for IPv6 XOR address decoding.
- Prefers XOR-MAPPED-ADDRESS when present; retains MAPPED-ADDRESS as compatibility fallback.
- Preserves the existing transaction-ID and success-response checks, probe timeout and socket cleanup behavior.
- Adds four regression tests: IPv6 XOR mapping, MAPPED-ADDRESS fallback, truncated/overlong/misaligned message lengths, and invalid address-family/truncated attribute padding.
- No protocol/core capability was removed, disabled, or downgraded. No traffic impersonation, certificate forgery, or remote-identity spoofing is implemented by this change.

## Triple review

1. Technical: strict datagram length, aligned attribute parsing, padded-boundary checks, IPv4/IPv6 address decoding, and XOR-vs-plain mapping precedence.
2. Security: malformed/truncated responses fail closed; transaction-ID and magic-cookie validation retained; unknown optional attributes are skipped only when structurally complete.
3. Regression: existing IPv4 XOR response behavior and all other phase adapters remain unchanged; MAPPED fallback and IPv6 are additive.

## Verification

- Added 4 Dart tests; the file contains 22 tests after the change.
- Dart/Flutter tests and analyzer have NOT been executed locally in this environment.
- Exact-HEAD GitHub Actions push run #9841 (ID `49595423213`) and PR run #9842 (ID `49595437133`) were pending at report creation. No CI pass is claimed.
- Prior PR run #9840 was still in progress for parent commit `bd4f21e0`; it is not evidence for the final commit.
- No live STUN network probe, Android device/TUN, DNS/IP leak, native Xray parse, real traffic, or CPU/RAM measurement is claimed.

## Delivery SHA-256

- `lib/king_unified_phase_adapters.dart`: `3aa9edc914b4fc199b0900cb657cb2c7dc2dbc4e5fc152187733c3d25c86fb5a`
- `test/king_unified_phase_adapters_test.dart`: `ced0e6e91d7156ee6302f655133974d0fb02841437a799b4fa1196576088e5b0`
- `KING_VPN_SESSION059.patch`: `3e0e426fd7ce00c2da9b1851804278aef49bdb58da9a39139f93765b5d317747`

## Status

`SOURCE_COMMITTED / CI_PENDING_EXACT_HEAD / DART_TESTS_NOT_RUN / LIVE_NETWORK_AND_DEVICE_UNVERIFIED / XRAY_WORKSTREAM_ONLY / MAIN_UNTOUCHED`
