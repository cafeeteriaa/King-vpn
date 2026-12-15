# KING VPN — Xray Config Forgery Session 052

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Base HEAD: `a6e3a337a5bc5497cfbb925e6d1b09cd524c1e0e`
Scope: Xray ALPN evidence integrity; no later VPN core work started.

## Change
- Preserve the exact ALPN protocol identifier returned by a completed TLS negotiation.
- Remove implicit trim/lowercase normalization from the discovery registry.
- Accept case-sensitive token identifiers using the existing conservative token alphabet; reject empty, whitespace-padded, comma-joined, control-character, non-ASCII and duplicate exact identifiers.
- Preserve the existing 255-character ceiling and all existing lowercase built-in ALPN values.
- Keep discovery in-memory and additive; no existing ALPN inventory or strategy is removed.

## Tests added
- Positive: case-preserving custom token registration.
- Positive: case-distinct token IDs remain distinct.
- Negative: empty, leading/trailing whitespace, comma-joined, newline, tab and non-ASCII values.
- Python source guard checks the no-normalization invariant.
- The Dart runtime test is placed last in its test group so its process-scoped discovery fixture cannot affect preceding matrix tests.

## Verification
- Static source review: completed for the edited validator and test insertion.
- Python/Dart/Flutter tests: NOT RUN in this editing environment.
- CI for parent HEAD `a6e3a337a5bc5497cfbb925e6d1b09cd524c1e0e` was in progress at run #9794; it does not cover this change.
- A new branch-push CI run is required for this exact commit.
- Android device/TUN, native Xray parsing, packet capture, DNS/IP leak and live-network compatibility remain UNVERIFIED.

## Triple review
1. Technical: exact-token preservation and exact-value deduplication are consistent with opaque, case-sensitive ALPN identifiers.
2. Security: malformed whitespace/control/non-ASCII/comma forms fail closed; no new network side effects or persistence added.
3. Regression: existing `h2` and `http/1.1` tokens retain their values; existing discovery and matrix traversal APIs remain unchanged.

## Status
Xray remains IN PROGRESS. This change improves ALPN discovery input integrity only; it does not claim traffic transformation success, DPI outcome, or runtime verification.
