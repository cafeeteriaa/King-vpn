# KING VPN — Xray Config Forgery Session 053

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Base for this package: `216c48b4e738bf118745d66a99a4369089b90797`
Source commit: `1a86c0616857ef3a8f59656b7d9f79cf2f2a51c2`

## Scope
Xray Config Forgery / CIDR paging validation and truthful capability-state reporting. The Session 052 ALPN evidence hardening remains included.

## CI failure and root cause
- Baseline run #9794 on parent `a6e3a337a5bc5497cfbb925e6d1b09cd524c1e0e` reported 630 passed and 1 failed.
- Failing test: `strict unsigned decimal grammar covers CIDR, pagination and fragment fields`.
- Actual failing input: `ipRangeCursor: ' 1'`; expected `INVALID`, actual `NOT_APPLIED`.
- Root cause: the requested-capability inventory and initial IP Range status considered only non-empty `ipRanges`. A malformed standalone paging cursor therefore disappeared from the report even though its parsed offset was invalid.

## Implementation
- Added `ipRangePagingRequested` to recognize explicit cursor/offset/limit controls independently of the CIDR list.
- Included paging-only requests in `requestedKeys`.
- A malformed paging-only request now reports `INVALID`; a valid paging-only request without any CIDR range reports `UNSUPPORTED` with an explicit reason rather than silently disappearing.
- Existing range generation, page sizing, endpoint mutation, and all prior behavior remain intact.

## Tests
- Existing strict-decimal test covers malformed standalone cursor and other signed/whitespace/fractional values.
- Added regression coverage for malformed cursor-only `INVALID` and valid cursor-only/no-range `UNSUPPORTED`.
- Session 052 ALPN tests cover exact case preservation, exact duplicate rejection, case-distinct identifiers and malformed token rejection.
- Matching CI for this new head is pending; no test result is claimed yet.

## Three reviews
1. Technical: request detection now includes the paging controls that determine whether the CIDR page can be materialized.
2. Security: malformed cursor values fail closed before any partial endpoint mutation.
3. Regression: default offset/limit values do not create false requests; valid paging controls without CIDR data are not misreported as applied.

## Unverified / blocked
- Python, Dart/Flutter and Android build results for this exact head are pending CI.
- Android device/TUN, native Xray runtime parsing, packet capture, DNS/IP leak and live-network compatibility remain UNVERIFIED.
- No later VPN core has been started. Xray remains IN PROGRESS; main remains untouched.
