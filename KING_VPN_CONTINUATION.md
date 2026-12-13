# KING VPN — Continuation

Updated: 2026-12-13
Branch: fix/transport-probe-budget-evidence-20261213
Parent SHA: d87b52fcc653a0c3b11ff4af3fe9f07f46f02a5a
HEAD SHA: this checkpoint commit; resolve from the branch tip.

## Changes
- Transport probe records aggregate-budget exhaustion even if a prior DNS address already produced a TCP success. Timeout at the shared deadline and exhaustion before remaining addresses both produce explicit evidence.
- The fake address-pinned TCP adapter now honors its global `tcpFails` switch. The prior CI failure showed the test double ignored this switch, causing a false VERIFIED result; production TCP status logic was not weakened.

## Evidence and validation
- Inspected PR #149 head `d87b52fcc653a0c3b11ff4af3fe9f07f46f02a5a` and failed CI run #9549.
- Run #9549: 554 Flutter tests passed, 2 failed; exact failures were aggregate-budget finding absent and the fake address-pinned TCP test double returning success despite `tcpFails=true`.
- `flutter analyze`: succeeded on run #9549.
- ARM64 APK build and artifact upload succeeded on run #9549, but the workflow conclusion was FAILURE because tests failed. No APK is approved.
- This checkpoint has not yet been run through CI. No local Flutter tests are claimed.

## Open issues
- Await CI for this branch; verify both targeted regressions, full Flutter suite, analyze and ARM64 build.
- Transport probe observations are process-originated and do not prove VPN TUN traversal.
- Dart → Android service → Xray native end-to-end execution and real Iranian carrier testing remain unverified.

## First next action
Inspect the first Actions run for this branch. Fix only failures reproduced in that run, then update this file with the exact resulting SHA and CI URL/status.
