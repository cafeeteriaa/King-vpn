# KING VPN Config Forgery — Session 047

## Scope
Xray full-configuration routing validation only. No engine/core switch and no existing feature removal.

## Changes
- Tightened logical routing-rule validation in `lib/config_forgery_engine.dart`.
- A rule with `type: logical` now requires an explicit `operator` of `and` or `or`, and a non-empty `rules` list.
- An `operator` is rejected on non-logical rules rather than being silently accepted as an irrelevant extension.
- Unknown unrelated extension fields remain loss-preserved by the existing JSON round-trip path.

## Regression coverage
Added malformed cases for:
- logical rule with an empty child list;
- logical rule missing its operator;
- field rule carrying a logical operator.
Existing malformed operator and nested-selector tests remain.

## Evidence and status
- Source commit: `dacec81c7526034b60caaa1721a27a39c95a88f3`
- Test commit: `937902fbc414ecb9da0a95b37a119ca544e0497b`
- Automated workflow: not yet returned for the test commit at report creation.
- Local Dart/Flutter execution: not performed in this environment.
- Android build, device/TUN, DNS-leak and live-network/DPI verification: not performed.
- Therefore this change is source/test authored, not declared runtime-verified.

## Required review gates
- KING-OODA / KIL / KILL / LOOP: scoped to validation integrity and atomic config preservation.
- RCA / RECOVER / VERIFY / GUARD / NO-REPEAT: regression cases added; execution evidence pending.
- PRIORITY / MEMORY / RESOURCE: Xray Config Forgery remains current scope; no next core started.
- SELFTEST / DELIVERY: pending CI and full test execution.
- TRIPLE-REVIEW / FINAL-AUDIT: pending automated and runtime evidence.

## Remaining
Run the repository CI against the new head, inspect failures, then continue with the next verified gap in Xray config composition. No claim is made that the overall Config Forgery engine or the 190-component inventory is complete.
