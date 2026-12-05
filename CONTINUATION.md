# KING VPN continuation checkpoint

Updated: 2026-12-04

## Repository
- Repository: cafeeteriaa/King-vpn
- Fix branch: fix/dpi-chain-test-contracts-20261204
- Base branch: feat/king-unified-network-engine-20261202
- Original base SHA before edits: d992d412f7a9fed49d3e5fa268969df4e3777070
- Immediately previous branch HEAD before this checkpoint commit: 59ec51692da61e36dc7d01b9995b97f8b95721e3
- The previous commit's parent was verified from the branch API before this write.
- Runtime bridge base HEAD observed: 20f72d7d39824de336768f8c37030a8dfeda6629
- main HEAD observed: f493e03851a9078999ffcbbc7da5f61859099ff2
- No main changes or merges.

## Changes
- Corrected a test to read KingDpiRunResult.failureReason (the production result exposes failureReason, not reason).
- Corrected unified recovery phase expectation: successful tunnel traffic with missing optional native DPI adapters is PARTIAL, not COMPLETED; added assertion that transformationsComplete is false.
- No production code, protocol support, scanner sources, IP ranges, ports, cursors, or IP Clean/NAT capabilities were removed or restricted.

## CI evidence
- PR #136 exact head d992d412f7a9fed49d3e5fa268969df4e3777070 had failed run #8583: https://github.com/cafeeteriaa/King-vpn/actions/runs/47283759734
- Python source guards: 331 passed.
- Native source build steps for AmneziaWG, Leaf, sing-box libbox and Xray libv2ray passed.
- Flutter tests failed at:
  - test/king_dpi_chain_test.dart:546: KingDpiRunResult has failureReason, not reason.
  - test/king_unified_phase_adapters_test.dart:214: expected COMPLETED although implementation correctly returns PARTIAL when optional requested transforms have no adapters.
- flutter analyze step passed on that run.
- ARM64 APK build and artifact upload steps passed, but the workflow conclusion is FAILURE because unit tests failed. Do not represent that APK as a passing release.
- This fix branch's tests and analyzer have not yet run; no exact-head run was returned for the latest branch commit at checkpoint time.

## Open issues
1. Run exact-head Python guards, Flutter tests, flutter analyze and Android build for this fix.
2. Keep the own Android VPN service disabled until real device lifecycle and TUN tests prove it safe (kOwnVpnService currently false).
3. Confirm each registered adapter's real data plane, socket protection, descriptor ownership and stop/restart behavior; a successful native library build is not device verification.
4. Real Iranian carrier, domestic/global reachability, DNS leak, IPv4/IPv6, failover, CPU and battery tests remain outstanding.
5. The seven-core bridge branch has no CONTINUATION.md at the root.

## First next action
Inspect the exact-head CI for this fix branch. Repair any actual test/build failure without suppressing tests or changing truthful PARTIAL semantics.


## Update 2026-12-05 — Leaf .conf diagnostics
- Fix branch: fix/leaf-conf-invalid-entry-diagnostics-20261205
- Starting HEAD / parent checked before edit: 85f00d55255d6adaa1c1a29f07929f730a1f4c02
- Exact-head workflow lookup for that starting SHA returned no runs; the new fix branch had no active build before the edit.
- Inspected failed run #8584 (https://github.com/cafeeteriaa/King-vpn/actions/runs/47287356141). Its unit-test failure is in test/king_core_config_validation_test.dart: the malformed Leaf proxy fixture expected leaf_invalid_proxy_entries:1 but got leaf_proxy_entries_missing.
- Root cause in lib/king_core_config_validation.dart: the missing-entry guard treated validProxyCount == 0 as an empty section even when invalidProxyCount > 0, masking the specific malformed-entry diagnostic.
- Changed the guard to consider the section empty only when validProxyCount + invalidProxyCount == 0. Existing invalid-entry accounting now returns leaf_invalid_proxy_entries:N.
- Exact production diff committed as 18147397755dc73721233b3db25b51b6c90418c4.
- No test was suppressed; no sources, ranges, ports, cursors, or IP Clean/NAT behavior changed.
- Local Flutter/Dart tests were not run in this environment. Exact-head CI lookup for the new commit returned no runs at checkpoint time.

## Open issues
1. Run targeted Leaf config-validation tests, full Flutter tests, flutter analyze and ARM64 build on the new exact commit.
2. The prior failing workflow did build and upload an APK despite unit-test failure; that artifact is not a passing release and must not be presented as one.
3. Device-level validation of all seven runtime adapters, TUN FD ownership, protect() coverage, Android service lifecycle, real Iranian carrier reachability, DNS, IPv4/IPv6, failover, CPU and battery remains outstanding.
4. A root CONTINUATION.md is not present on the seven-core runtime bridge branch; its latest SHA and native integration claims need a separate direct audit.

## First next action
Create a draft PR for this isolated Leaf diagnostic fix and inspect its exact-head CI. Do not make another commit on the branch while its build is active.
