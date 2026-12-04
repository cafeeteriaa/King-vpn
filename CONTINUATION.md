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
