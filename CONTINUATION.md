# KING VPN continuation checkpoint

Updated: 2026-12-01

## Repository and branch state

- Repository: `cafeeteriaa/King-vpn`
- Fix branch: `fix/remove-duplicate-nat-ultra-tail-20261201`
- Development base: `feat/king-unbounded-discovery-20261201`
- Parent SHA before this change: `a764b45c14587b564722a5842d26d4ca9bae8676`
- Related development PR: [#121](https://github.com/cafeeteriaa/King-vpn/pull/121), Draft, open, not merged
- `main` at inspection: `f493e03851a9078999ffcbbc7da5f61859099ff2`; no changes made to main

## Change

- Removed the repeated tail of `lib/nat_ultra.dart` beginning at the second `int natSafeVariant(int v)` declaration.
- The removed block was compared byte-for-byte with the earlier block and was exactly identical: 1454 lines.
- File line count changed from 5270 to 3817.
- The existing `test_nat_engine_tail_is_not_duplicated` guard already checks the duplicated top-level declarations; no test was weakened or removed.
- No unique scanner, NAT, IP Clean, DNS, transport, port, range, cursor, or VPN capability was removed.

## CI evidence

- PR [#122](https://github.com/cafeeteriaa/King-vpn/pull/122) run [6685](https://github.com/cafeeteriaa/King-vpn/actions/runs/46599014380) failed in the Python source-guard step. The exact failing assertion was `test_nat_engine_tail_is_not_duplicated`: `int natSafeVariant(int v)` occurred twice.
- Run [6678](https://github.com/cafeeteriaa/King-vpn/actions/runs/46596953180) on an earlier head failed during Flutter test compilation because `test/king_auto_switch_test.dart` imports four absent files: `lib/king_auto_switch.dart`, `lib/king_engine_sources.dart`, `lib/king_network_engines.dart`, and `lib/king_proxy_sources.dart`. `flutter analyze lib/` and ARM64 APK build succeeded in that run, but its overall conclusion remained failure.
- No GitHub Actions run has yet validated this duplicate-removal commit.
- No device, carrier, TUN traffic, DNS-leak, IPv4/IPv6, failover, CPU, or battery test is claimed.

## Open issues

1. Reconcile the stale `king_auto_switch_test.dart` with the current engine architecture or restore the actual modules it expects. Do not exclude the test to hide the failure.
2. Run CI for this fix and verify the existing duplicate-tail source guard passes.
3. Continue physical-device and Iranian-carrier validation; these cannot be established by source guards or an APK build.

## First next action

Inspect the CI run for this fix PR. If the duplicate-tail guard passes, address the stale Dart test imports without suppressing the test suite.
