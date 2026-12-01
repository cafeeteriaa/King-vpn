# KING VPN continuation checkpoint

Updated: 2026-12-01

## Repository and branch state

- Repository: `cafeeteriaa/King-vpn`
- Fix branch: `fix/unique-ci-run-concurrency-20261201`
- Development base at implementation time: `feat/king-unbounded-discovery-20261201`
- Implementation commit: `23444b59bcb1b1644071a6c4f09a1f6a0102db84`
- Implementation parent SHA: `8ee12bec0a1295d33fc0370023465db9c6d5c9f7`
- Related development PR: [#121](https://github.com/cafeeteriaa/King-vpn/pull/121), Draft, open, not merged
- `main` at inspection: `f493e03851a9078999ffcbbc7da5f61859099ff2`; no changes made to main

## Change in this checkpoint

- Changed workflow concurrency group from the shared branch/ref group to a unique `github.run_id` + `github.run_attempt` group.
- Kept `cancel-in-progress: false`.
- Added `test/test_ci_workflow_policy.py` to guard the unique group and non-cancelling policy.
- Corrected the guard's regex escaping before opening a PR; the final test source uses Python whitespace escapes rather than matching literal backslashes.
- This is a CI-safety change only. No VPN runtime behavior, IP Clean sources, address ranges, ports, scanner cursors, or capabilities were removed or narrowed.

## CI evidence observed before this change

- Run [6680](https://github.com/cafeeteriaa/King-vpn/actions/runs/46597902392), commit `c501c95b513bcb35bf594d1f039d491f0091eeef`: in progress at inspection.
- Run [6684](https://github.com/cafeeteriaa/King-vpn/actions/runs/46598621082), commit `8ee12bec0a1295d33fc0370023465db9c6d5c9f7`: pending at inspection.
- Run [6678](https://github.com/cafeeteriaa/King-vpn/actions/runs/46596953180), commit `c80ea070da913f97955046d3b29a1b3031f37a77`: completed with failure. Source guards, `flutter analyze lib/`, and ARM64 APK build passed, but Flutter unit tests failed to compile the existing `test/king_auto_switch_test.dart` because it imports four absent files: `lib/king_auto_switch.dart`, `lib/king_engine_sources.dart`, `lib/king_network_engines.dart`, and `lib/king_proxy_sources.dart`. The test file also exists on `main`; it was not deleted or skipped.
- Run [6679](https://github.com/cafeeteriaa/King-vpn/actions/runs/46597839513) was observed as cancelled. No run was cancelled by this work.

## Validation

- Local isolated Python unittest using the final guard source and the updated workflow concurrency stanza: 1 test passed.
- The guard and workflow change have not yet been validated by GitHub Actions.
- No local Flutter/Dart test or Android build is claimed for this checkpoint.

## Open issues

1. Reconcile the stale `king_auto_switch_test.dart` with the current engine architecture or restore the actual modules it expects. Do not silence the failure by excluding the test.
2. Run the new PR workflow and verify that each workflow run/attempt receives an independent concurrency group.
3. Physical-device, Iranian-carrier, real TUN traffic, DNS-leak, IPv4/IPv6, failover, CPU, and battery verification remain outstanding.

## First next action

Inspect the CI run triggered by this fix PR. If the Python guard passes, address the stale Dart test imports against the current engine source before treating the full Flutter suite as green.
