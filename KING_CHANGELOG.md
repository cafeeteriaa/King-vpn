# KING VPN — Changelog

## 2026-12-18 — Xray resource/lifecycle continuation

- Hardened process CPU tick parsing against signed-long overflow.
- Preserved the last valid CPU sampling baseline across duplicate and backward timestamps.
- Added single-owner shadow-run lifecycle management with failover cancellation and terminal outcomes for native-start and probe failures.
- Added process thread, file-descriptor, and socket-descriptor telemetry alongside CPU and RSS.
- Added app-private storage total/free telemetry through Android StatFs.
- Made procfs FD sampling resilient to descriptors closing between list and readlink.
- Replaced wall-clock deadlines with monotonic elapsed time in Xray service retries/startup and Xray adapter stop/backoff paths.
- Isolated Android Os.readlink usage in a dedicated Android-only reader and added it to the Android source-copy closure.
- Expanded targeted CI and enabled the full Python regression suite.

All changes are additive. No existing engine, protocol, configuration field, adapter, or user-facing capability was intentionally removed or disabled. The main branch was not changed; work remains on the Xray development branch and PR #155 remains Draft.


## 2026-12-19 — Xray evidence persistence hardening

- Changed `KingEvidenceRepository.save()` to use the shared `KingAtomicFile.replace(tmp, file)` replacement path, avoiding unconditional deletion of the previous evidence snapshot before the new file is moved into place.
- Added a storage contract regression guard against reverting to delete-then-rename persistence.
- Commits: `1b353deb` (implementation), `d5be45f4` (test guard).
- Exact-head regression/native CI runs are pending; no test pass is claimed for this change yet.


## 2026-12-19 — Xray HTTPUpgrade fixture correction validated

- Removed a redundant `Host` entry from the valid HTTPUpgrade fixture; retained the dedicated `host` field and all negative validator coverage.
- Commit: `0419f89da993cc5d72bacd4f336861ade3c8e596`.
- Exact-head Android CI, Xray Native Android Build and Xray Plugin Import Regression all passed. See Session 066 in `KING_CONTINUATION.md` for artifact IDs, checksums and test counts.
- No production capability was removed, weakened or disabled. No main merge.

## 2026-12-19 — Xray resource provenance and recovery regressions

- Added online/offline/personal source-kind provenance to unified run identity and resource records, including multi-origin merging and legacy-cache recovery.
- Staged resource-pool cache restoration before applying records, classified unrecognized resource kinds explicitly as `unknown`, and surfaced corrupt-cache errors instead of silently ignoring them.
- Allowed explicitly invalid capability evidence to reject a temporarily failed resource without changing transient-failure behavior.
- Reconciled persisted exhausted recovery entries only against registry terminal/selectable/unknown outcomes; exhausted entries are not retried or probed.
- Divided the existing transport connect-time budget across resolved addresses to preserve fallback attempts under the same overall timeout.
- Updated Java/Python regression fixtures and contract checks; no production engine, adapter, protocol, scanner, capability, or execution path was removed or disabled.
- Local Flutter/Android/device/network validation and final package closure remain outstanding; see `KING_TEST_REPORT.md` and `KING_REMAINING_TASKS.md`.
- Source commit `0df719b` was pushed to `fluffy-sniffle`; Draft PR #169 targets `dev/xray-completion-20261218`.

## 2026-12-24 — Live Xray selection and concurrency fix

- Wired `KingSelectionOwner` into `KingVpnService` additively. Start-payload and persisted backups are ingested into the resource registry; malformed payloads are refused without mutation.
- Preserved the legacy live order: the selection gate remains opt-in/off and only changes behavior when explicitly enabled.
- Added Android build-copy closure for the owner, registry, evidence, pipeline, gate, verifier and all transitive Java classes.
- Fixed Xray start/stop serialization to wait for the complete start call, eliminating stop-before-start-return cancellation races.
- Full suite passed: 554 tests, 0 failures, 3 skipped; all 28 Xray-focused tests passed.
