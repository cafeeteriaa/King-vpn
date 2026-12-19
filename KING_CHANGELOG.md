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
