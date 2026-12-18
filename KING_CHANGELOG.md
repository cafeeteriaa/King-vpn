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
