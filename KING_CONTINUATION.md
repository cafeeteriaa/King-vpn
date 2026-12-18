# KING VPN — Continuation Point

- Repository: `cafeeteriaa/King-vpn`
- Branch: `dev/xray-completion-20261218`
- Recorded branch head: `7bd4b4a566b1791ab44b22683a5b612f0653ee50`
Code under CI validation: `cf526402e5aec2ddefd072612535337cce53e`
- PR: #155, Draft, unmerged
- Main branch: unchanged
- Current core: Xray only
- Current focus: Xray Packages 1–4 completion; resource/lifecycle hardening has advanced Package 4 but does not complete it.

## Immediate next actions

1. Read current statuses for Xray Plugin Import Regression #102/#103 and King VPN Android CI #10022. Xray Native Android Build #64 has passed.
2. Fix any failing test/build without deleting or weakening existing capabilities; rerun the full Python suite and Android build.
3. Continue the Xray Package 4 audit for lifecycle/recovery, resource cleanup, network transitions, and device-test prerequisites.
4. Complete remaining Package 1–3 audits before declaring Xray Package 4 closed.
5. Do not start Package 5 as a completion phase until Package 4 is complete; current tests are regression checks for the changes already made.
6. Do not start sing-box or any later core before Xray's seven packages and CORE AUDIT are complete.

## Latest evidence\n\n- Full Python regression: 513 tests, 0 failures, 3 skipped on code commit `fa5c9b79b0c297f6154c306b3ac93cd10f537ec9` (165.765s).\n- Source ZIP SHA-256: `b6c27b0d2e76c191ecf5063b0e1171241f460ad6dbc0d832bd5f4d05add3a8c3`; artifact ID `17200846548`.\n- Xray Native Android Build #64: SUCCESS on `cf526402e5aec2ddefd072612535337cce53e56e`.\n\n## Outstanding validation

- `NEEDS_DEVICE_TEST`: Android runtime, TUN lifecycle/release, process crash/restart.
- `NEEDS_NETWORK_TEST`: DNS/IP leak, real-network failover, Wi-Fi/cellular transitions.
- `PENDING`: production live-throughput measurement and evidence-backed selection integration.


## Session 42 — Xray evidence-store durability follow-up (2026-12-19)

- Current branch head: `d5be45f4f491718dd3c342ee6fb482e6fe674136`.
- PR #155 remains Draft / unmerged; `main` unchanged.
- Implemented: `KingEvidenceRepository.save()` now delegates replacement to the shared `KingAtomicFile.replace(tmp, file)` path instead of deleting the previous evidence file before attempting the rename.
- Added a storage contract guard that rejects regression to delete-then-rename replacement.
- Code commit: `1b353deb9c32ea6718039f41840b9a6de35ee853`.
- Test commit / current head: `d5be45f4f491718dd3c342ee6fb482e6fe674136`.
- Exact-head CI: Xray Plugin Import Regression #197 IN_PROGRESS; Xray Native Android Build #129 IN_PROGRESS; King VPN Android CI #10087 PENDING at last inspection. Do not claim these runs passed.
- Prior exact commit `21fb44b2b67d68797bd62c8a4172babc4f4f9fc9`: Plugin Import Regression #196 SUCCESS and Native Android Build #128 SUCCESS. Android CI #10086 was still in progress at last inspection; its in-progress Leaf/sing-box build stages are not evidence for the newer code.
- Package 4 remains IN_PROGRESS. Package 5–7 and Xray CORE AUDIT remain open. Device and live-network checks remain `NEEDS_DEVICE_TEST` / `NEEDS_NETWORK_TEST`.
- Next: inspect exact-head CI #197/#129/#10087; fix any reproducible failure; continue Package 4 persistence/recovery and lifecycle audit. Do not start sing-box.
