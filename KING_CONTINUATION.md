## Session 103 — Publish caller-visible Xray state-query evidence

- Branch: `feat/xray-native-query-recovery-evidence-20270101`; parent HEAD: `e083e858ebf270c248e4115afd94fb8d1fcb1f8d`.
- Add saturating counters for successful running/stopped state-query observations; coalesced callers are counted individually, while timeouts, admission rejections and exceptions remain unknown rather than being misreported as stopped.
- Expose both counters in the immutable runtime snapshot and cover initial, running/stopped and failed-query behavior in the JVM and Python source contracts.
- Add the branch to the Android, Xray native and Xray plugin regression workflow filters; existing runtime, protocol, retry, recovery and TUN ownership paths remain unchanged.
- Exact-commit CI and device/network verification are pending; no passing result is claimed.

### First next action
Continue Xray recovery and native lifecycle implementation from this exact branch head after the new state-query evidence contract runs.

