## Session 109 — Xray native state-query launch accounting

- Branch: `feat/xray-native-query-launch-accounting-20270102`; parent HEAD: `0d203758185bb2951a95f63c0513dae4f25b7f62`.
- Add a dedicated saturating counter for native state-query task launch attempts, distinct from public state-query callers and coalesced callers.
- Capture the new counter under the query metrics lock and expose it in the immutable runtime snapshot.
- Extend JVM initial-state and failed-query contracts and the Python snapshot schema contract.
- Preserve query admission, coalescing, deadline, unknown-state and recovery semantics.

### First next action
Continue Xray lifecycle/recovery work from this exact branch head.

