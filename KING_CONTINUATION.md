## Session 106 — Classify Xray state-query outcomes

- Branch: `feat/xray-query-outcome-breakdown-20270102`; parent HEAD: `cbeb62f3ff7cf2dcb3a98f7a551a0f407e2a0f26`.
- Extend the immutable runtime snapshot with separate timeout, execution-failure, admission-rejection and still-pending query outcome counts; retain the existing total unknown-result field.
- Derive pending from the request/result counters with saturating arithmetic and a zero floor so concurrent snapshots never publish negative pending counts.
- Repair the duplicate local variable in the JVM query-failure contract and assert completed failures are classified rather than left pending.
- Preserve all existing native calls, protocols, recovery paths, TUN ownership and fail-closed behavior.
- Exact-commit CI/device/network verification remains pending; no passing result is claimed.

### First next action
Continue Xray lifecycle/recovery implementation from this exact branch head.

