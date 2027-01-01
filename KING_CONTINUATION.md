## Session 105 — Expose unresolved Xray state-query evidence

- Branch: `feat/xray-query-unknown-outcome-20270102`; parent HEAD: `1aaa7380ec4cfc86de6d8ac317148539915d2d43`.
- Add a derived unknown-result count to the immutable runtime snapshot for public state-query requests without completed running/stopped evidence, including timeout, admission rejection and native failure paths.
- Use saturating aggregation and clamp transient concurrent snapshots to zero rather than publishing negative unknown counts.
- Extend JVM and Python contracts; preserve all native execution, protocol, lifecycle, recovery and TUN ownership behavior.
- Exact-commit CI/device/network verification remains pending; no passing result is claimed.

### First next action
Continue Xray recovery and lifecycle implementation from this exact branch head.

