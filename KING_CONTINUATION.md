## Session 107 — Add Xray state-query outcome integrity total

- Branch: `feat/xray-query-outcome-integrity-20270102`; parent HEAD: `26ff0bd5c5f150b28e1a4c3b4b15f144ba69e017`.
- Publish a saturating total of successful plus unresolved public state-query observations, with an explicit saturation flag.
- Preserve the existing detailed timeout/failure/admission/pending breakdown and the total unknown counter.
- Extend JVM and Python contracts to verify the outcome total accounts for every public request after a completed failure.
- Preserve existing protocol, native execution, lifecycle, recovery and TUN ownership behavior.
- Exact-commit CI/device/network verification remains pending; no passing result is claimed.

### First next action
Continue Xray recovery and lifecycle implementation from this exact branch head.

