# KING VPN — Remaining Tasks

## Xray — current priority

### Package 1 — Core & Runtime
- Finish runtime/lifecycle audit against the actual Android app build.
- Verify all start/stop/restart/shutdown and native exit/error paths.
- Run device lifecycle and process-crash recovery tests.

### Package 2 — Engines & Adapters
- Complete production wiring audit for the Xray adapter, unified engine, capability registry, and central execution/resource manager.
- `KingSelectionOwner` and run-bound live measurement are not yet production decision paths; keep the selection gate non-decision-changing until evidence and compatibility are proven.
- Preserve source-kind metadata (online/offline/personal) before ingesting resources into a registry; do not misclassify imported resources.

### Package 3 — Protocols & Capabilities
- Complete protocol/transport/TLS/DNS/routing capability inventory against the actual Xray version.
- Verify lossless import/export/parse/normalize/round-trip behavior for all supported and unknown fields.
- Reconcile capability registry states with executable paths and negative tests.

### Package 4 — Management, Resources & Recovery
- Implemented in this continuation: monotonic CPU sampling; RSS/thread/FD/socket/app-storage diagnostics; shadow-run owner lifecycle; monotonic retry/startup deadlines.
- Still required: device-level resource pressure observation, repeated failover/stop stress, TUN orphan/release verification, crash recovery, Wi-Fi/cellular transitions, and resource cleanup under real Android lifecycle.
- Add production live measurement only with an explicitly approved endpoint/traffic budget; do not silently add external test traffic.

### Package 5 — Testing & Bug Fixing
- Full Python regression and current Android CI are running against the corrected head.
- After completion, fix every reproducible failure and rerun affected tests plus the full suite.
- Add device/network evidence for all tests that cannot be represented by JVM/source contracts.

### Package 6 — Triple Review
- Technical review: PENDING.
- Security review: PENDING.
- Regression/compatibility review: PENDING.

### Package 7 — Final Audit & Delivery
- Final audit, source ZIP, patch, checksums, and signed-off delivery remain PENDING until Packages 1–6 are complete.

## Core order

Do not start sing-box until Xray has completed all seven packages and its CORE AUDIT. Subsequent cores remain in the mandated order.
