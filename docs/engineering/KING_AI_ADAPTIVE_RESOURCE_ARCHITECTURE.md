# KING AI — Adaptive device-resource architecture

## Decision

KING AI has no hard-coded device RAM tiers and no maximum supported RAM value.
The runtime reads current operating-system measurements and re-evaluates
resource headroom. New devices with larger memory capacities do not require a
core rewrite merely because their RAM is larger.

This is a forward-compatible architecture target, not a claim that every
platform adapter or model size is already implemented.

## Shared core and platform adapters

The intelligence, task planning, project analysis, coding workflow, model
registry, evidence ledger and repair policies must remain platform-neutral.
Each host supplies a resource adapter for physical/available memory, storage,
thermal pressure, CPU/GPU/NPU capabilities, ABI and platform lifecycle.

Initial adapter in this stage:
- Android: native ActivityManager, StatFs, PowerManager and Build ABI snapshot
  exposed through the king/ai_device Flutter method channel.

Future adapters:
- iOS/iPadOS: ProcessInfo, thermal state and app-container capacity, subject
  to Apple's lifecycle and memory-pressure rules.
- Windows: GlobalMemoryStatusEx, storage-volume capacity, processor and
  available accelerator capabilities.
- macOS/Linux: host memory, filesystem and accelerator adapters.

## Dynamic resource policy

- No RAM tier table and no maximum RAM constant.
- Use current available memory, not just installed/physical RAM.
- Preserve model-manifest compatibility requirements. A model's validated
  minimum is a model safety constraint, not a device-wide RAM cap.
- Pause local inference during OS low-memory state, insufficient available
  memory or severe thermal pressure.
- Compute storage reserve from actual volume capacity: max(768 MiB,
  approximately 1/12 of total storage). Model installation is admitted only
  when the complete model size fits after that reserve.
- Never delete user files to make room. Only future explicit cache/model
  lifecycle policies may remove KING AI-owned, reproducible files.
- Re-check resources immediately before download and immediately before model
  load; measurements from app startup are not trusted as permanent.
- Background workers must not silently download large models.
- Active KING VPN connection/recovery always outranks AI work.

## Model scaling and intelligence growth

More resources permit larger compatible models, longer contexts, larger
workspace budgets and more parallel logical review tasks. They do not by
themselves improve reasoning quality. Model selection requires pinned
artifacts, verified licenses, SHA-256, runtime compatibility, measured peak
memory, latency, thermal and quality evaluations.

The current Qwen2.5-Coder 1.5B Q4_K_M model remains the only installed-model
baseline in this branch. Its existing manifest requirements are not weakened
by this change. A smaller fallback model for devices below that manifest's
requirements must be separately vetted and pinned before it can be enabled.

## Security and fleet learning

Device diagnostics leaving the device must be opt-in/owner-authorized,
redacted and limited to evidence needed to reproduce a fault. Credentials,
tokens, private configurations, IPs and user content must not be uploaded.
Device reports are untrusted input. A single rare report may open an
investigation, but must not directly rewrite production code or publish a
release. A confirmed defect becomes a deterministic regression test.

The repair pipeline proposes changes on a development branch, runs CI,
security and regression review, and keeps release publication behind owner
approval. No direct main write, auto-merge or silent device update.

## Current implementation truth

- IMPLEMENTED IN SOURCE: Android runtime snapshot for physical/available RAM,
  internal storage, low-memory flag, thermal status, processor count and ABIs.
- IMPLEMENTED IN SOURCE: dynamic storage reserve and admission checks before
  model download; runtime memory/thermal checks before model loading.
- ADDED TESTS: policy tests for RAM values above 128 GiB, dynamic storage
  reserve, low-memory state, insufficient headroom and thermal pressure.
- NOT YET VERIFIED: Dart tests, Dart analysis, Android compilation, APK build
  or physical-device measurements; exact-head CI and device tests are pending.
- NOT IMPLEMENTED YET: iOS, Windows, macOS and Linux resource adapters,
  alternative model manifests and model-quality benchmarks.