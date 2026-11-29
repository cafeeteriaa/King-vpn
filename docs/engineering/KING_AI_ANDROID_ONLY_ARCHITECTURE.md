# KING AI — Android-only architecture (8 GB RAM, 5–10 GB free storage)

## Product constraint

KING AI runs and is operated from the Android phone only. No desktop, laptop,
VPS, remote runner, or Ollama daemon is required for the phone runtime.
Inference spend is strictly zero: paid requests, paid fallback, credits,
auto-top-up and billing-enabled routes are forbidden. Gemini is excluded.

## Existing local model — keep as the baseline

The current branch already contains a working implementation path in
`lib/king_local_ai.dart` using `local_inference_flutter` and llama.cpp:

- Model: Qwen2.5-Coder-1.5B-Instruct, GGUF Q4_K_M.
- Pinned model file size: 1,117,320,768 bytes (about 1.04 GiB / 1.12 GB decimal).
- SHA-256 is pinned and checked before the model is trusted.
- The model is downloaded separately from the APK and stored in app-private storage.
- Device support is checked before load. Current model metadata requires at
  least 5,000 MB physical RAM, 1,800 MB available memory and 1,800 MB free disk.
- Native generation is serialized to avoid two simultaneous generations
  competing for RAM and the single llama.cpp engine.

For an 8 GB RAM phone with 5–10 GB free storage, retain this 1.5B Q4_K_M model
as the default. Do not automatically download a 3B/7B model: additional model
weights, KV cache, Android processes and thermal throttling need a measured
device benchmark first. Keep a conservative context/token budget and unload the
model when memory pressure or Android lifecycle requires it. Do not weaken the
existing checksum, ABI, memory or storage gates.

## Runtime topology

```text
Android UI / owner console
        |
        v
Dart KING AI Coordinator
  | task journal / dependency DAG / bounded retries
  | permission gate / owner approval / evidence ledger
  | one inference mutex (one generation at a time)
  |
  +--> Local Agent: llama.cpp + Qwen2.5-Coder 1.5B Q4_K_M
  |      research synthesis, planning, code proposal, review prompts
  |
  +--> Optional Free Cloud Adapter (OFF by default)
  |      Groq Free OR Cloudflare Workers AI Free OR OpenRouter Free
  |      only after the owner explicitly configures a key and quota
  |
  +--> Android WorkManager: best-effort periodic read-only research
  |      no promise of exact timing or 24/7 execution
  |
  +--> GitHub HTTPS API: owner token in Android secure storage
         development branch / PR / CI evidence only; never auto-merge
```

All agent roles are logical, permission-scoped tasks coordinated on the phone.
The local model is one engine, not multiple parallel model processes. Roles
must run sequentially through a shared generation lock to protect RAM, battery
and thermals. A three-perspective review using the same model is not falsely
described as three independent AI agents; true independent review requires
separately connected providers and must still remain free-only.

## Optional cloud calls — phone only

Cloud inference is optional, not a prerequisite for KING AI to function.
The phone calls a provider HTTPS API directly only after explicit owner setup.
Keys are stored with Android Keystore-backed FlutterSecureStorage and are
redacted from prompts, logs, task records and PR text. Keys must never be
embedded in source or APK assets. Because client-side secrets can be extracted
from a compromised/rooted device, cloud adapters must warn the owner and
support immediate key deletion/rotation.

Before every cloud request, require:
- provider and exact model are on the allowlist;
- provider reports the selected model as free;
- declared model price is exactly zero and quota is available;
- no billing-enabled route, credits or paid fallback is configured;
- unknown price/quota/status means reject and pause, not guess.

If a provider changes its free policy or the quota is exhausted, disable that
route. Continue locally where possible. No automatic provider substitution.

## Android background and battery behavior

- Foreground use is the reliable mode for code generation and long tasks.
- WorkManager may run short, deferrable research/maintenance tasks under
  Android battery/network constraints; periodic work is not an exact timer.
- Do not keep a permanent CPU wake lock or run continuous scanning for AI.
- Do not load/download the 1.1 GB model from a background worker. Background
  tasks may use only an already installed, hash-verified model, and should
  defer if available memory is below the model threshold.
- Pause on low battery, thermal throttling, metered-data restrictions, VPN
  connection-critical activity, or Android memory pressure.
- The WorkManager isolate reads a durable VPN-priority latch before research,
  model loading, CI repair, and draft-proposal creation. A missing/unreadable
  latch fails closed; VPN state changes are synchronously flushed to app-private
  storage. If persisting the pause fails, scheduled AI jobs are cancelled.
- The latch is set before a real VPN core start and remains set through
  reconnect/failover. It is cleared only after the native service reports a
  disconnected state; an uncertain/stale CONNECTED state keeps AI paused.
- A user force-stop, OEM battery manager, Doze or reboot can interrupt work.
  Never claim guaranteed 24/7 operation on an ordinary Android phone.

## Owner safety and delivery

- Ordinary users can chat; source changes require repository-owner identity
  and a fresh owner authorization for the exact operation.
- Agents produce proposed diffs in allowed paths. They cannot change their
  own permissions, secrets, signing, native VPN service, Android permissions,
  dependencies, Gradle, or CI workflows.
- No direct main writes, auto-merge, silent APK install or release publishing.
- Every change needs automated tests, security review, regression review,
  exact-commit CI evidence and human approval.
- KING VPN remains the first engineering priority; AI background work yields
  CPU, memory, network and battery to active VPN connectivity.

## Acceptance tests before calling this production-ready

1. Cold download resume and SHA-256 verification on the target phone.
2. Model load with measured peak RSS/PSS and available-memory headroom.
3. Persian chat and coding prompts with latency/token-rate measurements.
4. Long generation thermal/battery test and Android low-memory recovery.
5. Screen-off, Doze, reboot, force-stop and OEM battery restriction tests.
6. Verify all generations serialize; no duplicate native engine or OOM.
7. Verify cloud routes reject unknown/paid models, zero quota, missing price,
   Gemini, billing mode, and attempted paid fallback.
8. Verify API keys never appear in logs, prompts, crash reports or Git diffs.
9. Verify owner approval, PR-only behavior and no merge/main/release action.

## Current truth

The Qwen2.5-Coder 1.5B Android inference path already exists in the branch.
This document fixes the target architecture and operating policy; it does not
claim that the new coordinator is already wired into the Flutter screens,
that cloud adapters are connected, or that the phone has passed real-device
performance/thermal tests.
