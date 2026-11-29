# KING AI — Free-only coordinator policy

KING AI is operated from Android only. The local runtime is the existing
Flutter llama.cpp implementation in `lib/king_local_ai.dart`; this repository
side Python package is tooling for planning/review and is not an Android daemon.

## Zero-cost rule

- Paid requests, paid fallbacks, credits, auto-top-up and billing-enabled
  routes are forbidden.
- Gemini is explicitly excluded.
- Explicit allowlist: Android llama.cpp local inference, Groq Free,
  Cloudflare Workers AI Free allowance, and explicitly free OpenRouter models.
- Unknown provider, model price, quota metadata, or billing mode fails closed.
- Free API quotas can change or disappear. Quota exhaustion pauses cloud
  inference; it never triggers a paid fallback.
- Only Android local inference is available without external credentials.
  Cloud providers remain not_connected until their Android HTTPS adapters,
  secure key storage, quota checks and tests are implemented.

## Existing components preserved

This coordinator complements `lib/king_local_ai.dart`,
`lib/king_ai_autonomy_policy.dart`, `tools/repair_orchestrator.py` and
`tools/patch_gate.py`. It does not replace the Flutter local model,
secure storage, owner authentication, or isolated repair pipeline.

## Implemented in the repository-side coordinator

- Python standard-library package at `tools/king_ai_dev`.
- SQLite dependency-aware queue, leases, bounded retries and event records.
- Deterministic research → architecture → implementation → tests → security
  → regression → integration workflow.
- Free-only provider policy and fail-closed model price gate.
- Owner-approval classification and three-role review gate.
- This package is not executable as the Android app runtime and does not
  provide a persistent Android worker by itself.

## Android runtime constraints

See `KING_AI_ANDROID_ONLY_ARCHITECTURE.md` for the target phone architecture,
model budget, battery constraints, secure provider setup and acceptance tests.
No Ollama daemon, desktop or VPS is required or assumed.

## Not connected / not claimed

Groq, Cloudflare and OpenRouter Android adapters are not connected in this
commit. No 24/7 operation, remote agent, device-lab test, APK build or
production readiness is claimed. No patch is automatically applied, no
dependency changed, no release published and no PR merged.

Never send API keys or account passwords in ChatGPT messages.
