# KING AI — Free-only multi-agent coordinator

## Owner policy: zero inference spend

- Paid requests, paid fallbacks, auto-top-up, credit purchases and billing-enabled routes are forbidden.
- Explicit allowlist: local Ollama, Groq free tier, Cloudflare Workers AI free allowance, and OpenRouter free models only.
- Gemini is excluded from the architecture and provider allowlist.
- Unknown provider, model price, quota metadata, or billing mode fails closed. Quota exhaustion pauses cloud inference; it never triggers a paid fallback.
- Free API quotas can change or disappear. The coordinator must re-check current account quota before every cloud call.
- Only local Ollama transport is implemented here. Cloud providers are catalogued as not_connected, not falsely marked operational.

## Existing components preserved

This package complements existing lib/king_local_ai.dart, lib/king_ai_autonomy_policy.dart, tools/repair_orchestrator.py and tools/patch_gate.py. It does not replace the Flutter local model, secure storage, owner authentication, or isolated repair pipeline.

## Implemented in this change

- Python standard-library package at tools/king_ai_dev.
- SQLite durable queue with WAL, dependency-aware claims, leases, bounded retries, event records and restart persistence.
- Deterministic research → architecture → implementation → tests → security → regression → integration workflow.
- Free-only provider policy and fail-closed routing decisions.
- Loopback-only Ollama adapter; no cloud requests are made by this package.
- Agent path scope excludes native Android, dependency manifests, workflows, traversal and unknown roots.
- Owner-approval classification for patch apply, dependencies, native VPN, security policy, release, merge and main writes.
- Three distinct review roles with unique reviewer identities, concrete evidence and unanimous approval.
- CLI commands: providers, plan and status.

## Not connected / not claimed

Groq, Cloudflare and OpenRouter keys/adapters are not connected in this commit. No remote agent process, always-on VPS, 24/7 execution, device lab or GitHub webhook is activated by adding this package. The coordinator persists and dispatches tasks; autonomous role workers and isolated workspaces still need integration. No patch is automatically applied, dependency changed, release published or PR merged. CI, Flutter tests, APK build and real-device validation are separate evidence gates.

## Local smoke test

    python3 -m unittest test.test_king_ai_dev_coordinator -v
    python3 -m tools.king_ai_dev.cli providers
    python3 -m tools.king_ai_dev.cli --db .king_ai/queue.sqlite3 plan --id vpn-audit-001 --title "VPN core audit" --request "Audit VPN core"
    python3 -m tools.king_ai_dev.cli --db .king_ai/queue.sqlite3 status

## Connection steps

1. Install Ollama on an always-on PC/server and pull a code-capable open model. Keep port 11434 on loopback/private authenticated network; never expose it publicly.
2. If cloud inference is desired, create free-tier keys for Groq and/or Cloudflare and add their adapters in a later change. Store keys in OS secret storage or CI secrets, never in chat, source, task payloads or logs.
3. For OpenRouter, permit only model IDs explicitly marked free; reject every other model ID at runtime. Do not add credits or enable auto top-up.
4. Connect GitHub with least privilege for the development branch and PR/check metadata. Keep main write, merge, release and workflow-secret permissions disabled.
5. Attach a persistent Linux runner for scheduled workers. GitHub Actions and Android background scheduling do not guarantee continuous 24/7 execution.
6. Connect physical Android devices only when real VPN traffic, DNS, IPv4/IPv6, process-death and ISP-specific tests are ready.

Never send API keys or account passwords in ChatGPT messages.
