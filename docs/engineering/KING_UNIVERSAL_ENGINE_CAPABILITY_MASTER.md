# KING VPN — Universal Engine Capability Master Register

> **Readiness snapshot 2026-11-29:** This is a capability backlog and acceptance contract, not an implementation checklist. The adapter catalog currently has 11 descriptors and only Xray is integrated/selectable. Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG remain scaffold-only/adapter-required; OpenConnect is adapter-required; nthLink is provider-managed; Shroudly/ByeDPI/PowerTunnel are local transports. The 13 Net Melli entries are internal capabilities, not independent engines. `KingLegacyEngineCapabilityMap` is a migration/compatibility index, not 15 runtime owners. KING AI is separate and paused; `ai_repair_optimization` is not an active autonomous agent. No capability is production-verified by its registry entry alone.

Status: **architecture backlog and acceptance contract**  
Owner: `KingUniversalEngine` (`king_universal`)  
Canonical implementation branch: `feat/king-universal-engine-runtime-v3-20261128`

This document is the durable reference for capabilities discovered during the architecture, threat-boundary, human-safety, Android-lifecycle, operational and quality reviews. It is not a claim that every item is implemented. The Dart registry is the machine-readable index; this document records the design constraints, exclusions and verification expectations.

## Non-negotiable architecture

- Exactly one top-level connection lifecycle owner: `KingUniversalEngine`.
- Protocol cores and transport implementations are adapters behind that owner; they must not create competing VPN services, TUN owners, schedulers or failover state machines.
- Separate control plane (policy, selection, configuration, trust and orchestration) from data plane (packet forwarding, TUN and native core).
- All asynchronous work is generation-fenced, cancellable, bounded and coordinated by the shared scheduler.
- A registry entry is not an implementation. Readiness values mean:
  - `foundation`: a foundational contract or partial code exists; production behavior still needs evidence.
  - `adapter_required`: native/platform adapter and integration tests remain necessary.
  - `research_only`: design/research backlog; do not expose as an operational feature.
- No capability may weaken fail-closed routing, privacy, user consent or compatibility guarantees.

## Capability families

### 1. Connection and network intelligence
Connection orchestration, network identity, independent domestic/global route classification, carrier-aware routing, multi-target quorum probes, IPv4/IPv6 path selection, NAT classification, captive portal detection, PMTU, route recovery, network-change epochs, blocking-pattern correlation, confidence-aware protocol detection and environment simulation.

### 2. Protocol and transport intelligence
Xray remains the integrated core. sing-box, WireGuard, AmneziaWG, Shadowsocks, Hysteria 2 and OpenConnect remain adapter-gated until real runtime integration and validation. Transport contracts cover TCP, UDP, QUIC, MASQUE, TLS fingerprint selection, ECH, SNI/ALPN, CDN endpoint evidence, supported DPI strategies, congestion and fallback behavior. Unsupported packet injection or transformations must remain disabled rather than simulated.

### 3. DNS, routing and traffic quality
DoH/DoT/DoQ adapters, resolver health and failover, DNS leak policy, split routing, per-app routing, authenticated LAN proxy sharing, HTTP proxy bridging, QoS, tunnel byte accounting, measured throughput, RTT, jitter, loss and anti-flap ranking. DNS success, ping, handshake or config parsing alone never prove a working tunnel.

### 4. Continuity and recovery
Evidence-qualified standby configuration pool, safe handover where the core supports it, restart fallback otherwise, post-switch traffic validation, rollback, session-intent preservation, bounded crash recovery, self-healing, safe disconnect and emergency connectivity policy. A standby configuration is not a second warm tunnel.

### 5. Trust boundaries and adversarial security

The production server-link parser now applies a parser-scoped bounded preflight before protocol decoding. Only VMess, VLESS, Trojan and Shadowsocks links pass this import boundary because those are the four formats currently accepted by the parser. VMess receives bounded envelope/control-character checks before base64/JSON decoding; its decoded endpoint still has to pass the existing host and port validation. Other URI formats remain adapter-gated and are not accidentally advertised as importable. Rejected links are dropped without logging their raw content or credentials.
Threat modeling; exit-server trust assessment; malicious server detection; trust revocation; untrusted-config sandboxing; parser hardening/fuzzing; import permission firewall; secret redaction; authenticated local IPC; source-poisoning detection; server quarantine; open-proxy abuse prevention; LAN access control; profile isolation; owner/admin/user authorization; signed remote revocation policy; update integrity and Android lockdown coordination.

### 6. Privacy and user safety
Active-probe risk assessment, traffic-fingerprint compatibility assessment, privacy control center, explicit consent telemetry, data minimization, retention controls, safe diagnostics export, connection explanations, expert override audit and user-controlled failure policy. VPN use does not guarantee anonymity and does not hide all metadata from the exit operator.

### 7. Android and device compatibility
Capability negotiation, VpnService lifecycle, permission revocation, onRevoke, reboot, foreground-service constraints, Doze, OEM background restrictions, Always-on/Lockdown coordination, work-profile and multi-user boundaries, profile migration and backward compatibility.

### 8. Resource and operational intelligence
Shared worker/memory budgets, battery and thermal awareness, metered-data and roaming-cost guards, bounded background cadence, offline resource freshness, crash-safe state recovery, configuration transactions and policy decision audit. Every connected/background probe fan-out is capped by the same live device budget, and optional standby source refresh, discovery and rechecks are paused when the budget disallows background work; untested queue batches are restored rather than discarded; national mode's preferred concurrency is a ceiling, not an override. Metered background scanning is off by default and requires an explicit persisted user opt-in, which never overrides thermal, battery or critical-heap safety. If Android cannot provide a fresh network-type snapshot, the app treats the connection as metered until telemetry succeeds.

### 9. Supply chain and release integrity
SBOM/dependency and license inventory, vulnerability review, source provenance, signed artifacts, reproducible-build checks, canary rollout, release-health gates and rollback criteria.

### 10. Verification and quality engineering
Property-based lifecycle invariants, parser fuzzing, differential core tests, network fault injection, repeatable environment simulation, leak tests, device/OEM matrix, regression gates and failure-mode risk matrix (severity × likelihood × detectability).

## Explicit non-goals / anti-features

Do not add these merely to make the feature count larger:
- Multiple independent VPN engines or competing TUN/lifecycle owners.
- Parallel warm tunnels presented as seamless handover when unsupported by the active core.
- Unbounded scanning, duplicate probes or background activity that ignores battery, thermal and metered-network budgets.
- Executing imported configuration content or granting permissions implicitly.
- Public unauthenticated proxy sharing.
- Hidden/invasive telemetry or collection of credentials and browsing contents.
- Automatic multi-hop as a blanket security improvement.
- Unsupported raw packet injection, fake MASQUE/ECH/QUIC support, or UI-only protocol adapters.
- Claims of guaranteed anonymity, zero crashes, no leaks, seamless switching or sub-10-second connection without matching evidence.

## Minimum acceptance evidence

A capability cannot be marked operational until it has:
1. A concrete owner and lifecycle/scheduler contract under the universal engine.
2. Defined preconditions, failure behavior, cancellation and rollback semantics.
3. Unit tests for deterministic policy and edge cases.
4. Integration tests for the actual adapter/platform path.
5. Security and regression review, including abuse and privacy implications.
6. Runtime evidence appropriate to the claim; tunnel features require real traffic through the active TUN/core, and leak claims require independent IPv4, IPv6 and DNS checks.
7. Device/network coverage where Android, OEM, carrier or radio behavior matters.

## Initial FMEA priorities

| Failure mode | Impact | Required mitigation and proof |
|---|---|---|
| VPN service revoked or killed | Traffic may escape or connectivity may be lost | Android lifecycle handling, lockdown coordination, revoke/crash tests |
| IPv6 route omitted | IPv6 leak outside tunnel | Atomic dual-stack policy, external IPv6 leak test |
| Malicious imported profile | Secret theft, unsafe routing or parser crash | Sandboxed strict parser, permission firewall, fuzzing |
| Compromised feed/server | Traffic interception or metadata exposure | Provenance, trust scoring, quarantine and revocation |
| Stale async callback | Wrong server/state replaces current connection | Generation and network-epoch fencing, race tests |
| Scanner overload | Battery drain, thermal throttling or OOM | Shared budgets, cancellation, soak and fault tests |
| False-positive speed switch | Connection instability | Fresh multi-sample evidence, anti-flap and rollback |
| Update/supply-chain compromise | Persistent code compromise | Signed provenance, SBOM, reproducible-build and rollback gates |
| Unauthenticated LAN proxy | Unauthorized relay/abuse | Explicit opt-in, client authentication, scope and rate limits |
| Diagnostics leak secrets | Credential disclosure | Redaction tests and user-controlled export |

## Foundational policy code added in the current development pass

The shared part `lib/king_security_intelligence.dart` is wired into the main library and currently provides:

- `KingUntrustedConfigGuard`: bounded URI/text preflight, explicit URI scheme allowlist, control/NUL and line-size checks. This is not a replacement for protocol-specific parsers or native sandboxing.
- `KingSecretRedactor`: local redaction for URI credentials, common key/value secrets and PEM private-key blocks. The existing `redactSensitiveDiagnostic` path used by the error journal and repair diagnostics was also strengthened for PEM blocks and generic URI credentials.
- `KingServerTrustLedger` plus `KingServerTrustRepository`: repeated-failure quarantine, explicit revocation/restoration, bounded versioned persistence and serialized flushes through the app preferences store. Server identifiers are SHA-256 digests, not raw links. Corrupt/unreadable state is fail-closed for automatic server ranking and is never overwritten by a partial empty ledger. The existing preferences store uses XOR obfuscation, not encryption; this ledger contains digests and policy metadata, not credentials. It is not fed by a verified reputation service.
- `KingAtomicConfigStore`: in-memory revision-fenced staging/validation/commit/rollback primitive. Durable storage migration and integration with live profile writes remain outstanding.
- `KingFailureModeRisk`: severity × likelihood × detectability score for FMEA prioritization.
- `KingResourceBudget`: bounded policy calculation for thermal, battery, memory and metered-network constraints. The Android `resourceSnapshot` channel now supplies battery percentage, thermal restriction and metered-network state; Flutter validates and feeds those values into the shared scanner worker budget at startup and on app resume. This is a single point-in-time snapshot, not a continuous Android network/thermal event stream.

Regression tests are present in `test/king_security_intelligence_test.dart` and `test/self_repair_policy_test.dart`. The complete Flutter test suite passed in run #5672 on commit `655eda7961ef42029e90f85958889d288415d9df`; later commits still require their own CI confirmation. See `CONTINUATION.md` for current run status.

## Current implementation truth

The current branch already contains a capability registry and single-engine lifecycle foundation. This change adds the newly discovered capability identifiers to that registry and expands its registry test. The additional identifiers are **catalogued requirements**, not proof of implementation. Native integrations, Android behavior, production leak protection and real-device validation must be tracked separately.



## Durable trust policy integration pass

The trust repository is now owned lazily by `KingUniversalEngine`. The live `_connectLoop` server ordering path calls `rankTrustedServers` before attempting automatic candidates. Revoked or quarantined candidates are excluded; personal Cloudflare servers and explicitly pinned/favourite servers retain their existing user-choice override. Trust identity is hashed before persistence. Repository writes are serialized, flushed and read back from the atomically replaced XOR-obfuscated preferences file before success is reported. A corrupt or structurally invalid ledger disables automatic candidates rather than silently trusting them, and the corrupt bytes are not overwritten by subsequent mutation attempts. The live connection loop now records a server failure only after the active tunnel's real-traffic probe and same-server variant ladder fail; it records success only after tunnel traffic is confirmed. Permission, core-start and platform/TUN failures do not count as server failures.

Coverage added:
- Repository reload preserves quarantine, revocation and explicit restoration.
- Corrupt state is detected, reported unhealthy, and not overwritten.
- Universal-engine ranking excludes quarantined/revoked candidates while preserving explicit personal/favourite choices.

Remaining limitations:
- The preferences implementation's XOR transform is obfuscation, not cryptographic at-rest protection.
- No external reputation feed or server behavior classifier currently supplies trust decisions.
- Only the connection loop's verified tunnel success/failure paths currently feed the ledger; additional adapter-specific telemetry sources still need explicit evidence contracts.
- Android secure storage migration, corruption recovery UX and on-device lifecycle testing remain open.


## Unified resource policy integration

The Universal Engine now exposes the single resource-policy entry point, and its worker ceiling delegates to `KingResourceBudget`. CPU and memory ceilings are consistent across callers; low battery, thermal restriction and metered-network policy can reduce workers to one, with an explicit user override for metered scans. Current scanner worker selection consumes the most recently fetched Android snapshot. Background-only execution without a recent Flutter lifecycle refresh, continuous thermal changes while the app remains backgrounded, and an explicit persisted metered-scan consent control remain open. These controls are policy inputs, not a claim that device telemetry is already active.


## Unified route strategy and former-engine capability preservation

The new `KingUnifiedRouteStrategyEngine` is a deterministic policy bridge
between the independent Global Speed and Net Melli scanners, KEF evidence,
shared resource budget, network-generation fence and zero-leak gate.
It does not own a TUN, connection lifecycle or scanner worker pool.

The 15 former engine responsibilities are preserved in
`KingLegacyEngineCapabilityMap` and validated against the canonical
`KingCapabilityRegistry`. They are capability bundles under the single
`KingUniversalEngine`, not reintroduced as independent engines.

Additional adaptive-performance capability identifiers now include
congestion control, packet pacing, bufferbloat detection, operator-specific
performance learning and IPv4/IPv6 path optimization. Additional zero-leak
identifiers cover tunnel-route enforcement, DNS and IPv6 leak guards,
network-change leak revalidation and secure DNS control. Entries marked
`adapter_required` are architecture commitments only until their runtime
adapters and integration tests exist.

KURSE permits bounded diagnostic rediscovery after a route is unavailable or
when route quorum is not yet established. It blocks connection attempts unless
the selected route has a reachable quorum, the current generation is valid,
and the zero-leak gate is ready. Tunnel health requires at least two
independent tunnel-verified endpoint samples on that same route.

The new planning API and capability mapping have focused unit tests authored.
They must be marked TESTED only after the matching CI run completes. Live
scanner-to-KEF adapters, Smart Pilot runtime consumption, Android device
testing and external leak verification remain open.


## Live endpoint evidence and global route ranking

Smart Pilot now preserves per-target TLS observations for all five domestic
and five global probe destinations. Each endpoint has a stable source identity
and its actual sample time/result. IPv6 enrichment preserves this list, and
`refreshPilotNetworkEvidence` sends it to the universal engine's KEF
ingestion API. Aggregate counters alone cannot satisfy KEF quorum. These
observations prove physical-route TLS reachability only, never VPN tunnel
traffic; KURSE therefore remains diagnostic and blocks connection until a
fresh zero-leak/TUN attestation exists.

The trusted connection candidate ordering now accepts a route policy:
Global Speed uses its own RTT/throughput/loss/jitter comparator, while Net
Melli keeps its adaptive reliability comparator. Both run after the same
trust/quarantine gate and retain unknown/stale entries as fallback options.
