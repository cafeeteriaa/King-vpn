# KING VPN DPI / Transport Research Roadmap

Date: 2026-12-02
Branch: `feat/king-config-forgery-stack-20261201`
PR: #125 (Draft)

## Purpose

This document records the requested transport and circumvention capabilities without claiming that a name in a menu or registry is an implemented runtime feature. KING VPN must preserve existing Xray/VPN behavior and use explicit capability states backed by the selected core, platform APIs, and tests.

## Existing foundations confirmed in the current branch

- Xray strategy matrix and capability assessment: `KingDpiIntelligenceEngine` in `lib/nat_ultra.dart`.
- TLS/fragment strategy application: `KingFragmentEngine` and `KingTrafficTransformationEngine`.
- Xray fragment configuration is applied through `_natFrag`; it requires TLS/REALITY, a compatible outbound, and an available dialerProxy slot. Existing dialerProxy chains are not overwritten.
- TCP socket options already include TCP Fast Open, no-delay, keep-alive and `tcpMaxSeg` (MSS). MSS is not packet segmentation and must never be reported as such.
- Android currently passes the TUN file descriptor directly to `V2rayCoreManager.startCore`; the app does not own the native packet loop.
- `KingVpnService` already has a watchdog and backup-server failover path. This is a foundation for a more explicit gateway health/ranking policy, not proof of multi-gateway rotation quality.
- The current plugin exposes aggregate traffic statistics; these do not prove a specific TLS fingerprint, handshake, or per-outbound DPI result.

## Capability decisions

The terms below are retained as requested feature identifiers. These decisions do not remove existing VPN capabilities; they define what may safely be implemented in this app and what evidence is required.

| Requested capability | Engineering disposition | Acceptance evidence |
|---|---|---|
| TCP Desync Attack | Do not implement active TCP state-desynchronization or malformed overlap injection. Evaluate standards-compliant, documented transport options only. | Isolated lab analysis; no production packet injection |
| SYN Data Injection | Do not add crafted SYN payload injection to the production VPN path. | Not a production capability |
| TCP Timestamp Faking | Do not forge TCP timestamps or impersonate another host's TCP stack. | Preserve OS/core-generated TCP behavior |
| Overlapping Sequence (seqovl) | Do not generate conflicting TCP sequence-space payloads. | Not a production capability |
| Randomized Segment Delay | May be evaluated as bounded, opt-in jitter for owned test traffic and connection-quality experiments; never an unbounded packet scheduler. | Deterministic seeded tests, latency/loss/resource bounds |
| Out-of-Band (OOB) Data | Do not inject TCP urgent/OOB data as a middlebox-confusion technique. | Not a production capability |
| IP-Level UDP Fragmentation (ipfrag2) | Do not synthesize raw IP fragments in the Flutter layer. Investigate core/OS-supported PMTU and fragmentation behavior. | IPv4/IPv6 packet-capture tests in an owned lab |
| UDP Length Padding (udplen) | Do not falsify UDP length fields. Standards-compliant application padding may be considered only where the selected protocol defines it. | Parser interoperability and no malformed datagrams |
| Chameleon (Genome) | Upstream project/API and license review required before any adapter. No name-only or imitation implementation. | Pinned upstream version, reproducible adapter tests |
| Constant-Rate “Wagon” Flow | Evaluate as a bounded traffic-shaping profile only where supported by an upstream core; account for battery/data overhead. | Throughput, latency, battery and data-cost measurements |
| STUN Mimicry | No custom STUN impersonation. Review legitimate STUN/TURN interoperability only. | Standards-compliant interoperability tests |
| LSTM-based Mimicry | Do not introduce a model that fabricates protocol traces. A research-only classifier may be evaluated offline on consented lab traces. | Offline dataset provenance, model audit, CPU/RAM limits |
| Schedule-Driven Obfuscation (obfsgen) | Upstream/API and license review required; no homemade stealth protocol. | Pinned upstream adapter and interoperability tests |
| TCP/IP Fingerprint Alignment | Prefer real, supported core/OS profiles; never claim an arbitrary fingerprint override when the stack cannot emit it. | Packet-capture comparison on supported Android versions |
| JA3/JA4 + ECH + HTTP/2 Frame Manipulation | Standards-compliant TLS/ECH profile selection may be evaluated. Do not forge malformed HTTP/2 frames or claim JA3/JA4 identity without capture-based proof. | ClientHello and HTTP/2 capture tests; certificate validation |
| GREASE Extensions | Use only standards-compliant GREASE behavior supplied by the TLS implementation; do not hand-edit serialized ClientHello bytes in Dart. | TLS implementation tests and wire capture |
| Hydra-style Gateway Rotation | Extend the existing watchdog/failover with health scoring, hysteresis, cooldown, pinned-session safety and user-visible reason codes. | Multi-gateway fault-injection tests; no route flapping |
| Protocol Availability Radar | Implement as a passive/low-rate, consented reachability matrix for configured endpoints and supported protocols; never scan arbitrary third-party ranges. | Bounded probe budget, cancellation, deduplication, real connection outcome |
| CircumVolve | Upstream/API, provenance, license, security and Android integration review required. Do not reimplement an unknown protocol from its name. | Audited upstream source, pinned version and controlled interoperability tests |

## Implementation order

1. **Foundation and evidence contract:** capability registry, explicit states, bounded test harness, per-session evidence provenance, cancellation and resource budget.
2. **Safe native capabilities:** protocol availability radar and improved gateway health/rotation using the existing service watchdog and backup list.
3. **Standards-compliant transport tuning:** PMTU/MTU, TCP MSS, supported TLS profiles, ECH and GREASE only through the selected core's real APIs.
4. **Upstream integrations:** Chameleon/Genome, obfsgen and CircumVolve only after source, license, security and Android API review.
5. **Research-only or excluded techniques:** active TCP desync, SYN injection, sequence overlap, OOB injection and timestamp forgery remain out of the production feature set.

## Mandatory status semantics

- `IMPLEMENTED`: code exists in the production path.
- `TESTED`: named automated test(s) ran successfully on the exact commit.
- `APPLIED`: selected core accepted and serialized/applied the setting; this is not proof of wire behavior.
- `VERIFIED`: feature-specific packet/handshake/traffic evidence is bound to the exact session, outbound and configuration.
- `UNSUPPORTED`: the selected core/platform has no verified adapter.
- `NOT_APPLIED`: the feature was requested but no transformation occurred.
- `INVALID`: input or configuration failed validation.

A UI label, JSON round-trip, generic traffic counter, DNS lookup, ping, or successful TCP connect is not sufficient to mark a DPI/handshake feature `VERIFIED`.

## Regression and delivery gates

- No changes to `main`; work remains on the existing development branch / PR.
- Do not overwrite or delete existing profiles, outbound chains, TLS identity, DNS settings or user-selected routing.
- All new work must be feature-gated and default-off until its own tests pass.
- CI, Android APK build, device tests and live-network tests are reported separately.
- A release ZIP must be generated from the exact tested head SHA; never substitute an artifact from an older commit.
