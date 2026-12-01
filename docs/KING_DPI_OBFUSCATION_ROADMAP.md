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

## Owner-requested capability scope

All 19 items below remain in the KING VPN engineering scope. The status in this table is a snapshot of the current adapter, not an owner decision to remove, permanently disable, or abandon a capability. A feature may move from UNSUPPORTED / NOT_APPLIED to IMPLEMENTED as soon as its real core or native adapter is available and validated. No existing VPN feature is removed by this roadmap.

| Requested capability | Current engineering state | Next implementation / evidence gate |
|---|---|---|
| TCP Desync Attack | UNSUPPORTED in current Android/Xray packet path | Identify a compatible native transport adapter; isolated interoperability and packet-capture tests |
| SYN Data Injection | UNSUPPORTED | Native TCP-stack capability/API discovery and controlled lab validation |
| TCP Timestamp Faking | UNSUPPORTED | Native-stack profile/API discovery and packet-capture validation |
| Overlapping Sequence (seqovl) | UNSUPPORTED | Core-level packet adapter review and strict parser/interoperability tests |
| Randomized Segment Delay | SUPPORTED scheduler primitive | Connect bounded jitter to a core-owned scheduler; measure latency, loss, battery and throughput |
| Out-of-Band (OOB) Data | UNSUPPORTED | Native TCP urgent-data API discovery and interoperability tests |
| IP-Level UDP Fragmentation (ipfrag2) | UNSUPPORTED in the current app layer | Evaluate core/OS packet APIs and IPv4/IPv6 packet-capture tests |
| UDP Length Padding (udplen) | UNSUPPORTED in current core adapter | Identify protocol-defined padding support and validate datagram interoperability |
| Chameleon (Genome) | NOT_APPLIED | Pin upstream source/version; audit API, license, security and Android build compatibility |
| Constant-Rate “Wagon” Flow | SUPPORTED byte-rate pacer primitive | Connect to the native stream scheduler and measure overhead/resource impact |
| STUN Mimicry | NOT_APPLIED | Review upstream implementation and standards interoperability; add adapter only after validation |
| LSTM-based Mimicry | NOT_APPLIED | Establish consented trace corpus, reproducible offline evaluation and bounded inference resources |
| Schedule-Driven Obfuscation (obfsgen) | NOT_APPLIED | Pin upstream source/version and validate API, license and Android compatibility |
| TCP/IP Fingerprint Alignment | UNSUPPORTED in current Android socket adapter | Discover supported OS/core profiles and verify with packet captures on target Android versions |
| JA3/JA4 + ECH + HTTP/2 Frame Manipulation | PARTIALLY SUPPORTED at TLS/ECH config layer | Wire-level ClientHello and HTTP/2 capture tests; preserve certificate validation |
| GREASE Extensions | NOT_APPLIED | Enable only through a supported TLS-core API and verify emitted ClientHello |
| Hydra-style Gateway Rotation | SUPPORTED policy primitive plus existing failover | Integrate score/hysteresis/cooldown policy with native watchdog; fault-injection tests and no route flapping |
| Protocol Availability Radar | SUPPORTED bounded endpoint-probe API | Integrate with configured-server matrix; test cancellation, deduplication, evidence and resource budgets |
| CircumVolve | NOT_APPLIED | Verify upstream provenance, source, API, license, security and Android integration |

The new `lib/king_transport_capabilities.dart` module (exported through `conn_specs.dart`) provides the canonical 19-item inventory, a low-rate radar API for explicitly supplied endpoints, bounded jitter and byte-rate pacing primitives, and a gateway health-score policy. These are SUPPORTED building blocks, not yet integrated app workflows: the radar reports only `TCP_REACHABLE`; it does not claim protocol handshake, TLS identity, tunneled traffic, or DPI verification. The scheduler primitives are not yet connected to Xray's native packet loop, and the gateway policy still requires integration into the service's actual switch decision.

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
