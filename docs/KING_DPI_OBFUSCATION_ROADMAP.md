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

All 357 canonical capability records remain in the KING VPN engineering scope. The Android build pins `flutter_v2ray_client` 3.5.0, whose embedded core is Xray 26.9.9; version-scoped schema claims are limited to that actual core. The original 42 transport/DPI items retain detailed implementation models; the expanded records each retain an independent identity and evidence/review gate. The status in this table is a snapshot of the current adapter, not an owner decision to remove, permanently disable, or abandon a capability. A feature may move from UNSUPPORTED / NOT_APPLIED to IMPLEMENTED as soon as its real core or native adapter is available and validated. No existing VPN feature is removed by this roadmap.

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

The new `lib/king_transport_capabilities.dart` module (exported through `conn_specs.dart`) provides the expanded 357-item canonical inventory plus stable ID, layer and state selectors; the original 42 entries retain detailed engineering models, while the other entries receive metadata-derived review/evidence gates, a low-rate radar API for explicitly supplied endpoints, bounded jitter and byte-rate pacing primitives, and a gateway health-score policy. These are SUPPORTED building blocks, not yet integrated app workflows: the radar reports only `TCP_REACHABLE`; it does not claim protocol handshake, TLS identity, tunneled traffic, or DPI verification. The scheduler primitives are not yet connected to Xray's native packet loop, and the gateway policy still requires integration into the service's actual switch decision.


## Additional owner-supplied scope (23 items; retained in the 357-ID master catalog)

These entries are retained in the same canonical registry. They are not silently omitted or treated as an owner-approved removal. Their present state is deliberately conservative until upstream identity, implementation source, API, license, platform compatibility and evidence are established.

| Requested capability | Current engineering state | Safe next review gate |
|---|---|---|
| Natural Language Steganography | NOT_APPLIED | Inventory/research only; no hidden-message or covert-exfiltration implementation |
| FlowPaint | NOT_APPLIED | Verify project identity, source provenance, API and reproducible evaluation |
| DeepEvade | NOT_APPLIED | Verify provenance and assess defensive interoperability only |
| Covert Timing Channel (eBPF/XDP) | NOT_APPLIED | No covert signaling implementation; review kernel/platform constraints |
| TS-Morph | NOT_APPLIED | Verify source and standards-compliant timestamp adapter feasibility |
| TCP Timestamp Exploitation | NOT_APPLIED | No exploitation logic; ordinary protocol diagnostics only |
| gutd v3 (TC/XDP eBPF Obfuscator) | NOT_APPLIED | Audit source, privilege model, license and Android compatibility |
| AmneziaWG 2.0 Protocol Imitation | NOT_APPLIED | Pin upstream release and validate native/Android adapter compatibility |
| SIP/RTP & Syslog Tunneling | NOT_APPLIED | Standards interoperability and explicit operator configuration review |
| DNS Phonotactics & Stateless Tunneling | NOT_APPLIED | No covert DNS payload channel; ordinary DNS transport only |
| ICMP Tunneling (BPF-based) | NOT_APPLIED | No payload tunnel/BPF program; platform and privilege review |
| BGP/OSPF Hijacking via Tunnels | SUPPORTED (policy core) | Dual-stack route admission and gateway-selection policy implemented; FRR/BIRD daemon adapter and live convergence tests remain pending |
| TiredVPN | NOT_APPLIED | Verify project identity, source, API and license |
| TrustTunnel | NOT_APPLIED | Pin protocol/source and validate API/license |
| CenShaper | NOT_APPLIED | Verify project identity, provenance, API and security |
| UDPN | NOT_APPLIED | Verify project identity and protocol/API provenance |
| UPGen | NOT_APPLIED | Verify project identity and protocol/API provenance |
| Proteus | NOT_APPLIED | Verify project identity, source and license |
| Yume | NOT_APPLIED | Verify project identity, source and license |
| Qeli | NOT_APPLIED | Verify project identity, source and license |
| Covert L2/L3 Tunneling via SIP Signaling | NOT_APPLIED | No covert encapsulation; standards-based SIP interoperability review only |
| STUN Comprehension-Optional Attributes Covert Channel | NOT_APPLIED | No covert attribute payload; ordinary STUN interoperability only |
| History Covert Channels with Relative Timing Pointers | NOT_APPLIED | No covert timing/pointer channel implementation |

The additional entries are registry metadata, not claims that the named systems are available, licensed, safe, or integrated. In particular, BGP/OSPF now has a side-effect-free route-admission and verified-gateway selection core; it does not yet launch FRRouting/BIRD or install routes on a live gateway. Covert-channel payload mechanisms are not implemented. This does not narrow the existing VPN, Xray, Fragment, TLS, REALITY, SNI, ECH, CDN, DNS, or ordinary protocol-compatibility scope.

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


## BGP/OSPF development record

The existing capability identifier `bgp_ospf_hijacking_via_tunnels` is retained unchanged. The current implementation adds:

- Canonical IPv4/IPv6 prefix parsing and containment checks.
- Optional operator-selected prefix allowlists; an empty list means the application policy engine does not add a prefix filter.
- Prefix-count ceiling is optional and has no arbitrary built-in default or hard maximum; when omitted, actual capacity is governed by the selected routing daemon and gateway resource policy.
- Default-route acceptance remains an explicit operator setting, so a gateway can intentionally accept/advertise it without a hard-coded protocol limitation.
- Peer-authentication and independently verified tunnel-health admission gates.
- BGP RPKI-invalid rejection and local-AS loop detection; RPKI checks are not incorrectly applied to OSPF routes.
- Next-hop address-family validation, duplicate-prefix detection and max-prefix enforcement.
- Deterministic route-admission plans with no side effects.
- Gateway candidate selection using verified route decisions, tunnel evidence, latency/loss/failure scoring and switch hysteresis.

The route policy engine has now been revised so that the application does not impose an implicit 256-prefix default, a hard 100,000-prefix ceiling, a mandatory application allowlist, a 1,000 preference ceiling, or a fixed three-consecutive-failure exclusion. Operators may supply a prefix ceiling and prefix scope when their deployment requires them; omission means the policy core does not invent those limits. The default-route switch remains an explicit configuration choice to prevent accidental route leaks, not a hard-coded inability to use default routing. Peer authentication, next-hop family correctness, BGP AS-loop validation and tunnel-health evidence remain protocol/operational correctness checks rather than arbitrary feature caps.

A gateway-side FRRouting integration now exists in `tools/king_frr_config.py`: it compiles operator-supplied BGP IPv4/IPv6, OSPFv2/v3, BFD and per-peer prefix-policy data into FRR configuration, validates with `vtysh -C`, and can atomically replace only KING's marked region in an existing `/etc/frr/frr.conf`, request `systemctl reload frr`, verify the requested process configuration in the running config, and restore the previous file plus request reload on failure. Unrelated FRR configuration is preserved. The Dart route policy no longer defaults to blocking default routes, and the RPKI-invalid rejection can be explicitly overridden by the owner; prefix scopes and prefix-count ceilings remain optional, with no arbitrary hard ceiling. Gateway preference now ranks in the expected direction and repeated failures influence ranking without a fixed exclusion cutoff. `docs/KING_FRR_GATEWAY.md` documents the topology schema and deployment. This is a real local config-apply path, not proof of an established adjacency or converged route table. The next integration stage is authenticated Android-to-gateway control, pinned FRR/BIRD runtime management, live RPKI validation, and isolated multi-router convergence/failover tests. Android remains the controller/client; it must not claim to run a routing daemon merely because it can serialize a policy. This stage targets standards-based routing on gateways the operator controls; it does not implement unauthorized route hijacking or interception of networks outside that control.

Current evidence is limited to committed source and added automated test cases. The tests have not yet been executed in CI or on a real gateway; therefore no daemon convergence, live route exchange, failover or production verification is claimed.

## Gateway tunnel-evidence parser hardening — 2026-12-04

- The Android-side gateway status parser no longer accepts the pair of gateway booleans alone as tunnel-traffic verification.
- tunnelTrafficVerified additionally requires positive TX and RX byte deltas and non-empty interface and probe-target identities. This rejects one-sided counters and incomplete probe records.
- Added regression coverage for the positive case and each rejected case (zero TX, zero RX, blank interface, blank target).
- This validates the client-side evidence contract only. The gateway remains an authenticated evidence source; freshness, per-session cryptographic binding, and actual Android-to-gateway live traffic still require integration tests. No real tunnel, route convergence, DPI, device, or production verification is implied.

## Runtime evidence freshness — 2026-12-04

- The gateway agent now attaches an ISO-8601 UTC `captured_at` timestamp to each runtime-evidence snapshot after collecting FRR and tunnel-probe data.
- The Android parser exposes the parsed UTC timestamp and a separate `isFresh` check. The default freshness window is 30 seconds, with a 5-second future-clock tolerance; absent, malformed, stale, and implausibly future-dated timestamps fail closed.
- Freshness is intentionally separate from structural `tunnelTrafficVerified`: a validly formed old snapshot is not silently rewritten as a current live verification. Callers must require both the relevant evidence predicate and `isFresh()` before presenting a current status.
- Regression tests cover fresh, stale, missing, malformed, and future-dated snapshots, and the Python gateway test asserts the emitted UTC timestamp.
- This adds snapshot-age evidence, not cryptographic per-session binding. A replayed complete status payload can still be recognized only as old after its timestamp expires; cryptographic response binding and live-device validation remain separate integration gates.

## Per-request runtime response binding — 2026-12-04

- Every Android gateway API request now carries a fresh 256-bit URL-safe request nonce in `X-King-Request-Nonce`.
- The gateway validates the nonce format and echoes it in successful JSON responses. The client accepts a successful response only when the echoed nonce exactly matches the nonce generated for that in-flight request.
- This prevents a previously captured successful response from being accepted as the answer to a different request, while the existing mTLS channel authenticates the gateway and protects the exchange in transit.
- State-changing POST requests retain their independent `X-King-Timestamp` / `X-King-Nonce` replay guard; response binding does not replace that guard.
- Missing or malformed request-binding nonces are rejected by the gateway. HTTP error responses remain reportable without a response nonce so authentication and validation failures are not obscured.
- This is per-request freshness binding, not a digital signature over telemetry and not protection against a compromised or dishonest gateway. Snapshot timestamp validation remains required, and live-device / operator-gateway verification is still outstanding.

### Freshness-gated Net Melli runtime promotion — 2026-12-04

- Net Melli gateway profile promotion now uses the shared strict runtime-evidence parser rather than trusting a subset of raw JSON booleans.
- A profile is latched as runtime-verified only when the snapshot timestamp is fresh (30-second maximum age, 5-second future skew), routing adjacency is verified, and the tunnel probe has positive TX and RX deltas plus non-empty interface and target identities.
- Numeric counters reject fractional values instead of silently truncating them.
- Regression coverage includes stale/malformed timestamps, missing adjacency, one-sided traffic, missing interface/target, and fractional counters.
- This remains client-side validation of gateway-reported evidence. It does not prove that the gateway is honest, cryptographically sign telemetry, or establish Android-to-gateway production traffic. Device, live gateway, and network verification remain outstanding.

### Gateway process-session and per-response evidence binding — 2026-12-04

- Each gateway-agent process now creates a cryptographically random 256-bit instance identity.
- Successful API responses expose that identity; the client pins it for the lifetime of its HTTPS/mTLS client transaction and rejects a process restart or identity change mid-transaction.
- The status response embeds the active request nonce and process identity inside the runtime-evidence object. The client requires both to match the current response before accepting the status snapshot.
- This closes accidental cross-response/session mixing within one client transaction. It is not a signed telemetry attestation and cannot make a compromised or dishonest gateway trustworthy. A new client transaction pins the currently observed process identity afresh.
- Automated source/agent tests are added; CI and live gateway/device verification remain separate and must be checked before claiming validation.

### Smart Pilot gateway evidence consumer audit — 2026-12-04

- The status client no longer rejects an otherwise valid status response solely because FRR runtime telemetry is absent. Absence remains explicitly unverified; any supplied telemetry must still match the active request nonce and gateway process identity.
- Removed the permanent same-profile success latch from the Net Melli coordinator. A prior verified snapshot cannot suppress future health/recovery checks indefinitely; the existing 30-second per-profile attempt cooldown and in-flight guard remain.
- Smart Pilot's domestic/global decision continues to come from its independent network probe. Gateway config application is an auxiliary control-plane action and does not override the local reachability decision or claim a verified tunnel.
- Regression coverage added for missing FRR telemetry. This is source-level behavior; CI, live gateway, Android device and production-network validation remain outstanding.

### Core-drop self-heal stale-reason guard — 2026-12-04

- The self-heal engine previously treated a historical `lastWhy` core-drop message as a live signal even after the VPN had reconnected. That could repeatedly schedule failover while the connection was healthy.
- Core-drop recovery is now actionable only while a VPN is still requested, the app is disconnected, and no connect/switch operation is already active.
- Added policy unit tests for successful reconnection, user cancellation, active operations and unrelated historical reasons.
- This is a local recovery-policy guard; it does not claim that a real Android tunnel or network was exercised.

### Watchdog ownership and failover single-flight — 2026-12-04

- Added one Dart-side failover flight guard shared by watchdog, core-status, self-heal and other callers. Concurrent requests coalesce instead of launching parallel transitions.
- Busy-state retry is now deduplicated to one delayed retry, and a pending switch/unlock window blocks a second transition.
- Personal-folder failover is awaited under the same guard instead of launching an untracked asynchronous connection.
- When `kOwnVpnService` is enabled, Dart's periodic tunnel watchdog exits before its independent probe/repair path, and the central Dart `_failover()` entry point yields to the native service's backup-list watchdog so these two controllers cannot launch competing failovers. With the current default `kOwnVpnService = false`, Flutter remains the active controller. Other explicit/manual tunnel operations still require device-level validation before enabling the native mode.
- Added policy tests for exclusive watchdog ownership. These are source-level safeguards; CI and real Android/device/network validation are still required.

### Self-heal/watchdog handoff — 2026-12-04

- The watchdog previously awaited `kingSelfHeal()` but the method returned `void`, so the watchdog could not know whether self-heal had already started a recovery action. This contradicted the adjacent comment and allowed a second probe/failover/restart in the same tick.
- `kingSelfHeal()` now returns whether it actually entered an action phase. The watchdog yields when an action ran, another self-heal cycle still owns recovery, or the VPN state changed while awaiting.
- Added policy tests for action ownership, concurrent self-heal ownership and the idle/no-action path.
- This is a control-flow/race fix. Runtime Android event delivery, native service recovery and real tunnel traffic still require CI and device/network validation.

### Native stop/revoke event correlation — 2026-12-04

- Native `stopEverything()` previously emitted every terminal `STOPPED` event with attempt ID `-1`. The Dart bridge intentionally ignores non-current attempt IDs, so an Android VPN revocation or external stop could leave the active `ownVpnStart()` waiter waiting until its 190-second timeout.
- The service now snapshots the attempt ID when stop is requested and emits the terminal event for that exact attempt. A later start cannot accidentally receive an older stop event.
- Sticky service recovery remains attempt `0`; it is not correlated to an in-flight Dart start.
- This fixes event correlation, not service-state replay after process death. Activity recreation and real Android revocation still need device validation.

### Cross-process attempt-ID uniqueness — 2026-12-04

- The Dart-to-native attempt ID was previously a 32-bit process-local counter. After an Android process restart, the counter could restart at 1 while a sticky service still had a delayed status from an earlier process; a coincidental ID match could misattribute that old event to a new start.
- Attempt IDs now use a 64-bit Android `Long` end-to-end and the Dart counter is seeded from the current epoch-microsecond value before incrementing. The internal native `AtomicInteger` remains a separate per-service operation-generation guard.
- This reduces cross-process collision risk and preserves exact stop/start correlation. It is not a cryptographic identity mechanism.

## Static traffic consistency and anomaly analysis — 2026-12-04

- Components 149 (Traffic Consistency Validation) and 150 (Anomaly Detection) now have a read-only Xray configuration analyzer.
- Checks include outbound/stream object shape, recognized transport and security values, TLS/REALITY setting compatibility, TLS server-name syntax, ALPN token validity/duplicates, WebSocket path syntax, Host-header validity and duplicate case-insensitive Host keys.
- Named traffic profiles request both components and expose their findings in the 190-component inventory. Findings are structural configuration diagnostics only; they do not inspect live packets, identify remote applications, prove a TLS handshake, or claim DPI bypass.
- The analyzer does not mutate the source config and preserves all existing profile fields.
- Regression tests cover a clean profile, conflicting Host/TLS settings, and missing outbound data. Exact-head CI is pending; these components are IMPLEMENTED, not yet TESTED/VERIFIED.
