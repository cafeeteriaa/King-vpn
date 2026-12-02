# KING VPN — Unified Intelligent Network Engine implementation checkpoint

Date: 2026-12-02
Branch: feat/king-unified-network-engine-20261202
Base: feat/king-seven-core-runtime-bridge-20261202
Status: source implementation added; integration and verification gates remain explicit.

## Added in this change

- One serial central execution resource manager with priority ordering, FIFO ties, in-flight deduplication and shared queue use by DNS, IP, SNI/port and Net Melli NAT discovery entrypoints.
- One coordinator for the 19 ordered phases, shared cancellation, event stream, previous-phase evidence and checkpoint contract.
- Independent Net Melli and Global Internet scoring. Global ranking emphasizes measured throughput/download/upload; Net Melli emphasizes availability and stability.
- A reachability resolver requiring independent samples, confidence and positive TLS traffic evidence before automatic policy selection.
- Cursor commits only after an adapter explicitly reports a completed checkpoint.
- Failure cooldown keyed by profile, network fingerprint, policy, phase and adapter.
- Three explicit camouflage stages: discovery, configuration/traffic transformation, and verification/adaptive recovery.
- Read-only BGP/OSPF/BFD telemetry contracts gated by explicit authorization. No router mutation or route-control API is exposed.
- Resource-pool semantics preserving transient failures and requiring three distinct evidence IDs before rejection and explicit pruning.
- Additive capability descriptors; all new descriptors begin PENDING.

## Nine logical domains

The nine domains are represented by `KingNetworkEngineDomain` and are ownership boundaries under one scheduler, not independent loops:
1. Unified orchestration — run identity, event bus, phase order and cancellation.
2. Traffic intelligence — SNI/TLS/ALPN and camouflage discovery.
3. Protocol and transport — TCP/UDP and compatibility analysis.
4. Network intelligence — network identity, domestic/global reachability, DNS, IP, NAT/CDN and authorized route telemetry.
5. Smart connection — policy resolution and profile scope.
6. Configuration and source — profile transformation, source identity and checkpoints.
7. Scanner and discovery — phase adapters and resumable cursors.
8. Recovery and resource — no-repeat, failure evidence, recovery and retained pool.
9. Verification and diagnostics — explicit phase status, evidence and events.

## Remaining integration

This branch now has concrete underlay network-detection, domestic/global reachability-diagnosis, DNS-verification, allowlisted TCP-connect, DNS-evidenced UDP/53, SNI TLS-handshake and ALPN-negotiation adapters. Both Net Melli and Global connection preflight now prime the existing underlay diagnosis cache through the central queue and then invoke the shared pipeline after the prior TUN is released, selecting only underlay detection and reachability for the latency-sensitive preflight; the reachability adapter reuses that same-network snapshot rather than repeating probes. Full runs still default to all 19 phases. When Unified Pilot is selected, its dedicated probe remains intact, runs through the central queue, and is followed by the shared preflight. Automatic DNS refresh, automatic SNI/port scanning, IP auto-discovery, Net Melli NAT quick-start/range/escalation, and the dedicated Pilot connect probe share the central serial queue; identical in-flight jobs are deduplicated and per-profile policy identities include protocol, provider, country and source, and connect preflight uses a hashed local-interface fingerprint rather than persisting raw addresses. Reachability and DNS phase adapters require the caller to confirm that the VPN tunnel is down; the connect preflight runs before the next TUN start and selects only network-detection/reachability phases. The DNS phase remains available to full scans and its evidence is not represented as VPN tunnel verification. Reachability evidence reuses the 10-minute same-network cache unless the network identity changes or a forced refresh is requested. Missing adapters are reported UNAVAILABLE, not simulated. Existing scanner entry points and storage keys are not deleted or renamed. The IP discovery phase now has a concrete bounded adapter that resolves a fixed allowlist of service domains, deduplicates IPv4/IPv6 answers, rejects malformed addresses, records family evidence, and resumes/wraps a durable host cursor. This is DNS-based endpoint discovery only; it is not a subnet sweep, does not verify transport reachability, and does not mark tunnel traffic VERIFIED. Remaining phase-adapter integration includes NAT/CDN, broader UDP services beyond DNS/53, protocol/runtime compatibility, configuration transformation, real-tunnel data-plane verification, adaptive recovery, and a production resource-pool adapter. TCP checks are limited to the explicit web-port allowlist and prove only a TCP handshake. SNI and ALPN adapters prove only certificate-validated TLS negotiation, not application data transfer or VPN tunnel traffic. Legacy scanner entrypoints are serialized now, but are not yet represented as completed phase adapters.

BGP/OSPF/BFD become operational only when an authorized router telemetry provider is supplied. Public mobile-network reachability cannot expose or control an operator routing control plane. The application now registers all three phase adapters in the central engine; its shared telemetry gateway is explicitly fail-closed, accepts only a source that reports authorized access, re-checks authorization before every read, and can be cleared. The app exposes a binding function for an authorized read-only provider. Until one is supplied, all three phases return UNAVAILABLE. This is adapter registration and an injection seam, not operational router telemetry.

## Verification

Focused Flutter tests are added in test/king_unified_network_engine_test.dart, including phase filtering, nine-domain mapping, queue deduplication, and policy identity isolation. Python source guards cover the legacy scanner entrypoints and connect preflight wiring. Exact-head CI is required for compilation, tests, analyzer and APK. Real-device, Iranian-carrier, real-tunnel throughput, DNS/IP leak and handover checks are separate and have not been performed by this source change.


## Latest continuation checkpoint — 2026-12-02
- The connect preflight keeps the legacy Pilot and NatNetworkDiagnosis source contracts while routing both probes through the shared queue.
- The Xray gomobile bridge relocation isolates `org.kingvpn.xray.go` from libbox's `go` runtime; Java imports are rewritten to the matching Xray API package. This is a build-time compatibility fix, not a class deletion.
- Exact-head CI is required to validate the relocation, native AAR merge, Dart analyzer, Flutter tests and APK build. No result is assumed before the workflow reports it.


## IP discovery adapter continuation — 2026-12-02
- Added `KingIpDiscoveryPhaseAdapter` with an injectable resolver, independent Net Melli/Global allowlists, hostname and IPv4/IPv6 validation, address deduplication, per-host timeout, cancellation checks, and resumable cursor rotation.
- Wired the application resolver to Dart's platform DNS lookup and registered the phase in the unified engine.
- Added five focused unit tests for policy-specific allowlists, malformed-host filtering, address deduplication, family evidence, tunnel-down gating, cursor resume and cursor wraparound.
- DNS answers are discovery evidence only; they do not prove a TCP/UDP service, a working VPN tunnel, or bidirectional application traffic. The adapter never reports `realTrafficVerified`.
- Exact-head Flutter/Android CI and physical-device tests remain pending; this source change is not reported as tested or production verified.


## Unified runtime phase-adapter continuation — 2026-12-02

- Added bounded RFC 5389 STUN Binding probes to two explicitly configured UDP services; the adapter does not sweep UDP ports. DNS/53 evidence remains separate from STUN evidence.
- Added policy-scoped HTTPS HEAD and DNS observations for a fixed CDN host allowlist. CDN headers are recorded as observations; HTTP alone does not claim a definitive NAT type.
- Added the third camouflage discovery adapter, combining certificate-validated SNI and negotiated ALPN evidence while explicitly reporting that raw ClientHello packet fingerprints are not exposed by this adapter.
- Added protocol/core compatibility gating against the engine catalog and capability registry. A core must be an integrated full-device runtime; catalog metadata is not profile-specific runtime proof.
- Added callback-backed configuration proposal, active-tunnel verification and adaptive-recovery phase adapters. Configuration proposals are fingerprinted and not silently applied. Tunnel verification requires an active app-owned VPN/proxy and request/response evidence. Recovery is invoked only after an actual failed verification phase.
- Added a persistent resource-pool phase using the app's existing preferences store. Resource identifiers are hashed, discovered endpoints remain pending verification, and the adapter performs no automatic pruning.
- Connected post-connect verification to the existing single connection lifecycle controller. Pre-connect and post-connect phases are deliberately separate because underlay discovery must run with the previous TUN released, while data-plane verification must run through the active tunnel.
- Exact-head CI is required to validate compilation, tests, analyzer and APK packaging. No device-level or production verification is claimed by this source update.


## Central cancellation continuation — 2026-12-02
- The unified engine now tracks cancellation tokens for both queued and active default scans and exposes one cancellation entrypoint.
- Connection start and disconnect request cancel stale scan work. A changed underlay network fingerprint also cancels prior queued/active scans before a new network-scoped run is submitted.
- Adapters remain responsible for bounded I/O timeouts and socket cleanup; cancellation is observed at phase checkpoints and is not misrepresented as forceful interruption of arbitrary native I/O.
- A focused regression test covers active and queued cancellation. Exact-head CI is pending; physical handover testing remains required.


## Scanner capability registry continuation — 2026-12-02
- Added 44 explicit registry descriptors: 22 scanner families × Automatic/Manual modes, with stable IDs, owner, required parameters, input/output contracts, dependencies, test references and source provenance.
- All 44 descriptors remain PENDING. The catalog-contract test validates metadata completeness only; it does not claim that every scanner adapter is executable or device-verified.
- Existing legacy capability descriptors remain additive and unchanged. The wider master inventory still needs exhaustive one-by-one reconciliation before the 400+ acceptance criterion can be claimed.
