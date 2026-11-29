# KING VPN — Filtered Network Capability Implementation Mission
Version: 2026-11-29
Target branch: codex/continuation-mainline-20261122
Priority: KING VPN core first; KING AI must not delay VPN delivery.

## Mission and non-negotiable rules
Perform a repository-grounded audit, then implement the useful missing or incomplete capabilities below as one coherent architecture. Do not make superficial or scattered patches. Preserve all working features and existing user workflows. Do not duplicate existing implementations. Do not claim a capability is functional merely because a setting, UI label, adapter, or scaffold exists. Distinguish IMPLEMENTED, TESTED, VERIFIED, DEPLOYED, and PRODUCTION VERIFIED. Separate CI tests from real Android-device and real-network tests. No fabricated test/build/device results. Do not merge to main without explicit authorization. Keep work on the target development branch and provide a ZIP from the exact resulting commit when the development batch is ready.

Every major batch requires at least three independent reviews:
1. Architecture and correctness review.
2. Security, privacy, Android lifecycle, resource and stability review.
3. Regression, diff, test coverage and delivery review.
If a required test environment is unavailable, state that explicitly and leave the corresponding status unverified.

## Mandatory first action: establish repository truth
Read the live branch head, current source, build configuration, Android manifest/native service, existing tests, CI workflows, and project documentation. Build a capability matrix with evidence and exact file/line references. Search the whole repository for each feature before adding anything. For each item classify: absent / partial / UI-only / adapter-only / runtime implemented / tested / device verified. Record dependencies, Android API requirements, server-side requirements, permissions, risks, and rollback plan. Existing code found in lib/npv_am_extras.dart, lib/nat_ultra.dart, lib/own_vpn.dart, lib/conn_specs.dart, lib/main.dart and any other relevant paths must be understood before editing.

## Existing functionality to preserve and audit — do not reimplement blindly
The branch already contains code paths or settings related to:
- Xray/V2Ray as the currently used core.
- TLS fragmentation and Chrome TLS fingerprint selection.
- ECH-related config handling.
- TCP Fast Open setting/scan references.
- Mux configuration (currently disabled by default unless server compatibility is verified).
- DNS/DoH resolver selection and probing.
- IPv4/IPv6 configuration and address handling.
- Local SOCKS proxy on 127.0.0.1:10808 and HTTP proxy on 127.0.0.1:10809 (verify actual listeners and lifecycle).
- Kill-switch option, SNI and ALPN settings.
Presence is not proof of working runtime behavior. Test each path, correct defects, and preserve backward compatibility. Do not change safe defaults to aggressive defaults without measured evidence.

## New or incomplete capabilities to implement

### A. LAN Proxy Sharing
Implement a real optional LAN-accessible SOCKS5 and HTTP proxy service, distinct from localhost-only proxy endpoints.
- Bind only to an explicitly selected LAN interface/address; never expose on all interfaces by default.
- Configurable port, default proposal 10808 only if no conflict; handle SOCKS/HTTP port collision safely.
- Explicit enable/disable, session lifecycle tied to VPN state, stop on service shutdown, network change, app exit, or emergency stop.
- Access control: generated credentials or per-device allowlist, revoke access, safe credential storage, no credentials in logs.
- Reject WAN/public-interface exposure; validate interface address and subnet.
- Show connected clients, bytes, last activity and per-client revoke where feasible.
- Add rate/resource limits and clear warnings. Test from a second device on the same LAN; without that test mark not device verified.
- Ensure LAN sharing cannot bypass VPN leak-protection policy unexpectedly.

### B. Per-App Routing
Implement real Android VpnService app inclusion/exclusion, not a UI-only picker.
- Discover installed launchable packages; support multi-select, search and persisted profiles.
- Correctly apply Android VpnService.Builder.addAllowedApplication / addDisallowedApplication before establish().
- Handle Android's mutual-exclusion constraints and package-not-found/uninstalled apps.
- Apply changes only through safe tunnel restart/re-establish; preserve selected profile across reboot/update.
- Explain that Android package routing is not the same as process-level routing inside every protocol core.
- Prevent accidental bypass and explicitly test IPv4, IPv6 and DNS behavior for included/excluded apps.
- Never claim support on platforms or Android versions where the native implementation is unavailable.

### C. MTU / PMTU Intelligence
Implement measurement-driven MTU policy rather than a universal hardcoded MTU 1500.
- Distinguish outer transport MTU, inner TUN MTU, IPv4/IPv6 constraints and protocol encapsulation overhead.
- Provide safe bounded discovery/estimation, black-hole detection, conservative fallback, MSS clamping where supported, and network-specific profiles.
- Detect network changes and revalidate without disrupting a healthy tunnel unnecessarily.
- Avoid oversized probes and do not infer path MTU from ordinary ping failure alone.
- Expose evidence, confidence, chosen value and reason in diagnostics.
- Test on Wi-Fi/mobile and IPv4/IPv6 where available.

### D. DNS Intelligence expansion
Preserve existing DoH behavior and add:
- DDR discovery (RFC 9462) where the platform/network resolver path supports it.
- DNS64/NAT64 detection with separate IPv4/IPv6 reachability results.
- Bootstrap resolution strategy that avoids recursive dependency on the resolver being tested.
- Resolver scoring using validated answer correctness, latency, repeatability, transport availability and leak policy—not ping alone.
- Global vs domestic resolver profiles, network-specific cache, failover with hysteresis and bounded retries.
- Validate DNS response identity/rcode/question/answer and guard against malformed or poisoned results.
- Keep secrets and query data out of logs; document unavoidable metadata exposure.
- Do not silently downgrade encrypted DNS without an explicit policy and diagnostic reason.

### E. MASQUE / HTTP/3 proxy transport
Evaluate and implement through a maintained compatible core (sing-box integration is the initial candidate only after version/API/Android compatibility checks).
- Support the applicable MASQUE CONNECT-UDP and CONNECT-IP capabilities only where the selected core genuinely implements them.
- HTTP/3/QUIC transport, HTTP/2 fallback only if supported by the core/server, TLS verification and endpoint authentication.
- Config import/export, core lifecycle, network migration, failure classification and resource measurement.
- Require a compatible server endpoint. Client code alone does not create service availability.
- Add integration tests and a reproducible test configuration; no placeholder transport or fake connected status.

### F. Tor transport engine
Evaluate an independently managed Tor Android runtime (Guardian Project tor-android or maintained successor) and integrate only if licensing, maintenance, Android compatibility, binary provenance and lifecycle are acceptable.
- Tor SOCKS integration, bridge import/export, bridge health and measured selection.
- Evaluate obfs4, Snowflake and WebTunnel only where maintained runtime support exists.
- Optional engine, not default route; disclose latency, battery and bandwidth tradeoffs.
- Keep bridge secrets safe; do not log sensitive bridge data.
- Verify real traffic through Tor and distinguish bootstrap completion from end-to-end traffic.

### G. Multipath Intelligence
Design a capability-gated multipath subsystem:
- Observe Wi-Fi/mobile path availability and independent health.
- Implement user-space Multipath QUIC only with a compatible core and server.
- Handle path migration, path scoring, scheduler policy, packet reordering and bounded recovery.
- Do not claim MPTCP works on stock Android unless kernel/OS support is detected and verified.
- Never duplicate or destabilize an existing VPN route; manage Android network binding and socket protection correctly.
- Add measurable throughput, latency, loss, handover and battery tests.

### H. Research-only DPI / censorship experimentation
Geneva and SymTCP belong in a clearly isolated research/test lab, not production connection logic by default.
- First verify platform requirements, permissions, kernel/raw-packet requirements and legal/safety implications.
- Never weaken production security or leak-protection for experiments.
- Store experiment profiles separately; require explicit opt-in and bounded resource budgets.
- Convert a research result into a production feature only after repeatable evidence and security review.

## Core/technology audit
Audit actual runtime status, not merely names, for sing-box, Hysteria 2, Shadowsocks, WireGuard, AmneziaWG, OpenConnect, nthLink/Leaf, Shroudly and ByeDPI. Preserve Xray. Separate engine binary/core, adapter, config parser, UI, and verified traffic. Avoid redundant engines where one maintained core provides equivalent capabilities. Check license, upstream health, Android ABI coverage, update cadence, binary provenance, CVEs, resource cost and server compatibility. Do not introduce OpenVPN or Psiphon unless a documented capability gap justifies it and the dependency is acceptable.

## Central architecture requirements
Use a shared capability registry and typed contracts rather than independent feature flags scattered across UI:
- Capability state: unavailable, planned, scaffolded, integrated, runtime-ready, tested, device-verified.
- Explicit prerequisites and platform/core compatibility.
- One network-state and lifecycle coordinator.
- One resource-aware job scheduler for scanners/probes; no uncontrolled parallel scans.
- Durable cursors and deduplication; transient failures must not erase known-good resources.
- Scanner acceptance requires real end-to-end tunnel traffic and response evidence, not DNS, ping, handshake or UI status alone.
- All network changes, VPN start/stop, process death and Android lifecycle transitions must cancel or reconcile jobs safely.
- Redact credentials, UUIDs, keys, tokens and sensitive bridge data from diagnostics.
- Maintain backward-compatible preferences and migration paths.

## Required test matrix
At minimum:
- Unit tests for policy, parsers, validation, capability prerequisites, state transitions and migrations.
- Android instrumentation tests for VpnService app routing, service lifecycle, interface binding and permissions.
- Integration tests against controlled endpoints for SOCKS5, HTTP proxy, DNS, MTU, MASQUE and Tor where implemented.
- Regression tests for existing Xray/V2Ray, TLS fragment, fingerprint, ECH, TFO, Mux, DNS/DoH, IPv4/IPv6, kill switch and localhost proxy.
- Resource tests for CPU, RAM, battery, socket count and cleanup.
- Network matrix: Wi-Fi/mobile, operator changes, IPv4/IPv6, domestic-only/global reachability where a test network is available.
- Security tests for LAN exposure, auth, proxy abuse, DNS leaks, IPv6 leaks, package exclusion behavior and credential logging.
Report tests as PASS / FAIL / NOT RUN with environment and evidence.

## Suggested implementation order
1. Repository audit and capability registry/contracts.
2. Per-App Routing (native Android path) and LAN Proxy Sharing security model/service.
3. MTU/PMTU Intelligence.
4. DNS Intelligence expansion (DDR, DNS64/NAT64, bootstrap and resolver scoring).
5. MASQUE integration after core compatibility validation.
6. Tor engine after runtime/licensing validation.
7. Multipath design and implementation where compatible server/core exists.
8. Isolated research lab.
Reorder only when dependency analysis demonstrates a better safe sequence.

## Delivery and reporting
- Work only on the development branch; never silently push to main.
- Keep each batch coherent and reviewable; update architecture docs and changelog.
- Run formatting, static analysis, unit tests, Android build and CI where available.
- Perform three independent reviews before marking a batch complete.
- Provide exact commit SHA, changed-file list, PR URL, CI run status, ZIP from that exact commit, and checksums when ZIP generation is available.
- Report what is implemented vs tested vs verified vs deployed. Explicitly list anything blocked by missing credentials, server endpoints, devices, permissions or CI.
- Do not call scaffolding a complete engine. Do not mark production verified without real-world device/network evidence.
