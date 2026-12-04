# KING VPN — Master DPI, Anti-Censorship & Transport Capability Catalog

**Authority:** Owner-supplied MASTER DPI, ANTI-CENSORSHIP & TRANSPORT CAPABILITY INTEGRATION PROMPT (2026-12-02).  
**Purpose:** Canonical, loss-resistant engineering inventory. This catalog supplements—not replaces—the implementation roadmap and source registry.

## Non-negotiable architecture

- Do not add any VPN Core. Use only cores, libraries and engines already present.
- Reuse existing engines; integrate compatible technologies through real adapters, capabilities, profiles, strategies or integrations.
- Preserve all existing features and user configuration. Never delete, disable, narrow or silently rewrite an existing capability without owner authorization.
- Deduplicate names only through explicit aliases to a stable canonical ID. Similar names are not proof of equivalent behavior.
- Do not claim a placeholder, inventory entry, JSON setting, generic traffic counter, ping, DNS result, TCP connect or HTTP response as runtime feature verification.
- Report incompatibility and missing APIs explicitly. Account for Android, IPv4, IPv6, security, battery, CPU, RAM, resource budgets and recovery.
- Operational implementation is limited to legitimate interoperability, censorship resistance, privacy and authorized networks. Packet tampering intended to disrupt third parties, route hijacking, covert data-exfiltration channels and exploit mechanisms remain isolated-lab/defensive research only.

## Capability status vocabulary

Use the owner-defined statuses: `SUPPORTED`, `APPLIED`, `VERIFIED`, `UNSUPPORTED`, `INVALID`, `NOT_APPLIED`, `PENDING`, `DEGRADED`, `EXPERIMENTAL`, `DEPRECATED`, `REQUIRES_RESTART`, `VALIDATION_FAILED`.

Delivery reporting additionally uses: `IMPLEMENTED`, `TESTED`, `VERIFIED`, `DEPLOYED`, `PRODUCTION VERIFIED`, `IN DEVELOPMENT`, `PLANNED`, `UNSUPPORTED`, `FAILED`.

`SUPPORTED` means a named core/version/platform has the documented capability. `APPLIED` means the selected setting was actually applied. `VERIFIED` requires feature-specific evidence bound to the exact session, outbound and configuration. Keep code tests, CI, APK build, device/network testing and production verification separate.

## A. TCP, UDP and traffic transformation

- TCP Desync Attack
- SYN Data Injection
- TCP Timestamp Faking
- Overlapping Sequence (seqovl)
- Randomized Segment Delay
- Out-of-Band (OOB) Data
- IP-Level UDP Fragmentation (ipfrag2)
- UDP Length Padding (udplen)
- Chameleon (Genome)
- Constant-Rate Wagon Flow
- STUN Mimicry
- LSTM-based Mimicry
- Schedule-Driven Obfuscation (obfsgen)
- TCP/IP Fingerprint Alignment
- JA3 / JA4 Compatibility
- ECH Compatibility
- HTTP/2 Frame Compatibility
- GREASE Extensions
- Protocol Availability Radar
- CircumVolve
- FlowPaint
- DeepEvade
- TS-Morph
- gutd v3
- AmneziaWG 2.0 Imitation
- SIP/RTP Compatibility
- Syslog Transport Compatibility
- DNS Phonotactics
- Stateless DNS Transport
- ICMP Tunneling
- TiredVPN
- TrustTunnel
- CenShaper
- UDPN
- UPGen
- Proteus
- Yume
- Qeli
- STUN Optional Attributes Compatibility
- Relative Timing Analysis
- Constant-Rate Traffic Profiles
- Adaptive Traffic Scheduling
- TCP/IP Fingerprint Analysis
- UDP Packet Padding
- UDP Fragmentation Profiles
- TCP Segment Boundary Management
- Packet Size Distribution Profiles
- Connection Timing Analysis

## B. DPI tools and implementation families

### Native / DPI-compatible tools
Zapret; ByeDPI; GoodbyeDPI; SpoofDPI; GreenTunnel; B4; DPYProxy; sni-spoof; snispf-core; snix; ZeroDPI; SpoofGUI; rstaspoof; Netrix; RIPDPI; PowerTunnel; NoDPI; Unicorn HTTPS; Paqet; paqctl; Hedioum-Pool-Tunnel; geektls; horaa-tls; evadedpi; geçit; Sheas-Cealer; hostfakesplit; fakedsplit; fakeddisorder; FakeSNI; sni-scanner; Spoof Tunnel; nixort-iprotator; FakeDNS; NoizDNS; syndata; synack; multisplit; split-seqovl; fragment; autottl; oscillate; random; escalate.

### Additional / research tools
Phoenix; Gecit; Netrix; RIPDPI; Mimic; Project Chronos; Chameleon; mimicry-pt; AnyTLS-RS; Huma; AdullamoT; DoNotSurf; LocalStream; slipstream-rust; Ping Tunnel; DNSTT; ScrambleSuit; FinalMask; Vane; packetveil; gutd v3.

Repeated names are aliases only where provenance confirms they are the same project/version. Keep independent tools and variants distinct.

## C. TLS, ClientHello, HTTP and REALITY

TLS 1.2/1.3 compatibility; TLS fingerprint profiles; JA3/JA4 analysis; ClientHello configuration, padding and compatibility validation; TLS record padding; TLS session resumption; TLS extension compatibility; GREASE support; ECH configuration, preservation and retry configuration; ALPN selection/fallback; certificate validation profiles; cipher-suite configuration; curve preferences; TLS minimum/maximum version; TLS handshake diagnostics; TLS compatibility profiles; SNI, Host and header preservation; HTTP/2 frame compatibility and stream management; HTTP/3 and QUIC compatibility; QUIC version negotiation and connection migration; domain-fronting compatibility; SNI padding; TLS-in-TLS compatibility.

REALITY; VLESS + XTLS; FinalMask; Vane; REALITY parameter preservation; REALITY configuration validation; REALITY compatibility testing.

## D. Config Forgery Engine — preserve and validate

The existing Config Forgery Engine must support evaluation and, where the selected core actually permits, implementation of: Config Round-Trip; lossless serialization; import/export; validation; preservation; IP configuration/ranges/pools; domain and Host transformation; SNI configuration/preservation; DNS configuration/substitution; ports; TLS fingerprint; ALPN; ECH; TLS; certificates; security parameters; headers and HTTP Host/headers; WebSocket Host/Path; REALITY parameters; CDN; endpoints; fragment and packet-segmentation configuration/preservation; unknown fields/extensions; transport, protocol and DPI compatibility.

Required parameter names (preserve exact spelling and unknown values; validate against the actual selected core/version): `target`, `serverNames`, `privateKey`, `shortIds`, `fingerprint`, `spiderX`, `alpn`, `minVersion`, `maxVersion`, `cipherSuites`, `curvePreferences`, `disable_sni`, `insecure`, `rejectUnknownSni`, `echConfigList`, `echServerKeys`, `packets`, `lengths`, `delays`, `maxSplit`, `type`, `rand`, `randRange`, `delay`, `limitFallbackUpload`, `limitFallbackDownload`, `mldsa65Seed`, `mldsa65Verify`.

Unknown parameters must never be silently discarded, coerced into another setting or falsely marked supported. Retain raw representation where semantic interpretation is unavailable.

## E. Transports, protocols and tunneling compatibility

Hysteria 2; Shadowsocks-2022; Shadowsocks-Rust; Shadowsocks-libev; wstunnel; Cloak; GoQuiet; Trojan; Trojan-Go; AnyTLS-RS; Huma; ScrambleSuit; mimicry-pt; TiredVPN; TrustTunnel; MASQUE; HTTP CONNECT-UDP; HTTP CONNECT-IP; HTTP/2 CONNECT; HTTP/3 CONNECT; WebTransport; QUIC DATAGRAM; TCP-over-QUIC; UDP-over-TCP; WebRTC DataChannel Transport; WebSocket Upgrade Transport; TLS Tunnel Transport; MultiPath TCP; Snell; ShadowTLS v1/v2/v3; NaiveProxy; Mieru; Juicity; TUIC; Brook; Phantun; udp2raw; kcptun; gost; SoftEther; Snowflake; meek; obfs4; obfsproxy; conjure; fte; marionette; iodine; dns2tcp; icmptunnel; ptunnel; heyoka; Hans.

Treat these as compatibility targets. If a technology requires a separate core, do not add it; document adapter feasibility and actual core support instead.

## F. DNS and standards-based alternate transports

DoH; DoT; DoQ; ODoH; DNSCrypt; DNS Stamp; resolver failover; multi-resolver selection; encrypted DNS bootstrap; DNS-over-HTTP/3; DNS-over-HTTPS proxy transport; DNS health monitoring; DNS cache management; DNS recovery; DNS configuration validation; DNS leak detection; DNS tunneling compatibility; NTP; SMTP; IMAP; POP3; FTP; SSH; GRE transport compatibility.

Only standard, authorized transport interoperability is in operational scope. No covert exfiltration channel.

## G. Reference clients, platforms and anti-censorship systems

Reference/compatibility sources: sing-box; Hiddify; NekoBox; v2rayN; v2rayNG; AmneziaVPN; INCY; CyberGhost; Proton VPN; NordVPN; ExpressVPN; Tor Browser; Orbot; Tor Expert Bundle; Lantern; Ceno Browser; Lyrebird; Snowflake Client; WebTunnel Client; Tor Bridge Distribution.

Tor/anti-censorship compatibility: Tor WebTunnel; meek-azure; meek-google; Tor Connection Assist; Tor Bridge Discovery; Tor Bridge Bootstrap; Snowflake Broker Integration; WebTunnel Bridge Integration; obfs3 legacy compatibility; Dust legacy compatibility.

These are research, interoperability, documentation and UX references—not authorization to add a separate VPN core/client.

## H. Encapsulation, routing and transport combinations

IP-in-IP; VXLAN; Geneve; GRE; WireGuard-over-TCP; WireGuard-over-WebSocket; OpenVPN-over-stunnel; OpenVPN-over-obfsproxy; Shadowsocks-over-Cloak; VMess-over-WebSocket; VLESS-over-WebSocket; Trojan-over-gRPC; Hysteria-over-QUIC; TUIC-over-QUIC; port hopping; HTTP/2, HTTP/3 and QUIC multiplexing; connection migration; NAT traversal; ICE connectivity checks; STUN/TURN relay integration.

Mark a combination supported only when the existing core actually implements and runs it.

## I. Smart Pilot, continuity and recovery

Adaptive transport selection; multi-protocol health monitoring; automatic transport failover; connection continuity; multi-endpoint failover; multipath connection management; network-change recovery; Wi-Fi/cellular transition recovery; adaptive IPv4/IPv6 selection; NAT traversal; dynamic MTU discovery; Path MTU recovery; congestion-control adaptation; BBR compatibility; per-app routing; split tunneling; domain-based routing; IP/CIDR routing; endpoint reputation tracking; endpoint health scoring; bridge health monitoring; persistent failover state; automatic recovery scheduling; protocol fallback chain; network fingerprint diagnostics; connection-quality history; transport-failure classification.

## J. Resource management and security

CPU/RAM monitoring; network-buffer management; socket lifecycle; connection pools; background scheduling; battery-aware scheduling; resource-aware scanning; IPv4/IPv6 leak protection; DNS leak protection; Kill Switch compatibility; certificate validation; secure key storage; mTLS gateway authentication; configuration integrity validation; audit logging; safe rollback; failure recovery; permission validation.

## K. Capability Registry contract

Each capability record must include: stable Capability ID; Display Name; Category; Description; Existing Engine; Adapter; Supported Core; Supported Version; Supported Platform; Required Parameters; Default Configuration; Compatibility Rules; Resource Requirements; Security Classification; Runtime Status; Test Status; Evidence; Failure Reason; Recovery Strategy; Deprecation Information.

Use stable canonical IDs and explicit aliases. Do not merge independent behavior based on similar names. Keep inventory/research separate from runtime implementation. Each status transition must be evidence-backed.

## L. Required validation matrix

Create and run separate tests for:
1. Serialization/deserialization.
2. Config round-trip.
3. Unknown-field preservation.
4. Host and SNI preservation.
5. TLS fingerprint validation.
6. ALPN serialization.
7. ECH preservation.
8. Header preservation.
9. Fragment configuration.
10. Transport compatibility.
11. Protocol compatibility.
12. IPv4 and IPv6.
13. Resource usage.
14. Failure recovery.
15. Rollback.
16. Real tunnel traffic in an authorized test environment.
17. DNS/IP leak resistance.
18. Wi-Fi-to-cellular transition.
19. Long-duration stability.

Destructive network tests, route hijacking and disruption of third-party traffic are prohibited; use isolated simulation and defensive validation only.

## M. Development and delivery gates

- Inspect the live branch, commit, PR and CI before editing.
- Inspect existing architecture/dependencies and identify existing implementations before adding adapters.
- Make coordinated changes on a development branch and PR only; never change `main` without owner approval.
- Add unit, integration and regression tests; perform three distinct reviews: technical, security/stability/regression, and final diff/test audit.
- Fix discovered defects and run CI.
- Report CI, APK build, real-device tests and live-network evidence separately.
- Generate the final source ZIP from exactly the delivered/tested commit SHA.
- Final report must list changed files, implemented features, real adapters, passing tests, real-traffic verified features, incompatibilities, experimental items, remaining issues, CI/build, device status, commit, PR and matching ZIP.

## N. Completion criteria

Completion is not established until there is no new VPN core; existing features are preserved; executable features are wired into real runtime paths; adapters are not cosmetic; configuration is losslessly preserved; feature-specific evidence exists; incompatibilities are explicit; regression tests and CI pass; and no `VERIFIED` or `PRODUCTION VERIFIED` claim lacks evidence.

---

## Current implementation boundary (snapshot at catalog creation)

This document is the complete owner-requested scope, not a declaration that all entries are implemented. The original 42-entry runtime-oriented registry was **not** the complete master inventory. The current source registry has since been expanded to 357 entries (42 pre-existing entries plus 315 inventory records) across traffic transformation, TLS/REALITY, configuration, transports, DNS, references, encapsulation, Smart Pilot, resources and security. This is a loss-resistant inventory milestone, **not** a claim that all 355 entries are executable or supported. Many entries intentionally remain `NOT_APPLIED`; adapter, core/version, platform and runtime evidence fields remain unassessed unless explicitly supplied. Exact repeated names are represented once; possible project-name equivalence is not inferred from spelling alone. No item in this document is owner-approved for removal. Next work is evidence-backed provenance/alias resolution, auditing the existing runtime integrations, then connecting and testing only adapters supported by the already-present cores without adding a VPN core.
