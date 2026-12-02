# KING VPN — MASTER DPI, ANTI-CENSORSHIP & TRANSPORT CAPABILITY INTEGRATION PROMPT

Date: 2026-12-02
Source: owner-supplied project requirements.
Status: normative capability inventory; this document is not a claim that every item is implemented.

## 1. Mission
Develop KING VPN for legitimate network reachability under censorship and severe network degradation, DPI compatibility, connection stability, route selection, protocol/configuration compatibility and recovery. Prioritize Iranian networks, including independently measured domestic-only (Net Melli), global-only, dual-reachable, degraded, unknown and offline states.

## 2. Immutable architecture rules
1. Add no new VPN core and no second independent connection-control engine.
2. Keep one central KING Unified Engine as the sole connection lifecycle owner. The former fifteen engine responsibilities are capabilities/subsystems/adapters managed by this one controller; do not retain fifteen parallel orchestrators.
3. Reuse only cores, libraries and runtimes already present in the supplied project ZIP. New technology may be represented as an adapter, transport adapter, profile, strategy, capability or compatibility record only when actually compatible.
4. Preserve every existing feature, setting, user profile, source record, scanner cursor, cache and data store. No deletion, silent disablement or artificial product cap without owner approval.
5. Consolidate duplicates by stable ID and aliases, without merging distinct capabilities merely because names resemble each other.
6. Unsupported or incompatible items must be reported honestly; never represent a catalogue entry, parser or UI choice as an operational runtime.
7. No placeholders, fake implementations, synthetic endpoints, fabricated source counts or success states without evidence.
8. Maintain IPv4/IPv6, DNS/IP leak protections, Android lifecycle correctness, privacy, security, battery/CPU/RAM efficiency and rollback.
9. KING VPN is the priority; KING AI must not delay VPN completion.

## 3. Single-engine capability architecture
The single controller owns these capability families; they are not fifteen independent VPN engines:
- Config Forgery and lossless configuration transformation
- Traffic transformation and transport abstraction
- Protocol compatibility and DPI compatibility
- TLS / ClientHello / REALITY compatibility
- DNS intelligence and resolver recovery
- Route intelligence and domestic/global evidence
- Connection continuity, failover and recovery
- Smart Pilot and network fingerprint analysis
- Transport evidence verification
- Capability registry and gateway integration
- Resource management, diagnostics and audit

The controller must serialize startup, stop, TUN handoff, retry and recovery. It may use only real adapters for runtimes already present. A new VPN owner must never start until the prior owner has confirmed teardown and released TUN.

## 4. Connection source choices — exact order
1. Online — retrieve profiles from registered online sources, validate publisher and format, parse by protocol, and verify endpoints.
2. Offline — use only imported/cached offline profiles; do not silently fetch online resources.
3. Personal Server — connect only the explicitly saved single user-owned server; do not silently switch to another source.
4. Personal Folder Discovery — enumerate profiles already in the personal folder, validate and rank them, then connect through the existing runtime. Personal-folder content must never be silently uploaded to public feeds.

Each mode has a distinct persisted selection, source isolation, validation, error reason and fallback policy. Empty mode-specific storage is an explicit error, not permission to fall back to another source.

## 5. Protocols / existing runtime integrations
Priority protocol families requested by the owner:
- Xray / VLESS / VMess / Trojan / Shadowsocks
- Hysteria 2
- sing-box
- Shadowsocks
- WireGuard
- AmneziaWG
- nthLink / Leaf

Complete only adapters for runtimes already present in the ZIP. A profile parser, source entry, protocol label or dependency name does not prove a running core. For every adapter record the real runtime version, Android ABI, lifecycle, configuration contract, traffic proof, DNS/IP leak test, resource profile and failure/recovery behavior.

The user requested more than 50 online/offline sources per priority core. Treat 50 as a target, not a count to fabricate. Count distinct HTTPS publisher endpoints after canonicalization; retain provenance and per-source failures. Do not inflate counts with duplicate URLs, mirrors or generic mixed feeds assigned to unsupported protocols. Preserve imported/offline profiles and all existing sources.

## 6. Country catalogue and protocol folders
Provide a complete ISO 3166-1 country/territory catalogue with stable alpha-2/alpha-3 identifiers, localized names and searchable UI. Selecting a country must constrain actual server discovery, not just displayed labels. Country must come from trusted endpoint metadata or an explicit successful geolocation result; unknown stays unknown. Preserve all existing entries and aliases, including KP / North Korea. Keep independent protocol/provider folders and allow explicit protocol-only connection without silent protocol substitution.

## 7. TCP / UDP / traffic transformation inventory
Review the following as compatibility profiles, defensive analysis or isolated-lab simulations:
- TCP Desync, SYN Data Injection, TCP Timestamp analysis, overlapping sequence / seqovl, randomized segment delay, OOB data, segment boundary management
- IP-level UDP fragmentation, UDP length/padding, packet-size distributions, constant-rate flow profiles, adaptive traffic scheduling
- Chameleon / Genome, STUN mimicry and optional attributes, LSTM-based mimicry, schedule-driven obfuscation / obfsgen
- TCP/IP fingerprint alignment and analysis, JA3 / JA4 compatibility, ECH compatibility, HTTP/2 frame compatibility, GREASE extensions
- Protocol Availability Radar, CircumVolve, FlowPaint, DeepEvade, TS-Morph, gutd v3, AmneziaWG 2.0 compatibility
- SIP/RTP and Syslog transport compatibility, DNS phonotactics, stateless DNS transport, ICMP tunneling compatibility
- TiredVPN, TrustTunnel, CenShaper, UDPN, UPGen, Proteus, Yume, Qeli, relative timing analysis

Any packet confusion, sequence injection, third-party traffic disruption, route hijacking or covert data extraction remains isolated-lab / defensive simulation only. Do not ship it as an operational attack or use it against third-party networks.

## 8. DPI tools and research references
Maintain a deduplicated reference inventory (not automatic executable dependencies) for Zapret, ByeDPI, GoodbyeDPI, SpoofDPI, GreenTunnel, B4, DPYProxy, sni-spoof, snispf-core, snix, ZeroDPI, SpoofGUI, rstaspoof, Netrix, RIPDPI, PowerTunnel, NoDPI, Unicorn HTTPS, Paqet / paqctl, Hedioum-Pool-Tunnel, geektls, horaa-tls, evadedpi, geçit / Gecit, Sheas-Cealer, hostfakesplit, fakedsplit, fakeddisorder, FakeSNI, sni-scanner, Spoof Tunnel, nixort-iprotator, FakeDNS, NoizDNS, syndata, synack, multisplit, split-seqovl, fragment, autottl, oscillate, random and escalate.

Additional research references: Phoenix, Mimic, Project Chronos, Chameleon, mimicry-pt, AnyTLS-RS, Huma, AdullamoT, DoNotSurf, LocalStream, slipstream-rust, Ping Tunnel, DNSTT, ScrambleSuit, FinalMask, Vane, packetveil and gutd v3. Repeated names use aliases to one stable reference record. A reference is not an integration claim.

## 9. TLS, ClientHello and REALITY
Track TLS 1.2/1.3, TLS fingerprint profiles, JA3/JA4 analysis, ClientHello configuration/padding/validation, TLS record padding, session resumption, extension compatibility, GREASE, ECH configuration/preservation/retry, ALPN selection/fallback, certificate validation, cipher suites, curve preferences, min/max TLS versions, handshake diagnostics, SNI/Host/header preservation, HTTP/2 stream/frame compatibility, HTTP/3, QUIC version negotiation/migration, domain-fronting compatibility, SNI padding and TLS-in-TLS compatibility.

For Xray/REALITY, preserve and validate REALITY parameters, VLESS + XTLS, target, serverNames, privateKey, shortIds, fingerprint, spiderX, ALPN, TLS versions, cipher suites, curve preferences and supported Xray extensions. FinalMask and Vane are compatibility/research references unless an existing runtime can actually execute them.

## 10. Config Forgery
Complete the existing configuration engine; do not create a duplicate engine. Support round-trip serialization, lossless import/export, validation, IP/domain/range/pool, host/SNI/DNS/port, TLS/fingerprint/ALPN/ECH/certificate/security parameters, headers, HTTP Host, WebSocket host/path, REALITY, CDN, endpoint, fragment/segmentation settings, and preservation of unknown fields/extensions.

Required parameter inventory (validate against the actual installed core/version): target, serverNames, privateKey, shortIds, fingerprint, spiderX, alpn, minVersion, maxVersion, cipherSuites, curvePreferences, disable_sni, insecure, rejectUnknownSni, echConfigList, echServerKeys, packets, lengths, delays, maxSplit, type, rand, randRange, delay, limitFallbackUpload, limitFallbackDownload, mldsa65Seed, mldsa65Verify.

Unknown values must be preserved or explicitly rejected; never silently drop or remap them. Do not disable certificate validation merely to make a modified SNI connect.

## 11. Capability statuses and evidence
Allowed states: SUPPORTED, APPLIED, VERIFIED, UNSUPPORTED, INVALID, NOT_APPLIED, PENDING, DEGRADED, EXPERIMENTAL, DEPRECATED, REQUIRES_RESTART and VALIDATION_FAILED.
- SUPPORTED means the exact runtime/version/platform supports it.
- APPLIED means the setting was applied to the active runtime/config.
- VERIFIED requires observed runtime behavior, real end-to-end tunnel traffic and recorded DNS/IP leak checks; a JSON value, CONNECTED event, DNS answer or TCP-open is insufficient.
- Other states must retain explicit reasons.

Every registry item has stable Capability ID, display name, category, description, owner engine/subsystem, adapter, supported core/version/platform, required parameters, defaults, compatibility, resource requirements, security class, runtime/test status, evidence, failure reason, recovery and deprecation metadata. Aliases must not collide.

## 12. Transport / tunneling compatibility inventory
Review Hysteria 2, Shadowsocks-2022, Shadowsocks-Rust/libev, wstunnel, Cloak, GoQuiet, Trojan/Trojan-Go, AnyTLS-RS, Huma, ScrambleSuit, mimicry-pt, TiredVPN, TrustTunnel, MASQUE, HTTP CONNECT-UDP / CONNECT-IP, HTTP/2 CONNECT, HTTP/3 CONNECT, WebTransport, QUIC DATAGRAM, TCP-over-QUIC, UDP-over-TCP, WebRTC DataChannel, WebSocket Upgrade, TLS tunnel, MPTCP, Snell, ShadowTLS v1/v2/v3, NaiveProxy, Mieru, Juicity, TUIC, Brook, Phantun, udp2raw, kcptun, gost, SoftEther, Snowflake, meek, obfs4, obfsproxy, conjure, fte, marionette, iodine, dns2tcp, icmptunnel, ptunnel, heyoka and Hans.

If a technology needs a new independent VPN core, do not add it. Record it as unsupported/reference-only or implement a compatible adapter only if the existing runtime exposes the required interface. Combination claims require real runtime support and tests.

## 13. DNS and alternate standard transports
DoH, DoT, DoQ, ODoH, DNSCrypt, DNS Stamp, encrypted bootstrap, HTTP/3 DoH, resolver selection/failover, health monitoring, cache, recovery, validation and DNS leak detection. DNS tunneling, NTP, SMTP, IMAP, POP3, FTP, SSH and GRE are compatibility-only unless a standard, authorized endpoint and an existing runtime integration are present. Do not create covert exfiltration channels or bypass another party's access controls.

## 14. Reference clients and Tor compatibility
Use sing-box, Hiddify, NekoBox, v2rayN, v2rayNG, AmneziaVPN, INCY, CyberGhost, Proton VPN, NordVPN, ExpressVPN, Tor Browser, Orbot, Tor Expert Bundle, Lantern, Ceno, Lyrebird, Snowflake, WebTunnel and Tor bridge distribution as documentation/UI/compatibility references only; do not bundle another client or VPN core.

Tor compatibility references: WebTunnel, meek-azure/google, Connection Assist, bridge discovery/bootstrap, Snowflake broker, WebTunnel bridge, obfs3 legacy and Dust legacy. No Tor core is added by this specification.

## 15. Smart Pilot, routing and recovery
Integrate adaptive transport selection, multi-protocol health monitoring, failover, continuity, endpoint failover, network-change recovery, Wi-Fi/cellular handover, IPv4/IPv6 selection, NAT traversal, MTU/PMTU discovery/recovery, congestion adaptation/BBR only when supported, per-app routing, split tunneling, domain/IP/CIDR routing, endpoint reputation/health, bridge health, persistent failover state, recovery scheduling, fallback chains, fingerprint diagnostics, quality history and failure classification.

Global and domestic health are separate. Require multiple independent probes, route and TLS/HTTPS response evidence, latency/loss/stability windows, interface/network generation and confidence/expiry. A global failure must not invalidate a healthy domestic path. A path is useful only after actual traffic evidence. Offline decisions must work without cloud services.

## 16. Resource and security controls
CPU/RAM, buffers, sockets, connection pools, background scheduling, battery-aware/resource-aware scanning, IPv4/IPv6 and DNS leak protection, Kill Switch compatibility, certificate validation, secure key storage, mTLS gateway authentication, config integrity, audit logs, safe rollback, failure recovery and permission validation.

## 17. Verification matrix
Add independent tests for serialization/deserialization, config round-trip, unknown-field preservation, Host/SNI, TLS fingerprints, ALPN, ECH preservation, headers, fragment configuration, transport/protocol compatibility, IPv4/IPv6, resource use, failure recovery, rollback, real authorized tunnel traffic, DNS/IP leaks, Wi-Fi-to-cellular transition and long-duration stability. Destructive or third-party-impact tests are isolated simulations only.

## 18. Development and delivery workflow
1. Start from the exact owner-supplied ZIP; inspect its complete source and manifests.
2. Record repository branch, commit, PR and CI baseline separately; do not silently substitute another branch's source.
3. Identify existing functionality before editing; preserve user data and all existing features.
4. Implement a coherent, integrated change set under the single engine; no new VPN core.
5. Run unit/integration/regression tests and three review passes: architecture, security/stability, final diff/tests.
6. Run CI and Android build; report CI vs real-device/carrier/tunnel tests separately.
7. Work on a development branch and PR only; never change main without owner permission.
8. Produce the final ZIP from exactly the validated commit.

## 19. Mandatory final report
For each capability report IMPLEMENTED, TESTED, VERIFIED, DEPLOYED, PRODUCTION VERIFIED, IN DEVELOPMENT, PLANNED, UNSUPPORTED or FAILED. Include changed files, implemented features, adapters, successful tests, real-traffic evidence, incompatibilities, experimental items, remaining defects, CI, build, real-device status, final commit, PR and commit-matched ZIP.

## 20. Acceptance
Success requires one central lifecycle engine, no new VPN core, preservation of existing features/data, real runtime integration for every claimed executable capability, lossless configuration handling, evidence-based statuses, passing regression/CI and explicit disclosure of unsupported items. No untested capability may be called VERIFIED or PRODUCTION VERIFIED.
