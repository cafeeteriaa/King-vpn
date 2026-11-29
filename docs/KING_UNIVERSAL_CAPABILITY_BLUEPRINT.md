# KING Universal Engine — capability blueprint

> **Current readiness — 2026-11-29:** The adapter catalog has 11 descriptors; only Xray is integrated/selectable. Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG remain scaffold-only/adapter-required. OpenConnect is adapter-required; nthLink is provider-managed; Shroudly, ByeDPI and PowerTunnel are local transports. This blueprint reserves capability contracts; it does not claim that every listed capability has an operational adapter or passed production acceptance.

## Ownership
Exactly one top-level engine exists: `KingUniversalEngine` (`king_universal`). It owns connection lifecycle, cancellation generations, scheduling budgets, policy, recovery and Android TUN/core session boundaries. Capabilities are internal contracts/adapters; protocol cores cannot create another KING lifecycle, scanner scheduler, worker pool or TUN owner.

## Capability surface
The canonical registry reserves the feature surface across lifecycle/control/modes; Xray, sing-box, WireGuard, AmneziaWG, Shadowsocks, Hysteria 2 and OpenConnect adapters; TCP/UDP/QUIC/MASQUE, TLS fingerprinting and ECH; domestic/global/operator intelligence; IPv4/IPv6/NAT/MTU/network-change recovery; DNS/DoH/DoT/DoQ/privacy/failover; IP/domain/port/SNI/ALPN/CDN discovery; measured standby, handover and rollback; leak security; thermal/battery/memory/resource management; LAN/HTTP/Telegram integrations; diagnostics and AI-assisted repair.

## Maturity labels
- `foundation`: a foundation/integration exists; this is not a claim that every production acceptance test passed.
- `adapter_required`: contract reserved; compatible implementation and tests are still required.
- `research_only`: not executable until safe platform/core support and evidence exist.

Registering packet transformation does not imply raw packet injection or forgery. DNS answers, ping, TLS handshakes and config parsing are not tunnel proof. Tunnel health requires real requests through the active core/TUN and fresh independent measurements.

## Adding features
New functionality is registered as a capability with a family and maturity contract. It must use the shared lifecycle and scheduler. It may add/replace an adapter but may not add a top-level engine, independent worker pool, TUN or competing connection loop.

## Acceptance
Catalog integrity; architecture ownership review; runtime/security/resource review; regression review for prior modes/scanner/protocol/Net Melli behavior; CI tests and Android build; separate real-device tunnel and leak verification.
