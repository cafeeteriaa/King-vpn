# KING VPN — Unified network engines and evidence arbitration

> **Readiness snapshot 2026-11-30:** `KingUniversalEngine` is the single lifecycle facade. `KingLegacyEngineCapabilityMap` is a migration/compatibility map only, not 15 executable engines. The adapter catalog contains 11 descriptors and only Xray is integrated/selectable. Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG remain scaffold-only/adapter-required. Smart Pilot TLS samples provide endpoint reachability evidence only; they do not prove tunnel traffic. KURSE must remain diagnostic/blocked for connection authorization until a fresh Android TUN and zero-leak attestation is available. Physical-device/carrier verification is still outstanding.

## Ownership

KING VPN has one lifecycle owner: `KingUniversalEngine`. The global speed
scanner, Net Melli scanner and evidence fusion engine are capabilities, not
independent connection engines. They share cancellation, resource budgets,
network-generation fencing and the universal capability registry.

## Independent route policies

- `KingGlobalSpeedScannerCapability` ranks global endpoints using fresh RTT,
  measured tunnel throughput, observed packet loss and jitter.
- `KingNationalScannerCapability` preserves Net Melli discovery and its
  reliability-first policy, including its existing DNS/IP/SNI and configuration
  variant capabilities.
- Neither policy imports the other policy's score or ranking weights.

## KING Evidence Fusion Engine (KEF)

File: `lib/king_evidence_fusion_engine.dart`

KEF is the new shared decision capability. It:
- filters malformed, future-dated and stale samples;
- requires distinct stable endpoint identities and a quorum of independent TLS/transport observations before declaring
  a route reachable or unavailable;
- preserves domestic and global summaries separately;
- chooses a route classification without blending their performance scores;
- reports DNS, transport, TLS and real-tunnel evidence as distinct facts;
- never claims VPN tunnel health from DNS, TCP reachability or TLS handshake
  alone; explicit verified tunnel traffic is required.

The universal facade exposes `KingUniversalEngine.fuseRouteEvidence`.
This function is an evidence-arbitration boundary, not a replacement for the
existing scanner implementations or their route-specific ranking algorithms.

## Verification

The unit test suite in `test/king_evidence_fusion_engine_test.dart` covers
route-score separation, domestic-only quorum, stale/future evidence,
malformed counters, DNS/transport versus TLS distinctions, and the requirement
for explicit real-tunnel traffic before claiming tunnel health.

CI status is authoritative for build/test results. Physical Android device and
carrier-network testing is still required before production verification.


## Unified Route Strategy Engine (KURSE)

File: `lib/king_unified_route_strategy_engine.dart`

KURSE is the new policy engine above the existing route-specific scanners. It
consumes KEF's independent domestic/global classification and produces an
explicit plan for one of three states: automatic route selection, Global Speed,
or Net Melli reliability-first. Manual mode selection never overrides failed
route evidence. An unavailable route remains eligible for bounded diagnostic
rediscovery so recovery is not deadlocked by the previous failure.

The Global Speed plan retains its own RTT/throughput/loss/jitter policy and
declares the additional adaptive-performance capability surface (congestion,
pacing, bufferbloat, operator learning, dual-stack path optimization and
MTU/PMTU). The Net Melli plan retains its reliability-first discovery,
operator-aware learning, durable scanner journal and configuration planning.
Neither route imports the other's ranking weights.

The zero-leak gate, shared worker budget and current network-generation token
are explicit plan inputs. A route can be selected for an attempted connection
only when independent route evidence says reachable, the generation is
current and zero-leak policy is ready. A tunnel-health claim additionally
requires independent tunnel-verified samples for that same route. Discovery
remains available for diagnosis/recovery when route quorum is missing, subject
to the shared resource budget and generation fence.

## Preservation of the 15 former engines

The 15 former engine responsibilities are retained as capability bundles in
`KingLegacyEngineCapabilityMap`: Connection Orchestrator, Network
Intelligence, Discovery, Scanner, Compatibility, Real Traffic Validator,
Config Intelligence, Network Identity, DPI & Traffic Transformation,
Capability Orchestrator, Multi-Capability Connector, AI Repair & Optimization,
Resource & Health Manager, Adaptive Performance, and Zero-Leak Security.
These are not 15 executable lifecycle owners. Each bundle resolves to a
capability in the canonical registry and remains under `KingUniversalEngine`.

Adaptive Performance now explicitly catalogs congestion control, packet
pacing, bufferbloat detection, operator-partitioned performance learning,
IPv4/IPv6 path optimization, loss/jitter monitoring and MTU/PMTU discovery.
Zero-Leak Security explicitly catalogs tunnel route enforcement, DNS leak
guarding, IPv6 leak guarding, network-change leak revalidation, secure DNS
control and Android lockdown coordination. Adapter-required entries remain
non-operational until their actual platform/core adapters and integration
tests exist.

## Integration boundary

KURSE is wired into the universal facade as a deterministic planning API and
has focused policy tests. The Smart Pilot bridge now supplies real endpoint-
attributed TLS attempts to KEF; these observations support route reachability
classification only and do not prove tunnel health or authorize connection.
Connection authorization remains blocked until the Android TUN and zero-leak
adapters provide a fresh attestation. Physical-device carrier tests and
external DNS/IPv4/IPv6 leak tests remain separate production acceptance gates.


## Live Smart Pilot evidence bridge and route-aware ranking

The fixed five-target domestic and five-target global HTTPS/TLS probe now
retains one `PilotRouteEndpointSample` per actual attempted endpoint. Stable
source identities are attached to the endpoint observation; aggregate
success counts are not expanded into synthetic samples. IPv6 enrichment
preserves the original endpoint observations and remains a separate path hint.

`refreshPilotNetworkEvidence` passes those endpoint observations into
`KingUniversalEngine.ingestPilotNetworkEvidence`. KEF receives one TLS
attempt per actually probed endpoint, with endpoint-specific latency and no
fabricated DNS/transport stage result. TLS reachability is still not tunnel
health: all pilot observations set `tunnelTrafficVerified=false`. The current
KURSE plan is diagnostic and explicitly blocks connection authorization until
a fresh Android zero-leak/TUN attestation is supplied.

Initial trusted server ranking now follows the selected route policy too.
Global mode uses the Global Speed comparator (fresh RTT, measured throughput,
loss and jitter); Net Melli retains the adaptive reliability comparator.
Unknown/stale servers remain fallback entries rather than being discarded.
This preserves the existing trust/quarantine filter before either ranking
policy runs.


## Runtime adapter capability negotiation

The shared protocol runtime shell now supports an optional live capability probe
through `KingProtocolCapabilityDriver`. Before a caller builds a profile that
depends on a transport feature, it can compare required and optional feature IDs
against the native runtime's actual report. Missing required capabilities block
the plan; unavailable optional capabilities are returned explicitly rather than
silently dropped. A driver that has not implemented capability reporting claims
no optional features. This is a negotiation contract only: it does not install
or activate sing-box/libbox, AmneziaWG Go, OpenConnect, or local transport
binaries. The adapter catalog therefore remains truthful: Xray is the only
currently integrated/selectable full-tunnel core until native drivers and
Android TUN integration are added and tested.

## Evidence inventory retention

The route evidence fusion input and adaptive-performance server cache no longer
truncate active evidence at the former fixed 4,096-item inventory ceiling.
Recent per-server RTT history is retained for the existing time-based evidence
window instead of being clipped to a fixed 20 samples. Subscription import no
longer truncates the fetched server list at 300 entries. Time-based freshness,
input validation, cancellation, and shared scheduling remain in place; these
are correctness and stability controls, not silent inventory ceilings.


## Android Xray tunnel-evidence bridge (2026-11-30)

The Xray lifecycle path now has a concrete Android evidence bridge:
`KingAndroidXrayNativeDriver` invokes the existing `king/vpn` service
channel, reads the service-owned `CONNECTED` state through
`kingVpnTunnelActive`, and requires an HTTPS response over the Android VPN
route before the existing TUN/latency checks can report success. The service
state is cleared before a replacement start, on failure/revoke, and on
destruction. Raw share URIs are rejected by this driver; it accepts complete
Xray JSON only.

This strengthens the existing Xray adapter's real-traffic gate. It does not
add another TUN service and does not claim that sing-box, Hysteria 2,
Shadowsocks, WireGuard or AmneziaWG native runtimes are integrated. Those
adapters remain non-selectable until their actual shared-TUN native bridges
and ABI builds exist.


## Inventory expansion and persistence update (2026-11-30)

The scanner's saved hot-endpoint traversal no longer truncates at 4,096
records. CDN prefix ingestion keeps every valid published prefix instead of
per-provider fixed counts. The former 100,000-IP and 20,000-server in-memory
gold-folder ceilings and the 20-server-per-retest ceiling have been removed.
Gold IP/server/DNS/scanner inventories now migrate from the legacy
`gold_v1` SharedPreferences snapshot into sharded `KingDiskInventory`
records, with streaming reads and per-shard atomic upserts. A server is no
longer discarded after one failed retest; a server is marked inactive only after three separately
scheduled failed confirmations, but its record is retained so it can recover on a later successful retest. Bounded pages, cancellation, per-request
timeouts, and memory-safe streaming remain as stability controls, not total
inventory ceilings.
