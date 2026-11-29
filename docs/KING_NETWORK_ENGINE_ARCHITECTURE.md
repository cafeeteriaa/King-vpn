# KING VPN — Unified network engines and evidence arbitration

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
