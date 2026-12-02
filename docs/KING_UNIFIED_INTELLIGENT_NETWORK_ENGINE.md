# KING VPN — Unified Intelligent Network Engine

Date: 2026-12-02

## Architecture

`KingUnifiedIntelligentNetworkEngine` coordinates nine logical domains through one `KingCentralExecutionResourceManager`, one event bus, one cancellation token per scan, one resource pool and the existing `KingUnifiedEngine` lifecycle/TUN owner. It does not create another Android VPN service or TUN owner.

The `KingScanPhase` enum preserves Phase 0–18. Concrete probes are injected through `KingNetworkPhaseProbe`; absent probes remain absent rather than being represented by fake successes. Probe results retain timestamp, state, confidence, latency, loss, throughput, traffic evidence and metadata.

## Policies

`KingScanPolicy` binds Net Melli / Global policy to a connection category, source kind, mode and optional protocol/provider/country. Net Melli classification requires multiple independent observations. Global scoring prioritizes measured download/upload and discounts results without actual data-plane evidence.

## Camouflage

`KingCamouflagePipeline` exposes exactly three ordered points: discovery/fingerprint analysis, supported configuration transformation, and post-apply verification/recovery. The selected core adapter must validate compatibility and preserve certificate checks.

## BGP / OSPF / BFD

`KingRoutingTelemetryProvider` is read-only. Telemetry is operational only when the provider marks the infrastructure authorized and provides an observation timestamp. This does not claim control over mobile carrier routing.

## Evidence and limits

- One central serialized queue deduplicates identical task keys and propagates cancellation.
- Heavy work is deferred when resource budgets are exceeded.
- Transient failures are retained; deletion requires three independent failures and explicit REJECTED state.
- DNS, ping, handshake and configuration do not prove tunnel traffic.
- Existing source preferences and SharedPreferences keys are untouched.
- This commit adds the central runtime contract and tests. Existing production probes still need adapters into the phase interface; an enum/interface is not evidence that native scanning is active. Device, carrier, leak and production verification are not claimed.
