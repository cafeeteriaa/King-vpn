# KING VPN — 15-engine architecture and HyperConnect

This document extends the existing 13-engine Net Melli subsystem registry. The
original 13 remain owned by `KingNatSubsystemEngine`; engines 14 and 15 are
cross-cutting VPN services and are not duplicate Net Melli scanners.

## Engine 14 — KING Adaptive Performance Engine

File: `lib/king_adaptive_engines.dart`

Responsibilities:
- Rank servers using recent measured throughput, median speed, ping and evidence age.
- Reject stale or unmeasured speed observations as proof of a ready standby.
- Re-measure active-tunnel throughput through the local core proxy every two minutes.
- Detect sustained active-throughput degradation from new timestamped samples.
- Track rolling RTT jitter and packet loss from live Global or domestic tunnel
  probes; use these as congestion penalties and additional degradation signals.
- Clear path-specific performance history whenever the network identity changes,
  preventing stale Wi-Fi/carrier samples from biasing a new route.
- Require repeated degradation observations before suggesting a performance failover.
- Apply a 20% measured-throughput advantage for speed-led replacement; the
  existing ping-based stable-switch policy remains available.
- MTU/MSS variants remain owned by the existing Net Melli configuration
  optimizer; this engine does not rewrite a live TUN MTU without path evidence.
- Recheck the new server after connection and roll back when its measured speed
  is materially worse than the previous server.

The engine uses existing measured `Server.speed`, `speedHist`, `speedAt`,
`ping` and `checkedAt` evidence. It does not infer throughput from ping,
DNS, TCP reachability or a TLS handshake. Throughput measurements are sent
through the active core's local HTTP proxy (`viaCore: true`), not DIRECT, so
the measured bytes belong to the VPN route. In Global mode it uses the fixed
Cloudflare test object. In Net Melli mode it samples two independently
reachable domestic tunnel-test destinations and records their returned-payload
throughput as an estimate; those pages are not fixed-size benchmark files, so
the result is lower-confidence than the Global fixed-object measurement.

## Engine 15 — KING Zero-Leak Security Engine

Files: `lib/king_adaptive_engines.dart`,
`android_src/KingVpnService.java`, `patch_plugin.py`

Responsibilities:
- Require IPv4 and IPv6 default routes when establishing the full-tunnel VPN.
- Fail closed if either default-route configuration step throws.
- Apply the same IPv6 fail-closed guard to the default
  `flutter_v2ray_client 3.5.0` service through the build-time plugin patch.
- Keep the application itself inside the VPN; only protected core sockets bypass
  the TUN to prevent routing loops.
- Expose an explicit route-policy predicate for regression tests.

Android Always-on VPN / lockdown is controlled by Android and the user. This
engine does not claim it can silently enable OS lockdown, nor does route
configuration alone prove that no packet can leak on every device/network.
Physical leak testing remains required.

## HyperConnect — continuous fast-server reserve

HyperConnect is a cross-cutting capability, not engine 16.

- Connect to the first usable server without waiting for a full speed ranking.
- Put up to two servers with fresh ping and core-delay preflight evidence
  at the front of the live stability pool and native failover list.
- Exclude the active configuration by stable key, including duplicate object
  instances, so a duplicate cannot occupy a standby slot.
- Rank those two by fresh measured throughput whenever available; otherwise
  use ping as a lower-confidence fallback rather than pretending speed is known.
- A standby is a preflighted configuration, not a second running TUN. Real
  tunnel-traffic proof is required after it becomes active.
- Re-measure the active route on a two-minute cadence to make sustained speed
  degradation observable; a failed speed endpoint alone does not tear down a
  working tunnel.
- Retain the existing cold failover reserve after those two preferred entries.
- Periodically refresh standby ping evidence through the existing scanner/watch
  lifecycle.
- If active throughput drops across consecutive new measurements, prefer a
  materially faster evidence-qualified standby.
- Evaluate throughput degradation on the normal 75-second watchdog cadence;
  it is not blocked by the longer latency-only switch cooldown.
- Use an independent two-minute cooldown for throughput-led swaps and retain
  the ten-minute cooldown for latency-led swaps, with a shared four-swaps/hour
  safety ceiling and post-switch speed rollback.
- If active speed degrades but no standby has fresh throughput data, try the
  best ping-preflighted standby and roll back if it is more than 10% slower in Global mode or 15% slower in Net Melli's variable-payload estimate.

### Important runtime boundary

The current Android service owns one `V2rayCoreManager` instance and one TUN
file descriptor. Its `bringUp` path stops the current core before starting the
replacement. The default Flutter plugin path remains selected
(`kOwnVpnService = false`); its build-time `patch_plugin.py` applies the same
IPv6 fail-closed route policy to `flutter_v2ray_client 3.5.0`, while the optional
owned-service path applies it directly in `KingVpnService.java`. These route
guards reduce a known bypass class but are not a device-wide proof against
every packet leak. The current pass can retain up to two ping-preflighted
standby configurations and use them for automatic replacement, but it cannot
truthfully claim two pre-running VPN tunnels or make-before-break /
imperceptible handover.

True zero-gap handover requires a supported multi-core or multi-session native
transport architecture, coordinated TUN routing, and device-level validation.
Until that exists, the implementation explicitly reports
`single_core_restart_fallback`; it does not disguise a break-before-make
restart as seamless switching.

## Engine count

The runtime `KingVpnEngineCatalog` is the canonical numbered catalog:

1–13. Existing Net Melli subsystem engines in
`docs/NET_MELLI_13_ENGINE_ARCHITECTURE.md`.

14. KING Adaptive Performance Engine.

15. KING Zero-Leak Security Engine.

HyperConnect remains a capability shared across the engines, not an additional
numbered engine. The Net Melli subsystem registry remains 13 engines; the
cross-cutting catalog exposes all 15 without duplicating Net Melli states.

## Validation status

The Dart regression tests in `test/king_adaptive_engines_test.dart` cover
performance ranking, stale evidence rejection, two-entry standby selection,
sustained speed-degradation detection, and dual-stack route-policy logic.

These tests are added but have not been executed in this editing session.
The Android route policy has not been built or tested on a device here.
No claim of CI success, zero packet leaks, multi-tunnel warm standby, or
production verification is made.
