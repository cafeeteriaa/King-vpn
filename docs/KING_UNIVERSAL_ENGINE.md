# KING VPN — Universal Engine and HyperConnect

> **وضعیت جاری — 2026-11-29:** این سند معماری را تعریف می‌کند، نه readiness تمام قابلیت‌ها را. رجیستری Adapter فعلی ۱۱ مورد دارد و فقط Xray integrated/selectable است. پنج پروتکل Hysteria 2، sing-box، Shadowsocks، WireGuard و AmneziaWG scaffold-only هستند و native runtime آن‌ها متصل نشده است. `kOwnVpnService=false` حفظ شده و مسیر فعال از سرویس VPN پلاگین استفاده می‌کند؛ سرویس سفارشی `KingVpnService` مسیر اختیاری و غیرفعال است. HyperConnect فعلی دو کانفیگ standby ذخیره‌شده را رتبه‌بندی می‌کند، نه دو تونل هم‌زمان؛ handover همچنان break-before-make است. هیچ تست واقعی دستگاه/اپراتور از این سند نتیجه نمی‌شود.

This document defines one top-level KING VPN engine. All connection, network, protocol, security, performance and recovery functions are capabilities under one lifecycle owner. Net Melli discovery
capabilities remain implemented by `KingNationalScannerCapability` and its adapters.

## Capability — KING Global Speed Scanner

File: `lib/king_global_speed_scanner.dart`

Global mode has its own ranking policy and does not reuse Net Melli's
reliability-first scoring. The high-confidence shortlist ranks only fresh, successful ping measurements
and excludes personal endpoints. Stale entries may remain as low-priority cold
fallbacks, but cannot qualify for the fresh standby shortlist.
Its weighted score gives 42% to measured RTT, 38% to fresh measured tunnel
throughput, 12% to observed packet loss, and 8% to observed jitter. Unknown or
stale throughput receives a conservative low-confidence value; it is never
treated as a measured speed or reused as a tie-break. Throughput tie-breaking
is permitted only when both endpoints have fresh measurements. Loss/jitter
penalties are applied only when timestamped RTT history exists.

This is a single-active-tunnel design: standby endpoints are ranked from their
fresh stored measurements, and a candidate's throughput is only confirmed when
it becomes active and is measured through the active core/TUN. It does not open
parallel tunnels or infer bandwidth from DNS, TCP reachability, or handshake
success. Net Melli retains its independent strategy and comparator.

## Capability — KING Adaptive Performance

File: `lib/king_capabilities.dart`

Responsibilities:
- Rank servers using recent measured throughput, median speed, ping and evidence age.
- Reject stale or unmeasured speed observations as proof of a ready standby.
- Re-measure active-tunnel throughput through the local core proxy every two minutes.
- Detect sustained active-throughput degradation from new timestamped samples.
- Require repeated degradation observations before suggesting a throughput failover.
- Apply a 20% measured-throughput advantage for speed-led replacement; the
  existing ping-based stable-switch policy remains available.
- Recheck the new server after connection and roll back when its measured speed
  is materially worse than the previous server.
- A standby is vetoed by throughput only when both its measurement and the
  active route's comparison measurement are fresh. A recent explicit zero
  result remains ineligible; an expired zero/stale cache is treated as unknown
  and is remeasured after handover rather than blocking the server forever.

This capability uses existing measured `Server.speed`, `speedHist`, `speedAt`,
`ping` and `checkedAt` evidence. It does not infer throughput from ping,
DNS, TCP reachability or a TLS handshake. Throughput measurements are sent
through the active core's local HTTP proxy (`viaCore: true`), not DIRECT, so
the measured bytes belong to the VPN route. In Global mode it uses the fixed
Cloudflare test object. In Net Melli mode it samples two independently
reachable domestic tunnel-test destinations and records their returned-payload
throughput as an estimate; those pages are not fixed-size benchmark files, so
the result is lower-confidence than the Global fixed-object measurement.

## Capability — KING Zero-Leak Security

Files: `lib/king_capabilities.dart`,
`android_src/KingVpnService.java`, `patch_plugin.py`

Responsibilities:
- Require IPv4 and IPv6 default routes when establishing the full-tunnel VPN.
- Fail closed if either default-route configuration step throws.
- Apply the same IPv6 fail-closed guard to the default
  `flutter_v2ray_client 3.5.0` service through the build-time plugin patch.
- Keep the application itself inside the VPN; only protected core sockets bypass
  the TUN to prevent routing loops.
- Expose an explicit route-policy predicate for regression tests.

Android Always-on VPN / lockdown is controlled by Android and the user. The
capability does not claim it can silently enable OS lockdown, nor does route
configuration alone prove that no packet can leak on every device/network.
Physical leak testing remains required.

## Untrusted endpoint boundary

All server-link imports pass the bounded parser/trust boundary before protocol
decoding. VMess validates its decoded endpoint; URI-based protocols validate
the parsed host with the same shared address classifier. The classifier rejects
private, loopback, link-local, shared, documentation, benchmarking, multicast,
reserved/future-use and other special-purpose IPv4/IPv6 ranges, including
IPv4-mapped IPv6 after applying the embedded IPv4 policy. DNS names are checked
again against the resolved socket peer before a TCP probe is accepted, reducing
the risk of a hostname resolving to a local or special-use address. This is an
endpoint-import/probe guard, not a guarantee that a remote server is trustworthy
or that all later core traffic is leak-free; those require independent evidence.

## Protocol teardown and failover barrier

Every adapter teardown is serialized through the Universal Engine's shared
barrier. A failed disconnect is retained by adapter identity and blocks any
new protocol activation; successful teardown of a different adapter cannot
clear that failure. An explicit disconnect retries the exact failed adapter
instance. Diagnostics expose failed adapter IDs and error classes without
including configuration contents or credentials. Cancellation after startup
or traffic verification follows the same teardown path and never suppresses a
native stop failure.

## Protocol fallback — one owner, evidence-gated

The former standalone `KingAutoSwitchCoordinator` lifecycle is retired. Its
useful connection behavior now lives in `KingUniversalEngine.connectProtocolAdapters`,
`disconnectProtocolAdapter`, and
`recoverProtocolAdapterFromTrafficFailure`.

- Adapter order comes only from the canonical protocol-adapter registry.
- Duplicate adapter IDs are rejected before any core is started.
- An adapter that is unavailable or not marked selectable is never invoked.
- A successful core start is not enough: either the adapter must provide
  verified tunnel-traffic evidence or its `verifyTraffic` operation must pass.
- A failed or unverified adapter is torn down before the next selectable adapter
  is attempted; a teardown failure halts fallback rather than risking two cores.
- New connection/cancellation generations fence stale connect and verification
  completions. A late successful start is torn down instead of being promoted.
- The active adapter is re-probed for real tunnel traffic on duplicate connect
  requests; a failed or throwing health probe cannot be reported as connected.
- A failed active health probe tears down that exact adapter before fallback;
  teardown failure remains recorded and blocks a replacement core.
- Queued reconnects wait for a stale/cancelled flight to unwind and release TUN.
  An explicit disconnect or newer generation fences queued work from restarting.
- The real Android VPN start path now enters the universal engine through the
  Xray adapter; scanner-only and local-proxy starts retain their distinct legacy
  semantics and do not claim device-TUN ownership. Server changes use explicit
  healthy-adapter replacement: verify the current tunnel, serialize its teardown,
  then start the new Xray config under the same adapter/lifecycle owner.
- User disconnect routes through the active adapter and waits for its core/TUN
  shutdown before a replacement connection may begin.
- The active adapter is retained by the single engine and explicit disconnect
  or traffic-failure recovery is serialized through its teardown barrier.
- Disconnect first invalidates and joins any in-flight startup or active-tunnel
  health probe, then tears down the retained adapter; native shutdown never races
  a still-running traffic verification. Disconnect is single-flight: concurrent
  shutdown requests join one native teardown operation. A connect requested
  during shutdown waits for completion
  before starting; a newer explicit disconnect fences that queued reconnect.
  This prevents a just-released TUN from being reacquired while an earlier
  disconnect caller still reports shutdown in progress.

Current integration boundary: Xray is the only selectable core. WireGuard has
an integration path recorded, while the other protocol adapters remain
non-selectable until their native runtime, shared-TUN behavior, and real traffic
verification are implemented and tested. This preserves the fallback contract
without pretending unintegrated cores are operational.

## HyperConnect — continuous fast-server reserve

HyperConnect is a capability governed by the single KING Universal Engine.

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

## Engine count and capability ownership

`KingUniversalEngine` is the only top-level connection engine (`engineCount = 1`,
ID `king_universal`). The capability registry entries are capability IDs exposed
by its snapshot and scheduled through its shared lifecycle. Their useful logic
remains in capability implementations; none may start a competing connection
loop, worker pool, or Android TUN owner. Protocol cores such as Xray remain
pluggable transport adapters, not additional KING orchestration engines. Their readiness and selectable status are exposed in the Universal Engine snapshot.

HyperConnect is also a shared capability, not a second engine. The active plugin
service continues to own one active core/TUN and currently uses break-before-make
replacement; the optional custom service is not selected by default.

## Historical validation snapshot — prior commit

The Dart regression tests in `test/king_universal_capabilities_test.dart` cover the
one-engine/expanded capability-registry contract, performance ranking, stale evidence rejection, two-entry standby selection,
sustained speed-degradation detection, and dual-stack route-policy logic.

GitHub Actions run 46203127526 passed on commit `afecd5a67bea47caf22c0326855a82c60d311ca4`, including focused scanner tests, Net Melli IPv4/IPv6 tests, full unit tests, four-million offline-resource soak, Dart analysis, optimized ARM64 release APK build, and source/APK artifact packaging. The subsequent Android resource telemetry wiring (battery, thermal state, metered network) is included in that commit and was compiled by this run.
The Android route policy and resource behavior have not been independently tested on a physical device here.
No claim of CI success, zero packet leaks, multi-tunnel warm standby, or
production verification is made.

Current branch CI, artifact SHA and device-test status are maintained in `CONTINUATION.md` and `FINAL_HANDOFF_FA.md`; do not reuse the historical run above as evidence for the current HEAD.

## Capability runtime execution contract

The catalog is descriptive, not proof of implementation. Runtime handlers must be explicitly registered against an existing capability ID and execute through `KingUniversalEngine.executeCapability`, which passes a typed input payload and generation token through the engine's shared single-flight scheduler and generation scopes. Unknown IDs and `research_only` entries fail closed; an `adapter_required` entry remains unavailable until its real adapter registers. Runtime snapshots distinguish catalog readiness, registered handlers and active flights. A handler must check its supplied generation before committing asynchronous results. This contract does not automatically make every catalog entry operational.


## Six-protocol scaffold (2026-11-29)

The selected protocol set is Xray, Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG. The new lib/king_six_protocol_scaffold.dart defines the six-entry catalog, protocol-specific configuration-shape validation, an injected native-driver contract, a fail-closed runtime adapter shell, and credential-safe diagnostics.

Readiness is explicit: Xray remains the existing integrated Android core. Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG are scaffold-only; this change does not claim their native runtimes are integrated. A missing native driver returns unavailable. Even after native start, explicit real-tunnel-traffic verification is required; failed verification triggers stop and cannot promote the adapter. The scaffold creates no independent TUN, scheduler, retry loop, background worker or connection lifecycle. Native implementations must be injected under KingUniversalEngine.

This is the structural foundation only. Dependency pinning, license review, Android ABI packaging, native start/stop integration, shared-TUN compatibility, source quality verification, and physical-device traffic/leak tests remain follow-up gates.
