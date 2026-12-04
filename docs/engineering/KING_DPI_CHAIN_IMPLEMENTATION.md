# KING VPN — DPI chain and seven-core integration checkpoint

Date: 2026-12-03

## Seven immutable target identities

The chain uses the seven project targets and does not create an eighth core:

| Target | Stable core ID | Android runtime adapter ID | Runtime group |
|---|---|---|---|
| Xray / V2Ray | `xray` | `xray` | `libv2ray` |
| sing-box | `sing_box` | `sing_box` | `libbox` |
| Hysteria 2 | `hysteria2` | `hysteria2` | `libbox` |
| Shadowsocks | `shadowsocks` | `shadowsocks` | `libbox` |
| WireGuard | `wireguard` | `wireguard` | `libbox` |
| AmneziaWG | `amneziawg` | `amneziawg` | `awg-go` |
| nthLink / Leaf | `nthlink` | `nthlink` | `leaf` |

The four libbox-backed target identities remain separate profile/adapter identities even though they share one process/runtime. WireGuard and AmneziaWG remain distinct. The Android service registry remains the lifecycle authority and is not replaced by this Dart-side matrix.

## Chain order

1. Validate the selected profile, destination and stable core identity.
2. Observe underlay address-family/network evidence.
3. Ask the injected core/protocol compatibility checker; a catalog label alone is insufficient.
4. Select only concrete registered transport adapters.
5. Apply only adapter-supported segmentation/padding/alternate-transport stages.
6. Require TLS peer-validation evidence.
7. Require bidirectional tunneled request/response byte evidence.
8. Invoke the configured recovery callback after a failed stage; report whether recovery was attempted and succeeded.

The unified protocol-transport phase now resolves core IDs through the same seven-target matrix before looking up catalog/runtime state. Unknown IDs fail closed. Alias normalization is explicit (`sing-box`, `v2ray`, `hy2`, `ss`, `wg`, `awg`, `leaf`).

## Existing configuration engine

`KingConfigProfileTransformationEngine` remains the configuration transformation owner. The existing `KingConfigurationTransformationPhaseAdapter` remains the unified-engine boundary for profile preparation and rollback metadata. A serialized configuration is not proof of native application; live runtime binding and tunnel verification remain separate gates.

## Scope and evidence boundaries

This checkpoint does not claim that every inventory item is an executable packet-level transformation. Concrete adapters must be registered by the actual selected core and must report evidence. Unsupported kernel/native packet hooks, third-party traffic disruption, route/channel hijacking and covert extraction remain non-operational and confined to isolated defensive research/simulation. Do not mark catalog-only entries APPLIED or VERIFIED.

CI, APK build, physical-device tunneled traffic, DNS/IP leak tests, network handover, resource measurements and production verification are separate acceptance gates. The active Xray path and all seven target identities must remain preserved. No main-branch change is part of this checkpoint.


## Reliability hardening added in the continuation

- The chain rejects duplicate adapter IDs, malformed ALPN lists, stale/invalid path observations and underlays without an available address family.
- Path detection, core compatibility, strategy adapters, TLS validation and tunnel verification are bounded by the profile execution budget; recovery and post-recovery verification have separate finite deadlines.
- Recovery is not reported as successful until a fresh bidirectional tunnel check succeeds. A recovery callback returning `true` alone is not sufficient.
- The chain is now wired into the unified recovery phase. It consumes the existing `natCfg`/configuration-profile result, retains its fingerprint and transformation status, checks the seven-core compatibility matrix, and reuses or refreshes the active tunnel's HTTP request/response evidence.
- The live probe is pinned to the app-owned local HTTP proxy (no direct-network fallback). It records application-layer request-line/header bytes and actual response-body bytes; these are not claimed to be TCP packet counters or proof of a particular on-wire segmentation pattern.
- TLS remains owned by the selected core in this integration. The coordinator does not claim independent TLS peer validation when the core exposes no such telemetry. No per-core packet-level segmentation, padding or alternate-transport adapter is claimed until a concrete adapter is registered and tested.
- The current Android CI blocker was traced to an app compile-classpath omission for the isolated Xray gomobile `Seq` class and an undefined legacy core fallback in `loadState`. Build preparation now stages the source-built Xray AAR as compile-only (the plugin remains runtime owner) and legacy saved profiles default explicitly to Xray.
- CI must pass before claiming APK build repair. No physical-device, carrier, leak or production verification is claimed.

## Unified-engine execution boundary

The chain is now invoked from the unified adaptive-recovery phase after profile preparation and transport intelligence. It consumes the selected profile's endpoint/core/protocol metadata, underlay address-family observations, and the active tunnel's byte-counted HTTP request/response probe. The probe uses the local proxy only in proxy mode; full-device VPN mode uses the operating-system VPN route directly. A recovery callback is not accepted as success until a fresh bidirectional probe passes.

The application currently registers no native packet-segmentation, padding, alternate-transport, or independent TLS-peer adapter in this chain. Those stages remain unavailable unless an actual engine-backed adapter is registered. The chain must not report those transformations as applied merely because a profile was generated. TLS performed internally by a protocol core is not independently attested by the Dart-side probe. No third-party service identity impersonation is implemented.

## Core-aware profile validation and transformation boundaries (2026-12-03)

- The live configuration proposal now dispatches compatibility checks by the detected core identity. Xray retains its detailed Xray schema validator; non-Xray profiles use the separate structural validator in `lib/king_core_config_validation.dart`.
- The non-Xray checks are deliberately structural only: libbox JSON outbound shape/type checks, WireGuard/AmneziaWG INI section/key checks, and Leaf's native text-section/proxy-entry checks. They do not replace libbox, AmneziaWG, or Leaf native parser/startup results.
- The Leaf format check follows the pinned JNI path: `KingLeafNative.run` forwards the supplied configuration string to the Leaf FFI `leaf::config::from_string` parser. JSON TUN profiles are therefore not treated as valid Leaf text configurations.
- The legacy NAT transformation composer is Xray-schema-specific. It is now explicitly bypassed for profiles detected as non-Xray in both `_natCfgRaw` and `_natApplyRuntimeTransformationProfile`. This prevents Xray-only JSON rewrites and Xray compatibility checks from corrupting or falsely rejecting non-Xray profiles.
- The libbox TUN normalizer now preserves explicitly configured TUN addresses and MTU, validates MTU range, and preserves an explicit `route.auto_detect_interface` choice. `auto_route=false` remains an intentional ownership invariant because Android's `VpnService` owns the default routes.
- Native transformations for libbox, AmneziaWG and Leaf are not claimed as implemented by this change. They must be added through core-native schema adapters and validated against each engine's own parser/runtime. No third-party service identity impersonation is part of the transport-resilience scope.
- New tests cover non-Xray structural validation, Leaf format gating, NAT Xray-only boundaries and preservation of libbox TUN policy. CI and runtime acceptance remain pending until the current head's workflow completes.

## Unknown profile extension reporting (2026-12-03)

- The NAT profile bridge now forwards dynamically discovered extension keys through the profile engine's extension channel.
- Unknown fields remain preserved across profile serialization and are explicitly reported as `UNSUPPORTED`; they are not injected into Xray JSON without a schema-specific adapter.
- This closes a reporting gap where future profile fields could survive storage but be omitted from the runtime capability report.
- A source-level regression guard verifies that extension keys are added to the NAT component transaction and that the engine reports them without injection.

## Expanded libbox profile structural validation (2026-12-03)

- The shared libbox profile preflight now validates the JSON object/list shape of common native root sections without rewriting or dropping unknown keys.
- Inbound and outbound entries require a non-empty native `type`; optional tags must be strings and unique within their respective lists.
- DNS server collections, route rule collections, and route final tags are checked for native JSON shape.
- Hysteria 2, Shadowsocks, WireGuard and AmneziaWG still retain their distinct requested core identities and required outbound-type checks.
- These checks are structural preflight only. The native libbox parser and a successful live connection remain the authority for actual compatibility.

## WireGuard and AmneziaWG INI validation (2026-12-03)

- INI parsing is now section-aware: the interface block is distinct from each peer block, and repeated peer blocks are retained independently.
- Interface private keys and every peer public key are checked in their proper sections; peer endpoint ports and AllowedIPs structure are checked before runtime handoff.
- AmneziaWG obfuscation parameters are required in the interface section, with basic jitter-range and ordering checks.
- These are preflight checks, not a replacement for the native WireGuard/AmneziaWG parser or a live handshake.

## Native WireGuard and AmneziaWG preflight alignment (2026-12-03)

- WireGuard INI preflight now mirrors the actual libbox converter's mandatory fields: a valid 32-byte base64 private key, interface CIDR address, per-peer 32-byte public key, endpoint, and AllowedIPs CIDRs.
- Optional preshared keys and persistent keepalive values are validated before the Kotlin converter is invoked; MTU is checked against the runtime's accepted range.
- CIDR parsing uses the platform IP parser and enforces IPv4/IPv6 prefix bounds rather than checking only for a slash.
- AmneziaWG is kept on its native INI parser path; sing-box JSON is not accepted as an AmneziaWG profile.
- These checks remain preflight only. The AmneziaWG upstream `Config.parse`, libbox parser, handshake and real tunnel traffic remain the final runtime authorities.

## Leaf FFI format compatibility correction (2026-12-03)

- The pinned Leaf `config::from_string` implementation attempts its JSON parser first and falls back to the native `.conf` parser. KING's preflight now mirrors both accepted formats rather than incorrectly rejecting JSON.
- Leaf JSON checks use Leaf's native `protocol` discriminator and `router` schema, not sing-box's `type` and `route` fields.
- Native `.conf` checks validate Proxy entries, endpoint ports and Proxy Group actor structure. The `[General]` section is optional in the pinned parser and is no longer incorrectly required.
- The Leaf native parser remains the final authority; these checks do not claim that every optional Leaf setting has been semantically validated.

## Native libbox profile transformation engine (2026-12-03)

- Added `KingLibboxProfileTransformationEngine` as a separate composer for the sing-box/libbox native JSON family used by sing-box, Hysteria 2, Shadowsocks and WireGuard profiles.
- The composer deep-merges DNS, route, log, NTP, certificate, experimental, inbound and endpoint sections; composes selected native outbound components; and appends complete native outbounds. Unknown source fields and vendor extensions survive JSON cloning and merge.
- It never maps Xray-only fields into libbox. Root sections are allowlisted, outbound identity/type are immutable during component patches, ambiguous target selection is rejected, and additions with duplicate tags are rejected.
- Composition is atomic: native structural validation runs on the complete candidate and the original profile is returned on any failure. A serialized `APPLIED` result is not native parser acceptance, successful core startup, or verified tunnel traffic.
- The engine is currently a dedicated composition API with unit coverage; the app's existing NAT/Xray profile builder does not yet invoke it for user-supplied libbox transformation requests. A future UI/settings bridge must supply explicit profile patches before claiming end-to-end integration.

- Added `ownVpnApplyLibboxProfileTransformation` as the profile-facing dispatch entrypoint. It detects the native core, rejects non-libbox formats without rewriting them, applies explicit patches through the libbox composer, and returns a serialized profile only for an `APPLIED` result. This API is not yet wired to a user-facing settings screen or the live connection-start path; no runtime application is claimed.

- Extended libbox outbound preflight for common native component families: server/port, TLS enabled/server name/ALPN/uTLS/Reality/ECH object shapes, transport type/path/headers, and multiplex enablement/protocol/limits. These are structural checks only; version-specific native option semantics still belong to the pinned libbox parser.


## Native Leaf JSON profile composition (2026-12-03)

- Added `KingLeafProfileTransformationEngine` for Leaf's JSON profile format, using Leaf's `protocol` discriminator and `router` root rather than libbox's `type` and `route` schema.
- The composer atomically merges supported Leaf root sections (`log`, `dns`, `router`, `inbounds`), composes one explicitly selected proxy outbound, and appends complete protocol outbounds.
- Outbound protocol and tag identity are immutable during component patches; ambiguous proxy targets, duplicate tags, unknown root sections and invalid complete candidates are rejected without changing the source.
- Unknown source fields and vendor extensions survive round-trip composition. Native Leaf `.conf` files are intentionally not passed through the JSON composer and remain unchanged with an explicit `UNSUPPORTED` result.
- Added a profile-facing dispatch function and Dart/source-guard tests. This is serialized profile composition only; Leaf FFI parsing, runtime startup and real bidirectional tunnel traffic remain separate verification gates.


## Fresh runtime-evidence acceptance (2026-12-04)

- DPI strategy, TLS peer-validation and tunnel-verifier evidence must be observed during the current run. Observations older than two minutes or more than 30 seconds in the future are rejected.
- Tunnel-verifier evidence must originate from the registered tunnel verifier; TLS evidence must originate from the selected TLS adapter; strategy evidence must match the selected adapter identity.
- Post-recovery verification uses a new observation window. A recovery callback or cached pre-recovery byte counters cannot mark recovery successful.
- This hardening improves evidence provenance only. It does not claim that native packet segmentation, padding, alternate-transport, or independent TLS adapters are implemented.
