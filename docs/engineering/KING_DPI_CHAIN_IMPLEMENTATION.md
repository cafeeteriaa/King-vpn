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

- The chain now rejects duplicate adapter IDs, malformed ALPN lists, stale/invalid path observations and underlays without an available address family.
- Every path, compatibility, transformation, TLS and tunnel-verification await is bounded by the profile execution budget; recovery has its own finite timeout.
- Adapter execution exceptions are handled according to the stage's required/optional contract. Cancellation is propagated to adapters through the cancellation predicate.
- The current Android CI blocker was traced to an app compile-classpath omission for the isolated Xray gomobile `Seq` class and an undefined legacy core fallback in `loadState`. The build preparation now adds the source-built Xray AAR as compile-only (the plugin remains the runtime owner) and legacy saved profiles default explicitly to Xray.
- These are source changes; CI must rerun before claiming the APK build is repaired. No live DPI adapter is claimed until a concrete core adapter and byte-counted tunnel probe are registered.
