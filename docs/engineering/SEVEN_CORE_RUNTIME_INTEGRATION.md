# KING VPN — Seven-core Android runtime integration contract

Date: 2026-12-02

## Scope

This workstream integrates only the seven existing target engines already named by the project:

1. Xray / V2Ray
2. Hysteria 2
3. sing-box
4. Shadowsocks
5. WireGuard
6. AmneziaWG
7. nthLink / Leaf

No eighth VPN core is introduced. Existing engines, user profiles, import formats, source catalogs, and connection modes must remain intact.

## Truthful runtime baseline

The current source baseline has one selectable executable full-device runtime: Xray through the existing `flutter_v2ray_client 3.5.0` path. The catalog/parser entries for the other six targets do not constitute runtime integration.

| Engine | Android integration path to implement | Current status |
|---|---|---|
| Xray | Preserve current Flutter V2Ray runtime and lifecycle | Existing runtime; regression-sensitive |
| Hysteria 2 | Native Hysteria client runtime or a separately versioned adapter backed by a supported runtime | Missing |
| sing-box | Build and embed the official Android `libbox.aar`; implement `PlatformInterface`, `OpenTun`, command-server lifecycle and callbacks | Missing |
| Shadowsocks | Use a maintained Android-compatible Shadowsocks runtime; provide a TUN-to-proxy path and profile translation | Missing |
| WireGuard | Integrate the official Android tunnel backend / GoBackend contract and socket protection | Missing |
| AmneziaWG | Integrate the AmneziaWG Android backend and AWG-Go runtime; preserve AWG-specific parameters | Missing |
| nthLink / Leaf | Integrate Leaf through the published Android framework; provider backend/configuration contract is a prerequisite | Backend + runtime missing |

## Single-owner VPN lifecycle

Android permits one active `VpnService` owner for this application. The seven engine adapters must not independently create competing VPN services or TUN interfaces.

The unified lifecycle coordinator owns:
- VPN permission and service ownership;
- serialized start, stop, restart and network handover;
- exactly one active TUN descriptor;
- socket protection / underlay binding;
- cancellation and teardown confirmation;
- health probes and real data-plane verification;
- DNS and IPv4/IPv6 leak checks;
- failover and resource accounting.

Each engine adapter owns only its core-specific runtime handle, configuration translation, start/stop calls, callbacks and diagnostics. An adapter must return a confirmed stop result before the coordinator may release or reuse the TUN descriptor.

## Adapter acceptance contract

An adapter is not selectable merely because its parser or dependency exists. It becomes `integrated` only after all of the following are implemented:

1. A pinned upstream source/release and reproducible Android build path.
2. License and transitive dependency review.
3. ABI coverage for the app's supported Android targets.
4. A real native start/stop implementation with a stable handle.
5. Correct TUN descriptor transfer and socket protection.
6. Configuration validation and loss-preserving import/export.
7. Runtime state/error callbacks and crash-safe teardown.
8. Positive and negative tests for start, stop, timeout, cancellation and restart.
9. Real tunneled HTTP traffic evidence, not merely DNS, ping, handshake or UI state.
10. DNS and IPv4/IPv6 leak checks, resource measurements and network-handover tests.

Until all required evidence exists, keep the engine's catalog state explicit (for example `runtimeAdapterMissing`, `backendRequired` or `sourceAndLicenseReviewRequired`). Never mark a core VERIFIED based on source presence, parser success, a successful Gradle build, or a handshake alone.

## Important implementation notes

### sing-box and protocol overlap

The official sing-box Android binding exposes a `libbox.aar` build path using gomobile and a `PlatformInterface` with `OpenTun`. sing-box can execute multiple outbound protocols, including Hysteria 2 and Shadowsocks. That protocol support must be represented as capability coverage on the sing-box adapter unless the project separately embeds and maintains the standalone Hysteria / Shadowsocks runtimes. Do not count one binary twice as two independent native cores.

### WireGuard and AmneziaWG

WireGuard and AmneziaWG share lineage but are not interchangeable profiles. Preserve their separate configuration schemas, keys, obfuscation parameters, runtime identity and tests. Do not route an AWG profile through the standard WireGuard adapter unless an explicit compatibility check proves that all AWG parameters are supported.

### nthLink / Leaf

The public Android project describes Leaf/Outline SDK integration points, but the provider-facing configuration and service contract must be established before the adapter can be operational. Do not fabricate backend credentials, servers or a working connection.

## Branch and validation policy

- This workstream is stacked on the current draft capability-registry PR head `c721c83deb7f0369deb96b976e762362ddc2519f`.
- Keep `main` unchanged.
- Do not remove or replace the active Xray path.
- Keep CI runs observable; do not cancel older runs merely because a newer commit is pushed.
- Report source implementation, CI, APK build, physical-device tunnel testing and production verification as separate evidence levels.
