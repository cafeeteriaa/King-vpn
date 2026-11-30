# KING VPN — Five Protocol Native Runtime Plan

Status: architecture/source audit, updated 2026-11-30; **the existing Xray core is linked, but no additional sing-box/libbox or AmneziaWG Go runtime dependency is linked yet**.

> **Readiness snapshot 2026-11-29:** `KingProtocolAdapterCatalog` currently contains 11 descriptors. Only Xray is integrated/selectable. Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG remain scaffold-only/adapter-required; OpenConnect remains adapter-required; nthLink is provider-managed; Shroudly, ByeDPI and PowerTunnel are local transports, not TUN owners. Config parsing and UAPI serialization do not prove a native tunnel. Do not enable a new protocol until the pinned native bridge, exact TUN ownership, socket protection, start/stop, real payload traffic and device tests all pass.

## Runtime consolidation

The five selected protocol families do not require five separate native VPN engines. The preferred design uses two native runtime families plus the existing Xray core:

| KING protocol adapter | Native runtime family | Configuration boundary |
|---|---|---|
| Hysteria 2 | sing-box Android / libbox | `hy2://` share URI normalized to a sing-box outbound |
| sing-box | sing-box Android / libbox | validated sing-box JSON |
| Shadowsocks | sing-box Android / libbox | `ss://` URI normalized to a sing-box outbound |
| WireGuard | AmneziaWG Go userspace runtime | standard WireGuard `.conf`, with Amnezia-only keys rejected |
| AmneziaWG | AmneziaWG Go userspace runtime | AmneziaWG `.conf` including protocol extension parameters |

Xray remains the current existing core and is not replaced. This yields three runtime families in total (Xray, sing-box/libbox, AmneziaWG Go), not six independently embedded engines.

## Ownership and tunnel contract

- `KingUniversalEngine` remains the only connection lifecycle owner.
- Android `VpnService` remains the only owner of the device TUN file descriptor.
- A native runtime must consume the already-established TUN descriptor or the shared TUN contract; it must not start another `VpnService`, create a second default-route owner, or run its own reconnect/watchdog scheduler.
- Core egress sockets must be protected/bound to the physical network before the TUN routes are applied, preventing recursive routing into the VPN.
- Each adapter must expose start, health/traffic verification, and stop. A successful native start or handshake is not proof of connectivity.
- Failure to verify actual payload traffic must tear down the exact runtime instance before fallback. A failed stop blocks activation of another core.
- Native diagnostics may expose runtime version, ABI, state, and error class; never expose keys, passwords, share URIs, or full configuration.

## Upstream source references and pins under review

### sing-box / libbox

- Core: https://github.com/SagerNet/sing-box
- Android wrapper: https://github.com/singbox-android/libbox
- Wrapper release observed: `1.14.6` (2026-11-28); the upstream wrapper README documents the Gradle coordinate `com.github.singbox-android:libbox:<version>`.
- The wrapper is a GPL-3.0 project and the sing-box core is GPL-3.0. Before distributing an APK containing it, publish the corresponding source and required notices for the exact combined build. Do not silently add it to the current app until the project's distribution/licensing path is accepted.
- Build tags must be reviewed against the five selected protocol needs. Do not enable unrelated optional transports merely because they are available upstream.

### AmneziaWG / WireGuard-compatible runtime

- Android integration source: https://github.com/amnezia-vpn/amneziawg-android
- Go userspace core: https://github.com/amnezia-vpn/amneziawg-go
- Android integration source reviewed at commit `ff15093bf3856fea0947923474870b86efb682f0`; its Go module pins `github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20260814`.
- The Android source demonstrates the required TUN-FD handoff to the Go userspace device and exposes explicit turn-on/turn-off and socket-FD accessors. Its NDK/CMake build also includes 16 KB page-size linker flags.
- Recheck the complete upstream repository license and all vendored/transitive notices at the exact pinned commit before copying or linking any code. The source-file license headers alone are not a substitute for repository-wide license review.

## Build and verification gates

1. Pin exact source commits, Go module versions, Gradle coordinates, and SHA-256 values for downloaded native artifacts. No floating `latest` dependencies.
2. Build arm64-v8a first (the current CI APK target), then add other ABIs only after their native artifacts are present and tested.
3. Add a build-time guard that fails if OpenVPN core, dependencies, imports, UI selectors, profile importers, or binaries are reintroduced.
4. Validate configuration with upstream parsers/checkers where available; the current Dart shape validators are only an early rejection layer.
5. Verify native start/stop, protected sockets, descriptor ownership, Android process death/restart, network changes, and resource limits in CI/emulator tests.
6. Verify real tunnel payload traffic, DNS and IPv4/IPv6 containment, MTU behavior, and stop/fallback sequencing on physical Android devices and multiple networks.
7. Only then change readiness from scaffold-only to integration-path-verified/selectable. A passing source test or APK build alone cannot promote a core to production-ready.

## Current truth

- Xray: existing integration retained.
- Hysteria 2, sing-box, Shadowsocks, WireGuard, AmneziaWG: native runtime not yet linked; remain non-selectable.
- This document records the selected consolidation architecture and upstream candidates. It does not claim a native build, Android ABI artifact, live tunnel, or physical-device verification.


## Integration decision after Flutter-plugin review

The current `flutter_sing_box` package (upstream release `v3.1.0`, observed 2026-11-01) is actively maintained and bundles sing-box 1.14.1 for Android. It exposes `startVpn()` / `stopVpn()` and owns a BoxService/VPN service lifecycle. Therefore it must **not** be added unchanged to KING VPN: doing so would introduce a second TUN/VpnService owner and violate the single-engine contract. The selected path is to use the Android `libbox` library directly and implement only the platform bridge needed to attach to KING VPN's existing TUN descriptor. The plugin may be used as reference material, not as a second VPN service.

The AmneziaWG Android source's Go bridge exposes `awgTurnOn(interfaceName, tunFd, settings)` and `awgTurnOff(handle)`. This is a promising shared-TUN integration seam: KING's existing VpnService can establish the one TUN and pass its descriptor into the native userspace runtime. The C ABI still needs a JNI shim, descriptor-ownership rules, socket protection, and stop/error tests before it is usable.


### Confirmed AmneziaWG native API and licensing

At Android source commit `ff15093bf3856fea0947923474870b86efb682f0`:

- `GoBackend.java` declares native `awgTurnOn(String ifName, int tunFd, String settings)`, `awgTurnOff(int handle)`, `awgGetSocketV4(int handle)`, `awgGetSocketV6(int handle)`, and `awgVersion()`.
- `api-android.go` implements `awgTurnOn` using `tun.CreateUnmonitoredTUNFromFD(tunFd)`, applies the userspace IPC settings, brings up the device, and returns a stable handle. The matching stop is `awgTurnOff(handle)`.
- The Android backend protects both returned IPv4 and IPv6 UDP socket FDs with the owning VpnService. KING must preserve this step or it risks routing the encrypted outer transport back into its own TUN.
- The Android integration repository is Apache-2.0; the `amneziawg-go/v3` core is MIT. Keep both sets of copyright/license notices and audit the pinned transitive modules before distribution.
- TUN descriptor ownership must be explicit: after a successful handoff, only the Go tunnel handle owns/closes the native TUN wrapper; KING must not close or reuse that descriptor until `awgTurnOff(handle)` has completed. On native start failure, the bridge must report whether the FD was consumed so cleanup cannot double-close it.

## WireGuard / AmneziaWG profile normalization contract

The Dart scaffold now parses the standard profile structure rather than forwarding raw .conf text:

- Requires exactly one [Interface], at least one [Peer], valid 32-byte base64 keys, peer endpoint, non-empty CIDR allow-list, and valid interface addresses.
- Carries interface addresses, DNS and MTU separately for the existing Android VpnService TUN builder.
- Converts private/public/preshared keys to hexadecimal and emits the Go userspace IPC fields for peers, endpoints, allowed IPs and persistent keepalive.
- AmneziaWG extension fields (Jc/Jmin/Jmax/S1-S4/H1-H4) are preserved in the IPC payload; malformed ranges and inconsistent Jmin/Jmax pairs are rejected.
- Shell hooks and unknown profile directives are rejected, never executed or silently ignored.
- The resulting king_amneziawg_profile_v1 JSON envelope is a bridge contract, not yet a callable native API. JNI must validate the envelope again, apply interface metadata to the shared TUN, pass the IPC string to the pinned Go backend, protect both socket FDs, and implement exact handle-based stop.

The Dart serializer is an implementation scaffold and still requires a compatibility test against the exact pinned AmneziaWG Go IPC parser before runtime integration. It is not evidence of a working WireGuard tunnel.

## WireGuard / AmneziaWG parser implementation update

A dedicated Dart parser now converts standard client profiles into the versioned bridge envelope `king_amneziawg_profile_v1`:

- Validates exactly one Interface section, one or more Peer sections, 32-byte keys, interface addresses, DNS, MTU, peer endpoints, CIDR routes and keepalive.
- Supports multiple peers, IPv4/IPv6 addresses and routes, optional preshared keys, and persistent keepalive including `off`.
- Preserves `Table` and `FwMark` as interface metadata for the native bridge.
- Serializes key material into hexadecimal Go IPC fields and retains AmneziaWG Jc/Jmin/Jmax/S1-S4/H1-H4 extensions.
- Rejects unknown directives and shell hooks to avoid silent loss or arbitrary command execution.

This is still a Dart-side parser/serializer only. The Android JNI bridge must consume the envelope, configure the shared TUN, apply routing metadata, protect native sockets and call the pinned Go runtime. The generated IPC string still needs a compatibility test against the exact upstream AmneziaWG Go version before it can be treated as runtime-ready.

## AmneziaWG 3.x compatibility expansion

The parser/serializer now targets the current AmneziaWG Go UAPI feature surface rather than only the original Jc/Jmin/Jmax/S1-S4/H1-H4 subset:

- I1-I5 signature chains are preserved after validating the upstream tag grammar (bytes, timestamp, random bytes/chars/digits, data, data-string and data-size tags).
- H1-H4 and the 3.x content-padding/timing values accept bounded single values or numeric ranges.
- HeaderProtectionKey accepts a 32-byte key and is serialized as the hexadecimal UAPI value. Header protection is rejected unless S1-S4 are all at least 12.
- RandomTrailers and DisableCookies are normalized to explicit UAPI booleans.
- Device-level fields are emitted before peer blocks, and profile names are mapped to the exact snake_case UAPI keys.

The upstream UAPI source confirms the accepted keys and the Android bridge entry points. This remains a Dart-side compatibility layer; the final native bridge must be pinned to an exact AmneziaWG Go tag and run parser/round-trip tests against that version before being enabled.


## Language and validated-profile ownership decision (2026-11-30)

The WireGuard/AmneziaWG profile parser remains in Dart for this stage. It processes a bounded, user-supplied configuration once per import/connection attempt; it is not a throughput-critical packet path. Moving this small parser behind Rust FFI would add a native ABI, secret-material copies, packaging and fallback complexity without a demonstrated performance or memory-safety gain over Dart's managed runtime. Rust remains appropriate for the separately measured CPU-heavy scanner and archive-processing components.

The parser now treats validation as an immutable snapshot boundary:
- Private and preshared key material is not exposed as public profile fields.
- Interface lists, peer maps, peer allowed-IP lists and extension maps are defensively copied and made unmodifiable.
- The serialized native bridge envelope and nested interface metadata are also immutable, preventing callers from changing validated values between parsing and native handoff.
- JSON serialization remains supported; native UAPI compatibility and the actual Go runtime remain separate verification gates.


## Xray adapter evidence bridge update (2026-11-30)

The existing Android Xray service now exposes an authoritative
`KingVpnService.tunnelConnected` state to Dart. The universal Xray
lifecycle gate requires that service-owned state and a real HTTPS response
through the OS VPN route, in addition to the existing TUN and latency checks.
The new `KingAndroidXrayNativeDriver` controls the existing service
channel and rejects raw share URIs where the native service requires complete
Xray JSON. This is an adapter/evidence integration for the already-linked
Xray core, not a new native core.

The other protocol families remain adapter-required. No sing-box/libbox or
AmneziaWG Go binary has been linked or built in this change set; their
selectability must remain disabled until the single-TUN descriptor bridge,
socket protection, ABI packaging, and real-device traffic tests are complete.
