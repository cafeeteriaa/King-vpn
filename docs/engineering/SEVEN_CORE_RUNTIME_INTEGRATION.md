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
## Verified upstream API constraints (2026-12-02)

### WireGuard Android tunnel library

The official `com.wireguard.android:tunnel:1.0.20260102` artifact is published on Maven Central under Apache-2.0. Its stock `GoBackend` is not a drop-in adapter for the current KING service:

- `GoBackend` obtains a process-global `GoBackend.VpnService` instance and calls `VpnService.Builder.establish()` internally, so it creates and owns its own TUN rather than accepting KING's existing descriptor.
- The stock backend's DOWN path calls `stopSelf()` on that service. Reusing it unchanged could stop the shared KING service and interrupt Xray or another active core.
- A safe integration therefore needs a KING-owned fork/adapter around the pinned upstream wireguard-go JNI layer that accepts the coordinator's already-established TUN FD, exposes the native socket handles for `protect()`, and never starts/stops a second Android VPN service.
- Merely adding the Maven dependency is not integration and must not enable WireGuard in the connection picker.

Upstream reference: https://github.com/WireGuard/wireguard-android
Pinned artifact: https://central.sonatype.com/artifact/com.wireguard.android/tunnel/1.0.20260102

### sing-box Android binding

The official Android app's `libbox` integration uses a platform callback contract, including TUN creation and network/socket lifecycle callbacks. KING must adapt that contract so `OpenTun` delegates to the single coordinator-owned TUN lifecycle; it must not allow libbox to establish an independent interface. Hysteria 2 and Shadowsocks can be represented as sing-box protocol capabilities where their supported configuration semantics are complete, while retaining separate runtime identities only if independently built runtimes are actually shipped.

Upstream reference: https://github.com/SagerNet/sing-box-for-android

### Integration gate

The current native service is Xray-specific: its start/stop path directly calls `V2rayCoreManager` and passes its TUN descriptor to libv2ray. A multi-core implementation must first extract the service's TUN/underlay ownership from the Xray-specific start/stop calls into a tested coordinator. Until that refactor exists, bolting another backend onto the current service risks two TUN owners, cross-core shutdown, or a false-connected state. Preserve the existing Xray behavior with regression tests while performing that extraction.
## Implemented source slice — shared TUN builder extraction

Commit `1a751c7` adds `android_src/KingTunCoordinator.java`; `prepare_android.py` copies it into the generated Flutter Android host; commit `fba284b` routes the existing Xray service's TUN Builder creation through this shared component; commit `294e37b` adds source guards for that wiring.

This is a real source refactor, not a multi-core runtime integration. The current service still owns its existing serialized lifecycle and still calls the Xray-specific `V2rayCoreManager` for start/stop. The coordinator currently centralizes Builder policy (IPv4/IPv6 routes, MTU and session) but does not yet own descriptor state, engine dispatch, socket protection callbacks or cross-core teardown. Do not mark any of the six missing runtimes integrated on the basis of this change.

Next required refactor: move descriptor ownership, establishment/close fencing and underlay protection behind a service-owned coordinator API, then wrap Xray start/stop behind the first adapter without changing its externally observed behavior. Only after that stable boundary is tested should the remaining native backends be attached.
## Implemented source slice — first core adapter boundary

Commits `bff879d` and `bd3b07e` add `KingXrayCoreAdapter.java` and include it in the generated Android host. Commits `a427c0a`, `015fd95` and `8f78182` move Xray config construction, native start/stop, running-state checks and listener wiring out of `KingVpnService` and into that adapter. The service now passes the existing server configuration and the already-established TUN FD to the adapter; it remains the sole Android `VpnService` owner. Commit `94a7efc` adds source guards for the adapter boundary.

Together with the shared TUN Builder extraction, this creates the first real adapter seam while preserving the existing Xray backend. It is not yet a generic runtime registry: the service still directly selects the Xray adapter, and the coordinator still centralizes Builder policy rather than owning the full TUN descriptor lifecycle. No other runtime is enabled by these changes.

Next implementation work is to introduce a typed, core-neutral adapter contract and a service-owned session/descriptor coordinator, then attach sing-box/libbox as the first non-Xray backend. sing-box must be integrated through its Android library API and the existing TUN FD; a Flutter plugin that starts its own VpnService is not acceptable as a drop-in because it would violate the single-owner invariant.
## Implemented source slice — neutral adapter contract

Commits `f2a74d2` and `ecc9647` add the core-neutral `KingCoreAdapter` contract and immutable `KingCoreSession`. Commit `73e9000` makes the existing Xray implementation conform to that contract; `0788e59` includes the new contract/session files in generated Android hosts; `55e358b` routes service lifecycle dispatch through the contract while retaining Xray as the only selected backend; `8e85436` adds source guards for the neutral dispatch.

The contract currently defines stable identity, running-state query, start with a core-neutral session plus the service-owned TUN FD, and stop. It deliberately does not pretend that the other six backends exist. The active adapter is still Xray until another backend has a reproducible native build, correct shared-TUN integration, and verified traffic evidence.
## Implemented source slice — explicit runtime registry

Commits `a845454` and `ab59c54` add and package `KingCoreAdapterRegistry`. Commit `655fe71` registers the existing Xray adapter explicitly and resolves the service's active adapter by the stable `xray` ID. Commit `25aa876` adds source guards for duplicate registration, unavailable runtime selection and generated-host packaging.

The registry intentionally contains only Xray at present. It throws for an unregistered runtime instead of silently routing a Hysteria 2, sing-box, Shadowsocks, WireGuard, AmneziaWG or Leaf profile into the wrong core.

## sing-box integration constraint confirmed from upstream

sing-box's Android binding exposes `PlatformInterface.OpenTun(TunOptions)`; the host implementation supplies the TUN file descriptor. The integration therefore needs a real libbox Android binding and a PlatformInterface implementation that returns the already-owned KING TUN FD, plus the required network/interface callbacks. A convenience Flutter plugin that independently creates its own Android VPN service is not a safe drop-in for this architecture. The official libbox Android distribution is a separate AAR release; the upstream mobile binding build has Go, Android SDK/NDK and JDK requirements. Do not add a package declaration or UI toggle until this bridge compiles and can prove data-plane traffic.


## sing-box pinned artifact and descriptor-ownership gate (2026-12-02)

The upstream `singbox-android/libbox` repository currently publishes version `1.14.7` as a GitHub Release AAR. The release asset is 119,632,874 bytes with SHA-256 `5876e77032dfecbe0f4d5f8ac2781a63dabcbdb9c0c121e0ed01213d55921157`. Its repository LICENSE is GNU GPL v3.0. This is a material distribution/licensing and APK-size decision; the dependency must not be silently bundled until the project's redistribution/source-offer obligations and ABI footprint are reviewed. The exact upstream artifact is pinned here for reproducible follow-up, not represented as integrated.

The upstream Android host implements `PlatformInterface.OpenTun(TunOptions)` by establishing a TUN and retaining its `ParcelFileDescriptor`. KING cannot copy that ownership model because `KingVpnService` already owns the active interface. A future libbox adapter must return a duplicate of the KING-owned descriptor from its `OpenTun` callback, retain that duplicate for the runtime lifetime, and close only the duplicate after `CommandServer.closeService()` / `CommandServer.close()` has completed and the runtime is confirmed stopped.

Commit slice `3df2e47` therefore adds `KingTunCoordinator.duplicateForCore(int)`, based on `ParcelFileDescriptor.fromFd`, and documents the borrowed-FD contract on `KingCoreAdapter.start`. This helper is groundwork for safe descriptor sharing; it does not itself implement or enable sing-box.
