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
| sing-box | No prebuilt `libbox.aar` dependency; any future implementation must use a separately reviewed, size-bounded source build or another lightweight compatible route | Not integrated; oversized prebuilt artifact rejected |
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

The previously evaluated prebuilt Android `libbox.aar` was rejected because its release asset is approximately 120 MB. It must not be downloaded, bundled, referenced as a Gradle dependency, or added to the APK. This decision removes that oversized binary path, not the project's existing sing-box protocol/catalog knowledge. Any reconsideration requires a substantially smaller reproducible source build and a separate explicit size review; until then sing-box remains unavailable as an executable runtime. Hysteria 2, Shadowsocks and WireGuard must not be falsely marked as independent runtimes merely because their protocols are supported by sing-box.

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

## sing-box size decision (2026-12-02)

The prebuilt Android `libbox.aar` release asset was measured at 119,632,874 bytes (approximately 120 MB). On the owner's instruction, this prebuilt artifact path is rejected and must not be bundled, downloaded by the build, or declared as a dependency. The old artifact pin, checksum and GPL distribution gate are intentionally removed from this project plan because the artifact is no longer an implementation candidate.

This decision does not delete the project's sing-box protocol/catalog references or remove the other six target engine identities. It means there is currently no executable sing-box Android runtime. Reconsideration is allowed only if a separately reproducible, materially smaller source build can be demonstrated without adding the 120 MB AAR; it must pass the normal licensing, ABI, APK-size, shared-TUN and real-traffic gates. Until then, sing-box stays unavailable and must not be shown as an operational connection option.

`KingTunCoordinator.duplicateForCore(int)` remains a generic descriptor-ownership primitive for other native adapters. It is not a libbox integration and does not imply sing-box support.


## Owner decision — integrate all seven targets, optimize without a hard APK ceiling (2026-12-02)

The project owner has now authorized implementation of all seven named targets. The former 250 MB APK ceiling is no longer a hard acceptance limit. APK size remains an optimization objective, but it must not be used to omit a requested engine or capability.

| Target identity | Required implementation strategy | Runtime accounting |
|---|---|---|
| Xray / V2Ray | Preserve and regression-test the current libv2ray adapter | Independent runtime |
| sing-box | Build from pinned upstream source for Android; do not use the previously rejected ~120 MB prebuilt AAR when a reproducible smaller source build is viable | Independent multi-protocol runtime |
| Hysteria 2 | Expose and validate its complete profile and feature surface; prefer the sing-box backend when it provides feature-equivalent support, otherwise add the maintained standalone client | Protocol adapter over sing-box or independent runtime only when needed |
| Shadowsocks | Preserve its profile/import variants and expose the supported cipher/plugin capabilities; prefer sing-box when feature-equivalent | Protocol adapter over sing-box or independent runtime only when needed |
| WireGuard | Preserve standard WireGuard semantics and use a KING-owned shared-TUN-compatible backend; do not use a stock backend that establishes or stops a second VpnService | Independent backend unless a verified sing-box route covers the complete required behavior |
| AmneziaWG | Integrate AWG-Go/Android-compatible runtime with all AWG-specific parameters preserved; never silently downgrade to standard WireGuard | Independent runtime |
| nthLink / Leaf | Integrate the Android Leaf framework and its actual provider configuration/backend contract; no fabricated credentials or fake connected state | Independent runtime |

### Shared runtime and size optimization rules

- One Android VpnService and one active TUN owner for the application; every engine consumes a safely duplicated descriptor or a documented shared-FD contract.
- Seven target identities and their configuration/import/export behavior remain available. A target may share sing-box's executable runtime only when feature-by-feature compatibility tests prove equivalence; do not count protocol aliases as separate native binaries.
- Prefer source-built, pinned, reproducible native artifacts; use release/stripped builds, split ABI delivery, dead-code elimination where safe, shared dependencies, and removal of debug symbols from APK while retaining external symbols for diagnostics.
- Do not disable requested protocols, ciphers, transports, obfuscation parameters, or compatibility features merely to reduce size. Build-time feature selection is allowed only for features demonstrably unused by all seven targets and must be recorded with evidence.
- Do not add a new VPN core beyond these seven. Preserve the existing Xray runtime and all existing project features.
- Every adapter must pass configuration round-trip/loss tests, lifecycle and cancellation tests, shared-TUN ownership tests, real tunneled HTTP traffic, DNS/IP leak checks, resource measurements, and network handover before it is selectable.

### Delivery status

At the current implementation snapshot, all seven target identities are registered and routed through their intended adapters, with Xray retaining its existing plugin path; Hysteria 2, Shadowsocks and WireGuard share the source-built sing-box runtime, while AmneziaWG and Leaf use independent native runtimes. CI has separately built the AmneziaWG AAR, Leaf arm64 library and sing-box libbox AAR successfully on run 7742; the Xray source-build step then failed on a duplicate shared gomobile checkout, and the checkout-reuse fix is now committed. The latest full CI run is pending. No APK, physical-device tunnel, DNS/IP leak, network-handover or production verification is claimed; kOwnVpnService remains false.


## Upstream integration findings (2026-12-02)

### sing-box source-build profile

The project now contains tools/build_singbox_android.sh, pinned to commit 21ce047e1941eddc15f3bb99e77f99f3163a1f05. It installs the matching gomobile/gobind toolchain, builds only arm64, retains QUIC, WireGuard, uTLS, Naive outbound and OpenConnect, adds the low-memory tag and skips the API-21 legacy AAR. The ~120 MB prebuilt AAR remains disallowed. The source-built AAR still needs CI completion and measured size.

### AmneziaWG shared-TUN integration

The official AmneziaWG Android source exposes low-level JNI entry points: awgTurnOn(interfaceName, tunFd, settings), awgTurnOff(handle), awgGetSocketV4(handle), awgGetSocketV6(handle), awgGetConfig(handle) and awgVersion(). Its Go implementation adopts the supplied TUN FD with CreateUnmonitoredTUNFromFD and owns/closes that descriptor. This is a viable shared-TUN path only when KING passes a duplicated descriptor, protects both returned UDP socket FDs through the owning VpnService, and calls awgTurnOff before releasing that duplicate. Do not reuse the stock high-level GoBackend.setState path: it creates its own VpnService and Builder/establish call, violating KING's single-owner architecture. Preserve the full AWG configuration serializer, including junk packet sizes, magic headers, header-protection key, padding, random trailers and AWG 3 timing fields.

### nthLink / Leaf integration

The official nthlink/nthlink-os-android repository is BSD-3-Clause and describes itself as a framework built with Leaf and nthlink-outline SDKs. Its README explicitly says the app owner must implement backend functions in Core.kt and the VPN functions in RootVpnClient.kt. The current upstream RootVpnClient contains TODO placeholders (including a delay-based CONNECTED state), so it is not a drop-in operational engine and must not be copied as a working backend. KING now integrates the actual Leaf Rust/native data plane under the existing service/TUN owner, with a pinned FFI extension for duplicated-FD injection and runtime-state reporting. The proprietary nthLink provider/backend service is not included; Leaf core is the implemented target. Runtime traffic and lifecycle tests remain pending.

### WireGuard

Standard WireGuard must remain distinct from AmneziaWG at the profile and configuration level. The stock Android GoBackend also owns a VpnService/TUN lifecycle; it is not a drop-in backend for KING. Prefer the sing-box runtime only where full WireGuard profile and behavior coverage is verified, or a low-level wireguard-go integration that accepts KING's duplicated TUN descriptor and exposes sockets for protect().


## Engine identity dispatch plumbing (2026-12-02)

The native start request now carries a stable `coreId` from Dart through the Android method channel, server/back-up state persistence and the immutable `KingCoreSession`. `KingVpnService` resolves the requested ID through `KingCoreAdapterRegistry`; unknown or not-yet-registered IDs fail closed instead of silently running Xray. Older saved profiles and callers without an explicit ID remain backward-compatible and default to Xray. The registry now contains all seven requested technology identities. sing-box, Hysteria 2, Shadowsocks and WireGuard share one runtime; AmneziaWG and Leaf use independent runtimes. Dart profile detection selects the matching ID. kOwnVpnService remains false until the integrated path passes device/network validation. The Xray adapter now passes the owning Android `Service` to the plugin's `setUpListener(Service)` API, matching the actual library signature and fixing the current arm64 Java compilation failure. The AmneziaWG adapter now uses the official Apache-2.0 low-level JNI API with a duplicated service-owned TUN FD, AWG-specific `Config.toAwgUserspaceString()` serialization, and explicit protection of its IPv4/IPv6 underlay sockets. The Android CI source-builds only the required `libwg-go.so` for arm64 from pinned commit `ff15093bf3856fea0947923474870b86efb682f0`; the stock high-level backend that establishes a second VpnService is not used. Leaf is now a separate Apache-2.0 Rust runtime. Its pinned FFI build injects a duplicated KING TUN FD into the Leaf `tun` inbound, exposes `leaf_is_running` for startup evidence, and shuts down through the native runtime manager. This is Leaf-core integration, not the nthLink proprietary provider/backend SDK. CI builds only arm64 and packages the JNI bridge separately from the Rust shared library. The shared-TUN sing-box runtime is now registered for `sing-box`, `hysteria2`, `shadowsocks` and `wireguard` profile IDs. All four IDs share one libbox process/runtime and are selected only when the profile's outbound type matches. The runtime keeps the Android service as the sole TUN owner and protects underlay sockets. Actual tunnel traffic and leak tests remain outstanding.

These upstream findings explain the integration constraints; current implementation and validation status is summarized above.

### Generated-profile DNS behavior

For URI/INI profiles converted to sing-box JSON, KING creates a bootstrap resolver using the Android underlay DNS only for resolving the proxy server hostname, then sends ordinary DNS queries through encrypted Cloudflare DoH over the selected proxy outbound. Existing user-supplied DNS blocks are preserved. The Android platform bridge implements libbox LocalDNSTransport using the selected non-VPN Android Network.

### Leaf Android socket protection

Leaf's Android callback is now wired to KING's existing VpnService: the Rust FFI registers the JVM and a protect-socket callback; the JNI bridge calls the static KingLeafNative.protectSocket(fd) method, which delegates to VpnService.protect(fd). The Leaf adapter registers this callback before starting the runtime and retains the service weak reference only while the adapter is active. This prevents Leaf's own outbound sockets from re-entering the shared TUN and creating a routing loop.


### sing-box Android linker toolchain

The first pinned source-build attempt reached the native link stage but failed because the bundled Cronet static archive uses relocation type 315, unsupported by NDK 26.1's lld. The workflow now keeps NDK 26.1 for the already-successful AmneziaWG AAR build, then switches Leaf and sing-box to pinned NDK 28.2.13676358; the sing-box build script fails early if the expected NDK revision is not active.


## Latest seven-core implementation and CI evidence (2026-12-02)

### Reproducible native build progress

- The shared gomobile/gobind toolchain is pinned to `v0.1.12`. sing-box and Xray resolve the generated bind runtime from the same pinned source checkout. The Xray build now reuses the checkout created by the sing-box build and verifies its exact tag rather than attempting a second clone into the same path.
- CI run **7742**, commit `2be9e93900bb2d02fc9b0451aff7a3b09abc5cda`: source-repair guards passed; the AmneziaWG low-level AAR build passed; the Leaf arm64 Rust library build passed; the sing-box libbox AAR build passed (23 MB, SHA-256 `7663eaee22b9ef4858ef284273c8c772c0cb31e6035893d375f948263213e81a`). The Xray step failed only because that older commit still attempted to clone the already-existing gomobile checkout.
- Commit `029904e446ff2e62f06e6d629da48ecd2d95e341` fixes the Xray checkout collision. Latest branch head is `ddf9f787c2797816d838702e863a80bff3df8d19`; CI run **7745** is pending for that head.

### Profile preservation improvements

- Hysteria 2 URI conversion now preserves server-port hopping, hop interval and maximum hop interval, bandwidth aliases, network, BBR profile, brutal debug, Chrome-parrot control, SNI, ALPN, TLS public-key pinning, and Salamander/Gecko obfuscation. Gecko minimum/maximum packet-size parameters are carried into libbox options and malformed values fail explicitly.
- URI query decoding preserves literal plus signs so passwords and other credentials are not silently changed by form-style decoding.
- WireGuard configuration conversion supports multiple Peer sections, multiple interface addresses, interface DNS, MTU, preshared keys, persistent keepalive, allowed IP lists and IPv4/bracketed-IPv6 endpoints. WireGuard remains distinct from AmneziaWG.

### Acceptance boundary

The source builds above are build evidence, not proof of an operational VPN connection. The seven adapters are registered in source, but the native path is not activated: `kOwnVpnService` remains false until the integrated APK is installed and tested on physical Android devices. Required outstanding evidence includes the final APK build, actual tunneled HTTP traffic for every profile family, IPv4/IPv6 and DNS leak checks, stop/restart and network-handover tests, and resource measurements. No core is marked production-verified.

### Lifecycle hardening follow-up (2026-12-02)

The latest continuation commits harden the shared sing-box/libbox lifecycle:

- KingSingBoxPlatformInterface.closeTunDescriptors() now unregisters every outstanding ConnectivityManager default-network callback before releasing duplicated TUN descriptors. This prevents network callbacks from retaining the service/platform bridge after the runtime has stopped.
- KingSingBoxCoreRuntime.stop() attempts both service and command-server closure, but releases platform descriptors and clears runtime references only after the libbox stop callback confirms shutdown. If shutdown is uncertain, it reports the runtime as still active and retains the TUN descriptors for a later recovery attempt.
- The startup-failure path follows the same ownership rule: an exception from startup is not treated as proof that the native service has stopped. If the stop callback has not arrived, the runtime/server/platform references remain reachable and isRunning() stays conservatively true so the service cannot prematurely close the TUN.
- Regression guards were added for callback unregistration and uncertain-start/stop descriptor retention. Leaf TUN ownership received parallel restart/shutdown guards in the preceding commits.

These are source-level lifecycle safeguards. They have not yet been promoted to TESTED until the updated Python source guards, Android/Kotlin compilation and complete CI run succeed. No device-level tunnel, DNS/IP leak or production-verification claim is made.
