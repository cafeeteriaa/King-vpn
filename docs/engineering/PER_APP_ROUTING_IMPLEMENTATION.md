# KING VPN — Native Per-App VPN Exclusions

Date: 2026-11-29
Branch: `codex/continuation-mainline-20261122`

## Scope delivered

The existing UI already allowed the user to select applications that must not use the VPN. The plugin-managed V2Ray path already passed this list through `blockedApps`. The custom `KingVpnService` path did not, so selecting the custom service silently lost the user's per-app exclusion profile.

This change closes that gap without changing the existing selection UI or plugin path:

1. Flutter passes the existing `bypassApps` list into `ownVpnStart`.
2. The `king/vpn` method channel forwards the string package list to the native service Intent.
3. `KingVpnService` validates, deduplicates and bounds the package list.
4. The service applies each package using Android `VpnService.Builder.addDisallowedApplication` before establishing the TUN.
5. The King VPN app itself is never added to the disallowed list; its ordinary app traffic remains governed by the VPN, while core sockets continue using the existing `protect()` path.
6. Missing/uninstalled packages are skipped individually. Other builder errors fail tunnel establishment rather than silently presenting a partially configured route.
7. The active profile is committed with the server recovery snapshot and restored after a sticky service restart. Old installations with no `blocked_apps` key migrate to an empty exclusion list.

## Existing behavior preserved

- The existing app picker remains the source of user selections.
- The plugin-managed V2Ray call still receives `blockedApps`.
- Empty selection means all apps remain routed by the VPN, matching the prior default.
- Existing IPv4/IPv6 routes, DNS behavior, failover, core lifecycle and socket protection are unchanged.
- The native service remains opt-in: `kOwnVpnService = false` until real-device acceptance.

## Current capability boundary

- IMPLEMENTED: Android per-app exclusion path in the custom native service.
- IMPLEMENTED: Flutter → Kotlin → Intent → VpnService.Builder wiring.
- IMPLEMENTED: durable profile persistence and sticky-recovery restoration.
- IMPLEMENTED: stale/uninstalled package handling and package-name validation.
- NOT IMPLEMENTED in this batch: include-only/allowlist mode. The existing user-facing picker is explicitly an exclusion list, so this batch completes that established behavior rather than introducing a second routing mode without a UI/UX decision.
- NOT TESTED YET: exact-head CI after this change.
- NOT DEVICE VERIFIED: package routing behavior on Android 12–16, IPv4/IPv6, DNS, and real network traffic.
- NOT PRODUCTION VERIFIED: custom native service remains disabled by default.

## Review checklist

### Review 1 — Architecture and correctness
- Confirm package list is taken from the same existing preference as the plugin path.
- Confirm the native Builder receives exclusions before `establish()`.
- Confirm the profile is saved/restored with the matching server snapshot.
- Confirm sticky restart retains old-version compatibility.

### Review 2 — Security and lifecycle
- Keep the VPN app itself out of the exclusion list.
- Reject malformed package names and excessive Binder payloads.
- Skip only packages that are no longer installed.
- Fail tunnel establishment on other Builder errors.
- Preserve socket `protect()` behavior and do not weaken IPv6 routes.
- Apply policy on tunnel rebuild; do not mutate a live Builder.

### Review 3 — Regression and delivery
- Preserve plugin-managed `blockedApps` path.
- Test empty and populated selections.
- Test uninstalled packages and malformed payloads.
- Test Start/Stop races and sticky process recovery.
- Verify with a second installed app that selected exclusions use the physical network while non-selected apps traverse the VPN; repeat for IPv4, IPv6 and DNS.
- Keep CI and real-device evidence separate.

## Required next work

1. Run the exact-head source guards, Flutter tests, Dart analysis and arm64 APK build.
2. Add Android instrumentation/integration tests for `addDisallowedApplication`, package removal, VPN restart and sticky recovery.
3. Perform device traffic tests before enabling `kOwnVpnService`.
4. Add include-only routing as a separate explicit profile mode, with package picker UX, mutual-exclusion validation, migration and leak tests.
5. Begin the separate authenticated LAN proxy-sharing implementation only after this routing change passes the regression gates.


## Review outcomes at commit `2f1794b8b6230b6cfc3847d172832da30ad19a0d`

- REVIEWED-1 — Architecture/data flow: PASS. Static repository checks confirm the selected list flows from the existing Flutter preference and picker through `ownVpnStart`, MethodChannel, Intent, `VpnService.Builder`, durable save and sticky recovery.
- REVIEWED-2 — Security/lifecycle: PASS WITH LIMITATIONS. Static checks confirm self-exclusion prevention, package-name validation, a Binder payload bound, per-entry handling only for uninstalled packages, fail-closed handling for other Builder errors, and preservation of IPv4/IPv6 routes and socket protection. Runtime Android behavior remains unverified.
- REVIEWED-3 — Regression/delivery: PASS WITH LIMITATIONS. Static checks confirm the plugin-managed `blockedApps` path remains unchanged, the custom service remains opt-in, source guards were added, and the CI generation script copies the native source files. Exact-head tests/build have not run.
- GitHub Actions: no check-runs exist for the latest commit. The newest visible workflow run (5367) targets an older commit and failed before the later fixes; it is not evidence for this commit.
- PR #42 remains Draft and unmerged. Branch comparison currently reports 207 commits ahead and 4 behind `main`; do not merge until the divergence and exact-head checks are reviewed.

The three review passes above are source-level reviews only; they do not substitute for automated tests, Android instrumentation, a real phone, or network traffic verification.
