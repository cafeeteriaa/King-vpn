# KING VPN — Continuation
Updated: 2026-12-06, Session 40

## Canonical source
- Continue from Session 40 source ZIP and its patch, derived from Session 39.
- Session 39 baseline SHA-256: `5ae15ea7b2733034a8c0cfad37d34e974c4aa6c4d204523df7ee5190776091c9`.
- See `KING_VPN_SESSION40_REPORT.md` for the precise delta and test evidence.
- Source lineage has no `.git`; do not claim Git operations or Library updates unless actually performed.

## Fixed core order and acceptance rule
Xray → sing-box → AmneziaWG → nthLink/Leaf → Hysteria 2 → WireGuard → Shadowsocks.
Each core must complete all seven packages before the next core begins. Device acceptance testing is after the 49 packages, not a prerequisite to source development.

## Current state
- Xray NAT/DPI config generation now reaches the shared transport compatibility pipeline for supported transports and the selected outbound.
- The bridge preserves legacy transports, richer native DNS forms, REALITY separation and last-known-good fallback.
- Focused validation: 285 tests passed across named suites. Full discovery and config-resource suite timed out; Dart/Flutter and Android SDK/NDK/Gradle were unavailable.
- Xray line 1 and full Xray core remain IN PROGRESS; no later core may start until all seven Xray packages are complete.

## Next implementation priorities
1. Prove the selected profile JSON from the Dart config-generation path in an executable Dart integration test, then carry it through the Android method/service path to the exact native adapter input. Current source-contract/JVM evidence is not a full end-to-end runtime test.
2. Complete Xray runtime/native AAR build integration and lifecycle/recovery/resource handling without enabling a custom production route prematurely.
3. Complete Xray protocol/adapter feature evidence, test/bug-fix package, technical/security/regression review passes, and final audit/delivery.
4. Only after Xray's seven packages are closed, begin sing-box and continue in the owner's fixed order.
5. Keep all existing features, reports, tests, blockers, ZIP, patch and SHA-256 synchronized. Do not mark unrun tests or catalog entries VERIFIED.


## Session 014 — Xray adapter launch-failure test-seam hardening
Updated: 2026-12-07

- Input source: `KING_VPN_SESSION_013.zip`, SHA-256 `8d1c9483c4cf0c00c5d2ebe53a081f5c157584e1cd1fa6811c575973b374d447` (verified; ZIP integrity PASS).
- Preserved the Session 013 implementation and changed only the Xray adapter worker-start test seam plus its regression harness.
- Removed mutable production static field `failWorkerStartForTest`.
- Added package-private `WorkerStarter` injection, with the production constructors retaining the real `Thread.start()` behavior.
- Updated `KingXrayLaunchFailureCheck` to inject a deterministic worker starter that simulates thread-creation failure for the named start/stop workers.
- Confirmed `KingVpnService.startFlow()` handles `core.start(...) == false`: it enters the existing stop verification path and closes the TUN only when stop is verified; otherwise it retains/retries TUN release.
- Focused validation this session: Xray adapter JVM harness test PASS (the test compiles and executes five JVM harnesses); Xray service wiring contracts PASS (3 tests); Xray deadline contracts PASS (7 tests).
- Full Python discovery was attempted but the execution environment automatically interrupted it at 60 seconds. No full-suite result is claimed for Session 014.
- Android/Flutter/Dart/native AAR/device/network verification remains unverified. Session 013 reported the relevant toolchains unavailable; availability was not independently rechecked in Session 014.
- Session 012 ZIP was not mounted in this session, so no direct Session 012 → Session 014 binary/source comparison is claimed. This patch is relative to the verified Session 013 source ZIP.
- Xray remains IN PROGRESS; no Xray package is declared COMPLETE and no later core has started.

### Next actions
1. Move from adapter-only harness evidence to the real Android/Native integration path when the required toolchain is available.
2. Execute Dart configuration-path integration tests and validate exact JSON forwarding into the Android adapter.
3. Continue the remaining Xray packages, test/bug-fix, three full-scope review passes, and final audit.
4. Start sing-box only after all seven Xray packages are genuinely complete.


## Session 041 — Xray transport-alias preservation regression correction
Updated: 2026-12-15

- Branch: `work/traffic-forgery-session020`
- Parent/starting HEAD: `73030099fa778e4f74f27b2716ec99c411942d35`
- Change: corrected the regression expectation for raw/tcp alias migration. The implementation explicitly preserves the inactive source transport subtree to avoid losing owner settings when switching back; the test incorrectly expected that subtree to be deleted. Added assertions that the retained rawSettings values survive while the active tcpSettings receives the merged values.
- CI before change: [Run 49420297712](https://github.com/cafeeteriaa/King-vpn/actions/runs/49420297712), commit `73030099fa778e4f74f27b2716ec99c411942d35`: 626 tests passed, 1 failed at `test/config_forgery_engine_test.dart:4368`; `flutter analyze lib/` completed successfully; native builds, plugin patch, ARM64 APK build and artifact upload steps completed, but overall workflow failed because of that test.
- CI active-run check before commit: no queued or in-progress runs in the latest 100 repository runs.
- Local tests: not run in this environment (Flutter SDK/project checkout unavailable).
- Open issues: the latest branch CI must prove the corrected regression test; Android device/TUN end-to-end, DNS leak, real IPv4/IPv6 traffic, and battery/CPU measurements remain unverified. Xray remains IN PROGRESS; no later core started.
- First next action: inspect CI for the new HEAD and verify the focused test plus full Flutter suite, analyze, and ARM64 build. Do not treat APK as release-approved until artifact digest/signature are independently checked.


## Session 042 — Xray HTTP Host authority validation and compatibility
Updated: 2026-12-15

- Starting verified branch HEAD: `185ee8273247bed4e27973403abd6c8b843ceb5e` (Session 041).
- Final code HEAD before this delivery note: `c7203ef37b4000994d0165d004ee24343e5ef483`.
- Scope: Xray configuration validation only. Added a dedicated HTTP Host authority parser; kept the existing hostname-only transport-field validator unchanged.
- Accepted Host authority forms: DNS name, IPv4 literal, bracketed IPv6 literal, each with optional decimal port in range 1–65535.
- Host/header consistency now compares normalized host identity, so an explicit Host header port does not falsely conflict with the separate hostname-only profile.host value.
- Rejected malformed forms include port 0, port >65535, signed ports, empty ports, userinfo, path suffixes, unbracketed IPv6, malformed brackets, and bracketed IPv4.
- Added positive regression cases for DNS+port, IPv4+port, and bracketed IPv6+port; added negative cases for malformed authority and port forms. Negative tests assert atomic preservation of the original outbound configuration.
- Source file final pre-report blob SHA (Git blob SHA-1, not SHA-256): `5383c11b837caafcafa385f4f06ce318d498d86e`; source length 178,629 characters / 4,030 lines.
- Test file blob SHA (Git blob SHA-1, not SHA-256): `677670875382d9a3cb26181260eb83410dd839dd`.
- Review correction: a transient intermediate source rewrite expanded the file unexpectedly due replacement-string escaping. A direct re-fetch/size audit detected it before any matching CI run; the source was restored from the clean preceding revision and the decimal-port check was reapplied safely. Final source length and helper count were rechecked. Do not treat intermediate commits as accepted source state.
- CI: run 9710 (commit `185ee8273247bed4e27973403abd6c8b843ceb5e`) completed SUCCESS before this package. Run 9714 (ID `49552772944`) was observed pending with no jobs/artifacts exposed by the connector; it is not evidence for the final Session 042 HEAD. No matching CI result for `c7203ef` has been retrieved yet.
- Local Dart/Flutter execution is unavailable in this session; the newly added tests are committed but not yet claimed as executed. Android device/TUN, DNS/IP leak, IPv4/IPv6 live traffic, and resource/battery tests remain UNVERIFIED.
- Xray remains IN PROGRESS. No later core was started; main was not modified or merged.
- Next: obtain CI for the final branch HEAD, fix any failures, then continue Xray runtime-path integration and the remaining Xray packages. Keep source ZIP, patch, SHA-256, test report and audit evidence tied to the exact final commit.

- Delivery artifacts committed on the same development branch: `KING_VPN_SESSION042.patch` (SHA-256 `8645993b4bc1f5caee2838c18833c043fb46d63a072d162d016559eae8bdb1c3`) and `SHA256SUMS_SESSION042` (SHA-256 `c583950ce7cca06ec3f87ae81f79e4428d9d7a0119d105afdadab306e8a9b776`). The manifest covers the modified engine source, regression test file, and patch.
- Source SHA-256: `63bc41807a31583740bf3238b12b85c420380ea29ba9562e235def5fa6b8067f`.
- Test SHA-256: `4586abda505a87154a6ea92398ba89db67a61160094a91e93f11c798565b3213`.
- Branch delivery head after adding patch and checksum manifest: `5bba063255f190e27c8190498b9c711c5319a075`. The source/test content hashes above remain unchanged by these documentation/artifact commits.

## Session 050 — Strict serialized endpoint port validation
Updated: 2026-12-15

- Xray-only scope; branch `work/traffic-forgery-session020`; starting source baseline `003c8098464662c5901f044962e15617e0582f60`.
- Tightened the shared `_port` validator: integer values remain valid only in 1–65535; serialized strings must contain ASCII decimal digits only before numeric parsing.
- Hardened `fromJson` to apply the decimal-only check before `int.tryParse`, preserving signed and otherwise malformed values in raw fields for an honest INVALID report.
- Added regression coverage for signed ports, leading/trailing whitespace and fractional notation across both endpoint and CDN serialized port inputs. Invalid raw values remain visible to the report as INVALID.
- Source commits: `1820b771c8a4efdc586d806060338c40c6b77553` (strict validator) and `8a634e20f04a9e34092ba1fd3f191fce0ae70ce8` (strict deserialization); test commit: `4b7db7cc93badb87e337c8befc43e1ae42cc8108`.
- Source SHA-256: `25c61f9c616b8d2d6eaa237332c619f95ab6f26dadad87f834d7521bbf0054c1`; test SHA-256: `e22b5e6bf5881bb9fb2b4870a58e562bd87d7324cf4428d924d8a8d47032f4e0`.
- Patch: `KING_VPN_SESSION050.patch`; SHA-256 `2e6b88e4042eb914ad75178e37e954e9335eba05abaad1e1cc7b567f33ceb696`.
- Report: `docs/KING_VPN_CONFIG_FORGERY_SESSION050_REPORT.md`; SHA-256 `f2b02ae4ad5c2b13e855959257ee6e050f693e9d03057112842d6bc4b2393da8`.
- Local Flutter/Dart execution unavailable. CI run 9735 was pending for the earlier source commit; final delivery-head CI must be checked. No Android device/TUN, native Xray parse, live DNS/IP leak or real-network result is claimed.
- Xray remains IN PROGRESS; no later core started; main untouched.

## Session 051 — Shared strict unsigned-decimal validation
Updated: 2026-12-15

- Xray-only scope; baseline `3cab3080863921c2dcd323d3cf68e8a3a1fdc6fa`.
- Added shared `_unsignedDecimal` parsing and applied it consistently to endpoint ports, fragment packet selectors, CIDR prefixes, IP-range pagination offset/limit deserialization, and fragmentation length/interval ranges in both validation and runtime application paths.
- Added one positive compatibility case and six negative cases for signed/non-decimal numeric forms.
- Source commit: `5cb93fc15aaaf225fbe57d74e96c28668cd21e98`; test commit: `9fcde2dbe48376174870deab5469cd5cd53b5b29`.
- Patch: `KING_VPN_SESSION051.patch`; report: `docs/KING_VPN_CONFIG_FORGERY_SESSION051_REPORT.md`.
- CI run 9748 (ID `49555324260`) was pending for the earlier source commit. Final delivery-head CI must be checked; Dart/Flutter SDK unavailable locally, so tests are committed but not locally executed.
- Android/native Xray/device/TUN/live DNS and IP-leak tests remain UNVERIFIED. Xray remains IN PROGRESS; no later core started; main untouched.

- Follow-up hardening: the explicit resumable `ipRangeCursor` no longer trims whitespace before decimal validation; signed or whitespace-padded cursors now fail closed. Added three cursor regression cases. Source commit: `3f93ec0cff670fa95d0504f1c708f6a6c9f1edb7`; test commit: `9f84493620847a9feaaab1b37dc70e7881829c8c`.


## Session 052 — Case-preserving ALPN discovery validation
Updated: 2026-12-15

- Branch: `work/traffic-forgery-session020`; base HEAD: `a6e3a337a5bc5497cfbb925e6d1b09cd524c1e0e`.
- Preserves exact case-sensitive ALPN identifiers; no trim/lowercase normalization.
- Existing token alphabet and 255-character ceiling remain; malformed whitespace, comma-joined, control and non-ASCII tokens are rejected.
- Added Dart positive/negative runtime coverage at the end of the test group and updated the Python source guard.
- Exact-head CI and all device/TUN/live-network validation remain pending/unverified.
- Xray remains IN PROGRESS; no later core started; main untouched.


## Session 053 — CIDR paging-only validation and truthful status
Updated: 2026-12-15

- CI run #9794 exposed `ipRangeCursor: ' 1'` being reported as NOT_APPLIED when no CIDR list was supplied; expected INVALID.
- Added `ipRangePagingRequested`; cursor/offset/limit controls are now included in the requested capability inventory independently of CIDR list presence.
- Malformed paging-only controls report INVALID; valid paging controls without CIDR ranges report UNSUPPORTED with a reason.
- Added regression coverage for both states. Exact-head CI is pending; Android/TUN/live-network behavior remains unverified.
- Source commit: `1a86c0616857ef3a8f59656b7d9f79cf2f2a51c2`; Xray remains IN PROGRESS; no later core started; main untouched.


## Session 054 — Runtime recovery diagnostic privacy
Updated: 2026-12-15

- Audited `KingConfigRuntimeTransaction`: apply/rollback sequencing and restoration remain serialized.
- Found raw callback exception strings could leak VLESS/Trojan URIs, UUIDs, tokens, passwords or API keys through `applyError`, `rollbackError` and explicit rollback `error` results.
- Reused `redactSensitiveDiagnostic` from `self_repair_policy.dart` for all three returned error fields.
- Added regression tests for URI/token, password and API-key redaction while preserving safe failure context.
- Source/test commit: `6ee9778d25478a4d7d8e0e71165a3831b6cb76f6`; exact-head CI and runtime/device checks remain unverified.
- Xray remains IN PROGRESS; no later core started; main untouched.


## Session 055 — Rollback parse-error redaction
Updated: 2026-12-15

- Closed the remaining raw error-string path in rollback snapshot parsing/validation by applying `redactSensitiveDiagnostic` there too.
- Added malformed rollback JSON containing an API-key field and asserted that its value is not returned in diagnostics.
- Source/test commit: `c1fc1357421a6a08b127910ad6ad0cd152809737`; exact-head CI pending; no local Dart/Flutter or device/network verification claimed.
- Xray remains IN PROGRESS; no later core started; main untouched.


## Session 056 — Explicit rollback fingerprint test correction
Updated: 2026-12-15

- Branch `work/traffic-forgery-session020`; starting HEAD `5cb0bd6bcf2b51fe0d939d5b4614b841faeebac8`.
- CI #9816 at HEAD `5cb0bd6bcf2b51fe0d939d5b4614b841faeebac8`: 633 tests passed, one failed because the test fingerprinted compact JSON while rollback fingerprints the normalized JSON snapshot.
- Updated the explicit rollback error-redaction test to compute the expected fingerprint from `roundTrip(current)`, retaining compact JSON as the actual input.
- Production rollback behavior and guards unchanged. Fresh exact-commit CI pending; local Flutter/Dart unavailable.
- Xray remains IN PROGRESS; no later core started; main untouched. Device/TUN/live network remain UNVERIFIED.


## Session 057 — Authorization diagnostic redaction hardening
Updated: 2026-12-15

- Starting HEAD: `5bd289df3f16f1ac5ff2c7037a78f3353821ef11`; committed HEAD: `00ff2a4be41b7be0e00d14d94c7665cf360b20da`.
- Extended runtime diagnostic sanitization to consume complete HTTP Authorization and Proxy-Authorization header values for Bearer, Basic and Digest schemes. Added structured proxy-authorization matching.
- Added four regression tests for Basic, multi-field Digest, proxy Bearer/structured values, and preservation of ordinary diagnostic context.
- Exact-head CI #9820 (run ID `49592245672`) and push CI #9819 (run ID `49592225925`) were pending when recorded. No Dart test/analyzer pass is claimed until one completes for this exact HEAD.
- Local Dart/Flutter unavailable. Android device/TUN, native Xray parse, live DNS/IP-leak, real traffic and CPU/RAM measurements remain UNVERIFIED.
- Source SHA-256: `d956431e33393d2c41ca6a369746e0b7f3064ab3d913dee6d7654fcc4a744ce3`; test SHA-256: `3ffa54da36c40d877788d7328bf3f837235b29845eebf6220af91b6ac2fb9ac0`; patch SHA-256: `89da70d29a157314fe052364b4b3b8308ceb61e937797ebb0b8c00617f2084e9`.
- Xray remains IN PROGRESS; no later core started; main untouched.

Next: inspect exact-head CI, repair any regression without weakening redaction, then continue the remaining Xray runtime and config-forgery components.


## Session 058 — Credential-bearing diagnostic header coverage
Updated: 2026-12-15

- Baseline Session 057 code commit: `00ff2a4be41b7be0e00d14d94c7665cf360b20da`; latest code HEAD: `0a7aac69e45915e531a18e02202e87a7be327a8f`.
- Extended diagnostic redaction to all Authorization and Proxy-Authorization schemes, folded continuation lines, Cookie, Set-Cookie, X-API-Key and X-Auth-Token. Empty auth header remains unchanged. Redaction marker now survives the generic key/value pass.
- Added four new Dart regression tests (eight new tests total counting Session 057). JS regex-equivalence checks: six cases passed; this does not replace Dart/Flutter tests.
- Latest push CI #9831 / run ID `49594035894` queued; no CI result claimed. Local Dart/Flutter unavailable. Device/TUN, native Xray parse, DNS/IP leak, real traffic and resource measurements remain UNVERIFIED.
- Source SHA-256: `1ad1c29b9fca48e765812adf124f4581d3809f35d231db639dc0d003d8d88d03`; test SHA-256: `520d71b269c6b8633c2ce7fb6b5021fad924de8f88074e416423064ecfab18d9`; patch SHA-256: `a817296f2014bd13b7f94d1ff64e3c927981bebe7a6e5bc9fd65e02e377dea5a`.
- Xray remains IN PROGRESS; no later core started; main untouched.

Next: wait for exact-HEAD CI, fix any failure without weakening sanitization, then continue remaining Xray config-forgery runtime and recovery integration.


## Session 060 — Fresh tunnel evidence and recovery verification
Updated: 2026-12-15

- Baseline: `c20559cf92f75931759622b1e0c18eed018e8ab2`; code HEAD: `39519fd896e95c9c0d725c978bf2f2e53875d06c`.
- Added a shared freshness/integrity contract for normal and post-recovery tunnel evidence: age [-30 seconds, +2 minutes], successful samples bounded by total, positive bidirectional byte counts, non-empty probe reference, finite non-negative latency.
- Added injectable clocks; invalid evidence now fails with zero confidence and cannot set bidirectional verification metadata true.
- Added three Dart regression tests; unified phase adapter test file now contains 26 tests.
- Exact-HEAD push CI #9849 / run ID `49596120284` pending at report creation. No local Dart test/analyzer or device/live-network pass claimed.
- Source SHA-256: `de5095ec50eaa318f3749dc97365434fa02d7286e8fbe6ea49c4854f47b7987f`; test SHA-256: `1ae30b5b479024c8064c788f1a3d7f1a14e1cedc135bcda912b09709d64cb97a`; patch SHA-256: `60f7dcd40508644cefdee6d07370035578f97230edaaa805b571ba50a1b58ec5`.
- Xray remains IN PROGRESS; no later core started; main untouched.

Next: inspect exact-HEAD CI and repair any failures without weakening the evidence contract; then continue Xray-specific runtime/config transformation and recovery wiring.


## Session 061 — Xray runtime binding and DPI evidence consistency
Updated: 2026-12-15

- Baseline: `5b5b57cdd4d0338d222bbb2e8ff1e7635456ab8f`; final code HEAD: `a7a796d23f285f60184406a1342c4ebb67993f87`.
- Fixed the IPv6 STUN test fixture from 40 to 44 bytes; parser unchanged.
- Reused strict shared tunnel freshness/integrity validation in the live DPI/recovery tunnel probe.
- Aligned runtime profile fingerprints with both real Xray `cfgTries` candidates: reliability-normalized and pre-reliability fallback. Active transformed state requires an exact candidate fingerprint and a difference from its corresponding baseline.
- Added one Dart regression test for deterministic reliability normalization and preservation of SOCKS/HTTP proxy inbounds.
- CI for exact code HEAD pending when recorded. Earlier CI #9851: 649 passed, one fixture failed; analyzer and arm64 APK build succeeded on that earlier HEAD.
- Local Dart/Flutter unavailable. Local Python unittest discovery timed out. No local pass claimed.
- SHA-256 main: `0b18141cf306e7be987266602bceaedba97d330c34ed9db8b40a7eb3c13d2922`; adapter: `2b6b3aa0add9869dc2b850c0b3c37087a50f66a3b4ef127887e79369098057d5`; phase tests: `9460672f68f09a31073aa693a64011ba7439fa2f18ffd94a46f49f8b35e95f7c`; DPI tests: `7ffb9652a2f865c3748de6a45c3f1db4f8c2001513ed11f6e1beabd2f9116602`; patch: `8675d52e2b45930dde1e602e4ce5a944e543e4bd95cb810a58f33a9f67a4f8b1`.
- Device/TUN, live Xray traffic, DNS/IP leak and CPU/RAM remain UNVERIFIED.
- Xray remains IN PROGRESS; no later core started; main untouched.

Next: validate exact-HEAD CI, fix any real regression without weakening evidence gates, then continue Xray-specific runtime/transaction and recovery audit.


## Session 062 — Xray start-candidate provenance and exact-HEAD CI
Updated: 2026-12-17

- Branch: `work/traffic-forgery-session020`
- Code HEAD before this documentation checkpoint: `1233daf23fbd11df654fb7c4d4990862d03f4cb9`
- Code commit parent: `f2fad3e5dcb718aebc58e8738bc96710cfa22b8c`
- PR: [#150](https://github.com/cafeeteriaa/King-vpn/pull/150), draft, open, base `main`; no merge performed.
- Code change in `lib/config_forgery_engine.dart`: introduced immutable `KingConfigRuntimeCandidate` records and ordered `buildStartCandidates` construction so each exact prepared Xray config retains source provenance. Own-config and relay candidates carry no generated variant ID; generated profile/base candidates retain the selected variant ID. This prevents diagnostics from attributing a fallback/relay config to a generated NAT variant that was not actually selected.
- `lib/main.dart` now builds the exact ordered candidate list through that helper and records the variant associated with the candidate that actually started.
- Added regression coverage for provenance ordering, duplicate base/profile suppression, and immutable candidate snapshots in `test/config_forgery_engine_test.dart`.
- Exact-HEAD CI: [Run 49932219916](https://github.com/cafeeteriaa/King-vpn/actions/runs/49932219916), commit `1233daf23fbd11df654fb7c4d4990862d03f4cb9`, completed SUCCESS on 2026-12-16 23:48 UTC. Job steps confirmed PASS: source-repair guard; AmneziaWG AAR; Leaf; sing-box libbox; Xray libv2ray; Flutter dependency resolution; V2Ray plugin patch; unit tests; Dart analysis; optimized Android ARM64 release APK; complete source ZIP and APK artifact uploads.
- Matching second workflow run: [Run 49932208069](https://github.com/cafeeteriaa/King-vpn/actions/runs/49932208069), same exact HEAD, completed SUCCESS. Its job also reports unit tests, analyze, ARM64 APK and artifact upload PASS.
- CI scope is build/test evidence only; it does not prove installation, device TUN lifecycle, live Xray traffic, DNS leak resistance, IPv4/IPv6 reachability, failover under network changes, or CPU/battery performance.
- Repository-wide active-run check: 0 in_progress; 1 queued run, [Run 47900968927](https://github.com/cafeeteriaa/King-vpn/actions/runs/47900968927), belongs to `feat/king-traffic-transform-atomic-engine-20261207` / PR #149, not this branch. No run was cancelled.
- Open issues: Xray remains IN PROGRESS; Android device/TUN end-to-end, live-network transfer, DNS/IP leak, IPv4/IPv6, failover recovery and CPU/RAM/battery measurements remain UNVERIFIED. Earlier Session 061 test and runtime evidence must not be treated as device acceptance.
- First next action: inspect and test the Android Xray start/stop + TUN ownership path against the exact candidate provenance, then add a deterministic end-to-end adapter test proving which candidate reaches native start and which variant is recorded after success. Preserve fallback ordering and all existing scanner/IP Clean/NAT source ranges and ports.

