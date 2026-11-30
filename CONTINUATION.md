# KING VPN continuation checkpoint

Updated: 2026-11-30 10:02 Europe/Rome

## Current repository state

- Repository: `cafeeteriaa/King-vpn`
- Working fix branch: `fix/stale-net-melli-variant-evidence-20261130`
- Base development branch: `feat/king-universal-engine-runtime-v3-20261128`
- Parent SHA before this change: `fea6140fb6c4ef2d9da8472f63732b6bb1ddc34f`
- Default branch `main`: `9b36ae7dd9ac0379a3b3b84091752f9322bb649d`; unchanged.
- Development PR #94 remains Draft and unmerged.
- No changes were made to IP Clean sources, ranges, ports, cursors, or inventory.

## Current change

- `lib/nat_ultra.dart`: `natVariantResult` now validates the Universal Engine run generation before it updates either durable strategy-learning history or the profile/network-scoped in-memory circuit breaker. Previously, `recordVariantOutcome` rejected a stale token, but the caller ignored that rejection and still incremented the circuit-breaker failure streak.
- `test/king_net_melli_capability_runtime_test.dart`: added a regression test proving that a stale callback cannot consume one of the 20 active-run failures, and that profile, network mode, and operator cooldown scopes remain isolated.
- This is a VPN runtime correctness fix; no protocol, endpoint, source inventory, port, or scanner range was removed or capped.

## Three independent review passes

1. **Lifecycle/architecture:** stale-generation rejection now occurs before either state store is mutated; accepted null/current-token behavior remains unchanged.
2. **Failure behavior and isolation:** the regression covers the 19+1 threshold, another profile, global-vs-national mode, and another operator identity.
3. **Compatibility/regression:** the public function signature is unchanged; the new test uses the existing runtime test library and resets scanner learning around the case. Full CI is still required.

## CI evidence before this fix

- Current development HEAD before this fix: `fea6140fb6c4ef2d9da8472f63732b6bb1ddc34f`.
- [Run #6333](https://github.com/cafeeteriaa/King-vpn/actions/runs/46385928970) completed successfully on this exact HEAD and uploaded ARM64 APK and full-source artifacts.
- [Run #6334](https://github.com/cafeeteriaa/King-vpn/actions/runs/46385937589) was observed on this exact HEAD; at the last detailed step inspection it had completed focused scanner tests, durable journal tests, IPv4/IPv6 tests, full Flutter tests, the four-million offline-resource soak, and `flutter analyze`, with optimized ARM64 APK build in progress.
- Two additional active historical runs were observed on the same development branch at earlier commits `ae68f7f` and `c747c82`; no run was cancelled. A later status refresh showed no active runs.
- These are CI results, not physical-device or Iranian-carrier validation.

## Current fix validation

- Local Flutter/Dart execution: not available in this GitHub-only editing session; do not claim local test success.
- New branch CI: expected after this commit; record the actual run URL and status after GitHub reports it.
- APK for this fix commit: not yet built or verified.
- No physical-device, carrier, DNS-leak, or seamless-handover claim is made.

## Open engineering issues

1. The native runtime integration for sing-box/Hysteria2/Shadowsocks and AmneziaWG/WireGuard remains incomplete; Xray is the only selectable integrated core.
2. Android service lifecycle, real TUN traffic, DNS leak, dual-stack routing and failover still require device-level evidence.
3. Circuit-breaker cache lifecycle and bounded-memory behavior require continued audit; this change fixes stale-generation poisoning but does not claim that all cache-retention concerns are resolved.
4. The current development branch's older `CONTINUATION.md` checkpoint was stale at commit `2635a1f`; this fix branch records the actual parent HEAD and exact validation status.

## Exact first next action

Inspect the CI run for the resulting fix-branch HEAD. Confirm the new regression test, full `flutter analyze`, ARM64 build, and matching artifact. If any stage fails, inspect the exact job log and correct the root cause without weakening the test. Then update this checkpoint with the final HEAD SHA, CI URL/status, and artifact digest. Keep PR #94 Draft and do not merge to `main`.

---

# KING VPN continuation checkpoint

Updated: 2026-11-29 (Europe/Rome)

## Current repository state

- Repository: `cafeeteriaa/King-vpn`
- Active development branch: `feat/king-universal-engine-runtime-v3-20261128`
- Current branch HEAD: `2635a1f50602d8d9fcd56bc6a085413062db24d3`
- Current development PR: [#94](https://github.com/cafeeteriaa/King-vpn/pull/94), Draft, open, not merged
- PR base: `feat/king-15-engines-hyperconnect-20261128` at `03538545ed372978183a90118f8b11a1a175b007`
- Default branch `main`: `9b36ae7dd9ac0379a3b3b84091752f9322bb649d`; unchanged by this work
- No changes were made to `king_vpn-pro`.
- No APK from the current branch head has been verified or delivered. No physical-device or carrier test is claimed.

## Work completed in the current file-order pass

Files are being handled in repository order, one complete file at a time. The current pass began in `.github/workflows/`.

### `.github/workflows/build.yml`

Commit: `eb12faab315ac4d491920272bc293fa2415cc011`

- Changed workflow concurrency to a unique `github.run_id` group and `cancel-in-progress: false`, so newer commits do not automatically cancel earlier validation runs.
- Expanded Dart analysis from a selected test-file list to the complete `lib` and `test` trees.
- Corrected the diagnostic report search roots; removed the nonexistent `build_app/build_app` path.
- Three review passes covered concurrency semantics, test/analyzer coverage and diagnostic behavior, and regression/diff scope. Only the three intended workflow areas changed.

### `.github/workflows/king-ai-local-training.yml`

Commit: `2635a1f50602d8d9fcd56bc6a085413062db24d3`

- Restricted the self-hosted GPU training job to workflow dispatches on `main` or the configured main-branch dataset trigger.
- Canonicalized the dataset path with `realpath -e` and require it to resolve inside the repository's `data/*.jsonl` directory. This rejects traversal and symlink escapes before dataset preparation.
- Preserved the existing bounded step count, GPU preflight, pinned training dependencies, candidate integrity check, and review-only artifact output. No model deployment was added.
- Three review passes covered runner/ref trust, dataset path containment, and preservation of the candidate-only lifecycle.
- A shell-level path-boundary check passed: a valid in-repository JSONL path was accepted; traversal and symlink escape paths were rejected.

### Reviewed without changes

- `.github/workflows/king-ai-repair-dataset.yml`: retained. Its collector is gated on merged `king-ai/` PRs into `main`, same-repository origin, explicit file allowlist, successful checks on the exact head SHA, independent human approval, and secret scanning. It creates a data-only PR; it does not deploy model weights.
- `.github/workflows/signed-release.yml`: retained. It requires the tag target to be in merged `main` history, validates semantic version tags, configures signing only from protected secrets, compares the APK certificate fingerprint with the keystore certificate, and publishes the signed APK/update manifest only through the release workflow.
- `CHANGELOG_SMART_PILOT_FA.md`: retained as historical product changelog. Its dated 2026-11-18/20 entries are historical and are not statements about the current branch's test status.

## Current GitHub Actions evidence

The following runs were observed for the exact commits shown. CI is GitHub-runner evidence, not proof of real-device VPN connectivity.

| Run | Event | Commit | Current result |
|---|---|---|---|
| [#5656](https://github.com/cafeeteriaa/King-vpn/actions/runs/46294812507) | push | `eb12faab315ac4d491920272bc293fa2415cc011` | **FAILED** at arm64 APK build |
| [#5657](https://github.com/cafeeteriaa/King-vpn/actions/runs/46294819314) | pull request #94 | `eb12faab315ac4d491920272bc293fa2415cc011` | In progress; unit tests passed; four-million soak running when last checked |
| [#5658](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295110401) | push | `2635a1f50602d8d9fcd56bc6a085413062db24d3` | In progress; unit tests and full `flutter analyze lib test` passed; arm64 build running when last checked |
| [#5659](https://github.com/cafeeteriaa/King-vpn/actions/runs/46295116641) | pull request #94 | `2635a1f50602d8d9fcd56bc6a085413062db24d3` | In progress; source guard and unit tests passed; four-million soak running when last checked |

### Failure analysis for run #5656

- Source-repair guard, focused national scanner tests, durable scanner journal tests, Net Melli IPv4/IPv6 tests, full Flutter unit tests, and full Dart analysis passed.
- The four-million soak was skipped on the push event; it is intended to run on the PR event.
- The APK build failed after three retry attempts because Maven Central returned HTTP **429 Too Many Requests** for Kotlin Gradle plugin and related artifacts. The failure was dependency throttling, not a reported Dart compile/test failure.
- The workflow uploaded repair diagnostics artifact ID `15323746229`; it did not upload an APK or complete source ZIP for this failed run.
- Do not mark the build as successful. The newer runs #5657–#5659 must be inspected for a successful build and artifact evidence.

## Validation and release labels

- **IMPLEMENTED:** CI run-retention policy, whole-tree Dart analysis command, corrected diagnostic search roots, main-only local training gate, canonical dataset path boundary.
- **TESTED:** GitHub source-guard and Flutter test stages listed above; local shell test for dataset path containment.
- **VERIFIED:** The two workflow file replacements were re-fetched from GitHub and their resulting blob/commit identities confirmed. The PR remains Draft and unmerged.
- **NOT VERIFIED:** A successful APK build for commit `2635a1f50602d8d9fcd56bc6a085413062db24d3`, downloadable artifact integrity, production signing, installation, real VPN tunnel traffic, DNS leak behavior, IPv4/IPv6 behavior on real networks, and Iranian carrier behavior.
- **NOT DEPLOYED:** No release was published and no model was deployed.

## Engineering issues that remain open

1. The 13 internal Net Melli subsystem coordinator IDs being wired into the runtime do not prove that every planned adapter or capability is implemented. UDP discovery, comprehensive CDN/DPI adapters, raw packet transformations, broad IPv6 enumeration, and autonomous AI repair remain partial or unimplemented until adapters and end-to-end tests exist.
2. Real-device tests are still required for Iranian mobile/fixed carriers, domestic vs global routing, active VPN handover, actual tunnel traffic, DNS leak behavior, IPv4/IPv6, battery and CPU use.
3. CI cannot establish production connectivity on Iranian carriers. No physical-device or carrier validation is claimed here.
4. The four-million profile store and the independent healthy-server folder must retain their separate storage/retention policies; do not conflate this with IP Clean inventory or cap its sources/ranges/ports.
5. The Android arm64 build must be rerun and pass after the Maven Central 429 failure. If it fails again, inspect the exact dependency repository resolution and address the repository/mirror configuration in its own file-order stage rather than declaring the failure fixed by retries.

## Review protocol

For each file, complete three independent reviews before moving to the next file:
1. Architecture/security and trust boundaries.
2. Runtime behavior, workflow semantics, failure handling and resource/stability impact.
3. Compatibility, regression, exact diff and relevant test evidence.

Do not claim a stage passed unless its result is visible in the corresponding CI run or a real test execution. Keep PR #94 open and Draft; do not merge to `main`.

## Exact next action

Continue the repository-order file pass after this checkpoint. In parallel, inspect runs #5657–#5659 until their final conclusions are available. Resolve any reproducible failure with an evidence-backed change in the file's proper turn; preserve all existing VPN capabilities and do not touch `king_vpn-pro` without a documented necessity.

---

## Superseded checkpoint: 2026-11-28

The previous checkpoint recorded:
- Branch `feat/net-melli-runtime-hardening-20261128`, parent SHA `bba3cc009d4c2d5b8c4519df191da8142106c740`, PR #89 Draft, base `feat/king-national-scanner-engine-20261127`.
- Main at `9b36ae7dd9ac0379a3b3b84091752f9322bb649d`.
- A test compile failure because `test/king_nat_subsystem_engine_test.dart` omitted the required `coverageComplete: true` argument to `recordTransformationExecution`. That historical failure was associated with Actions run #4718.
- The prior checkpoint's next action was to inspect CI for its resulting commit and not merge to main.

This historical section is retained for traceability. Its branch, PR, and test status are superseded by the current state above.

## Follow-up scanner generation-fence audit (2026-11-30)

- `recordSniProbe` and `recordAlpnProbe` now require a non-null `runToken`; the previous optional-token form allowed tokenless callers to bypass stale-generation rejection.
- The production preflight scanner already passes its originating generation to both methods. The scanner regression test now establishes and supplies a current generation for direct learning calls.
- Review pass 1: traced the scanner entry point through `_runPreflight` and confirmed both asynchronous probe writes carry the same generation returned by the universal flight scheduler.
- Review pass 2: checked in-repository production call sites in the adjacent scanner, NAT, DNS, global-speed and route-strategy modules; no other production call sites were found.
- Review pass 3: checked stale/current-generation regression coverage and API call-site consistency. CI must still validate the full repository after this commit.
- No scan inventory, ranges, cursors, protocols, endpoints or useful scanner capability were removed.

## Scanner coverage and artificial-cap audit (2026-11-30)

- Replaced the legacy NIP IP-list scan path with `natScanAddressRanges`, which walks every address in each supplied IPv4 CIDR/range using resumable cursor slices. Slice size and adaptive worker concurrency bound transient memory/socket fan-out; they do not truncate the address inventory.
- Removed the NIP path's fixed 40-template limit, 20-host ASN prefetch limit, two-ASN query limit, 80-prefix limit, CDN sample ceilings, 12-hit/two-minute scan stop, and eight-result/eight-candidate truncations.
- NIP now streams each completed hit slice into real tunnel connection validation and stops only on explicit cancellation or a verified connection. Range offsets are persisted by inventory fingerprint and resumed on later invocations.
- The standalone `nipExpandCidr` helper remains a bounded preview/list materializer; automatic NIP discovery no longer uses it to enumerate CIDR inventories.
- Retained adaptive device-aware worker scheduling, bounded cursor slices, socket timeouts, user cancellation, network-mode checks and failed-source backoff. These protect the device/network and do not reduce total address coverage.
- Review passes: (1) coverage/cursor correctness; (2) resource, cancellation and stale-network safety; (3) API call-site consistency and regression-test alignment. CI remains the required validation gate.
- Follow-up hardening: the streaming NIP scan now also cancels immediately when the app switches away from Net Melli mode; cursor writes use a null-safe persistence helper and remain committed only after a complete slice.

## Unbounded scanner inventory foundation (2026-11-30)

- Extended `KingDiskInventory` with identity lookup, full streaming count, and presentation paging. Paging is a view operation only; it never truncates, evicts, or rewrites the stored inventory.
- Added regression coverage for 1,200 unique records, late-page retrieval, identity lookup, duplicate suppression, and stable total count.
- This is the storage foundation for migrating IP-auto hits and cursors away from SharedPreferences string blobs and their fixed truncation limits. The migration is part of the same follow-up work; do not describe the migration as complete until the IP-auto caller uses this inventory.
- Migrated IP-auto hit results and per-block cursors from bounded SharedPreferences strings into the existing sharded `KingDiskInventory`. Legacy hit/cursor keys are migrated in batches and removed only after durable writes.
- IP-auto no longer truncates results at 50,000, no longer truncates hit text at 4 MiB, and no longer truncates cursor data at 100,000 entries/16 MiB. The UI now pages over the full disk inventory; only the currently visible page is hydrated into RAM.
- Global IP-auto source loading no longer requests the 200-server quick-list. Net Melli template loading requests the complete indexed hot-cache inventory rather than an arbitrary 50-item sample; all available templates are rotated during validation.
- The 6,000-address generator output is retained only as a resumable execution slice, not a total inventory/result ceiling. Adaptive device concurrency, cancellation, TCP timeouts, mode fencing and real-core validation remain safeguards.
- Follow-up review corrected the empty-inventory retry decision to use the disk inventory count rather than the current UI page, and removed the obsolete in-memory position reference after the SharedPreferences migration.
- CI regression corrections: updated source guards to assert the disk-backed migration and per-block cursor lookup rather than the removed SharedPreferences truncation implementation. The disk-inventory test now verifies a deterministic identity lookup instead of assuming filesystem shard enumeration order defines page order.
- Updated the remaining IP-auto generation source guard: per-block cursor state is now loaded from the disk inventory, so the former in-memory `ipAutoPos` variable and its ordering assertion no longer apply.

## NNIE evidence-retention and probe scheduling audit (2026-11-30)

- Removed the fixed 50,000-entry and 16 MiB truncation policies from National Network Intelligence evidence. Restore, in-memory history and atomic snapshots now retain all valid hashed endpoint records rather than silently dropping the oldest entries.
- Replaced the fixed eight-probe scheduler ceiling with the existing processor-derived adaptive concurrency policy. The FIFO scheduler still serializes pressure and every probe remains cancellation/network-generation aware.
- Security validation remains: only SHA-256 endpoint identities are persisted; malformed records are rejected, and raw links, UUIDs and credentials are never written.
- Updated source guards to reject reintroduction of fixed evidence-count/byte eviction and fixed scheduler concurrency.
- CI compile correction: IP-auto TCP workers now use the same processor-derived adaptive concurrency selector as the shared scanner runtime; the deleted fixed `_ipAutoConc` constant is no longer referenced.

## Global clean-IP and healthy-server inventory audit (2026-11-30)

- Removed fixed 100,000 clean-IP and 20,000 healthy-server retention ceilings and their eviction routines. A transient failed retest now preserves the last verified IP record rather than deleting it.
- Removed the 250,000-probe daily quota, the 500-IP retest cap, the 240-new-IP per-cycle cap, the 20-server retest cap, and the two-minute aggregate probe timeout. Probe concurrency is device-derived and each socket retains its own timeout/cancellation behavior.
- Moved the global clean-IP/server/DNS/scanner result snapshot from SharedPreferences to an atomically replaced app-support file. Existing `gold_v1` data is migrated in full and removed from preferences only after the disk write succeeds.
- Manual scans no longer abandon their priority wait after an arbitrary three-minute timer; they remain cancellable and yield until the higher-priority national scan releases its slot.
- The 20-item `goldIpList` remains a connection-ranking shortlist only; it does not truncate the stored inventory. The UI's 200-row presentation window is likewise a view, not a retention policy.
- Follow-up correction: removed remaining calls to the deleted Gold inventory eviction helpers and stopped truncating the clean-IP result list to 20 entries. The ranking helper still returns its explicit top-20 connection shortlist without deleting stored records.
- Removed the remaining 240-address per-cycle truncation from the clean-IP candidate list. Candidate inventory now returns every address in its configured sample set; probe scheduling remains device-adaptive.

## Protocol-variant matrix coverage audit (2026-11-30)

- Removed fixed top-fragment and fingerprint sample cuts from `_natGenerate`: all eligible top fragments are combined with the complete configured fingerprint/ALPN sets across the existing modifier families.
- Removed the 30-entry cap from the learned winner cache. The caller's requested shortlist length remains an explicit ranking/view choice; the cached learned winner inventory itself is no longer truncated.
- Existing variant identity deduplication remains in place, so removing sample ceilings does not create duplicate configurations.
- Added source-guard coverage to prevent the fixed `top.take(...)`, `fps.take(...)` and winner-cache truncation from returning.
- Removed the fixed three-worker manual Net Melli concurrency setting. Manual scanner batches and clean-IP probes now use the same processor-derived adaptive worker policy; priority yielding and cancellation remain intact.
- Cursor integrity fix: IP-auto now restores the generator's exact `block:<CIDR>` cursor identities and the collection-level `__block_cursor`. The previous disk migration had persisted these keys correctly but looked them up without the `block:` prefix, which could restart completed endpoint blocks after process restart.
- IP-auto now repeatedly consumes resumable memory slices until the complete current endpoint inventory is exhausted or the user/network lifecycle cancels it. The 6,000-address slice is no longer a per-run stopping point; each slice persists its cursor only after all TCP and core-validation work completes.
- IP-auto inventory count is now updated from each durable append result; it no longer rescans the entire disk inventory after every 6,000-address slice. Full count is read on initial load, while page navigation streams only the requested page.
- Compile fix: corrected the closing-brace structure around disk-backed per-block and collection-level cursor restoration.
- UI mode-switch correction: reset the presentation page offset when switching between national and global IP-auto inventories, so a high page number from one mode cannot hide records in the other mode.
- Source-guard correction: the IP-auto save path refreshes the visible page without recounting the full disk inventory, matching the incremental count strategy.
- Removed the fixed 20-clean-IP shortlist from `goldIpList()`. Net Melli preparation can now consume the complete persisted clean-IP inventory; ranking remains ordered by measured latency without truncating the source list.
- Global folder UI now paginates through every healthy server, clean IP, DNS, SNI, port and TLS result. The 200-row page size is a view chunk only; next/previous navigation exposes the complete stored inventory.
- Test-guard boundary correction: the global-folder dialog is followed by the Gold save timer declaration, not `_goldTick` (which is defined earlier in the file).

## Remaining intentional scope and physical-resource safeguards

- The global automatic CDN discovery path still samples a small number of addresses per public Cloudflare CIDR, and the clean-IP fallback samples each public CDN range. These are deliberate third-party scan-scope protections, not result-retention limits. Removing them would turn a consumer VPN scanner into an indiscriminate scan of infrastructure the user has not shown authorization to test. Explicit user-supplied/authorized IPv4 ranges continue to be fully enumerated with durable cursors.
- IPv6 range expansion is restricted to exact endpoints (/128). Exhaustively enumerating a broad IPv6 prefix such as /64 is computationally infeasible and would be an unsafe mass scan; IPv6 connectivity and exact-address probing remain supported.
- Device-derived concurrency, per-socket timeouts, user cancellation, generation/mode fencing, disk-full error handling and UI pagination are safeguards or processing mechanics, not fixed ceilings on the total result inventory.
- No claim is made that the entire repository is now free of every legacy cap. The audit is ongoing; remaining bounds must be classified by whether they truncate user-owned inventory, restrict authorized scan coverage, or protect device/third-party safety before changing them.

## Strategy-learning inventory audit (2026-11-30)

- Removed the 32 MiB strategy snapshot cap, 50,000-profile cap and 1-billion counter ceiling. All valid hashed strategy profiles, SNI preferences, ALPN preferences and outcome counters are restored and persisted; snapshot writes remain atomic.
- Removed LRU eviction from strategy profile and preference maps. Valid profile IDs remain SHA-256 digests, raw profile inputs still undergo length validation, and variant indices remain validated against the actual variant catalog.
- Removed the 3,000-entry random variant-pick cache eviction so previously selected random parameters remain stable for the lifetime of the process.
- Added source guards to prevent reintroduction of fixed strategy-history caps and random-pick eviction.
- Serialized Gold inventory snapshot writes through a single future tail. This prevents concurrent scanner/health updates from racing over the same temporary file or publishing stale snapshots out of order.
- Updated Gold persistence source guard to validate the serialized writer signature and future-tail ordering rather than the earlier non-serialized async function form.
- Removed the now-unused SharedPreferences parameter from the Gold disk writer and eliminated redundant preference lookups from save/update paths; SharedPreferences remains only for one-time legacy migration.
- Completed Gold writer call-site migration: save, scan-result, DNS and clean-IP updates now call the serialized disk writer directly. SharedPreferences is touched only by the one-time legacy `gold_v1` migration.
- Updated cancellation source guards for the Gold disk migration: abort checks remain immediately before shared-cache mutation, while preference reads are no longer required between cancellation and atomic file persistence.
