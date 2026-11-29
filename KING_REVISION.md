# KING VPN Revision Ledger

Current revision: 72
Next revision: 73
Repository: cafeeteriaa/King-vpn
Revision branch: feat/king-ai-polyglot-file-authoring-20261129
Parent revision branch: fix/personal-prep-cancellation-20261127
Parent PR: https://github.com/cafeeteriaa/King-vpn/pull/71
Parent revision PR: https://github.com/cafeeteriaa/King-vpn/pull/72
Revision PR: https://github.com/cafeeteriaa/King-vpn/pull/99
Consolidated integration PR: https://github.com/cafeeteriaa/King-vpn/pull/66

## Revision history

### 57 — Transactional fresh-resource storage
- Pull request: https://github.com/cafeeteriaa/King-vpn/pull/57
- Removed fixed entry and URL-length ceilings from the fresh-resource store.
- Serialized concurrent mutations and made snapshot replacement recoverable.
- Verification: GitHub Actions run 45747970274 passed source guards, unit tests, Dart analysis and Android arm64 release APK build.

### 58 — Network discovery, identity validation, fragmentation and inventory separation
- Pull request: https://github.com/cafeeteriaa/King-vpn/pull/58
- Restored the complete NPV helper module after the source-repair pass; verified that existing function inventory remains intact apart from the intentionally removed trimming helpers.
- Removed the 100,000-IP and 20,000-server Gold inventory ceilings, UI truncation and destructive deletion of historical IP/server records after a failed retest.
- Moved Gold IP/server/DNS state to serialized atomic file snapshots with temporary-file replacement, backup recovery and a serialized write queue.
- Removed the clean-IP result-count and total-time stops. Cloudflare IP verification now requires a validated TLS session for cloudflare.com, HTTP 200, Cloudflare server and cf-ray headers, and expected trace fields; plain HTTP/80 is not accepted as identity proof.
- Global and National Net IP/domain histories, DNS resolver inventories, range cursors and template inventories are stored and selected independently. National discovery no longer imports global Gold IPs, DNS resolvers or global hot-source templates.
- Added BigInt-backed cursor traversal for explicit IPv6 CIDRs and address ranges while preserving IPv4 traversal. The isolate returns exactly the batch whose addresses are probed; partial hits survive cancellation and incomplete cursors are not committed. DNS resolver probes now accept IPv4 and IPv6 resolver addresses.
- Removed the affected per-source, manual hit-count, server-count, queue-size and scan-deadline stops. Per-batch concurrency and background pacing remain explicit resource-safety controls, not total inventory ceilings.
- TLS/SNI checks use certificate validation. DNS target domains are built dynamically from the complete static project inventory plus hostnames and SNI values from active/global/National Net profile templates; the SNI scanner consumes that live domain inventory in cancellable adaptive batches.
- Fragmentation is no longer silently disabled by global, pilot, turbo or personal connection paths. One app-owned frag outbound is wired to every TLS/REALITY proxy outbound; stale references are removed when the user disables the setting.
- Added tests for IPv4/IPv6 cursor batches, Cloudflare trace identity validation, multiple TLS outbounds and fragment cleanup.
- Restored previously retired Fragment/Android fingerprint variants, removed the generated DPI matrix and learning/cursor map ceilings, and enabled fragmentation by default for fresh installs.
- Removed the Gold daily probe quota, the eight-hour National Net loop stop and ASN prefetch count truncation. The independent Pilot scanner now accepts IPv4/IPv6 CIDRs and address ranges and resumes from persisted cursors instead of stopping after 256 addresses.
- Replaced random 28-IP-per-CIDR Cloudflare sampling with persistent per-range cursors, so the clean-IP scanner traverses each published IPv4 range in resumable batches without a daily quota.
- Reused saved endpoint ports and domain hostnames from the active discovery mode only; DNS and SNI inventories now include the matching persisted host/domain history and matching profile-template inventory.
- Increased the healthy-server folder capacity from 5,000 to 50,000, migrated its snapshot from SharedPreferences to an app-private atomic JSON file, and made its 48-hour recheck independent of National Net mode while retaining network-outage protection.

### Revision 59 — preserve small healthy-server inventories during outages
- Fixed a destructive edge case in `_resDaily`: the prior all-failed guard required at least five tested endpoints. With only one to four due entries, if every first and second-chance probe failed, the network-outage guard did not activate and the entries could be removed from the healthy folder.
- The guard now preserves the inventory whenever at least one probe completed and no endpoint succeeded (`tested > 0 && passed == 0`). This is a fail-safe rule: without any positive reachability evidence, the app does not infer that every saved endpoint is dead.
- Individual failed entries remain eligible for removal after the second chance only when the same maintenance round has at least one successful endpoint, providing positive evidence that the network is reachable.
- Added a regression source guard for the one-to-four-entry case.
- No IP Clean sources, CIDRs, address ranges, ports, scan cursors, or scan capabilities were changed.
- Exact-head CI is pending; no device-level outage test has yet been run.

### Revision 60 — remove destructive healthy-folder count eviction
- Removed the fixed 50,000-entry ceiling and oldest-entry eviction from _resAdd; newly verified healthy servers are no longer discarded solely because the in-memory map reached an arbitrary count.
- Removed the obsolete capacity field from the persisted snapshot metadata.
- Preserved duplicate refresh, personal-server exclusion, atomic file snapshot replacement, and the small-inventory outage guard from Revision 59.
- Added a regression source guard proving that _resAdd no longer contains a count ceiling or oldest-entry eviction.
- Important remaining scalability work: _resMap is still an in-memory working map and the current JSON snapshot is loaded as a whole. This revision removes data loss but does not yet claim memory-bounded paging or multi-million-entry scalability. The next stage must migrate to a disk-backed indexed/paged store before such scale is claimed.
- Exact-head CI and runtime/device validation are pending.

### Revision 61 — remove personal-server folder count and selection ceilings
- Removed the fixed 1,000-entry insertion ceiling from the personal-server folder.
- Removed the fixed 100-entry display/ping/selection ceiling; personalFolderServers now returns every valid stored entry, and both the personal-folder preparation and direct-connect paths use the complete list.
- Updated Persian UI copy and added a source guard against reintroducing the old count limits.
- Personal-folder persistence still uses SharedPreferences string-list storage and an in-memory cache. This revision removes artificial count gates but does not yet claim robust very-large-inventory persistence or memory-bounded paging; a transactional file-backed migration remains a follow-up.
- Exact-head CI and device validation are pending.
- Includes the restored engine catalog/coordinator/source modules required by the repository's engine tests; catalog groundwork does not imply native engine integration.
- OpenVPN is intentionally absent from the registry, import parser and runtime catalog, consistent with the native-core policy.

### Revision 62 — serialize personal-folder mutations
- Added a shared asynchronous mutation queue for personal-folder load, add, remove and last-good writes.
- Prevents overlapping read/modify/write operations from overwriting one another in the app's shared JSON preferences store.
- Added a source guard verifying all personal-folder mutation entry points use the serialized queue.
- Persistence is still SharedPreferences-backed with an in-memory cache; transactional disk-backed paging remains follow-up work.
- Exact-head CI and runtime validation are pending.

### Revision 63 — remove pending-queue and saved-list truncation
- Removed the hard 1,200-entry truncation from the national-network pending queue; entries already held by the active queue are no longer silently discarded at that count.
- Removed the 3,000-entry truncation and full-list shuffle allocation from the persisted list_cache snapshot; all fetchedAll entries are serialized in their current order.
- Added source guards against reintroducing either truncation.
- Per-batch concurrency and staged quick-start behavior remain separate from total inventory retention; further adaptive batching and disk-backed storage remain follow-up work.
- Exact-head CI and runtime validation are pending.

### Revision 64 — preserve all learned national winners and variants
- Removed the 50,000-key truncation from the learned national-network winner set (natGood).
- Removed the 3,000-entry eviction from the persisted normal-network variant-learning map (natVarNormal), so successful per-server learning is not discarded by a fixed count.
- Added source guards against reintroducing either count-based eviction.
- These collections can now grow with discovered/learned endpoints; a disk-backed/indexed design and profiling are required before very-large-scale claims. Other short-lived memoization caches remain bounded for actual memory safety and are not authoritative server inventories.
- Exact-head CI and runtime validation are pending.

### Revision 65 — migrate personal servers to an atomic file-backed snapshot
- Added a dedicated app-private JSONL store for personal VPN profiles, separate from the global preferences document and from public/healthy server inventories.
- Writes use a same-directory temporary file, flush, replacement, and a last-known-good backup; unreadable primary snapshots fall back to the backup.
- Existing installations migrate the legacy personal-folder list only when no valid file snapshot exists. The legacy key is removed only after the new snapshot has been persisted and flushed.
- Add/remove operations now write the complete personal-folder snapshot through the dedicated store; the last-good marker remains in preferences.
- Added source guards for migration, atomic replacement, recovery copy, and separation from legacy preferences.
- Important: UI/connection consumers still materialize the full folder into personalFolderCache. This is durable file-backed persistence, not yet memory-bounded pagination. A paged repository API and consumer migration remain required.
- Exact-head CI, migration tests, Android build and device recovery tests are pending.

### Revision 65.1 — protect valid backup during corrupt-primary recovery
- Hardened snapshot replacement so a corrupt primary file cannot overwrite the last known-good backup.
- The primary snapshot is validated before it is copied over the backup; invalid primary data is discarded while the valid backup remains available for recovery.
- Added a regression source guard for this crash/corruption sequence.
- Exact-head CI and Android fault-injection tests remain pending.

### Revision 65.2 — add lossless personal-folder snapshot codec tests
- Extracted pure JSONL encode/decode helpers from file I/O so record integrity can be tested without Android path-provider channels.
- Added Flutter tests for Unicode, embedded line breaks, case-insensitive deduplication, valid-empty versus corrupt snapshots, and 6,000-entry retention.
- Exact-head CI remains required; these tests are committed but have not yet been executed in this session.

### Revision 65.3 — serialize store-level writes and migrations
- Added a store-owned asynchronous mutation queue so file replacement and legacy migration remain serialized even if future callers bypass the personal-folder wrapper.
- Snapshot inputs are copied before entering the queue to prevent later caller mutation from changing the pending write.
- Added a source guard for both serialized entry points.
- Filesystem and Flutter tests are committed; exact-head CI has not yet run.

## Mandatory three-pass review protocol

Each numbered revision must be a substantial functional change and pass three separate reviews:
1. Architecture and behavior: feature preservation, global/National Net isolation, complete inventory traversal and no hidden truncation.
2. Persistence and concurrency: atomic/serialized writes, cursor commit rules, cancellation, partial-result retention and recovery.
3. Compatibility and verification: source guards, unit tests, static analysis, Android build and final diff review.

### Revision 65 review status
1. Storage architecture and legacy migration: pending.
2. Atomicity, crash recovery and concurrent writes: pending runtime tests.
3. Compatibility, tests, Dart analysis and Android build: pending.

### Revision 64 review status
1. Learning retention behavior: pending independent review.
2. Persistence/memory growth: pending profiling and disk-backed migration.
3. Compatibility/verification: pending exact-head CI, Flutter tests, Dart analysis and Android build.

### Revision 63 review status
1. Queue and inventory behavior: pending independent review of queue consumers and retry/cursor semantics.
2. Persistence and memory: pending; full list_cache snapshot remains in SharedPreferences and needs disk-backed migration.
3. Compatibility and verification: pending exact-head CI, Flutter tests, Dart analysis and Android build.

### Revision 62 review status
1. Architecture and behavior: pending.
2. Persistence/concurrency: pending; queue semantics and error recovery require test verification.
3. Compatibility/verification: pending exact-head CI, Flutter tests, Dart analysis and Android build.

### Revision 61 review status
1. Architecture and behavior: pending independent review of complete-folder selection and existing personal-only routing.
2. Persistence and concurrency: pending; verify SharedPreferences failure behavior and plan file-backed migration.
3. Compatibility and verification: pending source guards, Flutter tests, Dart analysis and Android build.

### Revision 60 review status
1. Architecture and behavior: pending independent review.
2. Persistence and concurrency: pending; verify atomic snapshot replacement and migration after capacity metadata removal.
3. Compatibility and verification: pending exact-head source guards, Flutter tests, Dart analysis and Android build.

### Revision 58 review status
1. Architecture and behavior: completed; function inventory compared against Revision 57 base and no existing NPV functions were lost.
2. Persistence and concurrency: completed; Gold snapshots, append-only inventories, mode-specific stores, cursor commit and partial-result paths reviewed.
3. Compatibility and verification: pending final CI rerun after the latest source-guard updates.

## Explicit safety boundaries

- No fixed total inventory ceiling is applied to stored resources or completed discoveries.
- Per-call scan batches, adaptive concurrency and background pacing are retained to protect device/network stability; cursors continue across batches.
- Explicit user-supplied IPv4/IPv6 CIDRs and address ranges are expanded through resumable cursor batches; the scanner does not materialize the entire address space in memory at once.
- Batch size, worker concurrency and background pacing remain resource controls. They do not impose a total address, result, or daily-probe ceiling.

## Numbering rule

Increment the revision number by exactly one for each substantial edit set. Record the new number and its PR in this file. Do not change the revision number for routine CI reruns or review-only corrections within the same revision.


### Revision 66 — crash-safe personal-folder persistence and transactional cache updates
- Reworked snapshot rotation so the previous valid backup is never deleted before its replacement is fully staged and flushed.
- Replaced delete-before-rename of the primary snapshot with same-directory rename replacement on Android/Linux, avoiding an intentional missing-file window.
- Add/remove operations now persist the proposed full snapshot before publishing the new in-memory cache; failed writes retain the previous cache.
- Made add deduplication case-insensitive and report only entries successfully committed to disk.
- Added tests for failed staged writes, serialized overlapping snapshots, and source guards for cache commit ordering and safe backup rotation.
- Review pass 1 (architecture/behavior): reviewed personal-only inventory isolation, public API compatibility and full-folder retention.
- Review pass 2 (persistence/recovery): reviewed primary/backup rotation, staged writes, corrupt-primary recovery and mutation serialization.
- Review pass 3 (compatibility/tests): source and test changes re-read; automated execution is still pending, so this pass is not a test/build sign-off.
- No CI result is available yet for the new exact head. No merge or release is authorized by this revision.


### Revision 67 — streaming pagination for the personal-server folder
- Added a disk-streamed page API that reads JSONL records incrementally, stores only the requested page in the result, and computes the exact filtered result count across the archive.
- Added primary-corruption fallback to the last valid backup for paged reads.
- Rebuilt the personal-folder bottom sheet around 50-row pages, explicit previous/next navigation, archive-wide link/domain/IP search, exact result counts and page-scoped deletion.
- A row tap now preserves the profile's personal classification and routes the selected profile through its direct personal connection path; smart-connect across the whole folder remains available as a separate action.
- Added tests for multi-page traversal beyond 100 entries, case-insensitive full-archive search and backup fallback, plus source guards for paged UI/store integration.
- Review pass 1: reviewed page API boundaries, UX state transitions and preservation of the existing VPN/Proxy modes.
- Review pass 2: reviewed streamed parsing, exact counts, corrupt-primary fallback, empty results and page navigation after removal.
- Review pass 3: re-read the changed Dart files and tests; no Dart formatter/analyzer or runtime test has been executed yet.
- Important limitation: the app's startup loader and personal connection/ping path still materialize/use the complete personalFolderCache. This revision pages the folder screen's disk reads; it does not yet deliver end-to-end memory-bounded personal inventory processing.
- Exact-head CI, Flutter tests, Dart analysis, Android build and device-level connection/recovery validation remain pending. No merge or release is authorized by this revision.


### Revision 68 — Multi-stage KING AI engineering pipeline
- Pull request: https://github.com/cafeeteriaa/King-vpn/pull/72
- Replaced the single-pass owner feature proposal path with a dependency-ordered plan of up to six implementation stages.
- Each model pass retains a bounded context (up to six existing files / 7,500 characters) and may change up to three files; completed outputs are passed forward when later stages touch the same file.
- Added stale-input conflict detection, source-path validation, per-stage and aggregate budgets, and an atomic bundle capped at 18 changed files / 180,000 content characters.
- All stages are combined into one Git tree/commit and one Draft PR. If a stage fails or the aggregate is invalid, no partial PR is created.
- Pinned every stage to one captured main commit SHA and aborts PR creation if main advances before the final commit, preventing mixed snapshots and stale overwrites.
- Preserved the narrower background-autonomous audit policy (at most two files, no merge/release); only explicit owner-authenticated feature requests use the larger staged pipeline.
- Added pipeline unit tests and source guards. The new pipeline and its tests are protected from local-model self-modification.
- Behavior-preserving CI unblocker: qualified the existing PersonalFolderStore snapshot decoder call so the inherited source guard can verify the public codec is used.
- Review pass 1: architecture and dependency ordering; verify the single-PR commit model and preservation of owner authentication.
- Review pass 2: path validation, stale-stage conflict handling, aggregate file/content budgets, secret checks and no-partial-PR behavior.
- Review pass 3: tests/source guards, compatibility with the existing local model context limits, and exact-head CI/build review.
- First exact-head CI run 45973769538 failed in the inherited PersonalFolderStore source guard before Flutter setup; the existing codec call was aligned without changing behavior. A rerun is pending. Flutter tests, Dart analysis, Android arm64 build and device validation are not yet verified. No merge or release is authorized by this revision.


### 69 — KING AI Android free-only network enforcement
- Added a default-deny network-purpose policy for the Android local AI path.
- The model downloader is restricted to the exact pinned public Qwen2.5-Coder 1.5B GGUF artifact on Hugging Face; arbitrary model hosts and alternate artifact URLs are rejected before download.
- KING AI repository operations and owner identity verification are restricted to the owner's GitHub API endpoints. Public discovery is restricted to Google's public search endpoint, and retrieved research pages must pass the existing HTTPS official-domain allowlist.
- Known paid LLM API hosts (OpenAI, Anthropic, Gemini, Groq, OpenRouter, Together and Fireworks) have explicit regression coverage and remain outside the allowlist. Unknown hosts are denied by default.
- Added focused Dart policy tests and a Python source guard verifying policy wiring in model, research and GitHub request paths.
- Preserved the existing local model, owner authentication, GitHub draft-PR workflow, research memory and multi-stage patch pipeline. No paid model/API provider was added.
- Three source review passes: (1) endpoint and purpose allowlist review; (2) model-download, owner-auth, research and GitHub request-path integration review; (3) regression-test and source-guard placement review.
- Exact-head Flutter tests, Python source guards, Dart analysis, Android ARM64 build, and physical-device validation are pending. No test or build success is claimed.
- Free-only scope: the AI inference engine remains on-device; the allowlist does not promise third-party platform quotas (e.g. GitHub Actions) can never change. KING AI must not invoke a paid AI inference endpoint.


### 70 — Smart Pilot typed network evidence and CI compile correction
- Exact-head CI for the free-only policy revision exposed an existing Dart compile issue in `_pilotDetectNetworkMode`: `PilotNetworkProbe.refresh()` was inferred as dynamic, making exhaustive switches on `evidence.mode` fail under the current Dart toolchain.
- Added an explicit `NetworkEvidence` type at the probe boundary, preserving the existing timeout fallback, classification logic and user-selected mode behavior.
- Added a Python source guard to prevent the probe result from silently reverting to dynamic typing.
- The previous CI run reported 193 passing tests and four failures caused by this compile issue; the later exact-head run is queued and must be inspected before marking this correction tested.
- No VPN modes, scan inventories, routes, or Smart Pilot behavior were removed or narrowed.
- Three source review passes: (1) type-contract and switch exhaustiveness; (2) timeout/fallback and user-pinned mode preservation; (3) source-guard placement and exact-head CI sequencing.
- Dart tests, analysis, ARM64 build, and device verification remain pending for the final commit.


### 71 — Restore the dynamic public-feed discovery module
- CI exposed syntax corruption in `lib/king_dynamic_source_discovery.dart`: incomplete regular-expression literals, displaced method fragments and duplicate method bodies had accumulated across prior commits.
- Rebuilt the module from the last structurally complete implementation and reapplied the subsequent intended capabilities: paginated GitHub repository discovery, rotating protocol-family queries, retry backoff, hidden/traversal path rejection, safe slash-separated branch refs, extensionless feed recognition, nested branch URL construction, canonical HTTPS raw-content validation and control-character rejection.
- Retained the existing two-minute work budget, four-worker concurrency, 8 MiB tree-response guard, 1.5 MB feed-file guard, persistent page/query cursor, cache merge and cancellation checks.
- Added no new feed-count ceiling and did not remove protocol families or the real-core verification requirement downstream.
- Existing `test/king_dynamic_source_discovery_test.dart` covers extensionless feeds, hidden/traversal paths, slash-separated refs, canonical HTTPS URLs, query rejection and nonstandard ports.
- Three source review passes: (1) reconstruct API and cache flow from the last structurally complete revision; (2) verify security/path/ref/URL rules and preserve discovery capabilities; (3) compare the reconstructed implementation with existing regression tests and ensure duplicate declarations are absent.
- Exact-head Flutter tests, Dart analysis, ARM64 build and device validation are pending. No success is claimed.

### Revision 72 — Safe polyglot new-file authoring
- Extended each dependency-ordered owner stage with an optional `newFiles` declaration (maximum three paths per stage).
- New paths must pass the same repository path, language, traversal and protected-file checks as existing sources.
- Before inference, each declared path is checked against the exact pinned base commit's recursive Git tree; an existing path is rejected rather than overwritten as a purported new file.
- The model receives an explicit empty-source placeholder only for a path proven absent from that pinned tree. The existing per-stage six-path / 7,500-character context and three-changed-file budgets remain intact.
- New-file outputs are aggregated with prior-stage outputs into the same atomic draft PR; all stages remain pinned to one base SHA and stale-base detection remains active.
- Added Flutter tests for valid language-specific new paths, unsafe traversal rejection and explicit creation placeholders; extended the Python source guard to check tree validation and stage wiring.
- Language choice remains component-specific (Dart, Kotlin, Java, Rust, C/C++, Go, Python, JS/TS, Gradle, CMake, YAML and structured formats); unsupported extensions and protected generated/security files remain rejected.
- Three review passes are required before acceptance: (1) path/tree snapshot and overwrite prevention; (2) stage aggregation, context budgets and conflict handling; (3) language/ABI compatibility, source guards, exact-head CI and Android build.
- Exact-head CI run #5406 is in progress after the initial source-guard assertion correction. Android device validation is pending; no build success or release is claimed.

- Security hardening during review: dependency and build manifests (npm/yarn/pnpm, Python, Rust, Go, TypeScript and Makefile) are now explicitly classified as privileged-review paths, including manifests whose extension alone previously mapped to a generic or unknown language.
- Added manifest-specific engineering guidance covering provenance, lifecycle scripts, transitive dependencies, lockfile consistency, isolated Python validation and build-command review, plus regression tests for all newly classified manifest paths.
- This remains a Draft PR; exact-head CI after the security hardening and physical Android validation are still pending.

### Three-pass source review — Revision 72
1. **Path and snapshot security:** checked traversal, unsupported/protected paths, truncated-tree refusal, exact pinned-base existence checks, and overwrite prevention. No new-file path bypass was found.
2. **Stage aggregation and atomicity:** checked ordered stage execution, prior-output propagation, stale-input conflict rejection, per-stage/aggregate file and content budgets, pinned base SHA and Draft-PR-only creation. No partial-PR path was found.
3. **Language and compatibility:** checked per-path language selection and manifest review classification. Found a remaining validation gap: Rust/C/C++/Go/JS/TS-specific compiler/test commands are described in guidance but are not yet wired into CI as conditional toolchain jobs. This is not a failure of the file-creation path, but it prevents claiming full polyglot validation. Next revision must add evidence-based toolchain CI without breaking the existing Android build.
- These are three internal source-review passes, not three external reviewer approvals. GitHub PR review submissions remain empty.
- Latest exact-head CI remains pending; no full Flutter test, Dart analysis, APK build or device test is claimed.
