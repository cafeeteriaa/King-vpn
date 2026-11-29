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
