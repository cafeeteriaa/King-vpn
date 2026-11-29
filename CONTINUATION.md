# KING VPN continuation checkpoint

Updated: 2026-11-29 (Europe/Rome)

## Repository and active development path
- Repository: `cafeeteriaa/King-vpn`
- Current checkpoint branch: `fix/ci-preserve-all-workflow-runs-20261129`
- Parent / verified implementation HEAD before this checkpoint: `95a65dab0a814104c43c3bf70ffca8ed1bcf227b`
- This branch is stacked directly on PR [#94](https://github.com/cafeeteriaa/King-vpn/pull/94), head branch `feat/king-universal-engine-runtime-v3-20261128`.
- PR #94 is Draft, open and unmerged; its base is `feat/king-15-engines-hyperconnect-20261128` at `03538545ed372978183a90118f8b11a1a175b007`.
- PR #94 currently contains 286 commits across 56 files (+8,467 / -2,007). It is the current single-`KingUniversalEngine` architecture path; older Net Melli PR #89 is not the latest architecture head.
- The branch listing was paged across both GitHub API pages (117 branches returned). Default branch `main` remains `9b36ae7dd9ac0379a3b3b84091752f9322bb649d`; no main changes or merges were made.
- Before this checkpoint commit, no queued, pending, waiting or in-progress GitHub Actions runs were present. No run was cancelled by this work.

## Changes in this checkpoint
- Updated `.github/workflows/build.yml`: each workflow invocation now receives its own concurrency group using `github.run_id`, and `cancel-in-progress` is explicitly `false`. This prevents a newer push/PR event from automatically cancelling a different run that is still testing or building.
- Added `test/test_ci_workflow_policy.py` to enforce the non-cancelling policy in the existing Python source-guard stage.
- Corrected this checkpoint from the stale branch #89 status to the current PR #94 architecture path.
- No VPN runtime code, core, endpoint inventory, IP Clean source, IP range, port, cursor, or scan capability was removed or narrowed.
- No Gemini, Grok, paid model, external AI API or API-key requirement was added.

## Verified CI and artifact evidence on the parent implementation HEAD
- GitHub Actions run [#5361](https://github.com/cafeeteriaa/King-vpn/actions/runs/46233417813) completed **success** on `95a65dab0a814104c43c3bf70ffca8ed1bcf227b`.
- The same commit's pull-request run passed source guards, focused national scanner tests, durable scanner journal tests, Net Melli IPv4/IPv6 endpoint tests, the complete Flutter test suite, the four-million offline-resource soak, Dart analysis, optimized Android arm64 release build, and artifact upload.
- Job ID: `141254057138`; all required steps completed successfully.
- APK artifact: ID `15299188829`, GitHub ZIP digest `sha256:7c67b8be4e03cd903622b84a0f443c6ef62a011e8173ea2408fbd0d469125c51`. Downloaded artifact ZIP digest matched exactly.
- Extracted APK SHA-256: `d73097c4b7ef419bed66e08c8ca1f5067dc1d07ff3e4b5a5a9e82d0c51d12b2c`; size 123,361,542 bytes; 331 ZIP entries; 19 native libraries, all `arm64-v8a`. All 19 native library data offsets were 16-KiB aligned and all inspected ELF PT_LOAD alignments were at least 16 KiB.
- The workflow explicitly reports a generated Flutter debug signing key, not a production release key. No production-signing or device-installability claim is made.
- Full source artifact: ID `15299333139`, GitHub ZIP digest `sha256:a96244fe8259a123c8349a4edb4f36d4d079c5f96300fb64a89bdf014e177f08`; downloaded outer digest matched. The nested source archive contains the exact `king_universal_engine.dart` and workflow source from the tested head.
- These results validate the parent implementation HEAD only. They do not validate this new CI-policy commit until its own PR workflow completes.

## Runtime readiness and open engineering issues
1. Xray is the only currently integrated/selectable full-tunnel core. Hysteria 2, sing-box, Shadowsocks, WireGuard and AmneziaWG have parser/normalizer and adapter scaffolding, but native drivers are not integrated and they remain non-selectable.
2. AmneziaWG Go/JNI and sing-box/libbox still need a shared-TUN bridge under the existing KING Android VpnService. The bridge must pass a duplicated TUN FD with explicit ownership, protect every returned outbound socket, serialize native handle access, and never start a second VpnService/TUN owner.
3. Android currently uses one active core/TUN and break-before-make replacement; seamless no-gap handover is not implemented.
4. Physical-device and carrier validation remains outstanding: Iranian mobile/fixed networks, VPN-to-VPN handover, actual data-plane throughput, DNS/IPv4/IPv6 leak checks, and battery/thermal behavior. CI is not evidence of carrier-level connectivity.
5. The APK built by CI uses a debug key and must not be presented as a production release.

## Three review passes for this checkpoint
1. Workflow semantics: the prior branch-scoped concurrency group with `cancel-in-progress: true` could supersede an active validation run; a unique run ID prevents different workflow invocations from sharing a cancellation group.
2. Regression protection: a Python source guard asserts the unique run group and explicit false cancellation setting.
3. Scope/security review: only CI orchestration, its policy test and this checkpoint change; no VPN behavior, resource inventory, credentials, tokens or personal data are touched.

## Validation status for this checkpoint commit
- The parent implementation HEAD has the successful CI and artifact evidence listed above.
- The new Python policy test and workflow change are committed together; their own GitHub Actions run is pending the Draft PR creation and must be checked on the exact new HEAD.
- Do not claim this checkpoint commit passes until its source guards, Flutter tests, analyzer and ARM64 build complete.

## Exact first next action
Inspect the new Draft PR's GitHub Actions run for this checkpoint's exact HEAD. Confirm the Python policy test passes and the full test/analyze/ARM64 build pipeline completes without any run being auto-cancelled. Then continue the native shared-TUN integration design for the AmneziaWG and sing-box runtime families, starting with TUN FD ownership, socket protection and serialized native-handle lifecycle tests. Keep all PRs unmerged and leave `main` untouched.
