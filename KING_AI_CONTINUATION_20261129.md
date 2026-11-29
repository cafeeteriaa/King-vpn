# KING AI continuation checkpoint — 2026-11-29

## Source of truth
- Repository: `cafeeteriaa/King-vpn`
- Active stacked development branch: `feat/king-ai-safe-text-document-readers-20261129`
- PR: #109 — `feat(king-ai): add safe text and PDF document readers`
- PR base: `feat/king-ai-universal-media-format-registry-20261129` (not `main`)
- Branch head before this checkpoint update: `67470a200e7b5608252f6719e51ba79b48f3d169`
- Keep PR draft; do not merge, retarget, release, or modify `main` without explicit authorization.

## Work already present
- Parent PR #108 / commit `332b6564927b937101535c6781fe542098a144cb` introduced universal file-format recognition and passed exact-head CI run #5549, including tests, Dart analysis, arm64 release APK, 16 KiB alignment checks, and source/APK artifact uploads. This is CI evidence only, not device verification.
- PR #109 adds `lib/king_ai_text_document_reader.dart`, its focused tests, and routes vault text/code previews through the bounded reader in `lib/king_ai_file_vault.dart`.
- Text reader supports bounded UTF-8/UTF-16/UTF-32/Latin-1 decoding, JSON formatting, JSONL validation, binary rejection, and no execution/rendering of imported content.
- `lib/king_ai_media_format_registry.dart` has been comprehensively revised: case-insensitive extension matching, basename-safe path handling, longest compound suffixes, extensionless names, dotfiles, magic-byte detection, and clear separation of recognition from decoding.
- Added `test/king_ai_media_format_registry_test.dart` for path/case handling, compound suffixes, extensionless files, signatures, and registry coverage.
- Registry change commit: `49b59e7cf7faf9f921b40a4d3ee76c3bcc292ef9`; registry tests commit: `18ecc8bb7fe3942c91cd19564e1a898114e8d323`.
- PDF stage adds `lib/king_ai_pdf_reader.dart`, `test/king_ai_pdf_reader_test.dart`, and `KingAiFileVault.readPdfFile` in `lib/king_ai_file_vault.dart`.
- PDF reader provides bounded file/byte intake, header/EOF/encryption checks, page-tree traversal for ordinary indirect objects, Info metadata extraction, literal/hex string decoding, text-show operators (Tj/TJ/quote), and Flate/ASCIIHex/ASCII85/RunLength stream filters. Flate inflation is bounded during chunked decoding.
- PDF reader does not render pages, execute JavaScript/actions, open attachments, run forms, or modify source files. It reports limitations for compressed object streams, XFA, embedded files, and ToUnicode font maps; encrypted PDFs are rejected.
- Vault adapter verifies document classification and PDF identity using filename/MIME or the PDF signature before calling the reader.
- PDF tests cover metadata/page count, escaped and UTF-16BE strings, raw Flate streams and output budgets, arrays, active-content warnings, invalid/encrypted files, input/character/object/stream limits, Vault routing, and original-byte preservation.
- First PDF CI test attempt (#5632) ran 254 tests with 2 failures caused by incorrect fixture line endings in the Flate and Vault integration test strings. Corrected both fixtures in commit `c6a3b5b70eb5e82363e54c8841fd3fb9bf283f53`; the failures were in test fixtures, not a confirmed parser defect.
- Concurrent scanner work added resumable SNI/TCP/ALPN cursors, strict TLS certificate validation, and incremental result persistence in `lib/auto_scanners.dart` (commit `8ad5de3342510d0bfd85066391ed0a6cf73c4a1b`). This stage added cancellation guards before persisting positive probes (commit `143f4468755b0daccbfc024c95882aeb423fad14`).
- Updated stale source guards in `test/test_source_guards.py` to validate the resumable scanner design, rather than asserting the removed legacy loops and all-at-once persistence (commit `c5399819d406f5a04152fe591b953b78114a53ac`).
- Another concurrent change updated `lib/auto_test.dart` from obsolete 20-minute naming to a 90-minute test API, retaining a deprecated compatibility alias (commit `67470a200e7b5608252f6719e51ba79b48f3d169`). Preserve this work.

## Exact validation and failure recovery
- Earlier exact-head CI run #5551 (run ID `46268565788`) tested commit `21e886d322fc353edb8f110fe96f3262b85a15ac`. Source guard, Flutter unit tests, and Dart analysis passed; optimized arm64 APK build failed during Gradle dependency resolution with Maven Central HTTP 429 for protobuf/gRPC and associated Gradle configuration errors. APK, 16 KiB checks, source ZIP, and artifact upload were skipped.
- Retry run #5617 (ID `46285980820`) was cancelled during Setup Flutter; it did not resolve the earlier build failure.
- CI #5632 (ID `46287027118`) failed two PDF tests due to literal `\\n` fixture escapes. Those fixtures were corrected.
- CI #5634 (ID `46287210025`) failed the Python source-guard suite because scanner tests asserted the old implementation shape. Rewrote the affected guards to assert the new cancellation, bounded-batch, TLS-validation, incremental persistence, and durable-cursor behavior.
- CI #5637 (ID `46287394367`) passed `Validate source-repair guard`; it was later cancelled during Gradle dependency setup when a newer commit arrived. This confirms Python source guards only, not Flutter tests or Android build.
- Latest observed run before this checkpoint update: #5638 (ID `46287410153`), merge checkout included head `67470a200e7b5608252f6719e51ba79b48f3d169`. Source guard passed; Gradle dependency setup completed and Flutter setup was in progress. Flutter tests, Dart analysis, APK build, 16 KiB checks and artifacts were not yet run.
- This checkpoint commit may supersede/cancel run #5638 and trigger a new exact-head CI run. Poll the newest run after this commit. Do not infer success from setup/source guard alone.
- No current-stage APK or ZIP has been verified/generated. No device verification or production deployment is claimed.

## Three review passes for the PDF stage
1. Functional review: header/EOF/encryption checks, object/page traversal, metadata, text operators, supported stream filters, malformed-input handling, and explicit limitations.
2. Security/resource review: bounded input bytes, object count, character output, per-stream and aggregate decoded bytes, bounded Flate output, no script/action/form execution, no attachment opening, and no source mutation.
3. Integration/regression review: Vault adapter, PDF signature/MIME/name checks, no added external dependency, preserved existing text/archive paths, and an integration test asserting source bytes remain unchanged.
- These are source-level reviews only. CI execution remains required before calling the stage TESTED or VERIFIED.

## Next engineering sequence
1. Poll the latest exact-head CI run. If PDF tests fail, fix the root cause before moving on; if tests pass, continue to Dart analysis and Android build failure recovery.
2. Confirm Flutter tests, Dart analysis, Android arm64 release build, 16 KiB ELF/ZIP checks, and source/APK artifacts against the exact latest head.
3. Next specialist reader: implement a safe Office/ebook reader stage (DOCX/XLSX/PPTX/ODT/ODS/ODP and EPUB) with archive-entry limits, XML external-entity protections, bounded text extraction, and original-byte preservation. Keep each format's parser capability explicit; do not claim rendering/conversion unless implemented.
4. Then implement image metadata/preview adapters, audio metadata/transcription adapters, video metadata/frame adapters, and engineering/scientific data readers.
5. Keep recognition, parsing, decoding, rendering, conversion, and execution as distinct capabilities. Never execute imported scripts/macros or auto-open active content.
6. Add focused tests for malformed inputs, size/resource limits, corrupt files, encoding/metadata edge cases, and preservation of original bytes.
7. Perform three independent reviews per substantial stage: functional coverage, security/resource safety, and integration/regression.
8. After each fully completed file, report that file only, then continue without waiting for user confirmation.
9. Keep this checkpoint updated after each completed file/CI recovery with commit SHA, changed files, test results, and next exact task.

## Non-negotiable validation labels
- IMPLEMENTED: source change exists.
- TESTED: named test actually ran and passed.
- VERIFIED: exact-head automated checks passed.
- DEVICE VERIFIED: tested on a real Android device/network.
- DEPLOYED / PRODUCTION VERIFIED: only after actual release/deployment evidence.
- No APK, ZIP, device test, or production success may be claimed unless it actually occurred.

## Office / OpenDocument / EPUB reader stage — 2026-11-29

### Exact source state
- Repository: `cafeeteriaa/King-vpn`
- Active branch: `feat/king-ai-safe-text-document-readers-20261129`
- PR: #109, Draft, based on `feat/king-ai-universal-media-format-registry-20261129`; do not merge, retarget, release, or modify `main`.
- Latest recorded commit in this stage: `e046e38de18f2e99a8a3dfc516847c531a9731c4`.
- PR #109 changed-file listing confirms these Office-stage files are on the PR: `lib/king_ai_office_document_reader.dart`, `lib/king_ai_file_vault.dart`, `test/king_ai_office_document_reader_test.dart`, `test/king_ai_file_vault_office_reader_test.dart`, and `test/test_source_guards.py`.

### Implemented source changes
- Added `lib/king_ai_office_document_reader.dart` with bounded ZIP-based text extraction for DOCX/DOCM/DOTX/DOTM, XLSX/XLSM/XLTX/XLTM, PPTX/PPTM/POTX/POTM/PPSX/PPSM, ODT/OTT, ODS/OTS, ODP/OTP, and EPUB.
- Reader uses the existing `koni_archive` streaming API; it adds no new package dependency.
- Enforces input size, entry count, per-entry decoded size, aggregate decoded bytes, and character budgets.
- Rejects encrypted entries, unsafe paths (including `pathEscapedRoot`), duplicate normalized paths, DTD/custom entity declarations, malformed XML and unknown entities.
- Does not execute macros, scripts, formulas, links, embedded OLE content, external entities or active content. It does not modify the source file.
- Added a non-rendering text extractor and explicit warnings for unsupported rendering/calculation behavior.
- Integrated the reader into `KingAiFileVault.readOfficeDocumentFile`, running ZIP/XML processing in an isolate.
- Corrected semantic classification: ZIP-signature Office/EPUB files remain documents, while ordinary ZIP files remain archives.
- Added focused reader tests for DOCX, XLSX, PPTX, ODT, ODS, ODP, EPUB, malformed XML, DTD/entities, traversal, resource budgets and original-byte preservation.
- Added Vault integration tests for Office classification, ordinary ZIP classification, isolate-backed read routing, and invalid input handling.
- Added three source guards for reader safety, semantic ZIP/document classification, and test coverage.

### Review passes
1. Functional: extension routing, ZIP package identification, selected XML parts, text extraction and Vault method wiring.
2. Security/resource: archive entry/path checks, encrypted-entry rejection, DTD/entity rejection, no execution, and independent byte/entry/character budgets.
3. Regression/API: existing PDF/text/archive paths remain in place; uses the already-installed `koni_archive` API and adds no dependency; ordinary ZIP classification remains unchanged.
- These are source-review passes only, not substitutes for executed tests or CI.

### Validation state — do not overstate
- The source and test files were committed to the Draft PR branch.
- The latest queried combined commit status for `e046e38de18f2e99a8a3dfc516847c531a9731c4` returned no status checks; the workflow-run query returned no runs.
- Flutter tests, Python source guards, Dart analysis, Android ARM64 build, 16 KiB checks, APK/ZIP artifact creation, and device verification have **not** been confirmed for this stage.
- No APK, ZIP, device test, deployment or production verification is claimed.

### Known implementation boundaries to revisit
- EPUB XHTML selection currently uses sorted archive paths and excludes navigation files; it does not yet resolve OPF manifest/spine order.
- XLSX currently extracts shared-string table text and worksheet XML values, but does not yet resolve shared-string indexes into cell-by-cell semantic values or calculate formulas.
- DOCX/PPTX/ODF extraction is text-only; it is not a layout renderer. Charts, images, equations, tables' full semantic structure, custom fonts, embedded media and accessibility metadata require further dedicated handling.
- This stage is an initial real text reader, not full Office/EPUB conformance.

### Next work
1. Verify the current PR head and determine why no exact-head workflow run/status is visible; do not treat historical run #5638 as validation for this newer code.
2. Add/complete UI routing so managed Office/EPUB documents can actually be opened through the File Vault path without disturbing existing PDF/text/archive actions.
3. Improve EPUB OPF spine ordering and XLSX shared-string resolution with focused tests.
4. Continue specialist readers in sequence: image metadata/preview, audio metadata/transcription adapters, video metadata/frame adapters, then engineering/scientific data readers.
5. For each file: announce its exact path before editing, complete that whole file in one pass, review it in three independent passes, report the completed file, and automatically proceed to the next file without waiting for confirmation.

## Follow-up verification — CI #5738 — 2026-11-29

- Current branch remains `feat/king-ai-safe-text-document-readers-20261129`; PR #109 remains Draft. No changes were made to `main`.
- Latest verified source commit for this run: `7c4f0e244c3ea3a35835262e2ca28a305183f62a`.
- Workflow run #5738: `46299943179`.
- Source-repair guard passed.
- Flutter unit tests passed: **266 passed, 0 failed**. This includes all new Office/OpenDocument/EPUB reader tests, File Vault routing tests, and URI deduplication tests.
- Dart analysis failed with **376 existing/project-wide Info/Warning findings**. The new Office reader's indirect BytesBuilder warning and the three URI string-composition findings were removed; the current analyzer output no longer reports issues in `king_ai_office_document_reader.dart` or `fresh_resource_store.dart`.
- Remaining findings include established style/deprecation items in `king_ai_file_center_page.dart`, `king_ai_file_vault.dart`, tests and other untouched modules. Do not mark analyzer as passed.
- Android Gradle build, APK output, ARM64 artifact checks, 16 KiB alignment checks, real-device tests, deployment and production verification were not reached or confirmed.
- The fresh-resource URI identity helper is comparison-only: scheme and host casing are normalized for deduplication; credentials/user IDs, opaque payloads, path, query and port are preserved. It is applied to `normalizeLinks`, `saveSnapshot` and streaming `merge`; original source entries win.
- The complete `fresh_resource_store.dart` was restored from the pre-edit file revision and the intended change was reapplied. The final file is 367 lines; all cursor, metadata, streaming and atomic-replacement APIs remain present.

### Next implementation sequence
1. Improve EPUB OPF manifest/spine ordering and XLSX shared-string resolution in `lib/king_ai_office_document_reader.dart`, with regression tests.
2. Keep the File Center's existing PDF/text/code/archive/cloud-analysis/export/delete paths intact while broadening local document preview.
3. Continue image, audio and video readers, then specialist engineering/scientific formats.
4. Address analyzer debt as a separately reviewed, project-wide cleanup; do not weaken `--fatal-infos` or suppress findings merely to make CI green.
5. Re-run the complete CI workflow after each coherent batch; build/package and device verification remain separate gates.

