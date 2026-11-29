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
