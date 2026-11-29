# KING AI — Rust document engine

## Purpose and language boundary

The Android ARM64 Office/OpenDocument/EPUB package parser is implemented as a Rust
cdylib. Dart remains responsible for Flutter UI, file-vault ownership, operation
orchestration, and the portable fallback. This is a component-level migration:
the project is intentionally not being converted wholesale to Rust.

Rust is used for the bounded ZIP/XML parsing boundary because it provides a
memory-safe native implementation and avoids running the full XML/package parser
on Dart's application isolate. This is an architectural rationale, not a measured
speed claim. A real-device benchmark is still required before claiming a
throughput or RAM improvement.

## Supported package families

- DOCX-family: document body, footnotes, endnotes, comments, numbered headers and footers.
- XLSX-family: shared strings, workbook metadata, worksheets and comments; shared-string
  indexes are resolved into cell text. Formulas are not calculated.
- PPTX-family: slide and notes XML in numeric order.
- OpenDocument: ODT, ODS and ODP text-bearing content.xml and meta.xml parts.
- EPUB: OPF manifest/spine order, with a deterministic sorted XHTML fallback when the
  spine cannot be resolved.

Macro-enabled Office packages are treated as inert XML packages. VBA projects,
macros, OLE objects, external links, scripts, media, animations and active content
are not executed or opened. The reader extracts text; it is not a renderer or a
full document-conformance implementation.

## Resource and input safety

The FFI call receives the same explicit budgets as the Dart reader:

- maximum input bytes;
- maximum ZIP entry count;
- maximum uncompressed bytes per entry;
- maximum aggregate decoded bytes for selected metadata/text parts;
- maximum extracted UTF-16 character count.

The parser also rejects encrypted entries, unsafe paths, duplicate normalized
paths, malformed XML, DTD/custom entity declarations, unknown entities and
unsupported package structures. Symlink entries are not parsed. Reads are
bounded while decoding; source metadata is checked before and after processing.
The original file is opened read-only and never rewritten.

The C ABI returns a JSON result allocated by Rust. Dart releases it in a finally
block through the matching exported free function. Panics are contained at the
FFI boundary and converted to an error result.

## Android and fallback behavior

The Android ARM64 build compiles
native/king_ai_document_engine for aarch64-linux-android and stages the shared
library under the generated Flutter host's jniLibs/arm64-v8a directory.
Gradle packages it into the arm64 APK.

On Android, the Office reader uses the native engine when the library and symbols
are present. A missing native library keeps the existing bounded Dart reader
available as a compatibility fallback. A native parser rejection is surfaced;
it is not silently retried through the Dart parser. Non-Android tests and hosts
continue to use the Dart implementation.

## Validation

CI runs Rust unit tests, Dart unit tests, Dart analysis, the Android arm64 release
build, and the existing 16 KiB ELF/APK alignment checks. These checks do not prove
physical-device behavior, production signing, or performance improvement.
Benchmarking and real-device Office/EPUB corpus validation remain separate gates.
