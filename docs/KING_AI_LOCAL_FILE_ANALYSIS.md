# KING AI — Local File Analysis

## Behavior

The File Center offers a local KING AI analysis action for imported text, source
code, PDF, supported Office/OpenDocument/EPUB files, and supported archives.

- File bytes are read from the private File Vault and checked against the
  recorded size and SHA-256 before and after analysis.
- Text, PDF and Office content is extracted only by the registered bounded
  readers. Archive contents are extracted to a temporary directory using the
  existing traversal, collision, symlink and aggregate-size protections.
- Only readable text, code and supported documents from an archive are sent
  into the local model context. Binary media and nested archives are skipped
  and counted; RAR remains inspect-only until its decoder can enforce aggregate
  resource budgets.
- Common credentials and secret patterns are redacted before model inference.
- The prompt is explicitly marked as untrusted file data. The local model is
  instructed not to execute code, scripts, macros, links or active content.
- The source file and archive are never modified. Temporary extraction output
  is deleted in a finally block.
- The model runs through the on-device inference engine. This path does not
  call DeepSeek, Gemini, OpenRouter or any hosted provider and does not persist
  file contents in conversation memory.

## Context and resource behavior

The local model receives at most 12,000 extracted characters. Archive analysis
examines at most 64 candidate files, skips individual extracted files larger
than 16 MiB, and uses the existing archive decoder with explicit entry,
per-entry, container and aggregate output budgets. Truncation and skipped files
are reported in the saved analysis artifact; the model must not claim complete
coverage when the supplied context is partial.

These are inference-context and decompression-safety budgets, not format
allowlists. Original files remain available for separate reader or export
operations.

## Validation

test/king_ai_local_file_analysis_test.dart covers local text analysis,
secret redaction, ZIP content routing, binary-entry skipping, source-byte
preservation, unsupported media refusal and changed-file detection.

A successful unit test does not prove that the local GGUF model runs on a
physical device. Model loading, memory pressure, thermal behavior and Android
runtime performance require the normal device validation path.
