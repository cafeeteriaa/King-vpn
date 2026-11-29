import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class KingAiRustDocumentEngineTests(unittest.TestCase):
    def test_native_crate_is_a_pinned_android_ffi_library(self):
        manifest = (ROOT / "native/king_ai_document_engine/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('crate-type = ["cdylib", "rlib"]', manifest)
        self.assertIn('zip = { version = "=2.4.2"', manifest)
        self.assertIn('roxmltree = "=0.20.0"', manifest)
        self.assertIn('serde_json = "=1.0.140"', manifest)

    def test_rust_boundary_is_bounded_and_owns_no_input_mutation(self):
        source = (ROOT / "native/king_ai_document_engine/src/lib.rs").read_text(encoding="utf-8")
        for marker in (
            "max_input", "max_entries", "max_entry", "max_total", "max_characters",
            "member.encrypted()", "member.enclosed_name()", "normalize_entry_name",
            "catch_unwind", "king_ai_document_read_json", "king_ai_document_string_free",
            "Document::parse", "DOCTYPE", "Duplicate normalized document entry",
            "is_element_named", "file_type != 0o100000",
        ):
            self.assertIn(marker, source)
        for forbidden in ("std::process::Command", "Command::new(", "eval(", "Process.run("):
            self.assertNotIn(forbidden, source)

    def test_android_bridge_releases_native_memory_and_preserves_fallback(self):
        bridge = (ROOT / "lib/king_ai_document_native_bridge.dart").read_text(encoding="utf-8")
        reader = (ROOT / "lib/king_ai_office_document_reader.dart").read_text(encoding="utf-8")
        self.assertIn("libking_ai_document_engine.so", bridge)
        self.assertIn("king_ai_document_string_free", bridge)
        self.assertIn("finally", bridge)
        self.assertIn("calloc.free(nativePath)", bridge)
        self.assertIn("Platform.isAndroid", bridge)
        self.assertIn("KingAiDocumentNativeBridge.readFile(", reader)
        self.assertIn("if (nativeDocument != null)", reader)
        self.assertIn("final Archive archive = await openArchiveFile(", reader)

    def test_android_ci_tests_and_builds_the_native_arm64_library(self):
        workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertIn("dtolnay/rust-toolchain@stable", workflow)
        self.assertIn("cargo test --manifest-path native/king_ai_document_engine/Cargo.toml", workflow)
        self.assertIn("--target aarch64-linux-android --release", workflow)
        self.assertIn("libking_ai_document_engine.so", workflow)
        self.assertIn("ffi", workflow)
        self.assertIn("max-page-size=16384", workflow)

    def test_rust_engine_has_regressions_for_xml_xlsx_and_epub_path_safety(self):
        source = (ROOT / "native/king_ai_document_engine/src/lib.rs").read_text(encoding="utf-8")
        for marker in (
            "rejects_dtd_custom_entities_and_malformed_xml",
            "extracts_namespace_aware_docx_text",
            "resolves_xlsx_shared_strings_and_cells",
            "rejects_unsafe_and_duplicate_normalized_paths",
            "epub_href_cannot_escape_package_root_or_use_external_urls",
            "enforces_positive_limits",
            "reads_complete_docx_package_and_preserves_original_bytes",
            "reads_xlsx_and_resolves_shared_string_indexes_end_to_end",
            "follows_epub_spine_order_and_ignores_navigation_page",
            "selects_pptx_slides_in_numeric_order_and_ignores_unmatched_parts",
            "enforces_input_and_extracted_character_budgets",
        ):
            self.assertIn(marker, source)


if __name__ == "__main__":
    unittest.main()
