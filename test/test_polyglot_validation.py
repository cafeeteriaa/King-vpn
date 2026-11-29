import unittest

from tools.validate_polyglot_ci import EVIDENCE_FILES, EXCLUDED, SOURCE_SUFFIXES


class PolyglotValidationPolicyTests(unittest.TestCase):
    def test_android_and_flutter_languages_are_classified(self):
        self.assertIn(".dart", SOURCE_SUFFIXES["Dart"])
        self.assertIn(".kt", SOURCE_SUFFIXES["Kotlin"])
        self.assertIn(".java", SOURCE_SUFFIXES["Java"])

    def test_polyglot_extensions_are_not_silently_unclassified(self):
        for language in ("Python", "C/C++", "Go", "Rust", "JavaScript/TypeScript"):
            self.assertIn(language, SOURCE_SUFFIXES)

    def test_unwired_languages_fail_closed(self):
        for language in ("C/C++", "Go", "Rust", "JavaScript/TypeScript"):
            self.assertNotIn(language, EVIDENCE_FILES)

    def test_generated_and_vendor_directories_are_excluded(self):
        for directory in ("build", "build_app", ".gradle", ".dart_tool", ".venv"):
            self.assertIn(directory, EXCLUDED)


if __name__ == "__main__":
    unittest.main()
