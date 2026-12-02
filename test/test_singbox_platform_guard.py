import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SingBoxPlatformIteratorRegression(unittest.TestCase):
    def test_string_iterator_reports_the_real_collection_length(self):
        source = (ROOT / "android_src" / "KingSingBoxPlatformInterface.kt").read_text(encoding="utf-8")
        self.assertIn("private class KingStringArray(private val values: List<String>)", source)
        self.assertIn("override fun len(): Int = values.size", source)
        self.assertNotIn("override fun len(): Int = 0", source)
