"""Syntax-level guard for KingVpnService.java without the Android SDK.

javac is run with -proc:none. Without android.jar, attribution errors (missing
symbols, unresolved packages) are expected and are NOT treated as failures. Any
parser-level error (missing ';', unbalanced braces, illegal start of expression)
means the file is structurally broken and fails the test. This is not a compile
of the service; it proves only that the source parses.
"""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "android_src" / "KingVpnService.java"
PARSE_ERROR_MARKERS = (
    "expected", "illegal start", "reached end of file", "not a statement",
    "unclosed", "class, interface, enum, or record expected", "'else' without 'if'",
)


class ServiceSyntaxContractTest(unittest.TestCase):
    def test_service_parses_as_java(self):
        java = shutil.which("java")
        if java is None:
            self.skipTest("java runtime not installed")
        with tempfile.TemporaryDirectory() as out:
            run = subprocess.run(
                [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-proc:none", "-d", out, str(SERVICE)],
                capture_output=True, text=True, timeout=240)
        errors = [line for line in run.stderr.splitlines() if "error:" in line]
        parse_errors = [e for e in errors if any(m in e for m in PARSE_ERROR_MARKERS)]
        self.assertEqual(parse_errors, [], "\n".join(parse_errors[:10]))
        self.assertGreater(len(errors), 0, "expected attribution errors without android.jar")


if __name__ == "__main__":
    unittest.main()
