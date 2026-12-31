"""Static guards for the Dart CPU/RAM sampler fix (Dart is not compiled in this environment).

A failed or invalid /proc read must never become a 0% CPU sample, and the sampler must stay
single-flight. Negative control: the Session 010 main.dart had `?? 0` on the tick fields.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "lib" / "main.dart"
LIB = ROOT / "lib" / "king_proc_stats.dart"


def cpu_tick_body(src):
    i = src.index("Future<void> _cpuTick() async {")
    j = src.index("\n}\n", i)
    return src[i:j]


def check_dart(main_src):
    problems = []
    body = cpu_tick_body(main_src)
    if re.search(r"tryParse\([^)]*\)\s*\?\?\s*0", body):
        problems.append("_cpuTick still maps an unreadable tick field to 0")
    if "parseProcStatTicks(" not in body:
        problems.append("_cpuTick must use the validated parser")
    if "_procSampleBusy" not in body:
        problems.append("_cpuTick must be single-flight")
    if "_markCpuInvalid()" not in body:
        problems.append("invalid samples must be marked, not counted")
    if "import 'king_proc_stats.dart';" not in main_src:
        problems.append("main.dart must import king_proc_stats.dart")
    return problems


class DartCpuFixTest(unittest.TestCase):
    def test_negative_control_detects_zero_fallback(self):
        bad = "Future<void> _cpuTick() async { final t = int.tryParse(f[11]) ?? 0; }\n}\n"
        self.assertTrue(any("to 0" in p for p in check_dart(bad)))

    def test_main_dart_fix_holds(self):
        problems = check_dart(MAIN.read_text(encoding="utf-8"))
        self.assertEqual(problems, [], "\n".join(problems))

    def test_parser_library_exports_the_contract(self):
        src = LIB.read_text(encoding="utf-8")
        for name in ("int? parseProcStatTicks(", "int? parseVmRssKb(", "int? parseVmSizeKb(", "int? parseVmPeakRssKb(", "int? parseVmSwapKb(", "double? cpuPercent("):
            self.assertIn(name, src)
        self.assertIn("status.split('\\\\n')", src)
        self.assertIn("utime > 0x7fffffffffffffff - stime", src)

    def test_session_010_main_dart_fails_the_guard(self):
        old = ROOT.parent / "in009" / "lib" / "main.dart"
        if not old.exists():
            self.skipTest("Session 010 reference tree not present")
        self.assertTrue(check_dart(old.read_text(encoding="utf-8")),
                        "guard failed to detect the Session 010 zero-fallback")


if __name__ == "__main__":
    unittest.main()
