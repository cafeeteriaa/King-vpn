"""KingFailoverSelection: behavioural checks plus mutation tests (compiled with javac)."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android_src"
SELECTION = ANDROID / "KingFailoverSelection.java"
CHECK = ROOT / "tools" / "java_test" / "KingFailoverSelectionCheck.java"
DEPENDENCIES = [
    ANDROID / "KingCoreIds.java",
    ANDROID / "KingFailoverPlanner.java",
    ANDROID / "KingCapabilityState.java",
    ANDROID / "KingServerRanker.java",
    ANDROID / "KingCapabilityRanking.java",
]

TIE_ID = 'String id = String.format(Locale.ROOT, "%06d", i);'
RANK_CALL = "        List<KingCapabilityRanking.Entry> ranked = KingCapabilityRanking.rank(entries);\n"
OUTPUT_LOOP = "        for (KingCapabilityRanking.Entry e : ranked) {\n"


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _build_and_run(selection_src):
    java = _java()
    with tempfile.TemporaryDirectory() as out:
        build = subprocess.run(
            [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out,
             *[str(p) for p in DEPENDENCIES], str(selection_src), str(CHECK)],
            capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingFailoverSelectionCheck"],
                             capture_output=True, text=True, timeout=60)
        return run.returncode, run.stdout + run.stderr


class FailoverSelectionContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_behavioural_checks_pass(self):
        code, output = _build_and_run(SELECTION)
        self.assertEqual(code, 0, output)
        self.assertIn("KingFailoverSelectionCheck OK", output)

    def test_mutations_are_detected(self):
        source = SELECTION.read_text(encoding="utf-8")
        for needle in (TIE_ID, RANK_CALL, OUTPUT_LOOP):
            self.assertEqual(source.count(needle), 1, f"anchor must occur exactly once: {needle!r}")
        mutants = {
            "tie_order_reversed": source.replace(
                TIE_ID, 'String id = String.format(Locale.ROOT, "%06d", planned.size() - i);', 1),
            "eligibility_ignored": source.replace(
                RANK_CALL, "        List<KingCapabilityRanking.Entry> ranked = entries;\n", 1),
            "fallback_dropped": source.replace(
                OUTPUT_LOOP, OUTPUT_LOOP + "            if (!KingCapabilityRanking.isEligible(e)) continue;\n", 1),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, mutated in mutants.items():
                self.assertNotEqual(mutated, source, f"mutation {name} did not apply")
                path = Path(tmp) / "KingFailoverSelection.java"
                path.write_text(mutated, encoding="utf-8")
                code, output = _build_and_run(path)
                self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")


if __name__ == "__main__":
    unittest.main()
