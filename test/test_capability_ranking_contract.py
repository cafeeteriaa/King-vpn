"""KingCapabilityRanking: behavioural checks on the real state machine, plus mutation tests (javac)."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android_src"
STATE = ANDROID / "KingCapabilityState.java"
RANKER = ANDROID / "KingServerRanker.java"
BRIDGE = ANDROID / "KingCapabilityRanking.java"
CHECK = ROOT / "tools" / "java_test" / "KingCapabilityRankingCheck.java"

ELIGIBLE_LINE = "        return isVerified(e.state) && KingServerRanker.isUsable(e.sample);\n"
REJECT_SKIP = "            if (e.state == KingCapabilityState.State.REJECTED) {\n                continue;\n            }\n"
BEST_RETURN = "            if (isEligible(e)) {\n                return e;\n            }\n"


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _build_and_run(bridge_src):
    java = _java()
    with tempfile.TemporaryDirectory() as out:
        build = subprocess.run(
            [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out,
             str(STATE), str(RANKER), str(bridge_src), str(CHECK)],
            capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingCapabilityRankingCheck"],
                             capture_output=True, text=True, timeout=60)
        return run.returncode, run.stdout + run.stderr


class CapabilityRankingContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_behavioural_checks_pass(self):
        code, output = _build_and_run(BRIDGE)
        self.assertEqual(code, 0, output)
        self.assertIn("KingCapabilityRankingCheck OK", output)

    def test_mutations_are_detected(self):
        source = BRIDGE.read_text(encoding="utf-8")
        for needle in (ELIGIBLE_LINE, REJECT_SKIP, BEST_RETURN):
            self.assertEqual(source.count(needle), 1, "anchor must occur exactly once")
        mutants = {
            "degraded_eligible": source.replace(
                ELIGIBLE_LINE,
                "        return e.state != KingCapabilityState.State.REJECTED && KingServerRanker.isUsable(e.sample);\n", 1),
            "usable_not_required": source.replace(
                ELIGIBLE_LINE, "        return isVerified(e.state);\n", 1),
            "rejected_not_omitted": source.replace(REJECT_SKIP, "", 1),
            "best_returns_fallback": source.replace(
                BEST_RETURN, "            return e;\n", 1),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, mutated in mutants.items():
                self.assertNotEqual(mutated, source, f"mutation {name} did not apply")
                path = Path(tmp) / "KingCapabilityRanking.java"
                path.write_text(mutated, encoding="utf-8")
                code, output = _build_and_run(path)
                self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")


if __name__ == "__main__":
    unittest.main()
