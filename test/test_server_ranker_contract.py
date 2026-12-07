"""KingServerRanker: behavioural checks plus mutation tests (compiled with javac)."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RANKER = ROOT / "android_src" / "KingServerRanker.java"
CHECK = ROOT / "tools" / "java_test" / "KingServerRankerCheck.java"

THROUGHPUT_LINE = "        c = Double.compare(hi(b.throughputMbps), hi(a.throughputMbps));\n        if (c != 0) return c;\n"
LATENCY_LINE = "        c = Double.compare(lo(a.latencyMs), lo(b.latencyMs));\n        if (c != 0) return c;\n"
USABLE_GATE = "        if (ua != ub) {\n            return ua ? -1 : 1;\n        }\n"


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _build_and_run(ranker_src):
    java = _java()
    with tempfile.TemporaryDirectory() as out:
        build = subprocess.run([java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out,
                                str(ranker_src), str(CHECK)], capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingServerRankerCheck"],
                             capture_output=True, text=True, timeout=60)
        return run.returncode, run.stdout + run.stderr


class ServerRankerContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_behavioural_checks_pass(self):
        code, output = _build_and_run(RANKER)
        self.assertEqual(code, 0, output)
        self.assertIn("KingServerRankerCheck OK", output)

    def test_mutations_are_detected(self):
        source = RANKER.read_text(encoding="utf-8")
        mutants = {
            "throughput_removed": source.replace(THROUGHPUT_LINE, "", 1),
            "usable_gate_removed": source.replace(USABLE_GATE, "", 1),
            "ping_before_throughput": source.replace(THROUGHPUT_LINE, LATENCY_LINE + THROUGHPUT_LINE, 1),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, mutated in mutants.items():
                self.assertNotEqual(mutated, source, f"mutation {name} did not apply")
                path = Path(tmp) / "KingServerRanker.java"
                path.write_text(mutated, encoding="utf-8")
                code, output = _build_and_run(path)
                self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")


if __name__ == "__main__":
    unittest.main()
