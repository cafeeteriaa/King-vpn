"""Capability state machine: behavioural checks plus mutation tests (compiled with javac)."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "android_src" / "KingCapabilityState.java"
CHECK = ROOT / "tools" / "java_test" / "KingCapabilityStateCheck.java"


def _java():
    java = shutil.which("java")
    if java is None:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _build_and_run(state_src_path):
    java = _java()
    with tempfile.TemporaryDirectory() as out:
        build = subprocess.run([java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out,
                                str(state_src_path), str(CHECK)], capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingCapabilityStateCheck"],
                             capture_output=True, text=True, timeout=60)
        return run.returncode, run.stdout + run.stderr


class CapabilityStateContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_behavioural_checks_pass(self):
        code, output = _build_and_run(STATE)
        self.assertEqual(code, 0, output)
        self.assertIn("KingCapabilityStateCheck OK", output)

    def test_mutations_are_detected(self):
        original = STATE.read_text(encoding="utf-8")
        mutants = {
            "remove evidence gate": (
                "if (evidence == null || !evidence.isComplete()) {",
                "if (evidence == null) {"),
            "transient failure rejects": (
                "if (transientFailures < Integer.MAX_VALUE) transientFailures++;\n        return move(State.TEMPORARILY_FAILED, reason);",
                "if (transientFailures < Integer.MAX_VALUE) transientFailures++;\n        state = State.REJECTED;\n        return true;"),
            "unbounded retry delay": (
                "return Math.min(delay, MAX_RETRY_DELAY_MS);",
                "return delay;"),
            "allow leaving REJECTED": (
                "ALLOWED.put(State.REJECTED, Collections.<State>emptySet());",
                "ALLOWED.put(State.REJECTED, EnumSet.of(State.PENDING_VERIFICATION));"),
        }
        for label, (old, new) in mutants.items():
            with self.subTest(mutant=label):
                self.assertEqual(original.count(old), 1, "mutation anchor must be unique: " + label)
                with tempfile.TemporaryDirectory() as d:
                    src = Path(d) / "KingCapabilityState.java"
                    src.write_text(original.replace(old, new), encoding="utf-8")
                    code, output = _build_and_run(src)
                    detected = code != 0
                    self.assertTrue(detected, "mutant survived: " + label + "\n" + output[:300])


if __name__ == "__main__":
    unittest.main()
