"""Contract for the single selection owner.

Static guards: only KingSelectionOwner constructs the selection chain in production sources, and the gate default
stays off. Runtime: when a JDK is present, KingSelectionOwnerCheck runs on pure-Java sources; otherwise skipped.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ANDROID = os.path.join(ROOT, "android_src")
ANDROID_MARKERS = ("import android.", "import androidx.")
CONSTRUCTORS = re.compile(r"new\s+(KingSelectionPipeline|KingSelectionGate)\s*\(")


def read(name):
    with open(os.path.join(ANDROID, name), encoding="utf-8") as fh:
        return fh.read()


def pure_sources():
    out = []
    for name in sorted(os.listdir(ANDROID)):
        if not name.endswith(".java") or name == "KingSingBoxCoreAdapter.java":
            continue
        if not any(m in read(name) for m in ANDROID_MARKERS):
            out.append(os.path.join(ANDROID, name))
    return out


class SelectionOwnerStaticGuards(unittest.TestCase):
    def test_only_owner_constructs_selection_chain(self):
        offenders = []
        for name in sorted(os.listdir(ANDROID)):
            if not name.endswith(".java") or name == "KingSelectionOwner.java":
                continue
            if CONSTRUCTORS.search(read(name)):
                offenders.append(name)
        self.assertEqual(offenders, [], "only KingSelectionOwner may construct the selection chain")

    def test_owner_builds_each_stage_once(self):
        owner = read("KingSelectionOwner.java")
        self.assertEqual(len(CONSTRUCTORS.findall(owner)), 2)
        self.assertIn("this.pipeline = new KingSelectionPipeline(registry, evidence);", owner)
        self.assertIn("this.gate = new KingSelectionGate(pipeline, evidence, enabled);", owner)
        self.assertIn("public Map<String, Object> selectionDiagnosticsSnapshot()", owner)
        self.assertIn("return pipeline.diagnosticsSnapshot();", owner)

    def test_owner_has_no_legacy_64_entry_or_64_kib_config_cap(self):
        owner = read("KingSelectionOwner.java")
        self.assertNotIn("MAX_PAYLOAD_ENTRIES", owner)
        self.assertNotIn("MAX_CONFIG_BYTES", owner)
        self.assertNotIn("payload has too many entries", owner)
        self.assertNotIn("payload entry config too large", owner)

    def test_increment_saturated_method_has_real_java_line_boundaries(self):
        owner = read("KingSelectionOwner.java")
        self.assertIn(
            "private static int incrementSaturated(int value) {\\n"
            "        return value == Integer.MAX_VALUE ? Integer.MAX_VALUE : value + 1;\\n"
            "    }",
            owner,
        )
        self.assertNotIn(r"private static int incrementSaturated(int value) {\\n", owner)

    def test_owner_creates_no_thread_or_scheduler(self):
        owner = re.sub(r"/\*.*?\*/|//[^\n]*", "", read("KingSelectionOwner.java"), flags=re.S)
        for token in ("Thread", "Executor", "Timer", "Handler", "schedule"):
            self.assertNotIn(token, owner)

    def test_gate_default_stays_off(self):
        self.assertIn("public static final boolean DEFAULT_ENABLED = false;", read("KingSelectionGate.java"))


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK not available")
class SelectionOwnerJavaTest(unittest.TestCase):
    def test_owner_check_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            check = os.path.join(ROOT, "tools", "java_test", "KingSelectionOwnerCheck.java")
            compile_run = subprocess.run(
                ["javac", "-Xlint:none", "-d", tmp] + pure_sources() + [check],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr[-2000:])
            run = subprocess.run(
                ["java", "-cp", tmp, "com.kingvpn.king_vpn.KingSelectionOwnerCheck"],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-2000:])
            self.assertRegex(run.stdout, re.compile(r"OK KingSelectionOwnerCheck \d+ checks"))


if __name__ == "__main__":
    unittest.main()
