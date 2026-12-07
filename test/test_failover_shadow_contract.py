"""Shadow failover: pure comparison checks, mutation tests, and structural guards on the live start path."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android_src"
SERVICE = ANDROID / "KingVpnService.java"
SHADOW = ANDROID / "KingFailoverShadow.java"
CHECK = ROOT / "tools" / "java_test" / "KingFailoverShadowCheck.java"
DEPENDENCIES = [
    ANDROID / "KingCoreIds.java",
    ANDROID / "KingFailoverPlanner.java",
    ANDROID / "KingCapabilityState.java",
    ANDROID / "KingServerRanker.java",
    ANDROID / "KingCapabilityRanking.java",
    ANDROID / "KingFailoverSelection.java",
]

SAME_TARGET = "        return a != null && b != null && a.samePair(b);\n"
LENGTH_DIFF = "            firstDiff = n;\n"
SUMMARY_TAIL = '                + " first_difference=" + (firstDiff < 0 ? "none" : String.valueOf(firstDiff));\n'


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _build_and_run(shadow_src):
    java = _java()
    with tempfile.TemporaryDirectory() as out:
        build = subprocess.run(
            [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out,
             *[str(p) for p in DEPENDENCIES], str(shadow_src), str(CHECK)],
            capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", out, "com.kingvpn.king_vpn.KingFailoverShadowCheck"],
                             capture_output=True, text=True, timeout=120)
        return run.returncode, run.stdout + run.stderr


def _helper_body(service_text):
    start = service_text.index("    private static void shadowFailoverCompare(")
    end = service_text.index("    private static List<KingFailoverPlanner.Candidate> toCandidates(")
    return service_text[start:end]


class FailoverShadowContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")
        self.service = SERVICE.read_text(encoding="utf-8")

    def test_pure_checks_pass(self):
        code, output = _build_and_run(SHADOW)
        self.assertEqual(code, 0, output)
        self.assertIn("KingFailoverShadowCheck OK", output)

    def test_pure_mutations_are_detected(self):
        source = SHADOW.read_text(encoding="utf-8")
        for needle in (SAME_TARGET, LENGTH_DIFF, SUMMARY_TAIL):
            self.assertEqual(source.count(needle), 1, f"anchor must occur exactly once: {needle!r}")
        mutants = {
            "every_target_same": source.replace(SAME_TARGET, "        return a != null && b != null;\n", 1),
            "length_difference_hidden": source.replace(LENGTH_DIFF, "", 1),
            "identifier_leak": source.replace(
                SUMMARY_TAIL,
                SUMMARY_TAIL.rstrip("\n") + ' + " first_config=" + (current.isEmpty() ? "" : current.get(0).config);\n', 1),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, mutated in mutants.items():
                self.assertNotEqual(mutated, source, f"mutation {name} did not apply")
                path = Path(tmp) / "KingFailoverShadow.java"
                path.write_text(mutated, encoding="utf-8")
                code, output = _build_and_run(path)
                self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")

    def test_flag_exists_once_and_shadow_is_called_once(self):
        self.assertEqual(self.service.count("private static final boolean SHADOW_FAILOVER_SELECTION = true;"), 1)
        self.assertEqual(self.service.count("shadowFailoverCompare("), 2, "definition and one call only")

    def test_shadow_runs_after_live_sort_and_before_next_setup(self):
        sort_at = self.service.index("        sortByScoreDesc(backups);\n")
        shadow_at = self.service.index("        shadowFailoverCompare(first, rawBackups, backups);\n")
        next_at = self.service.index("        nationalMode = intent.getBooleanExtra(EXTRA_NATIONAL, false);\n")
        self.assertLess(sort_at, shadow_at)
        self.assertLess(shadow_at, next_at)

    def test_live_order_is_not_changed_by_the_shadow(self):
        body = _helper_body(self.service)
        for forbidden in ("currentBackups.add", "currentBackups.remove", "currentBackups.clear",
                          "currentBackups.set", "Collections.sort", "sortByScoreDesc", "startFlow", "connectFrom",
                          "servers.", "stopEverything", "bringUp"):
            self.assertNotIn(forbidden, body, f"shadow helper must not use {forbidden}")

    def test_shadow_logs_no_identifiers(self):
        body = _helper_body(self.service)
        for line in re.findall(r"Log\.[wi]\([^;]*;", body):
            for field in (".config", ".addr", ".port", ".remark", ".coreId", "scoreKey"):
                self.assertNotIn(field, line, f"log line leaks {field}: {line}")

    def test_shadow_is_guarded_and_cannot_throw_into_start(self):
        body = _helper_body(self.service)
        self.assertIn("if (!SHADOW_FAILOVER_SELECTION) return;", body)
        self.assertIn("try {", body)
        self.assertIn("catch (RuntimeException e)", body)

    def test_kill_switch_default_is_documented_in_flag_comment(self):
        self.assertIn("Set SHADOW_FAILOVER_SELECTION to false to turn it off completely.", self.service)

    def test_vpn_permanently_still_off(self):
        own = (ROOT / "lib" / "own_vpn.dart").read_text(encoding="utf-8")
        self.assertIn("const bool kOwnVpnService = false;", own)


if __name__ == "__main__":
    unittest.main()
