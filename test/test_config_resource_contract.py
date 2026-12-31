"""Config intelligence and resource registry: behavioural checks, mutation tests, purity guards."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android_src"
JAVA_TEST = ROOT / "tools" / "java_test"

BASE = [ANDROID / n for n in ("KingCoreIds.java", "KingCapabilityState.java", "KingServerRanker.java",
                              "KingCapabilityRanking.java", "KingFailoverPlanner.java", "KingFailoverSelection.java")]
CONFIG = [ANDROID / n for n in ("KingJsonNumber.java", "KingJsonParser.java", "KingJsonWriter.java",
                                "KingConfigModel.java", "KingConfigIntelligence.java")]
RESOURCE = [ANDROID / "KingResourceRegistry.java", ANDROID / "KingDeadlineMath.java",
            ANDROID / "KingCursorCodec.java", ANDROID / "KingAtomicFile.java"]
EVIDENCE = [ANDROID / n for n in ("KingEvidencePolicy.java", "KingTransportMeasurement.java",
                                  "KingTransportAnalyzers.java", "KingEvidenceRepository.java",
                                  "KingEvidenceEvaluator.java")]
NEW_PRODUCTION = CONFIG + RESOURCE

FINGERPRINT_ANCHOR = "          .append(credential).append('\\n');\n"
JSON_DUP_ANCHOR = '            if (m.containsKey(key)) throw new IllegalArgumentException("duplicate json key");\n'
TRANSIENT_ANCHOR = '        if (ok) e.event("transient-failure");\n        return ok;\n'
RESTORE_ANCHOR = ('                cap.startVerification();\n                e.event("reverify-after-restart");\n')
DEDUPE_ANCHOR = "            Entry e = byId.get(id);\n            if (e != null) {\n"
PAGE_ANCHOR = "            if (e.core.equals(want) && e.cap.state() != KingCapabilityState.State.REJECTED) all.add(e);\n"


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _run(check_name, marker, replaced=None):
    java = _java()
    with tempfile.TemporaryDirectory() as tmp:
        sources = []
        for p in BASE + CONFIG + RESOURCE + EVIDENCE:
            if replaced and p.name in replaced:
                target = Path(tmp) / "src" / p.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(replaced[p.name], encoding="utf-8")
                sources.append(str(target))
            else:
                sources.append(str(p))
        sources.append(str(JAVA_TEST / f"{check_name}.java"))
        out = Path(tmp) / "out"
        out.mkdir()
        build = subprocess.run([java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", str(out), *sources],
                               capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", str(out), f"com.kingvpn.king_vpn.{check_name}"],
                             capture_output=True, text=True, timeout=240)
        return run.returncode, run.stdout + run.stderr


class ConfigResourceContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_config_intelligence_checks_pass(self):
        code, output = _run("KingConfigIntelligenceCheck", "KingConfigIntelligenceCheck OK")
        self.assertEqual(code, 0, output)
        self.assertIn("KingConfigIntelligenceCheck OK", output)

    def test_resource_registry_checks_pass(self):
        code, output = _run("KingResourceRegistryCheck", "KingResourceRegistryCheck OK")
        self.assertEqual(code, 0, output)
        self.assertIn("KingResourceRegistryCheck OK", output)

    def test_mutations_are_detected(self):
        config_src = {p.name: p.read_text(encoding="utf-8") for p in CONFIG + RESOURCE}
        model = config_src["KingConfigModel.java"]
        parser = config_src["KingJsonParser.java"]
        reg = config_src["KingResourceRegistry.java"]
        for text, needle in ((model, FINGERPRINT_ANCHOR), (parser, JSON_DUP_ANCHOR), (reg, TRANSIENT_ANCHOR),
                             (reg, RESTORE_ANCHOR), (reg, DEDUPE_ANCHOR), (reg, PAGE_ANCHOR)):
            self.assertEqual(text.count(needle), 1, f"anchor must occur exactly once: {needle!r}")
        mutants = [
            ("name_in_fingerprint", "KingConfigModel.java", "KingConfigIntelligenceCheck",
             model.replace(FINGERPRINT_ANCHOR, FINGERPRINT_ANCHOR + "          .append(name).append('\\n');\n", 1)),
            ("json_duplicate_keys_allowed", "KingJsonParser.java", "KingConfigIntelligenceCheck",
             parser.replace(JSON_DUP_ANCHOR, "", 1)),
            ("transient_failure_deletes", "KingResourceRegistry.java", "KingResourceRegistryCheck",
             reg.replace(TRANSIENT_ANCHOR, '        if (ok) e.event("transient-failure");\n        byId.remove(id);\n        return ok;\n', 1)),
            ("restart_fabricates_verified", "KingResourceRegistry.java", "KingResourceRegistryCheck",
             reg.replace(RESTORE_ANCHOR, '                cap.startVerification();\n'
                         '                cap.markVerified(new KingCapabilityState.Evidence(true, true, true, true, "restored", 1L));\n'
                         '                e.event("reverify-after-restart");\n', 1)),
            ("dedupe_broken", "KingResourceRegistry.java", "KingResourceRegistryCheck",
             reg.replace(DEDUPE_ANCHOR, "            Entry e = null;\n            if (e != null) {\n", 1)),
            ("rejected_paged", "KingResourceRegistry.java", "KingResourceRegistryCheck",
             reg.replace(PAGE_ANCHOR, "            if (e.core.equals(want)) all.add(e);\n", 1)),
        ]
        for name, filename, check_name, mutated in mutants:
            original = (ANDROID / filename).read_text(encoding="utf-8")
            self.assertNotEqual(mutated, original, f"mutation {name} did not apply")
            code, output = _run(check_name, "", replaced={filename: mutated})
            self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")

    def test_new_production_code_is_pure_and_safe(self):
        for p in NEW_PRODUCTION:
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("import android.", text, f"{p.name} must not depend on Android types")
            self.assertNotIn("import java.util.Base64", text, f"{p.name} imports Base64, which needs API 26")
            self.assertNotIn("java.util.Base64.", text, f"{p.name} calls Base64, which needs API 26")
            self.assertNotIn("System.out", text, f"{p.name} must not print")
            self.assertNotIn("Log.", text, f"{p.name} must not log through Android logging")
            self.assertNotIn("java.net.Socket", text, f"{p.name} must not open sockets")

    def test_registry_never_reenables_rejected_or_verified_without_evidence(self):
        text = (ANDROID / "KingResourceRegistry.java").read_text(encoding="utf-8")
        start = text.index("    private static KingCapabilityState restore(")
        end = text.index("    private static String hex(", start)
        body = text[start:end]
        self.assertNotIn("markVerified", body, "restoring from disk must never fabricate VERIFIED")
        self.assertNotIn("recoveredOk", body, "restoring from disk must never fabricate RECOVERED")


if __name__ == "__main__":
    unittest.main()
