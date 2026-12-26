"""Transport evidence subsystem: behavioural checks, mutation tests, and purity guards."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android_src"
JAVA_TEST = ROOT / "tools" / "java_test"

EVIDENCE_FILES = [
    ANDROID / "KingEvidencePolicy.java",
    ANDROID / "KingTransportMeasurement.java",
    ANDROID / "KingTransportAnalyzers.java",
    ANDROID / "KingEvidenceRepository.java",
    ANDROID / "KingAtomicFile.java",
    ANDROID / "KingEvidenceEvaluator.java",
    ANDROID / "KingTransportProbe.java",
]
BASE_FILES = [
    ANDROID / "KingCoreIds.java",
    ANDROID / "KingCapabilityState.java",
    ANDROID / "KingServerRanker.java",
    ANDROID / "KingCapabilityRanking.java",
    ANDROID / "KingFailoverPlanner.java",
    ANDROID / "KingFailoverSelection.java",
]
CHECKS = [
    ("KingTransportEvidenceCheck", "KingTransportEvidenceCheck OK"),
    ("KingTransportProbeCheck", "KingTransportProbeCheck OK"),
]

TTL_LINE = "        if (observedAtMs <= 0L || nowMs < observedAtMs) return false;\\n        return nowMs - observedAtMs <= TTL_MS;\\n"
DNS_LEAK_LINE = '        if (latest.dnsLeakPassed == null || !latest.dnsLeakPassed) missing.add("dns-leak");\n'
MIX_THROW = '                throw new IllegalArgumentException("evidence mixes configurations or cores");\n'
KEY_LINE = r'        return configKey + "\u0000" + KingCoreIds.normalize(coreId);' + "\n"
PROBE_RUNTIME = "                bytes, nanos, o.latencySamples, lost, v4, v6, true, false, null, null);\n"


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _run_check(check_name, expected, replaced=None):
    """Compiles dependencies and one check with -Xlint:all, then runs it. replaced maps a file to mutated text."""
    java = _java()
    with tempfile.TemporaryDirectory() as tmp:
        sources = []
        for p in BASE_FILES + EVIDENCE_FILES:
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
                             capture_output=True, text=True, timeout=180)
        return run.returncode, run.stdout + run.stderr


class TransportEvidenceContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_behavioural_checks_pass(self):
        for check_name, marker in CHECKS:
            code, output = _run_check(check_name, marker)
            self.assertEqual(code, 0, f"{check_name}:\n{output}")
            self.assertIn(marker, output)

    def test_mutations_are_detected(self):
        policy = (ANDROID / "KingEvidencePolicy.java").read_text(encoding="utf-8")
        evaluator = (ANDROID / "KingEvidenceEvaluator.java").read_text(encoding="utf-8")
        repo = (ANDROID / "KingEvidenceRepository.java").read_text(encoding="utf-8")
        probe = (ANDROID / "KingTransportProbe.java").read_text(encoding="utf-8")
        for text, needle in ((policy, TTL_LINE), (evaluator, DNS_LEAK_LINE), (evaluator, MIX_THROW),
                             (repo, KEY_LINE), (probe, PROBE_RUNTIME)):
            self.assertEqual(text.count(needle), 1, f"anchor must occur exactly once: {needle!r}")
        mutants = [
            ("ttl_ignored", "KingEvidencePolicy.java", policy.replace(TTL_LINE, "        return true;\n", 1), "KingTransportEvidenceCheck"),
            ("verified_without_dns_leak", "KingEvidenceEvaluator.java", evaluator.replace(DNS_LEAK_LINE, "", 1), "KingTransportEvidenceCheck"),
            ("mixing_tolerated", "KingEvidenceEvaluator.java", evaluator.replace(MIX_THROW, "                // tolerated\n", 1), "KingTransportEvidenceCheck"),
            ("key_ignores_core", "KingEvidenceRepository.java", repo.replace(KEY_LINE, "        return configKey;\n", 1), "KingTransportEvidenceCheck"),
            ("probe_claims_runtime", "KingTransportProbe.java", probe.replace(PROBE_RUNTIME, PROBE_RUNTIME.replace("true, false, null, null", "true, true, null, null"), 1), "KingTransportProbeCheck"),
        ]
        for name, filename, mutated, check_name in mutants:
            original = (ANDROID / filename).read_text(encoding="utf-8")
            self.assertNotEqual(mutated, original, f"mutation {name} did not apply")
            code, output = _run_check(check_name, "", replaced={filename: mutated})
            self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")

    def test_evidence_code_is_pure_and_api_safe(self):
        for p in EVIDENCE_FILES:
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("import android.", text, f"{p.name} must not depend on Android types")
            self.assertNotIn("java.util.Base64", text, f"{p.name} uses Base64, which needs API 26 (minSdk is 24)")

    def test_probe_is_the_only_socket_user(self):
        for p in EVIDENCE_FILES:
            if p.name == "KingTransportProbe.java":
                continue
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("java.net.Socket", text, f"{p.name} must not open sockets")


if __name__ == "__main__":
    unittest.main()
