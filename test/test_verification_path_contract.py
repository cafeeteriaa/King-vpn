"""Contract for the real verification path.

Static guards: VERIFIED is reached only through the evidence gate. Only the verifier, the registry gate, the capability
state and the evidence evaluator may call markVerified, and the verifier is built only by the owner.
Runtime: when a JDK is present, KingVerificationPathCheck runs on pure-Java sources; otherwise it is skipped.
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
MARK_CALL = re.compile(r"\.markVerified\s*\(")
ALLOWED_MARK_CALLERS = {
    "KingCapabilityState.java",       # defines the state machine and its evidence rule
    "KingResourceRegistry.java",      # registry gate: checks completeness before calling the state
    "KingEvidenceEvaluator.java",     # the only evidence-to-state producer
    "KingResourceVerifier.java",      # the production verification path
}


def read(name):
    with open(os.path.join(ANDROID, name), encoding="utf-8") as fh:
        return fh.read()


def without_comments(text):
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)


def pure_sources():
    out = []
    for name in sorted(os.listdir(ANDROID)):
        if not name.endswith(".java") or name == "KingSingBoxCoreAdapter.java":
            continue
        if not any(m in read(name) for m in ANDROID_MARKERS):
            out.append(os.path.join(ANDROID, name))
    return out


class VerificationPathStaticGuards(unittest.TestCase):
    def test_only_the_gate_calls_mark_verified(self):
        offenders = []
        for name in sorted(os.listdir(ANDROID)):
            if not name.endswith(".java") or name in ALLOWED_MARK_CALLERS:
                continue
            if MARK_CALL.search(without_comments(read(name))):
                offenders.append(name)
        self.assertEqual(offenders, [], "markVerified may only be called from the evidence gate")

    def test_verifier_is_built_only_by_the_owner(self):
        offenders = []
        for name in sorted(os.listdir(ANDROID)):
            if not name.endswith(".java") or name == "KingSelectionOwner.java":
                continue
            if re.search(r"new\s+KingResourceVerifier\s*\(", without_comments(read(name))):
                offenders.append(name)
        self.assertEqual(offenders, [])
        self.assertIn("this.verifier = new KingResourceVerifier(registry, evidence);", read("KingSelectionOwner.java"))

    def test_verification_transaction_is_serialized(self):
        code = without_comments(read("KingResourceVerifier.java"))
        self.assertRegex(
            code,
            r"private\s+synchronized\s+Outcome\s+verifyInternal\s*\(",
            "state invalidation, evidence reads and promotion must be one serialized verifier transaction",
        )

    def test_verifier_has_no_thread_or_timer(self):
        code = without_comments(read("KingResourceVerifier.java"))
        for token in ("Thread", "Executor", "Timer", "Handler", "schedule"):
            self.assertNotIn(token, code)

    def test_registry_checks_evidence_before_any_state_change(self):
        code = without_comments(read("KingResourceRegistry.java"))
        match = re.search(r"markVerified\(String id.*?\{(.*?)\n    \}", code, flags=re.S)
        self.assertIsNotNone(match)
        body = match.group(1)
        self.assertLess(body.index("isComplete()"), body.index("startVerification()"))

    def test_new_run_invalidates_historical_verified_state_before_measurement(self):
        registry = without_comments(read("KingResourceRegistry.java"))
        verifier = without_comments(read("KingResourceVerifier.java"))
        capability = without_comments(read("KingCapabilityState.java"))
        self.assertIn("beginRunVerification(String id, String runId)", registry)
        self.assertIn('e.cap.markDegraded("run-bound verification required: " + runId)', registry)
        self.assertIn("registry.beginRunVerification(resourceId, runId)", verifier)
        self.assertIn("registry.cancelRunVerification(resourceId, invalidatedSelectableState)", verifier)
        self.assertIn("restoreSelectableState(State previousState)", capability)
        self.assertIn("cancelRunVerification(String id, KingCapabilityState.State previousState)", registry)
        self.assertIn("KingEvidenceEvaluator.evaluateBound", verifier)

    def test_evaluator_keeps_the_evidence_requirements(self):
        code = read("KingEvidenceEvaluator.java")
        self.assertIn('missing.add("runtime")', code)
        self.assertIn('missing.add("traffic")', code)
        self.assertIn('missing.add("dns-leak")', code)
        self.assertIn('missing.add("ip-leak")', code)

    def test_registry_capacity_planning_uses_overflow_safe_arithmetic(self):
        code = without_comments(read("KingResourceRegistry.java"))
        self.assertIn("remainingSlots + requiredSlots <= (long) MAX_RESOURCES", code)
        self.assertIn("requiredBytes <= MAX_RAW_BYTES - remainingBytes", code)
        self.assertNotIn("totalRawBytes - reclaimBytes + requiredBytes", code)

    def test_gate_default_stays_off(self):
        self.assertIn("public static final boolean DEFAULT_ENABLED = false;", read("KingSelectionGate.java"))


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK not available")
class VerificationPathJavaTest(unittest.TestCase):
    def test_verification_path_check_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            check = os.path.join(ROOT, "tools", "java_test", "KingVerificationPathCheck.java")
            compile_run = subprocess.run(
                ["javac", "-Xlint:none", "-d", tmp] + pure_sources() + [check],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(compile_run.returncode, 0, compile_run.stderr[-2000:])
            run = subprocess.run(
                ["java", "-cp", tmp, "com.kingvpn.king_vpn.KingVerificationPathCheck"],
                capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-2000:])
            self.assertRegex(run.stdout, re.compile(r"OK KingVerificationPathCheck \d+ checks"))


if __name__ == "__main__":
    unittest.main()
