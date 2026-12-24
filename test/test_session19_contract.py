"""Session 19: recovery queue, stage budgets, flagged selection gate, lifecycle races, cross-language contract.

Compiles the pure-Java sources (every file that does not need the Android SDK or Kotlin), runs the four new
behavioural checks and the pipeline benchmark, and checks that three selected mutations of protected rules are
caught (the evidence gate, the retry budget, the durable attempt reservation, the gate flag). It does not claim
that every protected rule has a mutation. It also pins the live-path facts the handoff forbids changing: the Shadow
flag, kOwnVpnService and the gate default.
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android_src"
CHECKS = ROOT / "tools" / "java_test"
CONTRACT = ROOT / "contracts" / "king_contracts.txt"
SERVICE = ANDROID / "KingVpnService.java"
QUEUE = ANDROID / "KingRecoveryQueue.java"
GATE = ANDROID / "KingSelectionGate.java"
PIPELINE = ANDROID / "KingSelectionPipeline.java"
REGISTRY = ANDROID / "KingResourceRegistry.java"

# Files that need the Android SDK, the Kotlin compiler or the external V2Ray plugin. They are not compiled here.
NEEDS_ANDROID_OR_KOTLIN = {
    "KingAmneziaWgCoreAdapter", "KingDiag", "KingLeafCoreAdapter", "KingLeafNative", "KingTunCoordinator",
    "KingVpnService", "KingXrayCoreAdapter", "KingSingBoxCoreAdapter",
    "KingAndroidProcReader",  # Android-only Os.readlink adapter; pure JVM checks inject Reader instead.
}

NEW_CHECKS = [
    "KingRecoveryQueueCheck",
    "KingSelectionGateCheck",
    "KingLifecycleRaceCheck",
    "KingContractCheck",
]


def _javac():
    return shutil.which("javac")


def _pure_sources(root=ANDROID):
    return sorted(p for p in root.glob("*.java") if p.stem not in NEEDS_ANDROID_OR_KOTLIN)


def _warnings(stderr):
    return [ln for ln in stderr.splitlines()
            if ("warning:" in ln or "error:" in ln) and "Picked up" not in ln]


BOOTCLASSPATH_NOTICE = "system modules path not set in conjunction with -source"


def _compile(out_dir, sources, src_root, release=None):
    cmd = [_javac(), "-Xlint:all", "-sourcepath", str(src_root), "-d", str(out_dir)]
    if release:
        cmd += ["--release", str(release)]
    cmd += [str(s) for s in sources]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if release and res.returncode != 0 and "release version %s not supported" % release in res.stderr:
        # JRE without ct.sym (no --release data): verify the same level with -source/-target instead.
        cmd = [_javac(), "-Xlint:all", "-sourcepath", str(src_root), "-d", str(out_dir),
               "--source", str(release), "--target", str(release)] + [str(s) for s in sources]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        res.stderr = "\n".join(ln for ln in res.stderr.splitlines() if BOOTCLASSPATH_NOTICE not in ln)
    return res


def _run_check(out_dir, name):
    return subprocess.run(["java", "-cp", str(out_dir), "com.kingvpn.king_vpn." + name],
                          capture_output=True, text=True, timeout=600, cwd=str(ROOT))


def _parse_contract():
    out = {}
    for raw in CONTRACT.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(" ")
        out[parts[1]] = parts[2].split(",")
    return out


@unittest.skipUnless(_javac(), "javac is not installed")
class Session19Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.out = cls.tmp / "out"
        cls.out.mkdir()
        sources = _pure_sources() + [CHECKS / (n + ".java") for n in NEW_CHECKS]
        sources.append(CHECKS / "KingPipelineBench.java")
        cls.build = _compile(cls.out, sources, ANDROID)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_pure_sources_and_checks_compile_without_warnings(self):
        self.assertEqual(self.build.returncode, 0, self.build.stderr)
        self.assertEqual(_warnings(self.build.stderr), [])

    def test_pure_sources_compile_for_java_17_without_warnings(self):
        out17 = self.tmp / "out17"
        out17.mkdir()
        res = _compile(out17, _pure_sources(), ANDROID, release=17)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(_warnings(res.stderr), [])

    def test_new_behavioural_checks_pass(self):
        self.assertEqual(self.build.returncode, 0, self.build.stderr)
        for name in NEW_CHECKS:
            with self.subTest(check=name):
                res = _run_check(self.out, name)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("OK " + name, res.stdout)

    def test_pipeline_benchmark_runs_and_reports_caps(self):
        bench_source = (CHECKS / "KingPipelineBench.java").read_text(encoding="utf-8")
        self.assertIn("candidate diagnostics: status=%s selectable=%d ordered=%d", bench_source)
        res = _run_check(self.out, "KingPipelineBench")
        # The benchmark asserts its own invariants (all candidates up to the configured safety ceiling, full scan, truncation)
        # and exits non-zero otherwise. Candidate-cap behavior is covered by the focused pipeline contract test.
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("OK KingPipelineBench", res.stdout)
        self.assertIn("cache hit", res.stdout)


class Session19Contract(unittest.TestCase):
    def test_contract_declares_each_enum_once(self):
        contract = _parse_contract()
        self.assertEqual(len(contract), len(set(contract)))
        self.assertIn("CapabilityState", contract)
        self.assertIn("RecoveryStatus", contract)

    def test_string_statuses_appear_as_literals_in_their_source(self):
        contract = _parse_contract()
        pipeline_src = PIPELINE.read_text(encoding="utf-8")
        for token in contract["PipelineStatus"]:
            if token == "OK":
                self.assertIn('new Result("OK"', pipeline_src)
            else:
                self.assertIn('"%s"' % token, pipeline_src, token)
        queue_src = QUEUE.read_text(encoding="utf-8")
        for token in contract["DrainStatus"]:
            if token == "OK":
                self.assertIn('String status = "OK";', queue_src)
                continue
            # A status is produced either by assignment or as the first argument of the DrainResult it returns.
            produced = ('status = "%s";' % token in queue_src) or ('DrainResult("%s"' % token in queue_src)
            self.assertTrue(produced, "drain status is produced in the source: " + token)

    def test_new_enums_have_no_consumer_outside_the_java_side_yet(self):
        # Dart and Kotlin do not reference the new contract yet. This test keeps that visible: when a consumer
        # appears, the contract and its check must be extended in the same change.
        names = ["KingRecoveryQueue", "KingSelectionGate", "KingStageBudget", "RecoveryStatus", "GateSource"]
        hits = []
        for path in (ROOT / "lib").rglob("*.dart"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            hits += [(str(path), n) for n in names if n in text]
        for path in ANDROID.glob("*.kt"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            hits += [(str(path), n) for n in names if n in text]
        self.assertEqual(hits, [])


class Session19LivePathGuards(unittest.TestCase):
    def test_service_does_not_reference_the_new_path(self):
        text = SERVICE.read_text(encoding="utf-8")
        for name in ["KingRecoveryQueue", "KingSelectionGate", "KingStageBudget", "KingSelectionPipeline"]:
            self.assertNotIn(name, text, name)

    def test_shadow_flag_is_unchanged_pending_owner_decision(self):
        text = SERVICE.read_text(encoding="utf-8")
        self.assertIn("private static final boolean SHADOW_FAILOVER_SELECTION = true;", text)

    def test_gate_defaults_to_off(self):
        text = GATE.read_text(encoding="utf-8")
        self.assertIn("public static final boolean DEFAULT_ENABLED = false;", text)

    def test_own_vpn_service_stays_false(self):
        text = (ROOT / "lib" / "own_vpn.dart").read_text(encoding="utf-8")
        self.assertRegex(text, r"kOwnVpnService\s*=\s*false")

    def test_registry_gained_a_single_item_recovery_without_removing_the_batch_one(self):
        text = REGISTRY.read_text(encoding="utf-8")
        self.assertIn("public synchronized boolean startRecovery(String id, long nowMs)", text)
        self.assertIn("public synchronized List<String> startDueRecoveries(long nowMs)", text)


@unittest.skipUnless(_javac(), "javac is not installed")
class Session19Mutations(unittest.TestCase):
    """Each mutation breaks one protected rule in a copy of the sources. The matching check must then fail."""

    def _mutant_fails(self, source_name, old, new, check):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "src"
            src.mkdir()
            for p in _pure_sources():
                shutil.copy(p, src / p.name)
            target = src / source_name
            text = target.read_text(encoding="utf-8")
            self.assertEqual(text.count(old), 1, "mutation anchor must occur exactly once: " + old[:60])
            target.write_text(text.replace(old, new), encoding="utf-8")
            out = tmp / "out"
            out.mkdir()
            build = _compile(out, _pure_sources(src) + [CHECKS / (check + ".java")], src)
            self.assertEqual(build.returncode, 0, build.stderr)
            res = _run_check(out, check)
            self.assertNotEqual(res.returncode, 0, "mutant must be caught by " + check)

    def test_removing_the_evidence_gate_is_caught(self):
        self._mutant_fails(
            "KingRecoveryQueue.java",
            "if (a.evidence == null || !a.evidence.isComplete()) {",
            "if (false) {",
            "KingRecoveryQueueCheck")

    def test_unrecorded_attempts_are_caught(self):
        # Without the durable reservation the attempt count is lost on a hard kill, so the crash test must fail.
        self._mutant_fails(
            "KingRecoveryQueue.java",
            "if (!reserve(id)) {",
            "if (false && !reserve(id)) {",
            "KingRecoveryQueueCheck")

    def test_removing_the_retry_budget_is_caught(self):
        self._mutant_fails(
            "KingRecoveryQueue.java",
            "if (queued != null && queued.attempts >= maxAttempts) {",
            "if (queued != null && queued.attempts >= maxAttempts + 1000) {",
            "KingRecoveryQueueCheck")

    def test_gate_ignoring_the_flag_is_caught(self):
        self._mutant_fails(
            "KingSelectionGate.java",
            "        if (!enabled) {\n            return new Decision(Source.LEGACY_FLAG_OFF",
            "        if (false) {\n            return new Decision(Source.LEGACY_FLAG_OFF",
            "KingSelectionGateCheck")


if __name__ == "__main__":
    unittest.main()
