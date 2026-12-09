"""Session 17: secure registry store, signed cursors, per-outbound candidates and the selection pipeline.

Runs the four new pure-Java checks, the two checks whose ranking behaviour changed, mutation tests on the
key defects, and structural guards that keep the live service path and the Shadow Mode order unchanged.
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
SERVICE = ANDROID / "KingVpnService.java"
STORE = ANDROID / "KingSecureRegistryStore.java"
ENC = ANDROID / "KingEncryptedConfigStore.java"
CODEC = ANDROID / "KingCursorCodec.java"
REGISTRY = ANDROID / "KingResourceRegistry.java"
CANDIDATES = ANDROID / "KingOutboundCandidates.java"
PIPELINE = ANDROID / "KingSelectionPipeline.java"
RANKING = ANDROID / "KingCapabilityRanking.java"

NEW_CHECKS = [
    "KingCursorIntegrityCheck",
    "KingSecureRegistryCheck",
    "KingOutboundCandidatesCheck",
    "KingSelectionPipelineCheck",
]
CHANGED_CHECKS = ["KingCapabilityRankingCheck", "KingFailoverSelectionCheck"]


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _pure_sources(dest):
    """Copies android_src files that do not depend on the Android SDK into a package tree."""
    pkg = Path(dest) / "com" / "kingvpn" / "king_vpn"
    pkg.mkdir(parents=True)
    android_markers = re.compile(r"import android\.|android\.util|android\.os|android\.net|android\.security")
    for f in ANDROID.glob("*.java"):
        if not android_markers.search(f.read_text(encoding="utf-8")):
            shutil.copy(f, pkg / f.name)
    return pkg.parent.parent.parent


def _build_and_run(check_name, source_root=None):
    java = _java()
    src_root = Path(source_root) if source_root else ROOT
    with tempfile.TemporaryDirectory() as stage, tempfile.TemporaryDirectory() as out:
        stage_root = _pure_sources(stage)
        if source_root:
            pkg = Path(stage) / "com" / "kingvpn" / "king_vpn"
            for f in pkg.glob("*.java"):
                f.unlink()
            for f in (src_root / "android_src").glob("*.java"):
                if not re.search(r"import android\.|android\.util|android\.os|android\.net|android\.security",
                                 f.read_text(encoding="utf-8")):
                    shutil.copy(f, pkg / f.name)
        check_file = src_root / "tools" / "java_test" / f"{check_name}.java"
        build = subprocess.run(
            [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-cp", str(stage_root),
             "-sourcepath", str(stage_root), "-d", out, str(check_file)],
            capture_output=True, text=True, timeout=300)
        if build.returncode != 0:
            return 3, build.stderr
        run = subprocess.run([java, "-cp", out, f"com.kingvpn.king_vpn.{check_name}"],
                             capture_output=True, text=True, timeout=300)
        return run.returncode, run.stdout + run.stderr


class Session17PureChecks(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_new_checks_pass_without_lint_warnings(self):
        for name in NEW_CHECKS:
            with self.subTest(check=name):
                code, output = _build_and_run(name)
                self.assertEqual(code, 0, output)
                self.assertIn(f"{name} OK", output)
                self.assertNotIn("warning", output.lower())

    def test_changed_ranking_checks_still_pass(self):
        for name in CHANGED_CHECKS:
            with self.subTest(check=name):
                code, output = _build_and_run(name)
                self.assertEqual(code, 0, output)
                self.assertIn(f"{name} OK", output)


class Session17Mutations(unittest.TestCase):
    """Each mutant is a defect the checks must catch. A build failure would not count as a catch."""

    MUTANTS = [
        ("cursor_signature_not_verified", CODEC,
         "if (!MessageDigest.isEqual(mac(p), tag)) {", "if (false) {", "KingCursorIntegrityCheck"),
        ("missing_key_falls_back_to_empty", STORE,
         'lock(Status.MISSING_KEY, "no valid key: storage is locked and nothing was changed");\n            return;',
         "status = Status.EMPTY;\n            registry = new KingResourceRegistry();\n            return;",
         "KingSecureRegistryCheck"),
        ("failed_attempt_ranks_above_unmeasured", RANKING,
         "        return e.state == KingCapabilityState.State.TEMPORARILY_FAILED\n                || e.state == KingCapabilityState.State.RECOVERY_PENDING;",
         "        return false;", "KingCapabilityRankingCheck"),
    ]

    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_key_defects_are_detected(self):
        for label, path, old, new, check in self.MUTANTS:
            with self.subTest(mutant=label):
                source = path.read_text(encoding="utf-8")
                self.assertEqual(source.count(old), 1, f"anchor must occur exactly once in {path.name}")
                mutated = source.replace(old, new, 1)
                with tempfile.TemporaryDirectory() as tmp:
                    shutil.copytree(ANDROID, Path(tmp) / "android_src")
                    shutil.copytree(CHECKS, Path(tmp) / "tools" / "java_test")
                    (Path(tmp) / "android_src" / path.name).write_text(mutated, encoding="utf-8")
                    code, output = _build_and_run(check, source_root=tmp)
                    self.assertEqual(code, 1, f"mutant {label} was not caught (rc={code}):\n{output[-600:]}")


class Session17StructuralGuards(unittest.TestCase):
    def test_live_service_is_not_wired_to_new_storage_or_pipeline(self):
        service = SERVICE.read_text(encoding="utf-8")
        for name in ("KingSecureRegistryStore", "KingSelectionPipeline", "KingOutboundCandidates",
                     "KingCursorCodec", "KingResourceRegistry", "KingEncryptedConfigStore"):
            self.assertNotIn(name, service, f"live service must not reference {name} in this session")

    def test_shadow_order_is_unchanged(self):
        service = SERVICE.read_text(encoding="utf-8")
        self.assertEqual(service.count("shadowFailoverCompare("), 2, "definition and one call only")
        self.assertLess(service.index("sortByScoreDesc(backups);"), service.index("shadowFailoverCompare(first, rawBackups, backups)"))

    def test_store_has_no_plaintext_writer(self):
        store = STORE.read_text(encoding="utf-8")
        self.assertNotIn("FileOutputStream", store)
        self.assertNotIn("Files.write", store)
        self.assertNotIn("save(new File", store)
        self.assertNotIn("registry.save(", store)

    def test_encrypted_write_verifies_before_it_replaces(self):
        enc = ENC.read_text(encoding="utf-8")
        self.assertLess(enc.index("decode(tmp)"), enc.index("replace(tmp, file)"))
        self.assertNotIn("file.delete()", enc.split("static void replace")[0].split("public void save")[1],
                         "the original must not be deleted before the verified replacement")

    def test_missing_key_never_generates_a_key(self):
        store = STORE.read_text(encoding="utf-8")
        self.assertNotIn("KeyGenerator", store)
        self.assertNotIn("generateKey", store)

    def test_cursor_key_is_random_not_constant(self):
        codec = CODEC.read_text(encoding="utf-8")
        self.assertIn("random.nextBytes(key)", codec)
        self.assertNotRegex(codec, r"new byte\[\]\s*\{")

    def test_pipeline_delegates_ordering_to_selection(self):
        # Corrected in Session 18: the pipeline ranks a windowed plan through KingFailoverSelection.rankPlanned
        # (the call shape changed when the eight-backup cap was replaced by an explicit window). The guard's
        # intent is unchanged: ordering is owned by KingFailoverSelection and the pipeline adds no ordering rule.
        pipeline = PIPELINE.read_text(encoding="utf-8")
        self.assertIn("KingFailoverSelection.rankPlanned(", pipeline)
        self.assertIn("KingFailoverPlanner.planWindow(", pipeline)
        self.assertNotIn("KingCapabilityRanking.rank(", pipeline)
        self.assertNotIn("Comparator", pipeline)
        self.assertNotRegex(pipeline, r"\.sort\(")

    def test_repository_documents_are_present(self):
        for name in ("README.md", "NOTICE.md", "KING_PROJECT_PROGRESS.md", "CHANGELOG_SMART_PILOT_FA.md"):
            self.assertTrue((ROOT / name).exists(), f"{name} must not be removed from the repository")


if __name__ == "__main__":
    unittest.main()
