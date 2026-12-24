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

    def test_owner_rejects_blank_source_identity_before_mutation(self):
        owner = read("KingSelectionOwner.java")
        self.assertIn('payload sourceId must not be blank', owner)
        self.assertIn('if (isBlankText(sourceText))', owner)

    def test_owner_preflights_unicode_blank_source_ids_atomically(self):
        owner = read("KingSelectionOwner.java")
        self.assertIn("isBlankText(sourceText)", owner)
        self.assertIn('payload sourceId must not be blank', owner)
        self.assertIn("Character.isWhitespace(cp)", owner)
        self.assertIn("Character.isSpaceChar(cp)", owner)

    def test_registry_rejects_unicode_blank_source_ids_and_counts_utf8_bytes(self):
        registry = read("KingResourceRegistry.java")
        self.assertIn("isBlankSourceId(sourceId)", registry)
        self.assertIn("Character.isWhitespace(cp)", registry)
        self.assertIn("Character.isSpaceChar(cp)", registry)
        self.assertIn("sourceId.getBytes(StandardCharsets.UTF_8).length > 4096", registry)

    def test_owner_rejects_non_string_core_identity_before_mutation(self):
        owner = read("KingSelectionOwner.java")
        self.assertIn('payload coreId must be a string', owner)
        self.assertIn('if (core != null && !(core instanceof String))', owner)
        self.assertIn('sourceIds.add(sourceText);', owner)

    def test_owner_uses_unicode_blank_detection_for_core_and_source_ids(self):
        owner = read("KingSelectionOwner.java")
        self.assertIn("isBlankText((String) core)", owner)
        self.assertIn("isBlankText(sourceText)", owner)
        self.assertIn("Character.isWhitespace(cp)", owner)
        self.assertIn("Character.isSpaceChar(cp)", owner)

    def test_owner_preflights_semantic_core_compatibility_for_entire_batch(self):
        owner = read("KingSelectionOwner.java")
        self.assertIn("Preflight semantic core compatibility for the entire batch", owner)
        self.assertIn("KingConfigIntelligence.compatibleCores(analysis.model.protocol)", owner)
        self.assertIn("throw new IllegalArgumentException", owner)

    def test_owner_has_no_legacy_64_entry_or_64_kib_config_cap(self):
        owner = read("KingSelectionOwner.java")
        self.assertNotIn("MAX_PAYLOAD_ENTRIES", owner)
        self.assertNotIn("MAX_CONFIG_BYTES", owner)
        self.assertNotIn("payload has too many entries", owner)
        self.assertNotIn("payload entry config too large", owner)

    def test_owner_creates_no_thread_or_scheduler(self):
        owner = re.sub(r"/\*.*?\*/|//[^\n]*", "", read("KingSelectionOwner.java"), flags=re.S)
        for token in ("Thread", "Executor", "Timer", "Handler", "schedule"):
            self.assertNotIn(token, owner)

    def test_gate_default_stays_off(self):
        self.assertIn("public static final boolean DEFAULT_ENABLED = false;", read("KingSelectionGate.java"))

    def test_live_service_owns_and_feeds_selection_owner(self):
        service = read("KingVpnService.java")
        self.assertIn("private final KingSelectionOwner selectionOwner = new KingSelectionOwner(false);", service)
        self.assertIn('sp.getBoolean("king_selection_gate_enabled", false)', service)
        self.assertIn("ingestSelectionPayload(backupPayload, first.coreId);", service)
        self.assertIn('ingestSelectionPayload(arr.toString(), "xray", KingResourceRegistry.Kind.PERSONAL);', service)
        self.assertIn("ingestSelectionPayload(backupPayload, first.coreId, first);", service)

    def test_selection_ingestion_refuses_malformed_payload_without_latching(self):
        service = read("KingVpnService.java")
        helper = service[service.index("private void ingestSelectionPayload"):
                         service.index("private void saveState()", service.index("private void ingestSelectionPayload"))]
        self.assertIn("selectionOwner.ingest(rawPayload, defaultCoreId, sourceKind,", helper)
        self.assertIn("KingResourceRegistry.Kind.ONLINE", helper)
        self.assertIn("KingResourceRegistry.Kind.PERSONAL", helper)
        self.assertIn('active.put("sourceKind", "ONLINE");', helper)
        self.assertIn('active.put("sourceId", "active-session");', helper)
        self.assertIn('backup.put("sourceId", "backup-payload");', helper)
        self.assertIn('backup.has("sourceId")', helper)
        self.assertIn("combined.put(active);", helper)
        self.assertIn("combined.put(item);", helper)
        self.assertIn("KingResourceRegistry.Kind.ONLINE, android.os.SystemClock.elapsedRealtime()", helper)
        self.assertIn("Log.w(TAG, \"selection resource ingestion refused malformed payload\"", helper)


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
