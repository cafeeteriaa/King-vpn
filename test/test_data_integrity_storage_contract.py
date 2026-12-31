"""Data integrity (JSON preservation, multi-outbound), secure storage, migration and selection: checks, mutants, guards."""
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
JSON_CFG = [ANDROID / n for n in ("KingJsonNumber.java", "KingJsonParser.java", "KingJsonWriter.java",
                                  "KingConfigModel.java", "KingConfigIntelligence.java", "KingConfigDocument.java")]
REGISTRY = [ANDROID / "KingResourceRegistry.java", ANDROID / "KingDeadlineMath.java",
            ANDROID / "KingCursorCodec.java", ANDROID / "KingAtomicFile.java"]
EVIDENCE = [ANDROID / n for n in ("KingEvidencePolicy.java", "KingTransportMeasurement.java",
                                  "KingTransportAnalyzers.java", "KingEvidenceRepository.java",
                                  "KingEvidenceEvaluator.java")]
STORAGE = [ANDROID / n for n in ("KingKeyProvider.java", "KingStorageException.java", "KingEncryptionProvider.java",
                                 "KingSecretRedactor.java", "KingEncryptedConfigStore.java", "KingStorageMigration.java", "KingAtomicFile.java")]
SELECTION = [ANDROID / n for n in ("KingSelectableCandidates.java", "KingCoreMatrix.java")]
NEW_PRODUCTION = [ANDROID / n for n in ("KingJsonNumber.java", "KingJsonWriter.java", "KingConfigDocument.java",
                                        "KingKeyProvider.java", "KingStorageException.java", "KingEncryptionProvider.java",
                                        "KingSecretRedactor.java", "KingEncryptedConfigStore.java",
                                        "KingStorageMigration.java", "KingSelectableCandidates.java",
                                        "KingCoreMatrix.java")]
CHECKS = {
    "KingConfigDocumentCheck": JSON_CFG + REGISTRY + BASE + [ANDROID / "KingEvidencePolicy.java"],
    "KingSecureStorageCheck": BASE + JSON_CFG + REGISTRY + EVIDENCE + STORAGE,
    "KingSelectionMatrixCheck": BASE + JSON_CFG + REGISTRY + EVIDENCE + SELECTION,
}

ALL_OUTBOUND_KEEP = "            out.add(new Outbound(index, id, tag, type, proxy, model, issues, cores, json));\n"
ESCAPE_QUOTE = '                case \'"\': sb.append("\\\\\\""); break;\n'
NUMBER_LINE = "        return new KingJsonNumber(s.substring(start, pos));\n"
NONCE_SEEN = "            if (!seenNonces.contains(nonceHex)) break;\n"
MIGRATE_SAVE = "            store.save(text);\n            String back = store.load();\n"
URI_REDACT = '        s = URI_USERINFO.matcher(s).replaceAll("$1***@");\n'


def _java():
    java = shutil.which("java")
    if not java:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _run(check_name, replaced=None):
    java = _java()
    with tempfile.TemporaryDirectory() as tmp:
        sources = []
        for p in CHECKS[check_name]:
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
        build = subprocess.run([java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", str(out),
                                *sources], capture_output=True, text=True, timeout=240)
        if build.returncode != 0:
            return build.returncode, build.stderr
        run = subprocess.run([java, "-cp", str(out), f"com.kingvpn.king_vpn.{check_name}"],
                             capture_output=True, text=True, timeout=240)
        return run.returncode, run.stdout + run.stderr


class DataIntegrityStorageContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_behavioural_checks_pass(self):
        for name in CHECKS:
            code, output = _run(name)
            self.assertEqual(code, 0, f"{name}:\n{output}")
            self.assertIn(f"{name} OK", output)

    def test_mutations_are_detected(self):
        src = {p.name: p.read_text(encoding="utf-8") for p in JSON_CFG + STORAGE + REGISTRY + SELECTION}
        needles = {
            ("KingConfigDocument.java", ALL_OUTBOUND_KEEP),
            ("KingJsonWriter.java", ESCAPE_QUOTE),
            ("KingJsonParser.java", NUMBER_LINE),
            ("KingEncryptionProvider.java", NONCE_SEEN),
            ("KingStorageMigration.java", MIGRATE_SAVE),
            ("KingSecretRedactor.java", URI_REDACT),
        }
        for fname, needle in needles:
            self.assertEqual(src[fname].count(needle), 1, f"anchor must occur once in {fname}")
        mutants = [
            ("only_first_outbound_kept", "KingConfigDocument.java", "KingConfigDocumentCheck",
             src["KingConfigDocument.java"].replace(ALL_OUTBOUND_KEEP,
                 "            if (index == 0) out.add(new Outbound(index, id, tag, type, proxy, model, issues, cores, json));\n", 1)),
            ("escaped_quote_lost", "KingJsonWriter.java", "KingConfigDocumentCheck",
             src["KingJsonWriter.java"].replace(ESCAPE_QUOTE, "                case '\"': sb.append('\"'); break;\n", 1)),
            ("number_precision_lost", "KingJsonParser.java", "KingConfigDocumentCheck",
             src["KingJsonParser.java"].replace(NUMBER_LINE,
                 "        return new KingJsonNumber(Double.toString(Double.parseDouble(s.substring(start, pos))));\n", 1)),
            ("nonce_reuse_allowed", "KingEncryptionProvider.java", "KingSecureStorageCheck",
             src["KingEncryptionProvider.java"].replace(NONCE_SEEN, "            break;\n", 1)),
            ("plain_deleted_before_verify", "KingStorageMigration.java", "KingSecureStorageCheck",
             src["KingStorageMigration.java"].replace(MIGRATE_SAVE,
                 "            secureDelete(plainRegistry);\n            store.save(text);\n            String back = store.load();\n", 1)),
            ("uri_credentials_not_redacted", "KingSecretRedactor.java", "KingSecureStorageCheck",
             src["KingSecretRedactor.java"].replace(URI_REDACT, "", 1)),
        ]
        for name, fname, check_name, mutated in mutants:
            original = (ANDROID / fname).read_text(encoding="utf-8")
            self.assertNotEqual(mutated, original, f"mutation {name} did not apply")
            code, output = _run(check_name, replaced={fname: mutated})
            self.assertNotEqual(code, 0, f"mutation {name} survived:\n{output}")

    def test_evidence_snapshot_uses_shared_atomic_replacement(self):
        evidence = (ANDROID / "KingEvidenceRepository.java").read_text(encoding="utf-8")
        self.assertIn("KingAtomicFile.replace(tmp, file);", evidence)
        self.assertIn("stream.getFD().sync();", evidence)
        self.assertNotIn('if (file.exists() && !file.delete())', evidence)
        self.assertNotIn("if (!tmp.renameTo(file))", evidence)
        atomic = (ANDROID / "KingAtomicFile.java").read_text(encoding="utf-8")
        self.assertIn("target.renameTo(backup)", atomic)
        self.assertIn("backup.renameTo(target)", atomic)
        self.assertIn("replacement and rollback failed", atomic)
        self.assertIn("recoverBackup(target);", atomic)
        self.assertIn("cannot restore replacement backup", atomic)
        self.assertIn(".bak.recovered.", atomic)
        self.assertIn("cannot preserve stale replacement backup", atomic)
        self.assertNotIn("target.delete()", atomic)

    def test_new_production_code_is_pure_and_safe(self):
        for p in NEW_PRODUCTION:
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("import android.", text, f"{p.name} must not depend on Android types")
            self.assertNotIn("import java.util.Base64", text, f"{p.name} imports Base64 (API 26)")
            self.assertNotIn("java.util.Base64.", text, f"{p.name} calls Base64 (API 26)")
            self.assertNotIn("System.out", text, f"{p.name} must not print")
            self.assertNotIn("Log.", text, f"{p.name} must not log through Android logging")
            self.assertNotIn("java.net.Socket", text, f"{p.name} must not open sockets")
            self.assertNotIn("SecretKeySpec(", text, f"{p.name} must not build a key from literal bytes")

    def test_crypto_is_standard_gcm_with_no_custom_scheme(self):
        text = (ANDROID / "KingEncryptionProvider.java").read_text(encoding="utf-8")
        self.assertIn('Cipher.getInstance("AES/GCM/NoPadding")', text)
        self.assertNotIn("ECB", text)
        self.assertNotIn("DES", text.replace("DESCRIPTION", ""))
        self.assertIn("SecureRandom", text)

    def test_no_test_key_provider_in_production(self):
        for p in ANDROID.glob("*.java"):
            self.assertNotIn("TestOnlyKeyProvider", p.read_text(encoding="utf-8"), f"{p.name} references the test key")

    def test_android_adapter_is_isolated_and_marked(self):
        adapter = ROOT / "android_src_unverified" / "KingAndroidKeystoreProvider.java"
        self.assertTrue(adapter.exists())
        self.assertFalse((ANDROID / "KingAndroidKeystoreProvider.java").exists(),
                         "the unverified adapter must not sit in the compiled source tree")
        self.assertIn("NOT COMPILED", adapter.read_text(encoding="utf-8"))
        self.assertIn("KeyStore.getInstance(ANDROID_KEYSTORE)", adapter.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
