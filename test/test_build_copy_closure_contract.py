"""Session 32 contract: every Java class that KingVpnService depends on, directly or transitively, must be copied
into the Android host by prepare_android.py. The build copies an explicit list, so a missing entry only shows up
as a compile error in CI. This test makes that failure visible in the Python step that runs before the build."""
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ANDROID_SRC = os.path.join(ROOT, "android_src")


def _strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _copied_java(prepare_text):
    return set(re.findall(r"shutil\.copy\('android_src/(\w+)\.java'", prepare_text))


def _closure(roots):
    java = {f[:-5] for f in os.listdir(ANDROID_SRC) if f.endswith(".java")}
    seen, todo = set(), list(roots)
    while todo:
        name = todo.pop()
        if name in seen or name not in java:
            continue
        seen.add(name)
        with open(os.path.join(ANDROID_SRC, name + ".java"), encoding="utf-8") as fh:
            text = _strip_comments(fh.read())
        for other in java:
            if other != name and re.search(r"\b" + other + r"\b", text):
                todo.append(other)
    return seen


class BuildCopyClosureContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "prepare_android.py"), encoding="utf-8") as fh:
            cls.prepare = fh.read()

    def test_every_class_reachable_from_the_service_is_copied(self):
        needed = _closure({"KingVpnService"} | _copied_java(self.prepare))
        missing = sorted(needed - _copied_java(self.prepare))
        self.assertEqual(missing, [], "prepare_android.py does not copy: " + ", ".join(missing))

    def test_the_service_itself_is_copied(self):
        self.assertIn("shutil.copy('android_src/KingVpnService.java', ja)", self.prepare)

    def test_process_telemetry_dependency_is_copied(self):
        self.assertIn("shutil.copy('android_src/KingProcessTelemetry.java', ja)", self.prepare)

    def test_encrypted_xray_registry_dependency_closure_is_copied(self):
        for name in (
            "KingKeyProvider",
            "KingSecureRegistryStore",
            "KingEncryptionProvider",
            "KingEncryptedConfigStore",
            "KingStorageMigration",
            "KingStorageException",
            "KingAndroidKeystoreProvider",
        ):
            self.assertIn("shutil.copy('android_src/" + name + ".java', ja)", self.prepare)


if __name__ == "__main__":
    unittest.main()
