import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools.gomobile_aar import dedupe_shared_runtime_classes


def make_aar(path: Path, classes: dict[str, bytes], jni_files: dict[str, bytes] | None = None) -> None:
    jar_bytes = io.BytesIO()
    with zipfile.ZipFile(jar_bytes, "w") as jar:
        for name, data in classes.items():
            jar.writestr(name, data)
    with zipfile.ZipFile(path, "w") as aar:
        aar.writestr("AndroidManifest.xml", b"<manifest />")
        aar.writestr("classes.jar", jar_bytes.getvalue())
        for name, data in (jni_files or {}).items():
            aar.writestr(name, data)


def jar_classes(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path, "r") as aar:
        data = aar.read("classes.jar")
    with zipfile.ZipFile(io.BytesIO(data), "r") as jar:
        return {name: jar.read(name) for name in jar.namelist() if name.endswith(".class")}


class GomobileAarDedupeTests(unittest.TestCase):
    def test_removes_only_identical_go_runtime_classes_from_libbox(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shared = b"identical gomobile bridge"
            make_aar(root / "libv2ray.aar", {
                "go/Seq.class": shared,
                "go/Universe.class": b"universe",
                "xray/Core.class": b"xray",
            }, {"jni/arm64-v8a/libgojni.so": b"shared-jni"})
            make_aar(root / "libbox.aar", {
                "go/Seq.class": shared,
                "go/Universe.class": b"universe",
                "libbox/Core.class": b"libbox",
            }, {"jni/arm64-v8a/libgojni.so": b"shared-jni"})
            removed = dedupe_shared_runtime_classes(root / "libbox.aar", root / "libv2ray.aar")
            self.assertEqual(removed, 2)
            classes = jar_classes(root / "libbox.aar")
            self.assertNotIn("go/Seq.class", classes)
            self.assertNotIn("go/Universe.class", classes)
            self.assertEqual(classes["libbox/Core.class"], b"libbox")
            with zipfile.ZipFile(root / "libbox.aar", "r") as aar:
                self.assertNotIn("jni/arm64-v8a/libgojni.so", aar.namelist())
            with zipfile.ZipFile(root / "libv2ray.aar", "r") as aar:
                self.assertIn("jni/arm64-v8a/libgojni.so", aar.namelist())
            self.assertIn("go/Seq.class", jar_classes(root / "libv2ray.aar"))

    def test_refuses_different_go_runtime_classes_without_mutating_libbox(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_aar(root / "libv2ray.aar", {"go/Seq.class": b"xray-runtime"})
            make_aar(root / "libbox.aar", {
                "go/Seq.class": b"libbox-runtime",
                "libbox/Core.class": b"libbox",
            })
            before = (root / "libbox.aar").read_bytes()
            with self.assertRaisesRegex(RuntimeError, "go.\\* classes differ"):
                dedupe_shared_runtime_classes(root / "libbox.aar", root / "libv2ray.aar")
            self.assertEqual((root / "libbox.aar").read_bytes(), before)


    def test_refuses_different_shared_jni_libraries_without_mutating_libbox(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_aar(root / "libv2ray.aar", {}, {"jni/arm64-v8a/libgojni.so": b"xray-jni"})
            make_aar(root / "libbox.aar", {"libbox/Core.class": b"libbox"},
                     {"jni/arm64-v8a/libgojni.so": b"libbox-jni"})
            before = (root / "libbox.aar").read_bytes()
            with self.assertRaisesRegex(RuntimeError, "Shared gomobile JNI libraries differ"):
                dedupe_shared_runtime_classes(root / "libbox.aar", root / "libv2ray.aar")
            self.assertEqual((root / "libbox.aar").read_bytes(), before)

    def test_refuses_non_go_duplicate_classes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_aar(root / "libv2ray.aar", {"shared/Thing.class": b"same"})
            make_aar(root / "libbox.aar", {"shared/Thing.class": b"same"})
            with self.assertRaisesRegex(RuntimeError, "Non-gomobile duplicate"):
                dedupe_shared_runtime_classes(root / "libbox.aar", root / "libv2ray.aar")


if __name__ == "__main__":
    unittest.main()
