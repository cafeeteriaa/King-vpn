import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "tools" / "patch_gomobile_xray_package.py"

class GomobileXrayPackagePatchTests(unittest.TestCase):
    def _fixture(self, root: Path) -> None:
        files = {
            "bind/genjava.go": 'import go.Seq;\nfunc JavaPkgName(pkgPrefix string, pkg *types.Package) string {\n\tif pkg == nil {\n\t\treturn "go"\n\t}\n}\n',
            "bind/java/Seq.java": "package go;\nimport go.Universe;\n",
            "bind/java/seq_android.c.support": 'Java_go_Seq_init\nJava_go_Seq_destroyRef\nJava_go_Seq_incGoRef\n"Lgo/Seq$Ref;"\n" Lgo/Seq$GoObject;"\nFindClass(env, "go/Seq$Ref")\n',
            "bind/java/seq_android.h": 'LOG_INFO("go/Seq");\n',
            "bind/java/context_android.c": 'Java_go_Seq_setContext(JNIEnv* env, jclass clazz, jobject ctx) {\n    setContext(vm, ctx);\n}\n',
        }
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def test_relocates_java_runtime_package_and_jni_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            subprocess.run([sys.executable, str(PATCHER), str(root)], check=True)
            gen = (root / "bind/genjava.go").read_text(encoding="utf-8")
            seq = (root / "bind/java/Seq.java").read_text(encoding="utf-8")
            native = (root / "bind/java/seq_android.c.support").read_text(encoding="utf-8")
            self.assertIn("import org.kingvpn.xray.go.Seq;", gen)
            self.assertIn('return pkgPrefix + ".go"', gen)
            self.assertIn("package org.kingvpn.xray.go;", seq)
            self.assertIn("import org.kingvpn.xray.go.Universe;", seq)
            self.assertIn("Java_org_kingvpn_xray_go_Seq_init", native)
            context_native = (root / "bind/java/context_android.c").read_text(encoding="utf-8")
            self.assertIn("Java_org_kingvpn_xray_go_Seq_setContext", context_native)
            self.assertNotIn("Java_go_Seq_", context_native)
            self.assertIn("Lorg/kingvpn/xray/go/Seq$Ref;", native)
            self.assertIn('FindClass(env, "org/kingvpn/xray/go/Seq$Ref")', native)
            self.assertNotIn("Java_go_Seq_", native)
            self.assertNotIn("go/Seq", native.replace("org/kingvpn/xray/go/Seq", ""))

    def test_preserves_crlf_line_endings_across_all_patched_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            for path in root.rglob("*"):
                if path.is_file():
                    original = path.read_bytes().replace(b"\n", b"\r\n")
                    path.write_bytes(original)

            subprocess.run([sys.executable, str(PATCHER), str(root)], check=True)

            expected = {
                "bind/genjava.go": b"import org.kingvpn.xray.go.Seq;",
                "bind/java/Seq.java": b"package org.kingvpn.xray.go;",
                "bind/java/seq_android.c.support": b"Java_org_kingvpn_xray_go_Seq_init",
                "bind/java/seq_android.h": b"org/kingvpn/xray/go/Seq",
                "bind/java/context_android.c": b"Java_org_kingvpn_xray_go_Seq_setContext",
            }
            for relative, token in expected.items():
                data = (root / relative).read_bytes()
                self.assertIn(token, data)
                self.assertNotIn(b"\n", data.replace(b"\r\n", b""))

    def test_native_build_script_has_one_pinned_build_pipeline(self):
        script = (ROOT / "tools" / "build_xray_android.sh").read_text(encoding="utf-8")
        self.assertEqual(script.count("git clone --depth 1 --branch"), 1)
        self.assertEqual(script.count("patch_gomobile_xray_package.py"), 1)
        self.assertEqual(script.count("gomobile bind -v"), 1)
        self.assertEqual(script.count("xray-build-provenance.json"), 1)
        self.assertEqual(script.count('sha256sum "${OUT}/libv2ray.aar"'), 1)

    def test_patch_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            subprocess.run([sys.executable, str(PATCHER), str(root)], check=True)
            subprocess.run([sys.executable, str(PATCHER), str(root)], check=True)
            self.assertIn("package org.kingvpn.xray.go;", (root / "bind/java/Seq.java").read_text())

    def test_fails_closed_when_pinned_gomobile_source_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            path = root / "bind/genjava.go"
            path.write_text("package bind\n", encoding="utf-8")
            result = subprocess.run([sys.executable, str(PATCHER), str(root)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("expected exactly one anchor", result.stderr)

if __name__ == "__main__":
    unittest.main()
