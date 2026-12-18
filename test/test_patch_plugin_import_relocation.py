import ast
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "patch_plugin.py"


def load_relocator():
    tree = ast.parse(PATCHER.read_text(encoding="utf-8"), filename=str(PATCHER))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "relocate_xray_java_imports"
    )
    isolated = ast.Module(body=[function], type_ignores=[])
    namespace = {"Path": Path, "RuntimeError": RuntimeError}
    exec(compile(isolated, str(PATCHER), "exec"), namespace)
    return namespace["relocate_xray_java_imports"]


class XrayPluginImportRelocationTests(unittest.TestCase):
    def setUp(self):
        self.relocate = load_relocator()
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write_java(self, name, imports):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(imports, encoding="utf-8")
        return path

    def test_accepts_already_relocated_upstream_sources(self):
        path = self.write_java(
            "Core.java",
            "".join(
                f"import org.kingvpn.xray.libv2ray.Type{i};\n"
                for i in range(5)
            ),
        )
        before = path.read_text(encoding="utf-8")
        legacy, total = self.relocate(self.root)
        self.assertEqual((legacy, total), (0, 5))
        self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_relocates_legacy_imports(self):
        path = self.write_java(
            "Core.java",
            "".join(f"import libv2ray.Type{i};\n" for i in range(5)),
        )
        legacy, total = self.relocate(self.root)
        self.assertEqual((legacy, total), (5, 5))
        self.assertNotIn("import libv2ray.", path.read_text(encoding="utf-8"))
        self.assertEqual(
            path.read_text(encoding="utf-8").count(
                "import org.kingvpn.xray.libv2ray."
            ),
            5,
        )

    def test_mixed_imports_are_relocated_and_idempotent(self):
        path = self.write_java(
            "Core.java",
            "import libv2ray.Legacy;\n"
            + "".join(
                f"import org.kingvpn.xray.libv2ray.Type{i};\n"
                for i in range(4)
            ),
        )
        self.assertEqual(self.relocate(self.root), (1, 5))
        after_first = path.read_text(encoding="utf-8")
        self.assertEqual(self.relocate(self.root), (0, 5))
        self.assertEqual(path.read_text(encoding="utf-8"), after_first)

    def test_scans_nested_java_sources_across_multiple_files(self):
        self.write_java(
            "src/main/java/Core.java",
            "".join(f"import libv2ray.Core{i};\\n" for i in range(3)),
        )
        self.write_java(
            "src/main/java/internal/Controller.java",
            "".join(f"import libv2ray.Controller{i};\\n" for i in range(2)),
        )
        self.assertEqual(self.relocate(self.root), (5, 5))
        for path in self.root.rglob("*.java"):
            source = path.read_text(encoding="utf-8")
            self.assertNotIn("import libv2ray.", source)
            self.assertEqual(source.count("import org.kingvpn.xray.libv2ray."), 3 if path.name == "Core.java" else 2)

    def test_preserves_crlf_line_endings_when_relocating(self):
        path = self.root / "src" / "Core.java"
        path.parent.mkdir(parents=True, exist_ok=True)
        original = b"".join(
            f"import libv2ray.Type{i};\\r\\n".encode("ascii")
            for i in range(5)
        )
        path.write_bytes(original)

        self.assertEqual(self.relocate(self.root), (5, 5))
        expected = b"".join(
            f"import org.kingvpn.xray.libv2ray.Type{i};\\r\\n".encode("ascii")
            for i in range(5)
        )
        self.assertEqual(path.read_bytes(), expected)

    def test_rejects_insufficient_imports(self):
        self.write_java(
            "Core.java",
            "import org.kingvpn.xray.libv2ray.OnlyOne;\n",
        )
        with self.assertRaisesRegex(RuntimeError, "at least five"):
            self.relocate(self.root)


if __name__ == "__main__":
    unittest.main()
