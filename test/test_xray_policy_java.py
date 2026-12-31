"""Compile and run KingXrayPolicyCheck: dedicated tests for the Session 008 owner-pending policies."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import test_xray_core_adapter_java as base

ROOT = base.ROOT
HARNESS = "KingXrayPolicyCheck"


class XrayPolicyJvmTest(unittest.TestCase):
    def test_owner_pending_policies_behave_as_recorded(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = []
            for relative, content in base.STUBS.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                sources.append(str(path))
            sources += [
                str(ROOT / "android_src/KingCoreAdapter.java"),
                str(ROOT / "android_src/KingCoreSession.java"),
                str(ROOT / "android_src/KingCoreLifecycle.java"),
                str(ROOT / "android_src/KingStartBackoff.java"),
                str(ROOT / "android_src/KingDeadlineMath.java"),
                str(ROOT / "android_src/KingJsonNumber.java"),
                str(ROOT / "android_src/KingJsonParser.java"),
                str(ROOT / "android_src/KingXrayConfigPreflight.java"),
                str(ROOT / "android_src/KingXrayCoreAdapter.java"),
                str(ROOT / f"tools/java_test/{HARNESS}.java"),
            ]
            build = subprocess.run(["javac", "-nowarn", "-d", str(root / "classes"), *sources],
                                   capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(["java", "-cp", str(root / "classes"),
                                  f"com.kingvpn.king_vpn.{HARNESS}"],
                                 capture_output=True, text=True, timeout=120)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("assertions passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
