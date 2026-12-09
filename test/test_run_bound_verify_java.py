"""KingRunBoundVerifyCheck: run-bound verification through the owner, compiled and executed with javac.

Evidence from an earlier run must never confirm a new run, and a stored VERIFIED state is not reused for it.
Skipped (with a reason) when no JDK is present; the check is pure Java and needs no Android SDK.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANDROID_SRC = os.path.join(ROOT, "android_src")
CHECK = os.path.join(ROOT, "tools", "java_test", "KingRunBoundVerifyCheck.java")

ANDROID_MARKERS = (
    "import android.", "import androidx.", "import io.nekohasekai", "import libbox",
    "import go.", "import org.kingvpn.xray", "import io.nthlink", "import com.wireguard",
)
EXCLUDED = {"KingSingBoxCoreAdapter.java"}


def pure_sources():
    out = []
    for name in sorted(os.listdir(ANDROID_SRC)):
        if not name.endswith(".java") or name in EXCLUDED:
            continue
        path = os.path.join(ANDROID_SRC, name)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if any(marker in text for marker in ANDROID_MARKERS):
            continue
        out.append(path)
    return out


@unittest.skipUnless(shutil.which("java") and os.path.exists(CHECK), "JDK or check source not available")
class RunBoundVerifyJavaCheck(unittest.TestCase):
    def test_run_bound_verification_contract_passes(self):
        java = shutil.which("java")
        with tempfile.TemporaryDirectory() as out:
            build = subprocess.run(
                [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:none", "-d", out,
                 *pure_sources(), CHECK],
                capture_output=True, text=True, timeout=240,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run(
                [java, "-cp", out, "com.kingvpn.king_vpn.KingRunBoundVerifyCheck"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("OK KingRunBoundVerifyCheck", run.stdout)


if __name__ == "__main__":
    unittest.main()
