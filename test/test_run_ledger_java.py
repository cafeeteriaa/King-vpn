"""Run-ledger lifecycle checks, including expiry observed without completion and wall-clock rollback.

Pure-Java contract test; skipped with an explicit reason when a JDK is unavailable.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANDROID_SRC = os.path.join(ROOT, "android_src")
CHECK = os.path.join(ROOT, "tools", "java_test", "KingRunLedgerCheck.java")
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
            source = fh.read()
        if not any(marker in source for marker in ANDROID_MARKERS):
            out.append(path)
    return out


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK not available")
class RunLedgerJavaCheck(unittest.TestCase):
    def _run_check(self, name):
        check = os.path.join(ROOT, "tools", "java_test", name + ".java")
        with tempfile.TemporaryDirectory() as out:
            build = subprocess.run(
                [shutil.which("javac"), "-encoding", "UTF-8", "-Xlint:none", "-d", out,
                 *pure_sources(), check],
                capture_output=True, text=True, timeout=240,
            )
            self.assertEqual(build.returncode, 0, build.stderr[-4000:])
            run = subprocess.run(
                [shutil.which("java"), "-cp", out, "com.kingvpn.king_vpn." + name],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("OK " + name, run.stdout)

    def test_run_identity_uniqueness_and_exhaustion_contract(self):
        self._run_check("KingRunIdsCheck")

    def test_run_ledger_lifecycle_and_expiry_contract(self):
        self._run_check("KingRunLedgerCheck")

    def test_shadow_run_owner_cancels_replaced_and_failed_runs(self):
        self._run_check("KingShadowRunOwnerCheck")

    def test_run_measurement_commits_with_end_timestamp(self):
        self._run_check("KingRunMeasurementCheck")


if __name__ == "__main__":
    unittest.main()
