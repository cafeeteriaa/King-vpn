"""Proxy-path cancellation/deadline checks for KingLiveMeasurement."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANDROID_SRC = os.path.join(ROOT, "android_src")
CHECK = os.path.join(ROOT, "tools", "java_test", "KingHttpCancellationCheck.java")
EXCLUDED = {"KingSingBoxCoreAdapter.java"}
ANDROID_MARKERS = ("import android.", "import androidx.", "import io.nekohasekai", "import libbox",
                   "import go.", "import org.kingvpn.xray", "import io.nthlink", "import com.wireguard")


def pure_sources():
    sources = []
    for name in sorted(os.listdir(ANDROID_SRC)):
        if not name.endswith(".java") or name in EXCLUDED:
            continue
        path = os.path.join(ANDROID_SRC, name)
        with open(path, encoding="utf-8") as fh:
            source = fh.read()
        if not any(marker in source for marker in ANDROID_MARKERS):
            sources.append(path)
    return sources


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK not available")
class HttpCancellationJavaCheck(unittest.TestCase):
    def test_https_uses_system_trust_and_hostname_verification(self):
        with open(os.path.join(ANDROID_SRC, "KingLiveMeasurement.java"), encoding="utf-8") as fh:
            source = fh.read()
        self.assertIn('setEndpointIdentificationAlgorithm("HTTPS")', source)
        self.assertIn("SSLSocketFactory.getDefault()", source)
        self.assertIn('"CONNECT " + authority', source)
        self.assertNotIn("import java.net.HttpURLConnection", source)

    def test_proxy_cancellation_and_deadline_interrupt_blocked_reads(self):
        with tempfile.TemporaryDirectory() as out:
            build = subprocess.run([shutil.which("javac"), "-encoding", "UTF-8", "-Xlint:none", "-d", out,
                                    *pure_sources(), CHECK], capture_output=True, text=True, timeout=240)
            self.assertEqual(build.returncode, 0, build.stderr[-5000:])
            run = subprocess.run([shutil.which("java"), "-cp", out,
                                  "com.kingvpn.king_vpn.KingHttpCancellationCheck"],
                                 capture_output=True, text=True, timeout=20)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("OK KingHttpCancellationCheck 11 checks", run.stdout)


if __name__ == "__main__":
    unittest.main()
