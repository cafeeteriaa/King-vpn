"""Compile and execute the Xray adapter, lifecycle and concurrency harnesses against deterministic stubs."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

STUBS = {
    "android/app/Service.java": "package android.app; public class Service {}\n",
    "org/kingvpn/xray/go/Seq.java": """package org.kingvpn.xray.go;
import android.app.Service;
public final class Seq { public static boolean failNext; public static Service lastContext;
 public static void setContext(Service service) { if (failNext) { failNext=false; throw new UnsatisfiedLinkError("seq init unavailable"); } lastContext=service; } }
""",
    "dev/amirzr/flutter_v2ray_client/v2ray/interfaces/V2rayServicesListener.java": "package dev.amirzr.flutter_v2ray_client.v2ray.interfaces; public interface V2rayServicesListener {}\n",
    "dev/amirzr/flutter_v2ray_client/v2ray/utils/V2rayConfig.java": """package dev.amirzr.flutter_v2ray_client.v2ray.utils;
public class V2rayConfig { public String V2RAY_FULL_JSON_CONFIG, REMARK, CONNECTED_V2RAY_SERVER_ADDRESS, CONNECTED_V2RAY_SERVER_PORT, APPLICATION_NAME, NOTIFICATION_DISCONNECT_BUTTON_NAME; public boolean ENABLE_TRAFFIC_STATICS; }
""",
    # Native controller stub. Start/stop optionally pause (startDelayMs/stopDelayMs) and track the
    # number of native calls in flight, so concurrency tests can detect overlapping native work.
    "dev/amirzr/flutter_v2ray_client/v2ray/core/V2rayCoreManager.java": r"""package dev.amirzr.flutter_v2ray_client.v2ray.core;
import android.app.Service; import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener; import dev.amirzr.flutter_v2ray_client.v2ray.utils.V2rayConfig;
public final class V2rayCoreManager {
 private static final V2rayCoreManager INSTANCE=new V2rayCoreManager(); public static V2rayCoreManager getInstance(){return INSTANCE;}
 public V2rayServicesListener v2rayServicesListener; public int setupCalls,startCalls,lastFd; public V2rayConfig lastConfig;
 public boolean startResult=true,throwOnStart,running,runningThrows,stopThrows,setupThrowsOnce;
 public volatile long startDelayMs, stopDelayMs, queryDelayMs; public volatile int inFlight, maxInFlight, queryCalls;
 private synchronized void enter(){ inFlight++; if(inFlight>maxInFlight) maxInFlight=inFlight; }
 private synchronized void exit(){ inFlight--; }
 private static void pause(long ms){ if(ms>0) try{Thread.sleep(ms);}catch(InterruptedException e){Thread.currentThread().interrupt();} }
 public void setUpListener(Service s){setupCalls++; if(setupThrowsOnce){setupThrowsOnce=false;throw new UnsatisfiedLinkError("controller init failed");} v2rayServicesListener=new V2rayServicesListener(){};}
 public boolean isV2rayCoreRunning(){queryCalls++; enter(); try { pause(queryDelayMs); if(runningThrows) throw new UnsatisfiedLinkError("running bridge missing"); return running; } finally { exit(); }}
 public synchronized boolean startCore(V2rayConfig c,int fd){startCalls++;lastConfig=c;lastFd=fd; enter(); try { pause(startDelayMs);
   if(throwOnStart)throw new UnsatisfiedLinkError("native bridge missing"); running=startResult; return startResult; } finally { exit(); } }
 public volatile int stopCalls;
 public synchronized void stopCore(){ stopCalls++; enter(); try { pause(stopDelayMs); if(stopThrows) throw new UnsatisfiedLinkError("stop bridge missing"); running=false; } finally { exit(); } }
}
""",
}

HARNESSES = ["KingXrayCoreAdapterCheck", "KingXrayConcurrencyCheck", "KingXrayDeadlineCheck", "KingXrayCancellationCheck", "KingXrayLaunchFailureCheck"]


class XrayCoreAdapterJvmTest(unittest.TestCase):
    def test_adapter_lifecycle_concurrency_and_fail_closed_contract(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = []
            for relative, content in STUBS.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                sources.append(str(path))
            sources += [
                str(ROOT / "android_src/KingCoreAdapter.java"),
                str(ROOT / "android_src/KingCoreSession.java"),
                str(ROOT / "android_src/KingJsonNumber.java"),
                str(ROOT / "android_src/KingJsonParser.java"),
                str(ROOT / "android_src/KingXrayConfigPreflight.java"),
                str(ROOT / "android_src/KingCoreLifecycle.java"),
                str(ROOT / "android_src/KingStartBackoff.java"),
                str(ROOT / "android_src/KingDeadlineMath.java"),
                str(ROOT / "android_src/KingXrayCoreAdapter.java"),
                str(ROOT / "tools/java_test/KingXrayCoreAdapterCheck.java"),
                str(ROOT / "tools/java_test/KingXrayConcurrencyCheck.java"),
                str(ROOT / "tools/java_test/KingXrayDeadlineCheck.java"),
                str(ROOT / "tools/java_test/KingXrayCancellationCheck.java"),
                str(ROOT / "tools/java_test/KingXrayLaunchFailureCheck.java"),
            ]
            build = subprocess.run(["javac", "-nowarn", "-d", str(root / "classes"), *sources],
                                   capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            for name in HARNESSES:
                run = subprocess.run(["java", "-cp", str(root / "classes"),
                                      f"com.kingvpn.king_vpn.{name}"],
                                     capture_output=True, text=True, timeout=120)
                self.assertEqual(run.returncode, 0, name + "\n" + run.stdout + run.stderr)
                self.assertIn("assertions passed", run.stdout, name)
