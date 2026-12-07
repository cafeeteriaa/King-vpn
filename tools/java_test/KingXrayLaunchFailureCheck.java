package com.kingvpn.king_vpn;

import android.app.Service;
import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Regression check: a native worker that cannot be created must not leave the adapter stuck.
 * When Thread.start fails, the native start never ran, so the lifecycle must leave STARTING
 * (to FAILED, since no native runtime exists) and a later start must be allowed once backoff clears.
 * The stop path must also remain usable afterwards.
 */
public final class KingXrayLaunchFailureCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static final KingCoreSession SESSION =
            new KingCoreSession("xray", "{\"outbounds\":[]}", "test", "example.org", "443");

    /** Lifecycle exposes canReleaseTun() only through the lifecycle object; the adapter exposes state text. */
    private static boolean canRelease(KingXrayCoreAdapter a) {
        String s = a.lifecycleState();
        return "IDLE".equals(s) || "STOPPED".equals(s) || "FAILED".equals(s);
    }

    public static void main(String[] args) throws Exception {
        V2rayCoreManager m = V2rayCoreManager.getInstance();
        Service service = new Service();
        V2rayServicesListener listener = new V2rayServicesListener() {};
        AtomicLong now = new AtomicLong(1_000_000L);
        final String[] failWorkerName = {"king-xray-start"};
        KingXrayCoreAdapter.WorkerStarter starter = new KingXrayCoreAdapter.WorkerStarter() {
            @Override public void start(Thread worker) {
                if (worker.getName().equals(failWorkerName[0])) {
                    failWorkerName[0] = null;
                    throw new OutOfMemoryError("unable to create native thread (test injection)");
                }
                worker.start();
            }
        };
        KingXrayCoreAdapter a = new KingXrayCoreAdapter(
                service, listener, now::get, 500L, 500L, 500L, starter);
        m.stopThrows = false; m.throwOnStart = false; m.runningThrows = false; m.startResult = true;
        m.running = false; m.startDelayMs = 0; m.stopDelayMs = 0; m.queryDelayMs = 0;
        m.startCalls = 0; m.stopCalls = 0;
        check(a.wireOnce(), "wireOnce succeeds with stubs");

        // 1. Worker creation fails before the native start can run.
        boolean refused = !a.start(SESSION, 17);
        check(refused, "start with a failed worker must be refused, not thrown");
        check(m.startCalls == 0, "native startCore must never have run");
        check(!"STARTING".equals(a.lifecycleState()), "lifecycle must not stay STARTING after a failed launch");
        check("FAILED".equals(a.lifecycleState()), "no native runtime exists, so the state is FAILED (verified stopped)");
        check(a.diagnostic().contains("could not start native worker"), "diagnostic names the launch failure");
        check(a.restartFailures() == 1, "the launch failure is recorded as a restart failure");

        // 2. Backoff defers the next automatic start; time moves past it.
        check(!a.start(SESSION, 17), "start inside backoff window is deferred");
        now.addAndGet(60_000L);

        // 3. A later start succeeds: the adapter is not wedged.
        check(a.start(SESSION, 17), "start after backoff must succeed");
        check("RUNNING".equals(a.lifecycleState()), "successful start reaches RUNNING");
        check(m.startCalls == 1, "exactly one native start ran");

        // 4. Stop still works after the failure path.
        a.stop();
        check("STOPPED".equals(a.lifecycleState()), "stop after recovery reaches STOPPED");
        check(m.stopCalls >= 1, "native stop was issued");

        // 5. Stop-side worker creation fails: stop must not throw, must not leave STOPPING
        //    (which would retain the TUN forever), and the native runtime is not verified stopped.
        check(a.start(SESSION, 17), "start before stop-side failure must succeed");
        check("RUNNING".equals(a.lifecycleState()), "running before stop-side failure");
        failWorkerName[0] = "king-xray-stop";
        a.stop();
        check(!"STOPPING".equals(a.lifecycleState()), "stop launch failure must not leave STOPPING");
        check("UNCERTAIN".equals(a.lifecycleState()), "unverified native stop is UNCERTAIN, so the TUN is retained");
        check(!canRelease(a), "TUN must not be released while the stop is unverified");

        // 6. A later stop verifies the native stop and recovers to STOPPED.
        a.stop();
        check("STOPPED".equals(a.lifecycleState()), "retry stop with fresh evidence reaches STOPPED");

        System.out.println("KingXrayLaunchFailureCheck: " + checks + " assertions passed");
    }
}
