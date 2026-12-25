package com.kingvpn.king_vpn;

import android.app.Service;
import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.TimeUnit;

/**
 * Deadline, stale-result, pending-call, backoff and state-query checks for KingXrayCoreAdapter.
 * The backoff clock is frozen and controlled by the harness, so decisions are deterministic.
 * The native stub pauses for fixed durations; deadlines are chosen with wide margins.
 */
public final class KingXrayDeadlineCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static final KingCoreSession SESSION =
            new KingCoreSession("xray", "{\"outbounds\":[]}", "test", "example.org", "443");

    private static boolean waitFor(java.util.function.BooleanSupplier condition, long timeoutMs) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (System.nanoTime() < end) {
            if (condition.getAsBoolean()) return true;
            Thread.sleep(10);
        }
        return condition.getAsBoolean();
    }

    public static void main(String[] args) throws Exception {
        // J. Backoff policy (pure logic, injected time)
        KingStartBackoff b = new KingStartBackoff();
        check(b.allowedAt(0), "no failures: allowed");
        b.recordFailure(0L, "first");
        check(b.retryAfterMs(0L) == 1_000L, "first failure delays 1 s");
        check(!b.allowedAt(999L) && b.allowedAt(1_000L), "delay boundary is exact");
        b.recordFailure(1_000L, "second");
        check(b.retryAfterMs(1_000L) == 2_000L, "second failure doubles the delay");
        for (int i = 0; i < 20; i++) b.recordFailure(0L, "more");
        check(b.retryAfterMs(0L) == KingStartBackoff.MAX_MS, "delay is capped at MAX_MS");
        check("more".equals(b.lastReason()), "last failure reason is kept for diagnostics");
        b.recordSuccess();
        check(b.allowedAt(0L) && b.failures() == 0 && b.lastReason().isEmpty(), "success resets backoff");

        V2rayCoreManager m = V2rayCoreManager.getInstance();
        Service service = new Service();
        V2rayServicesListener listener = new V2rayServicesListener() {};
        AtomicLong now = new AtomicLong(1_000_000L);
        KingXrayCoreAdapter a = new KingXrayCoreAdapter(service, listener, now::get, 150L, 150L, 150L);
        m.stopThrows = false; m.throwOnStart = false; m.runningThrows = false; m.startResult = true;
        m.running = false; m.startDelayMs = 0; m.stopDelayMs = 0; m.queryDelayMs = 0;
        a.wireOnce();

        // B. Start deadline: timeout is UNCERTAIN, not a verified stop, and it is a recorded failure.
        m.startDelayMs = 600;
        int callsBefore = m.startCalls;
        check(!a.start(SESSION, 17), "start past its deadline is refused");
        check("UNCERTAIN".equals(a.lifecycleState()), "start deadline leaves UNCERTAIN (not STOPPED or FAILED)");
        check(a.diagnostic().contains("deadline"), "start deadline diagnosed");
        check(a.restartFailures() == 1, "start deadline recorded as a restart failure");
        check(((Long) a.runtimeSnapshot().get("startTimeouts")) == 1L, "start timeout counter records exactly one deadline");
        check(m.startCalls == callsBefore + 1, "exactly one native start issued");

        // C. The timed-out native call is still pending: no second native start may be issued.
        check(a.pendingNativeOps() == 1, "timed-out native start is still counted as pending");
        check(!a.start(SESSION, 17), "start refused while an earlier native call is pending");
        check(a.diagnostic().contains("still pending"), "pending refusal diagnosed");
        check(m.startCalls == callsBefore + 1, "refused start never reached the native manager");

        // D. Stale result: the late native start completes, but its outcome must not change state.
        check(waitFor(() -> a.pendingNativeOps() == 0, 5_000L), "late native start returned");
        check(m.running, "late native start did complete in the native layer");
        check("UNCERTAIN".equals(a.lifecycleState()), "late success does not overwrite UNCERTAIN");

        // E. A late-running core is never adopted without fresh evidence: refused, state unchanged.
        check(!a.start(SESSION, 17), "start refused while late core runs and backoff holds");
        check("UNCERTAIN".equals(a.lifecycleState()), "refusal keeps UNCERTAIN");

        // F. Stop deadline: returns normally, state UNCERTAIN, native still reported running.
        m.startDelayMs = 0; m.stopDelayMs = 600;
        a.stop();
        check("UNCERTAIN".equals(a.lifecycleState()), "stop deadline leaves UNCERTAIN");
        check(a.diagnostic().contains("stop deadline"), "stop deadline diagnosed");
        check(((Long) a.runtimeSnapshot().get("stopTimeouts")) == 1L, "stop timeout counter records exactly one deadline");
        boolean queryRefused = false;
        try { a.isRunning(); } catch (IllegalStateException expected) { queryRefused = true; }
        check(queryRefused, "state query during the in-flight stop is refused (unknown, not stopped)");

        // G. The late stop completes; its completion alone does not clear UNCERTAIN.
        check(waitFor(() -> a.pendingNativeOps() == 0, 5_000L), "late native stop returned");
        check(!m.running, "late native stop did complete in the native layer");
        check("UNCERTAIN".equals(a.lifecycleState()), "late stop completion does not clear UNCERTAIN by itself");
        m.stopDelayMs = 0;

        // H. Backoff window passes and fresh evidence confirms stopped: start proceeds and resets backoff.
        now.addAndGet(120_000L);
        check(a.start(SESSION, 17), "start proceeds after backoff window and fresh stopped evidence");
        check("RUNNING".equals(a.lifecycleState()), "RUNNING after recovery");
        check(a.restartFailures() == 0, "confirmed success resets restart failures");
        a.stop();
        check("STOPPED".equals(a.lifecycleState()), "normal stop is STOPPED");

        // I. State query deadline: unknown state throws (fail-closed); it is never reported as stopped.
        m.queryDelayMs = 600;
        boolean threw = false;
        try { a.isRunning(); } catch (IllegalStateException expected) { threw = true; }
        check(threw, "query past its deadline throws instead of returning false");
        check(a.diagnostic().contains("deadline"), "query deadline diagnosed");
        check(((Long) a.runtimeSnapshot().get("queryTimeouts")) == 1L, "query timeout counter records exactly one deadline");
        check("STOPPED".equals(a.lifecycleState()), "query timeout does not change lifecycle");
        check(waitFor(() -> a.pendingNativeOps() == 0, 5_000L), "timed-out query returned");
        m.queryDelayMs = 0;
        check(!a.isRunning(), "normal query after recovery reports stopped");

        System.out.println("KingXrayDeadlineCheck: " + checks + " assertions passed");
    }
}
