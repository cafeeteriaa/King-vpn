package com.kingvpn.king_vpn;

import android.app.Service;
import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cancellation, single-owner and bounded-worker checks for KingXrayCoreAdapter.
 * Each scenario uses real threads, latches for release, a deadline for every join, and
 * asserts final invariants plus the intermediate state that proves non-blocking cancellation.
 */
public final class KingXrayCancellationCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static final KingCoreSession SESSION =
            new KingCoreSession("xray", "{\"outbounds\":[]}", "test", "example.org", "443");

    private static void reset(V2rayCoreManager m) {
        m.stopThrows = false; m.throwOnStart = false; m.runningThrows = false; m.startResult = true;
        m.running = false; m.startDelayMs = 0; m.stopDelayMs = 0; m.queryDelayMs = 0;
        m.stopCalls = 0; m.maxInFlight = 0; m.inFlight = 0;
    }

    private static void joinOrFail(Thread t, String what) throws InterruptedException {
        t.join(15_000L);
        check(!t.isAlive(), what + " still blocked after 15 s: possible deadlock");
    }

    public static void main(String[] args) throws Exception {
        V2rayCoreManager m = V2rayCoreManager.getInstance();
        Service service = new Service();
        V2rayServicesListener listener = new V2rayServicesListener() {};
        AtomicLong now = new AtomicLong(1_000_000L);
        KingXrayCoreAdapter.Clock clock = now::get;

        // C1. Cancellation is recorded immediately while the native start is still running.
        reset(m);
        m.startDelayMs = 600;
        KingXrayCoreAdapter a = new KingXrayCoreAdapter(service, listener, clock, 3_000L, 3_000L, 2_000L);
        a.wireOnce();
        final boolean[] startResult = new boolean[1];
        Thread startThread = new Thread(() -> startResult[0] = a.start(SESSION, 17));
        startThread.start();
        Thread.sleep(100L);
        check("STARTING".equals(a.lifecycleState()), "start is in flight before the stop request");
        final long[] stopReturnedAt = new long[1];
        Thread stopThread = new Thread(() -> { a.stop(); stopReturnedAt[0] = System.nanoTime(); });
        long stopRequestedAt = System.nanoTime();
        stopThread.start();
        Thread.sleep(150L);
        check("STOPPING".equals(a.lifecycleState()), "cancellation recorded as STOPPING while native start still runs");
        check(a.pendingNativeOps() >= 1, "native start still pending at the moment of cancellation");
        check(stopThread.isAlive(), "stop waits for the native call to really finish (no early verified stop)");
        check(!m.running || m.startCalls == 1, "native start issued exactly once");
        joinOrFail(startThread, "start");
        joinOrFail(stopThread, "stop");
        check(!startResult[0], "cancelled start never reports success to its caller");
        check("STOPPED".equals(a.lifecycleState()), "final state STOPPED after the verified stop");
        check(!m.running, "native stopped after the cancelled start completed");
        check(m.stopCalls == 1, "exactly one native stop issued (got " + m.stopCalls + ")");
        check(stopReturnedAt[0] - stopRequestedAt >= 300_000_000L, "stop returned only after the native start finished");

        // C2. Several concurrent stops: one native stop, all return, final state STOPPED.
        reset(m);
        m.startDelayMs = 400;
        KingXrayCoreAdapter b = new KingXrayCoreAdapter(service, listener, clock, 3_000L, 3_000L, 2_000L);
        b.wireOnce();
        Thread startB = new Thread(() -> b.start(SESSION, 17));
        startB.start();
        Thread.sleep(80L);
        CountDownLatch go = new CountDownLatch(1);
        List<Thread> stops = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            Thread t = new Thread(() -> {
                try { go.await(); } catch (InterruptedException e) { return; }
                b.stop();
            });
            stops.add(t); t.start();
        }
        go.countDown();
        joinOrFail(startB, "start B");
        for (Thread t : stops) joinOrFail(t, "concurrent stop");
        check("STOPPED".equals(b.lifecycleState()), "concurrent stops end STOPPED (got " + b.lifecycleState() + ")");
        check(m.stopCalls == 1, "concurrent stops issue exactly one native stop (got " + m.stopCalls + ")");
        check(!m.running, "native stopped after concurrent stops");

        // C3. A start arriving while cancellation is in progress is refused; after it completes, a new start works.
        reset(m);
        m.startDelayMs = 500;
        KingXrayCoreAdapter c = new KingXrayCoreAdapter(service, listener, clock, 3_000L, 3_000L, 2_000L);
        c.wireOnce();
        Thread startC = new Thread(() -> c.start(SESSION, 17));
        startC.start();
        Thread.sleep(80L);
        Thread stopC = new Thread(() -> c.stop());
        stopC.start();
        Thread.sleep(80L);
        check("STOPPING".equals(c.lifecycleState()), "cancellation in progress");
        check(!c.start(SESSION, 17), "start refused while cancellation is in progress");
        check(c.diagnostic().contains("busy") || c.diagnostic().contains("in progress"), "refusal diagnosed as busy");
        joinOrFail(startC, "start C");
        joinOrFail(stopC, "stop C");
        check("STOPPED".equals(c.lifecycleState()), "cancelled sequence ends STOPPED");
        m.startDelayMs = 0;
        check(c.start(SESSION, 17), "new start succeeds after the cancelled attempt fully ended");
        check("RUNNING".equals(c.lifecycleState()), "RUNNING after the new start");
        c.stop();
        check("STOPPED".equals(c.lifecycleState()), "clean stop after the new start");

        // C4. A state query while a native start is in flight is refused, not issued (no overlapping native work).
        reset(m);
        m.startDelayMs = 400;
        KingXrayCoreAdapter d = new KingXrayCoreAdapter(service, listener, clock, 3_000L, 3_000L, 2_000L);
        d.wireOnce();
        Thread startD = new Thread(() -> d.start(SESSION, 17));
        startD.start();
        Thread.sleep(80L);
        int workersBefore = d.workersStarted();
        boolean refused = false;
        try { d.isRunning(); } catch (IllegalStateException expected) { refused = true; }
        check(refused, "state query during an in-flight start is refused");
        check(d.workersStarted() == workersBefore, "refused query spawned no native worker");
        joinOrFail(startD, "start D");

        // C5. Coalesced queries: many concurrent readers share one native query worker.
        reset(m);
        m.queryDelayMs = 800;
        KingXrayCoreAdapter e = new KingXrayCoreAdapter(service, listener, clock, 3_000L, 3_000L, 3_000L);
        e.wireOnce();
        int workersBeforeQ = e.workersStarted();
        CountDownLatch goQ = new CountDownLatch(1);
        AtomicBoolean allSame = new AtomicBoolean(true);
        List<Thread> readers = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            Thread t = new Thread(() -> {
                try { goQ.await(); } catch (InterruptedException ie) { return; }
                try {
                    if (e.isRunning()) allSame.set(false);
                } catch (IllegalStateException failed) {
                    allSame.set(false);
                }
            });
            readers.add(t); t.start();
        }
        goQ.countDown();
        for (Thread t : readers) joinOrFail(t, "reader");
        check(e.workersStarted() - workersBeforeQ == 1,
                "20 concurrent readers used exactly one query worker (got " + (e.workersStarted() - workersBeforeQ) + ")");
        check(allSame.get(), "all coalesced readers observed the same stopped state");
        check(e.pendingNativeOps() == 0, "no query worker left pending after the readers finished");

        System.out.println("KingXrayCancellationCheck: " + checks + " assertions passed");
    }
}
