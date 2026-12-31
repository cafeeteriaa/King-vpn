package com.kingvpn.king_vpn;

import android.app.Service;
import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Real multi-thread checks for KingXrayCoreAdapter. Every scenario runs competing calls on
 * separate threads released together by a latch, joins them with a deadline (a stuck thread
 * is a deadlock failure), and asserts invariants that must hold for every interleaving.
 */
public final class KingXrayConcurrencyCheck {
    /** Ticking clock: every read advances an hour, so backoff never defers the sequential cases. */
    private static final java.util.concurrent.atomic.AtomicLong TICK = new java.util.concurrent.atomic.AtomicLong(1_000_000L);
    static KingXrayCoreAdapter newAdapter(Service s, V2rayServicesListener l) {
        return new KingXrayCoreAdapter(s, l, () -> TICK.addAndGet(3_600_000L), 30_000L, 15_000L, 5_000L);
    }

    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static final KingCoreSession SESSION =
            new KingCoreSession("xray", "{\"outbounds\":[]}", "test", "example.org", "443");

    private static void reset(V2rayCoreManager m, long startDelay, long stopDelay) {
        m.stopThrows = false; m.throwOnStart = false; m.runningThrows = false;
        m.startResult = true; m.running = false;
        m.startDelayMs = startDelay; m.stopDelayMs = stopDelay;
        m.maxInFlight = 0; m.inFlight = 0;
    }

    private static void joinAll(List<Thread> threads) throws InterruptedException {
        for (Thread t : threads) {
            t.join(15_000L);
            check(!t.isAlive(), "thread still blocked after 15s: possible deadlock");
        }
    }

    public static void main(String[] args) throws Exception {
        V2rayCoreManager m = V2rayCoreManager.getInstance();
        Service service = new Service();
        V2rayServicesListener listener = new V2rayServicesListener() {};

        // S1: eight concurrent starts. Exactly one may reach the native manager; the rest must be refused.
        reset(m, 60, 0);
        KingXrayCoreAdapter a1 = newAdapter(service, listener);
        a1.wireOnce();
        int starts1 = m.startCalls;
        AtomicInteger ok1 = new AtomicInteger();
        CountDownLatch go1 = new CountDownLatch(1);
        List<Thread> t1 = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            Thread t = new Thread(() -> {
                try { go1.await(); } catch (InterruptedException e) { return; }
                if (a1.start(SESSION, 17)) ok1.incrementAndGet();
            });
            t1.add(t); t.start();
        }
        go1.countDown();
        joinAll(t1);
        check(ok1.get() == 1, "exactly one concurrent start succeeds (got " + ok1.get() + ")");
        check(m.startCalls - starts1 == 1, "exactly one native startCore call (got " + (m.startCalls - starts1) + ")");
        check(m.maxInFlight <= 1, "native start never overlapped (max in flight " + m.maxInFlight + ")");
        check("RUNNING".equals(a1.lifecycleState()), "state RUNNING after the single start");
        check(m.running, "native running after the single start");

        // S2: stop racing with a second start. The adapter serializes them: final state must match native state.
        CountDownLatch go2 = new CountDownLatch(1);
        Thread stopper = new Thread(() -> {
            try { go2.await(); } catch (InterruptedException e) { return; }
            a1.stop();
        });
        Thread starter = new Thread(() -> {
            try { go2.await(); } catch (InterruptedException e) { return; }
            a1.start(SESSION, 17);
        });
        List<Thread> t2 = new ArrayList<>(List.of(stopper, starter));
        stopper.start(); starter.start();
        go2.countDown();
        joinAll(t2);
        String st2 = a1.lifecycleState();
        check("RUNNING".equals(st2) == m.running,
                "final lifecycle " + st2 + " must agree with native running=" + m.running);
        check(m.maxInFlight <= 1, "stop/start never overlapped in native code");

        // S3: stop arriving while a start is in flight must wait for it, not interleave with it.
        reset(m, 150, 0);
        KingXrayCoreAdapter a3 = newAdapter(service, listener);
        a3.wireOnce();
        final long[] stopReturnedAt = new long[1];
        final long[] startReturnedAt = new long[1];
        Thread s3start = new Thread(() -> { a3.start(SESSION, 17); startReturnedAt[0] = System.nanoTime(); });
        s3start.start();
        Thread.sleep(40);
        check(Boolean.TRUE.equals(a3.runtimeSnapshot().get("nativeStartInFlight")),
                "S3 runtime diagnostics expose the in-flight native start");
        Thread s3stop = new Thread(() -> { a3.stop(); stopReturnedAt[0] = System.nanoTime(); });
        s3stop.start();
        List<Thread> t3 = new ArrayList<>(List.of(s3start, s3stop));
        joinAll(t3);
        check(stopReturnedAt[0] >= startReturnedAt[0], "stop waited for the in-flight start to finish");
        check("STOPPED".equals(a3.lifecycleState()), "stop after start leaves STOPPED (got " + a3.lifecycleState() + ")");
        check(Boolean.FALSE.equals(a3.runtimeSnapshot().get("nativeStartInFlight"))
                        && Boolean.FALSE.equals(a3.runtimeSnapshot().get("nativeStopInFlight")),
                "S3 completed native operations are no longer reported in flight");
        check(!m.running, "native stopped after serialized stop");

        // S4: native state query during stop is never reported as an exception to a caller that expects a boolean.
        reset(m, 0, 120);
        KingXrayCoreAdapter a4 = newAdapter(service, listener);
        a4.wireOnce();
        check(a4.start(SESSION, 17), "S4 setup start");
        Thread s4stop = new Thread(() -> a4.stop());
        s4stop.start();
        Thread.sleep(30);
        check(Boolean.TRUE.equals(a4.runtimeSnapshot().get("nativeStopInFlight")),
                "S4 runtime diagnostics expose the in-flight native stop");
        // Session 008 policy: no state query is issued while a native stop is in flight; the
        // unknown state is refused instead of being reported as running or stopped.
        boolean refused = false;
        try { a4.isRunning(); } catch (IllegalStateException expected) { refused = true; }
        check(refused, "query during an in-flight stop is refused, never reported as a state");
        check(((Long) a4.runtimeSnapshot().get("queryAdmissionRejections")) == 1L,
                "query rejected by the mutation gate is counted separately from native query failures");
        check(m.running, "native still running while stopCore is in flight (no early STOPPED)");
        s4stop.join(15_000L);
        check(!s4stop.isAlive(), "S4 stop finished");
                check(!m.running, "native stopped after S4");
        check("STOPPED".equals(a4.lifecycleState()), "S4 final state STOPPED");

        // Concurrent read-only state requests share one native query worker.
        reset(m, 0, 0);
        m.queryDelayMs = 1_000L;
        KingXrayCoreAdapter coalesced = newAdapter(service, listener);
        coalesced.wireOnce();
        final int queryCallsBefore = m.queryCalls;
        final AtomicInteger querySuccesses = new AtomicInteger();
        CountDownLatch queryGo = new CountDownLatch(1);
        List<Thread> queryThreads = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            Thread t = new Thread(() -> {
                try { queryGo.await(); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt(); return;
                }
                try { if (!coalesced.isRunning()) querySuccesses.incrementAndGet(); }
                catch (RuntimeException failure) { throw new AssertionError("coalesced query failed", failure); }
            });
            queryThreads.add(t);
            t.start();
        }
        queryGo.countDown();
        joinAll(queryThreads);
        check(querySuccesses.get() == 6, "all concurrent readers receive the shared stopped-state result");
        check(m.queryCalls - queryCallsBefore == 1, "concurrent state readers launch exactly one native query");
        check(((Long) coalesced.runtimeSnapshot().get("coalescedStateQueries")) == 5L,
                "five overlapping readers are recorded as coalesced state queries");
        m.queryDelayMs = 0L;

        // S5: UNCERTAIN from a failed stop; concurrent starts must all be refused until evidence arrives.
        reset(m, 0, 0);
        KingXrayCoreAdapter a5 = newAdapter(service, listener);
        a5.wireOnce();
        check(a5.start(SESSION, 17), "S5 setup start");
        m.stopThrows = true;
        try { a5.stop(); } catch (UnsatisfiedLinkError expected) { /* expected */ }
        check("UNCERTAIN".equals(a5.lifecycleState()), "failed stop leaves UNCERTAIN");
        m.stopThrows = false; // native still running: evidence says running
        AtomicInteger ok5 = new AtomicInteger();
        CountDownLatch go5 = new CountDownLatch(1);
        List<Thread> t5 = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            Thread t = new Thread(() -> {
                try { go5.await(); } catch (InterruptedException e) { return; }
                if (a5.start(SESSION, 17)) ok5.incrementAndGet();
            });
            t5.add(t); t.start();
        }
        go5.countDown();
        joinAll(t5);
        check(ok5.get() == 0, "no start succeeds while UNCERTAIN and native running (got " + ok5.get() + ")");
        check("UNCERTAIN".equals(a5.lifecycleState()), "UNCERTAIN retained without fresh evidence");

        // S6: fresh evidence (native stopped) clears UNCERTAIN; then exactly one start proceeds.
        m.running = false;
        check(a5.start(SESSION, 17), "start proceeds after fresh evidence");
        check("RUNNING".equals(a5.lifecycleState()), "RUNNING after recovery");

        m.stopDelayMs = 0; m.startDelayMs = 0;

        // S7: a state query admitted before stop must finish before native stop begins.
        // This exercises the query-vs-mutation race, not just source-level lock placement.
        reset(m, 0, 0);
        m.queryDelayMs = 300;
        KingXrayCoreAdapter a7 = newAdapter(service, listener);
        a7.wireOnce();
        check(a7.start(SESSION, 17), "S7 setup start");
        final boolean[] queryResult = new boolean[1];
        Thread s7query = new Thread(() -> queryResult[0] = a7.isRunning());
        int stopCallsBeforeQueryRace = m.stopCalls;
        s7query.start();
        long queryWaitDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(3);
        while (m.inFlight == 0 && System.nanoTime() < queryWaitDeadline) Thread.sleep(5);
        check(m.inFlight == 1, "S7 native state query entered before stop");
        check(Boolean.TRUE.equals(a7.runtimeSnapshot().get("nativeQueryInFlight")),
                "S7 immutable runtime diagnostics expose the admitted native query");
        Thread s7stop = new Thread(a7::stop);
        s7stop.start();
        Thread.sleep(60);
        check(m.stopCalls == stopCallsBeforeQueryRace,
                "S7 native stop must not begin while the earlier state query is in flight");
        joinAll(new ArrayList<>(List.of(s7query, s7stop)));
        check(queryResult[0], "S7 query returns the pre-stop running state");
        check(m.stopCalls == stopCallsBeforeQueryRace + 1, "S7 exactly one native stop follows query completion");
        check(m.maxInFlight <= 1, "S7 state query and native stop never overlap");
        check("STOPPED".equals(a7.lifecycleState()) && !m.running,
                "S7 final lifecycle and native state are stopped");
        m.queryDelayMs = 0;

        // S8: concurrent stop callers are idempotent. Exactly one native teardown is issued;
        // queued callers observe the verified STOPPED state and must not repeat stopCore().
        reset(m, 0, 150);
        KingXrayCoreAdapter a8 = newAdapter(service, listener);
        a8.wireOnce();
        check(a8.start(SESSION, 17), "S8 setup start");
        int stopsBeforeS8 = m.stopCalls;
        CountDownLatch go8 = new CountDownLatch(1);
        List<Thread> t8 = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            Thread t = new Thread(() -> {
                try { go8.await(); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                a8.stop();
            });
            t8.add(t);
            t.start();
        }
        go8.countDown();
        joinAll(t8);
        check(m.stopCalls == stopsBeforeS8 + 1,
                "eight concurrent stop callers issue exactly one native stopCore call");
        check("STOPPED".equals(a8.lifecycleState()) && !m.running,
                "all concurrent stop callers converge on verified STOPPED");
        check(m.maxInFlight <= 1, "concurrent stop callers never overlap native work");

        // S9: a stop superseding failed-start verification is cancellation, not a restart failure.
        reset(m, 0, 0);
        m.startResult = false;
        m.queryDelayMs = 250;
        KingXrayCoreAdapter a9 = newAdapter(service, listener);
        a9.wireOnce();
        int queriesBeforeS9 = m.queryCalls;
        Thread failedStarter = new Thread(() -> a9.start(SESSION, 17));
        failedStarter.start();
        long queryDeadlineS9 = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while ((m.queryCalls < queriesBeforeS9 + 2 || m.inFlight == 0)
                && System.nanoTime() < queryDeadlineS9) {
            Thread.sleep(2L);
        }
        check(m.queryCalls >= queriesBeforeS9 + 2 && m.inFlight > 0,
                "S9 failed-start verification query is in flight before cancellation");
        Thread cancellationStop = new Thread(a9::stop);
        cancellationStop.start();
        long stopAdmissionDeadlineS9 = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!"STOPPING".equals(a9.lifecycleState())
                && System.nanoTime() < stopAdmissionDeadlineS9) Thread.sleep(2L);
        check("STOPPING".equals(a9.lifecycleState()),
                "S9 stop supersedes the failed-start attempt while verification is pending");
        joinAll(new ArrayList<>(List.of(failedStarter, cancellationStop)));
        check("STOPPED".equals(a9.lifecycleState()),
                "S9 stop supersedes failed-start verification and confirms stopped");
        check(a9.restartFailures() == 0,
                "S9 superseded start failure is not counted as an automatic restart failure");

        // S10: pending-slot exhaustion must not poison the coalesced query slot.
        reset(m, 0, 0);
        KingXrayCoreAdapter a10 = newAdapter(service, listener);
        a10.wireOnce();
        java.lang.reflect.Field pendingField =
                KingXrayCoreAdapter.class.getDeclaredField("pendingNative");
        pendingField.setAccessible(true);
        AtomicInteger pendingCounter = (AtomicInteger) pendingField.get(a10);
        pendingCounter.set(Integer.MAX_VALUE);
        boolean exhausted = false;
        try { a10.isRunning(); } catch (IllegalStateException expected) { exhausted = true; }
        check(exhausted, "S10 exhausted pending-native admission is refused");
        check(Boolean.FALSE.equals(a10.runtimeSnapshot().get("nativeQueryInFlight")),
                "S10 rejected query is not left published as in flight");
        pendingCounter.set(0);
        check(!a10.isRunning(),
                "S10 a later query launches normally after pending capacity recovers");
        check(((Long) a10.runtimeSnapshot().get("nativeCallCount")) == 1L,
                "S10 exactly one native query runs after the rejected admission");

        System.out.println("KingXrayConcurrencyCheck: " + checks + " assertions passed");
    }
}
