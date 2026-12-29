package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Lifecycle under contention: one winner per transition, stale attempts refused, TUN never released early. */
public final class KingLifecycleRaceCheck {
    private static int checks = 0;
    private static final int THREADS = 32;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    /** Runs {@code action} on THREADS threads released together, and returns how many returned true. */
    private static int raceWinners(final Callable<Boolean> action) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        try {
            CountDownLatch gate = new CountDownLatch(1);
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < THREADS; i++) {
                results.add(pool.submit(() -> {
                    gate.await();
                    return action.call();
                }));
            }
            gate.countDown();
            int winners = 0;
            for (Future<Boolean> f : results) {
                if (f.get()) winners++;
            }
            return winners;
        } finally {
            pool.shutdownNow();
        }
    }

    public static void main(String[] args) throws Exception {
        // Exactly one concurrent requestStop from RUNNING wins; the rest are idempotent no-ops.
        for (int round = 0; round < 50; round++) {
            final KingCoreLifecycle lc = new KingCoreLifecycle();
            check(lc.beginStart(), "start accepted from IDLE");
            check(lc.startSucceeded(lc.currentAttempt()), "start succeeded");
            int stopWinners = raceWinners(lc::requestStop);
            check(stopWinners == 1, "exactly one requestStop wins (round " + round + ", got " + stopWinners + ")");
            check(lc.state() == KingCoreLifecycle.State.STOPPING, "state is STOPPING after the race");
            check(lc.transitionCount() == 3L, "start, start commit, and one stop are counted");
        }

        // Exactly one concurrent beginStart from IDLE wins; no two attempts ever run together.
        for (int round = 0; round < 50; round++) {
            final KingCoreLifecycle lc = new KingCoreLifecycle();
            int startWinners = raceWinners(lc::beginStart);
            check(startWinners == 1, "exactly one beginStart wins (round " + round + ", got " + startWinners + ")");
            check(lc.state() == KingCoreLifecycle.State.STARTING, "state is STARTING after the race");
        }

        // A start attempt superseded by a stop cannot later succeed.
        KingCoreLifecycle stale = new KingCoreLifecycle();
        check(stale.beginStart(), "stale fixture start");
        long attempt = stale.currentAttempt();
        check(stale.requestStop(), "stop supersedes the starting attempt");
        check(!stale.startSucceeded(attempt), "stale attempt cannot succeed after a stop");
        check(stale.state() == KingCoreLifecycle.State.STOPPING, "stale success leaves STOPPING unchanged");

        // TUN guard: the TUN may be released only when no native runtime can still use it.
        KingCoreLifecycle tun = new KingCoreLifecycle();
        check(tun.canReleaseTun(), "IDLE allows TUN release");
        tun.beginStart();
        check(!tun.canReleaseTun(), "STARTING blocks TUN release");
        tun.startSucceeded(tun.currentAttempt());
        check(!tun.canReleaseTun(), "RUNNING blocks TUN release");
        tun.requestStop();
        check(!tun.canReleaseTun(), "STOPPING blocks TUN release");
        tun.stopConfirmed();
        check(tun.canReleaseTun(), "STOPPED allows TUN release");

        // UNCERTAIN: only fresh native evidence that the runtime stopped can clear it, and the TUN stays held until then.
        KingCoreLifecycle unc = new KingCoreLifecycle();
        unc.beginStart();
        unc.startFailed(unc.currentAttempt(), false, "native did not return");
        check(unc.state() == KingCoreLifecycle.State.UNCERTAIN && !unc.canReleaseTun(),
                "failed start without native confirmation is UNCERTAIN and holds the TUN");
        check(!unc.confirmNativeStopped(true), "native still running keeps UNCERTAIN");
        check(unc.state() == KingCoreLifecycle.State.UNCERTAIN, "state unchanged while native runs");
        int confirmWinners = raceWinners(() -> unc.confirmNativeStopped(false));
        check(confirmWinners == 1, "exactly one native-stopped confirmation wins, got " + confirmWinners);
        check(unc.state() == KingCoreLifecycle.State.STOPPED && unc.canReleaseTun(),
                "confirmed native stop releases the TUN");

        // Requests during UNCERTAIN do not change the state.
        KingCoreLifecycle unc2 = new KingCoreLifecycle();
        unc2.beginStart();
        unc2.startFailed(unc2.currentAttempt(), false, "timeout");
        check(!unc2.requestStop() && unc2.state() == KingCoreLifecycle.State.UNCERTAIN,
                "stop during UNCERTAIN is a no-op");
        check(!unc2.beginStart(), "start during UNCERTAIN is refused");

        // Snapshot readers must never observe a torn lifecycle revision while transitions race.
        final KingCoreLifecycle observed = new KingCoreLifecycle();
        final java.util.concurrent.atomic.AtomicReference<Throwable> snapshotFailure =
                new java.util.concurrent.atomic.AtomicReference<>();
        Thread writer = new Thread(() -> {
            try {
                for (int i = 0; i < 5000; i++) {
                    if (!observed.beginStart()) throw new AssertionError("writer start rejected");
                    if (!observed.startSucceeded(observed.currentAttempt())) {
                        throw new AssertionError("writer start commit rejected");
                    }
                    if (!observed.requestStop()) throw new AssertionError("writer stop rejected");
                    if (!observed.stopConfirmed()) throw new AssertionError("writer stop confirmation rejected");
                }
            } catch (Throwable failure) {
                snapshotFailure.compareAndSet(null, failure);
            }
        }, "king-lifecycle-snapshot-writer");
        Thread reader = new Thread(() -> {
            try {
                for (int i = 0; i < 20000; i++) {
                    java.util.Map<String, Object> snapshot = observed.diagnosticsSnapshot();
                    String state = (String) snapshot.get("state");
                    boolean release = Boolean.TRUE.equals(snapshot.get("canReleaseTun"));
                    boolean expectedRelease = "IDLE".equals(state) || "STOPPED".equals(state)
                            || "FAILED".equals(state);
                    if (release != expectedRelease) {
                        throw new AssertionError("torn TUN-release snapshot for state " + state);
                    }
                    long current = ((Number) snapshot.get("currentAttempt")).longValue();
                    if (("IDLE".equals(state) || "STOPPING".equals(state) || "STOPPED".equals(state))
                            && current != 0L) {
                        throw new AssertionError("unexpected current attempt in " + state + ": " + current);
                    }
                    try {
                        snapshot.put("state", "CORRUPTED");
                        throw new AssertionError("diagnostics snapshot is mutable");
                    } catch (UnsupportedOperationException expected) {
                        // Immutable snapshot is required for asynchronous diagnostic consumers.
                    }
                }
            } catch (Throwable failure) {
                snapshotFailure.compareAndSet(null, failure);
            }
        }, "king-lifecycle-snapshot-reader");
        writer.start();
        reader.start();
        writer.join(30000L);
        reader.join(30000L);
        check(!writer.isAlive() && !reader.isAlive(), "snapshot stress workers finish within deadline");
        check(snapshotFailure.get() == null,
                "snapshot remains coherent and immutable under concurrent lifecycle transitions: "
                        + snapshotFailure.get());
        check(observed.state() == KingCoreLifecycle.State.STOPPED && observed.canReleaseTun(),
                "snapshot stress ends with confirmed stopped lifecycle");

        System.out.println("OK KingLifecycleRaceCheck " + checks + " checks");
    }
}
