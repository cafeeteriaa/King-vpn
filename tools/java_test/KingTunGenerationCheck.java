package com.kingvpn.king_vpn;

import com.kingvpn.king_vpn.KingTunGenerationLedger.Decision;
import com.kingvpn.king_vpn.KingTunGenerationLedger.NativeState;
import com.kingvpn.king_vpn.KingTunReleaseRetry.Action;
import com.kingvpn.king_vpn.KingTunReleaseRetry.State;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Independent harness for KingTunGenerationLedger and the release-retry cycle rules.
 * Runs without Android: the ledger and retry owner are pure Java. The SimService class is a
 * MODEL of the service's retry/stop sequence built from the same two classes. It is not the
 * Android service and is not evidence of device behaviour.
 */
public final class KingTunGenerationCheck {
    private static int checks;

    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    /** Fake clock: every time value is injected, so timing tests are repeatable. */
    static final class FakeClock {
        long now = 0L;
    }

    /**
     * Model of one Service object. Uses the same decision points as the service design:
     * stop -> reportNative -> releaseTun at the release point, retry through the retry owner.
     * The fake native core can be made to verify, to fail, to time out, or to hang.
     */
    static final class SimService {
        final KingTunGenerationLedger ledger;
        final KingTunReleaseRetry retry;
        final long gen;
        boolean tunOpen = false;
        boolean nativeRunning = false;
        int nativeStopCalls = 0;
        int tunCloseCalls = 0;
        boolean nativeHangs = false;   // stop never returns verified
        boolean nativeTimesOut = false; // stop reports UNCERTAIN, native may still run

        SimService(KingTunGenerationLedger ledger, long windowMs) {
            this.ledger = ledger;
            this.gen = ledger.open();
            this.retry = new KingTunReleaseRetry(windowMs);
        }

        boolean bringUp() {
            if (ledger.claimTun(gen) != Decision.ALLOWED) return false;
            tunOpen = true;
            if (ledger.startNative(gen) != Decision.ALLOWED) return false;
            nativeRunning = true;
            return true;
        }

        /** Stop of this generation's core. Returns true only for a verified stop. */
        boolean stopNative() {
            if (ledger.nativeHeldByOther(gen)) return false; // never touch another generation's core
            nativeStopCalls++;
            if (nativeHangs) {
                ledger.reportNative(gen, NativeState.UNCERTAIN);
                return false;
            }
            if (nativeTimesOut) {
                ledger.reportNative(gen, NativeState.UNCERTAIN);
                return false;
            }
            nativeRunning = false;
            ledger.reportNative(gen, NativeState.STOPPED);
            return true;
        }

        /** Closes the TUN only through the ledger's release decision point. */
        boolean releaseTunGuarded(boolean verified) {
            if (!tunOpen && !ledger.mayAttemptRelease(gen)) return true;
            Decision d = ledger.releaseTun(gen, verified);
            if (d != Decision.ALLOWED) return false;
            if (tunOpen) tunCloseCalls++;
            tunOpen = false;
            return true;
        }

        /** Requests a retry cycle the way requestTunRelease does. */
        void requestRelease(long nowMs, String reason) {
            if (!tunOpen && !ledger.mayAttemptRelease(gen)) return;
            if (retry.request(nowMs, reason)) {
                // first attempt is due immediately
            } else if (retry.state() == State.BLOCKED && ledger.mayAttemptRelease(gen)) {
                retry.rearm(nowMs, reason);
            }
        }

        /** One scheduled attempt of the retry owner, as runTunRetry does it. */
        Action attempt(long cycleAtSchedule, long nowMs, boolean lockAvailable) {
            if (cycleAtSchedule != retry.cycle()) return Action.NOOP; // stale cycle
            if (!retry.isPending()) return Action.NOOP;
            if (!ledger.mayAttemptRelease(gen)) {
                if (!tunOpen) return retry.onAttempt(nowMs, true, true); // no FD and no ledger owner
                retry.abandon("stale generation: TUN not owned here");
                return Action.BLOCKED;
            }
            boolean released = false;
            if (lockAvailable) {
                boolean verified = stopNative();
                released = verified && releaseTunGuarded(true);
            }
            return retry.onAttempt(nowMs, lockAvailable, released);
        }
    }

    public static void main(String[] args) throws Exception {
        final long window = 45_000L;

        // ---- 1. Generation after recreation: unique, increasing, live.
        KingTunGenerationLedger L = new KingTunGenerationLedger();
        long g1 = L.open();
        long g2 = L.open();
        check(g1 != g2 && g2 > g1, "new generation after recreation has a larger unique id");
        check(L.isLive(g1) && L.isLive(g2), "both generations live before any destroy");
        check(!L.isLive(999L), "unknown generation is not live");

        java.util.Map<String, Object> initialOwnership = L.snapshot(g1);
        check(Boolean.TRUE.equals(initialOwnership.get("generationLive"))
                        && Boolean.FALSE.equals(initialOwnership.get("ownsTun"))
                        && Boolean.FALSE.equals(initialOwnership.get("ownsNativeCore"))
                        && "STOPPED".equals(initialOwnership.get("nativeState")),
                "atomic ownership snapshot reports a live idle generation without claiming resources");
        boolean ownershipImmutable = false;
        try { initialOwnership.put("nativeState", "RUNNING"); }
        catch (UnsupportedOperationException expected) { ownershipImmutable = true; }
        check(ownershipImmutable, "ownership diagnostics cannot mutate the process ledger");
        check(L.claimTun(g1) == Decision.ALLOWED, "snapshot scenario claims TUN");
        check(L.startNative(g1) == Decision.ALLOWED, "snapshot scenario starts native ownership");
        java.util.Map<String, Object> runningOwnership = L.snapshot(g1);
        check(Boolean.TRUE.equals(runningOwnership.get("ownsTun"))
                        && Boolean.TRUE.equals(runningOwnership.get("ownsNativeCore"))
                        && "RUNNING".equals(runningOwnership.get("nativeState"))
                        && Boolean.TRUE.equals(runningOwnership.get("mayAttemptRelease")),
                "atomic ownership snapshot reflects active TUN and native core ownership");
        L.markDestroyed(g1);
        java.util.Map<String, Object> orphanOwnership = L.snapshot(g1);
        check(Boolean.TRUE.equals(orphanOwnership.get("orphanedTun"))
                        && Boolean.TRUE.equals(orphanOwnership.get("generationLive")),
                "destroyed generation remains visible as live orphan while it owns TUN/core");
        check(Boolean.TRUE.equals(orphanOwnership.get("generationDestroyed"))
                        && Boolean.TRUE.equals(orphanOwnership.get("orphanedNativeCore")),
                "destroyed native-core ownership is independently visible until verified stop");

        // Concurrent service creation must never issue a duplicate or sentinel generation.
        final KingTunGenerationLedger concurrentOpen = new KingTunGenerationLedger();
        final Set<Long> issued = Collections.synchronizedSet(new HashSet<Long>());
        final AtomicInteger duplicateIds = new AtomicInteger();
        Thread[] openers = new Thread[8];
        for (int n = 0; n < openers.length; n++) {
            openers[n] = new Thread(() -> {
                for (int k = 0; k < 500; k++) {
                    long id = concurrentOpen.open();
                    if (id <= 0L || !issued.add(id)) duplicateIds.incrementAndGet();
                }
            });
            openers[n].start();
        }
        for (Thread opener : openers) opener.join();
        check(issued.size() == 4_000 && duplicateIds.get() == 0,
                "4,000 concurrent opens issue unique positive generation IDs");

        // ---- 1b. Generation IDs never wrap through the zero/unowned sentinel.
        KingTunGenerationLedger exhausted = new KingTunGenerationLedger();
        java.lang.reflect.Field nextIdField = KingTunGenerationLedger.class.getDeclaredField("nextId");
        nextIdField.setAccessible(true);
        nextIdField.setLong(exhausted, Long.MAX_VALUE);
        long lastGeneration = exhausted.open();
        check(lastGeneration == Long.MAX_VALUE && exhausted.isLive(lastGeneration),
                "last positive generation ID is issued exactly once");
        boolean exhaustedSafely = false;
        try { exhausted.open(); } catch (IllegalStateException expected) { exhaustedSafely = true; }
        check(exhaustedSafely, "generation ID exhaustion fails closed instead of wrapping");
        check(exhausted.tunOwner() == 0L && exhausted.nativeOwner() == 0L,
                "generation exhaustion cannot claim either process resource");

        // ---- 2. Stale retry cannot release a newer generation's TUN.
        KingTunGenerationLedger M = new KingTunGenerationLedger();
        long old = M.open();
        check(M.claimTun(old) == Decision.ALLOWED, "old generation claims the TUN");
        M.markDestroyed(old); // old service destroyed, TUN still owned
        long fresh = M.open();
        check(M.claimTun(fresh) == Decision.DENIED_OWNED_BY_OTHER,
                "new generation cannot claim a TUN still owned by an earlier generation");
        check(M.startNative(fresh) == Decision.DENIED_WRONG_STATE,
                "new generation cannot start the core without owning the TUN");

        // ---- 3. Late callback from an old generation is rejected.
        KingTunGenerationLedger N = new KingTunGenerationLedger();
        long a = N.open();
        N.claimTun(a);
        N.startNative(a);
        N.reportNative(a, NativeState.STOPPED);
        N.releaseTun(a, true); // a releases cleanly
        long b = N.open();
        N.claimTun(b);
        N.startNative(b);
        check(N.reportNative(a, NativeState.RUNNING) == Decision.DENIED_STALE,
                "late callback from an old generation is refused as stale");
        check(N.nativeState() == NativeState.RUNNING && N.nativeOwner() == b,
                "late callback does not change the newer generation's core state");

        // ---- 3b. Malformed native observations cannot poison the process ledger.
        check(N.reportNative(b, null) == Decision.DENIED_WRONG_STATE,
                "null native observation is rejected");
        check(N.nativeState() == NativeState.RUNNING && N.nativeOwner() == b,
                "rejected null observation preserves the current owner and state");

        // ---- 4. Old generation cannot close the new generation's TUN.
        KingTunGenerationLedger P = new KingTunGenerationLedger();
        long o = P.open();
        P.claimTun(o);
        P.markDestroyed(o);
        check(P.releaseTun(o, false) == Decision.DENIED_NATIVE_NOT_STOPPED,
                "release without a verified stop is refused");
        check(P.tunOwner() == o, "refused release keeps the TUN owned");
        check(P.releaseTun(o, true) == Decision.ALLOWED, "owner releases with a verified stop");
        long nw = P.open();
        check(P.claimTun(nw) == Decision.ALLOWED, "new generation claims once the old TUN is released");
        check(P.releaseTun(o, true) == Decision.DENIED_UNKNOWN_GENERATION,
                "old generation is retired and cannot release the new TUN");
        check(P.tunOwner() == nw, "new generation's TUN is untouched by the old one");

        // ---- 5. Verified native stop, then release.
        KingTunGenerationLedger Q = new KingTunGenerationLedger();
        long q = Q.open();
        Q.claimTun(q);
        Q.startNative(q);
        check(Q.releaseTun(q, true) == Decision.DENIED_NATIVE_NOT_STOPPED,
                "TUN not released while the core is still running");
        check(Q.reportNative(q, NativeState.STOPPED) == Decision.ALLOWED, "owner reports verified stop");
        check(Q.releaseTun(q, true) == Decision.ALLOWED, "release after verified stop is allowed");
        check(Q.tunOwner() == 0L, "TUN freed after release");

        // ---- 6. UNCERTAIN is not STOPPED.
        KingTunGenerationLedger U = new KingTunGenerationLedger();
        long u = U.open();
        U.claimTun(u);
        U.startNative(u);
        U.reportNative(u, NativeState.UNCERTAIN);
        check(U.nativeState() == NativeState.UNCERTAIN, "UNCERTAIN is recorded as UNCERTAIN");
        check(U.nativeOwner() == u, "UNCERTAIN keeps core ownership");
        check(U.releaseTun(u, true) == Decision.DENIED_NATIVE_NOT_STOPPED,
                "UNCERTAIN blocks TUN release even when a caller claims verified");
        check(U.startNative(u) != Decision.ALLOWED, "UNCERTAIN blocks a new start");

        // ---- 7. Timeout during stop: unverified, TUN retained.
        SimService t = new SimService(new KingTunGenerationLedger(), window);
        check(t.bringUp(), "timeout scenario: bring up");
        t.nativeTimesOut = true;
        check(!t.stopNative(), "timed-out stop is not verified");
        check(t.ledger.nativeState() == NativeState.UNCERTAIN, "timed-out stop is UNCERTAIN");
        check(!t.releaseTunGuarded(false) && t.tunOpen, "timed-out stop keeps the TUN");

        // ---- 8. Hung native: never verified, owner stays, orphan persists after destroy.
        KingTunGenerationLedger H = new KingTunGenerationLedger();
        SimService hung = new SimService(H, window);
        check(hung.bringUp(), "hung scenario: bring up");
        hung.nativeHangs = true;
        hung.requestRelease(0L, "stop not verified");
        check(hung.retry.state() == State.PENDING, "hung native starts a retry cycle");
        H.markDestroyed(hung.gen);
        check(H.isLive(hung.gen), "hung generation stays live while it owns the core");
        check(H.isOrphanedTun(), "hung generation is an orphaned TUN owner after destroy");

        // ---- 9. Retry during lock contention: deferred, does not count as a native attempt.
        SimService lk = new SimService(new KingTunGenerationLedger(), window);
        lk.bringUp();
        lk.requestRelease(0L, "stop failed");
        long cyc = lk.retry.cycle();
        Action deferred = lk.attempt(cyc, 100L, false);
        check(deferred == Action.RETRY_AFTER, "lock contention defers the attempt");
        check(lk.retry.attempts() == 0, "deferred lock contention is not a native attempt");
        check(lk.nativeStopCalls == 0, "deferred attempt calls no native stop");
        check(lk.tunOpen, "deferred attempt keeps the TUN");

        // ---- 10. onDestroy with a retry pending: owner stays live, retry may still finish.
        SimService od = new SimService(new KingTunGenerationLedger(), window);
        od.bringUp();
        od.nativeTimesOut = true;
        od.requestRelease(0L, "stop not verified");
        od.attempt(od.retry.cycle(), 10L, true); // unverified attempt, retry pending
        od.ledger.markDestroyed(od.gen);
        check(od.retry.isPending(), "retry still pending after destroy");
        check(od.ledger.mayAttemptRelease(od.gen), "pending retry keeps permission to release");
        od.nativeTimesOut = false; // the native stop now verifies
        Action fin = od.attempt(od.retry.cycle(), 20_000L, true);
        check(fin == Action.RELEASED && !od.tunOpen, "pending retry after destroy releases the TUN");
        check(!od.ledger.isLive(od.gen), "generation retired once it no longer owns anything");

        // ---- 11. onDestroy without any retry: retired immediately.
        KingTunGenerationLedger ND = new KingTunGenerationLedger();
        long nd = ND.open();
        ND.markDestroyed(nd);
        check(!ND.isLive(nd), "destroyed generation with nothing owned is retired");
        check(ND.claimTun(nd) == Decision.DENIED_UNKNOWN_GENERATION, "retired generation cannot claim");

        // ---- 12. Service recreation with live process: no takeover of an unreleased TUN.
        SimService first = new SimService(new KingTunGenerationLedger(), window);
        first.bringUp();
        first.nativeTimesOut = true;
        first.requestRelease(0L, "stop not verified");
        first.ledger.markDestroyed(first.gen);
        SimService second = new SimService(first.ledger, window);
        check(!second.bringUp(), "recreated service cannot bring up while the TUN is unreleased");
        check(first.ledger.tunOwner() == first.gen, "previous generation still owns the TUN");
        first.nativeTimesOut = false;
        Action firstDone = first.attempt(first.retry.cycle(), 5L, true);
        check(firstDone == Action.RELEASED, "old generation's own retry can finish the release");
        check(second.bringUp(), "recreated service comes up after the old TUN is released");

        // ---- 13. Scheduler shut down: no attempt runs, owner is reported as orphaned, nothing
        //          releases by itself.
        SimService sd = new SimService(new KingTunGenerationLedger(), window);
        sd.bringUp();
        sd.nativeTimesOut = true;
        sd.requestRelease(0L, "stop not verified");
        sd.ledger.markDestroyed(sd.gen);
        sd.retry.abandon("scheduler shut down");
        check(sd.retry.state() == State.BLOCKED, "no scheduled attempt: cycle is BLOCKED");
        check(sd.ledger.isOrphanedTun() && sd.tunOpen, "BLOCKED orphan keeps the TUN and is reported");
        check(sd.attempt(sd.retry.cycle(), 0L, true) == Action.NOOP, "BLOCKED cycle runs no attempt");

        // ---- 14. Duplicate retry: a second release is refused; no double close.
        SimService dup = new SimService(new KingTunGenerationLedger(), window);
        dup.bringUp();
        dup.requestRelease(0L, "x");
        dup.attempt(dup.retry.cycle(), 0L, true);
        check(dup.tunCloseCalls == 1, "first release closes the TUN once");
        check(dup.releaseTunGuarded(true) && dup.tunCloseCalls == 1,
                "duplicate release is a no-op: no double close");
        check(dup.ledger.releaseTun(dup.gen, true) == Decision.DENIED_STALE,
                "duplicate release decision is DENIED_STALE after release");

        // ---- 14b. Missing local descriptor must not strand process-ledger ownership.
        SimService lostFd = new SimService(new KingTunGenerationLedger(), window);
        check(lostFd.bringUp(), "lost-FD scenario: bring up");
        lostFd.tunOpen = false; // model a lost Java handle while the process ledger still owns TUN
        lostFd.requestRelease(0L, "descriptor handle absent");
        check(lostFd.retry.isPending(), "ledger ownership still schedules release without local FD");
        Action lostFdDone = lostFd.attempt(lostFd.retry.cycle(), 1L, true);
        check(lostFdDone == Action.RELEASED, "verified stop reconciles ledger without a local FD");
        check(lostFd.ledger.tunOwner() == 0L && lostFd.tunCloseCalls == 0,
                "missing FD is not double-closed and ledger owner is retired");

        // ---- 15. Concurrent callbacks: exactly one release wins.
        final int threads = 8;
        for (int round = 0; round < 50; round++) {
            KingTunGenerationLedger C = new KingTunGenerationLedger();
            long c = C.open();
            C.claimTun(c);
            C.reportNative(c, NativeState.STOPPED); // no core owned, verified state
            final AtomicInteger allowed = new AtomicInteger();
            final CountDownLatch go = new CountDownLatch(1);
            List<Thread> ts = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                Thread th = new Thread(() -> {
                    try { go.await(); } catch (InterruptedException e) { return; }
                    if (C.releaseTun(c, true) == Decision.ALLOWED) allowed.incrementAndGet();
                });
                ts.add(th);
                th.start();
            }
            go.countDown();
            for (Thread th : ts) th.join();
            check(allowed.get() == 1, "concurrent release: exactly one winner (round " + round + ")");
        }

        // ---- 16. Retry cycle: stale scheduled attempt cannot act on a newer cycle.
        SimService cy = new SimService(new KingTunGenerationLedger(), window);
        cy.bringUp();
        cy.nativeTimesOut = true;
        cy.requestRelease(0L, "a");
        long oldCycle = cy.retry.cycle();
        cy.retry.abandon("ended");
        cy.nativeTimesOut = false;
        cy.requestRelease(1L, "b"); // BLOCKED: request refuses, rearm succeeds
        check(cy.retry.cycle() != oldCycle, "rearm starts a new cycle");
        check(cy.attempt(oldCycle, 2L, true) == Action.NOOP, "stale cycle attempt does nothing");
        check(cy.tunOpen, "stale cycle attempt keeps the TUN");

        // ---- 17. request() still never re-arms BLOCKED; rearm works only from BLOCKED.
        KingTunReleaseRetry rb = new KingTunReleaseRetry(window);
        rb.request(0L, "x");
        rb.abandon("y");
        check(!rb.request(1L, "again"), "request() refuses to re-arm BLOCKED");
        check(rb.rearm(1L, "explicit"), "rearm from BLOCKED succeeds");
        check(!rb.rearm(2L, "again"), "rearm refused when already PENDING");

        java.util.Map<String, Object> retrySnapshot = rb.snapshot(1L);
        check("PENDING".equals(retrySnapshot.get("state"))
                        && Boolean.TRUE.equals(retrySnapshot.get("pending"))
                        && ((Long) retrySnapshot.get("cycle")) == rb.cycle()
                        && ((Integer) retrySnapshot.get("attempts")) == 0,
                "retry snapshot exposes current cycle state without advancing it");
        boolean retrySnapshotImmutable = false;
        try { retrySnapshot.put("state", "IDLE"); }
        catch (UnsupportedOperationException expected) { retrySnapshotImmutable = true; }
        check(retrySnapshotImmutable, "retry diagnostics snapshot is immutable");

        // ---- 17b. A stale scheduler timestamp cannot rewind the retry deadline.
        KingTunReleaseRetry monotonic = new KingTunReleaseRetry(window);
        check(!monotonic.request(-1L, "invalid clock"), "negative monotonic timestamp is rejected");
        check(monotonic.request(1_000L, "start"), "retry accepts a valid monotonic timestamp");
        check(monotonic.onAttempt(11_000L, false, false) == Action.RETRY_AFTER,
                "late lock-contention callback is deferred");
        long remainingBeforeRegression = monotonic.delayUntilNextMs(11_000L);
        check(monotonic.onAttempt(2_000L, false, false) == Action.RETRY_AFTER,
                "stale callback remains deferred");
        check(monotonic.delayUntilNextMs(11_000L) == remainingBeforeRegression,
                "stale callback cannot rewind the scheduled retry time");
        check(monotonic.abandon("block for rearm validation"), "retry enters BLOCKED for rearm validation");
        check(!monotonic.rearm(-1L, "invalid rearm"),
                "negative timestamp cannot re-arm a blocked retry");

        // ---- 18. Timeout window ends in BLOCKED, owner kept, recoverable by rearm.
        SimService win = new SimService(new KingTunGenerationLedger(), window);
        win.bringUp();
        win.nativeTimesOut = true;
        win.requestRelease(0L, "stop");
        Action last = Action.NOOP;
        long now = 0L;
        for (int i = 0; i < 20 && last != Action.BLOCKED; i++) {
            now += Math.max(1L, win.retry.delayUntilNextMs(now));
            last = win.attempt(win.retry.cycle(), now, true);
        }
        check(last == Action.BLOCKED, "unverified cycle ends BLOCKED at the window");
        check(win.tunOpen && win.ledger.tunOwner() == win.gen, "BLOCKED keeps TUN owned");

        System.out.println("KingTunGenerationCheck: " + checks + " assertions passed");
    }
}
