package com.kingvpn.king_vpn;

import com.kingvpn.king_vpn.KingTunReleaseRetry.Action;
import com.kingvpn.king_vpn.KingTunReleaseRetry.State;

/** Contract checks for KingTunReleaseRetry: idempotence, backoff, deadline, no premature release. */
public final class KingTunReleaseRetryCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        final long window = 45_000L;

        // Constructor rejects a non-positive window.
        boolean rejected = false;
        try { new KingTunReleaseRetry(0L); } catch (IllegalArgumentException expected) { rejected = true; }
        check(rejected, "zero window rejected");

        // Idempotent request.
        KingTunReleaseRetry r = new KingTunReleaseRetry(window);
        check(r.state() == State.IDLE, "starts IDLE");
        r.request(100L, "snapshot");
        java.util.Map<String, Object> initialSnapshot = r.snapshot(100L);
        check(((Long) initialSnapshot.get("windowMs")) == window,
                "retry snapshot exposes its configured hard window");
        check(((Long) initialSnapshot.get("startedAtMs")) == 100L
                        && ((Long) initialSnapshot.get("deadlineAtMs")) == 100L + window,
                "retry snapshot exposes cycle start and saturated deadline");
        check(((Long) initialSnapshot.get("nextAtMs")) == 100L
                        && ((Long) initialSnapshot.get("remainingWindowMs")) == window,
                "retry snapshot exposes next due time and remaining window");
        check(Boolean.TRUE.equals(initialSnapshot.get("nextAttemptDue"))
                        && Boolean.FALSE.equals(initialSnapshot.get("windowExpired")),
                "retry snapshot distinguishes an immediately due attempt from an expired window");
        check("RETRY_AFTER".equals(initialSnapshot.get("lastAction")),
                "retry snapshot records the action that opened the cycle");
        r.abandon("reset test setup");
        r = new KingTunReleaseRetry(window);

        check(r.onAttempt(0L, true, true) == Action.NOOP, "attempt while IDLE is NOOP");
        check(r.request(1_000L, "stop failed"), "first request starts a cycle");
        check(!r.request(2_000L, "again"), "second request while pending is a no-op");
        check(r.isPending(), "pending after request");
        check(r.delayUntilNextMs(1_000L) == 0L, "first attempt is due immediately");
        check(r.lastReason().equals("stop failed"), "reason of the first request is kept");
        check(r.onAttempt(-1L, true, true) == Action.NOOP,
                "negative callback timestamp cannot release the TUN");
        check(r.isPending() && r.attempts() == 0,
                "invalid callback timestamp leaves the retry cycle unchanged");

        // No premature release: unverified attempts never release, however many.
        Action last = null;
        long now = 1_000L;
        for (int i = 0; i < 3; i++) {
            last = r.onAttempt(now, true, false);
            check(last == Action.RETRY_AFTER, "unverified attempt schedules a retry (attempt " + i + ")");
            check(r.isPending(), "still pending after unverified attempt " + i);
            long delay = r.delayUntilNextMs(now);
            if (i < 2) {
                int attemptsBeforeEarlyCallback = r.attempts();
                check(r.onAttempt(now + Math.max(1L, delay - 1L), true, false) == Action.RETRY_AFTER,
                        "early duplicate callback is deferred until its scheduled due time");
                check(r.attempts() == attemptsBeforeEarlyCallback,
                        "early callback does not consume a native retry attempt");
            }
            now += delay;
        }
        check(r.attempts() == 3, "three native attempts counted (got " + r.attempts() + ")");
        check("RETRY_AFTER".equals(r.snapshot(now).get("lastAction")),
                "retry snapshot retains the latest retry decision");
        java.util.Map<String, Object> monotonicSnapshot = r.snapshot(now);
        java.util.Map<String, Object> staleSnapshot = r.snapshot(Math.max(0L, now - 10_000L));
        check(((Long) staleSnapshot.get("remainingWindowMs"))
                        .equals((Long) monotonicSnapshot.get("remainingWindowMs")),
                "stale diagnostic timestamp cannot increase the remaining release window");
        check(((Long) staleSnapshot.get("nextDelayMs"))
                        .equals((Long) monotonicSnapshot.get("nextDelayMs")),
                "stale diagnostic timestamp cannot increase the next retry delay");
        check(staleSnapshot.get("nextAttemptDue").equals(monotonicSnapshot.get("nextAttemptDue")),
                "stale diagnostic timestamp cannot rewind attempt readiness");
        check(Boolean.FALSE.equals(initialSnapshot.get("windowExpired")),
                "new retry cycle has not expired its hard window");
        check(r.delayUntilNextMs(Math.max(0L, now - 10_000L))
                        == r.delayUntilNextMs(now),
                "stale direct delay query cannot increase the next retry delay");
        check(r.delayUntilNextMs(-1L) == r.delayUntilNextMs(now),
                "negative direct delay query is clamped to monotonic cycle time");

        // Backoff doubles: 1 s, 2 s, 4 s from the attempt count.
        check(KingTunReleaseRetry.delayFor(1) == 1_000L, "backoff level 1 is 1 s");
        check(KingTunReleaseRetry.delayFor(2) == 2_000L, "backoff level 2 is 2 s");
        check(KingTunReleaseRetry.delayFor(3) == 4_000L, "backoff level 3 is 4 s");
        check(KingTunReleaseRetry.delayFor(7) == 60_000L, "backoff capped at MAX_MS");
        check(KingTunReleaseRetry.delayFor(500) == 60_000L, "very large attempt count does not overflow");
        KingTunReleaseRetry saturatedAttempts = new KingTunReleaseRetry(window);
        saturatedAttempts.request(0L, "attempt counter boundary");
        java.lang.reflect.Field attemptsField = KingTunReleaseRetry.class.getDeclaredField("attempts");
        attemptsField.setAccessible(true);
        attemptsField.setInt(saturatedAttempts, Integer.MAX_VALUE);
        check(saturatedAttempts.onAttempt(1L, true, false) == Action.RETRY_AFTER,
                "attempt counter saturation does not interrupt retry scheduling");
        check(saturatedAttempts.attempts() == Integer.MAX_VALUE,
                "attempt counter saturates instead of wrapping negative");
        check(KingTunReleaseRetry.delayFor(0) == 1_000L, "attempt 0 treated as level 1");

        // Verified stop releases exactly once and clears the cycle.
        KingTunReleaseRetry v = new KingTunReleaseRetry(window);
        v.request(0L, "x");
        check(v.onAttempt(0L, true, true) == Action.RELEASED, "verified stop releases the TUN");
        check(v.state() == State.IDLE, "IDLE after release");
        check(v.attempts() == 0, "attempt count reset after release");
        check("RELEASED".equals(v.snapshot(1L).get("lastAction")),
                "completed cycle retains verified release outcome for diagnostics");
        check(v.onAttempt(10L, true, true) == Action.NOOP, "second release is a NOOP");
        check(v.request(20L, "later"), "a new failure after release starts a new cycle");

        // Lock busy: deferred, not counted as a native attempt.
        KingTunReleaseRetry b = new KingTunReleaseRetry(window);
        b.request(0L, "busy");
        check(b.onAttempt(0L, false, false) == Action.RETRY_AFTER, "busy lock defers");
        check(b.attempts() == 0, "busy lock does not count a native attempt");
        check(b.isPending(), "busy lock keeps the release pending");
        check(b.onAttempt(1_000L, false, true) == Action.RETRY_AFTER,
                "a verified stop cannot release without the lock");

        // Window: scheduled times never exceed the deadline; the attempt past it blocks.
        KingTunReleaseRetry w = new KingTunReleaseRetry(window);
        w.request(0L, "stuck");
        long t = 0L;
        Action outcome = Action.RETRY_AFTER;
        int guard = 0;
        while (outcome == Action.RETRY_AFTER && guard++ < 1_000) {
            t += w.delayUntilNextMs(t);
            outcome = w.onAttempt(t, true, false);
            if (outcome == Action.RETRY_AFTER) {
                check(t + w.delayUntilNextMs(t) <= window, "next attempt never after the window");
            }
        }
        check(outcome == Action.BLOCKED, "window ends in BLOCKED");
        check(w.state() == State.BLOCKED, "state BLOCKED");
        check(Boolean.TRUE.equals(w.snapshot(t).get("windowExpired")),
                "blocked retry retains evidence that its hard window expired");
        check(Boolean.FALSE.equals(w.snapshot(t).get("nextAttemptDue")),
                "blocked retry does not advertise a runnable attempt");
        check(t >= window, "blocked at or after the window (t=" + t + ")");
        check(t <= window, "blocked exactly at the window, not later (t=" + t + ")");
        check(w.attempts() > 0, "native attempts were made before blocking");
        check(w.onAttempt(t + 1L, true, true) == Action.NOOP, "BLOCKED ignores later observations");
        check(!w.request(t + 2L, "retry please"), "BLOCKED is terminal: no re-arm in this process");
        check(w.isPending() == false, "BLOCKED is not pending");

        // Busy lock alone can still reach the deadline: no native attempt needed to block.
        KingTunReleaseRetry bw = new KingTunReleaseRetry(window);
        bw.request(0L, "busy forever");
        long bt = 0L;
        Action bo = Action.RETRY_AFTER;
        int g2 = 0;
        while (bo == Action.RETRY_AFTER && g2++ < 1_000) {
            bt += bw.delayUntilNextMs(bt);
            bo = bw.onAttempt(bt, false, false);
        }
        check(bo == Action.BLOCKED, "busy lock until the deadline ends BLOCKED");
        check(bw.attempts() == 0, "busy-only cycle counts no native attempts");
        check(bt == window, "busy-only cycle blocks exactly at the window");

        // Cycle identifiers must fail closed at exhaustion rather than alias stale callbacks.
        KingTunReleaseRetry exhausted = new KingTunReleaseRetry(window);
        java.lang.reflect.Field cycleField = KingTunReleaseRetry.class.getDeclaredField("cycle");
        cycleField.setAccessible(true);
        cycleField.setLong(exhausted, Long.MAX_VALUE);
        check(!exhausted.request(0L, "exhausted"), "cycle ID exhaustion refuses a new request");
        check(exhausted.state() == State.IDLE && exhausted.cycle() == Long.MAX_VALUE,
                "failed request leaves retry state unchanged");
        KingTunReleaseRetry exhaustedRearm = new KingTunReleaseRetry(window);
        exhaustedRearm.request(0L, "initial");
        exhaustedRearm.abandon("blocked");
        cycleField.setLong(exhaustedRearm, Long.MAX_VALUE);
        check(!exhaustedRearm.rearm(1L, "exhausted"), "cycle ID exhaustion refuses rearm");
        check(exhaustedRearm.state() == State.BLOCKED && exhaustedRearm.cycle() == Long.MAX_VALUE,
                "failed rearm preserves BLOCKED state");

        // abandon(): ends a pending cycle as BLOCKED; not allowed when not pending.
        KingTunReleaseRetry ab = new KingTunReleaseRetry(window);
        check(!ab.abandon("idle"), "abandon while IDLE is refused");
        ab.request(0L, "x");
        check(ab.abandon("service destroyed"), "abandon while pending succeeds");
        check(ab.state() == State.BLOCKED, "abandon yields BLOCKED");
        check("BLOCKED".equals(ab.snapshot(1L).get("lastAction")),
                "abandoned cycle exposes BLOCKED as its last action");
        check(ab.lastReason().contains("destroyed") || ab.lastReason().equals("service destroyed"),
                "abandon keeps its reason");
        check(ab.onAttempt(1L, true, true) == Action.NOOP, "abandoned cycle ignores observations");

        System.out.println("KingTunReleaseRetryCheck: " + checks + " assertions passed");
    }
}
