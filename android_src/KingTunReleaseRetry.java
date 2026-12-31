package com.kingvpn.king_vpn;

/**
 * Sole owner of retries for releasing the TUN after a native stop could not be verified.
 * Pure logic: the caller supplies time and every observation, so each decision is
 * deterministic and testable. Performs no I/O and calls no native code.
 *
 * Rules:
 *  - request() is idempotent. Repeated requests while PENDING do not reset the schedule
 *    or the attempt count.
 *  - The TUN may be released only after a verified stop (onAttempt with verifiedStopped).
 *  - Retry spacing reuses KingStartBackoff's provisional schedule (BASE_MS doubling to
 *    MAX_MS). The values are not measured and are not claimed to be optimal.
 *  - The window is a hard deadline measured from request(). Scheduled times are capped at
 *    the deadline, so no attempt happens after it. The service passes its hung-native
 *    limit as the window: past that point the process restart path reclaims the TUN.
 *  - When the window ends without verification the state becomes BLOCKED. The TUN stays
 *    owned. BLOCKED is terminal for this process: request() does not re-arm it.
 *  - An attempt that could not take the core lock is not a native attempt and does not
 *    increase the attempt count. It is only deferred.
 */
final class KingTunReleaseRetry {

    enum Action { NOOP, RELEASED, RETRY_AFTER, BLOCKED }

    enum State { IDLE, PENDING, BLOCKED }

    private final long windowMs;
    private State state = State.IDLE;
    private long startedAtMs;
    /** Highest monotonic timestamp observed in this cycle; stale callbacks cannot rewind it. */
    private long lastObservedAtMs;
    private long nextAtMs;
    private int attempts;
    private long cycle;
    private String lastReason = "";
    /** Last state-machine decision, retained after completion for post-mortem diagnostics. */
    private Action lastAction = Action.NOOP;

    KingTunReleaseRetry(long windowMs) {
        if (windowMs <= 0L) throw new IllegalArgumentException("window must be positive");
        this.windowMs = windowMs;
    }

    synchronized State state() { return state; }

    synchronized boolean isPending() { return state == State.PENDING; }

    synchronized int attempts() { return attempts; }

    /**
     * Identifier of the current release cycle. It changes whenever a cycle starts or is
     * re-armed. A scheduled attempt captures it, and an attempt whose cycle is no longer
     * current does nothing: a stale scheduled task cannot act on a newer cycle.
     */
    synchronized long cycle() { return cycle; }

    synchronized String lastReason() { return lastReason; }

    /** Immutable retry-cycle diagnostics; does not advance or otherwise mutate the schedule. */
    synchronized java.util.Map<String, Object> snapshot(long nowMs) {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("state", state.name());
        out.put("pending", state == State.PENDING);
        out.put("cycle", cycle);
        out.put("attempts", attempts);
        out.put("windowMs", windowMs);
        out.put("startedAtMs", state == State.IDLE ? 0L : startedAtMs);
        out.put("lastObservedAtMs", state == State.IDLE ? 0L : lastObservedAtMs);
        out.put("nextAtMs", state == State.PENDING ? nextAtMs : 0L);
        long deadlineAtMs = state == State.IDLE ? 0L
                : KingDeadlineMath.addSaturated(startedAtMs, windowMs);
        out.put("deadlineAtMs", deadlineAtMs);
        // Diagnostic reads must obey the same monotonic-time rule as retry decisions.
        // A stale caller timestamp may not make the remaining window or next delay grow.
        long observedNowMs = Math.max(lastObservedAtMs, Math.max(0L, nowMs));
        out.put("remainingWindowMs", state == State.PENDING
                ? KingDeadlineMath.nonNegativeDifference(deadlineAtMs, observedNowMs) : 0L);
        out.put("nextDelayMs", state == State.PENDING
                ? delayUntilNextMs(observedNowMs) : 0L);
        out.put("nextAttemptDue", state == State.PENDING && observedNowMs >= nextAtMs);
        out.put("windowExpired", state == State.PENDING && observedNowMs >= deadlineAtMs);
        out.put("lastReason", lastReason);
        out.put("lastAction", lastAction.name());
        return java.util.Collections.unmodifiableMap(out);
    }

    /** Milliseconds until the next scheduled attempt, or 0 when none is pending. */
    synchronized long delayUntilNextMs(long nowMs) {
        if (state != State.PENDING) return 0L;
        // The service may query this after a newer callback has already advanced time.
        // Clamp stale and negative observations to the cycle's monotonic high-water mark.
        long effectiveNowMs = Math.max(lastObservedAtMs, Math.max(0L, nowMs));
        return KingDeadlineMath.nonNegativeDifference(nextAtMs, effectiveNowMs);
    }

    /** Starts a release cycle. Returns true only when this call started one. */
    synchronized boolean request(long nowMs, String reason) {
        if (nowMs < 0L || state != State.IDLE || cycle == Long.MAX_VALUE) return false;
        // A cycle ID is captured by scheduled callbacks; never wrap and alias a stale task.
        state = State.PENDING;
        cycle++;
        startedAtMs = nowMs;
        lastObservedAtMs = nowMs;
        nextAtMs = nowMs;
        attempts = 0;
        lastReason = reason == null ? "" : reason;
        lastAction = Action.RETRY_AFTER;
        return true;
    }

    /**
     * Explicit recovery from BLOCKED: starts a new cycle with a new window. Only the owner
     * calls this, from a live stop or attempt. request() still never re-arms a BLOCKED cycle.
     */
    synchronized boolean rearm(long nowMs, String reason) {
        if (nowMs < 0L || state != State.BLOCKED || cycle == Long.MAX_VALUE) return false;
        // Keep cycle identity monotonic so delayed callbacks can never match a reused ID.
        state = State.PENDING;
        cycle++;
        startedAtMs = nowMs;
        lastObservedAtMs = nowMs;
        nextAtMs = nowMs;
        attempts = 0;
        lastReason = reason == null ? "" : reason;
        lastAction = Action.RETRY_AFTER;
        return true;
    }

    /**
     * Records the outcome of one scheduled attempt.
     *
     * @param lockAcquired    the core lock was obtained for this attempt
     * @param verifiedStopped the native core was verified stopped, so the TUN may be released
     */
    synchronized Action onAttempt(long nowMs, boolean lockAcquired, boolean verifiedStopped) {
        if (state != State.PENDING || nowMs < 0L) return Action.NOOP;
        // Scheduled callbacks can arrive late or with a stale timestamp after executor
        // contention. Never move the retry schedule or hard deadline backwards.
        final long effectiveNowMs = Math.max(lastObservedAtMs, Math.max(0L, nowMs));
        lastObservedAtMs = effectiveNowMs;
        // A scheduler callback may be duplicated or delivered before its due time.
        // Do not let an early callback bypass exponential spacing or consume an attempt.
        if (effectiveNowMs < nextAtMs) {
            lastAction = Action.RETRY_AFTER;
            return Action.RETRY_AFTER;
        }
        if (lockAcquired && verifiedStopped) {
            state = State.IDLE;
            attempts = 0;
            lastReason = "";
            lastAction = Action.RELEASED;
            return Action.RELEASED;
        }
        if (lockAcquired && attempts < Integer.MAX_VALUE) attempts++;
        final long deadline = KingDeadlineMath.addSaturated(startedAtMs, windowMs);
        if (effectiveNowMs >= deadline) {
            state = State.BLOCKED;
            lastReason = "native stop not verified within the release window; TUN retained";
            lastAction = Action.BLOCKED;
            return Action.BLOCKED;
        }
        nextAtMs = Math.min(deadline, KingDeadlineMath.addSaturated(effectiveNowMs, delayFor(Math.max(1, attempts))));
        lastReason = lockAcquired ? "native stop not verified; retrying"
                : "core lock busy; release deferred";
        lastAction = Action.RETRY_AFTER;
        return Action.RETRY_AFTER;
    }

    /**
     * Ends a pending cycle without verification, e.g. when no retry can be scheduled any more.
     * The TUN stays owned and the state becomes BLOCKED.
     */
    synchronized boolean abandon(String reason) {
        if (state != State.PENDING) return false;
        state = State.BLOCKED;
        lastReason = reason == null ? "" : reason;
        lastAction = Action.BLOCKED;
        return true;
    }

    static long delayFor(int attempt) {
        int shift = Math.min(Math.max(attempt, 1) - 1, 16);
        return Math.min(KingStartBackoff.MAX_MS, KingStartBackoff.BASE_MS << shift);
    }
}
