package com.kingvpn.king_vpn;

/**
 * Restart backoff for one core's start attempts. Pure logic: time is supplied by the caller,
 * so every decision is deterministic and testable.
 *
 *  - Each recorded failure doubles the delay (BASE_MS, 2*BASE_MS, ...) up to MAX_MS.
 *  - A confirmed success (RUNNING) resets the counter.
 *  - Backoff only defers automatic or repeated starts. It never blocks a stop, and it never
 *    hides a failure: the last failure reason stays visible to the host for diagnostics.
 *
 * The constants are provisional policy values, not measured evidence; they are kept here,
 * in one place, so a later session can replace them with measured values.
 */
final class KingStartBackoff {
    static final long BASE_MS = 1_000L;
    static final long MAX_MS = 60_000L;
    private static final int MAX_SHIFT = 16;

    private int consecutiveFailures;
    private long nextAllowedAtMs;
    private String lastReason = "";

    /** True when a start may proceed at {@code nowMs}. */
    synchronized boolean allowedAt(long nowMs) {
        return consecutiveFailures == 0 || nowMs >= nextAllowedAtMs;
    }

    /** Milliseconds until the next start is allowed, or 0 when allowed now. */
    synchronized long retryAfterMs(long nowMs) {
        return consecutiveFailures == 0 ? 0L : KingDeadlineMath.nonNegativeDifference(nextAllowedAtMs, nowMs);
    }

    synchronized void recordFailure(long nowMs, String reason) {
        // Keep the diagnostic counter monotonic; overflow must not reset the delay policy.
        if (consecutiveFailures < Integer.MAX_VALUE) consecutiveFailures++;
        int shift = Math.min(consecutiveFailures - 1, MAX_SHIFT);
        long delay = Math.min(MAX_MS, BASE_MS << shift);
        nextAllowedAtMs = KingDeadlineMath.addSaturated(nowMs, delay);
        lastReason = reason == null ? "" : reason;
    }

    synchronized void recordSuccess() {
        consecutiveFailures = 0;
        nextAllowedAtMs = 0L;
        lastReason = "";
    }

    synchronized int failures() { return consecutiveFailures; }

    synchronized String lastReason() { return lastReason; }

    /** Immutable diagnostics captured under the same monitor as the policy state. */
    synchronized java.util.Map<String, Object> snapshot(long nowMs) {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("consecutiveFailures", consecutiveFailures);
        out.put("baseDelayMs", BASE_MS);
        out.put("maxDelayMs", MAX_MS);
        out.put("nextAllowedAtMs", nextAllowedAtMs);
        out.put("retryAfterMs", retryAfterMs(nowMs));
        out.put("lastFailureReason", lastReason);
        return java.util.Collections.unmodifiableMap(out);
    }
}
