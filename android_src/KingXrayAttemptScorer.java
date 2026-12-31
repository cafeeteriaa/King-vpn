package com.kingvpn.king_vpn;

/**
 * Converts retained Xray attempt telemetry into a non-blocking health signal.
 *
 * This scorer never rejects a candidate, changes protocol availability, or
 * imposes a retry ceiling. Callers may use the score as one input to their
 * existing selection policy; a missing snapshot receives the neutral score.
 */
public final class KingXrayAttemptScorer {
    public static final int NEUTRAL_SCORE = 50;
    public static final int MIN_SCORE = 0;
    public static final int MAX_SCORE = 100;

    private KingXrayAttemptScorer() { }

    /**
     * Scores a candidate from its bounded attempt snapshot.
     *
     * Success ratio contributes up to 60 points, recent success contributes up
     * to 20, and consecutive failures subtract at most 20. Cancellation is
     * intentionally not treated as endpoint failure. The result is advisory.
     */
    public static int score(KingXrayAttemptLedger.Snapshot snapshot, long nowMs) {
        if (snapshot == null || snapshot.attempts <= 0L) return NEUTRAL_SCORE;

        long decisive = saturatedAdd(snapshot.successes,
                saturatedAdd(snapshot.failures,
                        saturatedAdd(snapshot.timeouts, snapshot.recoveryRequired)));
        int reliability = decisive == 0L ? 30
                : (int) Math.min(60L, (snapshot.successes * 60L) / decisive);

        int recency = 0;
        if (snapshot.lastSuccessMs >= 0L && nowMs >= snapshot.lastSuccessMs) {
            long age = nowMs - snapshot.lastSuccessMs;
            if (age <= 60_000L) recency = 20;
            else if (age <= 300_000L) recency = 15;
            else if (age <= 1_800_000L) recency = 10;
            else if (age <= 7_200_000L) recency = 5;
        }

        long failurePenalty = Math.min(20L, snapshot.consecutiveFailures * 5L);
        long result = (long) reliability + recency - failurePenalty;
        return (int) Math.max(MIN_SCORE, Math.min(MAX_SCORE, result));
    }

    /** Returns a stable diagnostic label without exposing candidate data. */
    public static String band(int score) {
        int bounded = Math.max(MIN_SCORE, Math.min(MAX_SCORE, score));
        if (bounded >= 80) return "HEALTHY";
        if (bounded >= 60) return "GOOD";
        if (bounded >= 40) return "DEGRADED";
        return "POOR";
    }

    private static long saturatedAdd(long left, long right) {
        return Long.MAX_VALUE - left < right ? Long.MAX_VALUE : left + right;
    }
}
