package com.kingvpn.king_vpn;

/**
 * Direct contract for KingLiveMeasurement.clampTimeoutMs: every socket timeout is bounded by the time left in the
 * run, is never 0 (0 means infinite in HttpURLConnection and Socket), and never overflows an int.
 *
 * Session 30 addition. Session 29 mutation testing left "remove the per-read clamp" SURVIVED, because the watcher
 * also closes the socket at the deadline. This check pins the clamp itself, so removing it is caught directly.
 */
public final class KingClampBoundCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        // The remaining run budget bounds a larger configured timeout.
        check(KingLiveMeasurement.clampTimeoutMs(10_000, 500L) == 500, "timeout is bounded by the time left");
        check(KingLiveMeasurement.clampTimeoutMs(10_000, 1L) == 1, "one millisecond left gives a one millisecond timeout");

        // A configured timeout below the remaining budget is kept as configured.
        check(KingLiveMeasurement.clampTimeoutMs(300, 5_000L) == 300, "configured timeout below the budget is kept");

        // The budget is exhausted or negative: the timeout is still 1 ms, never 0 and never negative.
        check(KingLiveMeasurement.clampTimeoutMs(10_000, 0L) == 1, "zero budget gives 1 ms, not 0");
        check(KingLiveMeasurement.clampTimeoutMs(10_000, -5L) == 1, "negative budget gives 1 ms, not 0");

        // A configured 0 means infinite to the platform APIs, so it must become a positive bound.
        check(KingLiveMeasurement.clampTimeoutMs(0, 5_000L) == 1, "configured 0 is never passed through as infinite");

        // Large values must not overflow the int range.
        check(KingLiveMeasurement.clampTimeoutMs(Integer.MAX_VALUE, Long.MAX_VALUE) == Integer.MAX_VALUE,
                "huge configured timeout with a huge budget stays at Integer.MAX_VALUE");
        check(KingLiveMeasurement.clampTimeoutMs(10_000, Long.MAX_VALUE) == 10_000,
                "huge budget does not inflate a configured timeout");

        // The result is always positive for any input combination sampled here.
        int[] configured = {0, 1, 300, 10_000, Integer.MAX_VALUE};
        long[] budgets = {-1L, 0L, 1L, 499L, 5_000L, Long.MAX_VALUE};
        for (int c : configured) {
            for (long b : budgets) {
                check(KingLiveMeasurement.clampTimeoutMs(c, b) >= 1, "clamp is always >= 1 (c=" + c + ", b=" + b + ")");
            }
        }

        System.out.println("OK KingClampBoundCheck " + checks + " checks");
    }
}
