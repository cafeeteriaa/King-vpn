package com.kingvpn.king_vpn;

/** Boundary checks for monotonic deadline arithmetic used by retry and backoff. */
public final class KingDeadlineMathCheck {
    private static int checks;
    private static void check(boolean ok, String message) {
        checks++;
        if (!ok) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        check(KingDeadlineMath.addSaturated(10L, 20L) == 30L, "ordinary addition");
        check(KingDeadlineMath.addSaturated(Long.MAX_VALUE - 4L, 10L) == Long.MAX_VALUE,
                "positive overflow saturates");
        check(KingDeadlineMath.addSaturated(Long.MIN_VALUE, 10L) == Long.MIN_VALUE + 10L,
                "negative monotonic origin remains valid");
        check(KingDeadlineMath.nonNegativeDifference(30L, 10L) == 20L,
                "ordinary difference");
        check(KingDeadlineMath.nonNegativeDifference(10L, 30L) == 0L,
                "past deadline has zero remaining");
        check(KingDeadlineMath.nonNegativeDifference(Long.MAX_VALUE, Long.MIN_VALUE) == Long.MAX_VALUE,
                "difference overflow saturates");
        check(KingDeadlineMath.nonNegativeDifference(Long.MAX_VALUE, Long.MAX_VALUE) == 0L,
                "equal deadline is due");
        boolean rejected = false;
        try { KingDeadlineMath.addSaturated(0L, -1L); }
        catch (IllegalArgumentException expected) { rejected = true; }
        check(rejected, "negative delta rejected");

        KingTunReleaseRetry retry = new KingTunReleaseRetry(1_000L);
        check(retry.request(Long.MAX_VALUE - 500L, "near clock limit"), "boundary retry starts");
        check(retry.delayUntilNextMs(Long.MAX_VALUE - 500L) == 0L, "first attempt due immediately");
        check(retry.onAttempt(Long.MAX_VALUE - 500L, true, false)
                == KingTunReleaseRetry.Action.RETRY_AFTER, "boundary retry remains pending");
        check(retry.delayUntilNextMs(Long.MAX_VALUE - 500L) == 500L,
                "retry remaining time clamps at saturated deadline");
        check(retry.onAttempt(Long.MAX_VALUE, true, false)
                == KingTunReleaseRetry.Action.BLOCKED, "retry blocks exactly at saturated deadline");

        KingStartBackoff backoff = new KingStartBackoff();
        backoff.recordFailure(Long.MAX_VALUE - 500L, "boundary");
        check(backoff.retryAfterMs(Long.MAX_VALUE - 500L) == 500L,
                "backoff remaining time clamps at saturated deadline");
        check(!backoff.allowedAt(Long.MAX_VALUE - 1L), "backoff still active before saturated deadline");
        check(backoff.allowedAt(Long.MAX_VALUE), "backoff opens at saturated deadline");

        KingStartBackoff negativeOrigin = new KingStartBackoff();
        negativeOrigin.recordFailure(Long.MIN_VALUE, "negative nanoTime origin");
        check(negativeOrigin.retryAfterMs(Long.MIN_VALUE) == 1_000L,
                "negative monotonic origin keeps exact backoff interval");

        System.out.println("OK KingDeadlineMathCheck: " + checks + " assertions passed");
    }
}
