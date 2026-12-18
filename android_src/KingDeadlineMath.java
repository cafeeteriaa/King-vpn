package com.kingvpn.king_vpn;

/** Overflow-safe monotonic deadline arithmetic shared by retry and backoff policies. */
final class KingDeadlineMath {
    private KingDeadlineMath() {}

    static long addSaturated(long value, long positiveDelta) {
        if (positiveDelta < 0L) throw new IllegalArgumentException("delta must be non-negative");
        try {
            return Math.addExact(value, positiveDelta);
        } catch (ArithmeticException overflow) {
            return Long.MAX_VALUE;
        }
    }

    static long nonNegativeDifference(long later, long earlier) {
        if (later <= earlier) return 0L;
        try {
            return Math.subtractExact(later, earlier);
        } catch (ArithmeticException overflow) {
            return Long.MAX_VALUE;
        }
    }
}
