package com.kingvpn.king_vpn;

/** Overflow-safe monotonic deadline arithmetic shared by retry and backoff policies. */
final class KingDeadlineMath {
    private KingDeadlineMath() {}

    static long addSaturated(long value, long positiveDelta) {
        if (positiveDelta < 0L) throw new IllegalArgumentException("delta must be non-negative");
        if (value > Long.MAX_VALUE - positiveDelta) return Long.MAX_VALUE;
        return value + positiveDelta;
    }

    static long nonNegativeDifference(long later, long earlier) {
        if (later <= earlier) return 0L;
        if (earlier < 0L && later > Long.MAX_VALUE + earlier) return Long.MAX_VALUE;
        return later - earlier;
    }
}
