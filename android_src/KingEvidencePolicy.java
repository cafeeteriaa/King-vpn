package com.kingvpn.king_vpn;

/**
 * Thresholds for transport evidence. Every number that decides whether a measurement counts lives here,
 * so the rules are read in one place and tested directly.
 */
public final class KingEvidencePolicy {

    /** A run older than this no longer counts as evidence. */
    public static final long TTL_MS = 30L * 60L * 1000L;
    /** Transfers smaller than this are too short to give a reliable throughput. */
    public static final long MIN_TRANSFER_BYTES = 256L * 1024L;
    /** Runs with a successful latency needed before a median latency is reported. */
    public static final int MIN_LATENCY_RUNS = 3;
    /** Probes needed before a packet-loss percentage is reported. */
    public static final int MIN_LOSS_PROBES = 10;
    /** Successful throughput runs needed before stability is reported. */
    public static final int MIN_STABILITY_RUNS = 3;
    /** Newest runs kept per (config, core) pair. */
    public static final int MAX_RUNS_PER_KEY = 20;
    /** Distinct (config, core) pairs kept in memory; the oldest pair is dropped first. */
    public static final int MAX_KEYS = 500;

    private KingEvidencePolicy() {}

    /** True when the observation is not in the future and is within the TTL. */
    public static boolean isFresh(long observedAtMs, long nowMs) {
        // Compare before subtracting: invalid negative clocks can overflow a direct age calculation.
        if (observedAtMs <= 0L || nowMs < observedAtMs) return false;
        return nowMs - observedAtMs <= TTL_MS;
    }
}
