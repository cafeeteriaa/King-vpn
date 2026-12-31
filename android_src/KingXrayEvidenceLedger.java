package com.kingvpn.king_vpn;

/**
 * Generation-scoped evidence for Xray runtime state.
 *
 * A state observation is usable only for the attempt generation that requested it.
 * UNKNOWN is deliberately non-authoritative: it can never authorize TUN release.
 * This ledger is additive and does not own native calls, lifecycle transitions, or TUNs.
 */
final class KingXrayEvidenceLedger {
    enum State { RUNNING, STOPPED, UNKNOWN }

    static final class Snapshot {
        final long generation;
        final long observedAtNanos;
        final State state;
        final String detail;

        private Snapshot(long generation, long observedAtNanos, State state, String detail) {
            this.generation = generation;
            this.observedAtNanos = observedAtNanos;
            this.state = state;
            this.detail = detail;
        }

        boolean authorizesTunRelease(long expectedGeneration) {
            return generation == expectedGeneration && state == State.STOPPED;
        }

        /** Requires a monotonic timestamp and a bounded evidence age. */
        boolean authorizesTunRelease(long expectedGeneration, long nowNanos, long maxAgeNanos) {
            if (maxAgeNanos < 0L || nowNanos < observedAtNanos) return false;
            long age = nowNanos - observedAtNanos;
            return age >= 0L && age <= maxAgeNanos && authorizesTunRelease(expectedGeneration);
        }
    }

    private long generation;
    private long lastObservedAtNanos = Long.MIN_VALUE;
    private Snapshot latest = new Snapshot(0L, Long.MIN_VALUE, State.UNKNOWN, "no native evidence");

    /** Starts a new evidence epoch; observations from every earlier epoch become stale. */
    synchronized long beginGeneration() {
        if (generation == Long.MAX_VALUE) {
            throw new IllegalStateException("Xray evidence generation exhausted");
        }
        generation++;
        latest = new Snapshot(generation, lastObservedAtNanos, State.UNKNOWN,
                "awaiting native state evidence");
        return generation;
    }

    /**
     * Records a native observation only for the active generation and in monotonic time.
     * Returns false for stale generations or regressing timestamps; neither can overwrite evidence.
     */
    synchronized boolean record(long expectedGeneration, State state,
                                long observedAtNanos, String detail) {
        if (state == null) throw new IllegalArgumentException("state is required");
        if (expectedGeneration != generation || observedAtNanos < lastObservedAtNanos) {
            return false;
        }
        lastObservedAtNanos = observedAtNanos;
        latest = new Snapshot(generation, observedAtNanos, state,
                detail == null ? "" : detail);
        return true;
    }

    synchronized Snapshot snapshot() { return latest; }

    synchronized boolean authorizesTunRelease(long expectedGeneration) {
        return latest.authorizesTunRelease(expectedGeneration);
    }

    synchronized boolean authorizesTunRelease(long expectedGeneration,
                                              long nowNanos, long maxAgeNanos) {
        return latest.authorizesTunRelease(expectedGeneration, nowNanos, maxAgeNanos);
    }

    synchronized long generation() { return generation; }
}
