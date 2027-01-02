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

        /** True when this observation belongs to the expected epoch. */
        boolean belongsTo(long expectedGeneration) {
            return generation == expectedGeneration;
        }

        /** Requires a monotonic timestamp and a bounded evidence age. */
        boolean isFresh(long nowNanos, long maxAgeNanos) {
            if (maxAgeNanos < 0L) return false;
            // nanoTime is an arbitrary wrapping counter: subtraction, not ordering,
            // determines elapsed time across Long.MAX_VALUE -> Long.MIN_VALUE.
            long age = nowNanos - observedAtNanos;
            return age >= 0L && age <= maxAgeNanos;
        }

        boolean isVerifiedRunning(long expectedGeneration, long nowNanos, long maxAgeNanos) {
            return belongsTo(expectedGeneration) && state == State.RUNNING
                    && isFresh(nowNanos, maxAgeNanos);
        }

        boolean isVerifiedStopped(long expectedGeneration, long nowNanos, long maxAgeNanos) {
            return belongsTo(expectedGeneration) && state == State.STOPPED
                    && isFresh(nowNanos, maxAgeNanos);
        }

        /** Fresh STOPPED evidence for the matching generation is required for TUN release. */
        boolean authorizesTunRelease(long expectedGeneration, long nowNanos, long maxAgeNanos) {
            return isVerifiedStopped(expectedGeneration, nowNanos, maxAgeNanos);
        }
    }

    private long generation;
    private long lastObservedAtNanos;
    private boolean hasObservation;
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
        // nanoTime wraps; a negative elapsed delta is a regression. The first
        // observation is accepted regardless of the arbitrary clock origin.
        if (expectedGeneration != generation
                || (hasObservation && observedAtNanos - lastObservedAtNanos < 0L)) {
            return false;
        }
        lastObservedAtNanos = observedAtNanos;
        hasObservation = true;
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
