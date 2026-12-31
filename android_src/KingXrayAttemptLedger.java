package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Thread-safe, bounded attempt history for Xray failover decisions.
 *
 * The ledger deliberately stores opaque candidate identifiers rather than server
 * configuration strings, credentials, addresses, or traffic payloads. Callers may
 * use the same identifier they already use for a candidate's stable identity.
 *
 * It is an additive runtime primitive: it does not start/stop transports, mutate
 * capability verification state, or change the existing failover order.
 */
public final class KingXrayAttemptLedger {
    public static final int DEFAULT_MAX_CANDIDATES = 512;
    public static final int DEFAULT_HISTORY_PER_CANDIDATE = 32;

    public enum Outcome {
        CONNECTED,
        CONNECT_FAILED,
        TIMED_OUT,
        CANCELLED,
        RECOVERY_REQUIRED
    }

    public static final class Attempt {
        public final long sequence;
        public final long timestampMs;
        public final Outcome outcome;
        public final long durationMs;
        public final String reason;

        private Attempt(long sequence, long timestampMs, Outcome outcome,
                        long durationMs, String reason) {
            this.sequence = sequence;
            this.timestampMs = timestampMs;
            this.outcome = outcome;
            this.durationMs = durationMs;
            this.reason = reason;
        }
    }

    public static final class Snapshot {
        public final String candidateId;
        public final long attempts;
        public final long successes;
        public final long failures;
        public final long timeouts;
        public final long cancellations;
        public final long recoveryRequired;
        public final long lastAttemptMs;
        public final long lastSuccessMs;
        public final long consecutiveFailures;
        public final long averageSuccessDurationMs;
        public final List<Attempt> history;

        private Snapshot(String candidateId, Stats s) {
            this.candidateId = candidateId;
            this.attempts = s.attempts;
            this.successes = s.successes;
            this.failures = s.failures;
            this.timeouts = s.timeouts;
            this.cancellations = s.cancellations;
            this.recoveryRequired = s.recoveryRequired;
            this.lastAttemptMs = s.lastAttemptMs;
            this.lastSuccessMs = s.lastSuccessMs;
            this.consecutiveFailures = s.consecutiveFailures;
            this.averageSuccessDurationMs = s.successes == 0L ? -1L : s.successDurationTotal / s.successes;
            this.history = Collections.unmodifiableList(new ArrayList<Attempt>(s.history));
        }
    }

    private static final class Stats {
        long attempts;
        long successes;
        long failures;
        long timeouts;
        long cancellations;
        long recoveryRequired;
        long lastAttemptMs = -1L;
        long lastSuccessMs = -1L;
        long consecutiveFailures;
        long successDurationTotal;
        final List<Attempt> history = new ArrayList<Attempt>();
    }

    private final int maxCandidates;
    private final int historyPerCandidate;
    private final LinkedHashMap<String, Stats> candidates =
            new LinkedHashMap<String, Stats>(16, 0.75f, true);
    private long sequence;
    private long evictedCandidates;

    public KingXrayAttemptLedger() {
        this(DEFAULT_MAX_CANDIDATES, DEFAULT_HISTORY_PER_CANDIDATE);
    }

    public KingXrayAttemptLedger(int maxCandidates, int historyPerCandidate) {
        if (maxCandidates < 1 || historyPerCandidate < 1) {
            throw new IllegalArgumentException("ledger bounds must be positive");
        }
        this.maxCandidates = maxCandidates;
        this.historyPerCandidate = historyPerCandidate;
    }

    /**
     * Records one completed attempt. A timestamp must be non-negative and duration
     * must be non-negative. A null/blank candidate id is rejected to prevent
     * unrelated candidates from being merged into one history.
     */
    public synchronized Snapshot record(String candidateId, Outcome outcome,
                                        long timestampMs, long durationMs, String reason) {
        String id = candidateId == null ? "" : candidateId.trim();
        if (id.isEmpty()) throw new IllegalArgumentException("candidateId is required");
        if (outcome == null) throw new IllegalArgumentException("outcome is required");
        if (timestampMs < 0L || durationMs < 0L) {
            throw new IllegalArgumentException("timestamps and durations must be non-negative");
        }

        Stats s = candidates.get(id);
        if (s == null) {
            s = new Stats();
            candidates.put(id, s);
            trimCandidates();
        }
        sequence = saturatedAdd(sequence, 1L);
        s.attempts = saturatedAdd(s.attempts, 1L);
        s.lastAttemptMs = timestampMs;

        switch (outcome) {
            case CONNECTED:
                s.successes = saturatedAdd(s.successes, 1L);
                s.lastSuccessMs = timestampMs;
                s.consecutiveFailures = 0L;
                s.successDurationTotal = saturatedAdd(s.successDurationTotal, durationMs);
                break;
            case CONNECT_FAILED:
                s.failures = saturatedAdd(s.failures, 1L);
                s.consecutiveFailures = saturatedAdd(s.consecutiveFailures, 1L);
                break;
            case TIMED_OUT:
                s.timeouts = saturatedAdd(s.timeouts, 1L);
                s.consecutiveFailures = saturatedAdd(s.consecutiveFailures, 1L);
                break;
            case CANCELLED:
                s.cancellations = saturatedAdd(s.cancellations, 1L);
                // Cancellation is not evidence that the endpoint is unhealthy.
                break;
            case RECOVERY_REQUIRED:
                s.recoveryRequired = saturatedAdd(s.recoveryRequired, 1L);
                s.consecutiveFailures = saturatedAdd(s.consecutiveFailures, 1L);
                break;
            default:
                throw new IllegalStateException("unhandled outcome " + outcome);
        }

        s.history.add(new Attempt(sequence, timestampMs, outcome, durationMs,
                sanitizeReason(reason)));
        while (s.history.size() > historyPerCandidate) {
            s.history.remove(0);
        }
        return new Snapshot(id, s);
    }

    public synchronized Snapshot snapshot(String candidateId) {
        String id = candidateId == null ? "" : candidateId.trim();
        Stats s = candidates.get(id);
        return s == null ? null : new Snapshot(id, s);
    }

    /** Returns snapshots in current least-recently-used to most-recently-used order. */
    public synchronized List<Snapshot> snapshots() {
        List<Snapshot> out = new ArrayList<Snapshot>(candidates.size());
        for (Map.Entry<String, Stats> e : candidates.entrySet()) {
            out.add(new Snapshot(e.getKey(), e.getValue()));
        }
        return Collections.unmodifiableList(out);
    }

    public synchronized Map<String, Long> diagnostics() {
        Map<String, Long> out = new LinkedHashMap<String, Long>();
        long attempts = 0L;
        long successes = 0L;
        long failures = 0L;
        long timeouts = 0L;
        long cancellations = 0L;
        long recovery = 0L;
        for (Stats s : candidates.values()) {
            attempts = saturatedAdd(attempts, s.attempts);
            successes = saturatedAdd(successes, s.successes);
            failures = saturatedAdd(failures, s.failures);
            timeouts = saturatedAdd(timeouts, s.timeouts);
            cancellations = saturatedAdd(cancellations, s.cancellations);
            recovery = saturatedAdd(recovery, s.recoveryRequired);
        }
        out.put("candidateCount", (long) candidates.size());
        out.put("evictedCandidates", evictedCandidates);
        out.put("sequence", sequence);
        out.put("attemptsInRetainedCandidates", attempts);
        out.put("successesInRetainedCandidates", successes);
        out.put("failuresInRetainedCandidates", failures);
        out.put("timeoutsInRetainedCandidates", timeouts);
        out.put("cancellationsInRetainedCandidates", cancellations);
        out.put("recoveryRequiredInRetainedCandidates", recovery);
        return Collections.unmodifiableMap(out);
    }

    public synchronized void clear() {
        candidates.clear();
        sequence = 0L;
        evictedCandidates = 0L;
    }

    private void trimCandidates() {
        while (candidates.size() > maxCandidates) {
            String eldest = candidates.keySet().iterator().next();
            candidates.remove(eldest);
            evictedCandidates = saturatedAdd(evictedCandidates, 1L);
        }
    }

    private static String sanitizeReason(String reason) {
        if (reason == null) return "";
        String value = reason.trim();
        if (value.length() > 160) value = value.substring(0, 160);
        // Keep diagnostics one-line and avoid retaining control characters.
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= 32 && c != 127) out.append(c);
            else out.append(' ');
        }
        return out.toString();
    }

    private static long saturatedAdd(long value, long delta) {
        return Long.MAX_VALUE - value < delta ? Long.MAX_VALUE : value + delta;
    }
}
