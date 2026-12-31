package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Owns the lifecycle of connection runs. Exactly one run per resource is ACTIVE at a time. A new run supersedes
 * the old one, a stop cancels every active run, and a run that passes its budget expires. Only the ACTIVE run
 * may record a result, so a late callback from an earlier run cannot change the outcome of a later one.
 *
 * In-memory and pure Java. The Android service owns one instance and drives it from its start and stop paths.
 */
public final class KingRunLedger {

    public enum State { ACTIVE, COMPLETED, SUPERSEDED, CANCELLED, EXPIRED }

    /** What the ledger did with a recorded result. */
    public enum Accept { RECORDED, REFUSED_UNKNOWN, REFUSED_SUPERSEDED, REFUSED_CANCELLED, REFUSED_EXPIRED, REFUSED_ALREADY_COMPLETED }

    /** Immutable handle for one run. Only the ledger creates tokens. */
    public static final class Token {
        public final String runId;
        public final String resourceId;
        public final String configKey;
        public final String coreId;
        /** Run budget in milliseconds, relative to the run's start (the same meaning KingLiveMeasurement uses). */
        public final long budgetMs;
        final long beganAtMs;

        private Token(String runId, String resourceId, String configKey, String coreId, long budgetMs, long beganAtMs) {
            this.runId = runId;
            this.resourceId = resourceId;
            this.configKey = configKey;
            this.coreId = coreId;
            this.budgetMs = budgetMs;
            this.beganAtMs = beganAtMs;
        }
    }

    private static final int MAX_RECORDS = 256;

    private static final class Record {
        final Token token;
        State state = State.ACTIVE;
        String outcome = "";

        Record(Token token) {
            this.token = token;
        }
    }

    private final LinkedHashMap<String, Record> runs = new LinkedHashMap<>();
    private final Map<String, String> activeByResource = new HashMap<>();

    /** Starts a run for {@code resourceId}, superseding any active run for the same resource. */
    public synchronized Token begin(String resourceId, String configKey, String coreId, long budgetMs, long nowMs) {
        if (resourceId == null || resourceId.isEmpty() || resourceId.contains("/")) {
            throw new IllegalArgumentException("resourceId must be non-empty and must not contain '/'");
        }
        if (configKey == null || configKey.isEmpty()) throw new IllegalArgumentException("configKey is required");
        if (budgetMs <= 0L) throw new IllegalArgumentException("budgetMs must be positive");
        if (nowMs < 0L) throw new IllegalArgumentException("nowMs must be monotonic and non-negative");
        String runId = KingRunIds.next(resourceId, nowMs);
        String previous = activeByResource.put(resourceId, runId);
        if (previous != null) {
            Record old = runs.get(previous);
            if (old != null && old.state == State.ACTIVE) old.state = State.SUPERSEDED;
        }
        Token token = new Token(runId, resourceId, configKey, KingCoreIds.normalize(coreId), budgetMs, nowMs);
        runs.put(runId, new Record(token));
        trim();
        return token;
    }

    /** True only while the token's run is still ACTIVE and inside its budget. */
    public synchronized boolean isCurrent(Token token, long nowMs) {
        if (token == null) return false;
        Record r = runs.get(token.runId);
        if (r == null || r.state != State.ACTIVE) return false;
        if (expired(r, nowMs)) {
            expire(r);
            return false;
        }
        return true;
    }

    /**
     * Records a result for a run. Accepted only for the ACTIVE run, before its budget ends. Anything else is
     * refused and the stored state is left as it was.
     */
    public synchronized Accept complete(Token token, String outcome, long nowMs) {
        if (token == null) return Accept.REFUSED_UNKNOWN;
        Record r = runs.get(token.runId);
        if (r == null) return Accept.REFUSED_UNKNOWN;
        switch (r.state) {
            case SUPERSEDED: return Accept.REFUSED_SUPERSEDED;
            case CANCELLED: return Accept.REFUSED_CANCELLED;
            case COMPLETED: return Accept.REFUSED_ALREADY_COMPLETED;
            case EXPIRED: return Accept.REFUSED_EXPIRED;
            default: break;
        }
        if (expired(r, nowMs)) {
            expire(r);
            return Accept.REFUSED_EXPIRED;
        }
        r.state = State.COMPLETED;
        r.outcome = outcome == null ? "" : outcome;
        activeByResource.remove(token.resourceId, token.runId);
        return Accept.RECORDED;
    }

    /** Cancels one run. Returns false when the run was not active. */
    public synchronized boolean cancel(Token token) {
        if (token == null) return false;
        Record r = runs.get(token.runId);
        if (r == null || r.state != State.ACTIVE) return false;
        r.state = State.CANCELLED;
        activeByResource.remove(token.resourceId, token.runId);
        return true;
    }

    /** Cancels every active run, e.g. on service stop. Returns how many runs were cancelled. */
    public synchronized int cancelAll() {
        int n = 0;
        for (Record r : runs.values()) {
            if (r.state == State.ACTIVE) {
                r.state = State.CANCELLED;
                n++;
            }
        }
        activeByResource.clear();
        return n;
    }

    public synchronized State stateOf(Token token) {
        Record r = token == null ? null : runs.get(token.runId);
        return r == null ? null : r.state;
    }

    public synchronized String outcomeOf(Token token) {
        Record r = token == null ? null : runs.get(token.runId);
        return r == null ? null : r.outcome;
    }

    public synchronized int size() {
        return runs.size();
    }

    /** Expiry is fail-closed if the wall clock moves backwards; a clock correction must never extend a run. */
    private static boolean expired(Record r, long nowMs) {
        if (nowMs < r.token.beganAtMs) return true;
        return nowMs - r.token.beganAtMs > r.token.budgetMs;
    }

    /** Mark an active run terminal as soon as expiry is observed, including checks that never call complete(). */
    private void expire(Record r) {
        if (r == null || r.state != State.ACTIVE) return;
        r.state = State.EXPIRED;
        activeByResource.remove(r.token.resourceId, r.token.runId);
    }

    /** Bounds memory: drops the oldest finished records once the table is full. Active runs are never dropped. */
    private void trim() {
        if (runs.size() <= MAX_RECORDS) return;
        List<String> victims = new ArrayList<>();
        for (Map.Entry<String, Record> e : runs.entrySet()) {
            if (e.getValue().state != State.ACTIVE) victims.add(e.getKey());
            if (runs.size() - victims.size() <= MAX_RECORDS) break;
        }
        Iterator<String> it = victims.iterator();
        while (it.hasNext()) runs.remove(it.next());
    }
}
