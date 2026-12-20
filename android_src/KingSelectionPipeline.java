package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * End-to-end chain: Resource Registry -> Config Intelligence -> Config Document -> Candidate Generation ->
 * Capability Validation -> Evidence Evaluation -> Ranking -> Failover Planning.
 *
 * Ranking and planning are done by KingFailoverSelection, so this class adds no ordering rule of its own.
 * Pure Java: it does not touch KingVpnService, so the live order is unchanged.
 *
 * Complete evaluation within explicit limits: the registry listing is read in batches of {@code batchSize}
 * until the listing ends or exactly {@code maxResources} listing entries have been scanned (batches are clamped). Ranking receives every
 * eligible candidate up to MAX_CANDIDATES through KingFailoverPlanner.planWindow, never a silent prefix.
 * Anything not evaluated is reported: {@link Result#truncated} for the resource budget, and counted reasons
 * (CANDIDATE_CAP, WINDOW_CAP) for candidates. A registry change between batches yields SNAPSHOT_CHANGED
 * (fail-closed, not cached) instead of a mixed listing.
 *
 * Duplicate work prevention: run() is synchronized, so concurrent callers share one computation. OK and EMPTY
 * results are cached for CACHE_TTL_MS, keyed by registry revision and evidence run count, so any change
 * invalidates them. Cancellation is checked between batches, between resources and before ranking. Cancelled
 * and SNAPSHOT_CHANGED runs are never cached.
 */
public final class KingSelectionPipeline {

    /** Total candidates the pipeline will hand to ranking. Candidates beyond the resource-safe ceiling are counted as CANDIDATE_CAP. */
    public static final int MAX_CANDIDATES = KingStageBudget.MAX_LIMIT;
    /** Default resource budget: listing entries scanned per run. */
    public static final int MAX_RESOURCES = KingResourceRegistry.MAX_RESOURCES;
    /** Hard ceiling for a configured resource budget. */
    public static final int MAX_RESOURCE_CEILING = KingResourceRegistry.MAX_RESOURCES;
    public static final long CACHE_TTL_MS = 60_000L;
    static final int MAX_CACHE = 16;

    public interface Cancellation {
        boolean isCancelled();
    }

    public static final class Result {
        public final String status;
        public final List<KingFailoverPlanner.Candidate> ordered;
        public final int resourcesSeen;
        public final int outboundsSeen;
        public final int selectable;
        public final Map<String, Integer> rejected;
        public final boolean fromCache;
        /** True when the resource budget ended the scan before the listing did. */
        public final boolean truncated;
        /** Opaque registry cursor for continuing a truncated scan; null means the listing is complete. */
        public final String continuationCursor;
        /** Registry revision bound to continuationCursor; -1 when no continuation is available. */
        public final long continuationRevision;

        Result(String status, List<KingFailoverPlanner.Candidate> ordered, int resourcesSeen, int outboundsSeen,
               int selectable, Map<String, Integer> rejected, boolean fromCache, boolean truncated) {
            this(status, ordered, resourcesSeen, outboundsSeen, selectable, rejected, fromCache, truncated, null, -1L);
        }

        Result(String status, List<KingFailoverPlanner.Candidate> ordered, int resourcesSeen, int outboundsSeen,
               int selectable, Map<String, Integer> rejected, boolean fromCache, boolean truncated, String continuationCursor) {
            this(status, ordered, resourcesSeen, outboundsSeen, selectable, rejected, fromCache, truncated, continuationCursor, -1L);
        }

        Result(String status, List<KingFailoverPlanner.Candidate> ordered, int resourcesSeen, int outboundsSeen,
               int selectable, Map<String, Integer> rejected, boolean fromCache, boolean truncated,
               String continuationCursor, long continuationRevision) {
            this.status = status;
            this.ordered = Collections.unmodifiableList(ordered);
            this.resourcesSeen = resourcesSeen;
            this.outboundsSeen = outboundsSeen;
            this.selectable = selectable;
            this.rejected = Collections.unmodifiableMap(new TreeMap<>(rejected));
            this.fromCache = fromCache;
            this.truncated = truncated;
            this.continuationCursor = continuationCursor;
            this.continuationRevision = continuationRevision;
        }

        Result asCached() {
            return new Result(status, ordered, resourcesSeen, outboundsSeen, selectable, rejected, true, truncated, continuationCursor, continuationRevision);
        }
    }

    private static final class CacheEntry {
        final Result result;
        final long computedAt;

        CacheEntry(Result result, long computedAt) {
            this.result = result;
            this.computedAt = computedAt;
        }
    }

    /** Bounded state for one complete, snapshot-consistent scan across continuation calls. */
    private static final class ScanState {
        final String core;
        final int batchSize;
        final long registryRevision;
        final long evidenceRunCount;
        final List<KingFailoverPlanner.Candidate> planned = new ArrayList<>();
        final Set<String> seenIdentity = new HashSet<>();
        final Map<String, Integer> rejected = new TreeMap<>();
        int resourcesSeen;
        int outboundsSeen;
        long lastTouchedAt;
        ScanState(String core, int batchSize, long registryRevision, long evidenceRunCount, long nowMs) {
            this.core = core; this.batchSize = batchSize; this.registryRevision = registryRevision;
            this.evidenceRunCount = evidenceRunCount; this.lastTouchedAt = nowMs;
        }
    }

    private final KingResourceRegistry registry;
    private final KingEvidenceRepository evidence;
    private final int maxResources;
    static final int MAX_SCAN_SESSIONS = 16;
    private static final long SCAN_SESSION_TTL_MS = 60_000L;
    private final Map<String, ScanState> scanSessions = new LinkedHashMap<>();
    private final Map<String, CacheEntry> cache = new LinkedHashMap<String, CacheEntry>(16, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
            return size() > MAX_CACHE;
        }
    };

    public KingSelectionPipeline(KingResourceRegistry registry, KingEvidenceRepository evidence) {
        this(registry, evidence, registry == null ? MAX_RESOURCES : registry.resourceCapacity());
    }

    /** {@code maxResources} bounds the listing entries scanned per run (1..MAX_RESOURCE_CEILING). */
    public KingSelectionPipeline(KingResourceRegistry registry, KingEvidenceRepository evidence, int maxResources) {
        if (registry == null || evidence == null) throw new IllegalArgumentException("registry and evidence are required");
        if (maxResources < 1 || maxResources > registry.resourceCapacity()) {
            throw new IllegalArgumentException("resource budget 1.." + registry.resourceCapacity());
        }
        this.registry = registry;
        this.evidence = evidence;
        this.maxResources = maxResources;
    }

    /** The configured resource budget, for observability. */
    public int maxResources() {
        return maxResources;
    }

    /** {@code batchSize} is the number of listing entries read per registry call (1..500). */
    public synchronized Result run(String core, int batchSize, long nowMs, Cancellation cancel) {
        return run(core, batchSize, nowMs, cancel, null, null);
    }

    /**
     * Same as run, with a per-stage work budget. A refused SCAN or CANDIDATE charge stops the run with
     * BUDGET_EXHAUSTED, which is never cached. A cached result consumes no budget. A null budget means no budget,
     * exactly the legacy behaviour. The budget is not thread-safe, so it must not be shared across runs.
     */
    public synchronized Result run(String core, int batchSize, long nowMs, Cancellation cancel,
                                   KingStageBudget budget) {
        return run(core, batchSize, nowMs, cancel, budget, null, registry.revision());
    }

    /** Resume only against the exact registry snapshot that issued the cursor. */
    public synchronized Result run(String core, int batchSize, long nowMs, Cancellation cancel,
                                   KingStageBudget budget, String continuationCursor) {
        return run(core, batchSize, nowMs, cancel, budget, continuationCursor,
                continuationCursor == null ? registry.revision() : -1L);
    }

    /**
     * Resume a truncated scan only when expectedRegistryRevision matches the current registry revision.
     * A stale cursor fails closed with SNAPSHOT_CHANGED; callers must restart from page one.
     */
    public synchronized Result run(String core, int batchSize, long nowMs, Cancellation cancel,
                                   KingStageBudget budget, String continuationCursor, long expectedRegistryRevision) {
        String want = KingCoreIds.requireCanonical(core);
        if (batchSize < 1 || batchSize > KingResourceRegistry.MAX_PAGE) {
            throw new IllegalArgumentException("resource limit 1..500");
        }
        registry.expire(nowMs);
        long currentRevision = registry.revision();
        if (continuationCursor != null && expectedRegistryRevision != currentRevision) {
            return snapshotChanged(0, 0, new TreeMap<String, Integer>());
        }
        String key = want + "|" + batchSize + "|" + currentRevision + "|" + evidence.runCount() + "|" + continuationCursor;
        CacheEntry hit = cache.get(key);
        if (hit != null && nowMs >= hit.computedAt && nowMs - hit.computedAt < CACHE_TTL_MS) return hit.result.asCached();
        expireScanSessions(nowMs);
        ScanState state;
        String oldSessionKey = null;
        if (continuationCursor == null) {
            state = new ScanState(want, batchSize, currentRevision, evidence.runCount(), nowMs);
        } else {
            oldSessionKey = sessionKey(want, batchSize, currentRevision, evidence.runCount(), continuationCursor);
            state = scanSessions.remove(oldSessionKey);
            if (state == null) return continuationExpired();
            if (!state.core.equals(want) || state.batchSize != batchSize
                    || state.registryRevision != currentRevision || state.evidenceRunCount != evidence.runCount()) {
                return snapshotChanged(state.resourcesSeen, state.outboundsSeen, state.rejected);
            }
        }
        Result r = compute(want, batchSize, nowMs, cancel, budget, continuationCursor, state, oldSessionKey);
        if (("OK".equals(r.status) || "EMPTY".equals(r.status)) && !r.truncated) cache.put(key, new CacheEntry(r, nowMs));
        return r;
    }

    private Result compute(String want, int batchSize, long nowMs, Cancellation cancel, KingStageBudget budget,
                           String continuationCursor, ScanState state, String oldSessionKey) {
        int scanned = 0;
        boolean truncated = false;
        String cursor = continuationCursor;
        long startRevision = state.registryRevision;
        while (true) {
            if (cancelled(cancel)) return discardAndCancel(oldSessionKey, state);
            KingResourceRegistry.SelectableBatch batch;
            try {
                batch = registry.selectableBatch(want, cursor, Math.min(batchSize, maxResources - scanned), nowMs);
            } catch (IllegalArgumentException e) {
                return discardAndSnapshot(oldSessionKey, state);
            }
            scanned += batch.scanned;
            if (budget != null && batch.scanned > 0
                    && !budget.tryCharge(KingStageBudget.Stage.SCAN, batch.scanned)) return discardAndBudget(oldSessionKey, state);
            for (KingResourceRegistry.Selectable s : batch.resources) {
                if (cancelled(cancel)) return discardAndCancel(oldSessionKey, state);
                state.resourcesSeen++;
                KingOutboundCandidates.Result oc;
                try { oc = KingOutboundCandidates.build(s.resourceId, s.candidate.config); }
                catch (IllegalArgumentException e) { bump(state.rejected, "PARSE_FAILED"); continue; }
                for (KingOutboundCandidates.Candidate c : oc.candidates) {
                    state.outboundsSeen++;
                    if (c.duplicate) { bump(state.rejected, "DUPLICATE_OUTBOUND"); continue; }
                    if (!c.valid) { bump(state.rejected, c.validationStatus); continue; }
                    KingFailoverPlanner.Candidate p = c.plannerFor(want);
                    if (p == null) { bump(state.rejected, "INCOMPATIBLE_CORE"); continue; }
                    if (!state.seenIdentity.add(KingFailoverSelection.keyOf(p))) { bump(state.rejected, "DUPLICATE_CONFIG"); continue; }
                    if (state.planned.size() >= MAX_CANDIDATES) { bump(state.rejected, "CANDIDATE_CAP"); continue; }
                    if (budget != null && !budget.tryCharge(KingStageBudget.Stage.CANDIDATE, 1)) return discardAndBudget(oldSessionKey, state);
                    state.planned.add(p);
                }
            }
            if (batch.nextCursor == null) break;
            if (scanned >= maxResources) { truncated = true; cursor = batch.nextCursor; break; }
            cursor = batch.nextCursor;
        }
        if (registry.revision() != startRevision) return discardAndSnapshot(oldSessionKey, state);
        if (truncated) {
            state.lastTouchedAt = nowMs;
            storeScanSession(sessionKey(want, batchSize, startRevision, state.evidenceRunCount, cursor), state);
            return new Result(state.planned.isEmpty() ? "EMPTY" : "PARTIAL",
                    new ArrayList<KingFailoverPlanner.Candidate>(), state.resourcesSeen, state.outboundsSeen,
                    state.planned.size(), state.rejected, false, true, cursor, startRevision);
        }
        if (state.planned.isEmpty()) return new Result("EMPTY", new ArrayList<KingFailoverPlanner.Candidate>(),
                state.resourcesSeen, state.outboundsSeen, 0, state.rejected, false, false);
        if (cancelled(cancel)) return discardAndCancel(oldSessionKey, state);
        if (budget != null) {
            for (int i = 0; i < state.planned.size(); i++) {
                if (cancelled(cancel)) return discardAndCancel(oldSessionKey, state);
                if (!budget.tryCharge(KingStageBudget.Stage.EVIDENCE, 1)) return discardAndBudget(oldSessionKey, state);
            }
        }
        Map<String, KingCapabilityRanking.Entry> ev =
                KingEvidenceEvaluator.toSelectionEvidence(evidence, nowMs, state.planned);
        KingFailoverPlanner.Candidate first = state.planned.get(0);
        List<KingFailoverPlanner.Candidate> backups = state.planned.subList(1, state.planned.size());
        KingFailoverPlanner.WindowedPlan wp = KingFailoverPlanner.planWindow(first, backups, MAX_CANDIDATES - 1);
        if (wp.droppedByWindow > 0) for (int i = 0; i < wp.droppedByWindow; i++) bump(state.rejected, "WINDOW_CAP");
        List<KingFailoverPlanner.Candidate> ordered = KingFailoverSelection.rankPlanned(wp.ordered, ev);
        return new Result("OK", new ArrayList<>(ordered), state.resourcesSeen, state.outboundsSeen,
                state.planned.size(), state.rejected, false, false);
    }

    private static String sessionKey(String core, int batchSize, long revision, long evidenceRunCount, String cursor) {
        return core + "|" + batchSize + "|" + revision + "|" + evidenceRunCount + "|" + cursor;
    }
    private void expireScanSessions(long nowMs) {
        java.util.Iterator<Map.Entry<String, ScanState>> it = scanSessions.entrySet().iterator();
        while (it.hasNext()) {
            ScanState state = it.next().getValue();
            if (nowMs < state.lastTouchedAt || nowMs - state.lastTouchedAt >= SCAN_SESSION_TTL_MS
                    || state.registryRevision != registry.revision() || state.evidenceRunCount != evidence.runCount()) it.remove();
        }
    }
    private void storeScanSession(String key, ScanState state) {
        scanSessions.put(key, state);
        while (scanSessions.size() > MAX_SCAN_SESSIONS) scanSessions.remove(scanSessions.keySet().iterator().next());
    }
    private Result discardAndBudget(String key, ScanState state) {
        if (key != null) scanSessions.remove(key);
        return budgetExhausted(state.resourcesSeen, state.outboundsSeen, state.rejected);
    }
    private Result discardAndSnapshot(String key, ScanState state) {
        if (key != null) scanSessions.remove(key);
        return snapshotChanged(state.resourcesSeen, state.outboundsSeen, state.rejected);
    }
    private Result discardAndCancel(String key, ScanState state) {
        if (key != null) scanSessions.remove(key);
        return cancelled();
    }
    private static Result continuationExpired() {
        return new Result("CONTINUATION_EXPIRED", new ArrayList<KingFailoverPlanner.Candidate>(),
                0, 0, 0, new TreeMap<String, Integer>(), false, false);
    }

    private static Result budgetExhausted(int resourcesSeen, int outbounds, Map<String, Integer> rejected) {
        return new Result("BUDGET_EXHAUSTED", new ArrayList<KingFailoverPlanner.Candidate>(), resourcesSeen,
                outbounds, 0, rejected, false, false);
    }

    private static Result snapshotChanged(int resourcesSeen, int outbounds, Map<String, Integer> rejected) {
        return new Result("SNAPSHOT_CHANGED", new ArrayList<KingFailoverPlanner.Candidate>(), resourcesSeen,
                outbounds, 0, rejected, false, false);
    }

    private static boolean cancelled(Cancellation c) {
        return c != null && c.isCancelled();
    }

    private static Result cancelled() {
        return new Result("CANCELLED", new ArrayList<KingFailoverPlanner.Candidate>(), 0, 0, 0,
                new TreeMap<String, Integer>(), false, false);
    }

    private static void bump(Map<String, Integer> m, String k) {
        Integer v = m.get(k);
        m.put(k, v == null ? 1 : v + 1);
    }
}
