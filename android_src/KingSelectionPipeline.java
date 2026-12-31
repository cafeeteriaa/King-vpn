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
 * results are cached for CACHE_TTL_MS, keyed by registry revision and evidence mutation revision, so any change
 * invalidates them. Cancellation is checked between batches, between resources and before ranking. Cancelled
 * and SNAPSHOT_CHANGED runs are never cached.
 */
public final class KingSelectionPipeline {

    /** Total candidates the pipeline will hand to ranking. Candidates beyond the resource-safe ceiling are counted as CANDIDATE_CAP. */
    public static final int MAX_CANDIDATES = Integer.MAX_VALUE;
    /** Default resource budget: listing entries scanned per run. */
    public static final int MAX_RESOURCES = Integer.MAX_VALUE;
    /** Hard ceiling for a configured resource budget. */
    public static final int MAX_RESOURCE_CEILING = Integer.MAX_VALUE;
    public static final long CACHE_TTL_MS = 60_000L;
    static final int MAX_CACHE = 16;
    private long totalRuns;
    private long cacheHits;
    private long cacheExpiredEvictions;
    private long okRuns;
    private long emptyRuns;
    private long cancelledRuns;
    private long budgetExhaustedRuns;
    private long snapshotChangedRuns;
    private long failedRuns;
    private long totalDurationMs;
    private long maxDurationMs;
    private long lastRunDurationMs;
    private long truncatedRuns;
    private long totalResourcesSeen;
    private long totalOutboundsSeen;
    private long totalSelectable;
    private String lastStatus = "NEVER";
    private final Map<String, Long> rejectedTotals = new TreeMap<>();
    private static final int MAX_REJECTION_REASONS = 64;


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

        Result(String status, List<KingFailoverPlanner.Candidate> ordered, int resourcesSeen, int outboundsSeen,
               int selectable, Map<String, Integer> rejected, boolean fromCache, boolean truncated) {
            this.status = status;
            this.ordered = Collections.unmodifiableList(new ArrayList<>(ordered));
            this.resourcesSeen = resourcesSeen;
            this.outboundsSeen = outboundsSeen;
            this.selectable = selectable;
            this.rejected = Collections.unmodifiableMap(new TreeMap<>(rejected));
            this.fromCache = fromCache;
            this.truncated = truncated;
        }

        Result asCached() {
            return new Result(status, ordered, resourcesSeen, outboundsSeen, selectable, rejected, true, truncated);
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

    private final KingResourceRegistry registry;
    private final KingEvidenceRepository evidence;
    private final int maxResources;
    private final Map<String, CacheEntry> cache = new LinkedHashMap<String, CacheEntry>(16, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
            return size() > MAX_CACHE;
        }
    };

    public KingSelectionPipeline(KingResourceRegistry registry, KingEvidenceRepository evidence) {
        this(registry, evidence, MAX_RESOURCES);
    }

    /** {@code maxResources} bounds the listing entries scanned per run (1..MAX_RESOURCE_CEILING). */
    public KingSelectionPipeline(KingResourceRegistry registry, KingEvidenceRepository evidence, int maxResources) {
        if (registry == null || evidence == null) throw new IllegalArgumentException("registry and evidence are required");
        if (maxResources < 1 || maxResources > MAX_RESOURCE_CEILING) {
            throw new IllegalArgumentException("resource budget 1.." + MAX_RESOURCE_CEILING);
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
        return run(core, batchSize, nowMs, cancel, null);
    }

    /**
     * Same as run, with a per-stage work budget. A refused SCAN or CANDIDATE charge stops the run with
     * BUDGET_EXHAUSTED, which is never cached. A cached result consumes no budget. A null budget means no budget,
     * exactly the legacy behaviour. KingStageBudget serializes accounting, so a shared budget remains safe when
     * independent pipeline instances execute concurrently.
     */
    public synchronized Result run(String core, int batchSize, long nowMs, Cancellation cancel,
                                   KingStageBudget budget) {
        long started = System.nanoTime();
        totalRuns = saturatedAdd(totalRuns, 1L);
        try {
            return runMeasured(core, batchSize, nowMs, cancel, budget, started);
        } catch (RuntimeException | Error failure) {
            failedRuns = saturatedAdd(failedRuns, 1L);
            lastStatus = "FAILED";
            lastRunDurationMs = recordDuration(started);
            throw failure;
        }
    }

    private Result runMeasured(String core, int batchSize, long nowMs, Cancellation cancel,
                               KingStageBudget budget, long started) {
        String want = KingCoreIds.requireCanonical(core);
        if (batchSize < 1 || batchSize > KingResourceRegistry.MAX_PAGE) {
            throw new IllegalArgumentException("resource limit 1..500");
        }
        if (nowMs < 0L) throw new IllegalArgumentException("timestamp must be non-negative");
        // Cancellation takes precedence over cache hits and housekeeping: a caller that has cancelled
        // must never receive a successful cached order or trigger an avoidable registry mutation.
        if (cancelled(cancel)) return recordResult(cancelled(), started);
        purgeExpiredCache(nowMs);
        registry.expire(nowMs);
        String key = want + "|" + batchSize + "|" + registry.revision() + "|" + evidence.revision();
        CacheEntry hit = cache.get(key);
        if (hit != null && nowMs >= hit.computedAt && nowMs - hit.computedAt < CACHE_TTL_MS) {
            cacheHits = saturatedAdd(cacheHits, 1L);
            return recordResult(hit.result.asCached(), started);
        }
        Result r = compute(want, batchSize, nowMs, cancel, budget);
        if ("OK".equals(r.status) || "EMPTY".equals(r.status)) {
            cache.put(key, new CacheEntry(r, nowMs));
        }
        return recordResult(r, started);
    }

    public synchronized Map<String, Object> diagnosticsSnapshot() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schemaVersion", 1);
        out.put("totalRuns", totalRuns);
        out.put("cacheHits", cacheHits);
        out.put("cacheExpiredEvictions", cacheExpiredEvictions);
        out.put("okRuns", okRuns);
        out.put("emptyRuns", emptyRuns);
        out.put("cancelledRuns", cancelledRuns);
        out.put("budgetExhaustedRuns", budgetExhaustedRuns);
        out.put("snapshotChangedRuns", snapshotChangedRuns);
        out.put("failedRuns", failedRuns);
        out.put("totalDurationMs", totalDurationMs);
        out.put("maxDurationMs", maxDurationMs);
        out.put("lastRunDurationMs", lastRunDurationMs);
        out.put("lastStatus", lastStatus);
        out.put("truncatedRuns", truncatedRuns);
        out.put("totalResourcesSeen", totalResourcesSeen);
        out.put("totalOutboundsSeen", totalOutboundsSeen);
        out.put("totalSelectable", totalSelectable);
        out.put("rejectedTotals", Collections.unmodifiableMap(new TreeMap<>(rejectedTotals)));
        out.put("cacheEntries", cache.size());
        out.put("maxResources", maxResources);
        return Collections.unmodifiableMap(out);
    }

    /** Removes expired and clock-inconsistent entries so stale revisions do not occupy the bounded LRU. */
    private void purgeExpiredCache(long nowMs) {
        java.util.Iterator<Map.Entry<String, CacheEntry>> it = cache.entrySet().iterator();
        while (it.hasNext()) {
            CacheEntry entry = it.next().getValue();
            if (nowMs < entry.computedAt || nowMs - entry.computedAt >= CACHE_TTL_MS) {
                it.remove();
                cacheExpiredEvictions = saturatedAdd(cacheExpiredEvictions, 1L);
            }
        }
    }

    private Result recordResult(Result result, long started) {
        lastStatus = result.status;
        totalResourcesSeen = saturatedAdd(totalResourcesSeen, result.resourcesSeen);
        totalOutboundsSeen = saturatedAdd(totalOutboundsSeen, result.outboundsSeen);
        totalSelectable = saturatedAdd(totalSelectable, result.selectable);
        if (result.truncated) truncatedRuns = saturatedAdd(truncatedRuns, 1L);
        for (Map.Entry<String, Integer> rejection : result.rejected.entrySet()) {
            String reason = rejection.getKey();
            if (!rejectedTotals.containsKey(reason) && !"OTHER".equals(reason)
                    && rejectedTotals.size() >= MAX_REJECTION_REASONS - 1) {
                // Reserve one stable bucket so the diagnostic key set never exceeds its hard bound.
                reason = "OTHER";
            }
            long previous = rejectedTotals.containsKey(reason) ? rejectedTotals.get(reason) : 0L;
            rejectedTotals.put(reason, saturatedAdd(previous, Math.max(0, rejection.getValue())));
        }
        if ("OK".equals(result.status)) okRuns = saturatedAdd(okRuns, 1L);
        else if ("EMPTY".equals(result.status)) emptyRuns = saturatedAdd(emptyRuns, 1L);
        else if ("CANCELLED".equals(result.status)) cancelledRuns = saturatedAdd(cancelledRuns, 1L);
        else if ("BUDGET_EXHAUSTED".equals(result.status)) budgetExhaustedRuns = saturatedAdd(budgetExhaustedRuns, 1L);
        else if ("SNAPSHOT_CHANGED".equals(result.status)) snapshotChangedRuns = saturatedAdd(snapshotChangedRuns, 1L);
        lastRunDurationMs = recordDuration(started);
        return result;
    }

    private long recordDuration(long started) {
        long elapsed = Math.max(0L, java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        totalDurationMs = saturatedAdd(totalDurationMs, elapsed);
        maxDurationMs = Math.max(maxDurationMs, elapsed);
        return elapsed;
    }

    private static long saturatedAdd(long value, long delta) {
        return Long.MAX_VALUE - value < delta ? Long.MAX_VALUE : value + delta;
    }

    private Result compute(String want, int batchSize, long nowMs, Cancellation cancel, KingStageBudget budget) {
        Map<String, Integer> rejected = new TreeMap<>();
        List<KingFailoverPlanner.Candidate> planned = new ArrayList<>();
        Set<String> seenIdentity = new HashSet<>();
        int outbounds = 0;
        int resourcesSeen = 0;
        int scanned = 0;
        boolean truncated = false;
        String cursor = null;
        long startRevision = registry.revision();
        while (true) {
            if (cancelled(cancel)) return cancelled();
            KingResourceRegistry.SelectableBatch batch;
            try {
                // Never read past the budget: each batch is clamped to the remaining budget, which is always >= 1 here.
                batch = registry.selectableBatch(want, cursor, Math.min(batchSize, maxResources - scanned), nowMs);
            } catch (IllegalArgumentException e) {
                // Cursor vanished because the listing changed between batches: fail closed, do not cache.
                return snapshotChanged(resourcesSeen, outbounds, rejected);
            }
            scanned += batch.scanned;
            if (budget != null && batch.scanned > 0
                    && !budget.tryCharge(KingStageBudget.Stage.SCAN, batch.scanned)) {
                return budgetExhausted(resourcesSeen, outbounds, rejected);
            }
            for (KingResourceRegistry.Selectable s : batch.resources) {
                if (cancelled(cancel)) return cancelled();
                resourcesSeen = saturatedIncrement(resourcesSeen);
                KingOutboundCandidates.Result oc;
                try {
                    oc = KingOutboundCandidates.build(s.resourceId, s.candidate.config);
                } catch (IllegalArgumentException e) {
                    bump(rejected, "PARSE_FAILED");
                    continue;
                }
                for (KingOutboundCandidates.Candidate c : oc.candidates) {
                    outbounds = saturatedIncrement(outbounds);
                    if (c.duplicate) {
                        bump(rejected, "DUPLICATE_OUTBOUND");
                        continue;
                    }
                    if (!c.valid) {
                        bump(rejected, c.validationStatus);
                        continue;
                    }
                    KingFailoverPlanner.Candidate p = c.plannerFor(want);
                    if (p == null) {
                        bump(rejected, "INCOMPATIBLE_CORE");
                        continue;
                    }
                    if (!seenIdentity.add(KingFailoverSelection.keyOf(p))) {
                        bump(rejected, "DUPLICATE_CONFIG");
                        continue;
                    }
                    if (planned.size() >= MAX_CANDIDATES) {
                        bump(rejected, "CANDIDATE_CAP");
                        continue;
                    }
                    if (budget != null && !budget.tryCharge(KingStageBudget.Stage.CANDIDATE, 1)) {
                        return budgetExhausted(resourcesSeen, outbounds, rejected);
                    }
                    planned.add(p);
                }
            }
            if (batch.nextCursor == null) break;
            if (scanned >= maxResources) {
                truncated = true;
                break;
            }
            cursor = batch.nextCursor;
        }
        // Any registry change during the scan (an added, rejected or reordered entry) makes the batches
        // inconsistent with each other, so the run is discarded rather than ranked.
        if (registry.revision() != startRevision) {
            return snapshotChanged(resourcesSeen, outbounds, rejected);
        }
        if (planned.isEmpty()) {
            return new Result("EMPTY", new ArrayList<KingFailoverPlanner.Candidate>(), resourcesSeen, outbounds,
                    0, rejected, false, truncated);
        }
        if (cancelled(cancel)) return cancelled();
        // EVIDENCE is charged once per planned candidate before any evidence is read. Refusal stops the run
        // fail-closed with BUDGET_EXHAUSTED instead of ranking candidates that were never measured.
        if (budget != null) {
            for (int i = 0; i < planned.size(); i++) {
                if (cancelled(cancel)) return cancelled();
                if (!budget.tryCharge(KingStageBudget.Stage.EVIDENCE, 1)) {
                    return budgetExhausted(resourcesSeen, outbounds, rejected);
                }
            }
        }
        Map<String, KingCapabilityRanking.Entry> ev = KingEvidenceEvaluator.toSelectionEvidence(evidence, nowMs, planned);
        // Evidence evaluation may be non-trivial; cancellation during that phase must not publish a ranked result.
        if (cancelled(cancel)) return cancelled();
        KingFailoverPlanner.Candidate first = planned.get(0);
        List<KingFailoverPlanner.Candidate> backups = planned.subList(1, planned.size());
        KingFailoverPlanner.WindowedPlan wp = KingFailoverPlanner.planWindow(first, backups, MAX_CANDIDATES - 1);
        if (wp.droppedByWindow > 0) {
            for (int i = 0; i < wp.droppedByWindow; i++) bump(rejected, "WINDOW_CAP");
        }
        List<KingFailoverPlanner.Candidate> ordered = KingFailoverSelection.rankPlanned(wp.ordered, ev);
        if (cancelled(cancel)) return cancelled();
        return new Result("OK", new ArrayList<>(ordered), resourcesSeen, outbounds, planned.size(), rejected,
                false, truncated);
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
        if (c == null) return false;
        try {
            return c.isCancelled();
        } catch (RuntimeException | AssertionError callbackFailure) {
            // A broken cancellation source must stop work, never accidentally authorize more scanning.
            return true;
        }
    }

    private static Result cancelled() {
        return new Result("CANCELLED", new ArrayList<KingFailoverPlanner.Candidate>(), 0, 0, 0,
                new TreeMap<String, Integer>(), false, false);
    }

    static int saturatedIncrement(int value) {
        return value == Integer.MAX_VALUE ? Integer.MAX_VALUE : value + 1;
    }

    private static void bump(Map<String, Integer> m, String k) {
        Integer v = m.get(k);
        m.put(k, v == null ? 1 : saturatedIncrement(v));
    }
}
