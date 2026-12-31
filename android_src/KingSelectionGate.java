package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.TreeMap;

/**
 * Feature-flagged entry point for the selection pipeline. Pure Java, no Android types.
 *
 * - Flag OFF (the default): {@link #choose} returns the caller's legacy order, the same object, and never runs the
 *   pipeline. Current behaviour is preserved exactly.
 * - Flag ON: the pipeline's ranked order is used. A candidate with measured evidence is kept only when that evidence
 *   is VERIFIED or RECOVERED (the same rule as KingCapabilityRanking.isEligible). A candidate with no measurements
 *   yet is removed: without a fresh measurement a VERIFIED resource is not offered (session 25 rule).
 *   as it does today.
 * - Any problem on the flag-ON path (cancellation, a pipeline exception, an empty result, a registry change during
 *   the scan, evidence errors) returns the legacy order with the reason recorded. The legacy order is the live path's
 *   current order, returned exactly as given; the gate never adds candidates to it.
 * - Rollback is immediate: {@link #setEnabled(boolean)} with false takes effect on the next call.
 *
 * This class is not called from KingVpnService. Wiring it into the live start path needs an Android build and a
 * device test first, so that step is recorded as BLOCKED rather than done here.
 */
public final class KingSelectionGate {

    /** Flag default. The new path stays off until the Android build and device tests pass. */
    public static final boolean DEFAULT_ENABLED = false;

    public enum Source { LEGACY_FLAG_OFF, PIPELINE, LEGACY_FALLBACK }

    public static final class Decision {
        public final Source source;
        public final String reason;
        public final List<KingFailoverPlanner.Candidate> order;
        /** Candidates removed by the evidence filter on the pipeline path. */
        public final int removedByEvidence;

        Decision(Source source, String reason, List<KingFailoverPlanner.Candidate> order, int removedByEvidence) {
            this.source = source;
            this.reason = reason;
            this.order = order;
            this.removedByEvidence = removedByEvidence;
        }
    }

    private final KingSelectionPipeline pipeline;
    private final KingEvidenceRepository evidence;
    private volatile boolean enabled;
    private long totalDecisions;
    private long pipelineDecisions;
    private long legacyFlagOffDecisions;
    private long fallbackDecisions;
    private final Map<String, Long> fallbackReasons = new TreeMap<>();

    public KingSelectionGate(KingSelectionPipeline pipeline, KingEvidenceRepository evidence, boolean enabled) {
        if (pipeline == null || evidence == null) throw new IllegalArgumentException("pipeline and evidence are required");
        this.pipeline = pipeline;
        this.evidence = evidence;
        this.enabled = enabled;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean value) {
        this.enabled = value;
    }

    /**
     * Returns the order to use for a start. {@code legacyOrder} is the order the live path already has; it is
     * returned unchanged whenever the pipeline path is off or cannot give a safe result.
     */
    public Decision choose(String core, int batchSize, long nowMs, KingSelectionPipeline.Cancellation cancel,
                           List<KingFailoverPlanner.Candidate> legacyOrder) {
        return choose(core, batchSize, nowMs, cancel, legacyOrder, null);
    }

    /** Same as choose, with an optional stage budget charged by the pipeline scan. Null means no budget. */
    public Decision choose(String core, int batchSize, long nowMs, KingSelectionPipeline.Cancellation cancel,
                           List<KingFailoverPlanner.Candidate> legacyOrder, KingStageBudget budget) {
        return chooseInternal(core, batchSize, nowMs, cancel, legacyOrder, budget, null);
    }

    /**
     * Run-bound variant: only measurements recorded with {@code runId} may authorize
     * candidates. The ordinary choose overload retains its existing compatibility behavior.
     */
    public Decision chooseRunBound(String core, int batchSize, long nowMs,
                                   KingSelectionPipeline.Cancellation cancel,
                                   List<KingFailoverPlanner.Candidate> legacyOrder,
                                   KingStageBudget budget, String runId) {
        if (runId == null || runId.trim().isEmpty()) throw new IllegalArgumentException("runId is required");
        return chooseInternal(core, batchSize, nowMs, cancel, legacyOrder, budget, runId);
    }

    private Decision chooseInternal(String core, int batchSize, long nowMs,
                                    KingSelectionPipeline.Cancellation cancel,
                                    List<KingFailoverPlanner.Candidate> legacyOrder,
                                    KingStageBudget budget, String runId) {
        if (legacyOrder == null) throw new IllegalArgumentException("legacy order is required");
        if (!enabled) {
            return record(new Decision(Source.LEGACY_FLAG_OFF, "flag off", legacyOrder, 0));
        }
        KingSelectionPipeline.Result r;
        try {
            r = pipeline.run(core, batchSize, nowMs, cancel, budget);
        } catch (RuntimeException ex) {
            return fallback("PIPELINE_ERROR", legacyOrder);
        }
        if (r == null) return fallback("PIPELINE_NULL", legacyOrder);
        switch (r.status) {
            case "OK":
                break;
            case "EMPTY":
                return fallback("EMPTY", legacyOrder);
            case "BUDGET_EXHAUSTED":
                return fallback("BUDGET_EXHAUSTED", legacyOrder);
            case "CANCELLED":
                return fallback("CANCELLED", legacyOrder);
            case "SNAPSHOT_CHANGED":
                return fallback("SNAPSHOT_CHANGED", legacyOrder);
            default:
                return fallback("UNKNOWN_STATUS", legacyOrder);
        }
        if (isCancelled(cancel)) return fallback("CANCELLED", legacyOrder);
        try {
            Map<String, KingCapabilityRanking.Entry> ev = runId == null
                    ? KingEvidenceEvaluator.toSelectionEvidence(evidence, nowMs, r.ordered)
                    : KingEvidenceEvaluator.toSelectionEvidenceBound(evidence, nowMs, r.ordered, runId);
            if (isCancelled(cancel)) return fallback("CANCELLED", legacyOrder);
            List<KingFailoverPlanner.Candidate> eligible = new ArrayList<>(r.ordered.size());
            int removed = 0;
            for (KingFailoverPlanner.Candidate c : r.ordered) {
                if (isCancelled(cancel)) return fallback("CANCELLED", legacyOrder);
                KingCapabilityRanking.Entry en = ev.get(KingFailoverSelection.keyOf(c));
                // Session 25 rule: no fresh measurement in this run means no VERIFIED. Such a candidate is removed.
                if (en == null || !KingCapabilityRanking.isVerified(en.state)) {
                    removed++;
                    continue;
                }
                eligible.add(c);
            }
            if (isCancelled(cancel)) return fallback("CANCELLED", legacyOrder);
            if (eligible.isEmpty()) return fallback("NO_ELIGIBLE", legacyOrder);
            return record(new Decision(Source.PIPELINE, "OK", Collections.unmodifiableList(eligible), removed));
        } catch (RuntimeException ex) {
            return fallback("EVIDENCE_ERROR", legacyOrder);
        }
    }

    private static boolean isCancelled(KingSelectionPipeline.Cancellation cancel) {
        if (cancel == null) return false;
        try {
            return cancel.isCancelled();
        } catch (RuntimeException | AssertionError callbackFailure) {
            return true;
        }
    }

    private Decision fallback(String reason, List<KingFailoverPlanner.Candidate> legacyOrder) {
        return record(new Decision(Source.LEGACY_FALLBACK, reason, legacyOrder, 0));
    }

    private synchronized Decision record(Decision decision) {
        totalDecisions = saturatedAdd(totalDecisions, 1L);
        switch (decision.source) {
            case PIPELINE:
                pipelineDecisions = saturatedAdd(pipelineDecisions, 1L);
                break;
            case LEGACY_FLAG_OFF:
                legacyFlagOffDecisions = saturatedAdd(legacyFlagOffDecisions, 1L);
                break;
            case LEGACY_FALLBACK:
                fallbackDecisions = saturatedAdd(fallbackDecisions, 1L);
                fallbackReasons.put(decision.reason,
                        saturatedAdd(fallbackReasons.getOrDefault(decision.reason, 0L), 1L));
                break;
            default:
                throw new IllegalStateException("unknown selection decision source");
        }
        return decision;
    }

    /** Immutable, read-only gate telemetry; does not execute or enable the selection path. */
    public synchronized Map<String, Object> diagnosticsSnapshot() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schemaVersion", 1);
        out.put("enabled", enabled);
        out.put("totalDecisions", totalDecisions);
        out.put("pipelineDecisions", pipelineDecisions);
        out.put("legacyFlagOffDecisions", legacyFlagOffDecisions);
        out.put("fallbackDecisions", fallbackDecisions);
        out.put("fallbackReasons", Collections.unmodifiableMap(new TreeMap<>(fallbackReasons)));
        return Collections.unmodifiableMap(out);
    }

    private static long saturatedAdd(long value, long delta) {
        return value > Long.MAX_VALUE - delta ? Long.MAX_VALUE : value + delta;
    }
}
