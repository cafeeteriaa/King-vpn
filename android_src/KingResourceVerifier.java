package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The only production route to markVerified. A resource becomes VERIFIED when every valid outbound candidate for the
 * requested core has fresh evidence that passed the evidence gate (KingEvidenceEvaluator). Ping, DNS answers, an open
 * port or a valid JSON document never reach VERIFIED on their own: the evaluator needs an observed runtime, observed
 * traffic and both leak checks.
 *
 * Fail-closed rules:
 *  - Any missing, stale or incomplete evidence leaves the resource PENDING_VERIFICATION. Nothing is marked VERIFIED.
 *  - A transient failure in a measurement moves the resource to TEMPORARILY_FAILED. It is never removed.
 *  - Cancellation and budget exhaustion leave the state as it was and are not recorded as failures.
 *  - Evidence for a resource is the one with the oldest observation time, so the weakest proof is kept.
 *
 * Budget: one EVIDENCE unit per outbound candidate read. An already VERIFIED or RECOVERED resource costs nothing.
 * Pure Java, no threads. The caller owns the registry and the evidence repository.
 */
public final class KingResourceVerifier {

    public interface Cancellation {
        boolean isCancelled();
    }

    public enum Status {
        VERIFIED, PENDING_EVIDENCE, TRANSIENT_FAILURE, NOT_FOUND, INVALID_CONFIG, STATE_REFUSED,
        CANCELLED, BUDGET_EXHAUSTED
    }

    public static final class Outcome {
        public final Status status;
        public final String resourceId;
        public final int candidates;
        public final int verifiedCandidates;
        public final List<String> reasons;

        Outcome(Status status, String resourceId, int candidates, int verifiedCandidates, List<String> reasons) {
            this.status = status;
            this.resourceId = resourceId;
            this.candidates = candidates;
            this.verifiedCandidates = verifiedCandidates;
            this.reasons = Collections.unmodifiableList(reasons);
        }
    }

    private final KingResourceRegistry registry;
    private final KingEvidenceRepository evidence;

    public KingResourceVerifier(KingResourceRegistry registry, KingEvidenceRepository evidence) {
        if (registry == null || evidence == null) throw new IllegalArgumentException("registry and evidence are required");
        this.registry = registry;
        this.evidence = evidence;
    }

    public Outcome verify(String resourceId, String core, long nowMs, Cancellation cancel, KingStageBudget budget) {
        return verifyInternal(resourceId, core, null, nowMs, cancel, budget);
    }

    /**
     * Run-bound verification: only evidence carrying runId can decide the verdict. A resource already VERIFIED or
     * RECOVERED is not confirmed by older evidence for this run; it is refused until this run measures it.
     */
    public Outcome verify(String resourceId, String core, String runId, long nowMs, Cancellation cancel,
                          KingStageBudget budget) {
        if (!isValidRunId(runId)) throw new IllegalArgumentException("runId must be non-empty and contain no whitespace or control characters");
        return verifyInternal(resourceId, core, runId, nowMs, cancel, budget);
    }

    /**
     * Serializes verification transactions for this owner. Registry operations are individually synchronized,
     * but a verification spans state invalidation, evidence reads and final promotion; without this boundary,
     * two concurrent runs could interleave those steps and let one run's state transition affect the other.
     */
    private synchronized Outcome verifyInternal(String resourceId, String core, String runId, long nowMs,
                                                Cancellation cancel, KingStageBudget budget) {
        List<String> reasons = new ArrayList<>();
        KingResourceRegistry.View view = registry.view(resourceId);
        if (view == null) return out(Status.NOT_FOUND, resourceId, 0, 0, reasons);
        String state = view.state;
        KingCapabilityState.State invalidatedSelectableState = null;
        if (runId != null && ("VERIFIED".equals(state) || "RECOVERED".equals(state))) {
            // A prior run's VERIFIED state must not remain selectable while this run is
            // waiting for its own measurement. Degrade first; only fresh run-bound evidence
            // can promote it back to VERIFIED.
            try { invalidatedSelectableState = KingCapabilityState.State.valueOf(state); }
            catch (IllegalArgumentException impossibleState) {
                return out(Status.STATE_REFUSED, resourceId, 0, 0, reasons);
            }
            if (!registry.beginRunVerification(resourceId, runId)) {
                reasons.add("run " + runId + " could not invalidate prior " + state + " evidence");
                return out(Status.STATE_REFUSED, resourceId, 0, 0, reasons);
            }
            KingResourceRegistry.View afterInvalidation = registry.view(resourceId);
            if (afterInvalidation == null) {
                reasons.add("resource disappeared while starting run-bound verification");
                return out(Status.NOT_FOUND, resourceId, 0, 0, reasons);
            }
            state = afterInvalidation.state;
            reasons.add("prior " + state + " evidence invalidated for run " + runId);
        }
        if (runId == null && ("VERIFIED".equals(state) || "RECOVERED".equals(state))) {
            if (registry.isSelectable(resourceId, nowMs)) {
                return out(Status.VERIFIED, resourceId, 0, 0, reasons);
            }
            // Expired or stale evidence never grants VERIFIED. Degrade it and verify it again below.
            registry.degradeExpired(resourceId, nowMs);
            state = registry.view(resourceId).state;
            reasons.add("evidence expired: verification required again");
        }

        String raw = registry.rawConfigOf(resourceId);
        if (raw == null) return out(Status.INVALID_CONFIG, resourceId, 0, 0, reasons);
        List<KingFailoverPlanner.Candidate> planned = new ArrayList<>();
        try {
            KingOutboundCandidates.Result oc = KingOutboundCandidates.build(resourceId, raw);
            for (KingOutboundCandidates.Candidate c : oc.candidates) {
                if (!c.valid || c.duplicate) continue;
                KingFailoverPlanner.Candidate p = c.plannerFor(KingCoreIds.normalize(core));
                if (p != null) planned.add(p);
            }
        } catch (IllegalArgumentException e) {
            return out(Status.INVALID_CONFIG, resourceId, 0, 0, reasons);
        }
        if (planned.isEmpty()) return out(Status.INVALID_CONFIG, resourceId, 0, 0, reasons);

        // DEGRADED resources re-enter through markVerified, which accepts DEGRADED. Only DISCOVERED and TEMPORARILY_FAILED
        // need beginVerification.
        boolean startedHere = false;
        KingCapabilityState.State previousState = null;
        if (!"PENDING_VERIFICATION".equals(state) && !"DEGRADED".equals(state)) {
            try { previousState = KingCapabilityState.State.valueOf(state); }
            catch (IllegalArgumentException e) {
                reasons.add("unknown resource state " + state);
                return out(Status.STATE_REFUSED, resourceId, planned.size(), 0, reasons);
            }
            if (!registry.beginVerification(resourceId, nowMs)) {
                reasons.add("state " + state + " cannot start verification");
                return out(Status.STATE_REFUSED, resourceId, planned.size(), 0, reasons);
            }
            startedHere = true;
        }

        int verified = 0;
        int transientCount = 0;
        int pending = 0;
        KingCapabilityState.Evidence weakest = null;
        for (KingFailoverPlanner.Candidate p : planned) {
            if (isCancelled(cancel)) {
                if (startedHere) registry.cancelVerification(resourceId, previousState);
                if (invalidatedSelectableState != null) registry.cancelRunVerification(resourceId, invalidatedSelectableState);
                return out(Status.CANCELLED, resourceId, planned.size(), verified, reasons);
            }
            if (budget != null && !budget.tryCharge(KingStageBudget.Stage.EVIDENCE, 1)) {
                if (startedHere) registry.cancelVerification(resourceId, previousState);
                if (invalidatedSelectableState != null) registry.cancelRunVerification(resourceId, invalidatedSelectableState);
                reasons.add("EVIDENCE budget exhausted after " + verified + " of " + planned.size());
                return out(Status.BUDGET_EXHAUSTED, resourceId, planned.size(), verified, reasons);
            }
            List<KingTransportMeasurement> window = evidence.window(p.config, p.coreId, nowMs);
            if (window.isEmpty()) {
                pending++;
                reasons.add("no fresh evidence for " + p.remark);
                continue;
            }
            KingEvidenceEvaluator.Result r = runId == null
                    ? KingEvidenceEvaluator.evaluate(p.config, p.coreId, window)
                    : KingEvidenceEvaluator.evaluateBound(p.config, p.coreId, runId, window);
            if (r.state == KingCapabilityState.State.VERIFIED && r.evidence != null) {
                verified++;
                if (weakest == null || r.evidence.observedAtMs < weakest.observedAtMs) weakest = r.evidence;
            } else if (r.reason != null && r.reason.startsWith("transient failure")) {
                transientCount++;
                reasons.add(r.reason);
            } else {
                pending++;
                reasons.add(r.reason);
            }
        }

        if (isCancelled(cancel)) {
            if (startedHere) registry.cancelVerification(resourceId, previousState);
            if (invalidatedSelectableState != null) registry.cancelRunVerification(resourceId, invalidatedSelectableState);
            return out(Status.CANCELLED, resourceId, planned.size(), verified, reasons);
        }

        if (transientCount > 0) {
            String why = "transient failure in " + transientCount + " candidate(s)";
            registry.recordTransientFailure(resourceId, why, nowMs);
            return out(Status.TRANSIENT_FAILURE, resourceId, planned.size(), verified, reasons);
        }
        if (pending == 0 && verified == planned.size() && weakest != null) {
            if (registry.markVerified(resourceId, weakest, nowMs)) {
                return out(Status.VERIFIED, resourceId, planned.size(), verified, reasons);
            }
            reasons.add("registry refused the evidence");
            return out(Status.STATE_REFUSED, resourceId, planned.size(), verified, reasons);
        }
        return out(Status.PENDING_EVIDENCE, resourceId, planned.size(), verified, reasons);
    }

    private static boolean isValidRunId(String runId) {
        if (runId == null || runId.isEmpty() || runId.length() > 128) return false;
        for (int i = 0; i < runId.length(); i++) {
            char ch = runId.charAt(i);
            if (Character.isWhitespace(ch) || Character.isSpaceChar(ch) || Character.isISOControl(ch)) return false;
        }
        return true;
    }

    private static boolean isCancelled(Cancellation cancel) {
        if (cancel == null) return false;
        try {
            return cancel.isCancelled();
        } catch (RuntimeException | AssertionError callbackFailure) {
            // Cancellation callbacks are external; callback failure must not leave verification half-owned.
            return true;
        }
    }

    private static Outcome out(Status s, String id, int candidates, int verified, List<String> reasons) {
        return new Outcome(s, id, candidates, verified, reasons);
    }
}
