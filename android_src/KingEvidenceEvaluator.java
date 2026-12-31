package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns the fresh runs for one (config, core) pair into a ranker sample and a capability state.
 * VERIFIED is reached only through the real KingCapabilityState evidence gate, and only when the run
 * went through the live core and both leak checks passed. A socket probe alone can never reach VERIFIED.
 */
public final class KingEvidenceEvaluator {

    private KingEvidenceEvaluator() {}

    public static final class Result {
        public final KingCapabilityState.State state;
        public final KingServerRanker.Sample sample;
        public final String reason;
        /** Evidence that justifies VERIFIED. Non-null only when state is VERIFIED. */
        public final KingCapabilityState.Evidence evidence;

        Result(KingCapabilityState.State state, KingServerRanker.Sample sample, String reason) {
            this(state, sample, reason, null);
        }

        Result(KingCapabilityState.State state, KingServerRanker.Sample sample, String reason,
               KingCapabilityState.Evidence evidence) {
            this.state = state;
            this.sample = sample;
            this.reason = reason;
            this.evidence = evidence;
        }
    }

    public static Result evaluate(String configKey, String coreId, List<KingTransportMeasurement> window) {
        if (configKey == null || configKey.isEmpty() || coreId == null || window == null) {
            throw new IllegalArgumentException("invalid evaluation input");
        }
        String id = KingEvidenceRepository.keyOf(configKey, coreId);
        if (window.isEmpty()) {
            return new Result(KingCapabilityState.State.DISCOVERED, unmeasured(id), "no fresh evidence");
        }
        KingTransportMeasurement latest = window.get(0);
        for (KingTransportMeasurement m : window) {
            if (!KingEvidenceRepository.keyOf(m.configKey, m.coreId).equals(id)) {
                throw new IllegalArgumentException("evidence mixes configurations or cores");
            }
            if (m.observedAtMs >= latest.observedAtMs) {
                latest = m;
            }
        }

        Double thr = KingTransportAnalyzers.throughputMbps(window);
        Double lat = KingTransportAnalyzers.latencyMs(window);
        Double loss = KingTransportAnalyzers.lossPct(window);
        Double stab = KingTransportAnalyzers.stability(window);
        boolean transportOk = latest.failure == KingTransportMeasurement.Failure.NONE && thr != null;
        KingServerRanker.Sample sample = new KingServerRanker.Sample(id, thr, thr, null, lat, loss, stab,
                latest.ipv4Resolved, latest.ipv6Resolved, latest.dnsOk, transportOk);

        KingCapabilityState cap = new KingCapabilityState();
        cap.startVerification();
        if (latest.failure != KingTransportMeasurement.Failure.NONE) {
            cap.markTransientFailure("transient failure: " + latest.failure.name());
            return new Result(cap.state(), sample, "transient failure: " + latest.failure.name());
        }

        List<String> missing = new ArrayList<>();
        if (!latest.runtimeObserved) missing.add("runtime");
        if (thr == null) missing.add("traffic");
        if (latest.dnsLeakPassed == null || !latest.dnsLeakPassed) missing.add("dns-leak");
        if (latest.ipLeakPassed == null || !latest.ipLeakPassed) missing.add("ip-leak");
        if (missing.isEmpty()) {
            KingCapabilityState.Evidence ev =
                    new KingCapabilityState.Evidence(true, true, true, true, latest.runId, latest.observedAtMs);
            cap.markVerified(ev);
            return new Result(cap.state(), sample, "verified", ev);
        }
        return new Result(cap.state(), sample, "pending: missing " + missing);
    }

    /**
     * Run-bound verdict: only measurements carrying {@code runId} for the expected (config, core) pair may decide it.
     * Evidence from a previous run, a foreign core or a foreign config is ignored, never inherited. A run with no
     * bound measurement is DISCOVERED. The reason reports how many unbound measurements were ignored.
     */
    public static Result evaluateBound(String configKey, String coreId, String runId,
                                       List<KingTransportMeasurement> window) {
        if (runId == null || runId.trim().isEmpty()) {
            throw new IllegalArgumentException("runId is required");
        }
        if (configKey == null || configKey.isEmpty() || coreId == null || window == null) {
            throw new IllegalArgumentException("invalid evaluation input");
        }
        String id = KingEvidenceRepository.keyOf(configKey, coreId);
        List<KingTransportMeasurement> bound = new ArrayList<>();
        int ignored = 0;
        for (KingTransportMeasurement m : window) {
            if (m != null && runId.equals(m.runId)
                    && id.equals(KingEvidenceRepository.keyOf(m.configKey, m.coreId))) {
                bound.add(m);
            } else {
                ignored++;
            }
        }
        if (bound.isEmpty()) {
            return new Result(KingCapabilityState.State.DISCOVERED, unmeasured(id),
                    "no evidence bound to run " + runId + "; ignored " + ignored + " unbound");
        }
        Result r = evaluate(configKey, coreId, bound);
        if (ignored == 0) {
            return r;
        }
        return new Result(r.state, r.sample, r.reason + "; ignored " + ignored + " unbound", r.evidence);
    }

    /**
     * Builds the evidence map that KingFailoverSelection.select expects, for the given candidates.
     * A candidate with no fresh runs gets no entry, which the selection treats as unmeasured.
     */
    public static Map<String, KingCapabilityRanking.Entry> toSelectionEvidence(KingEvidenceRepository repo,
                                                                              long nowMs,
                                                                              List<KingFailoverPlanner.Candidate> candidates) {
        Map<String, KingCapabilityRanking.Entry> out = new HashMap<>();
        for (KingFailoverPlanner.Candidate c : candidates) {
            List<KingTransportMeasurement> window = repo.window(c.config, c.coreId, nowMs);
            if (window.isEmpty()) {
                continue;
            }
            Result r = evaluate(c.config, c.coreId, window);
            out.put(KingFailoverSelection.keyOf(c), new KingCapabilityRanking.Entry(r.sample, r.state));
        }
        return out;
    }

    /**
     * Builds selection evidence using only measurements from the requested live run.
     * Previous-run samples remain stored for diagnostics and history, but cannot authorize
     * a candidate in a different run.
     */
    public static Map<String, KingCapabilityRanking.Entry> toSelectionEvidenceBound(
            KingEvidenceRepository repo, long nowMs, List<KingFailoverPlanner.Candidate> candidates,
            String runId) {
        if (repo == null || candidates == null || runId == null || runId.trim().isEmpty()) {
            throw new IllegalArgumentException("repository, candidates and runId are required");
        }
        Map<String, List<KingTransportMeasurement>> snapshot =
                repo.snapshotForRun(candidates, runId, nowMs);
        Map<String, KingCapabilityRanking.Entry> out = new HashMap<>();
        Map<String, KingCapabilityRanking.Entry> evaluatedPairs = new HashMap<>();
        for (KingFailoverPlanner.Candidate candidate : candidates) {
            String pairKey = KingEvidenceRepository.keyOf(candidate.config, candidate.coreId);
            List<KingTransportMeasurement> window = snapshot.get(pairKey);
            if (window == null || window.isEmpty()) continue;
            KingCapabilityRanking.Entry entry = evaluatedPairs.get(pairKey);
            if (entry == null) {
                Result result = evaluate(candidate.config, candidate.coreId, window);
                entry = new KingCapabilityRanking.Entry(result.sample, result.state);
                evaluatedPairs.put(pairKey, entry);
            }
            out.put(KingFailoverSelection.keyOf(candidate), entry);
        }
        return out;
    }

    private static KingServerRanker.Sample unmeasured(String id) {
        return new KingServerRanker.Sample(id, null, null, null, null, null, null, false, false, false, false);
    }
}
