package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Single API from resources to the failover chain. A resource becomes a candidate only when the registry
 * says it is VERIFIED or RECOVERED and not expired, its config still validates, its protocol is compatible
 * with the core, and it is not a duplicate. Evidence comes only from runs for that exact (config, core).
 * Nothing here changes registry or capability state.
 */
public final class KingSelectableCandidates {

    public static final class Result {
        public final List<KingFailoverPlanner.Candidate> candidates;
        public final Map<String, KingCapabilityRanking.Entry> evidence;
        public final List<String> rejected;

        Result(List<KingFailoverPlanner.Candidate> candidates, Map<String, KingCapabilityRanking.Entry> evidence,
               List<String> rejected) {
            this.candidates = Collections.unmodifiableList(candidates);
            this.evidence = Collections.unmodifiableMap(evidence);
            this.rejected = Collections.unmodifiableList(rejected);
        }
    }

    private KingSelectableCandidates() {}

    public static Result build(KingResourceRegistry registry, KingEvidenceRepository evidence, String core,
                               int limit, long nowMs) {
        String want = KingCoreIds.requireCanonical(core);
        List<KingFailoverPlanner.Candidate> raw = registry.candidates(want, limit, nowMs);
        List<KingFailoverPlanner.Candidate> ok = new ArrayList<>();
        List<String> rejected = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (KingFailoverPlanner.Candidate c : raw) {
            KingConfigIntelligence.Analysis a = KingConfigIntelligence.analyze(c.config);
            if (!a.valid()) {
                rejected.add("INVALID_CONFIG");
                continue;
            }
            if (!KingConfigIntelligence.compatibleCores(a.model.protocol).contains(want)) {
                rejected.add("INCOMPATIBLE_CORE");
                continue;
            }
            if (!seen.add(KingFailoverSelection.keyOf(c))) {
                rejected.add("DUPLICATE");
                continue;
            }
            ok.add(c);
        }
        Map<String, KingCapabilityRanking.Entry> ev = KingEvidenceEvaluator.toSelectionEvidence(evidence, nowMs, ok);
        return new Result(ok, ev, rejected);
    }
}
