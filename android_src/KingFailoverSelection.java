package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Failover attempt order that uses capability evidence.
 * Candidates come from KingFailoverPlanner.plan (complete deduplicated list, fail-closed first).
 * Each planned candidate is joined with its evidence, keyed by (config, core). Candidates without
 * evidence are treated as unmeasured and DISCOVERED. Only REJECTED candidates are removed.
 * Ties keep the planner order, so with no evidence the output equals plan(first, backups).
 * Pure Java: no Android types, no threads, no I/O.
 */
public final class KingFailoverSelection {

    private KingFailoverSelection() {}

    /** Identity of a candidate, the same pair the planner deduplicates on. */
    public static String keyOf(KingFailoverPlanner.Candidate c) {
        return c.config + "\u0000" + c.coreId;
    }

    /**
     * Returns the candidates in attempt order. The map value for a key carries that candidate's
     * measurement sample and capability state; a missing key means no evidence yet.
     */
    public static List<KingFailoverPlanner.Candidate> select(KingFailoverPlanner.Candidate first,
                                                             List<KingFailoverPlanner.Candidate> backups,
                                                             Map<String, KingCapabilityRanking.Entry> evidence) {
        return rankPlanned(KingFailoverPlanner.plan(first, backups), evidence);
    }

    /**
     * Same ranking as {@link #select(KingFailoverPlanner.Candidate, List, Map)} but over an explicit
     * candidate window (see KingFailoverPlanner.planWindow). Every eligible backup up to
     * {@code window} is ranked; the caller decides what to do with {@code droppedByWindow}.
     */
    public static List<KingFailoverPlanner.Candidate> selectWindow(KingFailoverPlanner.Candidate first,
                                                                   List<KingFailoverPlanner.Candidate> backups,
                                                                   Map<String, KingCapabilityRanking.Entry> evidence,
                                                                   int window) {
        return rankPlanned(KingFailoverPlanner.planWindow(first, backups, window).ordered, evidence);
    }

    /** Ranks an already planned list (planner output, first element is the primary). */
    public static List<KingFailoverPlanner.Candidate> rankPlanned(List<KingFailoverPlanner.Candidate> planned,
                                                                  Map<String, KingCapabilityRanking.Entry> evidence) {
        if (planned == null || planned.isEmpty()) {
            return Collections.emptyList();
        }
        Map<String, KingCapabilityRanking.Entry> ev =
                evidence == null ? Collections.<String, KingCapabilityRanking.Entry>emptyMap() : evidence;

        List<KingCapabilityRanking.Entry> entries = new ArrayList<>(planned.size());
        for (int i = 0; i < planned.size(); i++) {
            KingFailoverPlanner.Candidate c = planned.get(i);
            KingCapabilityRanking.Entry given = ev.get(keyOf(c));
            // The sample id is the planner index, so equal samples keep the planner order.
            String id = String.format(Locale.ROOT, "%06d", i);
            KingServerRanker.Sample s = given == null
                    ? new KingServerRanker.Sample(id, null, null, null, null, null, null, false, false, false, false)
                    : withId(given.sample, id);
            entries.add(new KingCapabilityRanking.Entry(s, given == null ? null : given.state));
        }

        List<KingCapabilityRanking.Entry> ranked = KingCapabilityRanking.rank(entries);
        List<KingFailoverPlanner.Candidate> out = new ArrayList<>(ranked.size());
        for (KingCapabilityRanking.Entry e : ranked) {
            out.add(planned.get(Integer.parseInt(e.sample.id)));
        }
        return Collections.unmodifiableList(out);
    }

    private static KingServerRanker.Sample withId(KingServerRanker.Sample s, String id) {
        return new KingServerRanker.Sample(id, s.throughputMbps, s.downMbps, s.upMbps, s.latencyMs,
                s.lossPct, s.stability, s.ipv4Ok, s.ipv6Ok, s.dnsOk, s.transportOk);
    }
}
