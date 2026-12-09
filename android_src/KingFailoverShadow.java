package com.kingvpn.king_vpn;

import java.util.List;

/**
 * Shadow comparison between the live failover order and the proposed KingFailoverSelection order.
 * The summary carries counts and the first divergence index only: no config, address, port or remark
 * is ever included, so the line is safe to log. Pure Java: no Android types, no I/O.
 */
public final class KingFailoverShadow {

    private KingFailoverShadow() {}

    public static String compare(List<KingFailoverPlanner.Candidate> current,
                                 List<KingFailoverPlanner.Candidate> proposed) {
        if (current == null || proposed == null) {
            return "shadow failover: unavailable (null input)";
        }
        int n = Math.min(current.size(), proposed.size());
        int firstDiff = -1;
        for (int i = 0; i < n; i++) {
            if (!sameTarget(current.get(i), proposed.get(i))) {
                firstDiff = i;
                break;
            }
        }
        if (firstDiff < 0 && current.size() != proposed.size()) {
            firstDiff = n;
        }
        return "shadow failover: current=" + current.size()
                + " proposed=" + proposed.size()
                + " identical=" + (firstDiff < 0)
                + " first_difference=" + (firstDiff < 0 ? "none" : String.valueOf(firstDiff));
    }

    static boolean sameTarget(KingFailoverPlanner.Candidate a, KingFailoverPlanner.Candidate b) {
        return a != null && b != null && a.samePair(b);
    }
}
