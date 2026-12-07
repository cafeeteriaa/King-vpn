package com.kingvpn.king_vpn;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

/**
 * Differential harness. Reads one case per line from stdin:
 *   "F:<cfg>:<rawcore> [B:<cfg>:<rawcore> ...]"
 * and prints "EMPTY" or "OK cfg:core ..." using KingFailoverPlanner.plan.
 * The Python test computes the same output from a transcription of the service loop.
 */
public final class KingFailoverPlannerDiff {
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
        String line;
        StringBuilder out = new StringBuilder();
        while ((line = in.readLine()) != null) {
            String[] tokens = line.trim().isEmpty() ? new String[0] : line.trim().split(" ");
            KingFailoverPlanner.Candidate first = null;
            List<KingFailoverPlanner.Candidate> backups = new ArrayList<>();
            for (String tok : tokens) {
                String[] p = tok.split(":", -1);
                if (p[2].equals("_")) p[2] = " "; // encodes a whitespace-only core
                if (p[0].equals("F")) {
                    first = KingFailoverPlanner.Candidate.create(p[1], "", "", "", p[2]);
                } else {
                    backups.add(KingFailoverPlanner.Candidate.createBackup(p[1], "", "", "", p[2],
                            first == null ? "xray" : first.coreId));
                }
            }
            List<KingFailoverPlanner.Candidate> plan = KingFailoverPlanner.plan(first, backups);
            if (plan.isEmpty()) {
                out.append("EMPTY\n");
            } else {
                out.append("OK");
                for (KingFailoverPlanner.Candidate c : plan) out.append(' ').append(c.config).append(':').append(c.coreId);
                out.append('\n');
            }
        }
        System.out.print(out);
    }
}
