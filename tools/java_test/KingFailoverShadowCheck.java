package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

public final class KingFailoverShadowCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static KingFailoverPlanner.Candidate c(String cfg, String core) {
        return KingFailoverPlanner.Candidate.create(cfg, "", "10.0.0.1", "443", core);
    }

    public static void main(String[] args) {
        KingFailoverPlanner.Candidate a = c("A", "xray");
        KingFailoverPlanner.Candidate b = c("B", "xray");
        KingFailoverPlanner.Candidate d = c("D", "sing_box");

        check(KingFailoverShadow.compare(Arrays.asList(a, b), Arrays.asList(a, b))
                .equals("shadow failover: current=2 proposed=2 identical=true first_difference=none"), "identical lists");
        check(KingFailoverShadow.compare(Arrays.asList(a, b), Arrays.asList(b, a))
                .contains("identical=false first_difference=0"), "reorder reports first difference");
        check(KingFailoverShadow.compare(Arrays.asList(a, b), Arrays.asList(a, b, d))
                .contains("identical=false first_difference=2"), "longer proposed reports length difference");
        check(KingFailoverShadow.compare(new ArrayList<KingFailoverPlanner.Candidate>(),
                new ArrayList<KingFailoverPlanner.Candidate>()).contains("identical=true"), "two empty lists identical");
        check(KingFailoverShadow.compare(null, Arrays.asList(a)).contains("unavailable"), "null current unavailable");
        check(KingFailoverShadow.compare(Arrays.asList(a), null).contains("unavailable"), "null proposed unavailable");

        KingFailoverPlanner.Candidate secret = c("SECRET-CONFIG-XYZ", "xray");
        String summary = KingFailoverShadow.compare(Arrays.asList(secret), Arrays.asList(a));
        check(!summary.contains("SECRET") && !summary.contains("10.0.0.1") && !summary.contains("443"),
                "summary never leaks identifiers");

        // Without evidence the proposed order is exactly the planner order (differential, deterministic).
        String[] cfgs = {"A", "B", "", "C", "A", "D", "E", "F", "G", "H", "I", "J"};
        String[] cores = {"xray", "sing_box", "", "wg", "hysteria2", "unknown-core"};
        Random rnd = new Random(7);
        for (int trial = 0; trial < 300; trial++) {
            KingFailoverPlanner.Candidate head = c(rnd.nextInt(6) == 0 ? "" : cfgs[rnd.nextInt(cfgs.length)],
                    cores[rnd.nextInt(cores.length)]);
            List<KingFailoverPlanner.Candidate> backups = new ArrayList<>();
            int count = rnd.nextInt(14);
            for (int i = 0; i < count; i++) {
                backups.add(KingFailoverPlanner.Candidate.createBackup(cfgs[rnd.nextInt(cfgs.length)], "", "h", "1",
                        cores[rnd.nextInt(cores.length)], "xray"));
            }
            List<KingFailoverPlanner.Candidate> current = KingFailoverPlanner.plan(head, backups);
            List<KingFailoverPlanner.Candidate> proposed = KingFailoverSelection.select(head, backups, null);
            check(KingFailoverShadow.compare(current, proposed).contains("identical=true"),
                    "no-evidence selection equals planner order, trial " + trial);
        }

        System.out.println("KingFailoverShadowCheck OK: " + checks + " checks");
    }
}
