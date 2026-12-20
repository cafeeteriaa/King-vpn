package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class KingFailoverSelectionCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static KingServerRanker.Sample usable(String id, double thr) {
        return new KingServerRanker.Sample(id, thr, thr, thr, 100.0, 0.5, 0.5, true, true, true, true);
    }

    private static KingCapabilityRanking.Entry ev(String id, double thr, KingCapabilityState.State st) {
        return new KingCapabilityRanking.Entry(usable(id, thr), st);
    }

    private static KingFailoverPlanner.Candidate primary(String cfg, String core) {
        return KingFailoverPlanner.Candidate.create(cfg, "", "h", "443", core);
    }

    private static KingFailoverPlanner.Candidate backup(String cfg, String core) {
        return KingFailoverPlanner.Candidate.createBackup(cfg, "", "h", "443", core, "xray");
    }

    private static List<String> names(List<KingFailoverPlanner.Candidate> l) {
        List<String> out = new ArrayList<>();
        for (KingFailoverPlanner.Candidate c : l) {
            out.add(c.config);
        }
        return out;
    }

    private static Map<String, KingCapabilityRanking.Entry> map(Object... kv) {
        Map<String, KingCapabilityRanking.Entry> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            KingFailoverPlanner.Candidate c = (KingFailoverPlanner.Candidate) kv[i];
            m.put(KingFailoverSelection.keyOf(c), (KingCapabilityRanking.Entry) kv[i + 1]);
        }
        return m;
    }

    public static void main(String[] args) {
        KingFailoverPlanner.Candidate p = primary("P", "xray");
        KingFailoverPlanner.Candidate b1 = backup("B1", "xray");
        KingFailoverPlanner.Candidate b2 = backup("B2", "sing_box");
        KingFailoverPlanner.Candidate b3 = backup("B3", "xray");

        // No evidence: the output equals the planner order exactly.
        check(names(KingFailoverSelection.select(p, Arrays.asList(b1, b2, b3), null))
                .equals(Arrays.asList("P", "B1", "B2", "B3")), "no evidence keeps planner order");
        check(names(KingFailoverSelection.select(p, Arrays.asList(b1, b2, b3),
                new HashMap<String, KingCapabilityRanking.Entry>())).equals(Arrays.asList("P", "B1", "B2", "B3")),
                "empty evidence keeps planner order");

        // A verified backup is tried before an unverified primary.
        List<KingFailoverPlanner.Candidate> verifiedFirst = KingFailoverSelection.select(p, Arrays.asList(b1, b2),
                map(b2, ev("x", 5.0, KingCapabilityState.State.VERIFIED)));
        check(verifiedFirst.get(0).config.equals("B2"), "verified backup first");
        check(names(verifiedFirst).contains("P"), "unverified primary kept, not dropped");

        // Among eligible candidates, throughput decides.
        List<KingFailoverPlanner.Candidate> byThr = KingFailoverSelection.select(p, Arrays.asList(b1, b2),
                map(b1, ev("x", 2.0, KingCapabilityState.State.VERIFIED),
                    b2, ev("y", 9.0, KingCapabilityState.State.RECOVERED)));
        check(byThr.get(0).config.equals("B2") && byThr.get(1).config.equals("B1"), "eligible ordered by throughput");

        // REJECTED is removed, including the primary.
        List<KingFailoverPlanner.Candidate> rejP = KingFailoverSelection.select(p, Arrays.asList(b1),
                map(p, ev("p", 99.0, KingCapabilityState.State.REJECTED)));
        check(names(rejP).equals(Arrays.asList("B1")), "rejected primary removed");

        // REJECTED backup is removed; the others keep their order.
        List<KingFailoverPlanner.Candidate> rejB = KingFailoverSelection.select(p, Arrays.asList(b1, b2, b3),
                map(b2, ev("r", 99.0, KingCapabilityState.State.REJECTED)));
        check(names(rejB).equals(Arrays.asList("P", "B1", "B3")), "rejected backup removed, others keep order");

        // All rejected gives an empty list.
        check(KingFailoverSelection.select(p, Arrays.asList(b1),
                map(p, ev("a", 1.0, KingCapabilityState.State.REJECTED),
                    b1, ev("b", 1.0, KingCapabilityState.State.REJECTED))).isEmpty(), "all rejected gives empty");

        // Transient failure is kept but not preferred over eligible candidates.
        List<KingFailoverPlanner.Candidate> tf = KingFailoverSelection.select(p, Arrays.asList(b1, b2),
                map(b1, ev("t", 99.0, KingCapabilityState.State.TEMPORARILY_FAILED),
                    b2, ev("u", 1.0, KingCapabilityState.State.VERIFIED)));
        // Order: eligible first, then never-measured (P), then the failed attempt (B1). A failed attempt ranks
        // below a never-measured candidate by the documented rule; earlier code put B1 above P.
        check(tf.size() == 3 && tf.get(0).config.equals("B2") && tf.get(1).config.equals("P")
                && tf.get(2).config.equals("B1"), "temporary failure kept after eligible and below never-measured");

        // A verified candidate with failed transport is kept as fallback, not dropped.
        KingServerRanker.Sample badTr = new KingServerRanker.Sample("bad", 50.0, 50.0, 50.0, 1.0, 0.0, 0.9,
                true, true, true, false);
        List<KingFailoverPlanner.Candidate> trFb = KingFailoverSelection.select(p, Arrays.asList(b1),
                map(b1, new KingCapabilityRanking.Entry(badTr, KingCapabilityState.State.VERIFIED)));
        check(trFb.size() == 2 && trFb.get(1).config.equals("B1"), "failed transport kept as last resort");

        // Planner rules carry over: duplicates collapse, with no arbitrary backup-count cap.
        check(KingFailoverSelection.select(p, Arrays.asList(backup("P", "xray")), null).size() == 1,
                "duplicate of primary collapses");
        List<KingFailoverPlanner.Candidate> many = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            many.add(backup("M" + i, "xray"));
        }
        check(KingFailoverSelection.select(p, many, null).size() == 13,
                "all 12 distinct backups are retained");

        // Fail-closed when the primary has no config.
        check(KingFailoverSelection.select(null, Arrays.asList(b1), null).isEmpty(), "null primary gives empty");
        check(KingFailoverSelection.select(KingFailoverPlanner.Candidate.create("", "", "h", "1", "xray"),
                Arrays.asList(b1), null).isEmpty(), "blank primary gives empty");

        // Evidence for a candidate not in the plan is ignored.
        check(names(KingFailoverSelection.select(p, Arrays.asList(b1), map(
                backup("GHOST", "xray"), ev("g", 99.0, KingCapabilityState.State.VERIFIED)))).equals(
                Arrays.asList("P", "B1")), "unknown evidence ignored");

        // Real state machine feeds the selection.
        KingCapabilityState real = new KingCapabilityState();
        check(real.startVerification(), "start verification");
        check(real.markVerified(new KingCapabilityState.Evidence(true, true, true, true, "s11-1", 1000L)),
                "verify with full evidence");
        List<KingFailoverPlanner.Candidate> live = KingFailoverSelection.select(p, Arrays.asList(b1),
                map(b1, new KingCapabilityRanking.Entry(usable("live", 4.0), real.state())));
        check(live.get(0).config.equals("B1") && real.state() == KingCapabilityState.State.VERIFIED,
                "real verified machine chosen first, state unchanged");

        // Explicit window: every eligible backup up to the window is considered, not a prefix of nine.
        List<KingFailoverPlanner.Candidate> wide = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            wide.add(backup("W" + i, "xray"));
        }
        KingFailoverPlanner.WindowedPlan all40 = KingFailoverPlanner.planWindow(p, wide, 50);
        check(all40.ordered.size() == 41 && all40.droppedByWindow == 0, "window of 50 keeps all 40 backups");
        check(all40.ordered.get(0).config.equals("P") && all40.ordered.get(40).config.equals("W39"),
                "window keeps listing order without evidence");
        KingFailoverPlanner.WindowedPlan nine = KingFailoverPlanner.planWindow(p, wide, 9);
        check(nine.ordered.size() == 10 && nine.droppedByWindow == 31 && nine.ordered.get(9).config.equals("W8"),
                "window of nine keeps the first nine eligible backups and reports the 31 dropped");

        // Evidence beyond the old ninth-candidate limit can lift a candidate to the front.
        List<KingFailoverPlanner.Candidate> lifted = KingFailoverSelection.selectWindow(p, wide, map(
                backup("W19", "xray"), ev("w19", 99.0, KingCapabilityState.State.VERIFIED)), 50);
        check(lifted.get(0).config.equals("W19"), "verified candidate beyond the ninth is ranked first");
        List<KingFailoverPlanner.Candidate> outside = KingFailoverSelection.selectWindow(p, wide, map(
                backup("W19", "xray"), ev("w19", 99.0, KingCapabilityState.State.VERIFIED)), 9);
        check(!outside.get(0).config.equals("W19") && outside.size() == 10,
                "candidate outside the window cannot be lifted by its evidence");

        // Duplicates never consume a window slot.
        List<KingFailoverPlanner.Candidate> dups = Arrays.asList(
                backup("W0", "xray"), backup("W0", "xray"), backup("W0", "xray"), backup("W1", "xray"));
        KingFailoverPlanner.WindowedPlan dedup = KingFailoverPlanner.planWindow(p, dups, 2);
        check(dedup.ordered.size() == 3 && dedup.droppedByWindow == 0, "duplicates do not use window slots");

        // Fail-closed inputs and refused windows.
        check(KingFailoverPlanner.planWindow(null, wide, 5).ordered.isEmpty(), "window with null primary is empty");
        boolean refusedZero = false;
        boolean refusedHigh = false;
        try {
            KingFailoverPlanner.planWindow(p, wide, 0);
        } catch (IllegalArgumentException e) {
            refusedZero = true;
        }
        try {
            KingFailoverPlanner.planWindow(p, wide, KingFailoverPlanner.MAX_WINDOW + 1);
        } catch (IllegalArgumentException e) {
            refusedHigh = true;
        }
        check(refusedZero && !refusedHigh, "window requires a positive size but has no fixed upper ceiling");
        KingFailoverPlanner.WindowedPlan aboveLegacyWindow =
                KingFailoverPlanner.planWindow(p, wide, KingFailoverPlanner.MAX_WINDOW + 1);
        check(aboveLegacyWindow.ordered.size() == KingFailoverPlanner.MAX_WINDOW + 2
                        && aboveLegacyWindow.droppedByWindow == 40 - (KingFailoverPlanner.MAX_WINDOW + 1),
                "window above the historical ceiling retains the configured number of backups");
        // The ordinary selection path also retains every distinct candidate, not just an eight-item prefix.
        check(KingFailoverSelection.select(p, wide, null).size() == 41,
                "live selection keeps all 40 distinct backups");

        // Output is read-only.
        checks++;
        try {
            KingFailoverSelection.select(p, Arrays.asList(b1), null).add(b2);
            System.out.println("check failed: output must be unmodifiable");
            System.exit(1);
        } catch (UnsupportedOperationException expected) {
            // expected
        }

        System.out.println("KingFailoverSelectionCheck OK: " + checks + " checks");
    }
}
