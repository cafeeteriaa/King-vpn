package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Behavioural checks for KingFailoverPlanner. Run by test/test_failover_planner_contract.py. */
public final class KingFailoverPlannerCheck {
    private static int checks = 0;
    private static final KingFailoverPlanner.Candidate PRIMARY =
            KingFailoverPlanner.Candidate.create("cfgA", "p", "1.1.1.1", "443", "xray");

    private static void expect(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError("check failed: " + what);
    }

    private static KingFailoverPlanner.Candidate c(String cfg, String core) {
        return KingFailoverPlanner.Candidate.createBackup(cfg, "r", "a", "p", core, "xray");
    }

    /** Renders a plan as "cfg:core" tokens for compact, exact comparison. */
    private static String render(List<KingFailoverPlanner.Candidate> plan) {
        StringBuilder sb = new StringBuilder();
        for (KingFailoverPlanner.Candidate x : plan) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(x.config).append(':').append(x.coreId);
        }
        return sb.toString();
    }

    private static List<KingFailoverPlanner.Candidate> list(KingFailoverPlanner.Candidate... xs) {
        return new ArrayList<>(Arrays.asList(xs));
    }

    public static void main(String[] args) {
        // 1. ordinary candidate list
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(c("cfgB", "sing_box"), c("cfgC", "hysteria2"))))
                .equals("cfgA:xray cfgB:sing_box cfgC:hysteria2"), "ordinary list");
        // 2. priority order preserved
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(c("z", "xray"), c("y", "xray"), c("x", "xray"))))
                .equals("cfgA:xray z:xray y:xray x:xray"), "input priority order preserved");
        // 3. duplicate (config, core) pairs removed, first occurrence kept
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(c("B", "xray"), c("B", "xray"), c("B", "xray"))))
                .equals("cfgA:xray B:xray"), "duplicate pairs removed");
        // 4. same config, different core: both kept (cross-core retry)
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(c("cfgA", "sing_box"), c("cfgA", "nthlink"))))
                .equals("cfgA:xray cfgA:sing_box cfgA:nthlink"), "same config with other cores allowed");
        // 5. same core, different config: both kept
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(c("B", "sing_box"), c("C", "sing_box"))))
                .equals("cfgA:xray B:sing_box C:sing_box"), "same core with other configs allowed");
        // 6. empty primary -> empty plan (fail-closed)
        expect(KingFailoverPlanner.plan(KingFailoverPlanner.Candidate.create("", "", "", "", "xray"),
                list(c("B", "xray"))).isEmpty(), "empty primary yields empty plan");
        // 7. null primary -> empty plan
        expect(KingFailoverPlanner.plan(null, list(c("B", "xray"))).isEmpty(), "null primary yields empty plan");
        // 8. invalid backups (empty config, null entry) are dropped, valid ones kept
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(c("", "xray"), null, c("B", "xray"))))
                .equals("cfgA:xray B:xray"), "invalid backups dropped");
        // 9. unknown core is kept in the plan (rejected later by the registry, not here)
        KingFailoverPlanner.Candidate unk = c("U", "unknownx");
        expect(!unk.isKnownCore(), "unknown core is detected");
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(unk, c("B", "xray"))))
                .equals("cfgA:xray U:unknownx B:xray"), "unknown core stays in plan, not promoted");
        // 10. All 12 valid backups are retained; there is no legacy eight-backup truncation.
        List<KingFailoverPlanner.Candidate> many = new ArrayList<>();
        for (int i = 0; i < 12; i++) many.add(c("n" + i, "xray"));
        List<KingFailoverPlanner.Candidate> complete = KingFailoverPlanner.plan(PRIMARY, many);
        expect(complete.size() == 13, "all 12 distinct backups are retained");
        expect(complete.get(12).config.equals("n11"), "last backup is not silently truncated");
        // 11. Large input remains complete; explicit work ceilings live in the evidence pipeline, not this planner.
        List<KingFailoverPlanner.Candidate> large = new ArrayList<>();
        for (int i = 0; i < 2500; i++) large.add(c("large" + i, "xray"));
        expect(KingFailoverPlanner.plan(PRIMARY, large).size() == 2501, "2500 distinct backups retained");
        // 12. input is not mutated
        List<KingFailoverPlanner.Candidate> input = list(c("B", "xray"), c("B", "xray"));
        String before = render(input);
        KingFailoverPlanner.plan(PRIMARY, input);
        expect(render(input).equals(before) && input.size() == 2, "input list not mutated");
        // 13. deterministic: repeated runs give identical plans
        String r1 = render(KingFailoverPlanner.plan(PRIMARY, many));
        String r2 = render(KingFailoverPlanner.plan(PRIMARY, many));
        expect(r1.equals(r2), "deterministic across runs");
        // 14. boundary: duplicate of the primary pair is never added; duplicate at the cap
        //     boundary (8 accepted, the 8th equal to an earlier one) is still deduped
        List<KingFailoverPlanner.Candidate> edge = new ArrayList<>();
        edge.add(c("cfgA", "xray"));           // equals primary pair -> skipped
        for (int i = 0; i < 6; i++) edge.add(c("e" + i, "xray"));
        edge.add(c("e0", "xray"));             // duplicate near the boundary
        edge.add(c("e6", "xray"));
        edge.add(c("e7", "xray"));
        List<KingFailoverPlanner.Candidate> edgePlan = KingFailoverPlanner.plan(PRIMARY, edge);
        // Every distinct target survives; the primary pair and repeated e0 pair are deduplicated.
        expect(render(edgePlan).equals("cfgA:xray e0:xray e1:xray e2:xray e3:xray e4:xray e5:xray e6:xray e7:xray"),
                "no count cap: only identical (config, core) pairs are deduplicated");
        // 15. backup blank core inherits primary core (parseBackups default)
        expect(c("B", "").coreId.equals("xray"), "blank backup core inherits default");
        expect(KingFailoverPlanner.Candidate.createBackup("B", "", "", "", "", "sing_box").coreId.equals("sing_box"),
                "blank backup core inherits the given default, not xray");
        // 15b. null default core must not produce a null core (review finding): fail-closed to xray
        KingFailoverPlanner.Candidate nullDefault = KingFailoverPlanner.Candidate.createBackup("B", "", "", "", "", null);
        expect(nullDefault.coreId != null && nullDefault.coreId.equals("xray"), "null default core fails closed to xray");
        expect(render(KingFailoverPlanner.plan(PRIMARY, list(nullDefault))).equals("cfgA:xray B:xray"),
                "null-default backup plans without NullPointerException");
        // 16. alias normalization in backups: leaf -> nthlink
        expect(c("B", "leaf").coreId.equals("nthlink"), "backup alias normalized");

        // attempt order: each index once, wrapping from the start index
        expect(KingFailoverPlanner.attemptOrder(4, 2).equals(Arrays.asList(2, 3, 0, 1)), "wrap-around attempt order");
        expect(KingFailoverPlanner.attemptOrder(3, 0).equals(Arrays.asList(0, 1, 2)), "start at zero");
        expect(KingFailoverPlanner.attemptOrder(0, 0).isEmpty(), "empty list has no attempts");
        expect(KingFailoverPlanner.attemptOrder(3, 3).isEmpty(), "out-of-range start fails closed");
        expect(KingFailoverPlanner.attemptOrder(3, -1).isEmpty(), "negative start fails closed");

        // stable score ordering: equal scores keep input order; higher score first
        List<KingFailoverPlanner.Candidate> scored = list(c("low", "xray"), c("hi1", "xray"), c("hi2", "xray"));
        List<KingFailoverPlanner.Candidate> ordered = KingFailoverPlanner.orderByScoreDesc(scored,
                x -> x.config.startsWith("hi") ? 5 : 1);
        expect(render(ordered).equals("hi1:xray hi2:xray low:xray"), "stable descending score order");
        expect(render(scored).equals("low:xray hi1:xray hi2:xray"), "score ordering does not mutate input");
        List<KingFailoverPlanner.Candidate> failing = KingFailoverPlanner.orderByScoreDesc(scored,
                x -> { throw new IllegalStateException("prefs unavailable"); });
        expect(render(failing).equals(render(scored)), "score failure keeps original order");

        // Duplicate entries do not consume a count budget or hide a later distinct target.
        List<KingFailoverPlanner.Candidate> dupHeavy = new ArrayList<>();
        for (int i = 0; i < 80; i++) dupHeavy.add(c("same", "xray"));
        dupHeavy.add(c("fresh", "xray"));
        expect(render(KingFailoverPlanner.plan(PRIMARY, dupHeavy)).equals("cfgA:xray same:xray fresh:xray"),
                "80 duplicates merge and the later distinct backup is retained");

        KingFailoverPlanner.WindowedPlan immutableWindow =
                KingFailoverPlanner.planWindow(PRIMARY,
                        java.util.Collections.singletonList(c("window-backup", "xray")), 4);
        expect(immutableWindow.ordered.size() == 2,
                "windowed plan retains the primary and eligible backup");
        boolean windowImmutable = false;
        try { immutableWindow.ordered.add(c("mutated", "xray")); }
        catch (UnsupportedOperationException expected) { windowImmutable = true; }
        expect(windowImmutable, "windowed plan exposes an immutable ordered snapshot");

        System.out.println("KingFailoverPlannerCheck OK: " + checks + " checks");
    }
}
