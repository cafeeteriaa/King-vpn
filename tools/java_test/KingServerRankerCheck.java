package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class KingServerRankerCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static void expectIae(Runnable r, String name) {
        checks++;
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        System.out.println("check failed (no IAE): " + name);
        System.exit(1);
    }

    private static KingServerRanker.Sample s(String id, Double thr, Double dn, Double up, Double lat,
                                             Double loss, Double stab, boolean v4, boolean v6,
                                             boolean dns, boolean tr) {
        return new KingServerRanker.Sample(id, thr, dn, up, lat, loss, stab, v4, v6, dns, tr);
    }

    private static KingServerRanker.Sample base(String id, double thr) {
        return s(id, thr, thr, thr, 100.0, 1.0, 0.5, true, true, true, true);
    }

    private static String firstId(List<KingServerRanker.Sample> l) {
        return l.get(0).id;
    }

    private static List<KingServerRanker.Sample> list(KingServerRanker.Sample... xs) {
        return new ArrayList<>(Arrays.asList(xs));
    }

    public static void main(String[] args) {
        // Priority 1: throughput beats everything below it, including ping.
        check(firstId(KingServerRanker.rank(list(
                s("A", 10.0, 2.0, 2.0, 500.0, 0.0, 0.5, true, true, true, true),
                s("B", 5.0, 9.0, 9.0, 10.0, 0.0, 0.5, true, true, true, true)))).equals("A"),
                "throughput beats download, upload and latency");

        // Priority 2: download, then upload.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 8.0, 5.0, 50.0, 0.0, 0.5, true, true, true, true),
                s("B", 5.0, 6.0, 5.0, 50.0, 0.0, 0.5, true, true, true, true)))).equals("A"),
                "download tie-break");
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 2.0, 50.0, 0.0, 0.5, true, true, true, true),
                s("B", 5.0, 5.0, 4.0, 50.0, 0.0, 0.5, true, true, true, true)))).equals("B"),
                "upload tie-break");

        // Priority 3: lower latency wins when throughput is equal.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 80.0, 0.0, 0.5, true, true, true, true),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.0, 0.5, true, true, true, true)))).equals("B"),
                "latency tie-break");

        // Priority 4: lower loss.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 20.0, 2.0, 0.5, true, true, true, true),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.5, 0.5, true, true, true, true)))).equals("B"),
                "loss tie-break");

        // Priority 5: higher stability.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 20.0, 0.5, 0.4, true, true, true, true),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, true, true, true)))).equals("B"),
                "stability tie-break");

        // Priority 6: more working IP families.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, false, true, true),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, true, true, true)))).equals("B"),
                "IP family tie-break");

        // Priority 7: DNS quality.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, true, false, true),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, true, true, true)))).equals("B"),
                "DNS tie-break");

        // Priority 8: transport reliability among otherwise equal candidates.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, true, true, false),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.5, 0.9, true, true, true, true)))).equals("B"),
                "transport tie-break");

        // Ping alone never selects a server: a faster-throughput server with worse ping wins.
        check(firstId(KingServerRanker.rank(list(
                s("A", 1.0, 1.0, 1.0, 1.0, 0.0, 0.5, true, true, true, true),
                s("B", 2.0, 2.0, 2.0, 900.0, 0.0, 0.5, true, true, true, true)))).equals("B"),
                "ping is not primary");

        // Usability gate: zero throughput or failed transport is unusable and ranks last.
        KingServerRanker.Sample zero = s("Z", 0.0, 0.0, 0.0, 1.0, 0.0, 0.5, true, true, true, true);
        KingServerRanker.Sample dead = s("D", null, null, null, null, null, null, false, false, false, false);
        check(!KingServerRanker.isUsable(zero), "zero throughput is unusable");
        check(!KingServerRanker.isUsable(dead), "unmeasured dead candidate is unusable");
        KingServerRanker.Sample good = base("G", 1.0);
        check(firstId(KingServerRanker.rank(list(zero, good))).equals("G"), "usable ranks before zero throughput");
        check(firstId(KingServerRanker.rank(list(dead, good))).equals("G"), "usable ranks before unmeasured");

        // A failed transport never ranks above a working one, even with higher measured throughput.
        check(firstId(KingServerRanker.rank(list(
                s("F", 500.0, 500.0, 500.0, 1.0, 0.0, 1.0, true, true, true, false),
                s("W", 1.0, 1.0, 1.0, 900.0, 5.0, 0.1, true, true, true, true)))).equals("W"),
                "failed transport ranks below working transport");

        // Among unusable, transport OK is still preferred.
        KingServerRanker.Sample noTr = s("N", null, null, null, null, null, null, true, true, true, false);
        KingServerRanker.Sample yesTr = s("Y", null, null, null, null, null, null, true, true, true, true);
        check(firstId(KingServerRanker.rank(list(noTr, yesTr))).equals("Y"), "transport ok before failed among unusable");

        // Unmeasured values rank below measured ones.
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, null, 0.5, 0.9, true, true, true, true),
                s("B", 5.0, 5.0, 5.0, 300.0, 0.5, 0.9, true, true, true, true)))).equals("B"),
                "unmeasured latency ranks last");
        check(firstId(KingServerRanker.rank(list(
                s("A", 5.0, 5.0, 5.0, 20.0, 0.5, null, true, true, true, true),
                s("B", 5.0, 5.0, 5.0, 20.0, 0.5, 0.1, true, true, true, true)))).equals("B"),
                "unmeasured stability ranks last");

        // Equal metrics: id order is the deterministic final tie-break.
        check(firstId(KingServerRanker.rank(list(base("b", 3.0), base("a", 3.0)))).equals("a"),
                "id tie-break is deterministic");

        // Best selection.
        check(KingServerRanker.best(list(zero, dead)) == null, "best is null when none usable");
        check(KingServerRanker.best(new ArrayList<KingServerRanker.Sample>()) == null, "best is null on empty");
        check(KingServerRanker.best(list(zero, base("Q", 4.0), base("R", 9.0))).id.equals("R"), "best picks top usable");

        // Full order over several candidates.
        List<KingServerRanker.Sample> ranked = KingServerRanker.rank(list(
                base("low", 1.0), base("mid", 5.0), zero, base("high", 9.0), dead));
        check(ranked.get(0).id.equals("high") && ranked.get(1).id.equals("mid") && ranked.get(2).id.equals("low"),
                "full order");
        check(!KingServerRanker.isUsable(ranked.get(3)) && !KingServerRanker.isUsable(ranked.get(4)),
                "unusable trail the order");

        // Inputs are not modified and the output is read-only.
        List<KingServerRanker.Sample> input = list(base("x", 1.0), base("y", 2.0));
        List<KingServerRanker.Sample> before = new ArrayList<>(input);
        KingServerRanker.rank(input);
        check(input.equals(before), "rank does not reorder input");
        List<KingServerRanker.Sample> out = KingServerRanker.rank(input);
        checks++;
        try {
            out.add(base("z", 1.0));
            System.out.println("check failed: output must be unmodifiable");
            System.exit(1);
        } catch (UnsupportedOperationException expected) {
            // expected
        }

        // Invalid input is rejected.
        expectIae(() -> s(null, 1.0, 1.0, 1.0, 1.0, 0.0, 0.5, true, true, true, true), "null id");
        expectIae(() -> s(" ", 1.0, 1.0, 1.0, 1.0, 0.0, 0.5, true, true, true, true), "blank id");
        expectIae(() -> s("n", -1.0, 1.0, 1.0, 1.0, 0.0, 0.5, true, true, true, true), "negative throughput");
        expectIae(() -> s("n", 1.0, 1.0, 1.0, Double.NaN, 0.0, 0.5, true, true, true, true), "NaN latency");
        expectIae(() -> s("n", 1.0, 1.0, 1.0, 1.0, 101.0, 0.5, true, true, true, true), "loss over 100");
        expectIae(() -> s("n", 1.0, 1.0, 1.0, 1.0, 0.0, 1.5, true, true, true, true), "stability over 1");
        expectIae(() -> s("n", 1.0, 1.0, 1.0, Double.POSITIVE_INFINITY, 0.0, 0.5, true, true, true, true), "infinite latency");
        expectIae(() -> KingServerRanker.rank(null), "null list");
        expectIae(() -> KingServerRanker.rank(list(base("ok", 1.0), null)), "null element");

        System.out.println("KingServerRankerCheck OK: " + checks + " checks");
    }
}
