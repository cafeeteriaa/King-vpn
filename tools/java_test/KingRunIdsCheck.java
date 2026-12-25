package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Session 31: runId uniqueness, resource prefix contract, and non-reversible resource ids. */
public final class KingRunIdsCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) throws Exception {
        String res = "res-abc";
        String a = KingRunIds.next(res, 1_000L);
        String b = KingRunIds.next(res, 1_000L);
        check(!a.equals(b), "two runs at the same instant get different runIds");
        check(a.startsWith(res + "/") && b.startsWith(res + "/"), "runId starts with resourceId + '/'");
        check(a.length() > res.length() + 1, "runId carries a non-empty suffix");

        // Concurrency: 4 threads x 20k runIds, all distinct.
        final Set<String> seen = Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());
        Thread[] workers = new Thread[4];
        final int[] dupes = new int[4];
        for (int t = 0; t < workers.length; t++) {
            final int idx = t;
            workers[t] = new Thread(() -> {
                for (int i = 0; i < 20_000; i++) {
                    if (!seen.add(KingRunIds.next(res, 5_000L))) dupes[idx]++;
                }
            });
            workers[t].start();
        }
        for (Thread w : workers) w.join();
        int totalDupes = 0;
        for (int d : dupes) totalDupes += d;
        check(totalDupes == 0 && seen.size() == 80_000, "80000 concurrent runIds are all distinct (dupes=" + totalDupes + ")");

        // Invalid resource ids are rejected, never turned into a runId.
        check(throwsIae(() -> KingRunIds.next(null, 0L)), "null resourceId is rejected");
        check(throwsIae(() -> KingRunIds.next("", 0L)), "empty resourceId is rejected");
        check(throwsIae(() -> KingRunIds.next("a/b", 0L)), "resourceId containing '/' is rejected");
        check(throwsIae(() -> KingRunIds.next(res, -1L)), "negative monotonic timestamp is rejected");

        // Resource ids are stable per config, distinct across configs, and do not reveal the config.
        String cfg = "vless://secret-uuid@example.invalid:443?security=tls#name";
        String r1 = KingRunIds.resourceIdFor(cfg);
        check(r1.equals(KingRunIds.resourceIdFor(cfg)), "resourceIdFor is deterministic");
        check(!r1.equals(KingRunIds.resourceIdFor(cfg + "x")), "different configs get different resource ids");
        check(!r1.contains("secret") && !r1.contains("example") && !r1.contains("/"), "resource id reveals nothing of the config");
        check(throwsIae(() -> KingRunIds.resourceIdFor("")), "empty config is rejected");

        // Sequence exhaustion is fail-closed; an identity is never minted with a wrapped sequence.
        java.lang.reflect.Field sequenceField = KingRunIds.class.getDeclaredField("SEQUENCE");
        sequenceField.setAccessible(true);
        ((java.util.concurrent.atomic.AtomicLong) sequenceField.get(null)).set(Long.MAX_VALUE);
        boolean exhausted = false;
        try { KingRunIds.next(res, 6_000L); }
        catch (IllegalStateException expected) { exhausted = true; }
        check(exhausted, "run identity sequence exhaustion refuses to wrap");

        System.out.println("OK KingRunIdsCheck " + checks + " checks");
    }

    interface Action { void run(); }

    private static boolean throwsIae(Action a) {
        try {
            a.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }
}
