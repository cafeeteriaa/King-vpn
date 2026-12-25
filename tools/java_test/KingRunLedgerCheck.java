package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Session 31: run lifecycle, supersession, cancellation, expiry, late callbacks, and concurrent begins. */
public final class KingRunLedgerCheck {
    private static int checks = 0;
    private static final String RES = "res-1";
    private static final String CFG = "cfg-1";
    private static final long BUDGET = 1_000L;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) throws Exception {
        KingRunLedger l = new KingRunLedger();

        // Basic begin and completion.
        KingRunLedger.Token t1 = l.begin(RES, CFG, "xray", BUDGET, 0L);
        check(l.isCurrent(t1, 10L), "a fresh run is current");
        check(l.stateOf(t1) == KingRunLedger.State.ACTIVE, "a fresh run is ACTIVE");
        check(l.complete(t1, "ok", 20L) == KingRunLedger.Accept.RECORDED, "the active run records its result");
        check(l.outcomeOf(t1).equals("ok"), "the recorded outcome is kept");
        check(l.complete(t1, "again", 30L) == KingRunLedger.Accept.REFUSED_ALREADY_COMPLETED,
                "a second result for the same run is refused");
        check(l.outcomeOf(t1).equals("ok"), "a refused second result does not overwrite the first");

        // Supersession: a new run makes the old one a late callback.
        KingRunLedger.Token t2 = l.begin(RES, CFG, "xray", BUDGET, 100L);
        KingRunLedger.Token t3 = l.begin(RES, CFG, "xray", BUDGET, 110L);
        check(l.stateOf(t2) == KingRunLedger.State.SUPERSEDED, "starting a run supersedes the previous active run");
        check(!l.isCurrent(t2, 120L) && l.isCurrent(t3, 120L), "only the newest run is current");
        check(l.complete(t2, "late", 130L) == KingRunLedger.Accept.REFUSED_SUPERSEDED,
                "a late result from a superseded run is refused");
        check(l.outcomeOf(t2).isEmpty(), "a refused late result leaves no outcome behind");
        check(l.complete(t3, "fresh", 140L) == KingRunLedger.Accept.RECORDED, "the current run still records");

        // Cancellation.
        KingRunLedger.Token t4 = l.begin("res-2", CFG, "xray", BUDGET, 200L);
        check(l.cancel(t4), "an active run can be cancelled");
        check(!l.cancel(t4), "cancelling twice reports nothing to do");
        check(l.complete(t4, "after-cancel", 210L) == KingRunLedger.Accept.REFUSED_CANCELLED,
                "a result after cancellation is refused");
        check(!l.isCurrent(t4, 210L), "a cancelled run is not current");

        KingRunLedger.Token t5 = l.begin("res-3", CFG, "xray", BUDGET, 200L);
        KingRunLedger.Token t6 = l.begin("res-4", CFG, "xray", BUDGET, 200L);
        check(l.cancelAll() == 2, "cancelAll cancels every active run (t5, t6 and t3 is already completed)");
        check(l.stateOf(t5) == KingRunLedger.State.CANCELLED && l.stateOf(t6) == KingRunLedger.State.CANCELLED,
                "cancelAll leaves each active run CANCELLED");

        // Expiry: a result after the budget is refused, even if the run was never superseded.
        KingRunLedger.Token t7 = l.begin("res-5", CFG, "xray", BUDGET, 1_000L);
        check(l.isCurrent(t7, 1_000L + BUDGET), "a run is still current at exactly its budget");
        check(!l.isCurrent(t7, 1_000L + BUDGET + 1L), "a run is not current after its budget");
        check(l.complete(t7, "late", 1_000L + BUDGET + 1L) == KingRunLedger.Accept.REFUSED_EXPIRED,
                "a result after the budget is refused");
        check(l.stateOf(t7) == KingRunLedger.State.EXPIRED, "an overdue run is marked EXPIRED");

        // Expiry is terminal even when observed only through isCurrent(), so stale ACTIVE rows cannot accumulate.
        KingRunLedger.Token t8 = l.begin("res-8", CFG, "xray", BUDGET, 2_000L);
        check(!l.isCurrent(t8, 3_001L), "isCurrent rejects a run after its budget");
        check(l.stateOf(t8) == KingRunLedger.State.EXPIRED, "isCurrent itself transitions an overdue run to EXPIRED");
        check(l.complete(t8, "late", 3_002L) == KingRunLedger.Accept.REFUSED_EXPIRED,
                "completion after observed expiry remains refused");

        // A backwards wall-clock correction fails closed instead of extending the run indefinitely.
        KingRunLedger.Token t9 = l.begin("res-9", CFG, "xray", BUDGET, 5_000L);
        check(!l.isCurrent(t9, 4_999L), "a backwards clock reading cannot keep a run alive");
        check(l.stateOf(t9) == KingRunLedger.State.EXPIRED, "backwards clock marks the run EXPIRED");
        KingRunLedger.Token t10 = l.begin("res-9", CFG, "xray", BUDGET, 5_001L);
        check(l.stateOf(t9) == KingRunLedger.State.EXPIRED && l.isCurrent(t10, 5_002L),
                "a fresh run does not rewrite the expired run as SUPERSEDED");

        // Unknown and null handles are refused without changing anything.
        check(l.complete(null, "x", 0L) == KingRunLedger.Accept.REFUSED_UNKNOWN, "a null token is refused");
        check(!l.isCurrent(null, 0L), "a null token is not current");

        // Input validation.
        check(throwsIae(() -> l.begin(RES, "", "xray", BUDGET, 0L)), "empty configKey is rejected");
        check(throwsIae(() -> l.begin(RES, CFG, "xray", 0L, 0L)), "non-positive budget is rejected");
        check(throwsIae(() -> l.begin(RES, CFG, "xray", BUDGET, -1L)),
                "negative monotonic start timestamp is rejected");
        check(throwsIae(() -> l.begin("bad/id", CFG, "xray", BUDGET, 0L)),
                "invalid resource id is rejected before mutating active runs");

        // Concurrency: many threads begin runs for one resource; exactly one stays ACTIVE.
        final KingRunLedger shared = new KingRunLedger();
        final List<KingRunLedger.Token> tokens = new CopyOnWriteArrayList<>();
        Thread[] workers = new Thread[8];
        for (int i = 0; i < workers.length; i++) {
            workers[i] = new Thread(() -> {
                for (int k = 0; k < 200; k++) tokens.add(shared.begin("res-shared", CFG, "xray", BUDGET, 500L));
            });
            workers[i].start();
        }
        for (Thread w : workers) w.join();
        int active = 0;
        for (KingRunLedger.Token tk : tokens) if (shared.stateOf(tk) == KingRunLedger.State.ACTIVE) active++;
        check(tokens.size() == 1600 && active == 1, "exactly one run per resource is ACTIVE under concurrent begins (active=" + active + ")");

        // Memory bound: the ledger keeps a bounded number of finished records.
        KingRunLedger big = new KingRunLedger();
        for (int i = 0; i < 1000; i++) {
            KingRunLedger.Token tk = big.begin("res-" + i, CFG, "xray", BUDGET, 0L);
            big.complete(tk, "done", 1L);
        }
        check(big.size() <= 256, "finished records are bounded (size=" + big.size() + ")");

        System.out.println("OK KingRunLedgerCheck " + checks + " checks");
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
