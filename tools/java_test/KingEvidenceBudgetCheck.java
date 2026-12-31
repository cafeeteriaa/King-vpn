package com.kingvpn.king_vpn;

import java.util.EnumMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * EVIDENCE stage budget: accounting on the real evidence path, exhaustion behaviour, no caching of an exhausted run,
 * and cached results consuming no budget. Pure Java; the pipeline does not touch Android.
 */
public final class KingEvidenceBudgetCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final KingCapabilityState.Evidence FULL =
            new KingCapabilityState.Evidence(true, true, true, true, "tid", NOW);

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static String vlessOut(String tag, String host) {
        return "{\"type\":\"vless\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"uuid\":\"" + UUID + "\"}";
    }

    private static KingResourceRegistry registryWithThreeProxies() {
        String cfg = "{\"outbounds\":[" + vlessOut("p1", "a.example") + "," + vlessOut("p2", "b.example")
                + "," + vlessOut("p3", "c.example") + "]}";
        KingResourceRegistry r = new KingResourceRegistry();
        String id = r.add(cfg, "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(id, FULL, NOW), "resource verified");
        return r;
    }

    private static KingTransportMeasurement unrelatedEvidence(String runId, long at) {
        return new KingTransportMeasurement("unrelated-config", "xray", runId, at,
                KingTransportMeasurement.Failure.NONE, Double.NaN, 0L, 0L,
                0, 0, false, false, false, false, null, null);
    }

    public static void main(String[] args) throws Exception {
        check(KingStageBudget.saturatingIncrement(Integer.MAX_VALUE) == Integer.MAX_VALUE,
                "refusal telemetry saturates instead of overflowing");
        check(KingStageBudget.saturatingIncrement(Integer.MAX_VALUE - 1) == Integer.MAX_VALUE,
                "refusal telemetry reaches its maximum exactly");

        // Legacy: no budget at all behaves exactly as before.
        KingResourceRegistry r0 = registryWithThreeProxies();
        KingSelectionPipeline.Result legacy =
                new KingSelectionPipeline(r0, new KingEvidenceRepository()).run("xray", 500, NOW, null);
        check("OK".equals(legacy.status) && legacy.ordered.size() == 3, "legacy run without budget is OK");

        // Accounting: a sufficient EVIDENCE limit is charged exactly once per planned candidate.
        KingResourceRegistry r1 = registryWithThreeProxies();
        KingSelectionPipeline p1 = new KingSelectionPipeline(r1, new KingEvidenceRepository());
        KingStageBudget big = new KingStageBudget(5_000, 2_000, 10, 50);
        KingSelectionPipeline.Result ok = p1.run("xray", 500, NOW, null, big);
        check("OK".equals(ok.status) && ok.ordered.size() == 3, "run with sufficient evidence budget is OK");
        check(big.used(KingStageBudget.Stage.EVIDENCE) == 3, "EVIDENCE charged once per candidate (3)");
        check(big.refusals(KingStageBudget.Stage.EVIDENCE) == 0, "no EVIDENCE refusal when budget suffices");

        // Exhaustion: fewer units than candidates stops fail-closed with an interpretable status.
        KingResourceRegistry r2 = registryWithThreeProxies();
        KingSelectionPipeline p2 = new KingSelectionPipeline(r2, new KingEvidenceRepository());
        KingStageBudget tight = new KingStageBudget(5_000, 2_000, 2, 50);
        KingSelectionPipeline.Result ex = p2.run("xray", 500, NOW, null, tight);
        check("BUDGET_EXHAUSTED".equals(ex.status), "tight EVIDENCE budget yields BUDGET_EXHAUSTED");
        check(ex.ordered.isEmpty(), "exhausted run ranks no unmeasured candidates");
        check(tight.refusals(KingStageBudget.Stage.EVIDENCE) == 1, "exactly one refused EVIDENCE charge recorded");
        check(tight.used(KingStageBudget.Stage.EVIDENCE) == 2, "refused charge is not applied partially");

        // Not cached: after exhaustion, a fresh budget with enough units gets a full, fresh OK run.
        KingSelectionPipeline.Result retry = p2.run("xray", 500, NOW, null, big);
        check("OK".equals(retry.status) && !retry.fromCache && retry.ordered.size() == 3,
                "exhausted run is not cached; retry computes fresh");

        // Cached result consumes no budget: the identical request is served from cache with a 1-unit budget.
        KingStageBudget tiny = new KingStageBudget(5_000, 2_000, 1, 50);
        KingSelectionPipeline.Result cached = p2.run("xray", 500, NOW, null, tiny);
        check(cached.fromCache && "OK".equals(cached.status), "identical request served from cache");
        check(tiny.used(KingStageBudget.Stage.EVIDENCE) == 0 && tiny.refusals(KingStageBudget.Stage.EVIDENCE) == 0,
                "cached result consumes no EVIDENCE budget");

        // Cancellation during the evidence stage is honoured and nothing is cached.
        KingResourceRegistry r3 = registryWithThreeProxies();
        KingSelectionPipeline p3 = new KingSelectionPipeline(r3, new KingEvidenceRepository());
        KingSelectionPipeline.Cancellation always = () -> true;
        KingSelectionPipeline.Result cancelled = p3.run("xray", 500, NOW, always, big);
        check("CANCELLED".equals(cancelled.status), "cancellation returns CANCELLED");
        KingSelectionPipeline.Result after = p3.run("xray", 500, NOW, null, big);
        check("OK".equals(after.status) && !after.fromCache, "cancelled run is not cached");

        // Evidence mutation must invalidate cached selection even when the per-key run count is capped.
        KingResourceRegistry r4 = registryWithThreeProxies();
        KingEvidenceRepository changingEvidence = new KingEvidenceRepository();
        KingSelectionPipeline p4 = new KingSelectionPipeline(r4, changingEvidence);
        KingSelectionPipeline.Result initial = p4.run("xray", 500, NOW, null);
        check("OK".equals(initial.status) && !initial.fromCache, "initial selection computes without evidence");
        for (int i = 0; i < KingEvidencePolicy.MAX_RUNS_PER_KEY; i++) {
            changingEvidence.record(unrelatedEvidence("fill-" + i, NOW + i));
        }
        KingSelectionPipeline.Result afterFill = p4.run("xray", 500, NOW + 100, null);
        check(!afterFill.fromCache, "evidence additions invalidate cached selection");
        int cappedCount = changingEvidence.runCount();
        changingEvidence.record(unrelatedEvidence("replacement", NOW + 101));
        check(changingEvidence.runCount() == cappedCount, "evidence queue remains capped after replacement");
        KingSelectionPipeline.Result afterReplacement = p4.run("xray", 500, NOW + 102, null);
        check(!afterReplacement.fromCache,
                "same-count evidence replacement invalidates cached selection");

        final KingStageBudget shared = new KingStageBudget(100, 100, 100, 100);

        // Invalid stage queries fail with the same documented argument error as charge/refund.
        boolean nullRemainingRejected = false;
        boolean nullLimitRejected = false;
        boolean nullUsedRejected = false;
        boolean nullRefusalsRejected = false;
        try { shared.remaining(null); } catch (IllegalArgumentException expected) { nullRemainingRejected = true; }
        try { shared.limit(null); } catch (IllegalArgumentException expected) { nullLimitRejected = true; }
        try { shared.used(null); } catch (IllegalArgumentException expected) { nullUsedRejected = true; }
        try { shared.refusals(null); } catch (IllegalArgumentException expected) { nullRefusalsRejected = true; }
        check(nullRemainingRejected && nullLimitRejected && nullUsedRejected && nullRefusalsRejected,
                "all stage budget queries reject null stages consistently");

        // Multi-stage reservations are atomic: a failed stage cannot partially consume another stage.
        KingStageBudget transactional = new KingStageBudget(2, 1, 3, 4);
        EnumMap<KingStageBudget.Stage, Integer> reservation =
                new EnumMap<>(KingStageBudget.Stage.class);
        reservation.put(KingStageBudget.Stage.SCAN, 1);
        reservation.put(KingStageBudget.Stage.EVIDENCE, 2);
        check(transactional.tryChargeAll(reservation), "multi-stage reservation succeeds when every stage has capacity");
        EnumMap<KingStageBudget.Stage, Integer> rejectedReservation =
                new EnumMap<>(KingStageBudget.Stage.class);
        rejectedReservation.put(KingStageBudget.Stage.SCAN, 2);
        rejectedReservation.put(KingStageBudget.Stage.EVIDENCE, 1);
        check(!transactional.tryChargeAll(rejectedReservation), "multi-stage reservation refuses when one stage is exhausted");
        check(transactional.used(KingStageBudget.Stage.SCAN) == 1
                        && transactional.used(KingStageBudget.Stage.EVIDENCE) == 2,
                "failed multi-stage reservation changes no stage usage");
        check(transactional.refusals(KingStageBudget.Stage.SCAN) == 1,
                "each exhausted stage records one atomic reservation refusal");
        transactional.refundAll(reservation);
        check(transactional.usageSnapshot().get(KingStageBudget.Stage.SCAN) == 0
                        && transactional.limitSnapshot().get(KingStageBudget.Stage.SCAN) == 2
                        && transactional.refusalSnapshot().get(KingStageBudget.Stage.SCAN) == 1,
                "immutable diagnostic snapshots expose usage, limits, and refusal history");
        boolean snapshotImmutable = false;
        try {
            transactional.usageSnapshot().put(KingStageBudget.Stage.SCAN, 99);
        } catch (UnsupportedOperationException expected) {
            snapshotImmutable = true;
        }
        check(snapshotImmutable, "diagnostic snapshots cannot mutate live accounting");
        check(transactional.used(KingStageBudget.Stage.SCAN) == 0
                        && transactional.used(KingStageBudget.Stage.EVIDENCE) == 0,
                "multi-stage refund rolls back all reserved stages");

        // Concurrent callers share one budget: no stage can be overspent or lose refusal accounting.
        final AtomicInteger accepted = new AtomicInteger();
        final CountDownLatch ready = new CountDownLatch(16);
        final CountDownLatch start = new CountDownLatch(1);
        final CountDownLatch finished = new CountDownLatch(16);
        for (int worker = 0; worker < 16; worker++) {
            Thread thread = new Thread(() -> {
                ready.countDown();
                try {
                    start.await();
                    for (int i = 0; i < 20; i++) {
                        if (shared.tryCharge(KingStageBudget.Stage.EVIDENCE, 1)) accepted.incrementAndGet();
                    }
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                } finally {
                    finished.countDown();
                }
            }, "king-budget-check-" + worker);
            thread.start();
        }
        ready.await();
        start.countDown();
        finished.await();
        check(accepted.get() == 100 && shared.used(KingStageBudget.Stage.EVIDENCE) == 100,
                "concurrent charges never overspend the stage ceiling");
        check(shared.refusals(KingStageBudget.Stage.EVIDENCE) == 220,
                "concurrent refused charges are all accounted exactly once");
        shared.refund(KingStageBudget.Stage.EVIDENCE, 10);
        check(shared.remaining(KingStageBudget.Stage.EVIDENCE) == 10
                        && shared.used(KingStageBudget.Stage.EVIDENCE) == 90,
                "concurrent-safe refund restores exact available capacity");
        shared.resetUsage();
        check(shared.used(KingStageBudget.Stage.EVIDENCE) == 0
                        && shared.refusals(KingStageBudget.Stage.EVIDENCE) == 220,
                "reset clears usage but retains refusal history");

        System.out.println("OK KingEvidenceBudgetCheck " + checks + " checks");
    }
}
