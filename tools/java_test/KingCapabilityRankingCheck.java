package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class KingCapabilityRankingCheck {
    private static int checks = 0;
    private static final KingCapabilityState.State VERIFIED = KingCapabilityState.State.VERIFIED;
    private static final KingCapabilityState.State RECOVERED = KingCapabilityState.State.RECOVERED;
    private static final KingCapabilityState.State DEGRADED = KingCapabilityState.State.DEGRADED;
    private static final KingCapabilityState.State REJECTED = KingCapabilityState.State.REJECTED;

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

    private static KingServerRanker.Sample usable(String id, double thr) {
        return new KingServerRanker.Sample(id, thr, thr, thr, 100.0, 0.5, 0.5, true, true, true, true);
    }

    private static KingServerRanker.Sample failedTransport(String id, double thr) {
        return new KingServerRanker.Sample(id, thr, thr, thr, 100.0, 0.5, 0.5, true, true, true, false);
    }

    private static KingCapabilityRanking.Entry e(String id, double thr, KingCapabilityState.State st) {
        return new KingCapabilityRanking.Entry(usable(id, thr), st);
    }

    private static List<KingCapabilityRanking.Entry> list(KingCapabilityRanking.Entry... xs) {
        return new ArrayList<>(Arrays.asList(xs));
    }

    /** Drives the real state machine to VERIFIED through the evidence gate. */
    private static KingCapabilityState verifiedMachine() {
        KingCapabilityState c = new KingCapabilityState();
        check(c.startVerification(), "start verification");
        check(c.markVerified(new KingCapabilityState.Evidence(true, true, true, true, "t-1", 1000L)),
                "verify with complete evidence");
        return c;
    }

    /** Drives the real state machine to RECOVERED: verified, transient failure, recovery scheduled and succeeded. */
    private static KingCapabilityState recoveredMachine() {
        KingCapabilityState c = verifiedMachine();
        check(c.markTransientFailure("drop"), "transient failure");
        check(c.scheduleRecovery(), "schedule recovery");
        check(c.recoveredOk(), "recovered");
        return c;
    }

    public static void main(String[] args) {
        // Eligibility: only VERIFIED or RECOVERED with usable measurements can be chosen.
        check(KingCapabilityRanking.best(list(e("d", 50.0, DEGRADED), e("v", 5.0, VERIFIED))).sample.id.equals("v"),
                "verified beats degraded despite lower throughput");
        check(KingCapabilityRanking.best(list(e("v", 5.0, VERIFIED), e("r", 9.0, RECOVERED))).sample.id.equals("r"),
                "recovered is eligible and ranks by throughput");

        for (KingCapabilityState.State st : new KingCapabilityState.State[] {
                DEGRADED, KingCapabilityState.State.DISCOVERED, KingCapabilityState.State.PENDING_VERIFICATION,
                KingCapabilityState.State.TEMPORARILY_FAILED, KingCapabilityState.State.RECOVERY_PENDING}) {
            check(KingCapabilityRanking.best(list(e("x", 99.0, st))) == null, "not eligible: " + st);
        }

        // REJECTED is never returned, even as a fallback.
        List<KingCapabilityRanking.Entry> withRejected = KingCapabilityRanking.rank(
                list(e("bad", 99.0, REJECTED), e("v", 1.0, VERIFIED)));
        check(withRejected.size() == 1 && withRejected.get(0).sample.id.equals("v"), "rejected omitted from rank");
        check(KingCapabilityRanking.rank(list(e("bad", 99.0, REJECTED))).isEmpty(), "only rejected gives empty rank");
        check(KingCapabilityRanking.best(list(e("bad", 99.0, REJECTED))) == null, "only rejected gives no best");

        // A verified capability with failed transport is not eligible; it stays as a diagnostic fallback.
        List<KingCapabilityRanking.Entry> failedTr = list(
                new KingCapabilityRanking.Entry(failedTransport("ft", 50.0), VERIFIED));
        check(KingCapabilityRanking.best(failedTr) == null, "verified with failed transport is not best");
        check(KingCapabilityRanking.rank(failedTr).size() == 1, "verified with failed transport kept as fallback");

        // Real failed-run evidence has no throughput. It must still rank below never-measured candidates.
        KingServerRanker.Sample noThroughput = new KingServerRanker.Sample("failedRun", null, null, null, null, null, null,
                false, false, false, false);
        List<KingCapabilityRanking.Entry> realFail = KingCapabilityRanking.rank(list(
                new KingCapabilityRanking.Entry(noThroughput, KingCapabilityState.State.TEMPORARILY_FAILED),
                new KingCapabilityRanking.Entry(new KingServerRanker.Sample("unmeasured", null, null, null, null, null, null,
                        false, false, false, false), null)));
        check(realFail.get(0).sample.id.equals("unmeasured") && realFail.get(1).sample.id.equals("failedRun"),
                "failed run without throughput ranks after never-measured");
        check(KingCapabilityRanking.rank(list(
                new KingCapabilityRanking.Entry(noThroughput, KingCapabilityState.State.DEGRADED),
                new KingCapabilityRanking.Entry(new KingServerRanker.Sample("unmeasured2", null, null, null, null, null, null,
                        false, false, false, false), null))).get(0).sample.id.equals("failedRun"),
                "degraded (not a failed attempt) keeps its state-based priority");

        // A measured transport failure ranks below a never-measured candidate, even a verified one.
        List<KingCapabilityRanking.Entry> broken = KingCapabilityRanking.rank(list(
                new KingCapabilityRanking.Entry(failedTransport("broken", 50.0), VERIFIED),
                new KingCapabilityRanking.Entry(new KingServerRanker.Sample("fresh", null, null, null, null, null, null,
                        false, false, false, false), KingCapabilityState.State.DISCOVERED)));
        check(broken.get(0).sample.id.equals("fresh") && broken.get(1).sample.id.equals("broken"),
                "measured transport failure ranks after unmeasured");

        // Eligible candidates always precede fallback candidates.
        List<KingCapabilityRanking.Entry> ordered = KingCapabilityRanking.rank(list(
                e("d", 99.0, DEGRADED), e("v", 1.0, VERIFIED)));
        check(ordered.get(0).sample.id.equals("v") && ordered.get(1).sample.id.equals("d"),
                "eligible precedes fallback");

        // Fallback ordering follows state priority, then measurements.
        List<KingCapabilityRanking.Entry> fb = KingCapabilityRanking.rank(list(
                e("disc", 99.0, KingCapabilityState.State.DISCOVERED), e("deg", 1.0, DEGRADED)));
        check(fb.get(0).sample.id.equals("deg"), "degraded precedes discovered in fallback");

        // Null state is treated as DISCOVERED and is not eligible.
        KingCapabilityRanking.Entry nullState = new KingCapabilityRanking.Entry(usable("n", 9.0), null);
        check(nullState.state == KingCapabilityState.State.DISCOVERED, "null state defaults to discovered");
        check(KingCapabilityRanking.best(list(nullState)) == null, "null state is not eligible");

        // Measured order inside the eligible group comes from KingServerRanker.
        check(KingCapabilityRanking.best(list(e("low", 2.0, VERIFIED), e("high", 7.0, VERIFIED))).sample.id.equals("high"),
                "eligible group ranked by throughput");

        // Empty input.
        check(KingCapabilityRanking.best(new ArrayList<KingCapabilityRanking.Entry>()) == null, "best null on empty");
        check(KingCapabilityRanking.rank(new ArrayList<KingCapabilityRanking.Entry>()).isEmpty(), "rank empty on empty");

        // Real state machine integration: states are read, never changed.
        KingCapabilityState real = verifiedMachine();
        KingCapabilityState recovered = recoveredMachine();
        check(real.state() == VERIFIED && recovered.state() == RECOVERED, "machines in expected states");
        List<KingCapabilityRanking.Entry> live = list(
                new KingCapabilityRanking.Entry(usable("real-v", 3.0), real.state()),
                new KingCapabilityRanking.Entry(usable("real-r", 8.0), recovered.state()));
        check(KingCapabilityRanking.best(live).sample.id.equals("real-r"), "real recovered machine chosen");
        check(real.state() == VERIFIED && recovered.state() == RECOVERED, "ranking did not change machine states");

        // An incomplete-evidence refusal leaves the capability pending, and therefore not eligible.
        KingCapabilityState weak = new KingCapabilityState();
        check(weak.startVerification(), "start weak");
        check(!weak.markVerified(new KingCapabilityState.Evidence(true, false, true, true, "t-2", 1000L)),
                "incomplete evidence refused");
        check(KingCapabilityRanking.best(list(
                new KingCapabilityRanking.Entry(usable("weak", 99.0), weak.state()))) == null,
                "unverified capability not eligible");

        // A transient failure does not reject: the candidate stays visible but is not chosen.
        KingCapabilityState flaky = verifiedMachine();
        check(flaky.markTransientFailure("timeout"), "transient failure");
        List<KingCapabilityRanking.Entry> flakyRank = KingCapabilityRanking.rank(list(
                new KingCapabilityRanking.Entry(usable("flaky", 99.0), flaky.state())));
        check(flakyRank.size() == 1 && flaky.state() == KingCapabilityState.State.TEMPORARILY_FAILED,
                "transient failure keeps candidate, not rejected");
        check(KingCapabilityRanking.best(flakyRank) == null, "transient failure not chosen");

        // Eligibility needs usable measurements: zero throughput never wins.
        check(KingCapabilityRanking.best(list(e("zero", 0.0, VERIFIED))) == null, "zero throughput not chosen");

        // Invalid input.
        expectIae(() -> new KingCapabilityRanking.Entry(null, VERIFIED), "null sample");
        expectIae(() -> KingCapabilityRanking.rank(null), "null list");
        expectIae(() -> KingCapabilityRanking.rank(list(e("ok", 1.0, VERIFIED), null)), "null entry");

        // The returned list is read-only.
        checks++;
        try {
            KingCapabilityRanking.rank(list(e("ok", 1.0, VERIFIED))).add(e("z", 1.0, VERIFIED));
            System.out.println("check failed: output must be unmodifiable");
            System.exit(1);
        } catch (UnsupportedOperationException expected) {
            // expected
        }

        System.out.println("KingCapabilityRankingCheck OK: " + checks + " checks");
    }
}
