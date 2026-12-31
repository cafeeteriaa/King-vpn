package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/**
 * Integration of the real chain: Dart start payload -> owner.ingest -> DISCOVERED -> verify (evidence gate) ->
 * VERIFIED -> pipeline selection, with budget, cache, cancellation, transient failures, stale and ping-only evidence,
 * persistence and gate-off legacy behaviour. Pure Java: the transport measurement is supplied by the test, the same
 * way the live run supplies it on device.
 */
public final class KingVerificationPathCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";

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

    private static String wrap(String outbound) {
        return "{\"outbounds\":[" + outbound + "]}";
    }

    private static String entry(String config, String remark) {
        return "{\"config\":\"" + config.replace("\"", "\\\"") + "\",\"remark\":\"" + remark
                + "\",\"addr\":\"x.example\",\"port\":\"443\",\"coreId\":\"xray\"}";
    }

    /** Measurement from a real live run: runtime observed, traffic observed, both leak checks passed. */
    private static KingTransportMeasurement good(String config, String core, String run, long at) {
        return new KingTransportMeasurement(config, core, run, at, KingTransportMeasurement.Failure.NONE,
                20.0, 1_048_576L, 1_000_000_000L, 3, 0, true, false, true, true, Boolean.TRUE, Boolean.TRUE);
    }

    /** Socket probe only: no runtime observed, no leak evidence. Must never reach VERIFIED. */
    private static KingTransportMeasurement pingOnly(String config, String core, String run, long at) {
        return new KingTransportMeasurement(config, core, run, at, KingTransportMeasurement.Failure.NONE,
                20.0, 0L, 0L, 3, 0, true, false, true, false, null, null);
    }

    private static KingTransportMeasurement timeout(String config, String core, String run, long at) {
        return new KingTransportMeasurement(config, core, run, at, KingTransportMeasurement.Failure.TIMEOUT,
                Double.NaN, 0L, 0L, 1, 1, true, false, true, false, null, null);
    }

    /** Dart-side candidate keys for a resource, as the pipeline computes them. */
    private static List<KingFailoverPlanner.Candidate> plannedFor(String resourceId, String raw, String core) {
        List<KingFailoverPlanner.Candidate> out = new ArrayList<>();
        KingOutboundCandidates.Result oc = KingOutboundCandidates.build(resourceId, raw);
        for (KingOutboundCandidates.Candidate c : oc.candidates) {
            if (!c.valid || c.duplicate) continue;
            KingFailoverPlanner.Candidate p = c.plannerFor(core);
            if (p != null) out.add(p);
        }
        return out;
    }

    private static String stateOf(KingSelectionOwner o, String id) {
        KingResourceRegistry.View v = o.registry().view(id);
        return v == null ? "MISSING" : v.state;
    }

    /** Ingests one payload and returns the resource id of the first registered resource. */
    private static String ingestOne(KingSelectionOwner o, String cfg, String remark) {
        o.ingest("[" + entry(cfg, remark) + "]", "xray", NOW);
        KingResourceRegistry.AddResult r = o.registry().add(cfg, "xray", KingResourceRegistry.Kind.ONLINE, "start-payload", NOW);
        return r.resourceIds.get(0);
    }

    public static void main(String[] args) {
        String cfgA = wrap(vlessOut("pa", "a.example"));
        String cfgB = wrap(vlessOut("pb", "b.example"));

        // 1. Dart payload enters the owner and is registered as DISCOVERED, not selectable.
        KingSelectionOwner o = new KingSelectionOwner(true);
        KingSelectionOwner.IngestResult ing = o.ingest("[" + entry(cfgA, "A") + "," + entry(cfgB, "B") + "]", "xray", NOW);
        check(ing.accepted == 2, "payload accepted through the owner");
        check(o.registry().stats().verified == 0, "ingested resources are not VERIFIED");

        // Resource ids for the two configs.
        String idA = o.registry().add(cfgA, "xray", KingResourceRegistry.Kind.ONLINE, "start-payload", NOW).resourceIds.get(0);
        String idB = o.registry().add(cfgB, "xray", KingResourceRegistry.Kind.ONLINE, "start-payload", NOW).resourceIds.get(0);
        check("DISCOVERED".equals(stateOf(o, idA)), "resource A starts DISCOVERED");

        // 2. Before evidence: choose falls back to legacy (EMPTY), the legacy list is returned unchanged.
        List<KingFailoverPlanner.Candidate> legacy = new ArrayList<>();
        legacy.add(KingFailoverPlanner.Candidate.create("legacy-cfg", "legacy", "l.example", "443", "xray"));
        KingSelectionGate.Decision noEv = o.choose("xray", NOW, null, legacy, null);
        check(noEv.source == KingSelectionGate.Source.LEGACY_FALLBACK && "EMPTY".equals(noEv.reason),
                "no evidence yet: legacy fallback EMPTY");
        check(noEv.order == legacy, "fallback returns the legacy list instance");

        // 3. Ping-only evidence never verifies, and the state moves to PENDING_VERIFICATION only.
        o.evidence().record(pingOnly(cfgA, "xray", "ping-1", NOW - 1000));
        o.evidence().record(pingOnly(cfgA, "xray", "ping-2", NOW - 900));
        o.evidence().record(pingOnly(cfgA, "xray", "ping-3", NOW - 800));
        KingResourceVerifier.Outcome pingOut = o.verify(idA, "xray", NOW, null, null);
        check(pingOut.status == KingResourceVerifier.Status.PENDING_EVIDENCE, "ping-only evidence stays pending");
        check("PENDING_VERIFICATION".equals(stateOf(o, idA)), "pending state is recorded");
        check(o.registry().stats().verified == 0, "ping-only evidence produced no VERIFIED resource");

        // 3b. Partial evidence: one of two outbounds is measured, the other is not. The resource must stay pending.
        KingSelectionOwner op = new KingSelectionOwner(true);
        String cfgPair = "{\"outbounds\":[" + vlessOut("qa", "qa.example") + "," + vlessOut("qb", "qb.example") + "]}";
        String idP = ingestOne(op, cfgPair, "P");
        List<KingFailoverPlanner.Candidate> pp = plannedFor(idP, cfgPair, "xray");
        for (int i = 0; i < 3; i++) op.evidence().record(good(pp.get(0).config, "xray", "half-" + i, NOW - 200 + i));
        KingResourceVerifier.Outcome half = op.verify(idP, "xray", NOW, null, null);
        check(half.status == KingResourceVerifier.Status.PENDING_EVIDENCE, "one unmeasured outbound keeps the resource pending");
        check(half.verifiedCandidates == 1 && half.candidates == 2, "partial evidence is counted, not promoted");
        check("PENDING_VERIFICATION".equals(stateOf(op, idP)), "partial evidence does not mark VERIFIED");

        // 3c. Runtime not observed but both leak checks and traffic pass: still not verified.
        KingSelectionOwner orr = new KingSelectionOwner(true);
        String cfgR = wrap(vlessOut("ra", "ra.example"));
        String idR = ingestOne(orr, cfgR, "R");
        List<KingFailoverPlanner.Candidate> rp = plannedFor(idR, cfgR, "xray");
        for (int i = 0; i < 3; i++) {
            orr.evidence().record(new KingTransportMeasurement(rp.get(0).config, "xray", "norun-" + i, NOW - 100 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, false, Boolean.TRUE, Boolean.TRUE));
        }
        KingResourceVerifier.Outcome norun = orr.verify(idR, "xray", NOW, null, null);
        check(norun.status == KingResourceVerifier.Status.PENDING_EVIDENCE, "traffic and leak checks without a runtime do not verify");
        check("PENDING_VERIFICATION".equals(stateOf(orr, idR)), "missing runtime leaves the resource pending");

        // 4. Stale evidence (older than the TTL) is ignored.
        KingSelectionOwner os = new KingSelectionOwner(true);
        String idS = ingestOne(os, cfgA, "S");
        long stale = NOW - KingEvidencePolicy.TTL_MS - 5_000L;
        for (int i = 0; i < 3; i++) os.evidence().record(good(cfgA, "xray", "stale-" + i, stale + i));
        KingResourceVerifier.Outcome staleOut = os.verify(idS, "xray", NOW, null, null);
        check(staleOut.status == KingResourceVerifier.Status.PENDING_EVIDENCE, "stale evidence is not used");
        check("PENDING_VERIFICATION".equals(stateOf(os, idS)), "stale evidence leaves the resource pending");

        // 5. Transient failure on one candidate: TEMPORARILY_FAILED, the resource is kept (not deleted).
        KingSelectionOwner ot = new KingSelectionOwner(true);
        String cfgBoth = "{\"outbounds\":[" + vlessOut("ta", "ta.example") + "," + vlessOut("tb", "tb.example") + "]}";
        String idT = ingestOne(ot, cfgBoth, "T");
        List<KingFailoverPlanner.Candidate> tp = plannedFor(idT, cfgBoth, "xray");
        check(tp.size() == 2, "two outbound candidates for the transient case");
        for (KingFailoverPlanner.Candidate p : tp) {
            for (int i = 0; i < 3; i++) ot.evidence().record(good(p.config, "xray", p.remark + "-g" + i, NOW - 500 + i));
        }
        ot.evidence().record(timeout(tp.get(0).config, "xray", "to-1", NOW - 100));
        KingResourceVerifier.Outcome tOut = ot.verify(idT, "xray", NOW, null, null);
        check(tOut.status == KingResourceVerifier.Status.TRANSIENT_FAILURE, "timeout is a transient failure");
        check("TEMPORARILY_FAILED".equals(stateOf(ot, idT)), "transient failure moves to TEMPORARILY_FAILED");
        check(ot.registry().view(idT) != null, "transient failure does not delete the resource");

        // 6. Full good evidence for every outbound: VERIFIED through the gate, and selectable through the pipeline.
        KingSelectionOwner oy = new KingSelectionOwner(true);
        String idY = ingestOne(oy, cfgBoth, "Y");
        List<KingFailoverPlanner.Candidate> yp = plannedFor(idY, cfgBoth, "xray");
        for (KingFailoverPlanner.Candidate p : yp) {
            for (int i = 0; i < 3; i++) oy.evidence().record(good(p.config, "xray", p.remark + "-v" + i, NOW - 400 + i));
        }
        KingResourceVerifier.Outcome yOut = oy.verify(idY, "xray", NOW, null, null);
        check(yOut.status == KingResourceVerifier.Status.VERIFIED, "complete evidence verifies the resource");
        check("VERIFIED".equals(stateOf(oy, idY)), "resource state is VERIFIED");
        check(yOut.verifiedCandidates == yp.size(), "every candidate reached VERIFIED");

        KingSelectionGate.Decision pipe = oy.choose("xray", NOW, null, legacy, null);
        check(pipe.source == KingSelectionGate.Source.PIPELINE, "verified resource selects the pipeline path");
        check(pipe.order.size() == yp.size(), "pipeline offers the verified outbounds");

        // 6b. A previously VERIFIED resource is degraded for a new run and needs
        // fresh measurements from that exact run before it becomes selectable again.
        KingResourceVerifier.Outcome awaitingFreshRun =
                oy.verify(idY, "xray", "fresh-run-1", NOW, null, null);
        check(awaitingFreshRun.status == KingResourceVerifier.Status.PENDING_EVIDENCE,
                "new run cannot reuse prior VERIFIED evidence");
        check("DEGRADED".equals(stateOf(oy, idY)),
                "prior VERIFIED state is degraded while new-run evidence is pending");
        for (KingFailoverPlanner.Candidate p : yp) {
            for (int i = 0; i < 3; i++) {
                oy.evidence().record(good(p.config, "xray", "fresh-run-1", NOW - 50 + i));
            }
        }
        KingResourceVerifier.Outcome freshRun =
                oy.verify(idY, "xray", "fresh-run-1", NOW, null, null);
        check(freshRun.status == KingResourceVerifier.Status.VERIFIED,
                "fresh evidence from the active run re-verifies the resource");
        check("VERIFIED".equals(stateOf(oy, idY)),
                "fresh run evidence restores VERIFIED state");

        // A cancelled run must roll back its temporary invalidation and preserve
        // the last selectable evidence state; cancellation is not a failed probe.
        KingResourceVerifier.Outcome cancelledFreshRun =
                oy.verify(idY, "xray", "fresh-run-cancelled", NOW, () -> true, null);
        check(cancelledFreshRun.status == KingResourceVerifier.Status.CANCELLED,
                "cancelled run-bound verification reports CANCELLED");
        check("VERIFIED".equals(stateOf(oy, idY)),
                "cancelled run-bound verification restores the prior VERIFIED state");
        KingResourceVerifier.Outcome unfundedFreshRun =
                oy.verify(idY, "xray", "fresh-run-unfunded", NOW, null,
                        new KingStageBudget(5_000, 2_000, 0, 50));
        check(unfundedFreshRun.status == KingResourceVerifier.Status.BUDGET_EXHAUSTED,
                "unfunded run-bound verification reports BUDGET_EXHAUSTED");
        check("VERIFIED".equals(stateOf(oy, idY)),
                "unfunded run-bound verification restores the prior VERIFIED state");

        // 7. Already VERIFIED costs no budget and returns VERIFIED.
        KingStageBudget none0 = new KingStageBudget(5_000, 2_000, 1, 50);
        KingResourceVerifier.Outcome again = oy.verify(idY, "xray", NOW, null, none0);
        check(again.status == KingResourceVerifier.Status.VERIFIED && none0.used(KingStageBudget.Stage.EVIDENCE) == 0,
                "already VERIFIED costs no EVIDENCE budget");

        // 8. Budget too small for the candidates: BUDGET_EXHAUSTED, no partial VERIFIED, state stays pending.
        KingSelectionOwner ob = new KingSelectionOwner(true);
        String idB2 = ingestOne(ob, cfgBoth, "BB");
        List<KingFailoverPlanner.Candidate> bp = plannedFor(idB2, cfgBoth, "xray");
        for (KingFailoverPlanner.Candidate p : bp) {
            for (int i = 0; i < 3; i++) ob.evidence().record(good(p.config, "xray", p.remark + "-b" + i, NOW - 300 + i));
        }
        KingStageBudget one = new KingStageBudget(5_000, 2_000, 1, 50);
        KingResourceVerifier.Outcome bOut = ob.verify(idB2, "xray", NOW, null, one);
        check(bOut.status == KingResourceVerifier.Status.BUDGET_EXHAUSTED, "tight budget reports BUDGET_EXHAUSTED");
        check("PENDING_VERIFICATION".equals(stateOf(ob, idB2)), "budget exhaustion leaves the resource pending");
        check(one.refusals(KingStageBudget.Stage.EVIDENCE) == 1, "one refused EVIDENCE charge recorded");

        // 9. Cancellation: CANCELLED, state pending (not a failure), then a clean run verifies.
        KingResourceVerifier.Outcome cancelled = ob.verify(idB2, "xray", NOW, () -> true, null);
        check(cancelled.status == KingResourceVerifier.Status.CANCELLED, "cancellation is reported");
        check("PENDING_VERIFICATION".equals(stateOf(ob, idB2)), "cancellation does not record a failure");
        KingResourceVerifier.Outcome callbackError = ob.verify(idB2, "xray", NOW, () -> {
            throw new AssertionError("cancellation source failed");
        }, null);
        check(callbackError.status == KingResourceVerifier.Status.CANCELLED,
                "cancellation callback Error fails closed");
        check("PENDING_VERIFICATION".equals(stateOf(ob, idB2)),
                "cancellation callback Error preserves the pending state");
        KingResourceVerifier.Outcome clean = ob.verify(idB2, "xray", NOW, null, null);
        check(clean.status == KingResourceVerifier.Status.VERIFIED, "retry after cancellation verifies");

        // 10. Invalid and unknown resources.
        KingResourceVerifier.Outcome unknown = o.verify("no-such-id", "xray", NOW, null, null);
        check(unknown.status == KingResourceVerifier.Status.NOT_FOUND, "unknown resource is NOT_FOUND");
        // A config with no proxy outbound is refused by the registry, so it never becomes a resource at all.
        String directCfg = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"d\"}]}";
        KingResourceRegistry.AddResult direct = o.registry().add(directCfg, "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW);
        check(direct.status != KingResourceRegistry.AddStatus.ADDED, "non-proxy config is not registered");
        check(direct.resourceIds.isEmpty(), "non-proxy config yields no resource id");

        // 11. TEMPORARILY_FAILED cannot be re-verified directly; it must go through recovery.
        KingResourceVerifier.Outcome refused = ot.verify(idT, "xray", NOW, null, null);
        check(refused.status == KingResourceVerifier.Status.STATE_REFUSED, "direct re-verify from TEMPORARILY_FAILED is refused");

        // 12. Cache: an identical pipeline request after success consumes no EVIDENCE budget.
        KingStageBudget tiny = new KingStageBudget(5_000, 2_000, 1, 50);
        KingSelectionGate.Decision cached = oy.choose("xray", NOW, null, legacy, tiny);
        check(cached.source == KingSelectionGate.Source.PIPELINE && tiny.used(KingStageBudget.Stage.EVIDENCE) == 0,
                "cached pipeline result charges no EVIDENCE budget");

        // 13. Persistence: VERIFIED is never restored from disk; the resource must be verified again.
        String text = oy.registry().serialize();
        int[] skipped = new int[1];
        KingResourceRegistry restored = KingResourceRegistry.parse(text, skipped);
        check(restored.view(idY) != null, "resource survives persistence");
        check(!"VERIFIED".equals(restored.view(idY).state), "VERIFIED is not restored from disk");
        KingSelectionOwner oRestored = new KingSelectionOwner(restored, oy.evidence(), true);
        KingSelectionGate.Decision afterRestart = oRestored.choose("xray", NOW, null, legacy, null);
        check(afterRestart.source == KingSelectionGate.Source.LEGACY_FALLBACK,
                "after restart the pipeline needs fresh verification before it selects");

        // 14. Gate off: verified resource still leaves the legacy order untouched.
        KingSelectionOwner off = new KingSelectionOwner(oy.registry(), oy.evidence(), false);
        KingSelectionGate.Decision offDec = off.choose("xray", NOW, null, legacy, null);
        check(offDec.source == KingSelectionGate.Source.LEGACY_FLAG_OFF && offDec.order == legacy,
                "gate off keeps the legacy order even with verified resources");

        // 15. Default stays off.
        check(!KingSelectionGate.DEFAULT_ENABLED, "gate default is still off");

        System.out.println("OK KingVerificationPathCheck " + checks + " checks");
    }
}
