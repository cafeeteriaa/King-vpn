package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/**
 * Expired evidence rules (owner decision, session 24):
 *  - Fresh, complete evidence is the only route to VERIFIED and to selection.
 *  - Expired evidence never grants VERIFIED. The resource is kept and moves to DEGRADED.
 *  - Verification can run again; a degraded resource re-enters through markVerified and still pays EVIDENCE budget.
 *  - A historical VERIFIED state alone is never a selection license, including through the pipeline cache.
 *  - Expired sources are never removed from the registry, not even when it is full.
 * Pure Java: the transport measurements are supplied by the test.
 */
public final class KingEvidenceExpiryCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final long TTL = KingEvidencePolicy.TTL_MS;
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

    private static String wrap(String outbound) {
        return "{\"outbounds\":[" + outbound + "]}";
    }

    private static String entry(String config, String remark) {
        return "{\"config\":\"" + config.replace("\"", "\\\"") + "\",\"remark\":\"" + remark
                + "\",\"addr\":\"x.example\",\"port\":\"443\",\"coreId\":\"xray\"}";
    }

    private static KingTransportMeasurement good(String config, String core, String run, long at) {
        return new KingTransportMeasurement(config, core, run, at, KingTransportMeasurement.Failure.NONE,
                20.0, 1_048_576L, 1_000_000_000L, 3, 0, true, false, true, true, Boolean.TRUE, Boolean.TRUE);
    }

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

    private static String ingestOne(KingSelectionOwner o, String cfg, String remark, long at) {
        o.ingest("[" + entry(cfg, remark) + "]", "xray", at);
        return o.registry().add(cfg, "xray", KingResourceRegistry.Kind.ONLINE, "start-payload", at).resourceIds.get(0);
    }

    private static String stateOf(KingSelectionOwner o, String id) {
        KingResourceRegistry.View v = o.registry().view(id);
        return v == null ? "MISSING" : v.state;
    }

    public static void main(String[] args) {
        List<KingFailoverPlanner.Candidate> legacy = new ArrayList<>();
        legacy.add(KingFailoverPlanner.Candidate.create("legacy-cfg", "legacy", "l.example", "443", "xray"));

        // Single outbound config, verified with evidence observed at NOW-400.
        String cfg = wrap(vlessOut("ea", "ea.example"));
        KingSelectionOwner o = new KingSelectionOwner(true);
        String id = ingestOne(o, cfg, "E", NOW);
        List<KingFailoverPlanner.Candidate> p = plannedFor(id, cfg, "xray");
        check(p.size() == 1, "single outbound fixture");
        for (int i = 0; i < 3; i++) o.evidence().record(good(p.get(0).config, "xray", "v" + i, NOW - 400 + i));
        check(o.verify(id, "xray", NOW, null, null).status == KingResourceVerifier.Status.VERIFIED, "fresh evidence verifies");
        check(o.registry().isSelectable(id, NOW), "fresh VERIFIED is selectable");
        check(o.choose("xray", NOW, null, legacy, null).source == KingSelectionGate.Source.PIPELINE,
                "fresh VERIFIED selects the pipeline path");

        // Cache window: computed while evidence is still fresh, then asked again just after the evidence expires.
        // The cache lasts 60 s, longer than the 30 s gap, so only the expiry check can stop a stale hit.
        long t1 = NOW + TTL - 1_000L;
        check(o.choose("xray", t1, null, legacy, null).source == KingSelectionGate.Source.PIPELINE,
                "pipeline result computed while evidence is fresh");
        long t2 = t1 + 30_000L;
        KingSelectionGate.Decision afterExpiry = o.choose("xray", t2, null, legacy, null);
        check(afterExpiry.source == KingSelectionGate.Source.LEGACY_FALLBACK,
                "cached result cannot be served after its evidence expired");

        // Expired evidence: the resource is kept, DEGRADED, and not selectable.
        check(!o.registry().isSelectable(id, t2), "expired VERIFIED is not selectable");
        check(o.registry().view(id) != null, "expired resource is kept in the registry");
        check("DEGRADED".equals(stateOf(o, id)), "expired VERIFIED moves to DEGRADED");
        check(o.registry().view(id).expired, "expired flag is set");

        // Verification runs again with no fresh runs: pending, never VERIFIED, and not a short-circuit.
        KingResourceVerifier.Outcome noFresh = o.verify(id, "xray", t2, null, null);
        check(noFresh.status == KingResourceVerifier.Status.PENDING_EVIDENCE,
                "expired evidence does not verify again without fresh runs");
        check("DEGRADED".equals(stateOf(o, id)) || "PENDING_VERIFICATION".equals(stateOf(o, id)),
                "resource is DEGRADED or PENDING_VERIFICATION after expiry");
        check(o.choose("xray", t2, null, legacy, null).source == KingSelectionGate.Source.LEGACY_FALLBACK,
                "pending or degraded resource stays out of the pipeline");

        // Fresh runs observed at t2 verify the resource again and clear the expiry.
        for (int i = 0; i < 3; i++) o.evidence().record(good(p.get(0).config, "xray", "re" + i, t2 - 400 + i));
        KingResourceVerifier.Outcome again = o.verify(id, "xray", t2, null, null);
        check(again.status == KingResourceVerifier.Status.VERIFIED, "re-verification with fresh runs verifies");
        check(o.registry().isSelectable(id, t2), "re-verified resource is selectable again");
        check(!o.registry().view(id).expired, "re-verification clears the expired flag");

        // Budget still applies on re-verification of a degraded multi-outbound resource.
        String cfgPair = "{\"outbounds\":[" + vlessOut("pa", "pa.example") + "," + vlessOut("pb", "pb.example") + "]}";
        KingSelectionOwner ob = new KingSelectionOwner(true);
        String idP = ingestOne(ob, cfgPair, "P", NOW);
        List<KingFailoverPlanner.Candidate> pp = plannedFor(idP, cfgPair, "xray");
        for (KingFailoverPlanner.Candidate c : pp) {
            for (int i = 0; i < 3; i++) ob.evidence().record(good(c.config, "xray", c.remark + "-b" + i, NOW - 400 + i));
        }
        check(ob.verify(idP, "xray", NOW, null, null).status == KingResourceVerifier.Status.VERIFIED, "pair verifies first");
        check(ob.registry().degradeExpired(idP, NOW + TTL + 1_000L), "pair degrades once its evidence expires");
        KingStageBudget one = new KingStageBudget(5_000, 2_000, 1, 50);
        KingResourceVerifier.Outcome tight = ob.verify(idP, "xray", NOW + TTL + 1_000L, null, one);
        check(tight.status == KingResourceVerifier.Status.BUDGET_EXHAUSTED, "budget still limits degraded re-verification");
        check("DEGRADED".equals(stateOf(ob, idP)), "budget exhaustion keeps the degraded resource degraded");

        // The verifier must not trust a VERIFIED state whose evidence has expired, even when nothing degraded it yet.
        String cfgQ = wrap(vlessOut("qa", "qa.example"));
        KingSelectionOwner oq = new KingSelectionOwner(true);
        String idQ = ingestOne(oq, cfgQ, "Q", NOW);
        List<KingFailoverPlanner.Candidate> qp = plannedFor(idQ, cfgQ, "xray");
        for (int i = 0; i < 3; i++) oq.evidence().record(good(qp.get(0).config, "xray", "q" + i, NOW - 400 + i));
        check(oq.verify(idQ, "xray", NOW, null, null).status == KingResourceVerifier.Status.VERIFIED, "Q verifies first");
        long late = NOW + TTL + 1_000L;
        KingResourceVerifier.Outcome lateOut = oq.verify(idQ, "xray", late, null, null);
        check(lateOut.status != KingResourceVerifier.Status.VERIFIED,
                "verifier does not return VERIFIED from an expired evidence state");
        check(!oq.registry().isSelectable(idQ, late), "late verifier call leaves the resource unselectable");

        // Cancellation and budget exhaustion roll back only the PENDING state created by this verifier call.
        String cfgCancel = wrap(vlessOut("ca", "cancel.example"));
        KingSelectionOwner oc = new KingSelectionOwner(true);
        String idCancel = ingestOne(oc, cfgCancel, "cancel", NOW);
        KingResourceVerifier.Outcome cancelled = oc.verify(idCancel, "xray", NOW, () -> true, null);
        check(cancelled.status == KingResourceVerifier.Status.CANCELLED, "pre-cancelled verification returns CANCELLED");
        check("DISCOVERED".equals(stateOf(oc, idCancel)),
                "pre-cancelled verification restores DISCOVERED state");

        String cfgBudget = "{\"outbounds\":[" + vlessOut("ba", "budget-a.example") + "," 
                + vlessOut("bb", "budget-b.example") + "]}";
        KingSelectionOwner obudget = new KingSelectionOwner(true);
        String idBudget = ingestOne(obudget, cfgBudget, "budget", NOW);
        KingStageBudget oneCandidate = new KingStageBudget(5_000, 2_000, 1, 50);
        KingResourceVerifier.Outcome exhausted = obudget.verify(idBudget, "xray", NOW, null, oneCandidate);
        check(exhausted.status == KingResourceVerifier.Status.BUDGET_EXHAUSTED,
                "partial evidence budget returns BUDGET_EXHAUSTED");
        check("DISCOVERED".equals(stateOf(obudget, idBudget)),
                "budget exhaustion restores DISCOVERED state");

        String cfgRetry = wrap(vlessOut("retry", "retry.example"));
        KingSelectionOwner retryOwner = new KingSelectionOwner(true);
        String retryId = ingestOne(retryOwner, cfgRetry, "retry", NOW);
        check(retryOwner.registry().beginVerification(retryId, NOW),
                "retry fixture enters verification before a transient failure");
        check(retryOwner.registry().recordTransientFailure(retryId, "connect timeout", NOW),
                "retry fixture records a transient failure");
        check("TEMPORARILY_FAILED".equals(stateOf(retryOwner, retryId)),
                "retry fixture is temporarily failed");
        KingResourceVerifier.Outcome retryCancelled =
                retryOwner.verify(retryId, "xray", NOW + 1, () -> true, null);
        check(retryCancelled.status == KingResourceVerifier.Status.CANCELLED,
                "cancelled retry returns CANCELLED");
        check("TEMPORARILY_FAILED".equals(stateOf(retryOwner, retryId)),
                "cancelled retry restores TEMPORARILY_FAILED state");

        String cfgCallback = wrap(vlessOut("callback", "callback.example"));
        KingSelectionOwner callbackOwner = new KingSelectionOwner(true);
        String callbackId = ingestOne(callbackOwner, cfgCallback, "callback", NOW);
        KingResourceVerifier.Outcome callbackCancelled = callbackOwner.verify(callbackId, "xray", NOW,
                () -> { throw new IllegalStateException("cancel callback failed"); }, null);
        check(callbackCancelled.status == KingResourceVerifier.Status.CANCELLED,
                "throwing verifier cancellation callback fails closed");
        check("DISCOVERED".equals(stateOf(callbackOwner, callbackId)),
                "throwing verifier callback restores original state");

        // markVerified refuses evidence that is stale or dated in the future.
        KingResourceRegistry rv = new KingResourceRegistry();
        String idV = rv.add(cfgQ, "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW).resourceIds.get(0);
        KingCapabilityState.Evidence stale = new KingCapabilityState.Evidence(true, true, true, true, "old", NOW - TTL - 5_000L);
        check(!rv.markVerified(idV, stale, NOW), "stale evidence is refused by markVerified");
        check(!"VERIFIED".equals(rv.view(idV).state), "stale evidence does not produce VERIFIED");
        KingCapabilityState.Evidence future = new KingCapabilityState.Evidence(true, true, true, true, "fut", NOW + 1_000L);
        check(!rv.markVerified(idV, future, NOW), "future-dated evidence is refused by markVerified");

        // Expired sources are never evicted, even when the registry is full.
        KingResourceRegistry r = new KingResourceRegistry();
        String keep = r.add(cfg, "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW).resourceIds.get(0);
        check(r.markVerified(keep, FULL, NOW), "registry verifies with full evidence");
        check(r.expire(NOW + TTL + 1_000L) == 1, "evidence expiry flags the resource");
        check("DEGRADED".equals(r.view(keep).state), "registry degrades the expired resource");
        KingResourceRegistry.AddStatus last = KingResourceRegistry.AddStatus.ADDED;
        for (int i = 0; i < KingResourceRegistry.MAX_RESOURCES + 5; i++) {
            KingResourceRegistry.AddResult res = r.add(wrap(vlessOut("f" + i, "h" + i + ".example")), "xray",
                    KingResourceRegistry.Kind.ONLINE, "fill", NOW);
            last = res.status;
            if (res.status == KingResourceRegistry.AddStatus.FULL) break;
        }
        check(last == KingResourceRegistry.AddStatus.FULL, "registry reaches its limit");
        check(r.view(keep) != null, "expired resource survives a full registry");
        check(r.stats().total == KingResourceRegistry.MAX_RESOURCES, "nothing was evicted at the limit");

        System.out.println("OK KingEvidenceExpiryCheck " + checks + " checks");
    }
}
