package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/**
 * Run-bound verification through the owner: a verdict for run X is decided only by evidence carrying run X.
 * Evidence from an earlier run never confirms a new run, and a stored VERIFIED state is not reused for a new run.
 * Pure Java; the transport measurement is supplied by the check, as the live run supplies it on device.
 */
public final class KingRunBoundVerifyCheck {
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

    private static String entry(String config) {
        return "{\"config\":\"" + config.replace("\"", "\\\"") + "\",\"remark\":\"R\""
                + ",\"addr\":\"x.example\",\"port\":\"443\",\"coreId\":\"xray\"}";
    }

    private static KingTransportMeasurement good(String config, String run, long at) {
        return new KingTransportMeasurement(config, "xray", run, at, KingTransportMeasurement.Failure.NONE,
                20.0, 1_048_576L, 1_000_000_000L, 3, 0, true, false, true, true, Boolean.TRUE, Boolean.TRUE);
    }

    private static List<KingFailoverPlanner.Candidate> plannedFor(String resourceId, String raw) {
        List<KingFailoverPlanner.Candidate> out = new ArrayList<>();
        KingOutboundCandidates.Result oc = KingOutboundCandidates.build(resourceId, raw);
        for (KingOutboundCandidates.Candidate c : oc.candidates) {
            if (!c.valid || c.duplicate) continue;
            KingFailoverPlanner.Candidate p = c.plannerFor("xray");
            if (p != null) out.add(p);
        }
        return out;
    }

    private static String stateOf(KingSelectionOwner o, String id) {
        KingResourceRegistry.View v = o.registry().view(id);
        return v == null ? "MISSING" : v.state;
    }

    public static void main(String[] args) {
        String cfg = wrap(vlessOut("rb", "rb.example"));
        KingSelectionOwner o = new KingSelectionOwner(true);
        o.ingest("[" + entry(cfg) + "]", "xray", NOW);
        String id = o.registry().add(cfg, "xray", KingResourceRegistry.Kind.ONLINE, "start-payload", NOW)
                .resourceIds.get(0);
        List<KingFailoverPlanner.Candidate> p = plannedFor(id, cfg);
        check(p.size() == 1, "single outbound fixture");

        // 1. Previous run R0 measured and passed. A new run R1 has no evidence of its own: not VERIFIED.
        o.evidence().record(good(p.get(0).config, "R0", NOW - 400));
        KingResourceVerifier.Outcome noOwn = o.verify(id, "xray", "R1", NOW, null, null);
        check(noOwn.status != KingResourceVerifier.Status.VERIFIED, "previous-run evidence cannot verify R1");
        check(!"VERIFIED".equals(stateOf(o, id)), "previous-run evidence leaves the resource unverified");

        // 2. Run R1 measures and passes on its own evidence: VERIFIED for R1.
        o.evidence().record(good(p.get(0).config, "R1", NOW - 300));
        KingResourceVerifier.Outcome own = o.verify(id, "xray", "R1", NOW, null, null);
        check(own.status == KingResourceVerifier.Status.VERIFIED, "own-run evidence verifies R1");
        check("VERIFIED".equals(stateOf(o, id)), "R1 verdict marks the resource VERIFIED");

        // 3. A stored VERIFIED state is not reused for run R2, which has no evidence of its own.
        KingResourceVerifier.Outcome reuse = o.verify(id, "xray", "R2", NOW, null, null);
        check(reuse.status == KingResourceVerifier.Status.STATE_REFUSED, "stored VERIFIED is refused for R2");
        check("VERIFIED".equals(stateOf(o, id)), "refusal leaves the stored state untouched");

        // 4. The run identifier is mandatory on the run-bound path.
        boolean threw = false;
        try {
            o.verify(id, "xray", "", NOW, null, null);
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, "empty runId is rejected");

        // Whitespace and control characters make run identifiers ambiguous in logs and evidence boundaries.
        for (String invalidRunId : new String[] {" ", "\t", " R1", "R1 ", "R1\n", "R\u00a0 1"}) {
            boolean rejected = false;
            try {
                o.verify(id, "xray", invalidRunId, NOW, null, null);
            } catch (IllegalArgumentException expected) {
                rejected = true;
            }
            check(rejected, "ambiguous run identifier is rejected");
        }

        boolean oversizedRejected = false;
        try {
            o.verify(id, "xray", "R".repeat(129), NOW, null, null);
        } catch (IllegalArgumentException expected) {
            oversizedRejected = true;
        }
        check(oversizedRejected, "oversized run identifier is rejected");

        // 5. The legacy path is unchanged: a stored VERIFIED state is still returned as VERIFIED.
        check(o.verify(id, "xray", NOW, null, null).status == KingResourceVerifier.Status.VERIFIED,
                "legacy verify still reuses a fresh stored verdict");

        System.out.println("OK KingRunBoundVerifyCheck " + checks + " checks");
    }
}
