package com.kingvpn.king_vpn;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class KingSelectionMatrixCheck {
    private static int checks = 0;
    private static final long NOW = 30_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final String A = "vless://" + UUID + "@a.example:443?security=tls#A";
    private static final String B = "vless://" + UUID + "@b.example:443?security=tls#B";

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        // Matrix: seven canonical cores, derived protocols, honest runtime status.
        List<KingCoreMatrix.Row> rows = KingCoreMatrix.rows();
        check(rows.size() == 7, "seven cores in the matrix");
        Set<String> ids = new HashSet<>();
        for (KingCoreMatrix.Row r : rows) {
            ids.add(r.core);
            check(KingCoreIds.requireCanonical(r.core).equals(r.core), "matrix core is canonical: " + r.core);
            check(r.runtime.equals(KingCoreMatrix.RUNTIME_NOT_AVAILABLE), "runtime is never claimed: " + r.core);
            check(!r.protocols.isEmpty() && !r.formats.isEmpty() && !r.limitations.isEmpty(), "row complete: " + r.core);
        }
        check(ids.size() == 7, "no duplicate core rows");
        check(!ids.contains("vless") && !ids.contains("vmess") && !ids.contains("trojan"), "protocols are never cores");
        for (KingConfigModel.Protocol p : KingConfigModel.Protocol.values()) {
            for (String core : KingConfigIntelligence.compatibleCores(p)) {
                boolean listed = false;
                for (KingCoreMatrix.Row r : rows) {
                    if (r.core.equals(core) && r.protocols.contains(p.name())) listed = true;
                }
                check(listed, "matrix lists " + p + " under " + core);
            }
        }
        KingCoreMatrix.Row wg = null;
        for (KingCoreMatrix.Row r : rows) {
            if (r.core.equals("wireguard")) wg = r;
        }
        check(wg != null && wg.protocols.equals(Arrays.asList("WIREGUARD")), "wireguard row lists only wireguard");

        // Selectable candidates: validated, compatible, deduplicated, and evidence only for its own config.
        KingResourceRegistry reg = new KingResourceRegistry();
        KingResourceRegistry.AddResult ra = reg.add(A, "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        KingResourceRegistry.AddResult rb = reg.add(B, "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        check(reg.markVerified(ra.resourceIds.get(0), new KingCapabilityState.Evidence(true, true, true, true, "a", NOW), NOW),
                "resource A verified");
        KingEvidenceRepository ev = new KingEvidenceRepository();
        ev.record(new KingTransportMeasurement(A, "xray", "run-a", NOW, KingTransportMeasurement.Failure.NONE, 12.0,
                1024L * 1024L, 1_000_000_000L, 1, 0, true, false, true, false, null, null));
        KingSelectableCandidates.Result res = KingSelectableCandidates.build(reg, ev, "xray", 10, NOW);
        check(res.candidates.size() == 1 && res.candidates.get(0).config.equals(A), "only the verified resource is selectable");
        check(res.evidence.size() == 1 && res.evidence.containsKey(KingFailoverSelection.keyOf(res.candidates.get(0))),
                "evidence attached to its own configuration only");
        check(res.rejected.isEmpty(), "nothing rejected for a clean registry");

        // Pending and rejected resources never reach the chain, even when evidence exists for them.
        check(reg.markInvalid(rb.resourceIds.get(0), "dead"), "resource B rejected");
        KingSelectableCandidates.Result afterReject = KingSelectableCandidates.build(reg, ev, "xray", 10, NOW);
        check(afterReject.candidates.size() == 1 && !afterReject.candidates.get(0).config.equals(B),
                "rejected resource never selectable");

        // Expired evidence is ignored: the resource stays selectable but gets no evidence entry.
        KingSelectableCandidates.Result stale = KingSelectableCandidates.build(reg, ev, "xray", 10,
                NOW + KingEvidencePolicy.TTL_MS + 1);
        check(stale.evidence.isEmpty(), "expired evidence never reaches the chain");

        // Failover order from the real chain: the candidate with evidence is first.
        reg.add(B, "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW);
        KingResourceRegistry reg2 = new KingResourceRegistry();
        KingResourceRegistry.AddResult a2 = reg2.add(A, "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        KingResourceRegistry.AddResult b2 = reg2.add(B, "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        reg2.markVerified(a2.resourceIds.get(0), new KingCapabilityState.Evidence(true, true, true, true, "a", NOW), NOW);
        reg2.markVerified(b2.resourceIds.get(0), new KingCapabilityState.Evidence(true, true, true, true, "b", NOW), NOW);
        KingSelectableCandidates.Result both = KingSelectableCandidates.build(reg2, ev, "xray", 10, NOW);
        check(both.candidates.size() == 2, "both verified resources selectable");
        KingFailoverPlanner.Candidate head = both.candidates.get(1);
        List<KingFailoverPlanner.Candidate> chain = KingFailoverSelection.select(head,
                Arrays.asList(both.candidates.get(0)), both.evidence);
        check(chain.size() == 2 && chain.get(0).config.equals(A), "candidate with real evidence tried first");

        // Invalid core name is refused, not silently mapped.
        boolean refused = false;
        try {
            KingSelectableCandidates.build(reg2, ev, "vless", 10, NOW);
        } catch (IllegalArgumentException e) {
            refused = true;
        }
        check(refused, "protocol name used as core is refused");

        System.out.println("KingSelectionMatrixCheck OK: " + checks + " checks");
    }
}
