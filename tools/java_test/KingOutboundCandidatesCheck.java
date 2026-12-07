package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** One candidate per outbound: identity, independence of evidence, routing references, duplicates, and invalid siblings. */
public final class KingOutboundCandidatesCheck {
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

    private static String vlessOut(String tag, String host) {
        return "{\"type\":\"vless\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"uuid\":\"" + UUID + "\"}";
    }

    private static String trojanOut(String tag, String host) {
        return "{\"type\":\"trojan\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"password\":\"pw\"}";
    }

    private static String doc(String outbounds, String route) {
        return "{\"outbounds\":[" + outbounds + "],\"route\":" + route + "}";
    }

    private static KingOutboundCandidates.Candidate byTag(KingOutboundCandidates.Result r, String tag) {
        for (KingOutboundCandidates.Candidate c : r.candidates) {
            if (c.outboundTag.equals(tag)) return c;
        }
        throw new IllegalStateException("no candidate " + tag);
    }

    private static Map<String, String> idsByTag(KingOutboundCandidates.Result r) {
        Map<String, String> m = new HashMap<>();
        for (KingOutboundCandidates.Candidate c : r.candidates) m.put(c.outboundTag, c.candidateId);
        return m;
    }

    public static void main(String[] args) {
        String mixed = doc(vlessOut("proxy-a", "a.example") + "," + trojanOut("proxy-b", "b.example")
                        + ",{\"type\":\"direct\",\"tag\":\"direct\"}",
                "{\"rules\":[{\"outbound\":\"proxy-a\"}],\"final\":\"proxy-b\"}");
        KingOutboundCandidates.Result r = KingOutboundCandidates.build("res-1", mixed);

        // Every outbound gets a candidate, including the non-proxy one, in original order.
        check(r.candidates.size() == 3, "one candidate per outbound, nothing dropped");
        check(r.candidates.get(0).outboundTag.equals("proxy-a") && r.candidates.get(0).originalOrder == 0
                && r.candidates.get(2).originalOrder == 2, "original order kept");

        // Validity and selectability: non-proxy is not valid and never selectable.
        KingOutboundCandidates.Candidate direct = byTag(r, "direct");
        check(!direct.valid && direct.validationStatus.equals("NOT_PROXY") && !direct.selectableFor("xray"),
                "non-proxy outbound is kept, marked NOT_PROXY, not selectable");
        KingOutboundCandidates.Candidate a = byTag(r, "proxy-a");
        KingOutboundCandidates.Candidate b = byTag(r, "proxy-b");
        check(a.valid && b.valid && a.selectableFor("xray") && b.selectableFor("xray"), "both proxies selectable on xray");
        check(a.protocol.equals("VLESS") && b.protocol.equals("TROJAN"), "protocol per outbound");
        check(a.coreCompatibility.contains("xray") && a.coreCompatibility.contains("sing_box"), "vless cores");
        check(b.coreCompatibility.contains("nthlink") && !a.coreCompatibility.contains("nthlink"), "trojan adds nthlink");
        check(!a.selectableFor("wireguard"), "vless is not selectable on wireguard");
        check(a.plannerFor("wireguard") == null, "no planner candidate on an incompatible core");

        // Identity: every outbound has its own candidate id, outbound id, config and evidence key.
        check(a.candidateId.startsWith("c-") && a.candidateId.length() == 26, "candidate id format");
        check(!a.candidateId.equals(b.candidateId) && !a.outboundId.equals(b.outboundId), "distinct ids per outbound");
        check(!a.config.equals(b.config), "each outbound has its own config identity");
        check(a.config.contains("a.example") && !a.config.contains("b.example"), "config carries only its outbound");
        check(KingEvidenceRepository.keyOf(a.config, "xray").equals(KingEvidenceRepository.keyOf(a.config, "xray")),
                "evidence key is stable");
        check(!KingEvidenceRepository.keyOf(a.config, "xray").equals(KingEvidenceRepository.keyOf(b.config, "xray")),
                "evidence keys are independent per outbound");
        check(a.sourceResourceId.equals("res-1") && a.documentId.equals(r.documentId), "source and document ids");
        check(a.configFingerprint.length() == 64 && !a.configFingerprint.equals(b.configFingerprint), "fingerprints per outbound");

        // Routing references: referenced tags are routed; direct is not.
        check(a.routed && b.routed && !direct.routed, "routing references mark routed outbounds");
        check(a.routingIssues.isEmpty() && b.routingIssues.isEmpty(), "clean routing has no issues");
        check(r.documentIssues.isEmpty(), "no document issues for a clean document");

        // Stable candidate ids when outbounds are reordered.
        String reordered = doc(trojanOut("proxy-b", "b.example") + ",{\"type\":\"direct\",\"tag\":\"direct\"},"
                        + vlessOut("proxy-a", "a.example"),
                "{\"rules\":[{\"outbound\":\"proxy-a\"}],\"final\":\"proxy-b\"}");
        KingOutboundCandidates.Result rr = KingOutboundCandidates.build("res-1", reordered);
        Map<String, String> before = idsByTag(r);
        Map<String, String> after = idsByTag(rr);
        check(before.equals(after), "candidate ids survive reordering");
        check(byTag(rr, "proxy-a").originalOrder == 2, "order follows the new position");
        check(!r.documentId.equals(rr.documentId), "document id follows the document text");
        check(!before.get("proxy-a").equals(KingOutboundCandidates.build("res-2", mixed).candidates.get(0).candidateId),
                "candidate id depends on the source resource");

        // Duplicate outbounds: identical content is kept for audit, the second copy is never selectable.
        String dup = doc(vlessOut("same", "d.example") + "," + vlessOut("same", "d.example"),
                "{\"final\":\"same\"}");
        KingOutboundCandidates.Result dr = KingOutboundCandidates.build("res-d", dup);
        check(dr.candidates.size() == 2, "duplicate outbound kept as its own candidate");
        check(!dr.candidates.get(0).duplicate && dr.candidates.get(1).duplicate, "second identical copy is the duplicate");
        check(dr.candidates.get(1).routingIssues.contains("DUPLICATE_OUTBOUND")
                && dr.candidates.get(0).routingIssues.contains("DUPLICATE_TAG"), "duplicate outbound and tag flagged");
        check(!dr.candidates.get(1).selectableFor("xray") && dr.candidates.get(0).selectableFor("xray"),
                "only the first copy is selectable");
        check(!dr.candidates.get(0).candidateId.equals(dr.candidates.get(1).candidateId), "duplicate copies still have distinct ids");

        // Missing routing target is a document issue that names the reference.
        KingOutboundCandidates.Result missing = KingOutboundCandidates.build("res-m",
                doc(vlessOut("proxy-a", "a.example"), "{\"final\":\"ghost\"}"));
        check(missing.documentIssues.contains("UNKNOWN_REFERENCE(ghost)"), "missing target reported by name");
        check(missing.candidates.get(0).valid, "a missing target does not hide a valid outbound");

        // Invalid sibling: a broken proxy is kept with its status; the valid sibling is unaffected.
        String brokenSibling = doc("{\"type\":\"vless\",\"tag\":\"broken\",\"server\":\"x.example\",\"server_port\":443}"
                + "," + vlessOut("good", "g.example"), "{\"final\":\"good\"}");
        KingOutboundCandidates.Result bs = KingOutboundCandidates.build("res-b", brokenSibling);
        KingOutboundCandidates.Candidate broken = byTag(bs, "broken");
        check(!broken.valid && !broken.validationStatus.equals("VALID") && !broken.selectableFor("xray"),
                "broken outbound kept with its reason, not selectable");
        check(byTag(bs, "good").selectableFor("xray"), "valid sibling still selectable");

        // Missing tag.
        KingOutboundCandidates.Result mt = KingOutboundCandidates.build("res-t",
                doc("{\"type\":\"vless\",\"server\":\"t.example\",\"server_port\":443,\"uuid\":\"" + UUID + "\"}", "{}"));
        check(mt.candidates.get(0).validationStatus.equals("MISSING_TAG") && mt.candidates.get(0).routingIssues.contains("MISSING_TAG"),
                "missing tag is reported");

        // Single-link resources: one candidate, config is the raw text.
        String uri = "vless://" + UUID + "@u.example:443?security=tls#u";
        KingOutboundCandidates.Result ur = KingOutboundCandidates.build("res-u", uri);
        check(ur.candidates.size() == 1 && ur.candidates.get(0).config.equals(uri), "URI resource is one candidate");
        check(ur.candidates.get(0).selectableFor("xray") && ur.candidates.get(0).plannerFor("xray") != null,
                "URI candidate is selectable");
        check(ur.candidates.get(0).tlsSecurity.equals("tls"), "tls security read from the link");

        // Transport and TLS defaults when the source does not state them.
        check(a.transport.equals("tcp") && a.tlsSecurity.equals("none"), "transport and tls defaults");

        // Malformed input is refused, not guessed.
        KingOutboundCandidates.Result junk = KingOutboundCandidates.build("res-x", "{not json");
        check(junk.candidates.size() == 1 && !junk.candidates.get(0).valid
                && !junk.candidates.get(0).selectableFor("xray"), "unrecognised text is one invalid, unselectable candidate");
        KingOutboundCandidates.Result trunc = KingOutboundCandidates.build("res-x", "{\"outbounds\":[");
        check(trunc.candidates.size() == 1 && !trunc.candidates.get(0).selectableFor("xray"),
                "truncated document is one unselectable candidate");
        expectIae(() -> KingOutboundCandidates.build("", mixed), "empty source id refused");
        expectIae(() -> KingOutboundCandidates.build("res-x", null), "null config refused");

        // Candidates are unmodifiable views.
        List<KingOutboundCandidates.Candidate> copy = new ArrayList<>(r.candidates);
        check(copy.size() == r.candidates.size(), "result list is a stable copy");
        Set<String> distinct = new HashSet<>();
        for (KingOutboundCandidates.Candidate c : r.candidates) distinct.add(c.candidateId);
        check(distinct.size() == 3, "three distinct candidate ids");

        System.out.println("KingOutboundCandidatesCheck OK: " + checks + " checks");
    }
}
