package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One failover candidate per outbound. A multi-outbound resource (a whole xray or sing-box JSON) yields a
 * candidate for every outbound, including non-proxy and invalid ones, so nothing is hidden or merged.
 *
 * Identity: a candidate's config is the single-outbound wrapper {"outbounds":[that outbound]}. Its
 * (config, core) pair is the evidence key, so evidence measured for one outbound never applies to another.
 * candidateId depends on the source resource, the outbound content and its occurrence among identical
 * outbounds, not on its position, so it survives reordering. Non-proxy and duplicate outbounds are kept
 * for audit and are never selectable.
 *
 * Pure Java: no Android types and no I/O. Logs and summaries carry ids and counts, never configs.
 */
public final class KingOutboundCandidates {

    private static final String DEFAULT_TRANSPORT = "tcp";
    private static final String DEFAULT_TLS = "none";

    private KingOutboundCandidates() {}

    public static final class Candidate {
        public final String candidateId;
        public final String documentId;
        public final String sourceResourceId;
        public final String outboundId;
        public final String outboundTag;
        public final String protocol;
        public final List<String> coreCompatibility;
        public final String transport;
        public final String tlsSecurity;
        public final String configFingerprint;
        public final boolean valid;
        public final boolean duplicate;
        public final String validationStatus;
        public final List<String> routingIssues;
        public final boolean routed;
        public final int originalOrder;
        /** The wrapper config; it is the identity used for evidence and selection. */
        public final String config;
        private final KingConfigModel model;

        Candidate(String candidateId, String documentId, String sourceResourceId, String outboundId,
                  String outboundTag, String protocol, List<String> coreCompatibility, String transport,
                  String tlsSecurity, String configFingerprint, boolean valid, boolean duplicate,
                  String validationStatus, List<String> routingIssues, boolean routed, int originalOrder,
                  String config, KingConfigModel model) {
            this.candidateId = candidateId;
            this.documentId = documentId;
            this.sourceResourceId = sourceResourceId;
            this.outboundId = outboundId;
            this.outboundTag = outboundTag;
            this.protocol = protocol;
            this.coreCompatibility = Collections.unmodifiableList(coreCompatibility);
            this.transport = transport;
            this.tlsSecurity = tlsSecurity;
            this.configFingerprint = configFingerprint;
            this.valid = valid;
            this.duplicate = duplicate;
            this.validationStatus = validationStatus;
            this.routingIssues = Collections.unmodifiableList(routingIssues);
            this.routed = routed;
            this.originalOrder = originalOrder;
            this.config = config;
            this.model = model;
        }

        /** True when this candidate can be attempted on {@code core}. */
        public boolean selectableFor(String core) {
            return valid && !duplicate && model != null && coreCompatibility.contains(core);
        }

        /** Planner candidate for {@code core}, or null when the candidate is not selectable there. */
        public KingFailoverPlanner.Candidate plannerFor(String core) {
            if (!selectableFor(core)) return null;
            return KingFailoverPlanner.Candidate.create(config, outboundTag, model.host,
                    Integer.toString(model.port), core);
        }
    }

    public static final class Result {
        public final String documentId;
        public final List<Candidate> candidates;
        public final List<String> documentIssues;

        Result(String documentId, List<Candidate> candidates, List<String> documentIssues) {
            this.documentId = documentId;
            this.candidates = Collections.unmodifiableList(candidates);
            this.documentIssues = Collections.unmodifiableList(documentIssues);
        }
    }

    /** Builds every outbound candidate of one resource. Throws IllegalArgumentException on malformed JSON. */
    public static Result build(String sourceResourceId, String raw) {
        if (sourceResourceId == null || sourceResourceId.isEmpty()) {
            throw new IllegalArgumentException("source resource id is required");
        }
        if (raw == null) throw new IllegalArgumentException("config is required");
        String documentId = "d-" + KingConfigModel.sha256Hex(raw).substring(0, 24);
        KingConfigIntelligence.Analysis a = KingConfigIntelligence.analyze(raw);
        List<Candidate> out = new ArrayList<>();
        List<String> docIssues = new ArrayList<>();
        if (a.format == KingConfigIntelligence.Format.JSON_XRAY
                || a.format == KingConfigIntelligence.Format.JSON_SINGBOX) {
            KingConfigDocument doc = KingConfigDocument.parse(raw);
            docIssues.addAll(doc.documentIssues());
            List<String> refs = doc.routingReferences();
            Map<String, Integer> tagCount = new HashMap<>();
            for (KingConfigDocument.Outbound o : doc.outbounds()) {
                if (!o.tag.isEmpty()) tagCount.merge(o.tag, 1, Integer::sum);
            }
            Set<String> seenOutbound = new HashSet<>();
            Map<String, Integer> occurrence = new HashMap<>();
            for (KingConfigDocument.Outbound o : doc.outbounds()) {
                String config = "{\"outbounds\":[" + o.json() + "]}";
                int occ = occurrence.merge(o.id, 1, Integer::sum) - 1;
                List<String> routing = new ArrayList<>();
                if (o.tag.isEmpty()) routing.add("MISSING_TAG");
                if (tagCount.getOrDefault(o.tag, 0) > 1) routing.add("DUPLICATE_TAG");
                boolean routed = !o.tag.isEmpty() && refs.contains(o.tag);
                boolean duplicate = !seenOutbound.add(o.id);
                if (duplicate) routing.add("DUPLICATE_OUTBOUND");
                out.add(make(sourceResourceId, documentId, o.id, occ, o.tag,
                        o.model != null ? o.model.protocol.name() : o.type,
                        o.compatibleCores, o.model, o.valid(), duplicate,
                        o.valid() ? "VALID" : (o.issues.isEmpty() ? "NOT_PROXY" : o.issues.get(0)),
                        routing, routed, o.index, config, o.json()));
            }
        } else {
            KingConfigModel m = a.model;
            List<String> cores = m == null ? Collections.<String>emptyList()
                    : KingConfigIntelligence.compatibleCores(m.protocol);
            String status = a.valid() ? "VALID" : (a.issues.isEmpty() ? "INVALID" : a.issues.get(0).toString());
            out.add(make(sourceResourceId, documentId, KingConfigModel.sha256Hex(raw).substring(0, 24), 0, "",
                    m != null ? m.protocol.name() : "", cores, m, a.valid(), false, status,
                    new ArrayList<String>(), false, 0, raw, raw));
        }
        return new Result(documentId, out, docIssues);
    }

    private static Candidate make(String sourceResourceId, String documentId, String outboundId, int occurrence,
                                  String tag, String protocol, List<String> cores, KingConfigModel model,
                                  boolean valid, boolean duplicate, String status, List<String> routing,
                                  boolean routed, int order, String config, String outboundJsonOrRaw) {
        String candidateId = "c-" + KingConfigModel.sha256Hex(sourceResourceId + "|" + outboundId + "|" + occurrence)
                .substring(0, 24);
        String transport = DEFAULT_TRANSPORT;
        String tls = DEFAULT_TLS;
        String fingerprint;
        if (model != null) {
            String t = model.params.get("type");
            if (t == null) t = model.params.get("network");
            if (t != null && !t.isEmpty()) transport = t;
            String sec = model.params.get("security");
            if (sec != null && !sec.isEmpty()) tls = sec;
            fingerprint = model.fingerprint();
        } else {
            fingerprint = KingConfigModel.sha256Hex(outboundJsonOrRaw);
        }
        return new Candidate(candidateId, documentId, sourceResourceId, outboundId, tag, protocol,
                new ArrayList<>(cores), transport, tls, fingerprint, valid, duplicate, status, routing, routed,
                order, config, model);
    }
}
