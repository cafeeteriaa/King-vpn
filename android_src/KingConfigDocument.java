package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A whole JSON config (xray or sing-box) with every outbound kept. Each outbound is an independent copy
 * of its own subtree, so nothing is shared or merged between outbounds. The document itself is never
 * modified; serialize() writes the original structure back. Malformed JSON is refused with
 * IllegalArgumentException; everything else is reported as issues.
 */
public final class KingConfigDocument {

    private static final Set<String> NON_PROXY = new HashSet<>(Arrays.asList(
            "freedom", "blackhole", "dns", "direct", "block", "selector", "urltest"));

    public static final class Outbound {
        public final int index;
        public final String id;
        public final String tag;
        public final String type;
        public final boolean proxy;
        public final KingConfigModel model;
        public final List<String> issues;
        public final List<String> compatibleCores;
        private final String json;

        Outbound(int index, String id, String tag, String type, boolean proxy, KingConfigModel model,
                 List<String> issues, List<String> compatibleCores, String json) {
            this.index = index;
            this.id = id;
            this.tag = tag;
            this.type = type;
            this.proxy = proxy;
            this.model = model;
            this.issues = Collections.unmodifiableList(issues);
            this.compatibleCores = Collections.unmodifiableList(compatibleCores);
            this.json = json;
        }

        public boolean valid() {
            return proxy && model != null && issues.isEmpty();
        }

        /** The original text of this outbound alone, exactly as the document holds it. */
        public String json() {
            return json;
        }

        /** A fresh, independent copy of this outbound's value tree. Changing it never changes the document. */
        public Object copy() {
            return KingJsonParser.parse(json);
        }
    }

    private final Map<String, Object> root;
    private final List<Outbound> outbounds;
    private final int primaryIndex;
    private final List<String> documentIssues;

    private KingConfigDocument(Map<String, Object> root, List<Outbound> outbounds, int primaryIndex,
                               List<String> documentIssues) {
        this.root = root;
        this.outbounds = Collections.unmodifiableList(outbounds);
        this.primaryIndex = primaryIndex;
        this.documentIssues = Collections.unmodifiableList(documentIssues);
    }

    public List<Outbound> outbounds() {
        return outbounds;
    }

    public int primaryIndex() {
        return primaryIndex;
    }

    public Outbound primary() {
        return primaryIndex < 0 ? null : outbounds.get(primaryIndex);
    }

    public List<String> documentIssues() {
        return documentIssues;
    }

    /** Tags the routing section points at, in rule order. Read-only; the document is not changed. */
    public List<String> routingReferences() {
        return Collections.unmodifiableList(referencedTags(root));
    }

    /** Writes the whole document back. parse(serialize()) gives a structurally equal document. */
    public String serialize() {
        return KingJsonWriter.write(root);
    }

    public Object root() {
        return KingJsonParser.parse(serialize());
    }

    public static KingConfigDocument parse(String text) {
        if (text == null || text.getBytes(StandardCharsets.UTF_8).length > KingConfigIntelligence.MAX_INPUT_BYTES) {
            throw new IllegalArgumentException("config is missing or too large");
        }
        Object value = KingJsonParser.parse(text);
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException("config root must be an object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> root = (Map<String, Object>) value;
        List<String> docIssues = new ArrayList<>();
        Object list = root.get("outbounds");
        if (!(list instanceof List) || ((List<?>) list).isEmpty()) {
            docIssues.add("NO_OUTBOUNDS");
            return new KingConfigDocument(root, new ArrayList<Outbound>(), -1, docIssues);
        }

        List<Outbound> out = new ArrayList<>();
        Map<String, Integer> tagCount = new HashMap<>();
        int index = 0;
        for (Object item : (List<?>) list) {
            String json = KingJsonWriter.write(item);
            Map<?, ?> m = item instanceof Map ? (Map<?, ?>) item : null;
            String tag = m == null ? "" : stringOf(m.get("tag"));
            String type = m == null ? "" : stringOf(m.get("type"));
            if (type.isEmpty() && m != null) type = stringOf(m.get("protocol"));
            String id = "o-" + KingConfigModel.sha256Hex(json).substring(0, 24);
            boolean proxy = !type.isEmpty() && !NON_PROXY.contains(type.toLowerCase(java.util.Locale.ROOT));
            List<String> issues = new ArrayList<>();
            KingConfigModel model = null;
            List<String> cores = Collections.emptyList();
            if (m == null) {
                issues.add("MALFORMED_OUTBOUND");
            } else if (tag.isEmpty()) {
                issues.add("MISSING_TAG");
            }
            if (proxy) {
                KingConfigIntelligence.Analysis a = KingConfigIntelligence.analyze("{\"outbounds\":[" + json + "]}");
                for (KingConfigIntelligence.Issue i : a.issues) issues.add(i.toString());
                model = a.model;
                if (model != null) cores = KingConfigIntelligence.compatibleCores(model.protocol);
                if (model == null && issues.isEmpty()) issues.add("INCOMPLETE");
            }
            if (!tag.isEmpty()) tagCount.merge(tag, 1, Integer::sum);
            out.add(new Outbound(index, id, tag, type, proxy, model, issues, cores, json));
            index++;
        }

        for (Map.Entry<String, Integer> e : tagCount.entrySet()) {
            if (e.getValue() > 1) docIssues.add("DUPLICATE_TAG(" + e.getKey() + ")");
        }
        Set<String> tags = tagCount.keySet();
        for (String ref : referencedTags(root)) {
            if (!tags.contains(ref)) docIssues.add("UNKNOWN_REFERENCE(" + ref + ")");
        }
        int primary = -1;
        for (Outbound o : out) {
            if (o.valid()) {
                primary = o.index;
                break;
            }
        }
        if (primary < 0) docIssues.add("NO_VALID_PROXY");
        return new KingConfigDocument(root, out, primary, docIssues);
    }

    /** Tags referenced by routing: xray routing.rules[].outboundTag and sing-box route.rules[].outbound and route.final. */
    static List<String> referencedTags(Map<String, Object> root) {
        List<String> refs = new ArrayList<>();
        Object routing = root.get("routing");
        if (routing instanceof Map) {
            Object rules = ((Map<?, ?>) routing).get("rules");
            if (rules instanceof List) {
                for (Object r : (List<?>) rules) {
                    if (r instanceof Map) {
                        String t = stringOf(((Map<?, ?>) r).get("outboundTag"));
                        if (!t.isEmpty()) refs.add(t);
                    }
                }
            }
        }
        Object route = root.get("route");
        if (route instanceof Map) {
            Map<?, ?> rm = (Map<?, ?>) route;
            Object rules = rm.get("rules");
            if (rules instanceof List) {
                for (Object r : (List<?>) rules) {
                    if (r instanceof Map) {
                        String t = stringOf(((Map<?, ?>) r).get("outbound"));
                        if (!t.isEmpty()) refs.add(t);
                    }
                }
            }
            String fin = stringOf(rm.get("final"));
            if (!fin.isEmpty()) refs.add(fin);
        }
        return refs;
    }

    private static String stringOf(Object v) {
        return v instanceof String ? (String) v : "";
    }
}
