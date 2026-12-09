package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public final class KingConfigDocumentCheck {
    private static int checks = 0;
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

    private static String vless(String tag, String addr, String extra) {
        return "{\"tag\":\"" + tag + "\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"" + addr
                + "\",\"port\":443,\"users\":[{\"id\":\"" + UUID + "\",\"encryption\":\"none\"}]}]}" + extra + "}";
    }

    private static final String STREAM = ",\"streamSettings\":{\"network\":\"ws\",\"security\":\"reality\","
            + "\"realitySettings\":{\"serverName\":\"www.example.com\",\"publicKey\":\"abc\",\"shortId\":\"01\"},"
            + "\"wsSettings\":{\"path\":\"/x\u00e9\",\"headers\":{\"Host\":\"h.example\"}},"
            + "\"sockopt\":{\"mark\":255,\"tcpFastOpen\":true}},\"mux\":{\"enabled\":false,\"concurrency\":-1}";

    public static void main(String[] args) {
        // Multi-outbound: every outbound kept, order preserved, primary chosen.
        String doc = "{\"log\":{\"loglevel\":\"warning\"},\"outbounds\":["
                + "{\"tag\":\"direct\",\"protocol\":\"freedom\"},"
                + vless("p1", "a.example", STREAM) + ","
                + vless("p2", "b.example", "") + ","
                + "{\"tag\":\"blocked\",\"protocol\":\"blackhole\"}],"
                + "\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"p2\"}]}}";
        KingConfigDocument d = KingConfigDocument.parse(doc);
        check(d.outbounds().size() == 4, "all four outbounds kept");
        check(d.outbounds().get(0).tag.equals("direct") && !d.outbounds().get(0).proxy, "freedom is non-proxy");
        check(d.primaryIndex() == 1 && d.primary().tag.equals("p1"), "first valid proxy is primary");
        check(d.outbounds().get(2).valid() && d.outbounds().get(2).model.host.equals("b.example"), "alternate proxy kept");
        check(d.documentIssues().isEmpty(), "clean document has no issues");

        // Each outbound keeps its own nested settings, unchanged.
        String p1 = d.outbounds().get(1).json();
        check(p1.contains("\"realitySettings\"") && p1.contains("\"wsSettings\"") && p1.contains("\"sockopt\"")
                && p1.contains("\"mux\""), "stream, reality, ws, sockopt and mux kept");
        check(p1.contains("/x\u00e9") && p1.contains("\"concurrency\":-1"), "unicode and negative numbers kept");
        check(!d.outbounds().get(2).json().contains("realitySettings"), "no settings leaked between outbounds");

        // Copies are independent: changing a copy never changes the document.
        @SuppressWarnings("unchecked")
        Map<String, Object> copy = (Map<String, Object>) d.outbounds().get(1).copy();
        copy.put("tag", "changed");
        check(d.outbounds().get(1).tag.equals("p1") && d.outbounds().get(1).json().contains("\"tag\":\"p1\""),
                "copy edits do not reach the document");

        // Lossless round trip of the whole document, structurally equal.
        Object before = KingJsonParser.parse(doc);
        Object after = KingJsonParser.parse(d.serialize());
        check(before.equals(after), "serialize then parse keeps the whole structure");
        check(KingJsonParser.parse(KingJsonWriter.write(KingJsonParser.parse(d.serialize()))).equals(before),
                "second round trip is stable");

        // Ids: same content gives the same id, different content does not.
        KingConfigDocument again = KingConfigDocument.parse(doc.replace("\"tag\":\"direct\"", "\"tag\":\"direct\""));
        check(again.outbounds().get(1).id.equals(d.outbounds().get(1).id), "stable id for identical content");
        check(!d.outbounds().get(1).id.equals(d.outbounds().get(2).id), "different content, different id");

        // Routing and tag problems are reported precisely.
        String dupes = "{\"outbounds\":[" + vless("same", "a.example", "") + "," + vless("same", "b.example", "") + "],"
                + "\"route\":{\"final\":\"missing\",\"rules\":[{\"outbound\":\"same\"},{\"outbound\":\"ghost\"}]}}";
        KingConfigDocument dd = KingConfigDocument.parse(dupes);
        check(dd.documentIssues().contains("DUPLICATE_TAG(same)"), "duplicate tag reported");
        check(dd.documentIssues().contains("UNKNOWN_REFERENCE(missing)") && dd.documentIssues().contains("UNKNOWN_REFERENCE(ghost)"),
                "unknown routing references reported");
        check(!dd.documentIssues().contains("UNKNOWN_REFERENCE(same)"), "a referenced existing tag is not reported");

        // Incomplete and broken outbounds are reported, not silently dropped.
        String broken = "{\"outbounds\":[{\"tag\":\"nope\",\"protocol\":\"vless\",\"settings\":{}},"
                + "{\"protocol\":\"trojan\"},\"junk\"," + vless("ok", "c.example", "") + "]}";
        KingConfigDocument bd = KingConfigDocument.parse(broken);
        check(bd.outbounds().size() == 4, "broken outbounds still listed");
        check(!bd.outbounds().get(0).valid() && !bd.outbounds().get(0).issues.isEmpty(), "incomplete outbound has issues");
        check(bd.outbounds().get(1).issues.contains("MISSING_TAG"), "missing tag reported");
        check(bd.outbounds().get(2).issues.contains("MALFORMED_OUTBOUND"), "non-object outbound reported");
        check(bd.primaryIndex() == 3, "primary skips broken outbounds");

        // No outbounds and no valid proxy.
        check(KingConfigDocument.parse("{\"outbounds\":[]}").documentIssues().contains("NO_OUTBOUNDS"), "empty list reported");
        check(KingConfigDocument.parse("{\"outbounds\":[{\"tag\":\"d\",\"protocol\":\"freedom\"}]}")
                .documentIssues().contains("NO_VALID_PROXY"), "no proxy reported");

        // sing-box outbound alongside xray-style ones.
        String sb = "{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"t\",\"server\":\"s.example\",\"server_port\":443,"
                + "\"password\":\"pw\",\"tls\":{\"enabled\":true,\"server_name\":\"s.example\"}}],"
                + "\"route\":{\"final\":\"t\"}}";
        KingConfigDocument sd = KingConfigDocument.parse(sb);
        check(sd.primary() != null && sd.primary().model.host.equals("s.example") && sd.documentIssues().isEmpty(),
                "sing-box outbound with tls, valid reference");
        check(sd.primary().json().contains("\"tls\""), "sing-box tls kept");

        // Xray servers-form (shadowsocks/trojan) gets its credential.
        String servers = "{\"outbounds\":[{\"tag\":\"x\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"t.example\","
                + "\"port\":443,\"password\":\"secret\"}]}}]}";
        check(KingConfigDocument.parse(servers).primary() != null, "servers-form trojan valid");

        // Round trip edge cases through the writer and parser.
        String escapes = "{\"s\":\"quote\\\" back\\\\slash tab\\t nl\\n ctl\\u0001 emoji\\ud83d\\ude00 \u00fc\",\"n\":null,"
                + "\"big\":9007199254740993,\"dec\":1.50,\"exp\":-2.5e+10,\"b\":true,"
                + "\"deep\":[[[[[[[[[[1]]]]]]]]]],\"o\":{\"k\":[{}],\"e\":[]}}";
        Object ev = KingJsonParser.parse(escapes);
        check(KingJsonParser.parse(KingJsonWriter.write(ev)).equals(ev), "escapes, nulls, big numbers round trip");
        check(KingJsonWriter.write(ev).contains("9007199254740993") && KingJsonWriter.write(ev).contains("1.50"),
                "numbers keep their exact text");
        check(((Map<?, ?>) ev).get("n") == null && ((Map<?, ?>) ev).containsKey("n"), "null kept as a value");

        // Deep nesting at the limit round-trips; beyond it is refused.
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < KingJsonParser.MAX_DEPTH; i++) deep.append('[');
        deep.append('1');
        for (int i = 0; i < KingJsonParser.MAX_DEPTH; i++) deep.append(']');
        Object dv = KingJsonParser.parse(deep.toString());
        check(KingJsonParser.parse(KingJsonWriter.write(dv)).equals(dv), "deepest allowed nesting round-trips");

        // Large document: hundreds of outbounds, all kept, all round trip.
        StringBuilder big = new StringBuilder("{\"outbounds\":[");
        for (int i = 0; i < 400; i++) {
            if (i > 0) big.append(',');
            big.append(vless("t" + i, "h" + i + ".example", ""));
        }
        big.append("]}");
        KingConfigDocument bigDoc = KingConfigDocument.parse(big.toString());
        check(bigDoc.outbounds().size() == 400 && bigDoc.primaryIndex() == 0, "400 outbounds kept in order");
        check(bigDoc.outbounds().get(399).tag.equals("t399"), "last outbound in place");
        check(KingJsonParser.parse(bigDoc.serialize()).equals(KingJsonParser.parse(big.toString())), "large document round trips");

        // Writer refuses values it did not produce; parser refuses malformed input.
        expectIae(() -> KingJsonWriter.write(Double.valueOf(1.0)), "writer refuses plain doubles");
        expectIae(() -> KingConfigDocument.parse("[1,2]"), "non-object root refused");
        expectIae(() -> KingConfigDocument.parse("{\"outbounds\":["), "truncated document refused");
        expectIae(() -> KingConfigDocument.parse(null), "null document refused");

        System.out.println("KingConfigDocumentCheck OK: " + checks + " checks");
    }
}
