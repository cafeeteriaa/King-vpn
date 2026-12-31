package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

public final class KingConfigIntelligenceCheck {
    private static int checks = 0;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final String VLESS = "vless://" + UUID + "@a.example:443?security=tls&sni=a.example&type=ws#My%20Server";
    private static final String TROJAN = "trojan://pass123@host.example.org:443?sni=host.example.org#t1";
    private static final String HY2 = "hysteria2://authsecret@203.0.113.10:8443?sni=a.example&insecure=0#hy";

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static boolean has(KingConfigIntelligence.Analysis a, KingConfigIntelligence.Code c) {
        for (KingConfigIntelligence.Issue i : a.issues) {
            if (i.code == c) return true;
        }
        return false;
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String wg(String extraInterface, String key) {
        return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.0.0.2/32\n" + extraInterface
                + "[Peer]\nPublicKey = AAAA\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0\n";
    }

    private static final String KEY32 = Base64.getEncoder().encodeToString(new byte[32]);

    public static void main(String[] args) {
        // Valid URI protocols.
        KingConfigIntelligence.Analysis v = KingConfigIntelligence.analyze(VLESS);
        check(v.valid() && v.format == KingConfigIntelligence.Format.URI, "valid vless");
        check(v.model.protocol == KingConfigModel.Protocol.VLESS && v.model.port == 443, "vless protocol and port");
        check(v.model.name.equals("My Server"), "name decoded from fragment");
        check(v.model.params.get("sni").equals("a.example") && v.model.params.get("type").equals("ws"), "params kept");
        check(KingConfigIntelligence.analyze(TROJAN).valid(), "valid trojan");
        check(KingConfigIntelligence.analyze(HY2).model.protocol == KingConfigModel.Protocol.HYSTERIA2, "valid hysteria2");
        check(KingConfigIntelligence.analyze("hy2://x@203.0.113.1:443").model != null, "hy2 scheme alias");

        // IPv6 literal host.
        KingConfigIntelligence.Analysis v6 = KingConfigIntelligence.analyze("vless://" + UUID + "@[2001:db8::1]:443#v6");
        check(v6.valid() && v6.model.host.equals("2001:db8::1"), "ipv6 literal host");

        // Shadowsocks: SIP002 and legacy forms.
        KingConfigIntelligence.Analysis ss = KingConfigIntelligence.analyze(
                "ss://" + b64("aes-256-gcm:pw123").replace("=", "") + "@host.example:8388#ss1");
        check(ss.valid() && ss.model.protocol == KingConfigModel.Protocol.SHADOWSOCKS, "sip002 shadowsocks valid");
        check(ss.model.credential.equals("aes-256-gcm:pw123"), "shadowsocks credential decoded");
        KingConfigIntelligence.Analysis legacy = KingConfigIntelligence.analyze("ss://" + b64("aes-256-gcm:pw@legacy.example:8388"));
        check(legacy.valid() && legacy.model.host.equals("legacy.example") && legacy.model.port == 8388, "legacy shadowsocks valid");
        check(!KingConfigIntelligence.analyze("ss://" + b64("nomethodhere@h.example:1")).valid(), "shadowsocks without method:password invalid");

        // VMess (base64 JSON).
        String vmessJson = "{\"v\":\"2\",\"ps\":\"vm\",\"add\":\"vm.example\",\"port\":\"443\",\"id\":\"" + UUID + "\",\"net\":\"ws\"}";
        KingConfigIntelligence.Analysis vm = KingConfigIntelligence.analyze("vmess://" + b64(vmessJson));
        check(vm.valid() && vm.model.protocol == KingConfigModel.Protocol.VMESS && vm.model.host.equals("vm.example"), "valid vmess");
        check(vm.model.params.get("net").equals("ws") && vm.model.params.containsKey("v"), "vmess extra fields preserved");
        check(!KingConfigIntelligence.analyze("vmess://" + b64(vmessJson.replace(UUID, "not-a-uuid"))).valid(), "vmess bad uuid invalid");

        // JSON formats.
        String xray = "{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example\","
                + "\"port\":443,\"users\":[{\"id\":\"" + UUID + "\"}]}]}}]}";
        KingConfigIntelligence.Analysis xa = KingConfigIntelligence.analyze(xray);
        check(xa.valid() && xa.format == KingConfigIntelligence.Format.JSON_XRAY && xa.model.port == 443, "valid xray json");
        String sb = "{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"t\",\"server\":\"b.example\",\"server_port\":443,\"password\":\"pw\"}]}";
        KingConfigIntelligence.Analysis sa = KingConfigIntelligence.analyze(sb);
        check(sa.valid() && sa.format == KingConfigIntelligence.Format.JSON_SINGBOX && sa.model.protocol == KingConfigModel.Protocol.TROJAN,
                "valid sing-box json");
        check(!KingConfigIntelligence.analyze("{\"outbounds\":[{\"type\":\"mystery\",\"server\":\"x\",\"server_port\":1}]}").valid(),
                "unknown json protocol invalid");

        // WireGuard and AmneziaWG.
        KingConfigIntelligence.Analysis wgA = KingConfigIntelligence.analyze(wg("", KEY32));
        check(wgA.valid() && wgA.model.protocol == KingConfigModel.Protocol.WIREGUARD && wgA.model.port == 51820, "valid wireguard");
        check(wgA.model.params.get("interface.Address").equals("10.0.0.2/32"), "wireguard params kept");
        KingConfigIntelligence.Analysis awg = KingConfigIntelligence.analyze(wg("Jc = 5\nS1 = 9\n", KEY32));
        check(awg.valid() && awg.model.protocol == KingConfigModel.Protocol.AMNEZIAWG, "amnezia keys select amneziawg");
        check(has(KingConfigIntelligence.analyze(wg("", "abc")), KingConfigIntelligence.Code.INVALID_CREDENTIAL),
                "short wireguard key rejected");

        // Rejections with precise codes.
        check(has(KingConfigIntelligence.analyze("vless://not-a-uuid@a.example:443"), KingConfigIntelligence.Code.INVALID_UUID),
                "invalid uuid code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@a.example:70000"), KingConfigIntelligence.Code.INVALID_PORT),
                "port above 65535 code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@a.example:abc"), KingConfigIntelligence.Code.INVALID_PORT),
                "non-numeric port code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@bad_host!:443"), KingConfigIntelligence.Code.INVALID_HOST),
                "bad hostname code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@999.1.1.1:443"), KingConfigIntelligence.Code.INVALID_HOST),
                "out-of-range ipv4 code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@a.example"), KingConfigIntelligence.Code.MISSING_FIELD),
                "missing port code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@a.example:443?security=reality#r"),
                KingConfigIntelligence.Code.MISSING_FIELD), "reality without pbk code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@a.example:443?security=weird"),
                KingConfigIntelligence.Code.UNSUPPORTED_VALUE), "unsupported security value code");
        check(has(KingConfigIntelligence.analyze("vless://" + UUID + "@a.example:443?sni=a&sni=b"),
                KingConfigIntelligence.Code.DUPLICATE_PARAM), "duplicate query parameter code");
        check(has(KingConfigIntelligence.analyze("gopher://x.example:70"), KingConfigIntelligence.Code.UNSUPPORTED_PROTOCOL),
                "unknown scheme code");
        check(has(KingConfigIntelligence.analyze("hello world"), KingConfigIntelligence.Code.UNSUPPORTED_FORMAT),
                "plain text is unsupported format");
        check(has(KingConfigIntelligence.analyze(null), KingConfigIntelligence.Code.MALFORMED), "null input is malformed");

        // Input limits and malformed JSON never throw.
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < KingConfigIntelligence.MAX_INPUT_BYTES + 10; i++) big.append('a');
        check(has(KingConfigIntelligence.analyze(big.toString()), KingConfigIntelligence.Code.SIZE_LIMIT), "size limit enforced");
        check(has(KingConfigIntelligence.analyze("{\"outbounds\":["), KingConfigIntelligence.Code.MALFORMED), "truncated json malformed");
        check(has(KingConfigIntelligence.analyze("{\"a\":1,\"a\":2}"), KingConfigIntelligence.Code.MALFORMED), "duplicate json key malformed");
        check(has(KingConfigIntelligence.analyze("{} trailing"), KingConfigIntelligence.Code.MALFORMED), "trailing json data malformed");
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < KingJsonParser.MAX_DEPTH + 5; i++) deep.append('[');
        check(has(KingConfigIntelligence.analyze("{\"outbounds\":" + deep), KingConfigIntelligence.Code.MALFORMED), "deep json malformed");

        // JSON parser itself.
        Object arr = KingJsonParser.parse("[1, 2.5, -3e2, true, null, \"\\u0041\\n\"]");
        check(arr instanceof List && ((List<?>) arr).size() == 6, "json array parsed");
        check("A\n".equals(((List<?>) arr).get(5)) && "-3e2".equals(((List<?>) arr).get(2).toString()), "json escapes and numbers");
        boolean rejected = false;
        try {
            KingJsonParser.parse("\"raw\tcontrol\"");
        } catch (IllegalArgumentException e) {
            rejected = true;
        }
        check(rejected, "raw control character rejected");
        check("\uD83D\uDE00".equals(KingJsonParser.parse("\"\\uD83D\\uDE00\"")),
                "JSON parser accepts a valid escaped surrogate pair");
        check("\uD83D\uDE00".equals(KingJsonParser.parse("\"" + "\uD83D\uDE00" + "\"")),
                "JSON parser preserves a valid raw supplementary Unicode character");
        for (String invalidUnicode : Arrays.asList(
                "\"\\uD83D\"", "\"\\uDE00\"",
                "\"\\uD83D\\u0041\"", "\"\\uD83D\\uD800\"")) {
            boolean invalidRejected = false;
            try { KingJsonParser.parse(invalidUnicode); }
            catch (IllegalArgumentException expected) { invalidRejected = true; }
            check(invalidRejected, "JSON parser rejects unpaired or malformed escaped surrogates");
        }
        String rawUnpaired = "\"" + String.valueOf((char) 0xD800) + "\"";
        boolean rawUnpairedRejected = false;
        try { KingJsonParser.parse(rawUnpaired); }
        catch (IllegalArgumentException expected) { rawUnpairedRejected = true; }
        check(rawUnpairedRejected, "JSON parser rejects unpaired raw UTF-16 surrogates");


        // Compatibility table: every entry is a canonical core identity.
        for (KingConfigModel.Protocol p : KingConfigModel.Protocol.values()) {
            for (String core : KingConfigIntelligence.compatibleCores(p)) {
                check(KingCoreIds.requireCanonical(core).equals(core), "compatibility uses canonical ids: " + core);
            }
        }
        check(KingConfigIntelligence.compatibleCores(KingConfigModel.Protocol.VLESS).contains("xray"), "vless runs on xray");
        check(KingConfigIntelligence.compatibleCores(KingConfigModel.Protocol.WIREGUARD).equals(Arrays.asList("wireguard")),
                "wireguard only on wireguard");
        check(!KingConfigIntelligence.compatibleCores(KingConfigModel.Protocol.AMNEZIAWG).contains("wireguard"),
                "amnezia not claimed by plain wireguard");

        // Fingerprints: name and parameter order do not matter; endpoint and parameters do.
        KingConfigModel m1 = KingConfigIntelligence.analyze(VLESS).model;
        KingConfigModel renamed = KingConfigIntelligence.analyze(VLESS.replace("#My%20Server", "#Other")).model;
        check(m1.fingerprint().equals(renamed.fingerprint()), "name does not change the fingerprint");
        KingConfigModel otherPort = KingConfigIntelligence.analyze(VLESS.replace(":443", ":444")).model;
        check(!m1.fingerprint().equals(otherPort.fingerprint()), "port changes the fingerprint");
        KingConfigModel reordered = KingConfigIntelligence.analyze(
                "vless://" + UUID + "@a.example:443?type=ws&sni=a.example&security=tls#x").model;
        check(m1.fingerprint().equals(reordered.fingerprint()), "parameter order does not change the fingerprint");
        check(m1.fingerprint().length() == 64, "fingerprint is sha-256 hex");

        // Log safety.
        String summary = m1.redactedSummary();
        check(!summary.contains(UUID) && !summary.contains("a.example") && summary.contains("protocol=VLESS")
                && summary.contains("credential=***"), "redacted summary hides credential and host");

        // Round trip for URI protocols; loss refused for the rest.
        for (String src : new String[] { VLESS, TROJAN, HY2 }) {
            KingConfigModel m = KingConfigIntelligence.analyze(src).model;
            String uri = KingConfigIntelligence.toCanonicalUri(m);
            KingConfigModel back = KingConfigIntelligence.analyze(uri).model;
            check(back != null && back.fingerprint().equals(m.fingerprint()), "round trip keeps identity: " + m.protocol);
            check(back.params.equals(m.params) && back.name.equals(m.name), "round trip keeps params and name: " + m.protocol);
        }
        KingConfigModel unicodeName = KingConfigIntelligence.analyze(VLESS.replace("#My%20Server",
                "#%D8%AA%D8%B3%D8%AA")).model;
        check(unicodeName.name.equals("\u062a\u0633\u062a"), "unicode name decoded");
        KingConfigModel uBack = KingConfigIntelligence.analyze(KingConfigIntelligence.toCanonicalUri(unicodeName)).model;
        check(uBack.name.equals(unicodeName.name), "unicode name round trip");
        boolean refusedVmess = false;
        try {
            KingConfigIntelligence.toCanonicalUri(vm.model);
        } catch (UnsupportedOperationException e) {
            refusedVmess = true;
        }
        check(refusedVmess, "vmess conversion refused rather than lossy");
        boolean refusedWg = false;
        try {
            KingConfigIntelligence.toCanonicalUri(wgA.model);
        } catch (UnsupportedOperationException e) {
            refusedWg = true;
        }
        check(refusedWg, "wireguard conversion refused rather than lossy");

        // Fuzz: analyze never throws and a valid result always has a model.
        String[] seeds = { VLESS, TROJAN, HY2, xray, sb, wg("", KEY32), vmessJson };
        String alphabet = "vlessmtrjanhy2:/@#?&=%[]{}\",. 0123456789abcdefABCDEFxyz-_\\\t\n";
        Random rnd = new Random(11);
        int valid = 0;
        for (int i = 0; i < 4000; i++) {
            String input;
            if (i % 2 == 0) {
                String seed = seeds[rnd.nextInt(seeds.length)];
                int cut = rnd.nextInt(seed.length() + 1);
                input = seed.substring(0, cut);
                if (cut > 0 && rnd.nextBoolean()) {
                    int at = rnd.nextInt(cut);
                    input = input.substring(0, at) + alphabet.charAt(rnd.nextInt(alphabet.length())) + input.substring(at + 1);
                }
            } else {
                StringBuilder r = new StringBuilder();
                int n = rnd.nextInt(90);
                for (int k = 0; k < n; k++) r.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
                input = r.toString();
            }
            KingConfigIntelligence.Analysis a = KingConfigIntelligence.analyze(input);
            check(a != null && a.issues != null, "fuzz result never null");
            if (a.valid()) {
                valid++;
                check(a.model != null, "valid result carries a model");
            }
        }
        check(valid > 0, "fuzz produced some valid configs as well as rejections");

        System.out.println("KingConfigIntelligenceCheck OK: " + checks + " checks");
    }
}
