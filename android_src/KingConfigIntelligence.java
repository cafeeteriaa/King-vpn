package com.kingvpn.king_vpn;

import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Detects, parses and validates one server config. It never throws to the caller: malformed or
 * oversized input comes back as issues, with the format and model that could be recovered.
 * Parser-level core compatibility is reported separately from runtime capability: a config that
 * parses for a core is not thereby verified or runnable on this device.
 */
public final class KingConfigIntelligence {

    public static final int MAX_INPUT_BYTES = 256 * 1024;

    public enum Format { URI, JSON_XRAY, JSON_SINGBOX, WIREGUARD_INI, UNKNOWN }

    public enum Code {
        SIZE_LIMIT, MALFORMED, UNSUPPORTED_FORMAT, UNSUPPORTED_PROTOCOL, MISSING_FIELD,
        INVALID_PORT, INVALID_HOST, INVALID_UUID, INVALID_CREDENTIAL, DUPLICATE_PARAM, UNSUPPORTED_VALUE
    }

    public static final class Issue {
        public final Code code;
        public final String field;

        Issue(Code code, String field) {
            this.code = code;
            this.field = field;
        }

        @Override
        public String toString() {
            return code.name() + (field.isEmpty() ? "" : "(" + field + ")");
        }
    }

    public static final class Analysis {
        public final Format format;
        public final KingConfigModel model;
        public final List<Issue> issues;

        Analysis(Format format, KingConfigModel model, List<Issue> issues) {
            this.format = format;
            this.model = model;
            this.issues = Collections.unmodifiableList(issues);
        }

        public boolean valid() {
            return model != null && issues.isEmpty();
        }
    }

    private static final Pattern UUID = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern HOSTNAME = Pattern.compile(
            "^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$");
    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final List<String> AMNEZIA_KEYS = Arrays.asList("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4");

    private KingConfigIntelligence() {}

    /** Parser-level compatibility table. Each entry names canonical core identities from KingCoreIds. */
    public static List<String> compatibleCores(KingConfigModel.Protocol p) {
        switch (p) {
            case VLESS:
            case VMESS:
                return Arrays.asList("xray", "sing_box");
            case TROJAN:
                return Arrays.asList("xray", "sing_box", "nthlink");
            case SHADOWSOCKS:
                return Arrays.asList("shadowsocks", "sing_box", "xray", "nthlink");
            case HYSTERIA2:
                return Arrays.asList("hysteria2", "sing_box");
            case WIREGUARD:
                return Collections.singletonList("wireguard");
            case AMNEZIAWG:
                return Collections.singletonList("amneziawg");
            default:
                return Collections.emptyList();
        }
    }

    public static Analysis analyze(String text) {
        List<Issue> issues = new ArrayList<>();
        if (text == null) {
            issues.add(new Issue(Code.MALFORMED, "input"));
            return new Analysis(Format.UNKNOWN, null, issues);
        }
        if (text.getBytes(StandardCharsets.UTF_8).length > MAX_INPUT_BYTES) {
            issues.add(new Issue(Code.SIZE_LIMIT, "input"));
            return new Analysis(Format.UNKNOWN, null, issues);
        }
        String t = text.trim();
        try {
            if (t.startsWith("{")) {
                return analyzeJson(t, issues);
            }
            if (t.contains("[Interface]")) {
                return analyzeWireGuard(t, issues);
            }
            int sep = t.indexOf("://");
            if (sep > 0) {
                return analyzeUri(t, issues);
            }
            issues.add(new Issue(Code.UNSUPPORTED_FORMAT, "input"));
            return new Analysis(Format.UNKNOWN, null, issues);
        } catch (RuntimeException e) {
            issues.add(new Issue(Code.MALFORMED, "input"));
            return new Analysis(Format.UNKNOWN, null, issues);
        }
    }

    // ---- URI ----

    private static Analysis analyzeUri(String t, List<Issue> issues) {
        String scheme = t.substring(0, t.indexOf("://")).toLowerCase(java.util.Locale.ROOT);
        KingConfigModel.Protocol protocol;
        switch (scheme) {
            case "vless": protocol = KingConfigModel.Protocol.VLESS; break;
            case "trojan": protocol = KingConfigModel.Protocol.TROJAN; break;
            case "hysteria2":
            case "hy2": protocol = KingConfigModel.Protocol.HYSTERIA2; break;
            case "ss": return analyzeShadowsocks(t.substring(t.indexOf("://") + 3), issues);
            case "vmess": return analyzeVmess(t.substring(t.indexOf("://") + 3), issues);
            default:
                issues.add(new Issue(Code.UNSUPPORTED_PROTOCOL, scheme));
                return new Analysis(Format.UNKNOWN, null, issues);
        }
        String rest = t.substring(t.indexOf("://") + 3);
        String name = "";
        int hash = rest.indexOf('#');
        if (hash >= 0) {
            name = percentDecode(rest.substring(hash + 1));
            rest = rest.substring(0, hash);
        }
        String query = "";
        int q = rest.indexOf('?');
        if (q >= 0) {
            query = rest.substring(q + 1);
            rest = rest.substring(0, q);
        }
        if (rest.endsWith("/")) rest = rest.substring(0, rest.length() - 1);
        int at = rest.lastIndexOf('@');
        String userinfo = at >= 0 ? percentDecode(rest.substring(0, at)) : "";
        String hostport = at >= 0 ? rest.substring(at + 1) : rest;
        String host = hostOf(hostport);
        int port = portOf(hostport, issues);
        Map<String, String> params = parseQuery(query, issues);
        return finish(Format.URI, protocol, host, port, userinfo, name, params, issues);
    }

    private static Analysis analyzeShadowsocks(String rest, List<Issue> issues) {
        String name = "";
        int hash = rest.indexOf('#');
        if (hash >= 0) {
            name = percentDecode(rest.substring(hash + 1));
            rest = rest.substring(0, hash);
        }
        String query = "";
        int q = rest.indexOf('?');
        if (q >= 0) {
            query = rest.substring(q + 1);
            rest = rest.substring(0, q);
        }
        String cred;
        String hostport;
        int at = rest.lastIndexOf('@');
        if (at >= 0) {
            cred = decodeBase64Text(rest.substring(0, at));
            hostport = rest.substring(at + 1);
        } else {
            String whole = decodeBase64Text(rest);
            int at2 = whole.lastIndexOf('@');
            if (at2 < 0) {
                issues.add(new Issue(Code.MALFORMED, "ss"));
                return new Analysis(Format.URI, null, issues);
            }
            cred = whole.substring(0, at2);
            hostport = whole.substring(at2 + 1);
        }
        if (!cred.contains(":")) {
            issues.add(new Issue(Code.MISSING_FIELD, "method"));
        }
        String host = hostOf(hostport);
        int port = portOf(hostport, issues);
        Map<String, String> params = parseQuery(query, issues);
        return finish(Format.URI, KingConfigModel.Protocol.SHADOWSOCKS, host, port, cred, name, params, issues);
    }

    private static Analysis analyzeVmess(String body, List<Issue> issues) {
        String json = decodeBase64Text(body.trim());
        Object root = KingJsonParser.parse(json);
        if (!(root instanceof Map)) {
            issues.add(new Issue(Code.MALFORMED, "vmess"));
            return new Analysis(Format.URI, null, issues);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) root;
        String host = str(m.get("add"));
        int port = intOf(m.get("port"), issues, "port");
        String id = str(m.get("id"));
        String name = str(m.get("ps"));
        Map<String, String> params = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (!"add".equals(e.getKey()) && !"port".equals(e.getKey()) && !"id".equals(e.getKey())
                    && !"ps".equals(e.getKey())) {
                params.put(e.getKey(), str(e.getValue()));
            }
        }
        return finish(Format.URI, KingConfigModel.Protocol.VMESS, host, port, id, name, params, issues);
    }

    // ---- JSON (xray / sing-box) ----

    private static Analysis analyzeJson(String t, List<Issue> issues) {
        Object root = KingJsonParser.parse(t);
        if (!(root instanceof Map)) {
            issues.add(new Issue(Code.MALFORMED, "json"));
            return new Analysis(Format.UNKNOWN, null, issues);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> top = (Map<String, Object>) root;
        Object outbounds = top.get("outbounds");
        if (!(outbounds instanceof List) || ((List<?>) outbounds).isEmpty()) {
            issues.add(new Issue(Code.UNSUPPORTED_FORMAT, "outbounds"));
            return new Analysis(Format.UNKNOWN, null, issues);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> ob = (Map<String, Object>) ((List<?>) outbounds).get(0);
        String type = str(ob.get("type"));
        String proto = str(ob.get("protocol"));
        if (!type.isEmpty()) {
            return singBoxOutbound(ob, type, issues);
        }
        if (!proto.isEmpty()) {
            return xrayOutbound(ob, proto, issues);
        }
        issues.add(new Issue(Code.UNSUPPORTED_FORMAT, "outbound"));
        return new Analysis(Format.UNKNOWN, null, issues);
    }

    private static Analysis singBoxOutbound(Map<String, Object> ob, String type, List<Issue> issues) {
        KingConfigModel.Protocol p = protocolOf(type, issues);
        if (p == null) return new Analysis(Format.JSON_SINGBOX, null, issues);
        String host = str(ob.get("server"));
        int port = intOf(ob.get("server_port"), issues, "server_port");
        String cred = p == KingConfigModel.Protocol.VLESS ? str(ob.get("uuid")) : str(ob.get("password"));
        Map<String, String> params = flatten(ob, "server", "server_port", "uuid", "password", "type", "tag");
        return finish(Format.JSON_SINGBOX, p, host, port, cred, str(ob.get("tag")), params, issues);
    }

    private static Analysis xrayOutbound(Map<String, Object> ob, String proto, List<Issue> issues) {
        KingConfigModel.Protocol p = protocolOf(proto, issues);
        if (p == null) return new Analysis(Format.JSON_XRAY, null, issues);
        Object settings = ob.get("settings");
        if (!(settings instanceof Map)) {
            issues.add(new Issue(Code.MISSING_FIELD, "settings"));
            return new Analysis(Format.JSON_XRAY, null, issues);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> s = (Map<String, Object>) settings;
        Object vnext = s.get("vnext") != null ? s.get("vnext") : s.get("servers");
        if (!(vnext instanceof List) || ((List<?>) vnext).isEmpty() || !(((List<?>) vnext).get(0) instanceof Map)) {
            issues.add(new Issue(Code.MISSING_FIELD, "vnext"));
            return new Analysis(Format.JSON_XRAY, null, issues);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> srv = (Map<String, Object>) ((List<?>) vnext).get(0);
        String host = str(srv.get("address"));
        int port = intOf(srv.get("port"), issues, "port");
        String cred = "";
        Object users = srv.get("users");
        if (users instanceof List && !((List<?>) users).isEmpty() && ((List<?>) users).get(0) instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> u = (Map<String, Object>) ((List<?>) users).get(0);
            cred = str(u.get("id") != null ? u.get("id") : u.get("password"));
        } else {
            cred = str(srv.get("password"));
        }
        return finish(Format.JSON_XRAY, p, host, port, cred, str(ob.get("tag")), new LinkedHashMap<String, String>(), issues);
    }

    private static KingConfigModel.Protocol protocolOf(String raw, List<Issue> issues) {
        switch (raw.toLowerCase(java.util.Locale.ROOT)) {
            case "vless": return KingConfigModel.Protocol.VLESS;
            case "vmess": return KingConfigModel.Protocol.VMESS;
            case "trojan": return KingConfigModel.Protocol.TROJAN;
            case "shadowsocks": return KingConfigModel.Protocol.SHADOWSOCKS;
            case "hysteria2": return KingConfigModel.Protocol.HYSTERIA2;
            default:
                issues.add(new Issue(Code.UNSUPPORTED_PROTOCOL, raw));
                return null;
        }
    }

    // ---- WireGuard / AmneziaWG ----

    private static Analysis analyzeWireGuard(String t, List<Issue> issues) {
        Map<String, String> iface = new LinkedHashMap<>();
        Map<String, String> peer = new LinkedHashMap<>();
        Map<String, String> target = null;
        for (String raw : t.split("\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.equals("[Interface]")) { target = iface; continue; }
            if (line.equals("[Peer]")) { target = peer; continue; }
            int eq = line.indexOf('=');
            if (eq < 0 || target == null) {
                issues.add(new Issue(Code.MALFORMED, "wireguard"));
                return new Analysis(Format.WIREGUARD_INI, null, issues);
            }
            String key = line.substring(0, eq).trim();
            if (target.containsKey(key)) {
                issues.add(new Issue(Code.DUPLICATE_PARAM, key));
            }
            target.put(key, line.substring(eq + 1).trim());
        }
        String privateKey = iface.get("PrivateKey");
        String endpoint = peer.get("Endpoint");
        if (privateKey == null) issues.add(new Issue(Code.MISSING_FIELD, "PrivateKey"));
        if (peer.get("PublicKey") == null) issues.add(new Issue(Code.MISSING_FIELD, "PublicKey"));
        if (endpoint == null) {
            issues.add(new Issue(Code.MISSING_FIELD, "Endpoint"));
            return new Analysis(Format.WIREGUARD_INI, null, issues);
        }
        String host = hostOf(endpoint);
        int port = portOf(endpoint, issues);
        boolean amnezia = false;
        Map<String, String> params = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : iface.entrySet()) {
            if (!"PrivateKey".equals(e.getKey())) params.put("interface." + e.getKey(), e.getValue());
            if (AMNEZIA_KEYS.contains(e.getKey())) amnezia = true;
        }
        for (Map.Entry<String, String> e : peer.entrySet()) {
            if (!"Endpoint".equals(e.getKey())) params.put("peer." + e.getKey(), e.getValue());
        }
        KingConfigModel.Protocol p = amnezia ? KingConfigModel.Protocol.AMNEZIAWG : KingConfigModel.Protocol.WIREGUARD;
        if (privateKey != null && !isBase64Key32(privateKey)) {
            issues.add(new Issue(Code.INVALID_CREDENTIAL, "PrivateKey"));
        }
        return finish(Format.WIREGUARD_INI, p, host, port, privateKey == null ? "" : privateKey, "", params, issues);
    }

    /**
     * Writes the canonical URI form for VLESS, Trojan and Hysteria 2. Every parameter is written back,
     * so parse(toCanonicalUri(m)) yields the same fingerprint. Other protocols have no lossless URI form
     * here and are refused rather than silently losing fields.
     */
    public static String toCanonicalUri(KingConfigModel m) {
        String scheme;
        switch (m.protocol) {
            case VLESS: scheme = "vless"; break;
            case TROJAN: scheme = "trojan"; break;
            case HYSTERIA2: scheme = "hysteria2"; break;
            default: throw new UnsupportedOperationException("no lossless URI form for " + m.protocol.name());
        }
        StringBuilder sb = new StringBuilder(scheme).append("://");
        sb.append(urlEncode(m.credential)).append('@');
        sb.append(m.host.indexOf(':') >= 0 ? "[" + m.host + "]" : m.host).append(':').append(m.port);
        boolean first = true;
        for (Map.Entry<String, String> e : m.params.entrySet()) {
            sb.append(first ? '?' : '&');
            first = false;
            sb.append(urlEncode(e.getKey())).append('=').append(urlEncode(e.getValue()));
        }
        if (!m.name.isEmpty()) {
            sb.append('#').append(urlEncode(m.name));
        }
        return sb.toString();
    }

    private static String urlEncode(String s) {
        try {
            return java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- shared validation and assembly ----

    private static Analysis finish(Format format, KingConfigModel.Protocol protocol, String host, int port,
                                   String credential, String name, Map<String, String> params, List<Issue> issues) {
        if (host == null || host.isEmpty()) {
            issues.add(new Issue(Code.MISSING_FIELD, "host"));
        } else if (!isValidHost(host)) {
            issues.add(new Issue(Code.INVALID_HOST, "host"));
        }
        if (port < 1 || port > 65535) {
            issues.add(new Issue(Code.INVALID_PORT, "port"));
        }
        if (credential == null || credential.isEmpty()) {
            issues.add(new Issue(Code.MISSING_FIELD, "credential"));
        } else if ((protocol == KingConfigModel.Protocol.VLESS || protocol == KingConfigModel.Protocol.VMESS)
                && !UUID.matcher(credential).matches()) {
            issues.add(new Issue(Code.INVALID_UUID, "id"));
        }
        if (protocol == KingConfigModel.Protocol.VLESS || protocol == KingConfigModel.Protocol.TROJAN) {
            String security = params.get("security");
            if (security != null && !security.equals("none") && !security.equals("tls") && !security.equals("reality")) {
                issues.add(new Issue(Code.UNSUPPORTED_VALUE, "security"));
            }
            if ("reality".equals(security) && !params.containsKey("pbk")) {
                issues.add(new Issue(Code.MISSING_FIELD, "pbk"));
            }
        }
        KingConfigModel model = null;
        if (host != null && !host.isEmpty() && port >= 0 && port <= 65535) {
            model = new KingConfigModel(protocol, host, port, credential, name, params);
        }
        return new Analysis(format, model, issues);
    }

    static boolean isValidHost(String h) {
        if (h.indexOf(':') >= 0) {
            return h.matches("^[0-9A-Fa-f:.]+$") && h.chars().filter(c -> c == ':').count() >= 2;
        }
        java.util.regex.Matcher m = IPV4.matcher(h);
        if (m.matches()) {
            for (int i = 1; i <= 4; i++) {
                if (Integer.parseInt(m.group(i)) > 255) return false;
            }
            return true;
        }
        return HOSTNAME.matcher(h).matches();
    }

    private static String hostOf(String hostport) {
        if (hostport.startsWith("[")) {
            int close = hostport.indexOf(']');
            return close > 0 ? hostport.substring(1, close) : "";
        }
        int colon = hostport.lastIndexOf(':');
        return colon >= 0 ? hostport.substring(0, colon) : hostport;
    }

    private static int portOf(String hostport, List<Issue> issues) {
        int colon;
        if (hostport.startsWith("[")) {
            int close = hostport.indexOf(']');
            colon = close >= 0 && close + 1 < hostport.length() && hostport.charAt(close + 1) == ':' ? close + 1 : -1;
        } else {
            colon = hostport.lastIndexOf(':');
        }
        if (colon < 0) {
            issues.add(new Issue(Code.MISSING_FIELD, "port"));
            return -1;
        }
        String p = hostport.substring(colon + 1);
        if (!p.matches("^\\d{1,5}$")) {
            issues.add(new Issue(Code.INVALID_PORT, "port"));
            return -1;
        }
        return Integer.parseInt(p);
    }

    private static int intOf(Object v, List<Issue> issues, String field) {
        if (v instanceof KingJsonNumber) {
            double d = ((KingJsonNumber) v).value();
            if (d == Math.floor(d) && d >= 1 && d <= 65535) return (int) d;
        } else if (v instanceof String && ((String) v).matches("^\\d{1,5}$")) {
            return Integer.parseInt((String) v);
        }
        issues.add(new Issue(Code.INVALID_PORT, field));
        return -1;
    }

    private static Map<String, String> parseQuery(String query, List<Issue> issues) {
        Map<String, String> out = new LinkedHashMap<>();
        if (query.isEmpty()) return out;
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k = percentDecode(eq >= 0 ? pair.substring(0, eq) : pair);
            String v = eq >= 0 ? percentDecode(pair.substring(eq + 1)) : "";
            if (out.containsKey(k)) {
                issues.add(new Issue(Code.DUPLICATE_PARAM, k));
                continue;
            }
            out.put(k, v);
        }
        return out;
    }

    private static Map<String, String> flatten(Map<String, Object> src, String... skip) {
        Map<String, String> out = new LinkedHashMap<>();
        List<String> skipped = Arrays.asList(skip);
        for (Map.Entry<String, Object> e : src.entrySet()) {
            if (!skipped.contains(e.getKey())) out.put(e.getKey(), str(e.getValue()));
        }
        return out;
    }

    private static String str(Object v) {
        if (v == null) return "";
        if (v instanceof KingJsonNumber) {
            return ((KingJsonNumber) v).lexeme;
        }
        return v.toString();
    }

    static String percentDecode(String s) {
        try {
            return java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("bad percent encoding");
        }
    }

    static boolean isBase64Key32(String key) {
        try {
            return base64Decode(key).length == 32;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Base64 for standard and URL-safe alphabets; padding optional. Avoids java.util.Base64 (API 26). */
    static String decodeBase64Text(String s) {
        return new String(base64Decode(s), StandardCharsets.UTF_8);
    }

    static byte[] base64Decode(String s) {
        String in = s.replace('-', '+').replace('_', '/').replaceAll("=+$", "");
        if (in.isEmpty() || in.length() % 4 == 1) {
            throw new IllegalArgumentException("bad base64 length");
        }
        byte[] out = new byte[in.length() * 3 / 4];
        int bits = 0;
        int acc = 0;
        int n = 0;
        for (int i = 0; i < in.length(); i++) {
            int v = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".indexOf(in.charAt(i));
            if (v < 0) throw new IllegalArgumentException("bad base64 character");
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[n++] = (byte) ((acc >> bits) & 0xFF);
            }
        }
        return Arrays.copyOf(out, n);
    }
}
