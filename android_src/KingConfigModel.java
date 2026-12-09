package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * Canonical internal model of one server config. Every query parameter or field that was not
 * understood is kept in params, so it survives conversion. The fingerprint depends on the
 * protocol, endpoint, credential and parameters, but not on the display name, so the same server
 * listed twice produces the same fingerprint.
 */
public final class KingConfigModel {

    public enum Protocol { VLESS, VMESS, TROJAN, SHADOWSOCKS, HYSTERIA2, WIREGUARD, AMNEZIAWG }

    public final Protocol protocol;
    public final String host;
    public final int port;
    /** UUID, password, Shadowsocks method:password, Hysteria2 auth, or WireGuard private key. Never logged. */
    public final String credential;
    public final String name;
    public final Map<String, String> params;

    public KingConfigModel(Protocol protocol, String host, int port, String credential, String name,
                           Map<String, String> params) {
        if (protocol == null) throw new IllegalArgumentException("protocol is required");
        if (host == null) throw new IllegalArgumentException("host is required");
        if (port < 0 || port > 65535) throw new IllegalArgumentException("port out of range");
        this.protocol = protocol;
        this.host = host;
        this.port = port;
        this.credential = credential == null ? "" : credential;
        this.name = name == null ? "" : name;
        this.params = Collections.unmodifiableMap(new LinkedHashMap<>(params == null
                ? new LinkedHashMap<String, String>() : params));
    }

    /** Canonical identity used for deduplication. Excludes the display name. */
    public String fingerprint() {
        StringBuilder sb = new StringBuilder();
        sb.append(protocol.name()).append('\n')
          .append(host.toLowerCase(java.util.Locale.ROOT)).append('\n')
          .append(port).append('\n')
          .append(credential).append('\n');
        for (Map.Entry<String, String> e : new TreeMap<>(params).entrySet()) {
            sb.append(e.getKey()).append('=').append(e.getValue()).append('\n');
        }
        return sha256Hex(sb.toString());
    }

    /** Safe for logs: protocol, port and counts only. No host, credential or parameter values. */
    public String redactedSummary() {
        return "protocol=" + protocol.name() + " port=" + port + " params=" + params.size() + " credential=***";
    }

    static String sha256Hex(String text) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
