package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Compatibility matrix for the seven cores. The protocol column is derived from the parser's own table
 * (KingConfigIntelligence.compatibleCores) so the two cannot drift apart. Runtime availability is stated
 * honestly: no runtime is built or verified in this environment, so every row says NOT_AVAILABLE.
 * VLESS, VMess, Trojan and similar names are protocols, never cores; they never appear as rows.
 */
public final class KingCoreMatrix {

    public static final class Row {
        public final String core;
        public final List<String> protocols;
        public final List<String> formats;
        public final String runtime;
        public final String limitations;

        Row(String core, List<String> protocols, List<String> formats, String runtime, String limitations) {
            this.core = core;
            this.protocols = Collections.unmodifiableList(protocols);
            this.formats = Collections.unmodifiableList(formats);
            this.runtime = runtime;
            this.limitations = limitations;
        }
    }

    public static final String RUNTIME_NOT_AVAILABLE = "NOT_AVAILABLE";

    private static final List<String> CORES = Arrays.asList(
            "xray", "sing_box", "amneziawg", "nthlink", "hysteria2", "wireguard", "shadowsocks");

    private static final Map<KingConfigModel.Protocol, String> FORMAT_NOTE = new EnumMap<>(KingConfigModel.Protocol.class);

    static {
        FORMAT_NOTE.put(KingConfigModel.Protocol.VLESS, "URI, JSON");
        FORMAT_NOTE.put(KingConfigModel.Protocol.VMESS, "URI (base64 JSON), JSON");
        FORMAT_NOTE.put(KingConfigModel.Protocol.TROJAN, "URI, JSON");
        FORMAT_NOTE.put(KingConfigModel.Protocol.SHADOWSOCKS, "URI (SIP002 and legacy), JSON");
        FORMAT_NOTE.put(KingConfigModel.Protocol.HYSTERIA2, "URI, JSON");
        FORMAT_NOTE.put(KingConfigModel.Protocol.WIREGUARD, "INI");
        FORMAT_NOTE.put(KingConfigModel.Protocol.AMNEZIAWG, "INI with Amnezia keys");
    }

    private KingCoreMatrix() {}

    public static List<Row> rows() {
        List<Row> out = new ArrayList<>();
        for (String core : CORES) {
            List<String> protocols = new ArrayList<>();
            List<String> formats = new ArrayList<>();
            for (KingConfigModel.Protocol p : KingConfigModel.Protocol.values()) {
                if (KingConfigIntelligence.compatibleCores(p).contains(core)) {
                    protocols.add(p.name());
                    String note = FORMAT_NOTE.get(p);
                    if (!formats.contains(note)) formats.add(note);
                }
            }
            out.add(new Row(core, protocols, formats, RUNTIME_NOT_AVAILABLE, limitationOf(core)));
        }
        return out;
    }

    private static String limitationOf(String core) {
        switch (core) {
            case "xray":
                return "Parser only. JSON keeps every outbound; the runtime is not built here.";
            case "sing_box":
                return "Parser only. Runtime libbox not present; import and export limited to parsed fields.";
            case "amneziawg":
                return "Parser only. Amnezia obfuscation keys are kept, not interpreted.";
            case "nthlink":
                return "Parser only for trojan and shadowsocks. This is the Leaf core, not the commercial nthLink.";
            case "hysteria2":
                return "Parser only. Runtime not present.";
            case "wireguard":
                return "Parser only. Runtime not present; the key length is checked, the handshake is not.";
            case "shadowsocks":
                return "Parser only. Runtime not present.";
            default:
                return "unknown core";
        }
    }
}
